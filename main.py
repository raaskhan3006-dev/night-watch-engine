import asyncio
import json
from datetime import datetime
from typing import Any, Dict, Optional, Set, Tuple
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from compiler import compile_ruleset
from engine import run_pipeline, MONEY_IN_TYPES, MONEY_OUT_TYPES

app = FastAPI()

VALID_TYPES = {
    "ANALYST_VERDICT", "BENEFICIARY_ADD", "BILL_PAY", "CARD_TXN",
    "DEVICE_CHANGE", "LOGIN", "MFS_CASHOUT", "PASSWORD_RESET",
    "REMITTANCE_IN", "RULES_UPDATE", "SALARY_CREDIT", "SESSION_END",
    "SESSION_START", "SIM_SWAP", "TRANSFER"
}

REQUIRED_FIELDS = {
    "ANALYST_VERDICT": ["ref_seq", "verdict"],
    "BENEFICIARY_ADD": ["customer", "beneficiary"],
    "BILL_PAY": ["customer", "account_id", "amount", "biller_category"],
    "CARD_TXN": ["customer", "account_id", "amount", "card_id", "merchant", "entry_mode"],
    "DEVICE_CHANGE": ["customer", "old_device_id", "new_device_id"],
    "LOGIN": ["customer", "device_id", "geo", "success"],
    "MFS_CASHOUT": ["customer", "account_id", "amount", "agent_id", "geo"],
    "PASSWORD_RESET": ["customer", "device_id", "method"],
    "REMITTANCE_IN": ["customer", "account_id", "amount", "source_country"],
    "RULES_UPDATE": ["rules"],
    "SALARY_CREDIT": ["customer", "account_id", "amount", "source"],
    "SESSION_END": [],
    "SESSION_START": ["config"],
    "SIM_SWAP": ["customer"],
    "TRANSFER": ["customer", "account_id", "amount", "rail", "device_id", "geo", "counterparty"],
}

class SessionState:
    def __init__(self, session_id: str):
        self.session_id = session_id
        self.initialized = False
        self.next_seq = 1
        self.lock = asyncio.Lock()
        self.waiters: Dict[int, asyncio.Event] = {}
        self.stored_responses: Dict[int, Tuple[str, int, Dict[str, Any]]] = {}
        self.events_by_seq: Dict[int, Dict[str, Any]] = {}
        self.history: list[Dict[str, Any]] = []
        self.balances: Dict[str, int] = {}
        self.frozen_accounts: Set[str] = set()
        self.confirmed_fraud_payees: Set[str] = set()
        self.holds_per_hour: Dict[Tuple[str, int], int] = {}
        self.open_holds: Dict[int, Dict[str, Any]] = {}
        self.hold_capacity_per_hour: int = 0
        self.gap_timeout_ms: int = 1500
        self.ruleset: Dict[str, Any] = {"version": "", "default": {"decision": "APPROVE", "reason": "NONE"}, "rules": []}

    def wake_next(self):
        if not self.waiters:
            return
        lowest = min(self.waiters.keys())
        if lowest <= self.next_seq:
            self.waiters[lowest].set()

SESSIONS: Dict[str, SessionState] = {}

def is_valid_ts(val: Any) -> bool:
    if not isinstance(val, str):
        return False
    try:
        datetime.fromisoformat(val)
        return True
    except ValueError:
        return False

def validate_event(ev: Any, session: Optional[SessionState]) -> Optional[Tuple[int, str]]:
    if not isinstance(ev, dict):
        return (400, "MALFORMED_JSON")

    for req in ("session_id", "seq", "type", "ts", "received_at"):
        if req not in ev or ev[req] is None:
            return (400, "MISSING_FIELD")

    if not isinstance(ev["session_id"], str) or not isinstance(ev["seq"], int) or isinstance(ev["seq"], bool) or ev["seq"] < 1:
        return (400, "INVALID_FIELD")

    etype = ev["type"]
    if not isinstance(etype, str) or etype not in VALID_TYPES:
        return (400, "UNKNOWN_TYPE")

    if not is_valid_ts(ev["ts"]) or not is_valid_ts(ev["received_at"]):
        return (400, "INVALID_FIELD")

    for req in REQUIRED_FIELDS[etype]:
        if req not in ev or ev[req] is None:
            return (400, "MISSING_FIELD")

    if etype in MONEY_IN_TYPES or etype in MONEY_OUT_TYPES:
        amt = ev["amount"]
        if not isinstance(amt, int) or isinstance(amt, bool) or amt <= 0:
            return (400, "INVALID_FIELD")
        if not isinstance(ev["account_id"], str):
            return (400, "INVALID_FIELD")

    if etype == "TRANSFER":
        if ev["rail"] not in ("NPSB", "BEFTN", "RTGS", "INTERNAL"):
            return (400, "INVALID_FIELD")
        cp = ev["counterparty"]
        if not isinstance(cp, dict):
            return (400, "INVALID_FIELD")
        for f in ("account_id", "bank", "name"):
            if f not in cp or cp[f] is None:
                return (400, "MISSING_FIELD")
        if "first_seen" not in cp:
            return (400, "MISSING_FIELD")

    if etype == "CARD_TXN" and ev["entry_mode"] not in ("ONLINE", "POS"):
        return (400, "INVALID_FIELD")

    if etype == "LOGIN" and not isinstance(ev["success"], bool):
        return (400, "INVALID_FIELD")

    if etype == "ANALYST_VERDICT":
        if not isinstance(ev["ref_seq"], int) or isinstance(ev["ref_seq"], bool) or ev["verdict"] not in ("FRAUD", "LEGIT"):
            return (400, "INVALID_FIELD")

    if etype != "SESSION_START":
        if session is None or not session.initialized:
            return (400, "UNKNOWN_SESSION")
        if etype in MONEY_IN_TYPES or etype in MONEY_OUT_TYPES:
            if ev["account_id"] not in session.balances:
                return (400, "UNKNOWN_ACCOUNT")
            if etype == "TRANSFER" and ev["rail"] == "INTERNAL":
                if ev["counterparty"]["account_id"] not in session.balances:
                    return (400, "UNKNOWN_ACCOUNT")

    return None

@app.get("/health")
async def health():
    return {"status": "ok"}

@app.post("/decide")
async def decide(request: Request):
    try:
        ev = await request.json()
    except Exception:
        return JSONResponse(status_code=400, content={"error": "MALFORMED_JSON"})

    session_id = ev.get("session_id") if isinstance(ev, dict) else None
    session = SESSIONS.get(session_id) if isinstance(session_id, str) else None

    err = validate_event(ev, session)
    if err:
        return JSONResponse(status_code=err[0], content={"error": err[1]})

    if session is None:
        session = SessionState(session_id)
        SESSIONS[session_id] = session

    seq = ev["seq"]
    canonical_payload = json.dumps(ev, sort_keys=True, separators=(",", ":"))

    # Fast path for duplicates
    if seq in session.stored_responses:
        prev_payload, prev_status, prev_body = session.stored_responses[seq]
        if prev_payload == canonical_payload:
            return JSONResponse(status_code=prev_status, content=prev_body)
        return JSONResponse(status_code=409, content={"error": "PAYLOAD_MISMATCH"})

    if seq < session.next_seq:
        return JSONResponse(status_code=409, content={"error": "STALE_SEQ"})

    # Out-of-order wait loop
    if seq > session.next_seq:
        wait_ev = asyncio.Event()
        session.waiters[seq] = wait_ev
        try:
            await asyncio.wait_for(wait_ev.wait(), timeout=session.gap_timeout_ms / 1000.0)
        except asyncio.TimeoutError:
            pass
        finally:
            session.waiters.pop(seq, None)

    async with session.lock:
        # Re-check after acquiring lock
        if seq in session.stored_responses:
            prev_payload, prev_status, prev_body = session.stored_responses[seq]
            session.wake_next()
            if prev_payload == canonical_payload:
                return JSONResponse(status_code=prev_status, content=prev_body)
            return JSONResponse(status_code=409, content={"error": "PAYLOAD_MISMATCH"})

        if seq < session.next_seq:
            session.wake_next()
            return JSONResponse(status_code=409, content={"error": "STALE_SEQ"})

        # Advance next_seq past any dropped gap
        session.next_seq = seq + 1

        etype = ev["type"]
        if etype == "SESSION_START":
            cfg = ev["config"]
            session.hold_capacity_per_hour = cfg["hold_capacity_per_hour"]
            session.gap_timeout_ms = cfg["gap_timeout_ms"]
            for acc in cfg["accounts"]:
                session.balances[acc["account_id"]] = acc["balance"]
            session.initialized = True
            try:
                session.ruleset = await asyncio.to_thread(compile_ruleset, cfg["rules"])
            except Exception:
                session.ruleset = {"version": cfg["rules"].get("version", ""), "default": cfg["rules"]["default"], "rules": []}
                resp_body = {"error": "COMPILATION_FAILED"}
                session.stored_responses[seq] = (canonical_payload, 422, resp_body)
                session.wake_next()
                return JSONResponse(status_code=422, content=resp_body)

            resp_body = {"decision": "ACK", "reason_codes": ["NONE"], "matched_rules": [], "actions": []}
            session.stored_responses[seq] = (canonical_payload, 200, resp_body)
            session.events_by_seq[seq] = ev
            session.history.append(ev)
            session.wake_next()
            return JSONResponse(status_code=200, content=resp_body)

        if etype == "RULES_UPDATE":
            try:
                session.ruleset = await asyncio.to_thread(compile_ruleset, ev["rules"])
            except Exception:
                resp_body = {"error": "COMPILATION_FAILED"}
                session.stored_responses[seq] = (canonical_payload, 422, resp_body)
                session.wake_next()
                return JSONResponse(status_code=422, content=resp_body)

            resp_body = {"decision": "ACK", "reason_codes": ["NONE"], "matched_rules": [], "actions": []}
            session.stored_responses[seq] = (canonical_payload, 200, resp_body)
            session.events_by_seq[seq] = ev
            session.history.append(ev)
            session.wake_next()
            return JSONResponse(status_code=200, content=resp_body)

        resp_body = run_pipeline(ev, session)
        session.stored_responses[seq] = (canonical_payload, 200, resp_body)
        session.events_by_seq[seq] = ev
        session.history.append(ev)
        session.wake_next()
        return JSONResponse(status_code=200, content=resp_body)