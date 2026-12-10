import math
import unicodedata
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional, Set

DHAKA_TZ = timezone(timedelta(hours=6))
OUTGOING_TYPES = {"TRANSFER", "MFS_CASHOUT", "CARD_TXN", "BILL_PAY"}
MONEY_IN_TYPES = {"SALARY_CREDIT", "REMITTANCE_IN"}
MONEY_OUT_TYPES = {"TRANSFER", "MFS_CASHOUT", "CARD_TXN", "BILL_PAY"}

KNOWN_BUILTINS = {
    "account.balance",
    "txn.hour",
    "txn.geo_is_home",
    "txn.amount_pct_of_monthly_avg",
    "counterparty.is_new",
    "counterparty.first_seen_days",
    "counterparty.confirmed_fraud",
    "counterparty.mins_since_beneficiary_add",
}

KNOWN_FEATURES = {
    "f.agents_90m", "f.bills_20m", "f.card_30m", "f.card_cnt_5m", "f.card_count_10m",
    "f.card_max_120m", "f.card_max_30m", "f.card_txn_15m", "f.cash_count_60m",
    "f.cash_max_45m", "f.cashouts_10m", "f.cp_senders_30m", "f.cust_amt_60m",
    "f.dev_big_60m", "f.dev_fail_30m", "f.dev_people_60m", "f.devices_60m",
    "f.failed_25m", "f.failed_logins_20m", "f.failed_logins_30m", "f.failed_logins_45m",
    "f.failed_logins_60m", "f.last_memo", "f.last_out_memo", "f.last_reset_method",
    "f.mins_since_device_change", "f.mins_since_fail", "f.mins_since_login",
    "f.mins_since_out", "f.mins_since_reset", "f.mins_since_sim_swap", "f.new_device",
    "f.out_cnt_60m", "f.out_count_10m", "f.out_count_15m", "f.out_count_20m",
    "f.out_count_25m", "f.out_count_30m", "f.out_new_sum_90m", "f.out_sum_30m_inc",
    "f.out_sum_15m", "f.out_sum_30m", "f.out_sum_60m", "f.out_sum_90m",
    "f.payers_60m", "f.senders_15m", "f.senders_to_cp_60m", "f.small_card_10m",
    "f.tr_max_60m",
}

def parse_ts(ts_str: str) -> datetime:
    return datetime.fromisoformat(ts_str).astimezone(DHAKA_TZ)

def is_strict_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)

def strict_eq(a: Any, b: Any) -> bool:
    if type(a) is not type(b):
        return False
    return a == b

def get_event_field(ev: Dict[str, Any], path: str) -> Any:
    parts = path.split(".")[1:]
    cur: Any = ev
    for p in parts:
        if not isinstance(cur, dict) or p not in cur:
            return None
        cur = cur[p]
    return cur

def collect_referenced_facts(rules: List[Dict[str, Any]]) -> Set[str]:
    refs: Set[str] = set()
    def walk(cond: Dict[str, Any]):
        if "fact" in cond:
            f = cond["fact"]
            if f in KNOWN_BUILTINS or f in KNOWN_FEATURES:
                refs.add(f)
        elif "all" in cond:
            for c in cond["all"]:
                walk(c)
        elif "any" in cond:
            for c in cond["any"]:
                walk(c)
        elif "not" in cond:
            walk(cond["not"])
    for r in rules:
        if r.get("enabled", True):
            walk(r["when"])
    return refs

def compute_builtin(name: str, ev: Dict[str, Any], session: Any) -> Any:
    etype = ev["type"]
    if name == "account.balance":
        return session.balances[ev["account_id"]] if etype in MONEY_OUT_TYPES else None
    if name == "txn.hour":
        return parse_ts(ev["ts"]).hour if etype in MONEY_OUT_TYPES else None
    if name == "txn.geo_is_home":
        if etype in MONEY_OUT_TYPES and ev.get("geo") is not None:
            return ev["geo"] == ev["customer"]["home_geo"]
        return None
    if name == "txn.amount_pct_of_monthly_avg":
        if etype in MONEY_OUT_TYPES:
            avg = max(1, ev["customer"]["avg_monthly_out"])
            return (ev["amount"] * 100) // avg
        return None
    if etype != "TRANSFER":
        return None
    cp = ev["counterparty"]
    if name == "counterparty.is_new":
        return cp.get("first_seen") is None
    if name == "counterparty.first_seen_days":
        fs = cp.get("first_seen")
        if fs is None:
            return None
        ev_date = parse_ts(ev["ts"]).date()
        fs_date = datetime.strptime(fs, "%Y-%m-%d").date()
        return (ev_date - fs_date).days
    if name == "counterparty.confirmed_fraud":
        return cp["account_id"] in session.confirmed_fraud_payees
    if name == "counterparty.mins_since_beneficiary_add":
        cust_id = ev["customer"]["id"]
        cp_acc = cp["account_id"]
        now = parse_ts(ev["ts"])
        latest = None
        for h in session.history:
            if h["type"] == "BENEFICIARY_ADD" and h["customer"]["id"] == cust_id:
                if h["beneficiary"]["account_id"] == cp_acc:
                    latest = parse_ts(h["ts"])
        if latest is None:
            return None
        return int((now - latest).total_seconds() // 60)
    return None

def _in_window(past_ts: datetime, now_ts: datetime, mins: int) -> bool:
    diff = (now_ts - past_ts).total_seconds()
    return 0 <= diff <= mins * 60

def compute_feature(name: str, ev: Dict[str, Any], session: Any) -> Any:
    now = parse_ts(ev["ts"])
    hist = session.history

    def get_key(e: Dict[str, Any], key_kind: str) -> Any:
        if key_kind == "account":
            return e.get("account_id")
        if key_kind == "customer":
            return e.get("customer", {}).get("id")
        if key_kind == "card":
            return e.get("card_id")
        if key_kind == "device":
            return e.get("device_id")
        if key_kind == "cp":
            return e.get("counterparty", {}).get("account_id")
        return None

    def matching_events(key_kind: str, types: Set[str], mins: Optional[int], include_cur: bool) -> List[Dict[str, Any]]:
        cur_k = get_key(ev, key_kind)
        if cur_k is None:
            return []
        res = []
        pool = hist + ([ev] if include_cur else [])
        for h in pool:
            if h["type"] not in types:
                continue
            hk = get_key(h, key_kind)
            if hk is None or not strict_eq(hk, cur_k):
                continue
            if mins is not None and not _in_window(parse_ts(h["ts"]), now, mins):
                continue
            res.append(h)
        return res

    # Distinct sets
    if name == "f.agents_90m":
        if get_key(ev, "account") is None:
            return None
        evs = matching_events("account", {"MFS_CASHOUT"}, 90, True)
        vals = {(type(e["agent_id"]), e["agent_id"]) for e in evs if e.get("agent_id") is not None}
        return len(vals)
    if name == "f.cp_senders_30m":
        if get_key(ev, "cp") is None:
            return None
        evs = matching_events("cp", {"TRANSFER"}, 30, True)
        vals = {(type(e["account_id"]), e["account_id"]) for e in evs if e.get("account_id") is not None}
        return len(vals)
    if name == "f.payers_60m":
        if get_key(ev, "cp") is None:
            return None
        evs = matching_events("cp", {"TRANSFER"}, 60, False)
        vals = {(type(e["account_id"]), e["account_id"]) for e in evs if e.get("account_id") is not None}
        return len(vals)
    if name == "f.senders_15m":
        if get_key(ev, "cp") is None:
            return None
        evs = matching_events("cp", {"TRANSFER"}, 15, True)
        vals = {(type(e["account_id"]), e["account_id"]) for e in evs if e.get("account_id") is not None}
        return len(vals)
    if name == "f.senders_to_cp_60m":
        if get_key(ev, "cp") is None:
            return None
        evs = matching_events("cp", {"TRANSFER"}, 60, True)
        vals = {(type(e["account_id"]), e["account_id"]) for e in evs if e.get("account_id") is not None}
        return len(vals)
    if name == "f.dev_people_60m":
        if get_key(ev, "device") is None:
            return None
        evs = matching_events("device", {"LOGIN", "TRANSFER"}, 60, False)
        vals = {(type(e["customer"]["id"]), e["customer"]["id"]) for e in evs if e.get("customer", {}).get("id") is not None}
        return len(vals)
    if name == "f.devices_60m":
        if get_key(ev, "customer") is None:
            return None
        evs = matching_events("customer", {"LOGIN"}, 60, False)
        vals = {(type(e["device_id"]), e["device_id"]) for e in evs if e.get("device_id") is not None}
        return len(vals)

    # Counts
    if name == "f.bills_20m":
        return None if get_key(ev, "account") is None else len(matching_events("account", {"BILL_PAY"}, 20, False))
    if name in ("f.card_30m", "f.card_cnt_5m", "f.card_count_10m", "f.card_txn_15m"):
        if get_key(ev, "card") is None:
            return None
        w = {"f.card_30m": 30, "f.card_cnt_5m": 5, "f.card_count_10m": 10, "f.card_txn_15m": 15}[name]
        return len(matching_events("card", {"CARD_TXN"}, w, False))
    if name == "f.small_card_10m":
        if get_key(ev, "card") is None:
            return None
        evs = matching_events("card", {"CARD_TXN"}, 10, False)
        return sum(1 for e in evs if is_strict_int(e.get("amount")) and e["amount"] <= 100)
    if name == "f.cash_count_60m":
        return None if get_key(ev, "customer") is None else len(matching_events("customer", {"MFS_CASHOUT"}, 60, False))
    if name == "f.cashouts_10m":
        return None if get_key(ev, "account") is None else len(matching_events("account", {"MFS_CASHOUT"}, 10, False))
    if name == "f.dev_big_60m":
        if get_key(ev, "device") is None:
            return None
        evs = matching_events("device", {"TRANSFER", "MFS_CASHOUT"}, 60, False)
        return sum(1 for e in evs if is_strict_int(e.get("amount")) and e["amount"] >= 10000)
    if name == "f.dev_fail_30m":
        if get_key(ev, "device") is None:
            return None
        evs = matching_events("device", {"LOGIN"}, 30, False)
        return sum(1 for e in evs if e.get("success") is False)
    if name in ("f.failed_25m", "f.failed_logins_20m", "f.failed_logins_30m", "f.failed_logins_45m", "f.failed_logins_60m"):
        if get_key(ev, "customer") is None:
            return None
        w = {"f.failed_25m": 25, "f.failed_logins_20m": 20, "f.failed_logins_30m": 30, "f.failed_logins_45m": 45, "f.failed_logins_60m": 60}[name]
        evs = matching_events("customer", {"LOGIN"}, w, False)
        return sum(1 for e in evs if e.get("success") is False)
    if name in ("f.out_cnt_60m", "f.out_count_10m", "f.out_count_15m", "f.out_count_20m", "f.out_count_25m", "f.out_count_30m"):
        if get_key(ev, "account") is None:
            return None
        w = {"f.out_cnt_60m": 60, "f.out_count_10m": 10, "f.out_count_15m": 15, "f.out_count_20m": 20, "f.out_count_25m": 25, "f.out_count_30m": 30}[name]
        return len(matching_events("account", OUTGOING_TYPES, w, False))

    # Maxes
    if name == "f.card_max_120m":
        if get_key(ev, "card") is None:
            return None
        amts = [e["amount"] for e in matching_events("card", {"CARD_TXN"}, 120, True) if is_strict_int(e.get("amount"))]
        return max(amts) if amts else None
    if name == "f.card_max_30m":
        if get_key(ev, "card") is None:
            return None
        amts = [e["amount"] for e in matching_events("card", {"CARD_TXN"}, 30, False) if is_strict_int(e.get("amount"))]
        return max(amts) if amts else None
    if name == "f.cash_max_45m":
        if get_key(ev, "account") is None:
            return None
        amts = [e["amount"] for e in matching_events("account", {"MFS_CASHOUT"}, 45, False) if is_strict_int(e.get("amount"))]
        return max(amts) if amts else None
    if name == "f.tr_max_60m":
        if get_key(ev, "account") is None:
            return None
        amts = [e["amount"] for e in matching_events("account", {"TRANSFER"}, 60, False) if is_strict_int(e.get("amount"))]
        return max(amts) if amts else None

    # Sums
    if name == "f.cust_amt_60m":
        if get_key(ev, "customer") is None:
            return None
        evs = matching_events("customer", {"TRANSFER", "LOGIN"}, 60, False)
        return sum(e["amount"] for e in evs if is_strict_int(e.get("amount")))
    if name == "f.out_new_sum_90m":
        if get_key(ev, "account") is None:
            return None
        evs = matching_events("account", {"TRANSFER"}, 90, False)
        return sum(e["amount"] for e in evs if is_strict_int(e.get("amount")) and e.get("counterparty", {}).get("first_seen") is None)
    if name == "f.out_sum_30m_inc":
        if get_key(ev, "account") is None:
            return None
        evs = matching_events("account", OUTGOING_TYPES, 30, True)
        return sum(e["amount"] for e in evs if is_strict_int(e.get("amount")))
    if name in ("f.out_sum_15m", "f.out_sum_30m", "f.out_sum_60m", "f.out_sum_90m"):
        if get_key(ev, "account") is None:
            return None
        w = {"f.out_sum_15m": 15, "f.out_sum_30m": 30, "f.out_sum_60m": 60, "f.out_sum_90m": 90}[name]
        evs = matching_events("account", OUTGOING_TYPES, w, False)
        return sum(e["amount"] for e in evs if is_strict_int(e.get("amount")))

    # Latest fields
    if name == "f.last_memo":
        evs = matching_events("account", {"TRANSFER"}, None, False)
        return evs[-1].get("memo") if evs else None
    if name == "f.last_out_memo":
        evs = matching_events("account", {"TRANSFER", "MFS_CASHOUT"}, None, False)
        return evs[-1].get("memo") if evs else None
    if name == "f.last_reset_method":
        evs = matching_events("customer", {"PASSWORD_RESET"}, None, False)
        return evs[-1].get("method") if evs else None
    if name == "f.new_device":
        evs = matching_events("customer", {"DEVICE_CHANGE"}, None, False)
        return evs[-1].get("new_device_id") if evs else None

    # Mins since
    if name == "f.mins_since_device_change":
        evs = matching_events("customer", {"DEVICE_CHANGE"}, None, False)
        return int((now - parse_ts(evs[-1]["ts"])).total_seconds() // 60) if evs else None
    if name == "f.mins_since_fail":
        evs = [e for e in matching_events("customer", {"LOGIN"}, None, False) if e.get("success") is False]
        return int((now - parse_ts(evs[-1]["ts"])).total_seconds() // 60) if evs else None
    if name == "f.mins_since_login":
        evs = [e for e in matching_events("customer", {"LOGIN"}, None, False) if e.get("success") is True]
        return int((now - parse_ts(evs[-1]["ts"])).total_seconds() // 60) if evs else None
    if name == "f.mins_since_out":
        evs = matching_events("account", OUTGOING_TYPES, None, False)
        return int((now - parse_ts(evs[-1]["ts"])).total_seconds() // 60) if evs else None
    if name == "f.mins_since_reset":
        evs = matching_events("customer", {"PASSWORD_RESET"}, None, False)
        return int((now - parse_ts(evs[-1]["ts"])).total_seconds() // 60) if evs else None
    if name == "f.mins_since_sim_swap":
        evs = matching_events("customer", {"SIM_SWAP"}, None, False)
        return int((now - parse_ts(evs[-1]["ts"])).total_seconds() // 60) if evs else None

    return None

def eval_cond(cond: Dict[str, Any], ev: Dict[str, Any], facts_cache: Dict[str, Any]) -> bool:
    if "all" in cond:
        return all(eval_cond(c, ev, facts_cache) for c in cond["all"])
    if "any" in cond:
        return any(eval_cond(c, ev, facts_cache) for c in cond["any"])
    if "not" in cond:
        return not eval_cond(cond["not"], ev, facts_cache)

    fact_name = cond["fact"]
    op = cond["op"]
    target = cond.get("value")

    if fact_name.startswith("event."):
        val = get_event_field(ev, fact_name)
    elif fact_name in facts_cache:
        val = facts_cache[fact_name]
    else:
        val = None

    if op == "is_missing":
        return val is None
    if val is None:
        return False

    if op == "eq":
        return strict_eq(val, target)
    if op == "neq":
        return not strict_eq(val, target)
    if op in ("gt", "gte", "lt", "lte"):
        if not is_strict_int(val) or not is_strict_int(target):
            return False
        if op == "gt":
            return val > target
        if op == "gte":
            return val >= target
        if op == "lt":
            return val < target
        if op == "lte":
            return val <= target
    if op == "in":
        if not isinstance(target, list):
            return False
        return any(strict_eq(val, item) for item in target)
    if op == "not_in":
        if not isinstance(target, list):
            return False
        return not any(strict_eq(val, item) for item in target)
    if op == "contains_any":
        if not isinstance(val, str) or not isinstance(target, list):
            return False
        v_norm = unicodedata.normalize("NFC", val).lower()
        for item in target:
            if isinstance(item, str):
                t_norm = unicodedata.normalize("NFC", item).lower()
                if t_norm in v_norm:
                    return True
        return False
    return False

def run_pipeline(ev: Dict[str, Any], session: Any) -> Dict[str, Any]:
    etype = ev["type"]

    # Non-money events
    if etype not in MONEY_IN_TYPES and etype not in MONEY_OUT_TYPES:
        if etype == "ANALYST_VERDICT":
            ref_seq = ev["ref_seq"]
            verdict = ev["verdict"]
            ref_ev = session.events_by_seq.get(ref_seq)
            if ref_ev and ref_ev.get("type") == "TRANSFER" and verdict == "FRAUD":
                session.confirmed_fraud_payees.add(ref_ev["counterparty"]["account_id"])
            if ref_seq in session.open_holds:
                hold_info = session.open_holds.pop(ref_seq)
                if verdict == "FRAUD":
                    session.balances[hold_info["account_id"]] += hold_info["amount"]
                elif verdict == "LEGIT" and hold_info.get("internal_to"):
                    session.balances[hold_info["internal_to"]] += hold_info["amount"]
        return {
            "decision": "ACK",
            "reason_codes": ["NONE"],
            "matched_rules": [],
            "actions": []
        }

    acc_id = ev["account_id"]
    amt = ev["amount"]

    # Step 1: Money coming in
    if etype in MONEY_IN_TYPES:
        session.balances[acc_id] += amt
        return {
            "decision": "APPROVE",
            "reason_codes": ["NONE"],
            "matched_rules": [],
            "actions": [],
            "balance_after": session.balances[acc_id],
            "explanation": f"APPROVE incoming {etype} of {amt}."
        }

    # Step 2: Frozen account
    if acc_id in session.frozen_accounts:
        return {
            "decision": "DECLINE",
            "reason_codes": ["ACCOUNT_FROZEN"],
            "matched_rules": [],
            "actions": [],
            "balance_after": session.balances[acc_id],
            "explanation": "DECLINE because account is frozen."
        }

    # Step 3: Funds check
    if session.balances[acc_id] < amt:
        return {
            "decision": "DECLINE",
            "reason_codes": ["INSUFFICIENT_FUNDS"],
            "matched_rules": [],
            "actions": [],
            "balance_after": session.balances[acc_id],
            "explanation": "DECLINE due to insufficient funds."
        }

    # Step 4: Rule engine
    ruleset = session.ruleset
    enabled_rules = [r for r in ruleset["rules"] if r.get("enabled", True)]
    needed_facts = collect_referenced_facts(enabled_rules)
    facts_out: Dict[str, Any] = {}
    for f in sorted(needed_facts):
        if f in KNOWN_BUILTINS:
            facts_out[f] = compute_builtin(f, ev, session)
        else:
            facts_out[f] = compute_feature(f, ev, session)

    matched_rules: List[str] = []
    reason_codes: List[str] = []
    final_decision = ruleset["default"]["decision"]
    default_reason = ruleset["default"]["reason"]
    should_freeze = False

    for r in enabled_rules:
        if eval_cond(r["when"], ev, facts_out):
            matched_rules.append(r["id"])
            then = r["then"]
            final_decision = then["decision"]
            if then["reason"] != "NONE" and then["reason"] not in reason_codes:
                reason_codes.append(then["reason"])
            if final_decision == "DECLINE" and then.get("freeze"):
                should_freeze = True
            if r.get("stop"):
                break

    if not matched_rules:
        reason_codes = [default_reason]
    elif not reason_codes:
        reason_codes = ["NONE"]

    # Step 5: Hold capacity
    if final_decision == "HOLD":
        ev_ts = parse_ts(ev["ts"])
        hour_key = (ev_ts.date().isoformat(), ev_ts.hour)
        used = session.holds_per_hour.get(hour_key, 0)
        if used >= session.hold_capacity_per_hour:
            final_decision = "APPROVE"
            reason_codes = ["HOLD_CAPACITY_EXCEEDED"]
        else:
            session.holds_per_hour[hour_key] = used + 1

    # Step 6: Freeze
    actions: List[Dict[str, str]] = []
    if final_decision == "DECLINE" and should_freeze:
        session.frozen_accounts.add(acc_id)
        actions.append({"type": "FREEZE", "account_id": acc_id})

    # Step 7: Apply & store
    if final_decision == "APPROVE":
        session.balances[acc_id] -= amt
        if etype == "TRANSFER" and ev.get("rail") == "INTERNAL":
            session.balances[ev["counterparty"]["account_id"]] += amt
    elif final_decision == "HOLD":
        session.balances[acc_id] -= amt
        internal_to = ev["counterparty"]["account_id"] if (etype == "TRANSFER" and ev.get("rail") == "INTERNAL") else None
        session.open_holds[ev["seq"]] = {
            "account_id": acc_id,
            "amount": amt,
            "internal_to": internal_to
        }

    return {
        "decision": final_decision,
        "reason_codes": reason_codes,
        "matched_rules": matched_rules,
        "actions": actions,
        "balance_after": session.balances[acc_id],
        "facts": facts_out,
        "explanation": f"{final_decision} by {', '.join(matched_rules) if matched_rules else 'default'} ({', '.join(reason_codes)})."
    }