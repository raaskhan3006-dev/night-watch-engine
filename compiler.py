import re
from typing import Any, Dict, List, Optional

REASON_MAP = {
    "account takeover": "ACCOUNT_TAKEOVER",
    "mule activity": "MULE_ACTIVITY",
    "mule": "MULE_ACTIVITY",
    "social engineering scam": "SOCIAL_ENGINEERING_SCAM",
    "social engineering": "SOCIAL_ENGINEERING_SCAM",
    "scam": "SOCIAL_ENGINEERING_SCAM",
    "card testing": "CARD_TESTING",
    "dormant reactivation": "DORMANT_REACTIVATION",
    "dormant": "DORMANT_REACTIVATION",
}

def _parse_number(s: str) -> Optional[int]:
    m = re.search(r"(-?\d+)", s)
    return int(m.group(1)) if m else None

def _extract_quoted_list(s: str) -> List[str]:
    items = re.findall(r'"([^"]+)"|\'([^\']+)\'', s)
    return [a or b for a, b in items]

def _bound_op(cl: str, default: str = "gte") -> str:
    if "or more" in cl or "at least" in cl or "no less than" in cl:
        return "gte"
    if "more than" in cl or "greater than" in cl or "exceeds" in cl or "above" in cl:
        return "gt"
    if "or less" in cl or "at most" in cl or "no more than" in cl or "within" in cl:
        return "lte"
    if "less than" in cl or "fewer than" in cl or "under" in cl or "below" in cl:
        return "lt"
    if "not equal" in cl or "other than" in cl or "isn't" in cl or "is not" in cl:
        return "neq"
    return default

def _parse_leaf(clause: str) -> Dict[str, Any]:
    c = clause.strip()
    cl = c.lower()

    # Negation wrapper: "it is not the case that ..."
    if cl.startswith("it is not the case that "):
        return {"not": _parse_leaf(c[24:])}

    # Combined transfer + new payee check
    if "never paid before" in cl or "new payee" in cl:
        new_leaf = {"fact": "counterparty.is_new", "op": "eq", "value": True}
        if "transfer" in cl:
            return {"all": [{"fact": "event.type", "op": "eq", "value": "TRANSFER"}, new_leaf]}
        return new_leaf

    # Event types
    if re.search(r"\b(it's|is)\s+a\s+transfer\b", cl):
        return {"fact": "event.type", "op": "eq", "value": "TRANSFER"}
    if re.search(r"\b(it's|is)\s+an?\s+mfs\s+cash-out\b", cl):
        return {"fact": "event.type", "op": "eq", "value": "MFS_CASHOUT"}
    if re.search(r"\b(it's|is)\s+a\s+card\b", cl):
        return {"fact": "event.type", "op": "eq", "value": "CARD_TXN"}
    if re.search(r"\b(it's|is)\s+a\s+bill\b", cl):
        return {"fact": "event.type", "op": "eq", "value": "BILL_PAY"}

    # Missing checks
    if "is missing" in cl or "not provided" in cl or "no prior" in cl:
        if "memo" in cl:
            return {"fact": "event.memo", "op": "is_missing", "value": None}
        if "first_seen" in cl or "first seen" in cl:
            return {"fact": "counterparty.first_seen_days", "op": "is_missing", "value": None}
        if "beneficiary" in cl:
            return {"fact": "counterparty.mins_since_beneficiary_add", "op": "is_missing", "value": None}
        if "sim swap" in cl:
            return {"fact": "f.mins_since_sim_swap", "op": "is_missing", "value": None}
        if "password reset" in cl:
            return {"fact": "f.mins_since_reset", "op": "is_missing", "value": None}
        if "device change" in cl:
            return {"fact": "f.mins_since_device_change", "op": "is_missing", "value": None}

    # Confirmed fraud payee
    if "confirmed fraud" in cl:
        val = False if ("not" in cl or "no " in cl) else True
        return {"fact": "counterparty.confirmed_fraud", "op": "eq", "value": val}

    # Geo is home
    if "home geo" in cl or "home city" in cl or "home location" in cl:
        is_outside = any(w in cl for w in ("outside", "different", "not ", "other than", "away"))
        return {"fact": "txn.geo_is_home", "op": "eq", "value": not is_outside}

    # Mins since SIM swap / password reset / device change / beneficiary add
    if "sim was swapped" in cl or "sim swap" in cl:
        return {"fact": "f.mins_since_sim_swap", "op": _bound_op(cl, "lte"), "value": _parse_number(cl) or 60}
    if "password was reset" in cl or "password reset" in cl:
        return {"fact": "f.mins_since_reset", "op": _bound_op(cl, "lte"), "value": _parse_number(cl) or 60}
    if "device was changed" in cl or "device change" in cl:
        return {"fact": "f.mins_since_device_change", "op": _bound_op(cl, "lte"), "value": _parse_number(cl) or 60}
    if "beneficiary was added" in cl or "added as a beneficiary" in cl:
        return {"fact": "counterparty.mins_since_beneficiary_add", "op": _bound_op(cl, "lte"), "value": _parse_number(cl) or 30}

    # Failed logins
    if "failed to log in" in cl or "failed login" in cl:
        m_cnt = re.search(r"(\d+)\s+or\s+more|at\s+least\s+(\d+)|more\s+than\s+(\d+)", cl)
        cnt = int(next(g for g in m_cnt.groups() if g is not None)) if m_cnt else 1
        m_win = re.search(r"(\d+)\s+minutes", cl)
        win = int(m_win.group(1)) if m_win else 45
        if "device" in cl:
            fact = "f.dev_fail_30m"
        else:
            fact = "f.failed_25m" if win == 25 else f"f.failed_logins_{win}m"
        return {"fact": fact, "op": _bound_op(cl, "gte"), "value": cnt}

    # Small card txns (card testing)
    if ("small" in cl or "100 taka or less" in cl) and "card" in cl:
        m_cnt = re.search(r"(\d+)\s+or\s+more|at\s+least\s+(\d+)|more\s+than\s+(\d+)", cl)
        cnt = int(next(g for g in m_cnt.groups() if g is not None)) if m_cnt else 3
        return {"fact": "f.small_card_10m", "op": _bound_op(cl, "gte"), "value": cnt}

    # Card count / max
    if "card payment" in cl or "card transaction" in cl:
        m_cnt = re.search(r"(\d+)\s+or\s+more|at\s+least\s+(\d+)|more\s+than\s+(\d+)", cl)
        cnt = int(next(g for g in m_cnt.groups() if g is not None)) if m_cnt else 1
        m_win = re.search(r"(\d+)\s+minutes", cl)
        win = int(m_win.group(1)) if m_win else 10
        if "max" in cl or "largest" in cl:
            fact = "f.card_max_120m" if win == 120 else "f.card_max_30m"
        else:
            fact = {5: "f.card_cnt_5m", 10: "f.card_count_10m", 15: "f.card_txn_15m", 30: "f.card_30m"}.get(win, "f.card_count_10m")
        return {"fact": fact, "op": _bound_op(cl, "gte"), "value": cnt}

    # Distinct senders to counterparty (mule)
    if "sender" in cl or "payer" in cl:
        m_cnt = re.search(r"(\d+)\s+or\s+more|at\s+least\s+(\d+)|more\s+than\s+(\d+)", cl)
        cnt = int(next(g for g in m_cnt.groups() if g is not None)) if m_cnt else 2
        m_win = re.search(r"(\d+)\s+minutes", cl)
        win = int(m_win.group(1)) if m_win else 60
        if win == 15:
            fact = "f.senders_15m"
        elif win == 30:
            fact = "f.cp_senders_30m"
        elif "payer" in cl:
            fact = "f.payers_60m"
        else:
            fact = "f.senders_to_cp_60m"
        return {"fact": fact, "op": _bound_op(cl, "gte"), "value": cnt}

    # Distinct MFS agents
    if "agent" in cl:
        m_cnt = re.search(r"(\d+)\s+or\s+more|at\s+least\s+(\d+)|more\s+than\s+(\d+)", cl)
        cnt = int(next(g for g in m_cnt.groups() if g is not None)) if m_cnt else 2
        return {"fact": "f.agents_90m", "op": _bound_op(cl, "gte"), "value": cnt}

    # MFS cash-outs count
    if "mfs cash-out" in cl or "cash-out" in cl:
        m_cnt = re.search(r"(\d+)\s+or\s+more|at\s+least\s+(\d+)|more\s+than\s+(\d+)", cl)
        cnt = int(next(g for g in m_cnt.groups() if g is not None)) if m_cnt else 1
        m_win = re.search(r"(\d+)\s+minutes", cl)
        win = int(m_win.group(1)) if m_win else 10
        fact = "f.cash_count_60m" if win == 60 else "f.cashouts_10m"
        return {"fact": fact, "op": _bound_op(cl, "gte"), "value": cnt}

    # Outgoing payments count / sum
    if "outgoing payment" in cl or "outgoing" in cl:
        m_win = re.search(r"(\d+)\s+minutes", cl)
        win = int(m_win.group(1)) if m_win else 10
        if "total" in cl or "sum" in cl or "taka" in cl:
            m_amt = re.search(r"(\d+)\s+taka|at\s+least\s+(\d+)|more\s+than\s+(\d+)|(\d+)\s+or\s+more", cl)
            amt = int(next(g for g in m_amt.groups() if g is not None)) if m_amt else 0
            if "new payee" in cl or "never paid" in cl:
                fact = "f.out_new_sum_90m"
            elif "including" in cl:
                fact = "f.out_sum_30m_inc"
            else:
                fact = f"f.out_sum_{win}m"
            return {"fact": fact, "op": _bound_op(cl, "gte"), "value": amt}
        m_cnt = re.search(r"(\d+)\s+or\s+more|at\s+least\s+(\d+)|more\s+than\s+(\d+)", cl)
        cnt = int(next(g for g in m_cnt.groups() if g is not None)) if m_cnt else 1
        fact = "f.out_cnt_60m" if win == 60 else f"f.out_count_{win}m"
        return {"fact": fact, "op": _bound_op(cl, "gte"), "value": cnt}

    # Dormant / last active days / account age days
    if "last active" in cl or "inactive" in cl or "dormant" in cl:
        num = _parse_number(cl) or 90
        return {"fact": "event.customer.last_active_days", "op": _bound_op(cl, "gte"), "value": num}
    if "account age" in cl:
        num = _parse_number(cl) or 30
        return {"fact": "event.customer.account_age_days", "op": _bound_op(cl, "lte"), "value": num}

    # Customer segment / age band / rail / entry mode / merchant category / country
    if "segment" in cl:
        vals = _extract_quoted_list(c) or re.findall(r"\b(STUDENT|SALARIED|BUSINESS|ELDERLY|EXPAT_FAMILY|GENERAL)\b", c)
        op = "not_in" if "none of" in cl else ("in" if len(vals) > 1 or "one of" in cl else ("neq" if "not" in cl else "eq"))
        return {"fact": "event.customer.segment", "op": op, "value": vals if op in ("in", "not_in") else (vals[0] if vals else "")}
    if "age band" in cl or "elderly" in cl or "60+" in cl:
        vals = _extract_quoted_list(c) or re.findall(r"\b(18-25|26-35|36-45|46-59|60\+)\b", c)
        if not vals and "elderly" in cl:
            return {"fact": "event.customer.segment", "op": "eq", "value": "ELDERLY"}
        op = "not_in" if "none of" in cl else ("in" if len(vals) > 1 or "one of" in cl else "eq")
        return {"fact": "event.customer.age_band", "op": op, "value": vals if op in ("in", "not_in") else (vals[0] if vals else "")}
    if "rail" in cl:
        vals = _extract_quoted_list(c) or re.findall(r"\b(NPSB|BEFTN|RTGS|INTERNAL)\b", c)
        op = "not_in" if "none of" in cl else ("in" if len(vals) > 1 or "one of" in cl else ("neq" if "not" in cl else "eq"))
        return {"fact": "event.rail", "op": op, "value": vals if op in ("in", "not_in") else (vals[0] if vals else "")}
    if "entry mode" in cl or "online" in cl or "pos" in cl:
        vals = _extract_quoted_list(c) or re.findall(r"\b(ONLINE|POS)\b", c, re.I)
        vals = [v.upper() for v in vals]
        op = "neq" if "not" in cl else "eq"
        return {"fact": "event.entry_mode", "op": op, "value": vals[0] if vals else "ONLINE"}
    if "merchant category" in cl or "category" in cl:
        vals = _extract_quoted_list(c)
        op = "not_in" if "none of" in cl else ("in" if len(vals) > 1 or "one of" in cl else ("neq" if "not" in cl else "eq"))
        return {"fact": "event.merchant.category", "op": op, "value": vals if op in ("in", "not_in") else (vals[0] if vals else "")}
    if "merchant country" in cl or "country" in cl:
        vals = _extract_quoted_list(c)
        op = "not_in" if "none of" in cl else ("in" if len(vals) > 1 or "one of" in cl else ("neq" if "not" in cl or "outside" in cl else "eq"))
        return {"fact": "event.merchant.country", "op": op, "value": vals if op in ("in", "not_in") else (vals[0] if vals else "BD")}

    # Memo contains_any
    if "memo" in cl:
        vals = _extract_quoted_list(c)
        return {"fact": "event.memo", "op": "contains_any", "value": vals}

    # Monthly average percentage
    if "monthly average" in cl or "monthly avg" in cl:
        num = _parse_number(cl) or 100
        return {"fact": "txn.amount_pct_of_monthly_avg", "op": _bound_op(cl, "gte"), "value": num}

    # Amount checks
    if "amount" in cl or "taka" in cl:
        num = _parse_number(cl) or 0
        return {"fact": "event.amount", "op": _bound_op(cl, "gte"), "value": num}

    return {"fact": "unknown.unparsed", "op": "eq", "value": True}

def _parse_condition(text: str) -> Dict[str, Any]:
    cleaned = re.sub(r"\([^)]*\)", "", text).strip()

    m_top = re.search(r"^(.*?),\s*and\s+on\s+top\s+of\s+both\s+of\s+those\s+either\s+(.*?)\s+or\s+(.*)$", cleaned, re.I)
    if m_top:
        part1, opt_a, opt_b = m_top.group(1), m_top.group(2), m_top.group(3)
        clauses = [_parse_leaf(p) for p in re.split(r",\s*and\s+|\s+and\s+", part1) if p.strip()]
        clauses.append({"any": [_parse_leaf(opt_a), _parse_leaf(opt_b)]})
        return {"all": clauses} if len(clauses) > 1 else clauses[0]

    m_three = re.search(r"when\s+three\s+things\s+come\s+together:\s*(.*?),\s*(.*?),\s*and\s+either\s+(.*?)\s+or\s+(.*)$", cleaned, re.I)
    if m_three:
        a, b, c_opt, d_opt = m_three.groups()
        return {
            "all": [
                _parse_leaf(a),
                _parse_leaf(b),
                {"any": [_parse_leaf(c_opt), _parse_leaf(d_opt)]},
            ]
        }

    parts = [p.strip() for p in re.split(r",\s*and\s+|\s+and\s+", cleaned) if p.strip()]
    leaves = []
    for p in parts:
        if p.lower().startswith("either ") and " or " in p.lower():
            sub = re.sub(r"^either\s+", "", p, flags=re.I)
            a, b = re.split(r"\s+or\s+", sub, maxsplit=1, flags=re.I)
            leaves.append({"any": [_parse_leaf(a), _parse_leaf(b)]})
        else:
            leaves.append(_parse_leaf(p))
    return {"all": leaves} if len(leaves) > 1 else leaves[0]

def compile_single_rule(rule: Dict[str, Any]) -> Dict[str, Any]:
    text = rule["text"].strip()
    tl = text.lower()

    if "decline" in tl:
        decision = "DECLINE"
    elif "hold" in tl:
        decision = "HOLD"
    else:
        decision = "APPROVE"

    reason = "NONE"
    for k, v in REASON_MAP.items():
        if k in tl:
            reason = v
            break

    freeze = (decision == "DECLINE") and ("freeze the account" in tl or "freeze it" in tl)
    stop = "don't check any further rules" in tl or "do not check any further rules" in tl

    cond_text = text
    if tl.startswith("if "):
        m = re.search(r"^if\s+(.*?),\s*(?:then\s+)?(?:decline|hold|approve)\b", text, re.I)
        if m:
            cond_text = m.group(1)
    elif " when " in tl:
        m = re.search(r"\bwhen\s+(.*?)\.\s*(?:once|if|don't|keep|$)", text, re.I)
        if m:
            cond_text = m.group(1)

    when_ast = _parse_condition(cond_text)
    return {
        "id": rule["id"],
        "priority": rule["priority"],
        "enabled": rule["enabled"],
        "when": when_ast,
        "then": {
            "decision": decision,
            "reason": reason,
            "freeze": freeze,
        },
        "stop": stop,
    }

def compile_ruleset(ruleset: Dict[str, Any]) -> Dict[str, Any]:
    raw_rules = ruleset.get("rules", [])
    compiled = [compile_single_rule(r) for r in raw_rules]
    ordered = sorted(compiled, key=lambda x: (x["priority"], x["id"]))
    return {
        "version": ruleset.get("version", ""),
        "default": ruleset["default"],
        "rules": ordered,
    }