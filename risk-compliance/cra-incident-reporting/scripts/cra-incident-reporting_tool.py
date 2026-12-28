#!/usr/bin/env python3
"""cra-incident-reporting_tool.py

Works out whether an event triggers reporting under Article 14 of the EU Cyber
Resilience Act (Regulation (EU) 2024/2847), computes each deadline and shows
what is late, due or filed. It prepares the decision; a person files the report.
Emits the USAP 11-field payload.

  python3 cra-incident-reporting_tool.py --input events.json --output json

Input (see tests/fixtures/cra-incident-reporting-input.json):
{as_of (ISO 8601, optional), product {name, on_eu_market (bool), in_scope (bool)},
role manufacturer|steward|other,
events[]: {id, kind vulnerability|incident, actively_exploited (bool), severe (bool),
aware (ISO 8601), fix_available (ISO 8601), users_informed (bool),
filed {early_warning, notification, final_report (ISO 8601 each)}}}

Times without a zone are read as UTC.

Exit codes: 0 nothing due; 1 a report is due or facts are missing; 2 a deadline
was missed. Stdlib only.
"""
from __future__ import annotations

import argparse
import calendar
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

SLUG = "cra-incident-reporting"
SKILL = "local://risk-compliance/cra-incident-reporting/SKILL.md"
COMMISSION = "https://digital-strategy.ec.europa.eu/en/policies/cra-reporting"
REPO_ROOT = Path(__file__).resolve().parents[3]
# Reporting starts on these dates; open-source stewards follow later.
STARTS = {"manufacturer": datetime(2026, 9, 11, tzinfo=timezone.utc), "steward": datetime(2027, 12, 11, tzinfo=timezone.utc)}
NAMES = {"early_warning": "early warning (24 h)", "notification": "notification (72 h)", "final_report": "final report"}


def _fmt(t: Optional[datetime]) -> Optional[str]:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if t else None


def _time(value: Any) -> Optional[datetime]:
    if not value:
        return None
    try:
        t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def _month_later(t: datetime) -> datetime:
    year, month = (t.year + 1, 1) if t.month == 12 else (t.year, t.month + 1)
    return t.replace(year=year, month=month, day=min(t.day, calendar.monthrange(year, month)[1]))


def review_event(e: Dict[str, Any], start: datetime, as_of: datetime) -> Dict[str, Any]:
    out: Dict[str, Any] = {"id": str(e.get("id") or "event"), "kind": e.get("kind"), "deadlines": {}, "missing": []}
    trigger = {"vulnerability": "actively_exploited", "incident": "severe"}.get(str(e.get("kind")))
    if trigger is None:
        return {**out, "status": "unclear", "missing": ["kind (vulnerability or incident)"]}
    if e.get(trigger) is None:
        return {**out, "status": "unclear", "missing": [trigger]}
    if e[trigger] is not True:
        return {**out, "status": "not reportable", "why": f"{trigger} is false"}
    aware = _time(e.get("aware"))
    if aware is None:
        return {**out, "status": "unclear", "missing": ["aware (the time the 24 hours started)"]}
    if aware < start:
        return {**out, "status": "unclear", "missing": [f"legal advice: awareness was before reporting started on {start:%Y-%m-%d}"]}

    filed = {k: _time((e.get("filed") or {}).get(k)) for k in NAMES}
    due: Dict[str, Optional[datetime]] = {"early_warning": aware + timedelta(hours=24), "notification": aware + timedelta(hours=72)}
    if e["kind"] == "vulnerability":
        fix = _time(e.get("fix_available"))
        due["final_report"] = fix + timedelta(days=14) if fix else None
        waiting = "starts when a fix or mitigation is available"
    else:
        due["final_report"] = _month_later(filed["notification"]) if filed["notification"] else None
        waiting = "starts when the 72-hour notification is filed"
    for step, limit in due.items():
        done = filed[step]
        if done and done > as_of:
            done = None  # a date in the future is a plan, not a filing
        if limit is None:
            state = "filed" if done else "waiting"
        elif done:
            state = "filed" if done <= limit else "filed late"
        else:
            state = "overdue" if as_of > limit else "due"
        out["deadlines"][step] = {"state": state, "due": _fmt(limit), "filed": _fmt(done), **({"note": waiting} if limit is None else {})}
    out["users_informed"] = e.get("users_informed")
    states = {d["state"] for d in out["deadlines"].values()}
    out["status"] = next((s for s in ("overdue", "due", "waiting") if s in states), "complete")
    return out


def analyse(data: Any, input_path: Optional[str] = None) -> Dict[str, Any]:
    data = data if isinstance(data, dict) else {}
    events = [e for e in data.get("events") or [] if isinstance(e, dict)]
    as_of = _time(data.get("as_of")) or datetime.now(timezone.utc)
    product = data.get("product") or {}
    name = str(product.get("name") or "the product")
    role = str(data.get("role") or "").lower()
    base = {"agent_slug": SLUG, "timestamp_utc": _fmt(datetime.now(timezone.utc)), "human_approval_required": False,
            "next_agents": [], "events": [], "_exit": 0, "severity": "informational", "intent_type": "report"}
    evidence = [{"source": SKILL, "ref": "trigger and deadline tables"},
                {"source": COMMISSION, "ref": "European Commission: CRA reporting obligations"}]
    if input_path:
        try:
            rel = Path(input_path).resolve().relative_to(REPO_ROOT).as_posix()
            evidence.insert(0, {"source": f"local://{rel}", "ref": "product and event facts"})
        except ValueError:
            pass
    base["evidence_references"] = evidence
    if not events:
        return {**base, "action": "Supply the product, your role and the events; nothing was provided.",
                "rationale": "No events supplied, so nothing was assessed. This is not a clean result.", "confidence": 0.3,
                "key_findings": ["No events supplied"]}

    unknown = [k for k, v in (("role", role), ("product.on_eu_market", product.get("on_eu_market")), ("product.in_scope", product.get("in_scope")))
               if v in (None, "")]
    excluded = ("the product is not on the EU market" if product.get("on_eu_market") is False else
                "the product is outside the scope of the regulation" if product.get("in_scope") is False else
                "Article 14 addresses manufacturers and open-source stewards" if role and role not in STARTS else
                f"reporting for a {role} starts on {STARTS[role]:%Y-%m-%d}" if role and as_of < STARTS[role] else None)
    if excluded:
        return {**base, "action": f"No report under the Cyber Resilience Act: {excluded}. Confirm this with counsel and check other regimes.",
                "rationale": "The regulation applies only to in-scope products on the EU market, to the roles it names, from its start dates.",
                "confidence": 0.8, "key_findings": [f"Not applicable: {excluded}"], "next_agents": ["compliance-mapping"]}

    reviews = [review_event(e, STARTS.get(role, STARTS["manufacturer"]), as_of) for e in events]
    overdue = [r for r in reviews if r["status"] == "overdue"]
    due = [r for r in reviews if r["status"] == "due"]
    unclear = [r for r in reviews if r["status"] == "unclear"]
    key: List[str] = []
    for r in reviews:
        if r["deadlines"]:
            key.append(f"{r['id']}: " + "; ".join(f"{NAMES[s]} {d['state']}" + (f" {d['due']}" if d["due"] and d["state"] in ("due", "overdue") else "")
                                                 for s, d in r["deadlines"].items()))
            if r["users_informed"] is not True:
                key.append(f"{r['id']}: affected users are not recorded as informed; Article 14 also requires that")
        else:
            key.append(f"{r['id']}: {r['status']}" + (f", {r['why']}" if r.get("why") else "") + (f", need {', '.join(r['missing'])}" if r["missing"] else ""))
    if unknown:
        key.append(f"Not stated, assumed to apply: {', '.join(unknown)}")

    def nearest(items: List[Dict[str, Any]], state: str) -> tuple:
        return min((d["due"], r["id"], s) for r in items for s, d in r["deadlines"].items() if d["state"] == state)

    if overdue:
        limit, rid, step = nearest(overdue, "overdue")
        action = f"File the {NAMES[step]} for {rid} now; it was due {limit}. Record the reason for the delay and involve counsel."
        severity, code = "critical", 2
    elif due:
        limit, rid, step = nearest(due, "due")
        action = f"File the {NAMES[step]} for {rid} by {limit} on the CRA Single Reporting Platform, after approval."
        severity, code = "high", 1
    elif unclear:
        action = f"Establish the missing facts for {unclear[0]['id']}: {', '.join(unclear[0]['missing'])}. The 24 hours may already be running."
        severity, code = "medium", 1
    else:
        action = "No report is due. Keep the filing evidence and watch the final report deadline." if any(r["deadlines"] for r in reviews) else \
                 "No event meets the reporting trigger. Record the reasoning, and reassess if exploitation or impact is confirmed."
        severity, code = "informational", 0
    return {**base, "intent_type": "escalate" if overdue else "report", "action": action,
            "rationale": (f"Assessed {len(reviews)} event(s) for {name} as of {_fmt(as_of)}. A vulnerability is reportable when it is actively exploited, "
                          "an incident when it is severe. The clock starts when the manufacturer becomes aware. This is decision support, not legal advice."),
            "confidence": round(0.85 - 0.1 * bool(unknown) - 0.15 * bool(unclear), 2), "severity": severity, "key_findings": key,
            "next_agents": ["incident-commander", "compliance-mapping"] if overdue or due else [],
            "human_approval_required": bool(overdue or due), "mitre_ttps": [], "affected_assets": [name], "events": reviews, "_exit": code}


def main() -> int:
    ap = argparse.ArgumentParser(description="USAP cra-incident-reporting")
    ap.add_argument("--input", help="JSON with product, role and events")
    ap.add_argument("--output", choices=["json", "text"], default="text")
    args = ap.parse_args()
    data: Any = {}
    if args.input:
        try:
            data = json.loads(Path(args.input).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    payload = analyse(data, args.input)
    code = payload.pop("_exit")
    if args.output == "json":
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(f"{SLUG}: {payload['severity']}\n{payload['action']}")
        print("\n".join(f"- {k}" for k in payload["key_findings"]))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
