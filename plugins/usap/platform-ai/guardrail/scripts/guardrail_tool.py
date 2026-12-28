#!/usr/bin/env python3
"""guardrail_tool.py

Enforces the USAP control-plane guardrail per the SKILL.md: approval gates, RBAC
approver authority, intent_type boundaries, separation of duties, and blast-radius
elevation. Returns a `guardrail_result` (cleared or the first blocking reason).
Validation is read-only. Emits the USAP 11-field payload.

  python3 guardrail_tool.py --input recommendation.json --output json
  python3 guardrail_tool.py --output json    # no input: informational, exit 0

Input (see tests/fixtures/guardrail-input.json):
{recommendation_id, mutating (bool), mutating_category, blast_radius
(single_resource|infrastructure|service_scoped|full_account),
approval{present, approver_role, ttl_expired}, invoker, approver}.

Every check fails closed: a missing, unknown or non-boolean value blocks. Only a
literal `"mutating": false` is treated as read-only.

Exit codes: 0 cleared (or no-op read-only); 2 blocked. Stdlib only.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

SLUG = "guardrail"
HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
# blast radius -> minimally sufficient approver roles (any of)
REQUIRED_APPROVERS = {
    "full_account": {"ciso", "security_director"},
    "service_scoped": {"security_director", "ciso"},
    "infrastructure": {"security_manager", "security_director", "ciso"},
    "single_resource": {"security_analyst", "security_manager", "security_director", "ciso"},
}
# SKILL.md Check 3; anything else is rejected
MUTATING_CATEGORIES = {"device_config_change", "policy_change", "credential_operation", "network_change", "remediation_action"}
BLAST_RANK = {"single_resource": 1, "infrastructure": 2, "service_scoped": 3, "full_account": 4}


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _evaluate(t: dict) -> tuple:
    """Return (guardrail_result, severity, detail)."""
    if not t.get("recommendation_id"):
        return "blocked_invalid_schema", "high", "recommendation_id is missing"
    if t.get("mutating") is False:
        return "cleared", "informational", "read-only action; no approval required"
    if t.get("mutating") is not True:
        return "blocked_invalid_schema", "high", "mutating must be declared as true or false"
    if str(t.get("mutating_category", "")).lower() not in MUTATING_CATEGORIES:
        return "blocked_invalid_schema", "high", "mutating action has a missing or unknown mutating_category"
    blast = str(t.get("blast_radius", "")).lower()
    if blast not in REQUIRED_APPROVERS:
        return "blocked_invalid_schema", "high", "mutating action has a missing or unknown blast_radius"
    appr = t.get("approval")
    if not isinstance(appr, dict) or appr.get("present") is not True:
        return "blocked_missing_approval", "high", "mutating action has no approval record"
    if appr.get("ttl_expired") is not False:
        return "blocked_approval_expired", "high", "approval TTL has expired or is not confirmed as current"
    role = str(appr.get("approver_role", "")).lower()
    allowed = REQUIRED_APPROVERS[blast]
    if role not in allowed:
        # distinguish elevation-required from plain unauthorized
        if role in ("security_analyst", "security_manager") and BLAST_RANK[blast] >= 3:
            return "blocked_elevation_required", "high", f"blast radius '{blast}' requires elevation above '{role}'"
        return "blocked_unauthorized_approver", "high", f"approver role '{role or 'none'}' insufficient for blast radius '{blast}'"
    invoker = str(t.get("invoker") or "").strip().lower()
    approver = str(t.get("approver") or appr.get("approver") or "").strip().lower()
    if not invoker or not approver:
        return "blocked_separation_of_duties", "high", "invoker and approver must both be named"
    if invoker == approver:
        return "blocked_separation_of_duties", "high", "the same person invoked and approved the action"
    sev = "high" if BLAST_RANK[blast] >= 3 else "medium"
    return "cleared", sev, f"all guardrail checks passed for blast radius '{blast}'"


def analyse(t: dict, input_path: Optional[str] = None) -> Dict[str, Any]:
    rel = None
    if input_path:
        try:
            rel = Path(input_path).resolve().relative_to(REPO_ROOT).as_posix()
        except ValueError:
            rel = None
    if not t:
        return {"agent_slug": SLUG, "intent_type": "report", "action": "Supply a recommendation to evaluate; nothing was provided.",
                "rationale": "No recommendation supplied.", "confidence": 0.30, "severity": "informational", "key_findings": ["No recommendation supplied"],
                "evidence_references": [{"source": "local://platform-ai/guardrail/SKILL.md", "ref": "guardrail checks (not applied)"}],
                "next_agents": [], "human_approval_required": False, "timestamp_utc": _now(), "guardrail_result": None, "_exit": 0}
    result, severity, detail = _evaluate(t)
    blocked = result != "cleared"
    exit_code = 2 if blocked else 0
    rid = t.get("recommendation_id") or "(no recommendation_id)"
    action = (f"BLOCK {rid}: {result} — {detail}." if blocked else f"CLEARED {rid}: {detail}. tool-execution-broker may proceed.")
    appr = t.get("approval") if isinstance(t.get("approval"), dict) else {}
    key = [f"recommendation {rid}: guardrail_result={result}",
           f"mutating={t.get('mutating', 'not declared')}, blast_radius={t.get('blast_radius', 'n/a')}, approver={appr.get('approver_role')}",
           detail]
    evidence = [{"source": f"local://{rel}" if rel else "local://platform-ai/guardrail/SKILL.md", "ref": "recommendation and approval record"},
                {"source": "local://platform-ai/guardrail/SKILL.md", "ref": "blast-radius approval and violation tables"}]
    return {"agent_slug": SLUG, "intent_type": "block" if blocked else "report", "action": action,
            "rationale": ("The recommendation is checked in order against the SKILL.md guardrail rules: a mutating action needs a mutating_category, a present and unexpired approval, an "
                          "approver whose role meets the blast-radius requirement, and a different person as approver than invoker. The first failing check blocks; otherwise the action is "
                          "cleared. Validation is read-only."),
            "confidence": 0.95, "severity": severity, "key_findings": key, "evidence_references": evidence,
            "next_agents": ["tool-execution-broker"] if not blocked and t.get("mutating") else [], "human_approval_required": False, "timestamp_utc": _now(),
            "guardrail_result": result, "mitre_ttps": [], "affected_assets": [str(rid)], "_exit": exit_code}


def main() -> int:
    ap = argparse.ArgumentParser(description="USAP guardrail")
    ap.add_argument("--input"); ap.add_argument("--output", choices=["json", "text"], default="text")
    args = ap.parse_args()
    if args.input:
        try:
            t = json.loads(Path(args.input).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"error: {exc}", file=sys.stderr); return 2
    else:
        raw = "" if sys.stdin.isatty() else sys.stdin.read()
        try:
            t = json.loads(raw) if raw.strip() else {}
        except json.JSONDecodeError as exc:
            print(f"error: stdin is not valid JSON: {exc}", file=sys.stderr); return 2
    if not isinstance(t, dict):
        print("error: input must be a JSON object", file=sys.stderr); return 2
    p = analyse(t, args.input); code = p.pop("_exit", 0)
    print(json.dumps(p, indent=2) if args.output == "json" else f"guardrail: {p.get('guardrail_result')}")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
