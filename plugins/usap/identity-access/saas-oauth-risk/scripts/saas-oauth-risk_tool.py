#!/usr/bin/env python3
"""saas-oauth-risk_tool.py

Scores third-party OAuth grants and integration tokens in SaaS tenants, and looks
for the account-takeover sequence (help-desk reset or device code, then a new
grant or device). Read-only: it recommends revocation, a person approves it.
Emits the USAP 11-field payload.

  python3 saas-oauth-risk_tool.py --input grants.json --output json

Input (see tests/fixtures/saas-oauth-risk-input.json):
{tenant, settings {user_consent allowed|restricted, device_code_flow allowed|blocked},
grants[]: {app, platform, scopes[], consent user|admin, publisher_verified (bool), owner,
users (int), last_used_days (int), vendor_compromised (bool), new_network_use (bool)},
events[]: {time (ISO 8601), user, type helpdesk_reset|mfa_reset|device_code_signin|
consent_grant|device_registered|mass_download, app}}

Exit codes: 0 nothing at medium or above; 1 high or medium; 2 critical. Stdlib only.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

SLUG = "saas-oauth-risk"
SKILL = "local://identity-access/saas-oauth-risk/SKILL.md"
REPO_ROOT = Path(__file__).resolve().parents[3]
RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}

# Scope tiers from SKILL.md. "control" can take over the tenant or repository;
# "content" can read or change everyone's or the user's stored data.
CONTROL = [r"^Directory\.ReadWrite\.All$", r"^RoleManagement\.ReadWrite\.", r"^Application\.ReadWrite\.All$",
           r"^AppRoleAssignment\.ReadWrite\.All$", r"^full_access_as_app$", r"^Sites\.FullControl\.All$",
           r"/auth/admin\.directory\.\w+(\.\w+)*$(?<!readonly)", r"/auth/cloud-platform$", r"^admin:(org|enterprise)$",
           r"^admin(\.|$)", r"^workflow$", r"^delete_repo$", r"^full$"]
CONTENT = [r"^Mail\.(Read|ReadWrite|Send)(\.Shared|\.All)?$", r"^Files\.(Read|ReadWrite)\.All$", r"^Sites\.(Read|ReadWrite)\.All$",
           r"^Chat\.Read", r"^https://mail\.google\.com/?$", r"/auth/(drive|gmail)(\.readonly|\.modify)?$", r"^repo$",
           r"^(channels|groups|im|files):(history|read|write)$", r"^api$"]
PERSISTENT = [r"^offline_access$", r"^refresh_token$"]

ENTRY = {"helpdesk_reset", "mfa_reset", "device_code_signin"}
FOLLOW = {"consent_grant", "device_registered", "mass_download"}
WINDOW = timedelta(hours=24)
STALE_DAYS = 90


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _time(value: Any) -> Optional[datetime]:
    try:
        t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def _any(patterns: List[str], scopes: List[str]) -> List[str]:
    return [s for s in scopes if any(re.search(p, s, re.I) for p in patterns)]


def review_grant(g: Dict[str, Any]) -> Dict[str, Any]:
    scopes = [str(s) for s in g.get("scopes") or []]
    control, content = _any(CONTROL, scopes), _any(CONTENT, scopes)
    tier = "control" if control else "content" if content else "limited" if scopes else "unknown"
    reasons: List[str] = []
    level = 0
    if g.get("vendor_compromised") is True:
        reasons.append("the vendor reported a compromise")
        level = 4 if tier != "limited" else 3
    if g.get("new_network_use") is True:
        reasons.append("the token was used from a network it never used before")
        level = max(level, 4 if tier == "control" else 3 if tier != "limited" else 2)
    if control or content:
        what = f"{tier} scopes ({', '.join((control or content)[:3])})"
        if g.get("publisher_verified") is False:
            reasons.append(f"unverified publisher with {what}")
            level = max(level, 3)
        if g.get("consent") == "user" and control:
            reasons.append(f"a user, not an administrator, granted {what}")
            level = max(level, 3)
        if not g.get("owner"):
            reasons.append(f"nobody owns this integration, which has {what}")
            level = max(level, 2)
    last = g.get("last_used_days")
    if isinstance(last, (int, float)) and last > STALE_DAYS:
        reasons.append(f"unused for {int(last)} days")
        level = max(level, 2 if tier != "limited" else 1)
    if tier == "unknown":
        reasons.append("scopes not stated, so the reach of this grant is unknown")
        level = max(level, 2)
    severity = next(k for k, v in RANK.items() if v == level)
    revoke = level >= 4 or any(r.startswith("unused") for r in reasons)
    return {"app": str(g.get("app") or "unnamed"), "platform": g.get("platform"), "scope_tier": tier, "severity": severity,
            "persistent": bool(_any(PERSISTENT, scopes)), "reasons": reasons,
            "recommendation": "revoke" if revoke else "review" if level else "keep"}


def takeover_sequences(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """An entry event followed within 24 hours by a persistence or theft event of the same user."""
    timed = sorted(((_time(e.get("time")), e) for e in events if _time(e.get("time")) and e.get("user")), key=lambda x: x[0])
    out = []
    for i, (start, first) in enumerate(timed):
        if first.get("type") not in ENTRY:
            continue
        after = [e for t, e in timed[i + 1:] if e["user"] == first["user"] and e.get("type") in FOLLOW and t - start <= WINDOW]
        if after and not any(s["user"] == first["user"] for s in out):
            steps = [first["type"], *[e["type"] for e in after]]
            # A reset followed only by a new device is also what a new phone looks like.
            routine = first["type"] != "device_code_signin" and set(steps[1:]) == {"device_registered"}
            out.append({"user": str(first["user"]), "start": first["time"], "steps": steps, "severity": "medium" if routine else "critical"})
    return out


def analyse(data: Any, input_path: Optional[str] = None) -> Dict[str, Any]:
    data = data if isinstance(data, dict) else {}
    grants = [g for g in data.get("grants") or [] if isinstance(g, dict)]
    events = [e for e in data.get("events") or [] if isinstance(e, dict)]
    base = {"agent_slug": SLUG, "timestamp_utc": _now()}
    if not grants and not events:
        return {**base, "intent_type": "analyze", "action": "Supply OAuth grants or identity events; nothing was provided.",
                "rationale": "No grants or events supplied, so nothing was analysed. This is not a clean result.", "confidence": 0.3,
                "severity": "informational", "key_findings": ["No grants or events supplied"],
                "evidence_references": [{"source": SKILL, "ref": "scope tiers (not applied)"}],
                "next_agents": [], "human_approval_required": False, "grants": [], "_exit": 0}
    reviews = sorted((review_grant(g) for g in grants), key=lambda r: -RANK[r["severity"]])
    sequences = takeover_sequences(events)
    attacks = [a for a in sequences if a["severity"] == "critical"]
    verify = [a for a in sequences if a["severity"] != "critical"]
    unreadable = sum(1 for e in events if not _time(e.get("time")) or not e.get("user"))
    settings = data.get("settings") or {}
    weak = []
    if settings.get("user_consent") == "allowed":
        weak.append("users can grant apps access without an administrator")
    if settings.get("device_code_flow") == "allowed":
        weak.append("device code sign-in is open to everyone")
    top = max([RANK[r["severity"]] for r in reviews] + [4 if attacks else 0, 2 if verify or weak else 0])
    severity = next(k for k, v in RANK.items() if v == top)
    revoke = [r["app"] for r in reviews if r["recommendation"] == "revoke"]

    if attacks:
        users = ", ".join(a["user"] for a in attacks)
        action = (f"Treat {users} as compromised: after approval, revoke sessions, refresh tokens and new app grants, "
                  "then remove newly registered devices. A password reset alone does not end OAuth access.")
    elif revoke:
        action = f"After approval, revoke {', '.join(revoke[:5])}; warn the owners first where the grant is in use."
    elif verify and all(RANK[r["severity"]] < 3 for r in reviews):
        action = f"Call {verify[0]['user']} on a known number and confirm that they asked for the reset and the new device."
    elif top >= 2:
        first = next((r for r in reviews if RANK[r["severity"]] >= 2), None)
        action = f"Review {first['app']}: {first['reasons'][0]}." if first else f"Tighten the tenant settings: {weak[0]}."
    else:
        action = "No change needed. Repeat the review every quarter and after a vendor incident."
    key = [f"critical {a['user']}: {' then '.join(a['steps'])} within 24 hours" for a in attacks]
    key += [f"medium {a['user']}: {' then '.join(a['steps'])}; confirm with the user, a new phone looks the same" for a in verify]
    key += [f"{r['severity']} {r['app']}: {'; '.join(r['reasons'])}" for r in reviews if r["reasons"]][:8]
    key += [f"medium setting: {w}" for w in weak]
    if unreadable:
        key.append(f"{unreadable} event(s) had no readable time or user and were left out")
    key = key or [f"{len(reviews)} grant(s) reviewed, no issue found"]
    evidence = [{"source": SKILL, "ref": "scope tiers and takeover sequence"}]
    if input_path:
        try:
            rel = Path(input_path).resolve().relative_to(REPO_ROOT).as_posix()
            evidence.insert(0, {"source": f"local://{rel}", "ref": "grants, settings and events"})
        except ValueError:
            pass
    ttps = (["T1528", "T1550.001"] if any(r["severity"] in ("critical", "high") for r in reviews) else [])
    steps = {s for a in attacks for s in a["steps"]}
    ttps += [t for on, t in (("helpdesk_reset" in steps, "T1566.004"), ("consent_grant" in steps, "T1671"),
                             ("device_registered" in steps, "T1098.005")) if on]
    change = bool(attacks or revoke)
    return {**base, "intent_type": "respond" if attacks else "analyze", "action": action,
            "rationale": (f"Reviewed {len(reviews)} grant(s) and {len(events)} event(s). A grant is judged by what its scopes reach, "
                          "who published and approved it, whether anyone owns or uses it, and signs of misuse. "
                          "An unusual event on its own is not reported as a takeover; the sequence is."),
            "confidence": 0.85 if not unreadable and all(r["scope_tier"] != "unknown" for r in reviews) else 0.65,
            "severity": severity, "key_findings": key, "evidence_references": evidence,
            "next_agents": ["incident-classification", "identity-access-risk"] if attacks else
                           (["third-party-vendor-risk"] if any(g.get("vendor_compromised") for g in grants) else []),
            "human_approval_required": change, "mitre_ttps": ttps,
            "affected_assets": [a["user"] for a in attacks] + [r["app"] for r in reviews if RANK[r["severity"]] >= 3],
            "grants": reviews, "takeover_sequences": sequences, "_exit": 2 if top == 4 else 1 if top >= 2 else 0}


def main() -> int:
    ap = argparse.ArgumentParser(description="USAP saas-oauth-risk")
    ap.add_argument("--input", help="JSON with grants, settings and events")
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
