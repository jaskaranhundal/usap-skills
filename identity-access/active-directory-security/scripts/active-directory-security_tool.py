#!/usr/bin/env python3
"""active-directory-security_tool.py

Finds the settings that let an ordinary domain user take over an on-premises
Active Directory, and orders the fixes. Works on an exported inventory; never
connects to a domain and never requests a ticket. Emits the USAP payload.

  python3 active-directory-security_tool.py --input domain.json --output json

Input (see tests/fixtures/active-directory-security-input.json), every key optional:
{domain, as_of (date), krbtgt_password_set (date), machine_account_quota (int),
ldap_signing_required, ldap_channel_binding, smb_signing_required, ntlmv1_allowed,
spooler_on_domain_controllers, gpp_passwords_in_sysvol, laps_deployed,
dmsa_create_rights[] (non-admins who can create objects in an OU, with a 2025 domain controller),
accounts[]: {name, enabled, privileged, domain_controller, spn, managed (gMSA/dMSA),
preauth_required, password_set (date), password_length, rc4_allowed,
unconstrained_delegation, protected (Protected Users or not delegable), dcsync, dcsync_expected},
certificate_templates[]: {name, published, low_privileged_enroll, low_privileged_write,
requester_supplies_subject, client_authentication, manager_approval},
observations[]: {type, detail}}

A setting that the input does not state is reported as unknown, never as passed.

Exit codes: 0 nothing at medium or above; 1 high or medium; 2 critical. Stdlib only.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

SLUG = "active-directory-security"
SKILL = f"local://identity-access/{SLUG}/SKILL.md"
GUIDE = "https://media.defense.gov/2024/Sep/25/2003553985/-1/-1/0/CTR-Detecting-and-Mitigating-AD-Compromises.PDF"
REPO_ROOT = Path(__file__).resolve().parents[3]
RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}

# Signs that an attack has happened, not only that it could.
OBSERVATIONS = {
    "replication_from_non_dc": ("T1003.006", "directory replication was requested by a machine that is not a domain controller (DCSync)"),
    "forged_ticket": ("T1558.001", "a Kerberos ticket was used that no domain controller issued"),
    "certificate_for_other_user": ("T1649", "a certificate was issued for a different user than the one who asked"),
    "service_ticket_burst": ("T1558.003", "one account requested tickets for many services in a short time"),
    "dc_authentication_coerced": ("T1187", "a domain controller was made to sign in to another machine"),
}
SETTINGS = [
    # key, bad value, severity, issue, fix, ATT&CK
    ("gpp_passwords_in_sysvol", True, "critical", "passwords are readable by every user in SYSVOL (Group Policy Preferences)", "Delete the files and change those passwords.", "T1552.006"),
    ("ldap_signing_required", False, "high", "LDAP signing is not required, so sign-ins can be relayed to a domain controller", "Audit first, then require LDAP signing.", "T1557.001"),
    ("ldap_channel_binding", False, "high", "LDAP channel binding is not enforced", "Audit first, then set channel binding to Always.", "T1557.001"),
    ("smb_signing_required", False, "high", "SMB signing is not required", "Require it, domain controllers first.", "T1557.001"),
    ("ntlmv1_allowed", True, "high", "NTLMv1 is accepted; its responses can be cracked", "Find the systems that use it, then refuse it.", "T1557.001"),
    ("spooler_on_domain_controllers", True, "medium", "the Print Spooler runs on domain controllers, so they can be made to sign in elsewhere", "Disable it on every domain controller.", "T1187"),
    ("laps_deployed", False, "medium", "local administrator passwords are not managed, so one stolen password opens many machines", "Deploy Windows LAPS.", "T1078.003"),
]


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _date(value: Any) -> Optional[date]:
    try:
        return date.fromisoformat(str(value)[:10])
    except ValueError:
        return None


def review(d: Dict[str, Any], today: date) -> tuple[List[Dict[str, str]], List[str]]:
    findings: List[Dict[str, str]] = []
    unknown: List[str] = []

    def add(severity: str, subject: str, issue: str, fix: str, ttp: str) -> None:
        findings.append({"severity": severity, "subject": subject, "issue": issue, "fix": fix, "attack": ttp})

    for key, bad, severity, issue, fix, ttp in SETTINGS:
        if d.get(key) is None:
            unknown.append(key)
        elif d[key] is bad:
            add(severity, "domain", issue, fix, ttp)
    quota = d.get("machine_account_quota")
    if quota is None:
        unknown.append("machine_account_quota")
    elif quota > 0:
        add("medium", "domain", f"every user can add {quota} computer account(s), a building block for delegation attacks", "Set ms-DS-MachineAccountQuota to 0.", "T1136.002")
    changed = _date(d.get("krbtgt_password_set"))
    if changed is None:
        unknown.append("krbtgt_password_set")
    elif (today - changed).days > 365:
        add("medium", "krbtgt", f"password is {(today - changed).days} days old; a stolen copy forges tickets until it changes twice",
            "Reset it twice, and wait for replication and the longest ticket lifetime in between.", "T1558.001")
    for who in d.get("dmsa_create_rights") or []:
        add("high", str(who), "is not an administrator but can create objects in an OU, which gave full domain takeover before the August 2025 patch (BadSuccessor, CVE-2025-53779) and still helps an attacker after it",
            "Remove the right and confirm that every 2025 domain controller is patched.", "T1098")

    accounts = d.get("accounts")
    if accounts is None:
        unknown.append("accounts")
    for a in accounts or []:
        if not isinstance(a, dict) or a.get("enabled") is False:
            continue
        name, admin = str(a.get("name") or "unnamed"), bool(a.get("privileged"))
        if a.get("spn") and not a.get("managed") and not a.get("domain_controller") and not name.endswith("$"):
            length, set_on = a.get("password_length"), _date(a.get("password_set"))
            strong = isinstance(length, int) and length >= 30
            facts = [f"{length}-character password" if length else "password length unknown"]
            facts += [f"unchanged for {(today - set_on).days // 365} year(s)"] if set_on and (today - set_on).days >= 365 else []
            facts += ["RC4 allowed"] if a.get("rc4_allowed") else []
            if not strong or a.get("rc4_allowed"):
                add("low" if strong else "critical" if admin else "high", name,
                    f"{'privileged ' if admin else ''}service account whose ticket any user can request and crack offline ({', '.join(facts)})",
                    "Move it to a group managed service account" + (" and take away its admin rights." if admin else ", or set 30 or more random characters."), "T1558.003")
        if a.get("preauth_required") is False:
            add("critical" if admin else "high", name, "does not need Kerberos pre-authentication, so its password can be cracked without signing in", "Turn pre-authentication back on and change the password.", "T1558.004")
        if a.get("unconstrained_delegation") and not a.get("domain_controller"):
            add("high", name, "is trusted for unconstrained delegation and keeps the tickets of everyone who connects", "Replace it with constrained or resource-based delegation.", "T1550.003")
        if a.get("dcsync") and not a.get("domain_controller") and not a.get("dcsync_expected"):
            add("critical", name, "can copy every password hash in the domain (replication rights)", "Remove the replication rights and find out who granted them.", "T1003.006")
        if admin and a.get("protected") is False and not a.get("spn"):
            add("medium", name, "privileged account can be delegated and is not in Protected Users", "Add it to Protected Users after a sign-in test.", "T1550.003")

    templates = d.get("certificate_templates")
    if templates is None:
        unknown.append("certificate_templates")
    for t in templates or []:
        if not isinstance(t, dict) or t.get("published") is False:
            continue
        name = f"template {t.get('name') or 'unnamed'}"
        if t.get("low_privileged_write"):
            add("critical", name, "can be rewritten by ordinary users, who can then make it issue administrator certificates (ESC4)", "Remove the write rights.", "T1649")
        needs = ("low_privileged_enroll", "requester_supplies_subject", "client_authentication")
        if all(t.get(k) for k in needs) and t.get("manager_approval") is False:
            add("critical", name, "lets an ordinary user request a sign-in certificate in anybody's name (ESC1)", "Stop the requester from supplying the subject, or require manager approval.", "T1649")
        elif t.get("requester_supplies_subject") is not False and all(t.get(k) is not False for k in needs) and not t.get("manager_approval") and any(t.get(k) is None for k in (*needs, "manager_approval")):
            unknown.append(f"{name}: " + ", ".join(k for k in (*needs, "manager_approval") if t.get(k) is None))
    return findings, unknown


def analyse(data: Any, input_path: Optional[str] = None) -> Dict[str, Any]:
    d = data if isinstance(data, dict) else {}
    base = {"agent_slug": SLUG, "timestamp_utc": _now()}
    evidence = [{"source": SKILL, "ref": "control table"}, {"source": GUIDE, "ref": "Detecting and Mitigating Active Directory Compromises (ASD, CISA, NSA and partners)"}]
    if input_path:
        try:
            rel = Path(input_path).resolve().relative_to(REPO_ROOT).as_posix()
            evidence.insert(0, {"source": f"local://{rel}", "ref": "domain inventory"})
        except ValueError:
            pass
    if not set(d) - {"domain", "as_of"}:
        return {**base, "intent_type": "analyze", "action": "Supply the exported domain inventory; nothing was provided.",
                "rationale": "No inventory supplied, so nothing was reviewed. This is not a clean result.", "confidence": 0.3,
                "severity": "informational", "key_findings": ["No inventory supplied"], "evidence_references": evidence,
                "next_agents": [], "human_approval_required": False, "_exit": 0}
    findings, unknown = review(d, _date(d.get("as_of")) or datetime.now(timezone.utc).date())
    findings.sort(key=lambda f: -RANK[f["severity"]])
    seen = [o for o in d.get("observations") or [] if isinstance(o, dict)]
    attacks = [o for o in seen if o.get("type") in OBSERVATIONS]
    # A burst of ticket requests has innocent causes, such as a scanner. The others rarely do.
    active = [o for o in attacks if o["type"] != "service_ticket_burst"]
    top = "critical" if active else findings[0]["severity"] if findings else "informational"
    if attacks and not active and RANK[top] < 3:
        top = "high"
    domain = str(d.get("domain") or "the domain")
    if active:
        action = (f"Treat {domain} as possibly taken over: start an incident, keep the domain controller logs, and close the way in before resetting krbtgt. "
                  "Every containment step needs approval.")
    elif attacks:
        action = "Find out whether a scanner made the ticket requests. If not, change the passwords of the requested service accounts."
    elif findings and RANK[top] >= 2:
        action = f"Fix {findings[0]['subject']} first: {findings[0]['fix']}"
    elif unknown:
        action = "Complete the inventory: the stated settings pass, but others are unknown."
    else:
        action = "No change needed. Repeat the review after changes to delegation, certificate templates or admin groups."
    counts = {s: sum(f["severity"] == s for f in findings) for s in ("critical", "high", "medium", "low")}
    key = [f"Attack sign: {OBSERVATIONS[o['type']][1]}" + (f" ({o['detail']})" if o.get("detail") else "") for o in attacks]
    key += [f"{f['severity']} {f['subject']}: {f['issue']}" for f in findings[:10]]
    key += [f"{len(findings) - 10} further finding(s) in the findings list"] if len(findings) > 10 else []
    key += [f"Not stated: {', '.join(unknown)}"] if unknown else []
    key += [f"Unknown observation type: {o.get('type')}" for o in seen if o not in attacks]
    return {**base, "intent_type": "respond" if active else "analyze", "action": action,
            "rationale": (f"Found {counts['critical']} critical, {counts['high']} high, {counts['medium']} medium and {counts['low']} low finding(s). "
                          "Critical means that one ordinary account is enough to control the domain, or that an attack was seen. "
                          f"{len(unknown)} setting(s) were not stated and count as unknown, not as passed."),
            "confidence": round(max(0.5, 0.9 - 0.04 * len(unknown)), 2), "severity": top, "key_findings": key or ["Every stated setting passes"],
            "evidence_references": evidence,
            "next_agents": [a for a, on in (("incident-commander", bool(active)), ("forensics", bool(active)), ("threat-hunting", bool(attacks) or counts["critical"] > 0),
                                            ("identity-access-risk", bool(findings)), ("os-hardening", any(f["subject"] == "domain" for f in findings))) if on],
            "human_approval_required": bool(active), "mitre_ttps": sorted({f["attack"] for f in findings} | {OBSERVATIONS[o["type"]][0] for o in attacks}),
            "affected_assets": sorted({f["subject"] for f in findings if f["subject"] != "domain"}), "findings": findings, "unknown": unknown,
            "_exit": 2 if top == "critical" else 1 if RANK[top] >= 2 else 0}


def main() -> int:
    ap = argparse.ArgumentParser(description="USAP active-directory-security")
    ap.add_argument("--input", help="JSON inventory of the domain")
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
