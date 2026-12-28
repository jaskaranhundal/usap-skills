#!/usr/bin/env python3
"""OWASP Top 10 2025 classifier.

Ranks a webapp finding into OWASP Top 10 categories with confidence,
emits a USAP 11-field contract payload. Stdlib only.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

SLUG = "owasp-top10-classifier"

REPO_ROOT = Path(__file__).resolve().parents[3]
_spec = importlib.util.spec_from_file_location("owasp_top10", REPO_ROOT / "shared" / "scripts" / "owasp_top10.py")
owasp_top10 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(owasp_top10)  # type: ignore[union-attr]

# Keywords per OWASP Top 10:2025 category. Names and CWE lists come from
# shared/scripts/owasp_top10.py. A keyword matches at a word start, so "dom xss"
# matches but "random" does not.
KEYWORDS = {
    "A01": ("access control", "access-control", "idor", "path traversal", "bola",
            "directory traversal", "csrf", "ssrf", "server-side request forgery",
            "metadata endpoint", "open redirect"),
    "A02": ("default password", "default credential", "header missing", "missing header", "cors *",
            "s3 public", "debug enabled", "misconfig", "xxe", "xml external entit"),
    "A03": ("cve-", "library out of date", "outdated librar", "outdated component",
            "dependency vuln", "vulnerable dependenc", "supply chain", "typosquat"),
    "A04": ("crypto", "weak tls", "weak hash", "md5", "sha1", "cleartext", "plaintext password"),
    "A05": ("sql", "nosql", "cmd-inject", "command injection", "xss", "cross-site scripting",
            "template-inject", "template injection", "ldap-inject", "ldap injection"),
    "A06": ("design flaw", "business logic", "race condition", "missing rate limit"),
    "A07": ("auth bypass", "authentication bypass", "weak session", "session fixation",
            "mfa missing", "missing mfa", "password policy"),
    "A08": ("deserializ", "deserialis", "unsafe-load", "unsigned update"),
    "A09": ("no logs", "no audit log", "audit missing", "siem gap", "no alert"),
    "A10": ("fail open", "fails open", "fail-open", "unhandled exception", "stack trace",
            "verbose error", "swallowed exception"),
}

DEFAULT_FINDING = {
    "description": (
        "Endpoint /api/v1/profile accepts PUT from unauthenticated origin "
        "(CSRF token absent); allows path traversal via the 'next' query parameter."
    ),
    "cwe_id": "CWE-639",
    "cvss_score": 6.2,
    "source": "scanner",
    "evidence": [
        {
            "source": "scanner",
            "ref": "owasp-zap://alert/12871",
            "quote": "Endpoint /api/v1/profile accepts PUT from unauthenticated origin "
                     "(CSRF token absent)",
        }
    ],
}


def _classify(finding: dict) -> list[tuple[str, str, float, list[str]]]:
    desc = (finding.get("description") or "").lower()
    cwe = (finding.get("cwe_id") or "").upper()
    cvss = float(finding.get("cvss_score") or 0)

    results = []
    cwe_code = owasp_top10.category_for_cwe(cwe)
    for code, kws in KEYWORDS.items():
        label = owasp_top10.name(code)
        score = 0.0
        hits = []
        for kw in kws:
            if re.search(rf"(?<![a-z0-9]){re.escape(kw)}", desc):
                score = min(0.7, score + 0.5)
                hits.append(kw)
        if code == cwe_code:
            score = min(1.0, score + 0.5)
            hits.append(cwe)
        results.append((code, label, score, hits))

    if cvss >= 7.0 and any(r[2] > 0.3 for r in results):
        bumped = []
        for code, label, score, hits in results:
            if score > 0.3:
                score = min(1.0, score + 0.1)
                hits = hits + [f"cvss:{cvss}"]
            bumped.append((code, label, score, hits))
        results = bumped

    return sorted(results, key=lambda r: -r[2])


def _severity(top_score: float, cvss: float) -> str:
    if top_score >= 0.85 and cvss >= 9.0:
        return "critical"
    if top_score >= 0.85 and cvss >= 7.0:
        return "high"
    if top_score >= 0.7:
        return "high"
    if top_score >= 0.5:
        return "medium"
    return "informational"


def classify(finding: dict) -> dict:
    ranked = _classify(finding)
    top = ranked[0]
    cvss = float(finding.get("cvss_score") or 0)
    severity = _severity(top[2], cvss)

    next_agents = ["webapp-risk-triage"]
    if len(ranked) > 1 and (top[2] - ranked[1][2]) < 0.1 and ranked[1][2] >= 0.5:
        next_agents.append("sast-dast-coordinator")
    intent = "detect" if top[2] >= 0.5 else "report"

    key_findings = []
    for code, label, score, hits in ranked[:3]:
        if score == 0:
            continue
        hit_text = ", ".join(hits) if hits else "no specific hit"
        key_findings.append(f"{code} ({label}): score {score:.2f} (hits: {hit_text})")
    if not key_findings:
        key_findings.append(
            "No OWASP category scored above the noise floor — emit as informational"
        )

    evidence_refs = []
    for ev in finding.get("evidence", []):
        if isinstance(ev, dict):
            entry = {k: ev.get(k, "") for k in ("source", "ref", "quote") if ev.get(k)}
            if entry:
                evidence_refs.append(entry)

    return {
        "agent_slug": SLUG,
        "intent_type": intent,
        "action": f"Hand off {top[0]} ranking to {next_agents[0]} for re-routing.",
        "rationale": (
            f"Top match {top[0]} ({top[1]}) scored {top[2]:.2f} on keyword + CWE signals. "
            f"CVSS={cvss}. Severity derived from rubric in workflow.md."
        ),
        "confidence": round(top[2], 2),
        "severity": severity,
        "key_findings": key_findings,
        "evidence_references": evidence_refs + [
            {"source": "local://webapp-security/owasp-top10-classifier/SKILL.md", "ref": "decision tables"}
        ],
        "next_agents": next_agents,
        "human_approval_required": False,
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def _render_human(payload: dict) -> str:
    lines = [
        "BOTTOM LINE: " + payload["action"],
        f"TOP MATCH SEVERITY: {payload['severity'].upper()}  CONFIDENCE: {payload['confidence']:.2f}",
        "WHAT:",
    ]
    lines += [f"  - {f}" for f in payload["key_findings"]]
    lines.append("NEXT: " + " -> ".join(payload["next_agents"]))
    return "\n".join(lines)


def _no_input() -> dict:
    """Nothing was supplied: say so, and never report on invented data."""
    return {
        "agent_slug": SLUG,
        "intent_type": "report",
        "action": "Supply a finding with --input; nothing was provided.",
        "rationale": "No input was supplied, so nothing was analysed. This is not a clean result.",
        "confidence": 0.3,
        "severity": "informational",
        "key_findings": ["No input supplied"],
        "evidence_references": [
            {"source": "local://webapp-security/owasp-top10-classifier/SKILL.md", "ref": "decision tables (not applied)"}
        ],
        "next_agents": [],
        "human_approval_required": False,
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--input",
        help="JSON file with a finding payload.",
    )
    parser.add_argument("--output", choices=("json", "human"), default="json")
    parser.add_argument("--demo", action="store_true", help="Run on built-in fictional data.")
    args = parser.parse_args()

    if args.input:
        try:
            finding = json.loads(Path(args.input).read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    elif args.demo:
        finding = DEFAULT_FINDING
    else:
        finding = None

    payload = _no_input() if finding is None else classify(finding)
    if args.output == "json":
        print(json.dumps(payload, indent=2))
    else:
        print(_render_human(payload))
    return 0


if __name__ == "__main__":
    sys.exit(main())
