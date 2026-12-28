#!/usr/bin/env python3
"""Finding Triage — verify, dedupe, rank.

Reads VULN-FINDINGS.json + (optional) prior TRIAGE.md, scores findings,
writes <target>/TRIAGE.md, emits the 11-field contract payload.

A scanner hit is a claim, not a vulnerability. A finding is `confirmed` only when
the target descriptor carries proof for it, one entry per finding:

  "proofs": [{
    "location": "src/db.py:42",              # path:line of the finding
    "rule_id": "sql-string-concat",
    "attacker_access": "any logged-in user", # who can reach it, and from where
    "impact": "reads other customers' rows",
    "data_flow": ["src/api.py:12", "src/db.py:42"],   # source to sink; input-driven rules only
    "protections": [{"check": "input validation", "result": "absent"}]
  }]                                         # result: absent | bypassable | effective

An `effective` protection refutes the finding. The tool checks that every cited
line exists; it cannot check that the reasoning is right.

Stdlib only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

SLUG = "finding-triage"

# rule_id -> default exploitability score (1..10)
EXPLOITABILITY = {
    "hardcoded-credential": 9,
    "sql-string-concat": 8,
    "unsafe-deserial": 9,
    "public-iac": 7,
    "weak-crypto": 8,
    "missing-input-validation": 6,
    "permissive-cors": 4,
}

# Rules where attacker input has to travel to the flagged line.
FLOW_RULES = {"sql-string-concat", "unsafe-deserial", "missing-input-validation"}
PROTECTION_RESULTS = {"absent", "bypassable", "effective"}
STATUS_ORDER = {"confirmed": 0, "suspected": 1, "needs-evidence": 2}

IMPACT_MULTIPLIER = {
    "public": 0.4,
    "internal": 0.7,
    "confidential": 1.0,
    "regulated": 1.3,
}

DEFAULT_TARGET = {
    "target_path": "/tmp/simple-store-api",
    "top_n": 10,
    "data_sensitivity": "confidential",
}


def _load_findings(target_path: Path) -> tuple[bool, list[dict]]:
    vf = target_path / "VULN-FINDINGS.json"
    if not vf.is_file():
        return False, []
    try:
        payload = json.loads(vf.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return False, []
    return True, payload.get("findings", []) or []


def _load_prior_triage(target_path: Path) -> dict[tuple, dict]:
    """Status of each finding in an earlier TRIAGE.md, by rule and location."""
    tf = target_path / "TRIAGE.md"
    if not tf.is_file():
        return {}
    out: dict[tuple, dict] = {}
    for line in tf.read_text(encoding="utf-8").splitlines():
        cells = [c.strip().strip("`") for c in line.strip().strip("|").split("|")]
        if len(cells) >= 5 and re.fullmatch(r"VF-\d+", cells[1]) and cells[0].isdigit():
            out[(cells[3], cells[4])] = {"status": cells[2]}
        elif len(cells) >= 5 and re.fullmatch(r"VF-\d+", cells[0]):
            # Refuted row: id, rule, location, hash of the line, reason.
            out[(cells[1], cells[2])] = {"status": "refuted", "line_hash": cells[3], "reason": cells[4]}
    return out


def _line(target_path: Path, location: str) -> str | None:
    """Text of `path:line`, or None when it does not exist inside the target."""
    path, _, number = str(location).rpartition(":")
    if not path or not number.isdigit():
        return None
    root = target_path.resolve()
    file_path = (root / path).resolve()
    if root not in file_path.parents or not file_path.is_file():
        return None
    try:
        content = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return None
    return content[int(number) - 1] if 1 <= int(number) <= len(content) else None


def _hash(text: str) -> str:
    return hashlib.sha256(text.strip().encode("utf-8")).hexdigest()[:12]


def _location(f: dict) -> str:
    return f"{f.get('path', '')}:{f.get('line', '')}"


def _proof_gaps(rule: str, location: str, proof: dict, target_path: Path) -> list[str]:
    gaps = [f"{k} not stated" for k in ("attacker_access", "impact") if not str(proof.get(k) or "").strip()]
    protections = proof.get("protections")
    if not isinstance(protections, list) or not protections:
        gaps.append("no protections checked")
    elif any(not isinstance(p, dict) or not p.get("check") or p.get("result") not in PROTECTION_RESULTS for p in protections):
        gaps.append("a protection has no result")
    if rule in FLOW_RULES:
        flow = proof.get("data_flow") or []
        if len(flow) < 2 or flow[-1] != location:
            gaps.append("no path from the input to this line")
        gaps += [f"{step} does not exist" for step in flow if _line(target_path, step) is None]
    return gaps


def _verify(f: dict, target_path: Path, proof: dict | None) -> tuple[str, str]:
    """Return (verification_status, reason)."""
    location = _location(f)
    text = _line(target_path, location)
    if text is None:
        return "needs-evidence", "the file or line is not there"
    quote = str(f.get("evidence_quote") or "").strip()
    if not quote or quote not in text:
        return "needs-evidence", "the quoted code is not on this line any more"
    if not proof:
        return "suspected", "the code is there, but nobody has shown that it can be attacked"
    gaps = _proof_gaps(f.get("rule_id", ""), location, proof, target_path)
    if gaps:
        return "suspected", "; ".join(gaps)
    blocking = [p["check"] for p in proof["protections"] if p["result"] == "effective"]
    if blocking:
        return "refuted", f"blocked by {', '.join(blocking)}"
    return "confirmed", f"{proof['attacker_access']}: {proof['impact']}"


def _score(f: dict, sensitivity: str) -> float:
    exp = EXPLOITABILITY.get(f.get("rule_id", ""), 5)
    mult = IMPACT_MULTIPLIER.get(sensitivity, 1.0)
    return round(exp * mult, 1)


def _cell(text: str) -> str:
    return " ".join(str(text).replace("|", "/").split())


def _write_artifact(target_path: Path, ranked: list[dict], refuted: list[dict], carried: list[dict]) -> Path:
    artifact = target_path / "TRIAGE.md"
    lines = [
        f"# Triage: {target_path.name} as of "
        f"{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
        "",
        "## Hit list (ranked)",
        "",
        "| # | Finding ID | Verification | Rule | Path:Line | Exploit | Impact tier | Score | Next |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for i, f in enumerate(ranked, 1):
        lines.append(
            f"| {i} | `{f['id']}` | {f['verification_status']} | "
            f"{f['rule_id']} | {f['path']}:{f['line']} | "
            f"{EXPLOITABILITY.get(f['rule_id'], 5)} | "
            f"{f.get('sensitivity', 'internal')} | {f['score']:.1f} | "
            f"{'`patch-candidate`' if f['verification_status'] == 'confirmed' else 'prove it'} |"
        )
    unproven = [f for f in ranked if f["verification_status"] != "confirmed"]
    if unproven:
        lines += ["", "## Not proven yet", "", "| Finding ID | What is missing |", "|---|---|"]
        lines += [f"| `{f['id']}` | {_cell(f['reason'])} |" for f in unproven]
    if refuted:
        lines += ["", "## Refuted (false positives)", "", "| Finding ID | Rule | Path:Line | Line hash | Reason |", "|---|---|---|---|---|"]
        for f in refuted:
            lines.append(f"| `{f['id']}` | {f['rule_id']} | {_location(f)} | {f['line_hash']} | {_cell(f['reason'])} |")
    if carried:
        lines += [
            "", "## Carried over from prior triage", "",
            "| Finding ID | Prior status | Current status |",
            "|---|---|---|",
        ]
        for f in carried:
            lines.append(
                f"| `{f['id']}` | {f.get('prior_status','-')} | {f.get('verification_status','-')} |"
            )
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return artifact


def triage(target: dict) -> dict:
    target_path = Path(target["target_path"])
    sensitivity = target.get("data_sensitivity", "internal")
    top_n = int(target.get("top_n", 10))

    has_findings, raw = _load_findings(target_path)
    if not has_findings:
        return {
            "agent_slug": SLUG,
            "intent_type": "report",
            "action": "Refuse to triage — no VULN-FINDINGS.json found. Route to vuln-scan first.",
            "rationale": f"finding-triage requires {target_path}/VULN-FINDINGS.json as input.",
            "confidence": 0.95,
            "severity": "informational",
            "key_findings": [f"No VULN-FINDINGS.json found at {target_path}/"],
            "evidence_references": [],
            "next_agents": ["vuln-scan"],
            "human_approval_required": False,
            "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "affected_assets": [target_path.name],
        }

    prior = _load_prior_triage(target_path)
    ranked, refuted, carried = [], [], []
    proofs = {(p.get("rule_id"), p.get("location")): p for p in target.get("proofs") or [] if isinstance(p, dict)}
    for f in raw:
        key = (f.get("rule_id", ""), _location(f))
        verification, reason = _verify(f, target_path, proofs.get(key))
        f["line_hash"] = _hash(_line(target_path, key[1]) or "")
        if key in prior:
            before = prior[key]
            # A refutation stands while the line is unchanged and nobody offers new proof.
            if before["status"] == "refuted" and key not in proofs and before.get("line_hash") == f["line_hash"]:
                verification, reason = "refuted", before["reason"]
            carried.append({**f, "prior_status": before["status"], "verification_status": verification})
        f.update(verification_status=verification, reason=reason, sensitivity=sensitivity, score=_score(f, sensitivity))
        (refuted if verification == "refuted" else ranked).append(f)
    ranked.sort(key=lambda f: (STATUS_ORDER[f["verification_status"]], -f["score"]))
    left_out = max(0, len(ranked) - top_n)
    ranked = ranked[:top_n]

    artifact_path = _write_artifact(target_path, ranked, refuted, carried)

    confirmed = [f for f in ranked if f["verification_status"] == "confirmed"]
    unproven = [f for f in ranked if f["verification_status"] == "suspected"]
    stale = [f for f in ranked if f["verification_status"] == "needs-evidence"]
    next_agents = (["patch-candidate"] if confirmed else []) + (["appsec-code-review"] if unproven else [])
    if stale or not next_agents:
        next_agents.append("vuln-scan")
    severity = (
        "critical" if any(f["score"] >= 11 for f in ranked)
        else "high" if any(f["score"] >= 7 for f in ranked)
        else "medium" if ranked
        else "informational"
    )
    key_findings = [
        f"rank #{i+1}: {f['id']} {f['rule_id']} at {f['path']}:{f['line']} — "
        f"{f['verification_status'].upper()}, score {f['score']:.1f} ({f['reason']})"
        for i, f in enumerate(ranked[:5])
    ]
    for f in refuted[:2]:
        key_findings.append(
            f"{f['id']} refuted: {f['reason']}"
        )
    if left_out:
        key_findings.append(f"{left_out} further finding(s) are outside the top {top_n} and not listed")
    if not key_findings:
        # Empty triage — still must satisfy the contract's min-1 key_findings rule.
        key_findings.append(
            "No findings in VULN-FINDINGS.json — clean triage against the current rule catalog"
        )

    evidence_refs = [
        {
            "source": "scanner",
            "ref": _location(f),
            "quote": (f.get("evidence_quote", "") or "")[:140],
        }
        for f in ranked[:5]
    ]
    evidence_refs.append({"source": f"local://appsec-devsecops/{SLUG}/SKILL.md", "ref": "proof requirements"})

    return {
        "agent_slug": SLUG,
        "intent_type": "analyze" if ranked else "report",
        "action": (
            f"Hand off {len(confirmed)} confirmed finding(s) to patch-candidate; "
            f"{len(refuted)} refuted carried in TRIAGE.md."
            if confirmed
            else f"Prove or refute {len(unproven)} suspected finding(s) before anyone patches them; start with {unproven[0]['id']}."
            if unproven
            else "Nothing to hand off: no finding matches the current code. Run vuln-scan again."
        ),
        "rationale": (
            f"Read {len(raw)} finding(s) from VULN-FINDINGS.json. "
            f"Confirmed: {sum(1 for f in ranked if f['verification_status']=='confirmed')}. "
            f"Suspected, not proven: {len(unproven)}. No longer matching the code: {len(stale)}. "
            f"Refuted: {len(refuted)}. "
            f"Scoring against {sensitivity}-tier impact (×{IMPACT_MULTIPLIER.get(sensitivity, 1.0)})."
        ),
        # Severity ranks what the findings would mean if real; confidence says how far that is proven.
        "confidence": round(0.45 + 0.4 * len(confirmed) / len(ranked), 2) if ranked else 0.7,
        "severity": severity,
        "key_findings": key_findings,
        "evidence_references": evidence_refs,
        "next_agents": next_agents,
        "human_approval_required": False,
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "mitre_ttps": ["T1552.001", "T1190"],
        "affected_assets": [target_path.name],
        "artifact_path": str(artifact_path),
    }


def _render_human(payload: dict) -> str:
    lines = [
        "BOTTOM LINE: " + payload["action"],
        f"SEVERITY: {payload['severity'].upper()}  CONFIDENCE: {payload['confidence']:.2f}",
        f"ARTIFACT: {payload.get('artifact_path','-')}",
        "HIT LIST:",
    ]
    lines += [f"  - {f}" for f in payload["key_findings"]]
    lines.append("NEXT: " + " -> ".join(payload["next_agents"]))
    return "\n".join(lines)


def _no_input() -> dict:
    """Nothing was supplied: say so, and never report on invented data."""
    return {
        "agent_slug": SLUG,
        "intent_type": "analyze",
        "action": "Supply a target descriptor with --input; nothing was provided.",
        "rationale": "No input was supplied, so nothing was analysed. This is not a clean result.",
        "confidence": 0.3,
        "severity": "informational",
        "key_findings": ["No input supplied"],
        "evidence_references": [
            {"source": "local://appsec-devsecops/finding-triage/SKILL.md", "ref": "decision tables (not applied)"}
        ],
        "next_agents": [],
        "human_approval_required": False,
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--input", help="Path to a target descriptor JSON.")
    parser.add_argument("--output", choices=("json", "human"), default="json")
    parser.add_argument("--demo", action="store_true", help="Run on built-in fictional data.")
    args = parser.parse_args()
    if args.input:
        try:
            target = json.loads(Path(args.input).read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    elif args.demo:
        target = DEFAULT_TARGET
    else:
        target = None
    payload = _no_input() if target is None else triage(target)
    if args.output == "json":
        print(json.dumps(payload, indent=2))
    else:
        print(_render_human(payload))
    return 0


if __name__ == "__main__":
    sys.exit(main())
