#!/usr/bin/env python3
"""Fail when a skill, tool, fixture or agent cites a revoked or unknown ATT&CK technique.

ATT&CK revokes technique IDs between releases (v19 replaced T1562 "Impair
Defenses" with T1685 and moved it to a new tactic). A format check accepts a dead
ID, so this gate compares every ID with mappings/mitre-attack/attack-ids.json, an
index generated from MITRE's own STIX release.

  python3 tools/validate_attack_ids.py                 # gate, offline
  python3 tools/validate_attack_ids.py --refresh enterprise-attack-20.2.json

The STIX file comes from https://github.com/mitre-attack/attack-stix-data.
A line that must name an old ID on purpose carries the marker `attack-id-alias`.
Stdlib only. Exit 0 clean, 1 findings, 2 bad input.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INDEX = ROOT / "mappings" / "mitre-attack" / "attack-ids.json"
SCAN = ["agents", "domains", "tests/scenarios", "tests/fixtures", "tests/mocks",
        "appsec-devsecops", "cloud-infra", "detection", "governance", "identity-access",
        "pentest", "platform-ai", "red-team", "response", "risk-compliance",
        "system-security", "webapp-security"]
SUFFIXES = {".md", ".py", ".json", ".yaml", ".yml"}
MARKER = "attack-id-alias"
TID = re.compile(r"\bT1\d{3}(?:[./]\d{3})?\b")


def build_index(stix: dict) -> dict:
    objs = stix["objects"]
    by_id = {o["id"]: o for o in objs}

    def ext(o: dict):
        return next((r["external_id"] for r in o.get("external_references", [])
                     if r.get("source_name") == "mitre-attack" and "external_id" in r), None)

    replaced = {r["source_ref"]: r["target_ref"] for r in objs
                if r["type"] == "relationship" and r["relationship_type"] == "revoked-by"}
    active, retired = set(), {}
    for o in objs:
        tid = ext(o) if o["type"] == "attack-pattern" else None
        if not tid:
            continue
        if o.get("revoked"):
            new = by_id.get(replaced.get(o["id"]))
            retired[tid] = ext(new) if new else None
        elif o.get("x_mitre_deprecated"):
            retired[tid] = None
        else:
            active.add(tid)
    # MITRE sometimes reuses an ID after revoking the old object: the active one wins.
    retired = {k: v for k, v in retired.items() if k not in active}
    version = next((o["x_mitre_version"] for o in objs if o["type"] == "x-mitre-collection"), "unknown")
    return {"source": "https://github.com/mitre-attack/attack-stix-data", "domain": "enterprise-attack",
            "attack_version": version, "active": sorted(active), "retired": dict(sorted(retired.items()))}


def findings(index: dict) -> list:
    active, retired, out = set(index["active"]), index["retired"], []
    for top in SCAN:
        for f in sorted((ROOT / top).rglob("*")):
            if not f.is_file() or f.suffix not in SUFFIXES or "__pycache__" in f.parts:
                continue
            for n, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
                if MARKER in line:
                    continue
                for raw in TID.findall(line):
                    tid = raw.replace("/", ".")
                    if tid in active:
                        continue
                    where = f"{f.relative_to(ROOT)}:{n}"
                    if tid in retired:
                        out.append(f"{where}: {tid} is retired; use {retired[tid] or 'no replacement given'}")
                    else:
                        out.append(f"{where}: {tid} does not exist in Enterprise ATT&CK")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--refresh", metavar="STIX_JSON", help="rebuild the index from a STIX release file")
    args = ap.parse_args()
    if args.refresh:
        try:
            index = build_index(json.loads(Path(args.refresh).read_text(encoding="utf-8")))
        except (OSError, ValueError, KeyError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        INDEX.write_text(json.dumps(index, separators=(",", ":")) + "\n", encoding="utf-8")
        print(f"wrote {INDEX.relative_to(ROOT)} (ATT&CK {index['attack_version']}, {len(index['active'])} active)")
        return 0
    index = json.loads(INDEX.read_text(encoding="utf-8"))
    bad = findings(index)
    for b in bad:
        print(f"  FAIL {b}")
    if bad:
        print(f"{len(bad)} retired or unknown ATT&CK ID(s) (index: v{index['attack_version']})", file=sys.stderr)
        return 1
    print(f"OK  every cited technique is active in Enterprise ATT&CK v{index['attack_version']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
