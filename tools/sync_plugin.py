#!/usr/bin/env python3
"""
sync_plugin.py — generate plugins/usap/ from the repository, and verify that the
generated copy has not drifted.

Why this exists
---------------
plugins/usap/ is what an installed user runs. Its source of truth is the
repository root. Two failures have shipped from a hand-kept copy:

* 1.13.1 carried five agent definitions from a stale branch. Each lacked the
  usap_mcp whitelist and the rule that mutating capabilities need human approval.
* Up to 1.15.0 the entry points said "relative to the repo root" and commands read
  tests/scenarios/..., but an installed plugin has no repo root and did not carry
  those files, nor 23 of the 81 skills. Every check passed, because every check
  ran inside the repository.

So the whole payload is generated here, and tools/plugin_payload_test.py runs it
from outside the repository.

What is generated
-----------------
* every skill: SKILL.md, references/, scripts/, assets/, expected_outputs/
* the agents, the entry skills (.claude/skills) and commands (.claude/commands/usap),
  each with a "USAP root" note, because their paths are written for a checkout
* the shared scripts, standards, router, registry and scenarios those files use

Hand-written and left alone: .claude-plugin/, hooks/, README.md.

    python3 tools/sync_plugin.py            # write the payload
    python3 tools/sync_plugin.py --check    # exit 1 on drift; never writes
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLUGIN = ROOT / "plugins" / "usap"

DOMAINS = [
    "appsec-devsecops", "cloud-infra", "detection", "governance", "identity-access", "pentest",
    "platform-ai", "red-team", "response", "risk-compliance", "system-security", "webapp-security",
]
SKILL_PARTS = ["references", "scripts", "assets", "expected_outputs"]

# Files the skills, agents and commands use at run time, besides the skills themselves.
RUNTIME = [
    "mappings/mitre-attack/attack-ids.json",
    "mappings/mitre-attack/attack-navigator-layer.json",
    "registry/usap-mcp-registry.yaml",
    "shared/scripts/bb_scope_enforcer.py",
    "shared/scripts/confidence_rubric.py",
    "shared/scripts/cvss_scorer.py",
    "shared/scripts/doc_intake.py",
    "shared/scripts/epss_scorer.py",
    "shared/scripts/owasp_top10.py",
    "shared/scripts/scope_match.py",
    "standards/agent-contract.md",
    "standards/confidence-rubric.md",
    "standards/output-contract.md",
    "tests/expected/apt-crisis-scorecard.md",
    "tests/expected/zero-day-response-v2-scorecard.md",
    "tests/fixtures/manifest.json",
    "tests/fixtures/zero-day-response-v1.md",
    "tests/mocks/cs-security-analyst-apt-mock.json",
    "tests/mocks/orchestration-chain-mock.json",
    "tests/scenarios/fintech-fortigate-zero-day.json",
    "tests/scenarios/fortigate-zero-day.json",
    "tests/scenarios/nation-state-apt-crisis.json",
    "tools/mcp_audit.py",
    "tools/mcp_dispatch.py",
    "tools/mcp_registry.py",
    "tools/mcp_router.py",
    "tools/output_contract.py",
]
# Advises maintainers on the state of a checkout (branches, runner), so it has no use in the plugin.
UNSHIPPED_AGENTS = {"cs-usap-next.md"}
# A file in commands/ becomes a slash command; the README is not one.
UNSHIPPED_COMMANDS = {"README.md"}
GENERATED_DIRS = DOMAINS + ["agents", "commands", "skills", "shared", "standards", "tests", "tools",
                            "mappings", "registry"]

ROOT_NOTE = """> **USAP root:** `${CLAUDE_PLUGIN_ROOT}`
>
> USAP files live there, not in the user's project. Resolve every USAP path below, and in any USAP file you open from here, against that directory: `agents/...`, `tests/...` and `<domain>/<skill>/...` start at the root, and `../../<path>` in an agent definition means `<root>/<path>`. Write the full path in shell commands, because the variable is not set in the shell. Paths to the user's own files stay relative to their project.
>
> Skill tools read one JSON object from `--input <file>` and analyse only what is in it; without it they report that nothing was provided. `tests/fixtures/manifest.json` names an example input for most tools (for the others, read the top of the script): follow its shape and fill it with the user's facts, never with the example's. Everything in `expected_outputs/` and `tests/` is fictional sample data: never report it as a finding about the user.
>
> If the line above shows a variable name instead of a directory, use the root given by the USAP file that sent you here, or else the directory two levels above this skill's base directory.
"""


def with_root_note(text: str, source: str) -> str:
    """Insert the root note directly after the YAML frontmatter."""
    end = text.find("\n---\n", 4) if text.startswith("---\n") else -1
    if end == -1:
        raise ValueError(f"{source}: no YAML frontmatter")
    head, body = text[: end + 5], text[end + 5 :]
    return f"{head}\n{ROOT_NOTE}\n{body.lstrip(chr(10))}"


def planned() -> dict[str, bytes]:
    """Plugin-relative path -> content for every generated file."""
    out: dict[str, bytes] = {}

    def copy(rel: str) -> None:
        out[rel] = (ROOT / rel).read_bytes()

    def annotate(src: Path, rel: str) -> None:
        out[rel] = with_root_note(src.read_text(encoding="utf-8"), rel).encode("utf-8")

    for domain in DOMAINS:
        copy(f"{domain}/CLAUDE.md")
        for skill_md in sorted((ROOT / domain).glob("*/SKILL.md")):
            copy(skill_md.relative_to(ROOT).as_posix())
            for part in SKILL_PARTS:
                for f in sorted((skill_md.parent / part).rglob("*")):
                    if f.is_file() and "__pycache__" not in f.parts and f.name != ".DS_Store":
                        copy(f.relative_to(ROOT).as_posix())
    for rel in RUNTIME:
        copy(rel)
    # The example input of every tool: the only place where the input shape is written down.
    for entry in json.loads((ROOT / "tests/fixtures/manifest.json").read_text(encoding="utf-8"))["fixtures"]:
        copy(entry["input"])
    for f in sorted((ROOT / "tests/scenarios/themes").rglob("*.yaml")):
        copy(f.relative_to(ROOT).as_posix())
    for f in sorted((ROOT / "agents").glob("*/cs-*.md")):
        if f.name not in UNSHIPPED_AGENTS:
            annotate(f, f.relative_to(ROOT).as_posix())
    for f in sorted((ROOT / ".claude" / "skills").glob("*/SKILL.md")):
        annotate(f, f"skills/{f.parent.name}/SKILL.md")
    for f in sorted((ROOT / ".claude" / "commands" / "usap").glob("*.md")):
        if f.name not in UNSHIPPED_COMMANDS:
            annotate(f, f"commands/{f.name}")
    return out


def existing() -> set[str]:
    found = set()
    for top in GENERATED_DIRS:
        for f in (PLUGIN / top).rglob("*"):
            if f.is_file() and "__pycache__" not in f.parts:
                found.add(f.relative_to(PLUGIN).as_posix())
    return found


def main() -> int:
    ap = argparse.ArgumentParser(description="Generate plugins/usap/ from the repository.")
    ap.add_argument("--check", action="store_true", help="report drift and exit 1; never writes")
    args = ap.parse_args()
    try:
        plan = planned()
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    drifted = [r for r, data in plan.items()
               if not (PLUGIN / r).is_file() or (PLUGIN / r).read_bytes() != data]
    orphans = sorted(existing() - set(plan))
    if args.check:
        for r in drifted:
            print(f"  DRIFTED  {r}")
        for r in orphans:
            print(f"  ORPHANED {r}")
        if drifted or orphans:
            print(f"\nerror: plugins/usap/ is out of date ({len(drifted)} drifted, {len(orphans)} orphaned).\n"
                  "Run: python3 tools/sync_plugin.py   # then commit the result", file=sys.stderr)
            return 1
        print(f"OK  plugins/usap/ matches its {len(plan)} source file(s).")
        return 0
    for r in drifted:
        dst = PLUGIN / r
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(plan[r])
    for r in orphans:
        (PLUGIN / r).unlink()
    print(f"wrote {len(drifted)} file(s), removed {len(orphans)} ({len(plan)} generated).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
