#!/usr/bin/env python3
"""
bb_scope_enforcer.py — Bug Bounty Scope Enforcement Utility

Called FIRST by every bb-* pre_analysis.py before any tool execution.
Reads a scope YAML (or JSON) file, validates the target against in_scope /
out_of_scope rules, checks CIDR ranges, wildcard domains, and returns a
ScopeResult indicating whether passive and/or active tools are authorized.

Fails closed: a missing or unreadable scope file, or one without in_scope rules,
authorizes nothing. In-scope rules are exact ("example.com" is that host only,
"*.example.com" its subdomains); out-of-scope rules also cover subdomains. A rule
with a path covers that path and everything below it.

Usage (command line):
    python3 shared/scripts/bb_scope_enforcer.py --target app.example.com --scope-file scope.json
    cat targets.txt | python3 shared/scripts/bb_scope_enforcer.py --scope-file scope.json --batch

Usage (from other pre_analysis scripts):
    from bb_scope_enforcer import enforce_scope, can_run_active_tools, ScopeViolation

    scope = enforce_scope(fact)          # raises ScopeViolation or exits on out_of_scope
    if not can_run_active_tools(scope):
        # print passive-only result and exit
        sys.exit(0)

stdin:  SecurityFact JSON when neither --target nor --batch is given
stdout: JSON verdict (one per line with --batch)
exit:   0 = every target in scope, 1 = at least one is not
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import posixpath
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import unquote, urlsplit

from scope_match import host_of


# ── ScopeResult dataclass ─────────────────────────────────────────────────────

@dataclass
class ScopeResult:
    in_scope: bool
    target: str
    program: str
    platform: str                         # hackerone | bugcrowd | intigriti | private
    tool_authorization_tier: str          # passive | active | exploit
    matched_rule: Optional[str]           # which in_scope rule matched
    violations: List[str] = field(default_factory=list)
    restrictions: List[str] = field(default_factory=list)
    safe_harbor: bool = True
    vdp_only: bool = False


class ScopeViolation(Exception):
    """Raised when target explicitly matches an out_of_scope rule."""
    def __init__(self, target: str, rule: str):
        self.target = target
        self.rule = rule
        super().__init__(f"Target '{target}' is explicitly out of scope: '{rule}'")


# ── Scope file loading ────────────────────────────────────────────────────────

def _load_scope_file(scope_file: str) -> Dict[str, Any]:
    """
    Load a scope YAML or JSON file.
    Gracefully falls back to JSON if pyyaml is not installed.
    """
    path = Path(scope_file)

    # Try relative to cwd (repo root) if not absolute
    if not path.is_absolute():
        cwd_path = Path.cwd() / path
        if cwd_path.exists():
            path = cwd_path

    if not path.exists():
        # No rules: enforce_scope() then refuses every target
        return {
            "program": "unknown",
            "platform": "private",
            "safe_harbor": False,
            "vdp_only": False,
            "in_scope": [],
            "out_of_scope": [],
            "restrictions": [],
            "tool_tiers": {},
        }

    content = path.read_text(encoding="utf-8")

    # JSON first (stdlib), then YAML when pyyaml is installed
    data: Any = None
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        try:
            import yaml  # type: ignore
            data = yaml.safe_load(content)
        except ImportError:
            print("bb_scope_enforcer: a YAML scope file needs pyyaml; use JSON instead. "
                  "Refusing every target.", file=sys.stderr)
        except yaml.YAMLError:
            print("bb_scope_enforcer: the scope file is not valid JSON or YAML. "
                  "Refusing every target.", file=sys.stderr)
    return data if isinstance(data, dict) else {}


# ── Matching helpers ──────────────────────────────────────────────────────────

def _path_of(value: str) -> str:
    """URL path with escapes and dot segments resolved; "/" when there is none."""
    try:
        path = urlsplit(value if "://" in value else f"//{value}").path
    except ValueError:
        return "/"
    return posixpath.normpath("/" + unquote(path).lstrip("/"))


def _matches(rule: str, target: str, cover_subdomains: bool) -> bool:
    rule, host = str(rule).strip(), host_of(target)
    if not rule or not host:
        return False
    try:
        return ipaddress.ip_address(host) in ipaddress.ip_network(rule, strict=False)
    except ValueError:
        pass  # not an address against an address range: compare as names
    allowed = host_of(rule)
    base = allowed[2:] if allowed.startswith("*.") else allowed
    if not base:
        return False
    if allowed.startswith("*."):
        host_ok = host.endswith("." + base)  # the bare domain itself is not a match
    else:
        host_ok = host == base or (cover_subdomains and host.endswith("." + base))
    rule_path = _path_of(rule)
    return host_ok and (rule_path == "/" or (_path_of(target) + "/").startswith(rule_path + "/"))


def _matches_any(rules: Optional[List[str]], target: str, cover_subdomains: bool = False) -> Optional[str]:
    """First rule that covers target (exact host, wildcard, CIDR or path), or None."""
    return next((r for r in rules or [] if _matches(r, target, cover_subdomains)), None)


# ── Tier comparison ───────────────────────────────────────────────────────────

_TIER_ORDER = {"passive": 0, "active": 1, "exploit": 2}


def _tier_gte(requested: str, minimum: str) -> bool:
    """Return True if requested tier is >= minimum tier."""
    return _TIER_ORDER.get(requested.lower(), 0) >= _TIER_ORDER.get(minimum.lower(), 0)


# ── Public API ────────────────────────────────────────────────────────────────

def enforce_scope(fact: Dict[str, Any]) -> ScopeResult:
    """
    Primary entry point.  Call at the top of every bb-* pre_analysis.py.

    Reads fact.raw_payload for:
        target                  — hostname, IP, or URL to test
        scope_file              — path to scope YAML/JSON
        tool_authorization_tier — passive | active | exploit (default: passive)
        program                 — program name (optional)
        platform                — hackerone | bugcrowd | intigriti | private

    Raises:
        ScopeViolation — if target explicitly matches out_of_scope list.
                         Caller should print an error JSON and sys.exit(0).

    Returns:
        ScopeResult — caller checks .in_scope and can_run_active_tools()
    """
    payload = fact.get("raw_payload", {}) if isinstance(fact, dict) else {}
    if not isinstance(payload, dict):
        payload = {}

    target = str(payload.get("target", ""))
    scope_file = str(payload.get("scope_file", ""))
    tier = str(payload.get("tool_authorization_tier", "passive")).lower()
    program = str(payload.get("program", "unknown"))
    platform = str(payload.get("platform", "private"))

    scope_data = _load_scope_file(scope_file) if scope_file else {}

    in_scope_rules: List[str] = scope_data.get("in_scope", [])
    out_of_scope_rules: List[str] = scope_data.get("out_of_scope", [])
    restrictions: List[str] = scope_data.get("restrictions", [])
    safe_harbor: bool = bool(scope_data.get("safe_harbor", True))
    vdp_only: bool = bool(scope_data.get("vdp_only", False))

    # 1. Check explicit out_of_scope first (hard block)
    oos_match = _matches_any(out_of_scope_rules, target, cover_subdomains=True)
    if oos_match:
        raise ScopeViolation(target, oos_match)

    # 2. Check in_scope. No rules means nothing is authorized.
    matched_rule = _matches_any(in_scope_rules, target)

    return ScopeResult(
        in_scope=matched_rule is not None,
        target=target,
        program=scope_data.get("program", program),
        platform=scope_data.get("platform", platform),
        tool_authorization_tier=tier,
        matched_rule=matched_rule,
        violations=[],
        restrictions=restrictions,
        safe_harbor=safe_harbor,
        vdp_only=vdp_only,
    )


def can_run_active_tools(scope_result: ScopeResult) -> bool:
    """Return True if the authorization tier permits active tool execution."""
    return _tier_gte(scope_result.tool_authorization_tier, "active")


def can_run_exploit_tools(scope_result: ScopeResult) -> bool:
    """Return True if the authorization tier permits exploit-class tools."""
    return _tier_gte(scope_result.tool_authorization_tier, "exploit")


def out_of_scope_result(target: str, rule: str, agent: str) -> Dict[str, Any]:
    """Return a standard out-of-scope JSON result dict."""
    return {
        "scope_status": "out_of_scope",
        "target": target,
        "blocked_by_rule": rule,
        "agent": agent,
        "findings": [],
        "message": f"Target '{target}' is explicitly excluded from scope. No tools executed.",
    }


def not_in_scope_result(target: str, agent: str) -> Dict[str, Any]:
    """Return a standard not-in-scope (soft miss) JSON result dict."""
    return {
        "scope_status": "not_in_scope",
        "target": target,
        "agent": agent,
        "findings": [],
        "message": (
            f"Target '{target}' is not covered by any in_scope rule, so no tools may run. "
            "Check that the scope file exists and that the program authorizes this target."
        ),
    }


def passive_only_result(target: str, agent: str, passive_findings: Any = None) -> Dict[str, Any]:
    """Return a standard passive-only result (active tools not authorized)."""
    return {
        "scope_status": "in_scope_passive_only",
        "target": target,
        "agent": agent,
        "tool_authorization_tier": "passive",
        "findings": passive_findings or [],
        "message": (
            f"Target '{target}' is in scope but tool_authorization_tier is 'passive'. "
            "Active tools (nuclei, nmap, ffuf, dalfox) were NOT executed. "
            "Set tool_authorization_tier: active in the SecurityFact to enable them."
        ),
    }


# ── Command line ──────────────────────────────────────────────────────────────

def _verdict(fact: Dict[str, Any]) -> Dict[str, Any]:
    try:
        scope = enforce_scope(fact)
    except ScopeViolation as e:
        return out_of_scope_result(e.target, e.rule, "bb_scope_enforcer")
    if not scope.in_scope:
        return not_in_scope_result(scope.target, "bb_scope_enforcer")
    return {
        "scope_status": "in_scope",
        "target": scope.target,
        "program": scope.program,
        "platform": scope.platform,
        "tool_authorization_tier": scope.tool_authorization_tier,
        "matched_rule": scope.matched_rule,
        "can_run_active_tools": can_run_active_tools(scope),
        "can_run_exploit_tools": can_run_exploit_tools(scope),
        "safe_harbor": scope.safe_harbor,
        "vdp_only": scope.vdp_only,
        "restrictions": scope.restrictions,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Check targets against a program scope file.")
    ap.add_argument("--target", help="host, IP address or URL")
    ap.add_argument("--scope-file", default="", help="JSON (or YAML) with in_scope and out_of_scope lists")
    ap.add_argument("--tier", choices=list(_TIER_ORDER), default="passive", help="authorized tool tier")
    ap.add_argument("--batch", action="store_true", help="read one target per line from stdin")
    args = ap.parse_args()

    if args.target or args.batch:
        targets = [t.strip() for t in sys.stdin if t.strip()] if args.batch else [args.target]
        facts = [{"raw_payload": {"target": t, "scope_file": args.scope_file,
                                  "tool_authorization_tier": args.tier}} for t in targets]
    else:
        try:
            facts = [json.loads(sys.stdin.read() or "{}")]
        except json.JSONDecodeError:
            facts = [{}]

    verdicts = [_verdict(f) for f in facts]
    for v in verdicts:
        print(json.dumps(v, indent=None if args.batch else 2))
    return 0 if verdicts and all(v["scope_status"] == "in_scope" for v in verdicts) else 1


if __name__ == "__main__":
    raise SystemExit(main())
