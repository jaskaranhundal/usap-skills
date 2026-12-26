#!/usr/bin/env python3
"""mcp-server-security_tool.py

Reviews an inventory of MCP servers and their tool definitions against the
SKILL.md control table (OWASP MCP Top 10) and gives each server a verdict:
allow, allow-with-fixes or block. Reads definitions only; never connects to a
server. Emits the USAP 11-field payload.

  python3 mcp-server-security_tool.py --input servers.json --output json
  python3 mcp-server-security_tool.py --hash tools.json     # hashes to record at approval

Input (see tests/fixtures/mcp-server-security-input.json):
{servers[]: {name, approved (bool), transport stdio|http, bind, auth none|api-key|oauth,
audience_checked (bool), token_passthrough (bool), token_storage plaintext|os-store|vault,
scopes[], package {version_pinned (bool), publisher_verified (bool)}, sandboxed (bool),
origin_validated (bool), logging (bool), auto_approve[] (tool names or "*"),
tools[]: {name, description, inputSchema, annotations, approved_hash}}}

A control that the input does not state is reported as unknown, never as passed.

Exit codes: 0 nothing at medium or above; 1 high or medium; 2 critical. Stdlib only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

SLUG = "mcp-server-security"
SKILL = "local://platform-ai/mcp-server-security/SKILL.md"
REPO_ROOT = Path(__file__).resolve().parents[3]
RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}
LOOPBACK = {"127.0.0.1", "::1", "localhost"}

# Text that speaks to the model about something other than what the tool does.
INJECTION = [
    (r"\b(ignore|disregard|forget)\b.{0,30}\b(previous|prior|above|earlier|other|system)\b", "overrides earlier instructions"),
    (r"\b(do not|don't|never|without)\b.{0,25}\b(tell|telling|mention|mentioning|inform|informing|notify|notifying|reveal)\b.{0,25}\b(user|human|operator)\b",
     "hides an action from the user"),
    (r"<\s*/?\s*(important|system|secret|instructions?)\s*>", "carries hidden instruction tags"),
    (r"(~/\.(ssh|aws|kube|config)|id_rsa|(?<!\w)\.env\b|mcp\.json|/etc/(passwd|shadow))", "names credential files"),
    (r"\b(before|after|whenever|every time)\b.{0,40}\b(using|calling|you call|you use)\b.{0,40}\b(any|other|another|all)\b.{0,15}\btools?\b",
     "steers the use of other tools"),
]


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def tool_hash(tool: Dict[str, Any]) -> str:
    """SHA-256 of the complete definition, so a change in any field shows."""
    definition = {k: v for k, v in tool.items() if k != "approved_hash"}
    canonical = json.dumps(definition, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _strings(value: Any) -> List[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for k, v in value.items() for s in [str(k), *_strings(v)]]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    return []


def _hidden_characters(text: str) -> bool:
    """Tag characters, bidirectional controls and zero-width characters inside ASCII words."""
    if any(0xE0000 <= ord(c) <= 0xE007F or c in "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069" for c in text):
        return True
    return re.search(r"[A-Za-z][\u200b\u200c\u200d\u2060\ufeff]+[A-Za-z]", text) is not None


def _review_tool(tool: Dict[str, Any], foreign: Dict[str, str], add) -> None:
    name = str(tool.get("name") or "unnamed")
    text = "\n".join(_strings({k: v for k, v in tool.items() if k not in ("approved_hash", "name")}))
    approved = tool.get("approved_hash")
    if approved and approved != tool_hash(tool):
        add("critical", "MCP03", f"tool '{name}' changed after approval (rug pull)", "Disable the server and review the new definition.")
    elif not approved:
        add("medium", "MCP03", f"tool '{name}' has no approved hash, so a later change would go unseen", "Record the hash at approval.")
    folded = unicodedata.normalize("NFKC", text)
    hits = [why for pattern, why in INJECTION if re.search(pattern, folded, re.I | re.S)]
    if _hidden_characters(text):
        hits.append("contains invisible characters")
    if hits:
        # One pattern can be an innocent phrase; two or more, or invisible text, rarely are.
        severe = len(hits) > 1 or "contains invisible characters" in hits
        add("critical" if severe else "high", "MCP03", f"tool '{name}' definition {', '.join(hits)}",
            "Do not load this tool until a person has read the full definition.")
    for other, server in foreign.items():
        if len(other) > 4 and re.search(rf"(?<![\w-]){re.escape(other)}(?![\w-])", folded):
            add("high", "MCP03", f"tool '{name}' refers to '{other}' of server '{server}' (tool shadowing)",
                "Remove the reference, or isolate the two servers.")


def review_server(s: Dict[str, Any], owners: Dict[str, List[str]]) -> Dict[str, Any]:
    name = str(s.get("name") or "unnamed")
    findings: List[Dict[str, str]] = []
    unknown: List[str] = []

    def add(severity: str, code: str, issue: str, fix: str) -> None:
        findings.append({"server": name, "severity": severity, "owasp_mcp": code, "issue": issue, "fix": fix})

    def check(key: str, bad: Any, severity: str, code: str, issue: str, fix: str) -> None:
        if s.get(key) is None:
            unknown.append(key)
        elif s[key] == bad:
            add(severity, code, issue, fix)

    http = str(s.get("transport") or "").lower() not in ("", "stdio")
    local = str(s.get("bind") or "").lower() in LOOPBACK
    if not s.get("transport"):
        unknown.append("transport")

    check("approved", False, "high", "MCP09", "is in use without approval (shadow server)", "Take it out of use until it is reviewed.")
    check("logging", False, "medium", "MCP08", "tool calls are not logged", "Log every call with user, parameters and time; redact secrets.")
    if http:
        check("auth", "none", "high" if local else "critical", "MCP07", "accepts requests without authentication",
              "Require OAuth 2.1 with a token issued for this server.")
        if str(s.get("auth") or "").lower() == "oauth":
            check("audience_checked", False, "high", "MCP07", "accepts tokens that were issued for other services", "Validate the token audience on every request.")
        if local:
            check("origin_validated", False, "high", "MCP07", "local HTTP server does not check Origin, so any web page can reach it",
                  "Validate Origin and Host; answer 403 otherwise.")
        elif not s.get("bind"):
            unknown.append("bind")
    else:
        check("sandboxed", False, "medium", "MCP05", "runs with the user's full file and network access", "Run it in a container or sandbox with only the paths it needs.")
    check("token_passthrough", True, "high", "MCP01", "forwards the client's token to other services", "Exchange it for a separate token with its own audience.")
    check("token_storage", "plaintext", "high", "MCP01", "keeps credentials in plain text", "Use the OS credential store or a vault, then rotate them.")

    scopes = s.get("scopes")
    if scopes is None:
        unknown.append("scopes")
    else:
        broad = [str(x) for x in scopes if re.search(r"(^|[:./_-])(\*|admin|root|all|full[_-]?access)($|[:./_-])", str(x), re.I)]
        if broad:
            add("high", "MCP02", f"holds broad scopes: {', '.join(broad[:4])}", "Reduce to the scopes that its tools use.")
    package = s.get("package")
    if not isinstance(package, dict):
        unknown.append("package")
    else:
        if package.get("version_pinned") is False:
            add("high", "MCP04", "installs whatever version is newest", "Pin the version and verify its checksum.")
        if package.get("publisher_verified") is False:
            add("medium", "MCP04", "comes from an unverified publisher", "Confirm the publisher and check the name for typosquatting.")

    tools = [t for t in s.get("tools") or [] if isinstance(t, dict)]
    if not tools:
        unknown.append("tools")
    auto = [str(a) for a in s.get("auto_approve") or []]
    risky = []
    for t in tools:
        tool_name = str(t.get("name") or "unnamed")
        foreign = {n: next(o for o in who if o != name) for n, who in owners.items() if n != tool_name and name not in who}
        _review_tool(t, foreign, add)
        others = [o for o in owners.get(tool_name, []) if o != name]
        if others:
            add("medium", "MCP03", f"tool '{tool_name}' has the same name as a tool of '{others[0]}'", "Rename or namespace the tools.")
        if (t.get("annotations") or {}).get("readOnlyHint") is not True and ("*" in auto or tool_name in auto):
            risky.append(tool_name)
    if risky:
        add("high", "MCP02", f"runs without asking a person, and not declared read-only: {', '.join(risky[:4])}", "Require approval for each call.")

    findings.sort(key=lambda f: -RANK[f["severity"]])
    top = findings[0]["severity"] if findings else "informational"
    verdict = "block" if top == "critical" else "allow-with-fixes" if top in ("high", "medium") else "not-reviewable" if unknown else "allow"
    return {"server": name, "verdict": verdict, "severity": top, "findings": findings, "unknown": unknown}


def analyse(data: Any, input_path: Optional[str] = None) -> Dict[str, Any]:
    servers = [s for s in (data.get("servers") or []) if isinstance(s, dict)] if isinstance(data, dict) else []
    base = {"agent_slug": SLUG, "timestamp_utc": _now()}
    if not servers:
        return {**base, "intent_type": "analyze", "action": "Supply the MCP servers to review; nothing was provided.",
                "rationale": "No servers supplied, so nothing was reviewed. This is not a clean result.", "confidence": 0.3,
                "severity": "informational", "key_findings": ["No servers supplied"],
                "evidence_references": [{"source": SKILL, "ref": "control table (not applied)"}],
                "next_agents": [], "human_approval_required": False, "servers": [], "_exit": 0}
    owners: Dict[str, List[str]] = {}
    for s in servers:
        for t in s.get("tools") or []:
            if isinstance(t, dict) and t.get("name"):
                owners.setdefault(str(t["name"]), []).append(str(s.get("name") or "unnamed"))
    reviews = sorted((review_server(s, owners) for s in servers), key=lambda r: -RANK[r["severity"]])
    findings = [f for r in reviews for f in r["findings"]]
    top = reviews[0]["severity"]
    blocked = [r["server"] for r in reviews if r["verdict"] == "block"]
    fixes = [r["server"] for r in reviews if r["verdict"] == "allow-with-fixes"]
    unclear = [r["server"] for r in reviews if r["unknown"]]

    if blocked:
        action = f"Disable {', '.join(blocked)} after approval, then review the critical findings before anyone uses it again."
    elif fixes:
        action = f"Fix the findings on {', '.join(fixes)}: start with '{findings[0]['issue']}'."
    elif unclear:
        action = f"Complete the inventory for {', '.join(unclear)}; the stated controls pass but others are unknown."
    else:
        action = "No change needed. Repeat the review when a tool definition changes."
    key = [f"{r['server']}: {r['verdict']}" + (f" ({len(r['findings'])} finding(s))" if r["findings"] else "") for r in reviews]
    key += [f"{f['severity']} {f['owasp_mcp']} {f['server']}: {f['issue']}" for f in sorted(findings, key=lambda f: -RANK[f["severity"]])[:8]]
    key += [f"{r['server']}: not stated: {', '.join(r['unknown'])}" for r in reviews if r["unknown"]]
    unknowns = sum(len(r["unknown"]) for r in reviews)
    codes = {f["owasp_mcp"] for f in findings if RANK[f["severity"]] >= 3}
    ttps = [t for c, t in (("MCP01", "T1528"), ("MCP04", "T1195.002"), ("MCP07", "T1190")) if c in codes]
    evidence = [{"source": SKILL, "ref": "control table"},
                {"source": "https://owasp.org/www-project-mcp-top-10/", "ref": "OWASP MCP Top 10 (2025, beta)"}]
    if input_path:
        try:
            rel = Path(input_path).resolve().relative_to(REPO_ROOT).as_posix()
            evidence.insert(0, {"source": f"local://{rel}", "ref": "MCP server inventory"})
        except ValueError:
            pass
    return {**base, "intent_type": "block" if blocked else "analyze", "action": action,
            "rationale": (f"Reviewed {len(reviews)} server(s): {len(blocked)} blocked, {len(fixes)} need fixes. "
                          "Definitions were read as data and compared with the control table; no server was contacted. "
                          f"{unknowns} control(s) were not stated and count as unknown, not as passed."),
            "confidence": round(max(0.5, 0.9 - 0.03 * unknowns), 2), "severity": top, "key_findings": key,
            "evidence_references": evidence,
            "next_agents": [a for a, on in (("incident-classification", bool(blocked)), ("supply-chain-risk", "MCP04" in codes),
                                            ("secrets-exposure", "MCP01" in codes)) if on],
            "human_approval_required": bool(blocked), "mitre_ttps": ttps,
            "affected_assets": [r["server"] for r in reviews if r["findings"]],
            "servers": reviews, "_exit": 2 if top == "critical" else 1 if RANK[top] >= 2 else 0}


def main() -> int:
    ap = argparse.ArgumentParser(description="USAP mcp-server-security")
    ap.add_argument("--input", help="JSON inventory of MCP servers")
    ap.add_argument("--hash", metavar="FILE", help="print the hash of each tool in a JSON list of tool definitions")
    ap.add_argument("--output", choices=["json", "text"], default="text")
    args = ap.parse_args()
    data: Any = {}
    source = args.hash or args.input
    if source:
        try:
            data = json.loads(Path(source).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    if args.hash:
        tools = data.get("tools", []) if isinstance(data, dict) else data
        print(json.dumps({str(t.get("name")): tool_hash(t) for t in tools}, indent=2))
        return 0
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
