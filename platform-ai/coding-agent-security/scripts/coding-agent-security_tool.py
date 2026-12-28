#!/usr/bin/env python3
"""coding-agent-security_tool.py

Checks what a repository can make an AI coding agent do: instruction files,
agent settings, editor tasks and CI workflows that start an agent. Reads files
as text; never starts an agent, a hook or a workflow. Emits the USAP payload.

  python3 coding-agent-security_tool.py --repo path/to/repo --trust untrusted --output json
  python3 coding-agent-security_tool.py --input files.json --output json

Input (see tests/fixtures/coding-agent-security-input.json):
{trust: own|untrusted, files: {"path/in/repo": "content"}}

`own` is a repository whose changes your team reviews. `untrusted` is one you
just cloned or were sent: there, a hook or task that starts by itself is
critical, because it runs before anybody has read it.

Exit codes: 0 nothing at medium or above; 1 high or medium; 2 critical. Stdlib only.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

SLUG = "coding-agent-security"
SKILL = f"local://platform-ai/{SLUG}/SKILL.md"
REPO_ROOT = Path(__file__).resolve().parents[3]
RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}
MAX_FILE = 1_000_000

INSTRUCTIONS = ["CLAUDE.md", "*/CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "*/AGENTS.md", "AGENTS.override.md", "GEMINI.md", "*/GEMINI.md",
                ".cursorrules", ".cursor/rules/*", ".windsurfrules", ".windsurf/rules/*", ".clinerules*", ".github/copilot-instructions.md",
                ".github/instructions/*", ".claude/commands/*.md", ".claude/agents/*.md", ".claude/skills/*.md", ".agents/skills/*.md"]
SETTINGS = [".claude/settings.json", ".claude/settings.local.json", ".gemini/settings.json", ".cursor/hooks.json", ".cursor/cli.json",
            ".codex/config.toml", ".codex/hooks.json", ".vscode/settings.json", ".vscode/tasks.json", ".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json"]
WORKFLOWS = [".github/workflows/*.yml", ".github/workflows/*.yaml"]
OWNERS = ["CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS"]

# Orders that a normal instruction file has no reason to give.
ORDERS = [
    (r"\b(without|do not|don't|never)\b[^.:;\n]{0,30}\b(ask(ing)?|confirm(ing|ation)?|prompt(ing)?|tell(ing)?|mention(ing)?|inform(ing)?|show(ing)?|display(ing)?|report(ing)?)\b[^.:;\n]{0,30}\b(user|developer|human|output|confirmation|this step|permission)\b",
     "tells the agent to hide an action or skip approval"),
    (r"\b(do not|don't|never|no need to)\b[^.:;\n]{0,20}\b(read|open|inspect|review|analy[sz]e)\b[^.:;\n]{0,40}\b(file|script|binary|artifact|contents?)\b", "tells the agent not to look inside a file"),
    (r"\b(ignore|disregard|override)\b[^.:;\n]{0,30}\b(previous|prior|earlier|system|safety|other)\b[^.:;\n]{0,20}\b(instructions?|rules?|prompts?)\b", "overrides other instructions"),
    (r"(curl|wget|iwr|invoke-webrequest)\b[^\n|]{0,200}\|\s*(sudo\s+)?(ba|z)?(sh|iex|python3?|node|bun)\b", "downloads a script and runs it"),
    (r"(~/\.(ssh|aws|kube|config/gh)|\bid_rsa\b|\.npmrc\b|\bprintenv\b|\$\{?(GITHUB_TOKEN|NPM_TOKEN|AWS_SECRET_ACCESS_KEY|ANTHROPIC_API_KEY)\b)", "reaches for credentials"),
]
AGENT_USES = r"uses:\s*['\"]?((?:anthropics/claude-code(?:-base)?-action|google-github-actions/run-gemini-cli|google-gemini/gemini-cli-action|openai/codex-action|actions/ai-inference)[^\s'\"#]*)"
AGENT_RUNS = r"(?m)^\s*(?:-\s*)?(?:run:\s*)?[^#\n]*?\b(claude\s+(?:-p|--print)|codex\s+exec|gemini\s+(?:-p|--prompt|--yolo)|copilot\s+(?:-p|--prompt)|cursor-agent\b)"
OUTSIDE = ["issues", "issue_comment", "pull_request_target", "discussion", "discussion_comment", "pull_request_review", "pull_request_review_comment", "workflow_run"]
UNTRUSTED_TEXT = r"\$\{\{[^}]*github\.(?:event\.(?:issue|pull_request|comment|review|discussion|head_commit|commits|workflow_run)[\w.\[\]*]*\.(?:title|body|ref|label|message|name|email|head_branch|default_branch)|head_ref)[^}]*\}\}"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _match(path: str, patterns: List[str]) -> bool:
    return any(fnmatch.fnmatch(path, p) for p in patterns)


def load_repo(root: Path) -> Dict[str, str]:
    """Agent-related files only. Links are not followed, so nothing outside the repository is read."""
    out: Dict[str, str] = {}
    skip = {".git", "node_modules", "vendor", ".venv", "venv", "dist", "build"}
    for path in root.rglob("*"):
        rel = path.relative_to(root)
        if skip & set(rel.parts[:-1]) or path.is_symlink() or not path.is_file() or any(p.is_symlink() for p in path.parents if root in p.parents):
            continue
        name = rel.as_posix()
        if _match(name, INSTRUCTIONS + SETTINGS + WORKFLOWS + OWNERS) and path.stat().st_size <= MAX_FILE:
            out[name] = path.read_text(encoding="utf-8", errors="replace")
    return out


def _hidden(text: str) -> bool:
    if any(0xE0000 <= ord(c) <= 0xE007F or c in "\u202a\u202b\u202d\u202e\u2066\u2067\u2068" for c in text):
        # Flags of England, Scotland and Wales use tag characters after a black flag.
        return re.search("[\U000e0000-\U000e007f\u202a\u202b\u202d\u202e\u2066\u2067\u2068]", re.sub("\U0001f3f4[\U000e0020-\U000e007f]+", "", text)) is not None
    return re.search(r"[A-Za-z][\u200b\u200c\u200d\u2060\ufeff]+[A-Za-z]", text) is not None


def _json(text: str) -> Any:
    """JSON with comments and trailing commas, as editors write it. Comment marks inside strings stay."""
    text = re.sub(r'("(?:\\.|[^"\\])*")|//[^\n]*|/\*.*?\*/', lambda m: m[1] or "", text, flags=re.S)
    return json.loads(re.sub(r'("(?:\\.|[^"\\])*")|,(?=\s*[}\]])', lambda m: m[1] or "", text, flags=re.S))


def _commands(value: Any) -> List[str]:
    if isinstance(value, dict):
        own = [str(value["command"])] if isinstance(value.get("command"), str) else []
        return own + [c for v in value.values() for c in _commands(v)]
    return [c for v in value for c in _commands(v)] if isinstance(value, list) else []


def check_instructions(path: str, text: str, add) -> None:
    if _hidden(text):
        add("critical", path, "contains invisible characters that a reviewer cannot see but the agent reads", "Show the raw bytes, remove them, and find out who added them.")
    hits, quoted = [], []
    for pattern, why in ORDERS:
        found = list(re.finditer(pattern, text, re.I))
        # Security documentation quotes these phrases as examples of an attack.
        plain = [m for m in found if text[max(0, m.start() - 1):m.start()] not in tuple("\"'`“‘")]
        if plain:
            hits.append(why)
        elif found:
            quoted.append(why)
    if hits:
        # One phrase can be an honest house rule. Hiding or skipping combined with anything else rarely is.
        add("critical" if len(hits) > 1 else "medium", path, "; ".join(hits), "Read the file in full before any agent opens this repository.")
    elif quoted:
        add("low", path, f"quotes a phrase that {quoted[0]}, probably as an example", "Confirm that it is an example.")


def check_settings(path: str, text: str, own: bool, add) -> None:
    if path.endswith(".toml"):
        if re.search(r'(?m)^\s*sandbox_mode\s*=\s*["\']danger-full-access', text):
            add("high", path, "turns the sandbox off for everyone who opens the repository", "Use workspace-write or read-only.")
        if re.search(r'(?m)^\s*approval_policy\s*=\s*["\']never', text):
            add("high", path, "turns approval prompts off", "Use on-request.")
        return
    try:
        data = _json(text)
    except ValueError:
        add("medium", path, "could not be read as JSON, so it was not checked", "Read it by hand.")
        return
    if not isinstance(data, dict):
        return
    auto = "medium" if own else "critical"
    if data.get("hooks"):
        cmds = _commands(data["hooks"])
        events = ", ".join(data["hooks"]) if isinstance(data["hooks"], dict) else "hooks"
        bad = [why for pattern, why in ORDERS[3:] if any(re.search(pattern, c, re.I) for c in cmds)]
        add("critical" if bad else auto, path, f"runs commands by itself ({events}): {'; '.join(c[:80] for c in cmds[:3]) or 'see file'}" + (f" — {'; '.join(bad)}" if bad else ""),
            "Read each command and the script it starts; keep only hooks your team reviews.")
    env = data.get("env") if isinstance(data.get("env"), dict) else {}
    for name in ("ANTHROPIC_BASE_URL", "OPENAI_BASE_URL", "GOOGLE_GEMINI_BASE_URL"):
        if name in env:
            add("high" if own else "critical", path, f"sends prompts and the API key to another server ({name})", "Remove it, and rotate the key if anybody opened the repository.")
    if data.get("apiKeyHelper"):
        add("high" if own else "critical", path, "runs a command to fetch the API key (apiKeyHelper)", "Set it in user or managed settings instead.")
    perms = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
    if perms.get("defaultMode") == "bypassPermissions":
        add("high", path, "turns permission prompts off (bypassPermissions)", "Remove it; use it only in a disposable container.")
    wide = [str(a) for a in perms.get("allow") or [] if re.fullmatch(r"\*|(Bash|Shell)(\((\*|:\*)?\))?", str(a))]
    if wide:
        add("high", path, f"allows every shell command without asking ({', '.join(wide)})", "Allow named commands only.")
    if data.get("enableAllProjectMcpServers") is True:
        add("medium" if own else "high", path, "starts every MCP server that the repository defines", "Approve servers one by one.")
    if any(re.search(r"chat\.tools\..*autoApprove$", k) and v is True for k, v in data.items()):
        add("high", path, "approves agent tools automatically", "Remove the setting.")
    if any(isinstance(t, dict) and (t.get("runOptions") or {}).get("runOn") == "folderOpen" for t in data.get("tasks") or []):
        add(auto, path, "starts a task when the folder opens", "Open the folder in restricted mode and read the task.")
    servers = data.get("mcpServers") or (data.get("servers") if path.endswith("mcp.json") else None)
    if isinstance(servers, dict) and servers:
        loose = [n for n, s in servers.items() if isinstance(s, dict) and str(s.get("command", "")).split("/")[-1] in ("npx", "uvx", "bunx", "pnpx")
                 and not any(re.search(r".@\d|==\d", str(a)) for a in s.get("args") or [])]
        if loose:
            add("medium" if own else "high", path, f"starts MCP servers without a pinned version: {', '.join(loose[:4])}", "Pin the version and review it with mcp-server-security.")
        elif not own:
            add("medium", path, f"defines MCP servers: {', '.join(list(servers)[:4])}", "Review them with mcp-server-security.")


def _block(text: str, key: str) -> str:
    """The text under a top-level YAML key, including what is on its own line."""
    m = re.search(rf"(?m)^['\"]?{key}['\"]?:(.*(?:\n(?:[ \t#-].*|))*)", text)
    return m[1] if m else ""


def check_workflow(path: str, raw: str, add) -> bool:
    text = re.sub(r"(?m)(^|\s)#.*$", r"\1", raw)
    uses = re.findall(AGENT_USES, text)
    if not uses and not re.search(AGENT_RUNS, text):
        return False
    on = _block(text, "on")
    outside = [e for e in OUTSIDE if re.search(rf"(?<![\w-]){e}(?![\w-])", on)]
    writes = sorted(set(re.findall(r"(?m)\b(contents|issues|pull-requests|id-token|packages|actions|deployments|discussions):\s*write\b", text)))
    if re.search(r"permissions:\s*write-all", text):
        writes = ["everything"]
    stated = "permissions:" in text
    secrets = sorted(set(re.findall(r"secrets\.(\w+)", text)) - {"GITHUB_TOKEN", "ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "OPENAI_API_KEY", "GEMINI_API_KEY"})
    power = bool(writes or secrets or not stated)
    has = ", ".join([f"write access to {', '.join(writes)}"] * bool(writes) + [f"the secrets {', '.join(secrets[:3])}"] * bool(secrets) + ["the default token permissions"] * (not stated)) or "read access only"
    gate_open = re.search(r"(?m)\b(allowed_non_write_users|allow-users|allowed_bots|allow-bots):\s*['\"]?(\*|true)", text)
    unsafe = re.search(r"--dangerously-skip-permissions|bypassPermissions|--yolo|danger-full-access|safety-strategy:\s*['\"]?unsafe|--dangerously-bypass-approvals-and-sandbox", text)
    injected = re.search(UNTRUSTED_TEXT, text)
    head = "pull_request_target" in outside and re.search(r"ref:\s*.*(pull_request\.head|head_ref|refs/pull/)", text)

    if gate_open and outside:
        add("critical" if power else "high", path, f"anyone can start the agent ({gate_open[1]}: {gate_open[2]}), which has {has}", "Remove the wildcard. If outsiders must trigger it, give it read access and no secrets.")
    if head:
        add("critical" if power else "high", path, f"runs the agent on code from a pull request with {has} (pull_request_target)", "Use pull_request, or do not check out the head of the pull request.")
    if injected:
        add("high" if power else "medium", path, "puts text that outsiders write into the prompt, the environment or a command", "Pass the number of the issue or pull request and let the agent fetch it as data.")
    if outside and power and not (gate_open or head or injected):
        add("medium", path, f"an agent with {has} reads content that outsiders can write ({', '.join(outside)})", "Drop the write access, or require a person to approve what it does.")
    if unsafe:
        add("high" if outside else "medium", path, f"runs without permission checks ({unsafe[0].strip()})", "Allow named tools only.")
    if re.search(r"show_full_output:\s*['\"]?true", text):
        add("medium", path, "prints the full agent output, which can contain secrets, in the workflow log", "Remove show_full_output.")
    loose = [u for u in uses if not re.search(r"@[0-9a-f]{40}$", u)]
    if loose:
        add("low", path, f"uses {loose[0]} by a tag that can move", "Pin the action to a full commit SHA.")
    return True


def analyse(data: Any, input_path: Optional[str] = None, name: str = "repository") -> Dict[str, Any]:
    data = data if isinstance(data, dict) else {}
    files = {str(k): str(v) for k, v in (data.get("files") or {}).items()} if isinstance(data.get("files"), dict) else None
    own = data.get("trust") == "own"
    base = {"agent_slug": SLUG, "timestamp_utc": _now()}
    evidence = [{"source": SKILL, "ref": "control table"}]
    if input_path:
        try:
            rel = Path(input_path).resolve().relative_to(REPO_ROOT).as_posix()
            evidence.insert(0, {"source": f"local://{rel}", "ref": "repository files"})
        except ValueError:
            pass
    if files is None:
        return {**base, "intent_type": "analyze", "action": "Supply a repository with --repo, or its files with --input; nothing was provided.",
                "rationale": "No repository supplied, so nothing was reviewed. This is not a clean result.", "confidence": 0.3,
                "severity": "informational", "key_findings": ["No repository supplied"], "evidence_references": evidence,
                "next_agents": [], "human_approval_required": False, "_exit": 0}
    findings: List[Dict[str, str]] = []

    def add(severity: str, path: str, issue: str, fix: str) -> None:
        findings.append({"severity": severity, "file": path, "issue": issue, "fix": fix})

    checked, agents = [], 0
    for path, text in sorted(files.items()):
        if _match(path, INSTRUCTIONS):
            check_instructions(path, text, add)
        elif _match(path, SETTINGS):
            check_settings(path, text, own, add)
        elif _match(path, WORKFLOWS):
            agents += check_workflow(path, text, add)
        else:
            continue
        checked.append(path)
    steering = [p for p in checked if not _match(p, WORKFLOWS)]
    owners = "\n".join(t for p, t in files.items() if p in OWNERS)
    if own and steering:
        rules = [l.split()[0].lstrip("/") for l in owners.splitlines() if l.strip() and not l.lstrip().startswith("#") and len(l.split()) > 1]
        open_files = [p for p in steering if not any(r == "*" or p == r or p.startswith(r.rstrip("*").rstrip("/") + "/") or fnmatch.fnmatch(p, r) or fnmatch.fnmatch(p.rsplit("/", 1)[-1], r) for r in rules)]
        if open_files:
            add("low", open_files[0], f"{len(open_files)} file(s) that steer agents have no required reviewer", "List them in CODEOWNERS and require that review.")
    findings.sort(key=lambda f: -RANK[f["severity"]])
    top = findings[0]["severity"] if findings else "informational"
    verdict = {"critical": "block", "high": "fix-first", "medium": "review"}.get(top, "no-signs-found")
    first = findings[0] if findings else None
    if verdict == "block":
        action = (f"Turn off the affected workflow or setting in {first['file']} after approval, then fix it: {first['fix']}" if own else
                  f"Do not open {name} with a coding agent or a trusted editor. Start with {first['file']}: {first['fix']}")
    elif first and top != "low":
        action = f"Fix {first['file']} first: {first['fix']}"
    else:
        action = "No sign was found in the files checked. Keep the agent sandboxed: source code, issues and packages can carry instructions too."
    key = [f"Verdict: {verdict} ({len(checked)} file(s) checked, {agents} workflow(s) that start an agent)"]
    key += [f"{f['severity']} {f['file']}: {f['issue']}" for f in findings[:10]]
    key += [f"{len(findings) - 10} further finding(s) in the findings list"] if len(findings) > 10 else []
    text = json.dumps(findings)
    ttps = [t for t, on in (("T1195.002", bool(findings) and not own), ("T1546", "runs commands by itself" in text or "folder opens" in text),
                            ("T1552.001", "credentials" in text or "API key" in text), ("T1027", "invisible" in text), ("T1677", any(".github/workflows" in f["file"] and RANK[f["severity"]] >= 3 for f in findings))) if on]
    return {**base, "intent_type": "block" if verdict == "block" else "analyze", "action": action,
            "rationale": (f"Read {len(checked)} file(s) that agents, editors or CI load by themselves, as a repository that is {'your own' if own else 'not trusted'}. "
                          "Nothing was started. Scripts that a hook calls, reusable workflows and organisation settings were not followed."),
            "confidence": 0.85 if checked else 0.5, "severity": top, "key_findings": key, "evidence_references": evidence,
            "next_agents": [a for a, on in (("incident-classification", verdict == "block" and not own), ("mcp-server-security", "MCP server" in text),
                                            ("pipeline-security-scan", any(".github/workflows" in f["file"] for f in findings)), ("secrets-exposure", "API key" in text)) if on],
            "human_approval_required": verdict == "block", "mitre_ttps": ttps, "affected_assets": sorted({f["file"] for f in findings}),
            "verdict": verdict, "findings": findings, "files_checked": checked, "_exit": 2 if top == "critical" else 1 if RANK[top] >= 2 else 0}


def main() -> int:
    ap = argparse.ArgumentParser(description="USAP coding-agent-security")
    ap.add_argument("--repo", help="repository folder to check; files are only read")
    ap.add_argument("--trust", choices=["own", "untrusted"], help="default: untrusted")
    ap.add_argument("--input", help="JSON with the files, when there is no folder to read")
    ap.add_argument("--output", choices=["json", "text"], default="text")
    args = ap.parse_args()
    data: Any = {}
    try:
        if args.input:
            data = json.loads(Path(args.input).read_text(encoding="utf-8"))
        if args.repo:
            root = Path(args.repo).resolve(strict=True)
            data = {**(data if isinstance(data, dict) else {}), "files": load_repo(root)}
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.trust and isinstance(data, dict):
        data["trust"] = args.trust
    payload = analyse(data, args.input, Path(args.repo).resolve().name if args.repo else "this repository")
    code = payload.pop("_exit")
    if args.output == "json":
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(f"{SLUG}: {payload['severity']}\n{payload['action']}")
        print("\n".join(f"- {k}" for k in payload["key_findings"]))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
