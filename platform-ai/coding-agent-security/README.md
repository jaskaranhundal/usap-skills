# coding-agent-security

Checks what a repository can make an AI coding agent do: poisoned instruction files, hooks and tasks that start by themselves, unsafe settings, and CI workflows that let outsiders steer an agent. Covers Claude Code, Codex, Cursor, Copilot and Gemini CLI.

```bash
python3 scripts/coding-agent-security_tool.py --repo path/to/repo --trust untrusted --output json   # before opening it
python3 scripts/coding-agent-security_tool.py --repo . --trust own --output json                    # hardening your own
```

It reads files as text and starts nothing. The control table is in [`SKILL.md`](SKILL.md), the steps in [`references/workflow.md`](references/workflow.md).
