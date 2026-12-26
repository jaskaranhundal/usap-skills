# mcp-server-security

Reviews MCP servers and their tool definitions: poisoned or changed tools, missing authentication, broad scopes, unpinned packages and servers nobody approved. Gives each server a verdict of `allow`, `allow-with-fixes`, `not-reviewable` or `block`.

```bash
python3 scripts/mcp-server-security_tool.py --input servers.json --output json
python3 scripts/mcp-server-security_tool.py --hash tools.json   # record hashes at approval
```

It reads definitions only and never connects to a server. The control table is in [`SKILL.md`](SKILL.md), the review steps in [`references/workflow.md`](references/workflow.md).
