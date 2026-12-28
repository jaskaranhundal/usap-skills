# MCP server review workflow

## Before installation

1. Get the package from its verified source. Check the name for typosquatting, pin the version and verify the checksum.
2. Export the tool definitions from an isolated environment without real credentials.
3. Read each definition in full, including parameter descriptions, enum values and defaults.
4. Run the tool with `--input` and settle every critical and high finding.
5. Reduce the scopes to what the tools need. For read-only use, enforce it at the data source with a read-only role or token.
6. After a person approves the server, run `--hash` and store each value as `approved_hash`.

## While in use

1. Repeat the export and the comparison at every update, and on a schedule.
2. On a hash mismatch, disable the server first (with approval), then read the difference.
3. Send tool-call logs to monitoring, with secrets and personal data redacted.

## If a poisoned tool was used

1. Preserve the definition, its hash and the tool-call logs.
2. List the credentials and data that the agent could reach in that time, and treat them as exposed.
3. Hand over to `incident-classification`.

## Sources

- [OWASP MCP Top 10](https://owasp.org/www-project-mcp-top-10/) (2025, beta)
- [OWASP MCP Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/MCP_Security_Cheat_Sheet)
