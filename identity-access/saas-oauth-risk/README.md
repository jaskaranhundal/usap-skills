# saas-oauth-risk

Reviews third-party app grants and integration tokens in SaaS tenants, and finds the sequence that follows a help-desk or device-code attack. Ranks what to revoke; a person approves each revocation.

```bash
python3 scripts/saas-oauth-risk_tool.py --input grants.json --output json
```

Scope tiers and the risk table are in [`SKILL.md`](SKILL.md), and where to get the data in [`references/workflow.md`](references/workflow.md).
