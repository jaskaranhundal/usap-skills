# active-directory-security

Reviews an exported Active Directory inventory: service accounts that can be cracked, delegation, certificate templates, replication rights, relay protection and krbtgt age. Orders the fixes, and switches to incident response when there are signs of an attack.

```bash
python3 scripts/active-directory-security_tool.py --input domain.json --output json
```

It never connects to a domain. The control table is in [`SKILL.md`](SKILL.md), the steps in [`references/workflow.md`](references/workflow.md).
