# phishing-triage

Triages a reported message. It scores forged senders, look-alike domains, misleading links, risky attachments, device-code and payment requests, then orders the response by what the user already did.

```bash
python3 scripts/phishing-triage_tool.py --eml message.eml --input context.json --output json
```

It never opens a link or an attachment. The sign table is in [`SKILL.md`](SKILL.md), the steps in [`references/workflow.md`](references/workflow.md).
