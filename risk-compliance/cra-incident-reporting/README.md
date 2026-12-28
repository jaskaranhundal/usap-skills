# cra-incident-reporting

Decides whether a product vulnerability or incident must be reported under Article 14 of the EU Cyber Resilience Act, and computes the 24-hour, 72-hour and final deadlines. Decision support, not legal advice: it never files a report.

```bash
python3 scripts/cra-incident-reporting_tool.py --input events.json --output json
```

Triggers and deadlines are in [`SKILL.md`](SKILL.md), and what to prepare in [`references/workflow.md`](references/workflow.md).
