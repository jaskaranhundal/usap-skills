# finding-triage

Triages AppSec findings from `vuln-scan`. Dedupes, ranks and checks the proof for each one. Emits `<target>/TRIAGE.md` plus the contract payload.

A finding is `confirmed` only with proof: who can attack it, the path from the input to the flagged line, the protections checked and the impact. Everything else stays `suspected`, and `patch-candidate` does not touch it.

```bash
python3 scripts/finding-triage_tool.py --demo --output json
python3 scripts/finding-triage_tool.py --input target.json --output json
python3 scripts/finding-triage_tool.py --demo --output human
```

Full methodology in [`SKILL.md`](SKILL.md).
