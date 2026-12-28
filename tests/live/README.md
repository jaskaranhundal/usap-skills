# Live-model comparison, 27 December 2026

Do the skills change what a model answers? Two models (Claude Haiku and Claude Sonnet) answered short cases once with the matching `SKILL.md` and once from their own knowledge. The accepted answers were written before the runs. Each combination ran once.

| Round | Cases | Haiku with | Haiku without | Sonnet with | Sonnet without |
|---|---|---|---|---|---|
| 1 | 18 | 15 | 15 | 16 | 17 |
| 2, new cases after the corrections below | 12 | 11 | 11 | 11 | 9 |

**What this shows.** On short cases these models already know most of the answers. The skills did not clearly improve the verdicts: 53 of 60 correct with them and 52 of 60 without. One run per combination is too few to prove a small difference in either direction. The cases do not measure the parts that the skills were mainly built for: the output format, the approval gate, and the tools that read real files.

**What it was good for.** It found rules that misled the models. All are corrected in the skills:

| Case | The skill said | Now |
|---|---|---|
| P2 | A request to enter a device code was only `suspicious` | Enough for `likely-phishing` |
| A1 | Every replication right outside a domain controller was critical | The Entra Connect account is named as an exception |
| B2 | Named one of the three iOS keys that switch off the broad exception | Names all three |
| B3 | Did not rate a Google API key without a stated restriction | `low` until confirmed |
| M4 | A known, old workbook with macros stayed `suspicious` | A sign is dropped when its innocent reason is confirmed |

After the correction, both models answered P2, A1, B2 and B3 as accepted, and Haiku answered M4. Those five cases shaped the rules, so they no longer count as independent evidence.

## Files

`round*-cases.md` are the questions, `round*-key.json` the accepted answers and `results/` the models' answers. To repeat it, give a model only the cases (and the skills, for the second group), never the key.
