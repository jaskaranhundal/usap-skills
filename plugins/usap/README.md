# usap-skills plugin

The Claude Code plugin payload for [USAP](https://github.com/jaskaranhundal/usap-skills) (Unified Security Agent Platform).

## What this directory is

Marketplace install copies this directory, and nothing else, to the user's machine. It is therefore self-contained:

```
plugins/usap/
├── .claude-plugin/plugin.json   # plugin manifest (hand-written)
├── hooks/                       # persona gate (hand-written)
├── skills/                      # 6 user-invocable orchestrator skills
├── commands/                    # 6 slash commands (/usap:run, /usap:fortigate, …)
├── agents/                      # 12 cs-* orchestrators, available as subagents
├── <domain>/<skill>/            # all 84 skills: SKILL.md, scripts, references, assets
└── shared/ standards/ tools/ mappings/ registry/ tests/   # what the skills use at run time
```

Everything except `.claude-plugin/`, `hooks/` and this README is generated from the repository root by `python3 tools/sync_plugin.py`. Edit the source and run that command; CI rejects a payload that is out of date. `tools/plugin_payload_test.py` copies the plugin to an unrelated directory, checks that every file it mentions exists, and runs every tool there.

Commands, skills and agents start with a note that gives Claude the plugin's directory, because the user's project does not contain these files. `cs-usap-next` is not shipped: it advises maintainers on the state of a checkout.

## Persona gate hooks

`hooks/hooks.json` loads three hooks with the plugin:

| Hook | What it does |
|---|---|
| UserPromptSubmit | Classifies the prompt against the USAP trigger table and, on a match, tells the session which persona pass to run and the exact command to record it. |
| PreToolUse (Edit, Write, MultiEdit, NotebookEdit) | Blocks writes to CI workflows, `.gitlab-ci.yml`, Terraform, Dockerfiles, `.claude/settings*.json`, `hooks.json`, `.env`, credential and secrets files until a design-review pass is recorded for this session. The block message contains the record command. |
| Stop | If gated paths were written and no pass was recorded, shows "USAP: gated paths were written this session and no persona pass was recorded." |

Passes are recorded in the hash-chained audit log under `~/.usap/audit/` (override with `USAP_AUDIT_DIR`). `governance/persona-coverage-audit` reports coverage weekly. Design and review: `docs/design/2026-09-04-persona-gate-hooks-*.md`.

**Operator setup, required.** The plugin gate exists only in sessions where this plugin is loaded. To make the gate follow you across every project, add the same three entries to your user-level `~/.claude/settings.json` `hooks` block, pointing at the installed plugin's `hooks/usap_gate.py` (find it with `/plugin` or under `~/.claude/plugins/`). Without this step the weekly coverage report will list sessions with `hook_seen: false`.

## How to install

```
/plugin marketplace add jaskaranhundal/usap-skills
/plugin install usap@usap
```

The marketplace manifest sits at the repo root (`/.claude-plugin/marketplace.json`) and points here via `source: "./plugins/usap"`.

## Source

For the full project — 84 skills across 12 domains, 13 `cs-*` orchestrator agents, the typed 11-field output contract, framework mappings, validators, the design system, and the docs site — see the parent repo's [`README.md`](../../README.md).
