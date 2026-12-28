# Contributing to usap-skills

This repo is the public skill library for [USAP](https://github.com/jaskaranhundal/usap).
Each directory is a self-contained agent skill package. Contributions here add new agents
or improve existing ones — no platform code required.

---

## What belongs here

- New security agent skill packages (public, non-offensive)
- New engineering, DevOps, or executive skill packages
- New `cs-*` orchestrator agents in `agents/<domain>/`
- Improvements to existing SKILL.md prompts (better reasoning procedures, new classification tables, updated MITRE mappings)
- New or improved reference documents (`references/`)
- Better expected output examples (`expected_outputs/`)
- Fixes to existing scripts (`scripts/`)

Bug bounty and offensive techniques belong in [usap-bugbounty](https://github.com/jaskaranhundal/usap-bugbounty) (private).

---

## Skill package structure

Every skill is a directory named by its slug, inside one of the 12 domain directories. Never place one at the repo root.

```
<domain>/<slug>/
  SKILL.md                              # LLM system prompt + YAML frontmatter
  README.md                             # Human-readable description
  references/
    workflow.md                         # Analysis procedure (required)
    *.md                                # Additional reference documents
  assets/
    templates/
      output-template.json              # Output schema template
  expected_outputs/
    sample_output.json                  # Representative LLM output
  scripts/
    <slug>_tool.py                      # CLI tool for this skill (required)
    pre_analysis.py                     # Optional: deterministic pre-analysis
```

---

## SKILL.md frontmatter

Start from `templates/skill-template.md`. These fields are required, and
`tools/validate_skill.py` checks them:

```yaml
---
name: <slug>
description: USAP agent skill for <Title>. Use for <one-line purpose>.
license: MIT
metadata:
  version: "1.0.0"
  author: USAP Team
  category: usap-detection    # allowed values: standards/frontmatter-spec.md
  updated: YYYY-MM-DD
  agent_slug: "<slug>"        # must match name and the directory
---
```

Optional framework mappings (`mitre_attack`, `nist_csf`, `owasp_top10` and others) and the
invocation-control fields that L3 and L4 skills need are described in
[`standards/frontmatter-spec.md`](standards/frontmatter-spec.md).

**Level guide:**

| Level | Role | Examples |
|---|---|---|
| L1 | Board / Executive | cyber-insurance, enterprise-risk-assessment |
| L2 | Management / CISO | incident-commander, compliance-mapping, metrics-reporting |
| L3 | SOC / Analyst | threat-hunting, secrets-exposure, containment-advisor |
| L4 | Technical / Tool | identity-access-risk, endpoint-os-security, tool-execution-broker |

**Mutating intents:** a skill that only recommends or analyses needs no approval. A skill that can
recommend a credential, policy, network, device-configuration or remediation change must be L4, state
the rule in its Intent Classification section, and set `human_approval_required: true` in that output.

---

## SKILL.md body structure

A high-quality SKILL.md follows this structure:

```markdown
# Agent Name

## Identity
Who you are, what your function is, what you never do.

## Classification Tables
Decision tables with columns: Type | Indicators | Severity | MITRE Technique

## Blast Radius / Severity Matrix
Tiered impact assessment with specific criteria per tier.

## Attacker Timeline (for detection agents)
T+0, T+5 min, T+15 min timeline of attacker actions post-compromise.

## Confidence Scoring
Table mapping evidence type to confidence range (0.0 to 1.0).

## Cascade Intelligence
- What upstream agent outputs you consume and how
- What downstream agents consume your output

## Reasoning Procedure
Step 1, Step 2, ... — ordered, numbered steps. No skipping.

## Intent Classification
Explicit rule: confidence >= X AND condition Y -> intent_type: mutating

## What You MUST Do / MUST NOT Do
Hard constraints.

## Post-Incident Review Questions (optional)
5-7 PIR questions for after resolution.

## Tool Integration (if applicable)
CLI usage examples for scripts in this package.

## Knowledge Sources
List of references/ files and what each contains.

## MCP Connector Output Contract (if mutating)
JSON snippet for mcp_connector, target, parameters.

## Runtime Contract
- ../../agents/<slug>.yaml
```

---

## README.md per agent

Every agent README must include:

1. **What it does** — 2-3 sentences
2. **When to trigger** — event types or conditions
3. **Key outputs** — 3-5 fields the LLM returns
4. **Intent classification** — read_only or mutating (what triggers approval)
5. **Works with** — upstream/downstream agents
6. **Standalone use** — copy-paste command

See `detection/secrets-exposure/README.md` for a reference example.

---

## Adding a new agent — step by step

### 1. Pick a domain and an unused slug

```bash
# Existing slugs, by domain
ls -d */*/SKILL.md
```

Slugs are lowercase and hyphenated, with at most four words. See `standards/naming-conventions.md`.

### 2. Create the package

```bash
D=<domain>/my-new-agent
mkdir -p $D/references $D/assets/templates $D/expected_outputs $D/scripts
cp templates/skill-template.md $D/SKILL.md
touch $D/README.md $D/references/workflow.md $D/assets/templates/output-template.json \
      $D/expected_outputs/sample_output.json $D/scripts/my-new-agent_tool.py
```

If `git status` does not list `references/workflow.md`, an ignore rule is hiding it: add it with
`git add -f $D/references/workflow.md`.

### 3. Write SKILL.md

Fill in the template and write the body following the structure above.

The minimum viable SKILL.md body must include:
- Identity section
- At least one classification or decision table
- Reasoning procedure (numbered steps)
- Intent classification rule
- Runtime Contract line: `../../agents/my-new-agent.yaml`

### 4. Write README.md

Use the template from step above.

### 5. Write references/workflow.md

Document the step-by-step analysis workflow for a human analyst performing this task manually.
The SKILL.md Reasoning Procedure mirrors this workflow for the LLM.

### 6. Write expected_outputs/sample_output.json

A realistic output for a representative input, with all 11 fields of the
[output contract](standards/output-contract.md): `agent_slug`, `intent_type`, `action`, `rationale`,
`confidence`, `severity`, `key_findings`, `evidence_references`, `next_agents`,
`human_approval_required` and `timestamp_utc`. At least one evidence reference must resolve
(`local://`, `https://`, `s3://` or `mcp:`). Check it with:

```bash
python3 tools/output_contract.py $D/expected_outputs/sample_output.json
```

### 7. Register in the USAP platform (separate step)

After your PR here is merged, open a follow-up PR in [usap](https://github.com/jaskaranhundal/usap) to:
- Add the agent manifest to `agents/<slug>.yaml`
- Add the entry to `config/agent-catalog.yaml`
- Add routing rules to `policies/rules/default-routing.yaml`

---

## Quality bar

Before opening a PR, verify:

```
[ ] python3 tools/validate_skill.py <domain>/<slug> passes
[ ] agent_slug in frontmatter matches directory name
[ ] agent_slug in frontmatter matches the body text (search for agent_slug value)
[ ] Runtime Contract line present: ../../agents/<slug>.yaml
[ ] Classification table(s) present with MITRE ATT&CK mappings where applicable
[ ] Reasoning procedure has numbered steps
[ ] Intent classification rule explicitly states when mutating applies
[ ] README.md is not the boilerplate template (must have real content)
[ ] references/workflow.md has actual workflow content
[ ] expected_outputs/sample_output.json validates against the output contract
[ ] No paid API keys referenced in any file
[ ] No offensive techniques (those go to usap-bugbounty)
[ ] SKILL.md ≤10KB (check: wc -c SKILL.md)
[ ] ## Proactive Triggers present with 4-6 triggers
[ ] ## Output Artifacts table present with 3-6 rows
[ ] ## Related Skills entries include NOT-scenarios
[ ] ## Context Discovery section present
[ ] Python tool runs zero-config: python scripts/<slug>_tool.py --output json
[ ] Python tool has --help (argparse required)
[ ] If tool scores, output includes risk_score (0-100 int) alongside confidence float
```

---

## Submitting a PR

1. Fork this repo and start from the `dev` branch
2. Create a branch: `git checkout -b feat/my-new-agent` or `fix/agent-slug-improvement`
3. Make your changes
4. Regenerate the files built from the skills, and commit the result:

   ```bash
   python3 scripts/sync_all.py
   python3 tools/emit_platforms.py --target agents
   python3 tools/framework_extractor.py --emit all
   python3 tools/sync_plugin.py
   python3 tools/build_index.py
   for m in lite pro full; do python3 shared/scripts/bundle_usap.py bundle --mode $m; done
   ```

5. Run the checks listed in the pull request template
6. Open a PR against `dev` (maintainers promote `dev` to `main`) with:
   - Title: `feat: add <slug> agent` or `improve: <slug> — <what changed>`
   - Description: what the agent does and why it belongs in this library

---

## Adding a cs-* Orchestrator Agent

Orchestrator agents live in `agents/<domain>/` and combine multiple skills into role-specific workflows.

### Agent File Structure

```
agents/
├── CLAUDE.md                  # Agent development guide
├── security/
│   └── cs-security-analyst.md
├── devsecops/
│   └── cs-devsecops-engineer.md
└── executive/
    └── cs-ciso-advisor.md
```

### Required Frontmatter

```yaml
---
name: cs-<agent-name>
description: <one-line description>
skills: <primary-skill-slug>
domain: <security|devsecops|executive>
model: sonnet
tools: [Read, Write, Bash, Grep, Glob]
---
```

### Required Sections

1. **Purpose** — 2-3 paragraphs explaining the agent's role and audience
2. **Skill Integration** — skill paths, Python tools, knowledge bases
3. **Workflows** — minimum 3 workflows with named steps and bash commands
4. **Integration Examples** — runnable bash command block
5. **Success Metrics** — 5+ measurable outcomes
6. **Related Agents** — links to agents that receive or send to this agent
7. **References** — links to primary skill SKILL.md files

### Path Convention

From `agents/security/cs-my-agent.md`, reference skills via:
```bash
../../<domain>/<slug>/scripts/<slug>_tool.py
```

### Agent Quality Checklist

```
[ ] YAML frontmatter valid with cs-* prefix
[ ] All skill slugs referenced exist in the repo
[ ] Relative paths resolve correctly from agents/domain/
[ ] At least 3 workflows with concrete bash commands
[ ] Success metrics are measurable (not aspirational)
[ ] agents/CLAUDE.md agent catalog updated
[ ] README.md agents table updated
```

See [agents/CLAUDE.md](agents/CLAUDE.md) for the full agent development guide.

---

## Questions

Open an issue in this repo. For platform questions, use [usap issues](https://github.com/jaskaranhundal/usap/issues).
