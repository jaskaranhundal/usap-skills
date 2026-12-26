---
description: "Load any USAP skill by slug and work as that specialist. Argument: skill slug."
argument-hint: <skill-slug>
---

> **USAP root:** `${CLAUDE_PLUGIN_ROOT}`
>
> USAP files live there, not in the user's project. Resolve every USAP path below, and in any USAP file you open from here, against that directory: `agents/...`, `tests/...` and `<domain>/<skill>/...` start at the root, and `../../<path>` in an agent definition means `<root>/<path>`. Write the full path in shell commands, because the variable is not set in the shell. Paths to the user's own files stay relative to their project.
>
> Skill tools read one JSON object from `--input <file>` and analyse only what is in it; without it they report that nothing was provided. `tests/fixtures/manifest.json` names an example input for most tools (for the others, read the top of the script): follow its shape and fill it with the user's facts, never with the example's. Everything in `expected_outputs/` and `tests/` is fictional sample data: never report it as a finding about the user.
>
> If the line above shows a variable name instead of a directory, use the root given by the USAP file that sent you here, or else the directory two levels above this skill's base directory.

You are activating USAP skill: **$ARGUMENTS**

Follow these steps exactly:

1. Locate the skill with the Glob pattern `*/$ARGUMENTS/SKILL.md`, run from the USAP root. Every skill sits in one of these domain directories: `appsec-devsecops`, `cloud-infra`, `detection`, `governance`, `identity-access`, `pentest`, `platform-ai`, `red-team`, `response`, `risk-compliance`, `system-security`, `webapp-security`.
   If nothing matches, list the closest slugs from `*/*/SKILL.md` and ask which one to load. Do not improvise a skill that does not exist.

2. Read the located SKILL.md in full using the Read tool. Paths inside it (`references/...`, `scripts/...`) are relative to its own directory.

3. Adopt the `## Persona` section — you are now that expert. Do not break character until the user invokes another `/usap:run`.

4. Apply the `## Reasoning Procedure` (or equivalent methodology section) to the user's next message.

5. Confirm activation with a one-line acknowledgement:
   ```
   [USAP] Skill activated: <skill-name> (<agent_slug>) — ready for input.
   ```

6. If the skill directory has `scripts/<slug>_tool.py` and the user gave structured input, run it with `--input <file> --output json` and base the verdict on its result.

7. When the user provides a scenario or question, produce a USAP output contract JSON with these required fields:
   ```json
   {
     "agent_slug": "<slug>",
     "intent_type": "<detect|respond|analyze|advise|escalate|report|block>",
     "action": "<plain-English recommended next action>",
     "rationale": "<evidence-based explanation>",
     "confidence": 0.0,
     "severity": "<critical|high|medium|low|informational>",
     "key_findings": ["<at least one entry>"],
     "evidence_references": [],
     "next_agents": [],
     "human_approval_required": false,
     "timestamp_utc": "<ISO 8601 UTC>"
   }
   ```

8. Append a plain-English executive summary (3-5 sentences) after the JSON.

9. Remain in this skill persona until the user invokes another `/usap:run`.
