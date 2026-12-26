# shared

Utility scripts shared across multiple skill packages.

These are pure Python tools — no external dependencies beyond the standard library.
Each script is self-contained and can be run directly without installing USAP.

---

## Scripts

### `cvss_scorer.py` — CVSS v3.1 base score calculator

Calculates a CVSS v3.1 base score from a vector string. Used by vulnerability-management,
risk-threat-modeling, and any agent that needs to score CVEs.

```bash
# Score a vector string
python shared/scripts/cvss_scorer.py --vector "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"

# Output: {"score": 10.0, "severity": "Critical", "vector": "..."}

# Pipe from stdin
echo "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H" | python shared/scripts/cvss_scorer.py
```

**Output fields:**

| Field | Type | Description |
|---|---|---|
| `score` | float (0.0-10.0) | CVSS base score |
| `severity` | string | None / Low / Medium / High / Critical |
| `vector` | string | Normalized vector string |
| `av`, `ac`, `pr`, `ui`, `s`, `c`, `i`, `a` | string | Individual metric values |

**Score to severity mapping:**

| Score | Severity |
|---|---|
| 0.0 | None |
| 0.1 - 3.9 | Low |
| 4.0 - 6.9 | Medium |
| 7.0 - 8.9 | High |
| 9.0 - 10.0 | Critical |

---

### `bb_scope_enforcer.py` — Bug bounty scope enforcement

Validates that a target (IP, domain, URL, CIDR) is within an authorized bug bounty scope.
Returns a structured verdict before any active testing begins.

It fails closed: with a missing or unreadable scope file, or one without `in_scope` rules, no
target is authorized. `example.com` covers that host only, `*.example.com` its subdomains, and a
rule with a path covers that path and below. An `out_of_scope` rule also covers subdomains and
always wins.

```bash
# Check if a target is in scope
python shared/scripts/bb_scope_enforcer.py --target app.example.com --scope-file scope.json

# Validate a list of targets from stdin
cat targets.txt | python shared/scripts/bb_scope_enforcer.py --scope-file scope.json --batch

# Output: {"scope_status": "in_scope", "target": "app.example.com", "matched_rule": "*.example.com", ...}
```

**Scope file format:**

```json
{
  "program": "Example Bug Bounty",
  "in_scope": [
    "*.example.com",
    "192.168.0.0/24",
    "https://api.example.com"
  ],
  "out_of_scope": [
    "admin.example.com",
    "legacy.example.com"
  ]
}
```

**Exit codes:**

| Code | Meaning |
|---|---|
| 0 | Every target is in scope |
| 1 | At least one target is not in scope, or the scope cannot be determined |
| 2 | Invalid command line |

---

### `scope_match.py` — Engagement scope check for skill tools

`in_scope(target, allowed, excluded)` for tools that receive the scope as lists. Compares host names
label by label, so `evilexample.com` never matches `example.com`. Here `example.com` covers its
subdomains too.

```bash
python shared/scripts/scope_match.py --target app.example.com --in-scope example.com
```

---

### `owasp_top10.py` — OWASP Top 10:2025 categories

Category names, OWASP's own CWE lists, and conversion of 2021 codes. `A03` meant Injection in 2021
and means Software Supply Chain Failures in 2025, so pass the edition or a CWE when you know it.

```bash
python shared/scripts/owasp_top10.py --help
```

---

## Usage in SKILL.md prompts

Reference these tools in the Tool Integration section of any SKILL.md:

```bash
# CVSS scoring
python shared/scripts/cvss_scorer.py --vector "CVSS:3.1/AV:N/AC:L/..."

# Scope enforcement
python shared/scripts/bb_scope_enforcer.py --target <target> --scope-file scope.json
```

---

## Adding shared scripts

A script belongs in `shared/` when:
- It is used by 3 or more skill packages, OR
- It provides core algorithmic capability (scoring, validation, classification) with no skill-specific logic

Scripts used by only one agent belong in that agent's `scripts/` directory.
