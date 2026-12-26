# SaaS and OAuth review workflow

## Collect (read-only)

| Platform | Grants | Events |
|---|---|---|
| Microsoft 365 | Entra enterprise applications and their permissions | Entra audit and sign-in logs, including device-code sign-ins |
| Google Workspace | Admin console, API controls, third-party app access | Token and login audit logs |
| Salesforce | Connected apps and their OAuth usage | Login history, event logs |
| Slack, GitHub | Approved apps, installed apps, organisation tokens | Audit log |

Also collect the help desk's list of password and MFA resets. It is usually the first event of a takeover, and it is not in any of those logs.

## Review

1. Convert the export to the tool's input format. Leave a field out when it is unknown; do not guess `false`.
2. Run the tool and confirm each critical finding in the source log.
3. For each grant marked `revoke`, name the owner and what stops working.

## Follow up

1. Limit user consent to verified publishers and low-risk scopes, and send the rest to an administrator.
2. Block device-code sign-in except where a device needs it.
3. Give every integration an owner, and repeat the review each quarter.

## Sources

- [M-Trends 2026](https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026)
- [MITRE ATT&CK T1528](https://attack.mitre.org/techniques/T1528/) and [T1671](https://attack.mitre.org/techniques/T1671/)
