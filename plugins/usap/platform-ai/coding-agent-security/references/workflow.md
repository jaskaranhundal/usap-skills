# Coding agent review workflow

## Before opening an unknown repository

1. Clone it without opening it in an editor or an agent.
2. Run the tool with `--trust untrusted`.
3. Read every file it names, and the scripts that those files start.
4. If you still need to work in it, use a container without your credentials and with limited network access.

## Hardening your own

1. Run the tool with `--trust own` and settle the critical and high findings.
2. Add the files that steer agents to `CODEOWNERS` and require that review.
3. Put limits in managed or organisation settings, which a repository cannot loosen.
4. Add the tool to the pull request checks, so that a new hook is noticed.

## If a poisoned repository was opened

1. Take the device off the network and keep it running.
2. List what the agent and the shell could reach: cloud keys, GitHub and package tokens, SSH keys. Rotate them from another device.
3. Look for new hooks and tasks in the user's own settings and in other repositories, and for commits that nobody made.
4. Hand over to `incident-classification`.

## Sources

- [Cloud Security Alliance: agent instruction file poisoning](https://labs.cloudsecurityalliance.org/research/csa-research-note-agent-instruction-file-poisoning-20261027/)
- [Flatt Security: poisoning Claude Code with one GitHub issue](https://flatt.tech/research/posts/poisoning-claude-code-one-github-issue-to-break-the-supply-chain/)
- [Bitdefender: AI agents as targets of GitHub malware](https://www.bitdefender.com/en-us/blog/labs/how-ai-agents-become-new-targets-in-github-malware-campaign)
