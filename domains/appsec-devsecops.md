# AppSec & DevSecOps Domain

Skills in this domain secure the software development lifecycle from code review through pipeline integrity and supply chain validation.

## Skills

| Slug | Level | Description |
|---|---|---|
| `secure-sdlc` | L3 | Secure software development lifecycle: security requirements, design review, code review guidance |
| `sast-dast-coordinator` | L3 | Coordinates and interprets SAST, DAST, and SCA scan results; deduplicates findings |
| `devsecops-pipeline` | L3 | Security gate assessment for CI/CD pipelines: secrets scanning, SAST, DAST, SCA integration |
| `build-integrity` | L3 | Verifies software build pipeline integrity: artifact signing, provenance, reproducibility |
| `supply-chain-risk` | L3 | SBOM analysis, malicious package detection (5 categories), SLSA build integrity assessment |
| `supply-chain-simulation` | L3 | Simulates supply chain attack scenarios to test detection and response capabilities |
| `appsec-code-review` | L4 | Security-focused static code analysis: OWASP Top 10, logic flaws, dependency audits |
| `mobile-app-security` | L3 | Reviews Android and iOS apps before release: manifest, network config, Info.plist, token storage, exposed components, embedded keys |
| `pipeline-security-scan` | L4 | CI/CD pipeline security scanning: secrets in env vars, SAST integration, artifact signing check |

## Workflow: DevSecOps Security Gate

```
secure-sdlc → appsec-code-review → sast-dast-coordinator → devsecops-pipeline → build-integrity → supply-chain-risk
```

## OWASP Top 10 Coverage (2025)

- A01: Broken Access Control
- A02: Security Misconfiguration
- A03: Software Supply Chain Failures
- A04: Cryptographic Failures
- A05: Injection
- A06: Insecure Design
- A07: Authentication Failures
- A08: Software or Data Integrity Failures
- A09: Security Logging and Alerting Failures
- A10: Mishandling of Exceptional Conditions

## Orchestrator Agent

[cs-devsecops-engineer](../agents/devsecops/cs-devsecops-engineer.md) — coordinates AppSec and DevSecOps skills for pipeline security gates.
