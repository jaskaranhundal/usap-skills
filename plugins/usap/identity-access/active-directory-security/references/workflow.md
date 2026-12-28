# Active Directory review workflow

## Collect, with read access only

| Fact | Where |
|---|---|
| krbtgt password date | `Get-ADUser krbtgt -Properties PasswordLastSet` |
| Machine account quota | `ms-DS-MachineAccountQuota` on the domain object |
| Service accounts | users with `servicePrincipalName`, and their groups and password dates |
| Delegation, pre-authentication | `TrustedForDelegation`, `DoesNotRequirePreAuth` |
| Replication rights | "Replicating Directory Changes All" on the domain object |
| Certificate templates | enrolment rights, subject name, usage, approval, write rights |
| Signing and NTLM | effective Group Policy on domain controllers |

Nobody can read a password's length from the directory. State it only if it was set by a known process, otherwise leave it out.

## Fix in this order

1. **The same day:** replication rights, ESC1 and ESC4 templates, SYSVOL passwords, admin rights of service accounts. After fixing a template, check which certificates it has issued.
2. **This month:** gMSA for service accounts, pre-authentication, delegation, quota 0, spooler off.
3. **After an audit period:** LDAP signing and channel binding, SMB signing, NTLMv1 and RC4 off.
4. **Every year:** krbtgt twice, review of replication rights.

## During an attack

1. Open an incident. Keep the security logs of all domain controllers before they roll over.
2. Find the first account and the way in, and close it.
3. Check for new admins, changed templates, issued certificates and changed policies. A certificate survives a password change until it is revoked.
4. Then reset krbtgt: once, wait for replication and the longest ticket lifetime, then again.

## Sources

- [ASD, CISA, NSA and partners: Detecting and Mitigating Active Directory Compromises](https://media.defense.gov/2024/Sep/25/2003553985/-1/-1/0/CTR-Detecting-and-Mitigating-AD-Compromises.PDF)
- [Akamai: analysis of the BadSuccessor patch, CVE-2025-53779](https://www.akamai.com/blog/security-research/badsuccessor-is-dead-analyzing-badsuccessor-patch)
