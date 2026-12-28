# Phishing triage workflow

## First five minutes

1. Thank the reporter and ask: did you click, sign in, enter a code, open the file, reply or pay? When?
2. Start the matching step in the response table. Do not wait for the verdict.
3. Save the original message as `.eml`.

## Verdict

1. Fill in your domains, your partners' domains, the names that attackers like to borrow (managers, finance) and the name of your mail server (`trusted_authserv`).
2. Run the tool. Read each sign and check that it is true of this message.
3. For `suspicious`, confirm through another channel. Phone a number that you already had.

## Campaign

1. Search all mailboxes for the sender, link host, subject and attachment hash.
2. List who received, clicked and signed in.
3. After approval, remove the message everywhere and block the sender, host and hash.

## After a stolen sign-in

Attackers leave ways back in. Check, in this order: MFA methods, inbox and forwarding rules, app grants and registered devices, then mail sent from the account.

## Sources

- [Microsoft: email threat landscape, Q3 2026](https://www.microsoft.com/en-us/security/blog/2026/11/05/email-threat-landscape-q3-2026-trends-and-insights/): QR codes in PDF files, SVG attachments, device-code campaigns
- [MITRE ATT&CK T1566, Phishing](https://attack.mitre.org/techniques/T1566/)
