# mobile-app-security

Reviews an Android or iOS app before release: manifest, network security config, Info.plist and stated facts about the code. Findings follow the OWASP MASVS groups.

```bash
python3 scripts/mobile-app-security_tool.py --manifest AndroidManifest.xml --network-config network_security_config.xml --output json
python3 scripts/mobile-app-security_tool.py --plist Info.plist --output json
```

It never runs the app and never prints a key that it finds. The control table is in [`SKILL.md`](SKILL.md), the steps in [`references/workflow.md`](references/workflow.md).
