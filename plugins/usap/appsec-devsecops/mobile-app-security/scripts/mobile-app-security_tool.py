#!/usr/bin/env python3
"""mobile-app-security_tool.py

Reviews the configuration of an Android or iOS app before release: the Android
manifest and network security config, the iOS Info.plist, and facts about the
code that a reviewer states. Never runs the app. Emits the USAP payload.

  python3 mobile-app-security_tool.py --manifest AndroidManifest.xml --network-config network_security_config.xml --output json
  python3 mobile-app-security_tool.py --plist Info.plist --output json
  python3 mobile-app-security_tool.py --input app.json --output json

Input (see tests/fixtures/mobile-app-security-input.json), every key optional:
{app, build: release|debug, min_sdk, target_sdk (Gradle values, when the manifest has none),
manifest, network_config, plist (file contents as text), facts: {name: true|false}}
The manifest must be the text form; decode the one inside an APK first.
A fact that is not stated is reported as unknown, never as passed.

Exit codes: 0 nothing at medium or above; 1 high or medium; 2 critical. Stdlib only.
"""
from __future__ import annotations

import argparse
import json
import plistlib
import re
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

SLUG = "mobile-app-security"
SKILL = f"local://appsec-devsecops/{SLUG}/SKILL.md"
REPO_ROOT = Path(__file__).resolve().parents[3]
RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}
A = "{http://schemas.android.com/apk/res/android}"
ENTRY = {"android.intent.action.MAIN"}

# What only the code shows. key: (value that is a problem, severity, issue, fix, MASVS group)
FACTS = {
    "server_enforces_authorization": (False, "critical", "the server trusts the app to decide what a user may do", "Check every request on the server.", "MASVS-AUTH"),
    "accepts_any_certificate": (True, "critical", "accepts any TLS certificate, so traffic can be read and changed on the network", "Remove the custom trust manager or host name check.", "MASVS-NETWORK"),
    "tokens_in_plain_storage": (True, "high", "keeps session tokens in plain preferences, files or UserDefaults", "Use the Android Keystore or the iOS Keychain.", "MASVS-STORAGE"),
    "secrets_in_app": (True, "high", "ships a secret inside the app, where anybody can extract it", "Move the secret to the server and rotate it.", "MASVS-CRYPTO"),
    "webview_loads_untrusted_with_bridge": (True, "high", "a WebView shows outside content and exposes native functions to it", "Remove the bridge or load only your own pages.", "MASVS-PLATFORM"),
    "biometric_only_local": (True, "medium", "biometric login only returns yes or no and unlocks no key", "Bind it to a key in the Keystore or Keychain.", "MASVS-AUTH"),
    "personal_data_in_logs": (True, "medium", "writes personal data or tokens to the device log", "Remove it from release builds.", "MASVS-STORAGE"),
    "deep_link_input_validated": (False, "medium", "acts on deep link parameters without checking them", "Validate them, and ask before a sensitive action.", "MASVS-PLATFORM"),
}
KEYS = [  # a match is reported by kind only; the value is never printed
    (r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----", "a private key", "critical"),
    (r"\bAKIA[0-9A-Z]{16}\b", "an AWS access key ID", "high"),
    (r"\bsk_live_[0-9A-Za-z]{16,}", "a live Stripe secret key", "critical"),
    (r"\bgh[pousr]_[0-9A-Za-z]{36}", "a GitHub token", "critical"),
    (r"\bxox[baprs]-[0-9A-Za-z-]{20,}", "a Slack token", "high"),
    (r"\bAIza[0-9A-Za-z_-]{35}", "a Google API key", "low"),
]


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _int(value: Any) -> Optional[int]:
    return int(value) if str(value or "").isdigit() else None


def _xml(text: str) -> ET.Element:
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise ValueError("contains a document type or entity declaration, which these files never need")
    try:
        return ET.fromstring(text)
    except ET.ParseError as exc:
        raise ValueError(f"is not readable XML ({exc}); decode the manifest from the APK first") from exc


def check_manifest(text: str, d: Dict[str, Any], add, unknown: List[str]) -> None:
    root = _xml(text)
    sdk, app = root.find("uses-sdk"), root.find("application")
    if app is None:
        raise ValueError("has no application element")
    get = lambda k: sdk.get(A + k) if sdk is not None else None
    minimum, target = _int(get("minSdkVersion") or d.get("min_sdk")), _int(get("targetSdkVersion") or d.get("target_sdk"))
    if target is None:
        unknown.append("target_sdk")
    if app.get(A + "debuggable") == "true":
        add("low" if d.get("build") == "debug" else "high", "application", "is debuggable, so anybody with the phone can read its data and run code in it", "Remove android:debuggable; the release build sets it to false.", "MASVS-RESILIENCE")
    has_config = bool(app.get(A + "networkSecurityConfig"))
    clear = app.get(A + "usesCleartextTraffic")
    if has_config:
        # On Android 7 and later the config decides and the manifest flag is ignored.
        if not d.get("network_config"):
            unknown.append("network_config (the manifest points to one)")
    elif clear == "true":
        add("high", "application", "allows unencrypted HTTP to every server", "Remove usesCleartextTraffic, or allow single domains in a network security config.", "MASVS-NETWORK")
    elif clear is None and target is not None and target < 28:
        add("high", "application", f"targets API {target}, where unencrypted HTTP is allowed by default", "Raise the target, and set usesCleartextTraffic to false.", "MASVS-NETWORK")
    if app.get(A + "allowBackup") != "false" and not app.get(A + "dataExtractionRules") and not app.get(A + "fullBackupContent"):
        add("low", "application", "lets backups copy all app data", "Exclude tokens and personal data with dataExtractionRules and fullBackupContent.", "MASVS-STORAGE")
    declared = {p.get(A + "name"): (p.get(A + "protectionLevel") or "normal") for p in root.findall("permission")}
    for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
        for c in app.findall(tag):
            name, filters = str(c.get(A + "name") or tag), c.findall("intent-filter")
            actions = {a.get(A + "name") for f in filters for a in f.findall("action")}
            cats = {a.get(A + "name") for f in filters for a in f.findall("category")}
            exported = c.get(A + "exported")
            if exported is None and filters and target is not None and target >= 31:
                add("medium", name, "has an intent filter but does not state android:exported, so Android 12 and later refuse the install", "State it.", "MASVS-PLATFORM")
            shared = exported == "true" or (exported is None and (bool(filters) or (tag == "provider" and (target or 99) < 17)))
            if not shared or (actions & ENTRY and "android.intent.category.LAUNCHER" in cats):
                continue
            perms = [c.get(A + k) for k in ("permission", "readPermission", "writePermission") if c.get(A + k)]
            both = bool(c.get(A + "permission") or (c.get(A + "readPermission") and c.get(A + "writePermission")))
            if perms and (tag != "provider" or both):
                weak = [p for p in perms if p in declared and "signature" not in declared[p]]
                if weak:
                    add("medium", name, "is open to other apps behind a permission that any app can ask for", "Give the permission protectionLevel signature.", "MASVS-PLATFORM")
                continue
            links = [x for f in filters if "android.intent.category.BROWSABLE" in {a.get(A + "name") for a in f.findall("category")} for x in f.findall("data") if x.get(A + "scheme")]
            if links:
                own = sorted({x.get(A + "scheme") for x in links} - {"http", "https"})
                if own:
                    add("medium", name, f"opens from links with its own scheme ({', '.join(own)}), which another app can claim", "Use verified App Links, and never put a token in such a link.", "MASVS-PLATFORM")
                continue
            add("high" if tag in ("provider", "service") else "medium", name, f"{tag} is open to every app on the phone without a permission", "Set exported to false, or require a signature permission.", "MASVS-PLATFORM")
    if minimum is not None and minimum < 24 and not has_config:
        add("low", "application", f"runs on API {minimum}, where certificates that a user installs are trusted", "Trust only system certificates in a network security config.", "MASVS-NETWORK")


def check_network(text: str, d: Dict[str, Any], add) -> None:
    root = _xml(text)
    for node in [n for n in root.iter() if n.tag in ("base-config", "domain-config")]:
        where = "every server" if node.tag == "base-config" else ", ".join(str(x.text).strip() for x in node.findall("domain")) or "a domain"
        local = node.tag == "domain-config" and all(re.fullmatch(r"localhost|127\.0\.0\.1|10\.0\.2\.2", str(x.text).strip()) for x in node.findall("domain"))
        if node.get("cleartextTrafficPermitted") == "true" and not local:
            add("high" if node.tag == "base-config" else "medium", "network security config", f"allows unencrypted HTTP to {where}", "Remove the exception.", "MASVS-NETWORK")
        if any(c.get("src") == "user" for c in node.findall("trust-anchors/certificates")):
            add("high", "network security config", f"trusts certificates that a user or a proxy installed, for {where}", "Keep that inside debug-overrides.", "MASVS-NETWORK")


def check_plist(text: str, add) -> None:
    if "<!ENTITY" in text:
        raise ValueError("contains an entity declaration")
    try:
        p = plistlib.loads(text.encode("utf-8"))
    except Exception as exc:  # plistlib raises several unrelated types on bad input
        raise ValueError("is not a readable property list") from exc
    p = p if isinstance(p, dict) else {}
    ats = p.get("NSAppTransportSecurity") or {}
    # From iOS 10 on, a narrower key makes the system ignore NSAllowsArbitraryLoads.
    narrower = [k for k in ("NSAllowsArbitraryLoadsInWebContent", "NSAllowsArbitraryLoadsForMedia", "NSAllowsLocalNetworking") if k in ats]
    if ats.get("NSAllowsArbitraryLoads") and not narrower:
        add("high", "Info.plist", "turns App Transport Security off for every server", "Remove NSAllowsArbitraryLoads, or list single domains.", "MASVS-NETWORK")
    if ats.get("NSAllowsArbitraryLoadsInWebContent"):
        add("medium", "Info.plist", "allows unencrypted pages in web views", "Remove it if the pages are yours.", "MASVS-NETWORK")
    for domain, rule in (ats.get("NSExceptionDomains") or {}).items():
        if isinstance(rule, dict) and rule.get("NSExceptionAllowsInsecureHTTPLoads") and domain != "localhost":
            add("medium", "Info.plist", f"allows unencrypted HTTP to {domain}", "Remove the exception.", "MASVS-NETWORK")
    schemes = [s for t in p.get("CFBundleURLTypes") or [] if isinstance(t, dict) for s in t.get("CFBundleURLSchemes") or []]
    if schemes:
        add("low", "Info.plist", f"opens from links with its own scheme ({', '.join(map(str, schemes[:4]))}), which another app can claim", "Use universal links for sign-in and payment.", "MASVS-PLATFORM")
    if p.get("UIFileSharingEnabled"):
        add("medium", "Info.plist", "shows the app's Documents folder to a connected computer", "Remove UIFileSharingEnabled, or keep sensitive files elsewhere.", "MASVS-STORAGE")


def analyse(data: Any, input_path: Optional[str] = None) -> Dict[str, Any]:
    d = data if isinstance(data, dict) else {}
    base = {"agent_slug": SLUG, "timestamp_utc": _now()}
    evidence = [{"source": SKILL, "ref": "control table"}, {"source": "https://mas.owasp.org/MASVS/", "ref": "OWASP MASVS control groups"}]
    if input_path:
        try:
            rel = Path(input_path).resolve().relative_to(REPO_ROOT).as_posix()
            evidence.insert(0, {"source": f"local://{rel}", "ref": "app configuration"})
        except ValueError:
            pass
    facts = d.get("facts") if isinstance(d.get("facts"), dict) else {}
    parts = [k for k in ("manifest", "network_config", "plist") if d.get(k)]
    if not parts and not facts:
        return {**base, "intent_type": "analyze", "action": "Supply the manifest, the Info.plist or stated facts; nothing was provided.",
                "rationale": "No app supplied, so nothing was reviewed. This is not a clean result.", "confidence": 0.3,
                "severity": "informational", "key_findings": ["No app supplied"], "evidence_references": evidence,
                "next_agents": [], "human_approval_required": False, "_exit": 0}
    findings: List[Dict[str, str]] = []
    unknown: List[str] = []

    def add(severity: str, where: str, issue: str, fix: str, group: str) -> None:
        findings.append({"severity": severity, "where": where, "issue": issue, "fix": fix, "masvs": group})

    for part in parts:
        text = str(d[part])
        try:
            check_manifest(text, d, add, unknown) if part == "manifest" else check_network(text, d, add) if part == "network_config" else check_plist(text, add)
        except ValueError as exc:
            unknown.append(f"{part} ({exc})")
        for pattern, kind, severity in KEYS:
            if re.search(pattern, text):
                add(severity, part, f"contains {kind} (value not shown)", "Restrict the key to this app." if severity == "low" else "Revoke it, then move it to the server.", "MASVS-CRYPTO")
    for key, (bad, severity, issue, fix, group) in FACTS.items():
        if facts.get(key) is None:
            unknown.append(key)
        elif facts[key] is bad:
            add(severity, "code", issue, fix, group)
    findings.sort(key=lambda f: -RANK[f["severity"]])
    top = findings[0]["severity"] if findings else "informational"
    counts = {s: sum(f["severity"] == s for f in findings) for s in ("critical", "high", "medium", "low")}
    app = str(d.get("app") or "the app")
    if RANK[top] >= 3:
        action = f"Hold the release of {app}. Fix {findings[0]['where']} first: {findings[0]['fix']}"
    elif findings:
        action = f"Fix {findings[0]['where']} in the next release: {findings[0]['fix']}"
    elif unknown:
        action = "Answer the open points before release: nothing stated fails, but some points were not checked."
    else:
        action = "No change needed. Repeat the review when a permission, a link or a library changes."
    key = [f"{f['severity']} {f['where']}: {f['issue']}" for f in findings[:10]]
    key += [f"{len(findings) - 10} further finding(s) in the findings list"] if len(findings) > 10 else []
    key += [f"Not checked: {', '.join(unknown)}"] if unknown else []
    secret = any("value not shown" in f["issue"] and f["severity"] != "low" or f["issue"].startswith("ships a secret") for f in findings)
    return {**base, "intent_type": "analyze", "action": action,
            "rationale": (f"Found {counts['critical']} critical, {counts['high']} high, {counts['medium']} medium and {counts['low']} low finding(s). "
                          f"{len(unknown)} point(s) were not stated or not readable and count as unknown, not as passed. The app was not run."),
            "confidence": round(max(0.5, 0.9 - 0.04 * len(unknown)), 2), "severity": top, "key_findings": key or ["Every stated point passes"],
            "evidence_references": evidence,
            "next_agents": [a for a, on in (("secrets-exposure", secret), ("api-security", any(f["masvs"] == "MASVS-AUTH" for f in findings)), ("appsec-code-review", bool(findings) or bool(unknown))) if on],
            "human_approval_required": secret, "affected_assets": sorted({f["where"] for f in findings}), "findings": findings, "unknown": unknown,
            "_exit": 2 if top == "critical" else 1 if RANK[top] >= 2 else 0}


def main() -> int:
    ap = argparse.ArgumentParser(description="USAP mobile-app-security")
    ap.add_argument("--manifest", help="AndroidManifest.xml in text form")
    ap.add_argument("--network-config", help="Android network security config")
    ap.add_argument("--plist", help="iOS Info.plist in XML form")
    ap.add_argument("--build", choices=["release", "debug"])
    ap.add_argument("--input", help="JSON with file contents and stated facts")
    ap.add_argument("--output", choices=["json", "text"], default="text")
    args = ap.parse_args()
    data: Any = {}
    try:
        if args.input:
            data = json.loads(Path(args.input).read_text(encoding="utf-8"))
        for key in ("manifest", "network_config", "plist"):
            if getattr(args, key) and isinstance(data, dict):
                data[key] = Path(getattr(args, key)).read_text(encoding="utf-8", errors="replace")
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.build and isinstance(data, dict):
        data["build"] = args.build
    payload = analyse(data, args.input)
    code = payload.pop("_exit")
    if args.output == "json":
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(f"{SLUG}: {payload['severity']}\n{payload['action']}")
        print("\n".join(f"- {k}" for k in payload["key_findings"]))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
