#!/usr/bin/env python3
"""phishing-triage_tool.py

Triages one reported message: scores the signs in the SKILL.md table, gives a
verdict, and turns what the user already did into response steps. It never opens
a link or an attachment, and never looks anything up. Emits the USAP payload.

  python3 phishing-triage_tool.py --eml message.eml --input context.json --output json
  python3 phishing-triage_tool.py --input case.json --output json

Input (see tests/fixtures/phishing-triage-input.json), every key optional:
{org_domains[], partner_domains[], protected_names[], trusted_authserv, recipients,
user_actions[]: opened|clicked|replied|opened_attachment|entered_credentials|
approved_mfa|entered_device_code|ran_file|paid,
message: {from, from_name, reply_to, subject, body, auth {dmarc: pass|fail|none},
links[]: {text, href}, attachments[]: {name}}}

With --eml the message comes from the file. Its Authentication-Results header
counts only when `trusted_authserv` names the server that wrote it, because a
sender can add that header too.

Exit codes: 0 nothing at medium or above; 1 high or medium; 2 critical. Stdlib only.
"""
from __future__ import annotations

import argparse
import email
import email.policy
import hashlib
import json
import re
import sys
import unicodedata
from datetime import datetime, timezone
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

SLUG = "phishing-triage"
SKILL = f"local://detection/{SLUG}/SKILL.md"
REPO_ROOT = Path(__file__).resolve().parents[3]
RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}
FREE_MAIL = {"gmail.com", "outlook.com", "hotmail.com", "yahoo.com", "icloud.com", "proton.me", "protonmail.com", "gmx.de", "gmx.net", "web.de", "aol.com"}
RUNS_CODE = {"exe", "scr", "com", "js", "jse", "vbs", "vbe", "wsf", "hta", "lnk", "bat", "cmd", "ps1", "msi", "jar", "iso", "img", "vhd", "one", "cpl", "reg"}
MACROS = {"docm", "xlsm", "pptm", "dotm", "xlam", "xll", "doc", "xls"}
WEB_PAGE = {"html", "htm", "shtml", "xhtml", "svg", "mht"}

# (pattern, weight, sign). English and German; other languages need a person or the model.
LANGUAGE = [
    (r"microsoft\.com/(devicelogin|link)|\bdevice code\b|\benter (this|the) code\b|\bger[äa]tecode\b", 5, "asks the reader to enter a device code"),
    (r"\b(new|changed?|updated?|neue|ge[äa]nderte)\b.{0,30}\b(bank (details|account)|account number|iban|bankverbindung|kontoverbindung)\b", 3, "announces new bank details"),
    (r"\b(gift ?cards?|wire transfer|urgent payment|geschenkkarten?|eil[üu]berweisung)\b", 2, "asks for a payment"),
    (r"\b(verify|confirm|update|validate|re-?activate|best[äa]tigen|verifizieren|aktualisieren)\b.{0,40}\b(password|account|identity|credentials|mailbox|passwort|konto|identit[äa]t|zugangsdaten|postfach)\b", 1, "asks to verify an account"),
    (r"\b(scan)\b.{0,25}\bqr\b|\bqr[- ]?code\b.{0,25}\bscann?en\b", 2, "asks to scan a QR code"),
    (r"\b(urgent|immediately|within \d+ hours|suspended|final notice|dringend|sofort|umgehend|gesperrt|letzte mahnung)\b", 1, "applies time pressure"),
    (r"\b(keep this (confidential|between us)|do not (call|tell)|don't (call|tell)|vertraulich behandeln|nicht anrufen)\b", 2, "asks for secrecy"),
    (r"\b(archive|file|attachment|zip|archiv|datei)\b.{0,30}\b(password|passwort)\b\s*(is|:|lautet)", 2, "gives the password for an attached archive"),
    (r"\b(call|rufen sie)\b.{0,60}\+?\d[\d ()-]{7,}.{0,80}\b(cancel|refund|charge|stornieren|erstattung)\b", 2, "asks to phone a number about a charge"),
]
RESPONSE = {
    "entered_credentials": "reset the password, revoke all sessions, then check MFA methods, inbox rules and app grants",
    "approved_mfa": "revoke all sessions and re-register MFA after confirming who the person is",
    "entered_device_code": "revoke all refresh tokens now; a password reset alone does not end that session",
    "ran_file": "isolate the device from the network and keep it powered on",
    "opened_attachment": "check the device for new processes since the attachment was opened",
    "paid": "phone the bank at once and ask for a recall, using a number you already had",
    "clicked": "check sign-in and proxy logs for that user since the click",
    "replied": "tell the user to stop the conversation and list what was shared",
}
HARM = ("paid", "ran_file", "entered_device_code", "entered_credentials", "approved_mfa")


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def defang(text: str) -> str:
    return re.sub(r"^http", "hxxp", str(text), flags=re.I).replace(".", "[.]")


def host_of(url: str) -> str:
    try:
        return (urlsplit(url if "://" in url else f"//{url}").hostname or "").rstrip(".").lower()
    except ValueError:
        return ""


def _within(host: str, domains: List[str]) -> bool:
    return any(host == d or host.endswith("." + d) for d in domains)


def _skeleton(label: str) -> str:
    """Fold characters that look alike, so that rn/m, 0/o, 1/l and accents compare equal."""
    if label.startswith("xn--"):
        try:
            label = label[4:].encode("ascii").decode("punycode")
        except (UnicodeError, ValueError):
            pass
    label = label.translate(str.maketrans("аеорсухіјѕӏ", "aeopcyxijsl"))
    label = "".join(c for c in unicodedata.normalize("NFKD", label) if not unicodedata.combining(c))
    return label.replace("rn", "m").replace("vv", "w").translate(str.maketrans("0135i", "olesl"))


def _one_edit(a: str, b: str) -> bool:
    """True when one insertion, deletion, substitution or swap of neighbours turns a into b."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    i = next((n for n, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
    if len(a) == len(b):
        return a[i + 1:] == b[i + 1:] or (a[i:i + 2] == b[i:i + 2][::-1] and a[i + 2:] == b[i + 2:])
    return a[i + 1:] == b[i:] or a[i:] == b[i + 1:]


def lookalike(host: str, domains: List[str]) -> Optional[str]:
    """The domain that `host` imitates, or None."""
    if not host or _within(host, domains):
        return None
    labels = host.split(".")
    for domain in domains:
        name = domain.split(".")[0]
        if f".{domain}." in f".{host}.":
            return domain
        if len(name) < 4:
            continue
        for label in labels[:-1]:
            same = _skeleton(label) == _skeleton(name)
            if same or (len(name) >= 6 and _one_edit(_skeleton(label), _skeleton(name))) or name in label.split("-")[:-1] + label.split("-")[1:]:
                return domain
    return None


class _Links(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: List[Dict[str, str]] = []
        self.text: List[str] = []
        self.images = 0
        self._href: Optional[str] = None
        self._anchor: List[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("script", "style"):
            self._skip += 1
        elif tag == "img":
            self.images += 1
        elif tag == "a" and a.get("href"):
            self._href, self._anchor = a["href"], []
        elif tag == "form" and a.get("action"):
            self.links.append({"text": "(form)", "href": a["action"]})

    def handle_endtag(self, tag):
        if tag in ("script", "style"):
            self._skip = max(0, self._skip - 1)
        elif tag == "a" and self._href:
            self.links.append({"text": "".join(self._anchor).strip(), "href": self._href})
            self._href = None

    def handle_data(self, data):
        if not self._skip:
            self.text.append(data)
            if self._href:
                self._anchor.append(data)


def read_eml(raw: bytes, trusted_authserv: Optional[str]) -> Dict[str, Any]:
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    name, sender = parseaddr(str(msg.get("From", "")))
    out: Dict[str, Any] = {"from": sender, "from_name": name, "reply_to": parseaddr(str(msg.get("Reply-To", "")))[1],
                           "subject": str(msg.get("Subject", "")), "links": [], "attachments": [], "auth": {}}
    for header in msg.get_all("Authentication-Results") or []:
        server, _, results = str(header).partition(";")
        if trusted_authserv and server.split()[:1] == [trusted_authserv]:
            out["auth"] = {k.lower(): v.lower() for k, v in re.findall(r"\b(spf|dkim|dmarc)=(\w+)", results, re.I)}
            break
    body: List[str] = []
    images = 0
    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        data = part.get_payload(decode=True) or b""
        if filename or part.get_content_disposition() == "attachment":
            out["attachments"].append({"name": filename or "unnamed", "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)})
        elif part.get_content_maintype() == "image":
            images += 1
        elif part.get_content_maintype() == "text":
            text = data.decode(part.get_content_charset() or "utf-8", errors="replace") if _known(part.get_content_charset()) else data.decode("utf-8", errors="replace")
            if part.get_content_subtype() == "html":
                parser = _Links()
                parser.feed(text)
                out["links"] += parser.links
                images += parser.images
                text = " ".join(parser.text)
            else:
                out["links"] += [{"text": "", "href": u} for u in re.findall(r"https?://[^\s<>\"')]+", text)]
            body.append(text)
    out["body"] = "\n".join(body)
    out["image_only"] = images > 0 and len(re.sub(r"\s+", " ", out["body"]).strip()) < 80
    return out


def _known(charset: Optional[str]) -> bool:
    try:
        "".encode(charset or "utf-8")
        return True
    except LookupError:
        return False


def signs(m: Dict[str, Any], ctx: Dict[str, Any]) -> List[Dict[str, Any]]:
    found: List[Dict[str, Any]] = []

    def add(weight: int, sign: str, ttp: str = "") -> None:
        if all(s["sign"] != sign for s in found):
            found.append({"weight": weight, "sign": sign, "attack": ttp})

    org = [str(d).lower() for d in ctx.get("org_domains") or []]
    known = org + [str(d).lower() for d in ctx.get("partner_domains") or []]
    sender = str(m.get("from") or "").rpartition("@")[2].lower()
    reply = str(m.get("reply_to") or "").rpartition("@")[2].lower()
    dmarc = str((m.get("auth") or {}).get("dmarc") or "").lower()

    if dmarc == "fail":
        add(3 if _within(sender, org) else 2, f"DMARC failed for {defang(sender)}, so the sender address is forged or misconfigured", "T1684.002")
    imitated = lookalike(sender, known)
    if imitated:
        add(3, f"sender domain {defang(sender)} imitates {imitated}", "T1684.001")
    name = str(m.get("from_name") or "").casefold()
    if sender and not _within(sender, org):
        for person in ctx.get("protected_names") or []:
            if str(person).casefold() in name:
                add(2, f"shows the name '{person}' but comes from outside ({defang(sender)})", "T1684.001")
        if any(d in name for d in org):
            add(2, "shows your domain in the sender name but comes from outside", "T1684.001")
    if reply and sender and reply != sender and not _within(reply, [sender]) and not _within(sender, [reply]):
        add(2 if reply in FREE_MAIL or lookalike(reply, known) else 1, f"replies go to another domain, {defang(reply)}")

    for link in m.get("links") or []:
        href = str(link.get("href") or "")
        if re.match(r"\s*(data|javascript):", href, re.I):
            add(3, "a link carries a page or script inside it", "T1566.002")
            continue
        host = host_of(href)
        if not host or href.lower().startswith(("mailto:", "tel:", "cid:")):
            continue
        shown = re.search(r"\b((?:[\w-]+\.)+[a-z]{2,})\b", str(link.get("text") or ""), re.I)
        target = lookalike(host, known)
        if target:
            add(3, f"link host {defang(host)} imitates {target}", "T1566.002")
        if shown and "@" not in link["text"] and not _within(host, [shown[1].lower()]) and not _within(shown[1].lower(), [host]):
            add(2, f"link shows {defang(shown[1].lower())} but goes to {defang(host)}", "T1566.002")
        if re.fullmatch(r"[\d.]+|\[?[0-9a-f:]+\]?", host) or "@" in urlsplit(href if "://" in href else f"//{href}").netloc:
            add(2, f"link hides its destination: {defang(host)}", "T1566.002")

    for a in m.get("attachments") or []:
        parts = str(a.get("name") or "").lower().strip().split(".")
        ext = parts[-1] if len(parts) > 1 else ""
        if ext in RUNS_CODE:
            add(3, f"attachment .{ext} runs code when opened", "T1566.001")
        elif ext in WEB_PAGE:
            add(2, f"attachment .{ext} opens as a web page, often a fake sign-in", "T1566.001")
        elif ext in MACROS:
            add(1, f"attachment .{ext} can contain macros", "T1566.001")
    text = f"{m.get('subject') or ''}\n{m.get('body') or ''}\n" + "\n".join(str(l.get("href") or "") for l in m.get("links") or [])
    for pattern, weight, sign in LANGUAGE:
        if re.search(pattern, text, re.I | re.S):
            add(weight, sign, "T1528" if "device code" in sign else "T1657" if "bank" in sign or "payment" in sign else "")
    if m.get("image_only"):
        add(1, "is almost only an image, which can hold a QR code that text filters miss")
    return sorted(found, key=lambda s: -s["weight"])


def analyse(ctx: Any, input_path: Optional[str] = None) -> Dict[str, Any]:
    ctx = ctx if isinstance(ctx, dict) else {}
    m = ctx.get("message") if isinstance(ctx.get("message"), dict) else {}
    actions = [a for a in RESPONSE if a in (ctx.get("user_actions") or [])]
    base = {"agent_slug": SLUG, "timestamp_utc": _now()}
    evidence = [{"source": SKILL, "ref": "sign table"}]
    if input_path:
        try:
            rel = Path(input_path).resolve().relative_to(REPO_ROOT).as_posix()
            evidence.insert(0, {"source": f"local://{rel}", "ref": "reported message"})
        except ValueError:
            pass
    if not any(m.get(k) for k in ("from", "subject", "body", "links", "attachments")) and not actions:
        return {**base, "intent_type": "analyze", "action": "Supply the reported message, best as the original .eml file; nothing was provided.",
                "rationale": "No message supplied, so nothing was analysed. This is not a clean result.", "confidence": 0.3,
                "severity": "informational", "key_findings": ["No message supplied"], "evidence_references": evidence,
                "next_agents": [], "human_approval_required": False, "_exit": 0}

    found = signs(m, ctx)
    score = sum(s["weight"] for s in found)
    strong = sum(s["weight"] >= 2 for s in found)
    verdict = "likely-phishing" if score >= 5 and strong else "suspicious" if score >= 2 else "no-signs-found"
    unknown = [text for missing, text in ((not (m.get("auth") or {}).get("dmarc"), "sender authentication"),
                                          (not ctx.get("org_domains"), "your own domains, so look-alikes cannot be seen"),
                                          ("user_actions" not in ctx, "what the user did")) if missing]
    harm = [a for a in HARM if a in actions]
    if harm:
        severity = "critical" if verdict == "likely-phishing" else "high"
    elif verdict == "likely-phishing":
        severity = "high"
    elif verdict == "suspicious":
        severity = "high" if {"clicked", "opened_attachment"} & set(actions) else "medium"
    else:
        severity = "medium" if actions and not {"opened"} >= set(actions) else "informational"
    respond = verdict == "likely-phishing" or bool(harm)
    steps = [RESPONSE[a] for a in (*harm, *(a for a in actions if a not in harm))]
    if respond and verdict == "likely-phishing":
        steps.append("after approval, remove the message from every mailbox and block its sender and links")
    if respond:
        action = "; ".join([steps[0][0].upper() + steps[0][1:], *steps[1:]]) + "."
    elif verdict == "suspicious":
        action = "Hold the message and confirm the request with the sender through a contact you already have."
    else:
        action = "No sign was found. If the message asks for money, access or data, still confirm it by another channel."
    key = [f"Verdict: {verdict} (score {score}, {len(found)} sign(s))"]
    key += [f"+{s['weight']} {s['sign']}" for s in found[:9]]
    key += [f"User action: {a.replace('_', ' ')}" for a in actions]
    key += [f"Not stated: {', '.join(unknown)}"] if unknown else []
    ttps = sorted({s["attack"] for s in found if s["attack"]})
    return {**base, "intent_type": "respond" if respond else "analyze", "action": action,
            "rationale": (f"{len(found)} sign(s) from the table add up to {score}: 5 or more with one strong sign is likely phishing, 2 to 4 is suspicious. "
                          "No link or attachment was opened. A passed authentication check proves the domain, not good intent."),
            "confidence": round(max(0.5, (0.9 if verdict == "likely-phishing" else 0.7) - 0.07 * len(unknown)), 2),
            "severity": severity, "key_findings": key, "evidence_references": evidence,
            "next_agents": [a for a, on in (("incident-classification", bool(harm)),
                                            ("malware-triage", bool(m.get("attachments")) and (verdict != "no-signs-found" or "ran_file" in actions)),
                                            ("saas-oauth-risk", bool({"entered_device_code", "approved_mfa", "entered_credentials"} & set(actions)))) if on],
            "human_approval_required": respond, "mitre_ttps": ttps, "verdict": verdict,
            "indicators": {"sender": defang(m.get("from") or ""), "hosts": sorted({defang(h) for h in (host_of(str(l.get("href") or "")) for l in m.get("links") or []) if h}),
                           "attachments": m.get("attachments") or []},
            "_exit": 2 if severity == "critical" else 1 if RANK[severity] >= 2 else 0}


def main() -> int:
    ap = argparse.ArgumentParser(description="USAP phishing-triage")
    ap.add_argument("--input", help="JSON case: context, and the message unless --eml is given")
    ap.add_argument("--eml", help="the reported message as an .eml file")
    ap.add_argument("--output", choices=["json", "text"], default="text")
    args = ap.parse_args()
    try:
        ctx = json.loads(Path(args.input).read_text(encoding="utf-8")) if args.input else {}
        if args.eml:
            ctx = {**ctx, "message": read_eml(Path(args.eml).read_bytes(), ctx.get("trusted_authserv"))}
    except (OSError, ValueError, AttributeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    payload = analyse(ctx, args.input)
    code = payload.pop("_exit")
    if args.output == "json":
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(f"{SLUG}: {payload['severity']}\n{payload['action']}")
        print("\n".join(f"- {k}" for k in payload["key_findings"]))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
