#!/usr/bin/env python3
"""Decide whether a target host is covered by an engagement scope.

Used by every skill that must refuse unauthorised targets. Hosts are compared
label by label. A substring or plain suffix test is unsafe: with scope
"example.com" it also authorises "evilexample.com" and "example.com.attacker.net".

Rules: a host covers itself and its subdomains; "*.host" the same; other glob
patterns ("api-*.example.com") and CIDR ranges are supported. An out-of-scope
rule always wins. No rules, or a target without a host, means not in scope.

  python3 shared/scripts/scope_match.py --target app.example.com --in-scope example.com

Exit 0 in scope, 1 not in scope. Stdlib only.
"""
from __future__ import annotations

import argparse
import fnmatch
import ipaddress
from typing import Any, Iterable, Optional
from urllib.parse import urlsplit


def host_of(value: Any) -> str:
    """Host part of a URL, host:port or bare host; "" when there is none."""
    raw = str(value or "").strip().lower()
    try:
        host = urlsplit(raw if "://" in raw else f"//{raw}").hostname
    except ValueError:
        return ""
    return (host or "").rstrip(".")


def _covers(rule: Any, host: str) -> bool:
    text = str(rule or "").strip().lower()
    try:
        return ipaddress.ip_address(host) in ipaddress.ip_network(text, strict=False)
    except ValueError:
        pass  # not an address against an address range: compare as names
    allowed = host_of(text)
    if allowed.startswith("*."):
        allowed = allowed[2:]
    if not allowed:
        return False
    if any(c in allowed for c in "*?["):
        return fnmatch.fnmatchcase(host, allowed)
    return host == allowed or host.endswith("." + allowed)


def in_scope(target: Any, allowed: Optional[Iterable[Any]], excluded: Optional[Iterable[Any]] = None) -> bool:
    host = host_of(target)
    if not host or any(_covers(r, host) for r in excluded or []):
        return False
    return any(_covers(r, host) for r in allowed or [])


def main() -> int:
    ap = argparse.ArgumentParser(description="Engagement scope check")
    ap.add_argument("--target", required=True)
    ap.add_argument("--in-scope", nargs="+", required=True)
    ap.add_argument("--out-of-scope", nargs="*", default=[])
    a = ap.parse_args()
    ok = in_scope(a.target, a.in_scope, a.out_of_scope)
    print("in scope" if ok else "not in scope")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
