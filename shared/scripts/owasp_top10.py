#!/usr/bin/env python3
"""OWASP Top 10:2025 taxonomy, shared by every skill that emits an OWASP code.

A bare code such as "A03" means different things in different editions
(Injection in 2021, Software Supply Chain Failures in 2025). Skills hand codes to
each other, so all of them must agree on one edition. That edition is 2025; codes
from 2021 scanners are translated by normalise().

CWE lists are the "List of Mapped CWEs" of each category page in
https://github.com/OWASP/Top10/tree/master/2025/docs/en (retrieved 2026-12-26).

  python3 shared/scripts/owasp_top10.py --code A03 --edition 2021
  python3 shared/scripts/owasp_top10.py --cwe CWE-918

Stdlib only.
"""
from __future__ import annotations

import argparse
import json
import re
from typing import Any, Dict, Optional

EDITION = "2025"
SOURCE_URL = "https://owasp.org/Top10/2025/"

# code -> (name, CWE ids)
CATEGORIES = {
    "A01": ("Broken Access Control", (
        22, 23, 36, 59, 61, 65, 200, 201, 219, 276, 281, 282, 283, 284, 285, 352,
        359, 377, 379, 402, 424, 425, 441, 497, 538, 540, 548, 552, 566, 601, 615,
        639, 668, 732, 749, 862, 863, 918, 922, 1275,
    )),
    "A02": ("Security Misconfiguration", (
        5, 11, 13, 15, 16, 260, 315, 489, 526, 547, 611, 614, 776, 942, 1004, 1174,
    )),
    "A03": ("Software Supply Chain Failures", (
        447, 1035, 1104, 1329, 1357, 1395,
    )),
    "A04": ("Cryptographic Failures", (
        261, 296, 319, 320, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331,
        332, 334, 335, 336, 337, 338, 340, 342, 347, 523, 757, 759, 760, 780, 916,
        1240, 1241,
    )),
    "A05": ("Injection", (
        20, 74, 76, 77, 78, 79, 80, 83, 86, 88, 89, 90, 91, 93, 94, 95, 96, 97, 98,
        99, 103, 104, 112, 113, 114, 115, 116, 129, 159, 470, 493, 500, 564, 610,
        643, 644, 917,
    )),
    "A06": ("Insecure Design", (
        73, 183, 256, 266, 269, 286, 311, 312, 313, 316, 362, 382, 419, 434, 436,
        444, 451, 454, 472, 501, 522, 525, 539, 598, 602, 628, 642, 646, 653, 656,
        657, 676, 693, 799, 807, 841, 1021, 1022, 1125,
    )),
    "A07": ("Authentication Failures", (
        258, 259, 287, 288, 289, 290, 291, 293, 294, 295, 297, 298, 299, 300, 302,
        303, 304, 305, 306, 307, 308, 309, 346, 350, 384, 521, 613, 620, 640, 798,
        940, 941, 1390, 1391, 1392, 1393,
    )),
    "A08": ("Software or Data Integrity Failures", (
        345, 353, 426, 427, 494, 502, 506, 509, 565, 784, 829, 830, 915, 926,
    )),
    "A09": ("Security Logging and Alerting Failures", (
        117, 221, 223, 532, 778,
    )),
    "A10": ("Mishandling of Exceptional Conditions", (
        209, 215, 234, 235, 248, 252, 274, 280, 369, 390, 391, 394, 396, 397, 460,
        476, 478, 484, 550, 636, 703, 754, 755, 756,
    )),
}

# 2021 A10 (SSRF) was merged into A01; 2021 A06 was widened into A03.
FROM_2021 = {
    "A01": "A01", "A02": "A04", "A03": "A05", "A04": "A06", "A05": "A02",
    "A06": "A03", "A07": "A07", "A08": "A08", "A09": "A09", "A10": "A01",
}

_CWE_TO_CODE = {cwe: code for code, (_n, cwes) in CATEGORIES.items() for cwe in cwes}
_CODE_RE = re.compile(r"\bA(0[1-9]|10)\b(?:\s*[:\-_ ]\s*(20\d\d))?", re.IGNORECASE)


def category_for_cwe(cwe: Any) -> Optional[str]:
    """2025 category code for a CWE id ("CWE-89", 89), or None when unmapped."""
    m = re.search(r"\d+", str(cwe or ""))
    return _CWE_TO_CODE.get(int(m.group())) if m else None


def name(code: str) -> str:
    return CATEGORIES[code][0] if code in CATEGORIES else "Unclassified"


def normalise(raw: Any, edition: Any = None, cwe: Any = None) -> Dict[str, Any]:
    """Resolve a reported category to its 2025 code.

    The edition comes from the code itself ("A03:2021"), then from `edition`.
    With neither, a CWE that contradicts the code under 2025 but agrees with it
    under 2021 identifies a 2021 code. Otherwise 2025 is assumed.

    Returns {"code": 2025 code or "?", "edition": edition read, "note": str|None}.
    """
    m = _CODE_RE.search(str(raw or ""))
    by_cwe = category_for_cwe(cwe)
    if not m:
        if by_cwe:
            return {"code": by_cwe, "edition": EDITION, "note": f"derived from {cwe}"}
        return {"code": "?", "edition": None, "note": None}
    code = "A" + m.group(1)
    read = m.group(2) or (str(edition) if edition else None)
    note = None
    if read is None and by_cwe and by_cwe != code and FROM_2021[code] == by_cwe:
        read, note = "2021", f"read as 2021 because {cwe} maps to {by_cwe} in 2025"
    if read == "2021":
        new = FROM_2021[code]
        return {"code": new, "edition": "2021", "note": note or f"{code}:2021 is {new}:2025"}
    if read not in (None, EDITION):
        return {"code": "?", "edition": read, "note": f"unsupported OWASP edition {read}"}
    return {"code": code, "edition": EDITION, "note": None}


def main() -> int:
    ap = argparse.ArgumentParser(description="OWASP Top 10:2025 lookup")
    ap.add_argument("--code")
    ap.add_argument("--edition", choices=["2021", "2025"])
    ap.add_argument("--cwe")
    a = ap.parse_args()
    if not (a.code or a.cwe):
        ap.error("give --code or --cwe")
    r = normalise(a.code, a.edition, a.cwe)
    r["name"] = name(r["code"])
    print(json.dumps(r, indent=2))
    return 0 if r["code"] != "?" else 1


if __name__ == "__main__":
    raise SystemExit(main())
