#!/usr/bin/env python3
"""Regression tests for the shared scope matcher, OWASP taxonomy and their users."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "shared" / "scripts"))
import owasp_top10  # noqa: E402
import scope_match  # noqa: E402


def run(tool: str, payload: dict):
    with tempfile.TemporaryDirectory() as tmp:
        f = Path(tmp) / "in.json"
        f.write_text(json.dumps(payload), encoding="utf-8")
        r = subprocess.run([sys.executable, str(ROOT / tool), "--input", str(f), "--output", "json"],
                           capture_output=True, text=True, timeout=60)
    return r.returncode, json.loads(r.stdout)


class Scope(unittest.TestCase):
    def test_in_scope(self):
        for target in ("example.com", "app.example.com", "https://app.example.com:8443/login", "EXAMPLE.com."):
            self.assertTrue(scope_match.in_scope(target, ["example.com"]), target)
        self.assertTrue(scope_match.in_scope("a.example.com", ["*.example.com"]))
        self.assertTrue(scope_match.in_scope("api-eu.example.com", ["api-*.example.com"]))
        self.assertTrue(scope_match.in_scope("10.0.0.7", ["10.0.0.0/24"]))

    def test_lookalikes_are_refused(self):
        for target in ("evilexample.com", "example.com.attacker.net", "https://attacker.net/example.com",
                       "https://example.com@attacker.net/", "", "11.2.3.4"):
            self.assertFalse(scope_match.in_scope(target, ["example.com", "1.2.3.4"]), target)

    def test_exclusion_wins_and_empty_scope_denies(self):
        self.assertFalse(scope_match.in_scope("pay.example.com", ["example.com"], ["pay.example.com"]))
        self.assertFalse(scope_match.in_scope("example.com", []))
        self.assertFalse(scope_match.in_scope("example.com", [""]))

    def test_tools_refuse_lookalikes(self):
        code, p = run("pentest/web-app-pentest/scripts/web-app-pentest_tool.py",
                      {"target": "example.com.attacker.net", "scope": ["example.com"]})
        self.assertEqual((code, p["intent_type"]), (2, "block"))
        for slug in ("credential-attacks", "web-enumeration"):
            code, p = run(f"red-team/{slug}/scripts/{slug}_tool.py",
                          {"target": "evilexample.com", "authorized": True, "scope": {"in_scope": ["example.com"]}})
            self.assertEqual((code, p["intent_type"]), (2, "block"), slug)


class ScopeEnforcer(unittest.TestCase):
    SCOPE = {"in_scope": ["*.example.com", "10.0.0.0/24", "shop.test/app"],
             "out_of_scope": ["admin.example.com", "api.example.com/internal"]}

    def verdict(self, target, scope=None):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "scope.json"
            if scope is not False:
                f.write_text(json.dumps(scope or self.SCOPE), encoding="utf-8")
            r = subprocess.run([sys.executable, str(ROOT / "shared/scripts/bb_scope_enforcer.py"),
                                "--target", target, "--scope-file", str(f)],
                               capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=30)
        status = json.loads(r.stdout)["scope_status"]
        self.assertEqual(r.returncode == 0, status == "in_scope")
        return status

    def test_allowed(self):
        for t in ("api.example.com", "https://api.example.com:8443/v1", "10.0.0.7", "https://shop.test/app/cart"):
            self.assertEqual(self.verdict(t), "in_scope", t)

    def test_refused(self):
        for t in ("https://evil.net/x.example.com", "evilexample.com", "example.com", "10.0.1.7",
                  "shop.test/application", "shop.test/app/../admin", "https://api.example.com@evil.net/"):
            self.assertEqual(self.verdict(t), "not_in_scope", t)

    def test_exclusions_cover_urls_and_subdomains(self):
        for t in ("https://admin.example.com/login", "old.admin.example.com", "api.example.com/%69nternal/x"):
            self.assertEqual(self.verdict(t), "out_of_scope", t)

    def test_no_rules_authorise_nothing(self):
        self.assertEqual(self.verdict("api.example.com", {"program": "x"}), "not_in_scope")
        self.assertEqual(self.verdict("api.example.com", False), "not_in_scope")


class Owasp(unittest.TestCase):
    def test_ten_categories_and_unique_cwes(self):
        self.assertEqual(sorted(owasp_top10.CATEGORIES), [f"A{i:02d}" for i in range(1, 11)])
        cwes = [c for _n, ids in owasp_top10.CATEGORIES.values() for c in ids]
        self.assertEqual(len(cwes), len(set(cwes)))

    def test_editions(self):
        n = owasp_top10.normalise
        self.assertEqual(n("A03:2021")["code"], "A05")
        self.assertEqual(n("A03:2025")["code"], "A03")
        self.assertEqual(n("a10", "2021")["code"], "A01")
        self.assertEqual(n("A03")["code"], "A03")
        self.assertEqual(n("A03", None, "CWE-89")["code"], "A05")
        self.assertEqual(n(None, None, "CWE-918")["code"], "A01")
        self.assertEqual(n("A03:2017")["code"], "?")

    def test_scanners_on_different_editions_deduplicate(self):
        _c, p = run("appsec-devsecops/sast-dast-coordinator/scripts/sast-dast-coordinator_tool.py", {"findings": [
            {"tool": "a", "kind": "sast", "owasp": "A03:2021", "location": "x.py:1", "severity": "high"},
            {"tool": "b", "kind": "dast", "owasp": "A05:2025", "location": "x.py:1", "severity": "high"}]})
        self.assertEqual([(f["owasp"], f["dast_confirmed"]) for f in p["findings"]], [("A05", True)])

    def test_classifier_uses_2025_categories(self):
        tool = "webapp-security/owasp-top10-classifier/scripts/owasp-top10-classifier_tool.py"
        cases = [("SQL injection in search", "CWE-89", "A05"), ("SSRF reaches the metadata endpoint", "CWE-918", "A01"),
                 ("Outdated component with CVE-2021-44228", "CWE-1395", "A03"), ("Weak hash MD5", "CWE-328", "A04"),
                 ("Unhandled exception prints a stack trace", "CWE-209", "A10")]
        for desc, cwe, want in cases:
            _c, p = run(tool, {"description": desc, "cwe_id": cwe})
            self.assertTrue(p["key_findings"][0].startswith(want), (desc, p["key_findings"]))

    def test_classifier_matches_words_not_fragments(self):
        _c, p = run("webapp-security/owasp-top10-classifier/scripts/owasp-top10-classifier_tool.py",
                    {"description": "A random machine is slow"})
        self.assertEqual(p["severity"], "informational")


if __name__ == "__main__":
    unittest.main()
