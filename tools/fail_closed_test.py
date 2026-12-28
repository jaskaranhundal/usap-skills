#!/usr/bin/env python3
"""Safety gates must block on input they cannot read, never wave it through.

    python3 tools/fail_closed_test.py
"""
from __future__ import annotations

import copy
import importlib.util
import json
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def load(domain: str, slug: str):
    path = REPO / domain / slug / "scripts" / f"{slug}_tool.py"
    spec = importlib.util.spec_from_file_location(slug.replace("-", "_"), path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def fixture(slug: str) -> dict:
    return json.loads((REPO / "tests" / "fixtures" / f"{slug}-input.json").read_text(encoding="utf-8"))


class Guardrail(unittest.TestCase):
    tool = load("platform-ai", "guardrail")

    def result(self, **changes):
        """Evaluate the cleared fixture with top-level changes; None removes a key."""
        t = copy.deepcopy(fixture("guardrail"))
        for key, value in changes.items():
            if value is None:
                t.pop(key, None)
            else:
                t[key] = value
        p = self.tool.analyse(t)
        self.assertEqual(p["_exit"], 0 if p["guardrail_result"] == "cleared" else 2)
        return p["guardrail_result"]

    def approval(self, **changes):
        return {**fixture("guardrail")["approval"], **changes}

    def test_valid_requests_still_clear(self):
        self.assertEqual(self.result(), "cleared")
        self.assertEqual(self.tool.analyse({"recommendation_id": "R", "mutating": False})["guardrail_result"], "cleared")

    def test_undeclared_mutating_is_not_read_only(self):
        for value in (None, "true", "false", 0, 1):
            self.assertEqual(self.result(mutating=value), "blocked_invalid_schema", value)

    def test_unknown_schema_values_block(self):
        self.assertEqual(self.result(recommendation_id=None), "blocked_invalid_schema")
        self.assertEqual(self.result(mutating_category="tidy_up"), "blocked_invalid_schema")
        for value in (None, "everything"):
            self.assertEqual(self.result(blast_radius=value), "blocked_invalid_schema", value)

    def test_approval_must_be_present_and_current(self):
        self.assertEqual(self.result(approval="yes"), "blocked_missing_approval")
        self.assertEqual(self.result(approval=self.approval(present="false")), "blocked_missing_approval")
        self.assertEqual(self.result(approval={"present": True, "approver_role": "ciso"}), "blocked_approval_expired")

    def test_separation_of_duties_needs_both_names(self):
        for changes in ({"invoker": None}, {"approver": None}, {"approver": " Analyst.Jane "}):
            self.assertEqual(self.result(**changes), "blocked_separation_of_duties", changes)


class ToolExecutionBroker(unittest.TestCase):
    tool = load("platform-ai", "tool-execution-broker")

    def test_all_true_authorizes(self):
        self.assertEqual(self.tool.analyse(fixture("tool-execution-broker"))["broker_result"], "authorized")

    def test_only_literal_true_passes(self):
        for name, reason in self.tool.CHECKS:
            for value in ("false", "true", 1, None):
                t = fixture("tool-execution-broker")
                t["checks"][name] = value
                p = self.tool.analyse(t)
                self.assertEqual((p["broker_result"], p["_exit"]), (reason, 2), (name, value))

    def test_missing_recommendation_id_blocks(self):
        t = fixture("tool-execution-broker")
        del t["recommendation_id"]
        p = self.tool.analyse(t)
        self.assertEqual((p["broker_result"], p["_exit"]), ("blocked: missing_approval", 2))


class RedTeam(unittest.TestCase):
    def test_unknown_action_needs_approval(self):
        for slug in ("red-team-operations", "red-team-planner"):
            p = load("red-team", slug).analyse({"actions": ["dump_production_credentials"]})
            self.assertTrue(p["human_approval_required"], slug)
            self.assertGreater(p["_exit"], 0, slug)

    def test_safe_exploitation_runs_only_in_a_named_lab(self):
        analyse = load("red-team", "safe-exploitation").analyse
        for request in ({"requested_action": "poc_exploit"},
                        {"requested_action": "run_ransomware", "environment": "production"}):
            self.assertEqual(analyse(request)["_exit"], 2, request)
        lab = analyse({"requested_action": "run_ransomware", "environment": "lab"})
        self.assertTrue(lab["human_approval_required"])
        self.assertEqual(analyse(fixture("safe-exploitation"))["_exit"], 1)
        self.assertEqual(analyse({"requested_action": "exploitation_plan"})["_exit"], 0)

    def test_ai_red_teaming_needs_literal_authorization(self):
        analyse = load("red-team", "ai-red-teaming").analyse
        self.assertEqual(analyse({**fixture("ai-red-teaming"), "authorized": "false"})["intent_type"], "block")


if __name__ == "__main__":
    unittest.main(verbosity=1)
