"""PACT programme-contribution tests (docs/pact-plan.md Phase A).

Covers data/pact-map.json integrity, the report section it drives, and the
selftest integrity checks. Console byte-parity for the same section is
asserted by the e2e TestDeepParity suite.
"""

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import cypqcready
from cypqcready import cli, load_pact_map
from cypqcready.emit_report import emit as emit_report
from cypqcready.engine import Engine

DEMO = Path(__file__).resolve().parents[2] / "examples" / "demo-app"


def _demo_inventory():
    from cypqcready import load_registry, load_rules, load_vulndb
    engine = Engine(load_registry(), load_rules(), load_vulndb())
    findings, stats = engine.scan_root(str(DEMO))
    return engine.build_inventory(findings, stats, "2026-12-23T00:00:00Z")


class TestPactMap(unittest.TestCase):
    def setUp(self):
        self.map = load_pact_map()

    def test_meta_and_structure(self):
        for field in ("name", "version", "source", "rights",
                      "propertyPrefix", "disclaimer"):
            self.assertIn(field, self.map["meta"])
        self.assertEqual(
            set(self.map["pillars"]),
            {"govern", "assess-plan", "implement-retire", "maintain-adapt"})

    def test_all_23_activities_unique(self):
        acts = self.map["activities"]
        self.assertEqual(len(acts), 23)
        ids = [a["id"] for a in acts]
        self.assertEqual(len(ids), len(set(ids)))
        for a in acts:
            self.assertTrue(a["id"].startswith("pact.activity."))
            self.assertRegex(a["section"], r"^\d+\.\d+$")
            self.assertTrue(a["title"].strip())
            self.assertTrue(a["detail"].strip())
            self.assertIn(a["pillar"], self.map["pillars"])

    def test_contribution_tokens_are_defined(self):
        for a in self.map["activities"]:
            for token in a["contributes"]:
                self.assertIn(token, self.map["features"],
                              f"{a['id']}: undefined feature {token!r}")

    def test_every_pillar_has_activities(self):
        by_pillar = {a["pillar"] for a in self.map["activities"]}
        self.assertEqual(by_pillar, set(self.map["pillars"]))

    def test_rights_position_stated_original(self):
        # Licensing guard (docs/pact-plan.md §7): the manual is
        # All Rights Reserved — the map must state that it references but
        # does not redistribute the framework.
        self.assertIn("All Rights Reserved", self.map["meta"]["rights"])
        self.assertIn("redistributes none", self.map["meta"]["rights"])


class TestReportSection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inventory = _demo_inventory()
        cls.report = emit_report(cls.inventory)

    def test_section_present_with_count(self):
        self.assertIn("## PACT programme contribution", self.report)
        contributing = sum(1 for a in load_pact_map()["activities"]
                           if a["contributes"])
        self.assertIn(f"evidence to {contributing} of them", self.report)

    def test_contributing_activities_listed(self):
        for a in load_pact_map()["activities"]:
            row = f"| {a['title']} ({a['section']}) |"
            if a["contributes"]:
                self.assertIn(row, self.report)
                for token in a["contributes"]:
                    self.assertIn(token, self.report)
            else:
                self.assertNotIn(row, self.report)

    def test_pillar_grouping_in_framework_order(self):
        order = ["Govern the transition", "Assess and plan",
                 "Implement and retire", "Maintain and adapt"]
        pos = [self.report.index(h) for h in order]
        self.assertEqual(pos, sorted(pos))

    def test_deterministic(self):
        self.assertEqual(emit_report(self.inventory),
                         emit_report(self.inventory))

    def test_links_to_plan_and_guide(self):
        self.assertIn("docs/pact-plan.md", self.report)
        self.assertIn("docs/pact-companion.md", self.report)

    def test_map_unavailable_fallback(self):
        # Missing package data must not crash the report: both data-driven
        # sections (CERT-In + PACT) catch read failures and emit a notice.
        with mock.patch.object(Path, "read_text",
                               side_effect=OSError("gone")):
            report = emit_report(self.inventory)
        self.assertIn("PACT activity map", report)
        self.assertIn("not", report)


class TestSelftestIntegrity(unittest.TestCase):
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_selftest_covers_pact_map(self):
        code, out, _ = self.run_cli(["selftest"])
        self.assertEqual(code, 0)
        self.assertIn("selftest: OK", out)

    def test_broken_map_detected(self):
        # The CLI imports load_pact_map from the package at call time, so
        # patching cypqcready.load_pact_map intercepts it. A duplicate id,
        # an unknown pillar and an undefined feature must each be reported
        # and flip the exit code to 1.
        pact = load_pact_map()

        def broken():
            data = json.loads(json.dumps(pact))
            dup = dict(data["activities"][0])
            dup["id"] = data["activities"][1]["id"]  # duplicate an existing id
            dup["pillar"] = "nonexistent"
            dup["contributes"] = ["not-a-feature"]
            data["activities"].append(dup)
            return data

        with mock.patch.object(cypqcready, "load_pact_map", broken):
            code, out, _ = self.run_cli(["selftest"])
        self.assertEqual(code, 1)
        self.assertIn("pact-map: duplicate activity id", out)
        self.assertIn("references unknown pillar", out)
        self.assertIn("references undefined features", out)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
