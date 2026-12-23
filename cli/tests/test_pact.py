"""PACT tests (docs/pact-plan.md): Phase A activity map + Phase B
programme context (estates/outcomes/uses/dependencies + attribution).

Console byte-parity for both is asserted by the e2e TestDeepParity suite
(plus a dedicated programme parity test).
"""

import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import pytest

import cypqcready
from cypqcready import cli, load_pact_map
from cypqcready import emit_cdx, emit_pactcore, emit_report
from cypqcready import pact as pact_mod
from cypqcready.engine import (EVIDENCE_METHOD_SEMGREP,
                               EVIDENCE_METHOD_STATIC, Engine)
from cypqcready.pact import (ProgrammeError, attribute_findings,
                             load_programme, use_matches_finding,
                             validate_programme)

DEMO = Path(__file__).resolve().parents[2] / "examples" / "demo-app"
EXAMPLE_PROGRAMME = (Path(__file__).resolve().parents[2] / "examples" /
                     "pact-programme.example.json")

VALID_PROGRAMME = {
    "$schema": "cypqcready.pact-programme/1",
    "datasetId": "demo",
    "title": "Demo programme",
    "estates": [{"id": "e1", "title": "Estate one"}],
    "outcomes": [{"id": "o1", "title": "Outcome one"}],
    "uses": [{"id": "u1", "title": "Use one", "estateRef": "e1",
              "outcomeRefs": ["o1"],
              "match": {"paths": ["src/**"], "ruleIds": ["CQR-RSA-USE"]}}],
    "dependencies": [{"id": "d1", "title": "Dep one", "useRefs": ["u1"],
                      "requiredBy": "2027-03-31",
                      "supplierForecastBy": "2027-04-15"}],
}


def _demo_inventory(programme=None):
    from cypqcready import load_registry, load_rules, load_vulndb
    engine = Engine(load_registry(), load_rules(), load_vulndb())
    findings, stats = engine.scan_root(str(DEMO))
    return engine.build_inventory(findings, stats, "2026-12-23T00:00:00Z",
                                  programme=programme)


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
        cls.report = emit_report.emit(cls.inventory)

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
        self.assertEqual(emit_report.emit(self.inventory),
                         emit_report.emit(self.inventory))

    def test_links_to_plan_and_guide(self):
        self.assertIn("docs/pact-plan.md", self.report)
        self.assertIn("docs/pact-companion.md", self.report)

    def test_map_unavailable_fallback(self):
        # Missing package data must not crash the report: both data-driven
        # sections (CERT-In + PACT) catch read failures and emit a notice.
        with mock.patch.object(Path, "read_text",
                               side_effect=OSError("gone")):
            report = emit_report.emit(self.inventory)
        self.assertIn("PACT activity map", report)
        self.assertIn("not", report)


class TestGlobMatching(unittest.TestCase):
    def test_glob_semantics(self):
        # ** spans segments; * and ? stay within one (both engines mirror
        # this exactly — the e2e parity test exercises the JS side).
        self.assertTrue(pact_mod.path_matches(["src/**"], "src/a/b/c.py"))
        self.assertFalse(pact_mod.path_matches(["src/**"], "docs/src/a.py"))
        self.assertTrue(pact_mod.path_matches(["config/*"], "config/nginx.conf"))
        self.assertFalse(pact_mod.path_matches(["config/*"], "config/sub/n.conf"))
        self.assertTrue(pact_mod.path_matches(["app/payments?.py"], "app/payments1.py"))
        self.assertFalse(pact_mod.path_matches(["app/payments?.py"], "app/payments.py"))
        self.assertTrue(pact_mod.path_matches(["a.b"], "a.b"))
        self.assertFalse(pact_mod.path_matches(["a.b"], "axb"))  # dot escaped

    def test_use_matches_finding_semantics(self):
        finding = {"file": "src/a.py", "ruleId": "CQR-RSA-USE"}
        both = {"paths": ["src/**"], "ruleIds": ["CQR-RSA-USE"]}
        path_only = {"paths": ["src/**"]}
        rule_only = {"ruleIds": ["CQR-RSA-USE"]}
        other_rule = {"ruleIds": ["CQR-DES"]}
        no_match = {}
        self.assertTrue(use_matches_finding({"match": both}, finding))
        self.assertTrue(use_matches_finding({"match": path_only}, finding))
        self.assertTrue(use_matches_finding({"match": rule_only}, finding))
        self.assertFalse(use_matches_finding({"match": other_rule}, finding))
        self.assertFalse(use_matches_finding(no_match, finding))
        self.assertFalse(use_matches_finding({}, finding))
        # both dimensions must hold when both are constrained
        self.assertFalse(use_matches_finding(
            {"match": both}, {"file": "docs/a.py", "ruleId": "CQR-RSA-USE"}))


class TestAttribution(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.programme = json.loads(EXAMPLE_PROGRAMME.read_text())
        cls.inventory = _demo_inventory(cls.programme)
        cls.by_finding = attribute_findings(
            cls.programme, cls.inventory["findings"])

    def test_payments_py_claimed_by_first_use(self):
        hits = [f for f, att in self.by_finding.items()
                if "use-payment-key-establishment" in att["uses"]]
        self.assertTrue(hits)
        files = {f.split("|")[1] for f in self.by_finding}
        self.assertIn("app/payments.py", files)
        self.assertIn("config/nginx.conf", files)
        self.assertIn("config/ipsec.conf", files)
        # files outside the match rules stay unassigned
        self.assertNotIn("app/vault.go", files)
        self.assertNotIn("good/quantum_service.py", files)

    def test_multi_use_attribution_counts_in_both(self):
        dual = [att for att in self.by_finding.values()
                if len(att["uses"]) == 2]
        self.assertTrue(dual)
        for att in dual:
            self.assertEqual(att["estates"], ["estate-payments"])
            self.assertEqual(att["outcomes"],
                             ["outcome-payment-confidentiality"])

    def test_block_consistency(self):
        pact = self.inventory["pact"]
        total = len(self.inventory["findings"])
        assigned = total - pact["unassigned"]["findings"]
        self.assertEqual(len(self.by_finding), assigned)
        est = pact["estates"][0]
        self.assertEqual(est["findings"], assigned)
        self.assertEqual(est["assets"],
                         len(pact["assets"]))
        self.assertEqual(sum(est["severityCounts"].values()),
                         est["findings"])
        self.assertEqual(pact["programme"]["datasetId"],
                         "payment-platform-example")
        self.assertEqual(pact["programme"]["provenance"], "fictional")

    def test_dependency_lag_and_dates(self):
        dep = self.inventory["pact"]["dependencies"][0]
        self.assertEqual(dep["forecastLagDays"], 15)
        self.assertIsNone(dep["supplierCommittedBy"])

    def test_no_programme_means_null_block(self):
        inv = _demo_inventory()
        self.assertIsNone(inv["pact"])


class TestValidateProgramme(unittest.TestCase):
    def test_valid_example_passes(self):
        self.assertEqual(validate_programme(
            json.loads(EXAMPLE_PROGRAMME.read_text())), [])
        self.assertEqual(validate_programme(json.loads(json.dumps(
            VALID_PROGRAMME))), [])

    def test_schema_and_required_fields(self):
        issues = validate_programme({"datasetId": "x"})
        self.assertTrue(any("$schema" in i for i in issues))
        self.assertTrue(any("title" in i for i in issues))

    def test_dangling_refs(self):
        bad = json.loads(json.dumps(VALID_PROGRAMME))
        bad["uses"][0]["estateRef"] = "nope"
        bad["dependencies"][0]["useRefs"] = ["nope"]
        issues = validate_programme(bad)
        self.assertTrue(any("estateRef" in i and "nope" in i for i in issues))
        self.assertTrue(any("useRefs" in i and "nope" in i for i in issues))

    def test_bad_dates(self):
        bad = json.loads(json.dumps(VALID_PROGRAMME))
        bad["dependencies"][0]["requiredBy"] = "2027-02-30"
        issues = validate_programme(bad)
        self.assertTrue(any("real calendar date" in i for i in issues))

    def test_bad_enum_and_unknown_keys(self):
        bad = json.loads(json.dumps(VALID_PROGRAMME))
        bad["provenance"] = "classified"
        bad["extra"] = 1
        issues = validate_programme(bad)
        self.assertTrue(any("provenance" in i for i in issues))
        self.assertTrue(any("unknown top-level keys" in i for i in issues))

    def test_ids_share_one_namespace(self):
        bad = json.loads(json.dumps(VALID_PROGRAMME))
        bad["outcomes"][0]["id"] = "e1"  # collides with the estate id
        issues = validate_programme(bad)
        self.assertTrue(any("share one namespace" in i for i in issues))

    def test_empty_match_rejected(self):
        bad = json.loads(json.dumps(VALID_PROGRAMME))
        bad["uses"][0]["match"] = {"ruleIds": []}
        issues = validate_programme(bad)
        self.assertTrue(any("at least one" in i for i in issues))


class TestLoadProgramme(unittest.TestCase):
    def test_missing_file_is_none(self):
        self.assertIsNone(load_programme(None, str(DEMO)))

    def test_explicit_missing_raises(self):
        with self.assertRaises(ProgrammeError):
            load_programme("/nonexistent/programme.json")

    def test_example_loads(self):
        self.assertEqual(
            load_programme(str(EXAMPLE_PROGRAMME))["datasetId"],
            "payment-platform-example")

    def test_invalid_json_raises(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".json",
                                         delete=False) as fh:
            fh.write("{not json")
            path = fh.name
        with self.assertRaises(ProgrammeError):
            load_programme(path)
        Path(path).unlink()


class TestCliProgramme(unittest.TestCase):
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        code = 0
        try:
            with redirect_stdout(out), redirect_stderr(err):
                code = cli.main(argv)
        except SystemExit as e:
            code = e.code if isinstance(e.code, int) else 0
        return code, out.getvalue(), err.getvalue()

    def test_scan_with_programme(self):
        with tempfile_out() as tmp:
            code, _, err = self.run_cli([
                "scan", str(DEMO), "--programme", str(EXAMPLE_PROGRAMME),
                "--format", "json", "--out", str(tmp),
                "--now", "2026-12-23T00:00:00Z"])
            self.assertEqual(code, 0)
            inv = json.loads(Path(tmp).read_text())
            self.assertIsNotNone(inv["pact"])
            self.assertEqual(inv["pact"]["programme"]["datasetId"],
                             "payment-platform-example")

    def test_scan_without_programme_pact_null(self):
        with tempfile_out() as tmp:
            code, _, _ = self.run_cli([
                "scan", str(DEMO), "--format", "json", "--out", str(tmp),
                "--now", "2026-12-23T00:00:00Z"])
            self.assertEqual(code, 0)
            inv = json.loads(Path(tmp).read_text())
            self.assertIsNone(inv["pact"])

    def test_scan_broken_programme_exit_1(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".json",
                                         delete=False) as fh:
            json.dump({"$schema": "cypqcready.pact-programme/1",
                       "datasetId": "x", "title": "x",
                       "uses": [{"id": "u1", "title": "u",
                                 "estateRef": "ghost"}]}, fh)
            path = fh.name
        try:
            code, _, err = self.run_cli([
                "scan", str(DEMO), "--programme", path])
            self.assertEqual(code, 1)
            self.assertIn("does not resolve", err)
        finally:
            Path(path).unlink()

    def test_auto_discovery_from_target_dir(self):
        import shutil
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            shutil.copytree(DEMO, tmp / "corpus")
            shutil.copy(EXAMPLE_PROGRAMME, tmp / "corpus" /
                        "pact-programme.json")
            code, _, err = self.run_cli([
                "scan", str(tmp / "corpus"), "--format", "json",
                "--now", "2026-12-23T00:00:00Z"])
            self.assertEqual(code, 0, err)
            # stdout carries the document (no --out)
            # (second run with --out for a parseable check)
            out_file = tmp / "inv.json"
            code, _, err = self.run_cli([
                "scan", str(tmp / "corpus"), "--format", "json",
                "--out", str(out_file), "--now", "2026-12-23T00:00:00Z"])
            self.assertEqual(code, 0, err)
            inv = json.loads(out_file.read_text())
            self.assertEqual(inv["pact"]["programme"]["datasetId"],
                             "payment-platform-example")

    def test_report_programme_context(self):
        with tempfile_out() as tmp:
            self.run_cli([
                "scan", str(DEMO), "--programme", str(EXAMPLE_PROGRAMME),
                "--format", "report", "--out", str(tmp),
                "--now", "2026-12-23T00:00:00Z"])
            report = Path(tmp).read_text()
        self.assertIn("## PACT programme context", report)
        self.assertIn("Payment-connection estate (estate-payments)", report)
        self.assertIn("| +15d |", report)
        self.assertIn("49 of 89 finding(s) assigned", report)
        # determinism across runs
        with tempfile_out() as tmp2:
            self.run_cli([
                "scan", str(DEMO), "--programme", str(EXAMPLE_PROGRAMME),
                "--format", "report", "--out", str(tmp2),
                "--now", "2026-12-23T00:00:00Z"])
            self.assertEqual(report, Path(tmp2).read_text())

    def test_cbom_pact_properties(self):
        with tempfile_out() as tmp:
            self.run_cli([
                "scan", str(DEMO), "--programme", str(EXAMPLE_PROGRAMME),
                "--format", "cbom", "--out", str(tmp),
                "--now", "2026-12-23T00:00:00Z"])
            cbom = json.loads(Path(tmp).read_text())
        with_pact = [c for c in cbom["components"]
                     if any(p["name"].startswith("cypqcready:pact:")
                            for p in c["properties"])]
        self.assertTrue(with_pact)
        target = cbom["metadata"]["component"]
        self.assertIn("cypqcready:pact:dataset",
                      [p["name"] for p in target["properties"]])
        # structural validation still passes with the new properties
        from cypqcready.validate import validate_cdx
        self.assertEqual(validate_cdx(cbom), [])

    def test_report_timing_lines(self):
        with tempfile_out() as tmp:
            self.run_cli([
                "scan", str(DEMO), "--programme", str(EXAMPLE_PROGRAMME),
                "--format", "report", "--out", str(tmp),
                "--now", "2026-12-23T00:00:00Z"])
            report = Path(tmp).read_text()
        self.assertIn("*Required start: 2030-05-05 (urgency: high; "
                      "migration 180d + contingency 60d)*", report)
        self.assertIn("*Required start: 2030-11-01 (urgency: high; "
                      "migration 365d + contingency 60d)*", report)
        self.assertNotIn("add migration estimates", report)
        # without a programme the dated phases stay explicitly unresolved
        with tempfile_out() as tmp2:
            self.run_cli([
                "scan", str(DEMO), "--format", "report", "--out", str(tmp2),
                "--now", "2026-12-23T00:00:00Z"])
            plain = Path(tmp2).read_text()
        self.assertIn("*Required start: unresolved — add migration estimates "
                      "to the programme file (deadline 2030-12-31, "
                      "urgency: high)*", plain)
        self.assertIn("deadline 2035-12-31, urgency: medium)", plain)
        # exactly the three dated phases carry the line (0/1 have none)
        self.assertEqual(plain.count("Required start: unresolved"), 3)

    def test_cbom_timing_annotations(self):
        with tempfile_out() as tmp:
            self.run_cli([
                "scan", str(DEMO), "--programme", str(EXAMPLE_PROGRAMME),
                "--format", "cbom", "--out", str(tmp),
                "--now", "2026-12-23T00:00:00Z"])
            cbom = json.loads(Path(tmp).read_text())
        props = {p["name"]: p["value"] for p in
                 cbom["metadata"]["component"]["properties"]}
        self.assertEqual(
            props["cypqcready:pact:roadmapTiming"],
            "p2:calculated:2030-05-05:high; "
            "p3:calculated:2030-11-01:high; "
            "p4:calculated:2035-05-05:medium")
        self.assertEqual(props["cypqcready:pact:threatScenarioDate"],
                         "2030-06-30")

    def test_gate_active_exception_suppresses(self):
        import json as _json
        prog = _json.loads(_json.dumps(VALID_PROGRAMME))
        prog["exceptions"] = [{"id": "exc-all", "title": " blanket",
                               "scope": {"paths": ["**"]},
                               "owner": "t", "expiresAt": "2099-01-01",
                               "decisionRef": "CRB-1"}]
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".json",
                                         delete=False) as fh:
            _json.dump(prog, fh)
            path = fh.name
        try:
            code, _, err = self.run_cli([
                "scan", str(DEMO), "--programme", path, "--fail-on", "high"])
            self.assertEqual(code, 0)
            self.assertIn("covered by active exceptions — passing", err)
            # expired or undated exceptions never suppress
            for expires in ("2020-01-01", None):
                prog["exceptions"][0]["expiresAt"] = expires
                with tempfile.NamedTemporaryFile("w", suffix=".json",
                                                 delete=False) as fh:
                    _json.dump(prog, fh)
                    path2 = fh.name
                try:
                    code, _, err = self.run_cli([
                        "scan", str(DEMO), "--programme", path2,
                        "--fail-on", "high"])
                    self.assertEqual(code, 2)
                finally:
                    Path(path2).unlink()
        finally:
            Path(path).unlink()

    def test_gate_partial_suppression_message(self):
        code, _, err = self.run_cli([
            "scan", str(DEMO), "--programme", str(EXAMPLE_PROGRAMME),
            "--fail-on", "high"])
        self.assertEqual(code, 2)
        self.assertIn("; 1 covered by active exceptions", err)

    def test_report_exceptions_table(self):
        with tempfile_out() as tmp:
            self.run_cli([
                "scan", str(DEMO), "--programme", str(EXAMPLE_PROGRAMME),
                "--format", "report", "--out", str(tmp),
                "--now", "2026-12-23T00:00:00Z"])
            report = Path(tmp).read_text()
        self.assertIn("### Exceptions", report)
        self.assertIn(
            "| Legacy SSH key exchange on the isolated management subnet "
            "(exc-ssh-legacy-kex) | Infrastructure team "
            "| rules: CQR-SSH-KEX · paths: config/sshd_config "
            "| 2027-06-30 | active | 3 | 1 |", report)
        self.assertIn("do not suppress the CI gate", report)

    def test_cbom_exception_annotations(self):
        with tempfile_out() as tmp:
            self.run_cli([
                "scan", str(DEMO), "--programme", str(EXAMPLE_PROGRAMME),
                "--format", "cbom", "--out", str(tmp),
                "--now", "2026-12-23T00:00:00Z"])
            cbom = json.loads(Path(tmp).read_text())
        props = {p["name"]: p["value"] for p in
                 cbom["metadata"]["component"]["properties"]}
        self.assertEqual(props["cypqcready:pact:exceptionsActive"], "1")
        self.assertEqual(props["cypqcready:pact:exceptionsExpired"], "0")
        self.assertEqual(props["cypqcready:pact:exceptionsUndated"], "0")
        self.assertNotIn("cypqcready:pact:exceptionsExpiredIds", props)
        with_prop = [c for c in cbom["components"]
                     if any(p["name"] == "cypqcready:pact:exception"
                            for p in c["properties"])]
        self.assertEqual(len(with_prop), 1)
        self.assertEqual(with_prop[0]["properties"][
            [p["name"] for p in with_prop[0]["properties"]]
            .index("cypqcready:pact:exception")]["value"],
            "exc-ssh-legacy-kex")

    def test_review_flags_expired_exceptions(self):
        import json as _json
        import tempfile

        def _programme(expires_at):
            prog = _json.loads(_json.dumps(VALID_PROGRAMME))
            exc = {"id": "exc-x", "title": "blanket",
                   "scope": {"paths": ["**"]}, "owner": "t",
                   "decisionRef": "CRB-1"}
            if expires_at:
                exc["expiresAt"] = expires_at
            prog["exceptions"] = [exc]
            fh = tempfile.NamedTemporaryFile("w", suffix=".json",
                                             delete=False)
            _json.dump(prog, fh)
            fh.close()
            return fh.name

        prev_prog, curr_prog = _programme("2099-01-01"), _programme(
            "2020-01-01")
        with tempfile_out() as prev, tempfile_out() as curr:
            self.run_cli([
                "scan", str(DEMO), "--programme", prev_prog,
                "--format", "cbom", "--out", str(prev),
                "--now", "2026-12-23T00:00:00Z"])
            self.run_cli([
                "scan", str(DEMO), "--programme", curr_prog,
                "--format", "cbom", "--out", str(curr),
                "--now", "2026-12-23T00:00:00Z"])
            code, out, err = self.run_cli([
                "review", "--previous", str(prev), "--current", str(curr),
                "--now", "2026-12-23T00:00:00Z"])
            self.assertEqual(code, 2)
            self.assertIn("exceptions expired since previous review: "
                          "0 → 1 (exc-x)", out)
            self.assertIn("- active: 0 · expired: 1 · undated: 0", out)
        Path(prev_prog).unlink()
        Path(curr_prog).unlink()

        # same active exception on both sides → no regression
        active_prog = _programme("2099-01-01")
        with tempfile_out() as prev, tempfile_out() as curr:
            for target in (prev, curr):
                self.run_cli([
                    "scan", str(DEMO), "--programme", active_prog,
                    "--format", "cbom", "--out", str(target),
                    "--now", "2026-12-23T00:00:00Z"])
            code, out, _ = self.run_cli([
                "review", "--previous", str(prev), "--current", str(curr),
                "--now", "2026-12-23T00:00:00Z"])
            self.assertEqual(code, 0)
            self.assertIn("- active: 1 · expired: 0 · undated: 0", out)
        Path(active_prog).unlink()

    def test_validate_pact_profile(self):
        code, out, _ = self.run_cli([
            "validate", str(EXAMPLE_PROGRAMME), "--profile", "pact"])
        self.assertEqual(code, 0)
        self.assertIn("structurally valid pact-programme", out)

    def test_validate_pact_profile_flags_dangling_ref(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".json",
                                         delete=False) as fh:
            json.dump({"$schema": "cypqcready.pact-programme/1",
                       "datasetId": "x", "title": "x",
                       "uses": [{"id": "u1", "title": "u",
                                 "estateRef": "ghost"}]}, fh)
            path = fh.name
        try:
            code, out, _ = self.run_cli(["validate", path,
                                         "--profile", "pact"])
            self.assertEqual(code, 1)
            self.assertIn("does not resolve", out)
        finally:
            Path(path).unlink()

    def test_validate_pact_profile_rejects_cbom(self):
        with tempfile_out() as tmp:
            self.run_cli([
                "scan", str(DEMO), "--format", "cbom", "--out", str(tmp),
                "--now", "2026-12-23T00:00:00Z"])
            code, _, err = self.run_cli(["validate", str(tmp),
                                         "--profile", "pact"])
        self.assertEqual(code, 1)
        self.assertIn("applies to PACT programme documents", err)


class tempfile_out:
    """Context manager yielding a temp file path (cleaned up on exit)."""

    def __init__(self, suffix=".json"):
        import tempfile
        fh = tempfile.NamedTemporaryFile(suffix=suffix, delete=False)
        self.path = fh.name
        fh.close()

    def __enter__(self):
        return self.path

    def __exit__(self, *exc):
        Path(self.path).unlink(missing_ok=True)
        return False


class TestRoadmapTiming(unittest.TestCase):
    """Plan Phase C: dated roadmap (required_start = deadline − migration
    − contingency; urgency per phase; unresolved stays explicit)."""

    @classmethod
    def setUpClass(cls):
        cls.programme = json.loads(EXAMPLE_PROGRAMME.read_text())
        cls.inv = _demo_inventory(cls.programme)
        cls.inv_plain = _demo_inventory()

    def test_defaults_without_programme(self):
        phases = self.inv_plain["roadmap"]
        self.assertEqual([p["phase"] for p in phases], [0, 1, 2, 3, 4])
        for ph in phases:
            self.assertIsNone(ph["requiredStart"])
            self.assertEqual(ph["resolution"], "unresolved")
            self.assertIsNone(ph["timing"])
        self.assertIsNone(phases[0]["deadlineDate"])
        self.assertIsNone(phases[1]["deadlineDate"])
        self.assertEqual(phases[2]["deadlineDate"], "2030-12-31")
        self.assertEqual(phases[3]["deadlineDate"], "2031-12-31")
        self.assertEqual(phases[4]["deadlineDate"], "2035-12-31")
        urgencies = {p["phase"]: p["urgency"] for p in phases}
        self.assertEqual(urgencies,
                         {0: "low", 1: "critical", 2: "high", 3: "high",
                          4: "medium"})

    def test_calculated_with_example_programme(self):
        phases = {p["phase"]: p for p in self.inv["roadmap"]}
        p2 = phases[2]
        self.assertEqual(p2["resolution"], "calculated")
        self.assertEqual(p2["requiredStart"], "2030-05-05")  # deadline − 240d
        self.assertEqual(p2["timing"],
                         {"migrationDays": 180, "contingencyDays": 60})
        p3 = phases[3]
        self.assertEqual(p3["requiredStart"], "2030-11-01")  # deadline − 425d
        self.assertEqual(p3["timing"]["migrationDays"], 365)
        self.assertEqual(p3["timing"]["contingencyDays"], 60)
        self.assertEqual(phases[4]["requiredStart"], "2035-05-05")
        # phases without a structured deadline stay unresolved
        self.assertEqual(phases[0]["resolution"], "unresolved")
        self.assertEqual(phases[1]["resolution"], "unresolved")

    def test_unresolved_stays_explicit_when_estimates_missing(self):
        prog = json.loads(json.dumps(self.programme))
        prog["timing"] = {"contingencyDays": 30}  # no migration estimate
        inv = _demo_inventory(prog)
        for ph in inv["roadmap"]:
            if ph["deadlineDate"]:
                self.assertEqual(ph["resolution"], "unresolved")
                self.assertIsNone(ph["requiredStart"])
                self.assertIsNone(ph["timing"])

    def test_urgency_override_and_explicit_zero_contingency(self):
        prog = json.loads(json.dumps(self.programme))
        prog["timing"]["phases"]["2"] = {"urgency": "critical",
                                         "migrationDays": 90,
                                         "contingencyDays": 0}
        inv = _demo_inventory(prog)
        p2 = inv["roadmap"][2]
        self.assertEqual(p2["urgency"], "critical")
        self.assertEqual(p2["requiredStart"], "2030-10-02")  # deadline − 90d
        self.assertEqual(p2["timing"]["contingencyDays"], 0)

    def test_timing_echo_in_pact_block(self):
        t = self.inv["pact"]["timing"]
        self.assertEqual(t["migrationDays"], 180)
        self.assertEqual(t["contingencyDays"], 60)
        self.assertEqual(t["threatScenarioDate"], "2030-06-30")
        self.assertEqual(t["phases"]["3"]["migrationDays"], 365)
        self.assertIsNone(t["phases"]["3"]["contingencyDays"])

    def test_no_timing_key_means_null_echo(self):
        prog = json.loads(json.dumps(self.programme))
        del prog["timing"]
        inv = _demo_inventory(prog)
        self.assertIsNone(inv["pact"]["timing"])
        self.assertEqual(inv["roadmap"][2]["resolution"], "unresolved")


class TestExceptions(unittest.TestCase):
    """Plan Phase D: accepted-departure register wired into the gate."""

    def _prog_with_exc(self, exc):
        prog = json.loads(json.dumps(VALID_PROGRAMME))
        prog["exceptions"] = [exc]
        return prog

    def test_validate_valid_exception(self):
        prog = self._prog_with_exc({
            "id": "exc-1", "title": "Legacy SSH on isolated subnet",
            "scope": {"ruleIds": ["CQR-SSH-KEX"], "paths": ["config/**"]},
            "owner": "Infra", "safeguards": ["isolated"],
            "expiresAt": "2027-06-30", "decisionRef": "CRB-2026-114"})
        self.assertEqual(validate_programme(prog), [])

    def test_validate_scope_required(self):
        prog = self._prog_with_exc({"id": "exc-1", "title": "x",
                                    "scope": {}})
        issues = validate_programme(prog)
        self.assertTrue(any("needs at least one" in i for i in issues))

    def test_validate_unknown_keys_and_bad_date(self):
        prog = self._prog_with_exc({"id": "exc-1", "title": "x",
                                    "scope": {"paths": ["a/**"]},
                                    "note": "extra",
                                    "expiresAt": "2027-02-30"})
        issues = validate_programme(prog)
        self.assertTrue(any("unknown keys" in i for i in issues))
        self.assertTrue(any("real calendar date" in i for i in issues))

    def test_validate_ids_share_namespace(self):
        prog = self._prog_with_exc({"id": "e1", "title": "collides",
                                    "scope": {"paths": ["a/**"]}})
        issues = validate_programme(prog)
        self.assertTrue(any("share one namespace" in i for i in issues))

    def test_status_semantics(self):
        exc = {"expiresAt": "2099-01-01"}
        self.assertEqual(pact_mod.exception_status(exc, "2026-12-23"),
                         "active")
        # boundary: expires today counts as active
        self.assertEqual(pact_mod.exception_status(exc, "2099-01-01"),
                         "active")
        self.assertEqual(pact_mod.exception_status(exc, "2099-01-02"),
                         "expired")
        self.assertEqual(pact_mod.exception_status({}, "2026-12-23"),
                         "undated")
        self.assertEqual(
            pact_mod.exception_status({"expiresAt": "2027-02-30"},
                                      "2026-12-23"), "undated")

    def test_coverage_semantics(self):
        finding = {"file": "config/sshd_config", "ruleId": "CQR-SSH-KEX"}
        self.assertTrue(pact_mod.exception_covers(
            {"scope": {"ruleIds": ["CQR-SSH-KEX"]}}, finding))
        self.assertTrue(pact_mod.exception_covers(
            {"scope": {"paths": ["config/**"]}}, finding))
        # both dimensions constrained: both must hold
        self.assertFalse(pact_mod.exception_covers(
            {"scope": {"ruleIds": ["CQR-SSH-KEX"], "paths": ["nope/**"]}},
            finding))
        self.assertFalse(pact_mod.exception_covers(
            {"scope": {"ruleIds": ["CQR-RSA-USE"], "paths": ["config/**"]}},
            finding))

    def test_gate_partition(self):
        finding = {"severity": "high", "file": "config/sshd_config",
                   "ruleId": "CQR-SSH-KEX"}
        other = {"severity": "critical", "file": "app/x.py",
                 "ruleId": "CQR-RSA-USE"}
        active = {"id": "exc-1", "scope": {"paths": ["config/**"]},
                  "expiresAt": "2099-01-01"}
        expired = {"id": "exc-1", "scope": {"paths": ["config/**"]},
                   "expiresAt": "2020-01-01"}
        undated = {"id": "exc-1", "scope": {"paths": ["config/**"]}}
        prog = self._prog_with_exc(active)
        breaches, suppressed = pact_mod.gate_partition(
            [finding, other], prog, 1, "2026-12-23")
        self.assertEqual([f["ruleId"] for f in breaches], ["CQR-RSA-USE"])
        self.assertEqual([f["ruleId"] for f in suppressed],
                         ["CQR-SSH-KEX"])
        for bad in (expired, undated):
            prog = self._prog_with_exc(bad)
            breaches, suppressed = pact_mod.gate_partition(
                [finding], prog, 1, "2026-12-23")
            self.assertEqual(len(breaches), 1)
            self.assertEqual(suppressed, [])

    def test_block_counts_example_programme(self):
        inv = _demo_inventory(json.loads(EXAMPLE_PROGRAMME.read_text()))
        block = inv["pact"]["exceptions"]
        self.assertIsNotNone(block)
        self.assertEqual(len(block["active"]), 1)
        self.assertEqual(block["expired"], [])
        self.assertEqual(block["undated"], [])
        exc = block["active"][0]
        self.assertEqual(exc["id"], "exc-ssh-legacy-kex")
        self.assertEqual(exc["findings"], 3)
        self.assertEqual(exc["assets"], 1)
        self.assertEqual(exc["owner"], "Infrastructure team")
        # per-asset exceptions list the fully-covered asset
        covered = [a for a in inv["pact"]["assets"] if a["exceptions"]]
        self.assertEqual(len(covered), 1)
        self.assertEqual(covered[0]["exceptions"], ["exc-ssh-legacy-kex"])

    def test_no_exceptions_means_null_block(self):
        prog = json.loads(json.dumps(VALID_PROGRAMME))
        inv = _demo_inventory(prog)
        self.assertIsNone(inv["pact"]["exceptions"])


class TestTimingValidation(unittest.TestCase):
    def _with_timing(self, timing):
        prog = json.loads(json.dumps(VALID_PROGRAMME))
        prog["timing"] = timing
        return validate_programme(prog)

    def test_valid_timing(self):
        self.assertEqual(self._with_timing({
            "migrationDays": 180, "contingencyDays": 30,
            "threatScenarioDate": "2030-06-30",
            "phases": {"2": {"migrationDays": 365,
                             "urgency": "critical"}}}), [])

    def test_bad_ints_including_bools(self):
        issues = self._with_timing({"migrationDays": 0})
        self.assertTrue(any("migrationDays" in i for i in issues))
        issues = self._with_timing({"migrationDays": True})
        self.assertTrue(any("migrationDays" in i for i in issues))
        issues = self._with_timing({"contingencyDays": 1.5})
        self.assertTrue(any("contingencyDays" in i for i in issues))

    def test_bad_urgency(self):
        issues = self._with_timing(
            {"phases": {"2": {"urgency": "apocalyptic"}}})
        self.assertTrue(any("urgency" in i for i in issues))

    def test_bad_phase_key(self):
        issues = self._with_timing({"phases": {"9": {"migrationDays": 10}}})
        self.assertTrue(any("unknown phase key" in i for i in issues))

    def test_unknown_timing_keys(self):
        issues = self._with_timing({"perClassification": {}})
        self.assertTrue(any("unknown keys" in i for i in issues))

    def test_bad_threat_date(self):
        issues = self._with_timing({"threatScenarioDate": "2030-13-01"})
        self.assertTrue(any("real calendar date" in i for i in issues))


class TestEvidence(unittest.TestCase):
    """Plan Phase E: formal evidence record + review supersession."""

    @classmethod
    def setUpClass(cls):
        cls.inv = _demo_inventory()
        cls.report = emit_report.emit(cls.inv)

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        code = 0
        try:
            with redirect_stdout(out), redirect_stderr(err):
                code = cli.main(argv)
        except SystemExit as e:
            code = e.code if isinstance(e.code, int) else 0
        return code, out.getvalue(), err.getvalue()

    def test_block_shape(self):
        ev = self.inv["evidence"]
        self.assertEqual(ev["method"], EVIDENCE_METHOD_STATIC)
        self.assertEqual(ev["coverage"]["filesScanned"], 12)
        self.assertEqual(ev["coverage"]["filesSkipped"], 1)
        self.assertEqual(ev["coverage"]["skippedExtensions"], {"md": 1})
        self.assertEqual(len(ev["limitations"]), 4)
        self.assertEqual(ev["collectedAt"], "2026-12-23T00:00:00Z")
        # the fingerprint is the CBOM serial fingerprint (same content)
        cbom = emit_cdx.emit(self.inv, "1.7")
        self.assertEqual(cbom["serialNumber"],
                         "urn:uuid:" + ev["fingerprint"])

    def test_semgrep_method_detected(self):
        import tempfile
        sg = {"results": [{
            "check_id": "cypqcready-rsa-usage",
            "path": "src/service.py",
            "start": {"line": 7},
            "extra": {
                "severity": "WARNING",
                "lines": "return RSA.generate(2048)",
                "metadata": {"cypqcready": {
                    "ruleId": "cypqcready-rsa-usage",
                    "severity": "medium",
                    "label": "RSA usage",
                    "algorithm": "RSA-2048",
                    "category": "shor",
                    "recommendation": "Migrate to ML-KEM.",
                    "phase": 2,
                }},
            },
        }]}
        with tempfile.NamedTemporaryFile("w", suffix=".json",
                                         delete=False) as fh:
            json.dump(sg, fh)
            path = fh.name
        try:
            with tempfile_out() as tmp:
                code, _, err = self.run_cli([
                    "import-semgrep", path, "--format", "json",
                    "--out", str(tmp), "--now", "2026-12-23T00:00:00Z"])
                self.assertEqual(code, 0)
                inv = json.loads(Path(tmp).read_text())
        finally:
            Path(path).unlink()
        self.assertEqual(inv["evidence"]["method"],
                         EVIDENCE_METHOD_SEMGREP)

    def test_report_section(self):
        self.assertIn("## Scan evidence (PACT activity 4.1 / 6.1)",
                      self.report)
        self.assertIn("- Method: static analysis (regex rules over source "
                      "and configuration files)", self.report)
        self.assertIn("- Collected: 2026-12-23T00:00:00Z · fingerprint: ",
                      self.report)
        self.assertIn("skipped extensions: md (1)", self.report)
        self.assertEqual(self.report.count("  - "), 4)
        self.assertIn("- Supersession: a newer scan of the same target "
                      "supersedes this record", self.report)

    def test_cbom_evidence_annotations(self):
        cbom = emit_cdx.emit(self.inv, "1.7")
        props = {p["name"]: p["value"] for p in
                 cbom["metadata"]["component"]["properties"]}
        self.assertEqual(props["cypqcready:pact:evidenceMethod"],
                         EVIDENCE_METHOD_STATIC)
        self.assertEqual(props["cypqcready:pact:evidenceCollected"],
                         "2026-12-23T00:00:00Z")
        self.assertEqual(props["cypqcready:pact:evidenceFingerprint"],
                         self.inv["evidence"]["fingerprint"])

    def test_review_supersession_line(self):
        with tempfile_out() as prev, tempfile_out() as curr:
            self.run_cli([
                "scan", str(DEMO), "--format", "cbom", "--out", str(prev),
                "--now", "2026-09-01T00:00:00Z"])
            self.run_cli([
                "scan", str(DEMO), "--format", "cbom", "--out", str(curr),
                "--now", "2026-12-23T00:00:00Z"])
            code, out, _ = self.run_cli([
                "review", "--previous", str(prev), "--current", str(curr),
                "--now", "2026-12-23T00:00:00Z"])
            self.assertEqual(code, 0)
            self.assertIn("- evidence: previous `", out)
            self.assertIn(") superseded by current `", out)
            self.assertIn("(2026-09-01T00:00:00Z)", out)
            self.assertIn("(2026-12-23T00:00:00Z)", out)

    def test_review_without_evidence_records(self):
        # Old-style CBOMs (pre-Phase-E documents carry no evidence
        # annotations): the line degrades deterministically instead of
        # crashing or inventing fingerprints.
        with tempfile_out() as prev, tempfile_out() as curr:
            for target, now in ((prev, "2026-09-01T00:00:00Z"),
                                (curr, "2026-12-23T00:00:00Z")):
                self.run_cli([
                    "scan", str(DEMO), "--format", "cbom", "--out",
                    str(target), "--now", now])
            for path in (prev, curr):
                doc = json.loads(Path(path).read_text())
                comp = doc["metadata"]["component"]
                comp["properties"] = [
                    p for p in comp["properties"]
                    if not p["name"].startswith("cypqcready:pact:evidence")]
                Path(path).write_text(json.dumps(doc), encoding="utf-8")
            code, out, _ = self.run_cli([
                "review", "--previous", str(prev), "--current", str(curr),
                "--now", "2026-12-23T00:00:00Z"])
            self.assertEqual(code, 0)
            self.assertIn("no evidence record in one or both documents",
                          out)


class TestPactCoreExport(unittest.TestCase):
    """Plan Phase F: urn:pact:core:1.0-shaped export. The structural
    contract below is hand-rolled (stdlib-only, hermetic); when the
    optional jsonschema test dependency AND the local (gitignored) PACT
    companion copy are both available, the full official schema runs too
    (see TestPactCoreSchemaValidation)."""

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        code = 0
        try:
            with redirect_stdout(out), redirect_stderr(err):
                code = cli.main(argv)
        except SystemExit as e:
            code = e.code if isinstance(e.code, int) else 0
        return code, out.getvalue(), err.getvalue()

    @classmethod
    def setUpClass(cls):
        cls.programme = json.loads(EXAMPLE_PROGRAMME.read_text())
        cls.inv = _demo_inventory(cls.programme)
        cls.doc = emit_pactcore.emit(cls.inv)
        cls.inv_plain = _demo_inventory()
        cls.doc_plain = emit_pactcore.emit(cls.inv_plain)

    def _ids(self, family):
        return [rec["id"] for rec in self.doc[family]]

    def test_header(self):
        self.assertEqual(self.doc["$schema"], "urn:pact:core:1.0")
        self.assertEqual(self.doc["schema_version"], "1.0")
        self.assertEqual(self.doc["dataset_id"], "payment-platform-example")
        self.assertEqual(self.doc["provenance"], "fictional")
        self.assertIn("scanner evidence only", self.doc["description"])

    def test_required_fields_per_family(self):
        required = {
            "programme": ["id", "title", "institution", "owner_ref",
                          "scope", "governance", "review"],
            "parties": ["id", "title", "kind"],
            "estates": ["id", "title", "owner_ref", "scope"],
            "outcomes": ["id", "title", "owner_ref", "protection",
                         "consequences"],
            "uses": ["id", "title", "estate_ref", "outcome_refs",
                     "purpose", "scope"],
            "dependencies": ["id", "title", "use_refs", "controller_ref",
                             "internal_owner_ref", "required_capability"],
            "components": ["id", "title", "kind", "crypto"],
            "occurrences": ["id", "title", "asset_ref", "host_state_ref",
                            "role", "location", "attribution",
                            "assertions"],
            "evidence": ["id", "title", "source", "collected_at",
                         "period_start", "period_end", "method",
                         "subject_refs", "coverage", "limitations",
                         "content"],
            "issues": ["id", "title", "kind", "opened_at", "owner_ref",
                       "subject_refs", "description", "evidence_refs",
                       "response_work_refs", "due"],
        }
        source_required = ["name", "owner_ref", "document_id", "version",
                           "refresh", "confidence_basis"]
        state_required = ["id", "title", "instance", "recorded_at",
                          "context", "configuration"]
        assertion_required = ["id", "kind", "result", "evidence_refs",
                              "rationale"]
        for family, fields in required.items():
            if family == "issues":
                continue  # deliberately not exported (see below)
            if family == "programme":
                recs = [self.doc["programme"]]
            else:
                recs = self.doc[family]
            for rec in recs:
                for field in fields:
                    self.assertIn(field, rec,
                                  f"{family}: missing {field}")
        for rec in self.doc["evidence"]:
            for field in source_required:
                self.assertIn(field, rec["source"])
        for comp in self.doc["components"]:
            self.assertIn(comp["crypto"]["asset_type"],
                          ("algorithm", "protocol", "certificate",
                           "related_crypto_material"))
            for state in comp["states"]:
                for field in state_required:
                    self.assertIn(field, state)
        for occ in self.doc["occurrences"]:
            self.assertEqual(occ["attribution"], "proposed")
            for assertion in occ["assertions"]:
                for field in assertion_required:
                    self.assertIn(field, assertion)

    def test_issues_deliberately_absent(self):
        # The PACT Core issue model requires accept-decision and
        # criterion links for kind "exception" (schema allOf + R10);
        # this tool does not model decisions, so the register is
        # summarised in the description instead of being invented.
        self.assertNotIn("issues", self.doc)
        self.assertIn("accepted exception(s)", self.doc["description"])
        self.assertIn("not exported as PACT Core issues",
                      self.doc["description"])

    def test_id_uniqueness_and_refs(self):
        all_ids: list = [self.doc["programme"]["id"]]
        for family in ("parties", "estates", "outcomes", "uses",
                       "dependencies", "components", "occurrences",
                       "evidence"):
            all_ids.extend(self._ids(family))
        for comp in self.doc["components"]:
            all_ids.extend(state["id"] for state in comp["states"])
        for occ in self.doc["occurrences"]:
            all_ids.extend(a["id"] for a in occ["assertions"])
        self.assertEqual(len(all_ids), len(set(all_ids)),
                         "dataset-wide IDs must be unique")
        id_set = set(all_ids)
        # every *_ref / *_refs points at an emitted id
        for est in self.doc["estates"]:
            self.assertIn(est["owner_ref"], id_set)
        for use in self.doc["uses"]:
            self.assertIn(use["estate_ref"], id_set)
            for ref in use["outcome_refs"]:
                self.assertIn(ref, id_set)
        for dep in self.doc["dependencies"]:
            self.assertIn(dep["controller_ref"], id_set)
            self.assertIn(dep["internal_owner_ref"], id_set)
            for ref in dep["use_refs"]:
                self.assertIn(ref, id_set)
            for field in ("required_by", "supplier_forecast_by",
                          "supplier_committed_by"):
                if field in dep:
                    self.assertIsInstance(dep[field], str)
        for occ in self.doc["occurrences"]:
            self.assertIn(occ["asset_ref"], id_set)
            self.assertIn(occ["host_state_ref"], id_set)
            for ref in occ["assertions"][0]["evidence_refs"]:
                self.assertIn(ref, id_set)
        for rec in self.doc["evidence"]:
            self.assertIn(rec["source"]["owner_ref"], id_set)
            for ref in rec["subject_refs"]:
                self.assertIn(ref, id_set)

    def test_parties_synthesized_from_owners(self):
        titles = {p["title"] for p in self.doc["parties"]}
        self.assertIn("Payments platform team", titles)
        self.assertIn("Acme Payments GmbH (payment provider)", titles)
        self.assertIn("cypqcready (automated scanner)", titles)
        # the exception owner is deliberately absent: issues are not
        # exported, so the party is never synthesized (no orphan refs)
        self.assertNotIn("Infrastructure team", titles)
        kinds = {p["id"]: p["kind"] for p in self.doc["parties"]}
        self.assertEqual(kinds["party-cypqcready"], "organisation")

    def test_occurrences_cover_every_finding(self):
        self.assertEqual(len(self.doc["occurrences"]),
                         len(self.inv["findings"]))

    def test_dependency_dates_absent_not_null(self):
        dep = self.doc["dependencies"][0]
        self.assertEqual(dep["required_by"], "2027-03-31")
        self.assertEqual(dep["supplier_forecast_by"], "2027-04-15")
        self.assertNotIn("supplier_committed_by", dep)

    def test_programme_less_export_minimal_and_valid_shape(self):
        from cypqcready.util import slugify
        expected_id = "cypqcready-" + slugify(str(DEMO))
        self.assertEqual(self.doc_plain["dataset_id"], expected_id)
        self.assertEqual(self.doc_plain["estates"], [])
        self.assertEqual(self.doc_plain["uses"], [])
        self.assertEqual(self.doc_plain["parties"][0]["id"],
                         "party-cypqcready")
        self.assertEqual(len(self.doc_plain["occurrences"]),
                         len(self.inv_plain["findings"]))

    def test_deterministic(self):
        self.assertEqual(emit_pactcore.emit(self.inv),
                         emit_pactcore.emit(self.inv))

    def test_cli_pact_core_format(self):
        with tempfile_out() as tmp:
            code, _, err = self.run_cli([
                "scan", str(DEMO), "--programme", str(EXAMPLE_PROGRAMME),
                "--format", "pact-core", "--out", str(tmp),
                "--now", "2026-12-23T00:00:00Z"])
            self.assertEqual(code, 0, err)
            doc = json.loads(Path(tmp).read_text())
        self.assertEqual(doc["$schema"], "urn:pact:core:1.0")
        self.assertEqual(doc["dataset_id"], "payment-platform-example")

    def test_console_export_button_wired(self):
        # The mirror emitter exists and matches (JS parity asserted in
        # e2e); here we only guard that the Python format is registered.
        from cypqcready.cli import FORMATS, _output_filename
        self.assertIn("pact-core", FORMATS)
        self.assertEqual(_output_filename("pact-core", "1.7"),
                         "cypqcready.pact-core.json")


class TestPactCoreSchemaValidation(unittest.TestCase):
    """Full-schema validation — runs only when BOTH the optional
    jsonschema test dependency and the local (gitignored) PACT companion
    copy are available. Skipped cleanly otherwise (hermeticity)."""

    def setUp(self):
        self.jsonschema = pytest.importorskip("jsonschema")
        schema_path = (Path(__file__).resolve().parents[2] /
                       "references" / "Machine-readable_Manual" /
                       "PACT_Digital_Companion_v1_0.schema.json")
        if not schema_path.is_file():
            self.skipTest("local PACT companion copy not present")
        wrapped = json.loads(schema_path.read_text(encoding="utf-8"))
        self.schema = wrapped["$defs"]["core_dataset_schema"]

    def test_schema_valid_with_and_without_programme(self):
        programme = json.loads(EXAMPLE_PROGRAMME.read_text())
        inv = _demo_inventory(programme)
        inv_plain = _demo_inventory()
        self.jsonschema.validate(emit_pactcore.emit(inv), self.schema)
        self.jsonschema.validate(emit_pactcore.emit(inv_plain), self.schema)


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
