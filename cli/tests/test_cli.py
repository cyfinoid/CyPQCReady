"""End-to-end CLI tests (drive cypqcready.cli.main directly)."""

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path

from cypqcready import __version__, cli

REPO = Path(__file__).resolve().parents[2]
DEMO = REPO / "examples" / "demo-app"


class CliCase(unittest.TestCase):
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()


class TestSelftest(CliCase):
    def test_selftest_ok(self):
        code, out, _ = self.run_cli(["selftest"])
        self.assertEqual(code, 0)
        self.assertIn("OK", out)


class TestScan(CliCase):
    def test_scan_table_exit_zero(self):
        code, out, _ = self.run_cli(["scan", str(DEMO), "--no-color"])
        self.assertEqual(code, 0)
        self.assertIn("readiness", out)
        self.assertIn("F", out)  # grade F for the deliberately-broken corpus

    def test_scan_json_to_stdout(self):
        code, out, _ = self.run_cli(
            ["scan", str(DEMO), "--format", "json", "--now",
             "2026-12-21T00:00:00Z", "--quiet"])
        self.assertEqual(code, 0)
        inv = json.loads(out)
        self.assertEqual(inv["schema"], "cypqcready.inventory/2")
        self.assertEqual(inv["readiness"]["findingsCount"], 89)

    def test_scan_out_directory_writes_all_formats(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, _, err = self.run_cli([
                "scan", str(DEMO), "--format", "json", "--format", "cbom",
                "--format", "spdx", "--format", "sarif", "--format", "report",
                "--out", tmp, "--now", "2026-12-21T00:00:00Z"])
            self.assertEqual(code, 0)
            names = {p.name for p in Path(tmp).iterdir()}
            self.assertIn("cypqcready.json", names)
            self.assertIn("cypqcready.cyclonedx-1.7.json", names)
            self.assertIn("cypqcready.spdx.json", names)
            self.assertIn("cypqcready.sarif.json", names)
            self.assertIn("cypqcready.report.md", names)

    def test_scan_out_single_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "one.cbom.json"
            code, _, _ = self.run_cli([
                "scan", str(DEMO), "--format", "cbom", "--out", str(target),
                "--now", "2026-12-21T00:00:00Z"])
            self.assertEqual(code, 0)
            doc = json.loads(target.read_text())
            self.assertEqual(doc["bomFormat"], "CycloneDX")

    def test_cdx_16_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "legacy.json"
            code, _, _ = self.run_cli([
                "scan", str(DEMO), "--format", "cbom", "--cdx", "1.6",
                "--out", str(target), "--now", "2026-12-21T00:00:00Z"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(target.read_text())["specVersion"], "1.6")

    def test_fail_on_high_exit_2(self):
        code, _, err = self.run_cli(
            ["scan", str(DEMO), "--format", "json", "--fail-on", "high"])
        self.assertEqual(code, 2)
        self.assertIn("policy", err)

    def test_fail_on_critical_only_exit_2(self):
        code, _, _ = self.run_cli(
            ["scan", str(DEMO), "--fail-on", "critical"])
        self.assertEqual(code, 2)

    def test_missing_path_exit_1(self):
        code, _, err = self.run_cli(["scan", "/does/not/exist"])
        self.assertEqual(code, 1)
        self.assertIn("error", err)

    def test_version_flag(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            with self.assertRaises(SystemExit) as cm:
                cli.main(["--version"])
        self.assertEqual(cm.exception.code, 0)
        self.assertIn(__version__, out.getvalue())


    def test_usage_error_exits_1(self):
        # m4 regression: argparse usage errors must not collide with the
        # policy-breach exit code 2
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            with self.assertRaises(SystemExit) as cm:
                cli.main(["scan", str(DEMO), "--format", "bogus"])
        self.assertEqual(cm.exception.code, 1)
        self.assertIn("error:", err.getvalue())

    def test_out_with_table_format_writes_table_file(self):
        # m3 regression: `-o` with table-only must write the table, not
        # create a stray directory
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "table.txt"
            code, _, _ = self.run_cli(
                ["scan", str(DEMO), "--format", "table", "-o", str(target),
                 "--no-color"])
            self.assertEqual(code, 0)
            self.assertTrue(target.is_file())
            self.assertIn("readiness", target.read_text())

    def test_quiet_suppresses_table(self):
        code, out, _ = self.run_cli(
            ["scan", str(DEMO), "--format", "table", "--quiet", "--no-color"])
        self.assertEqual(code, 0)
        self.assertEqual(out, "")


class TestImportSemgrep(CliCase):
    def test_import_to_cbom(self):
        doc = {
            "results": [{
                "check_id": "cypqcready-md5-usage",
                "path": "a/x.py",
                "start": {"line": 1},
                "extra": {"severity": "ERROR", "lines": "hashlib.md5(x)",
                          "metadata": {"cypqcready": {
                              "ruleId": "CQR-MD5", "severity": "critical",
                              "category": "deprecated", "algorithm": "MD5",
                              "phase": 1, "label": "MD5 hash",
                              "recommendation": "Remove."}}},
            }],
        }
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "semgrep.json"
            src.write_text(json.dumps(doc))
            out = Path(tmp) / "out"
            code, _, _ = self.run_cli([
                "import-semgrep", str(src), "--format", "cbom",
                "--out", str(out), "--now", "2026-12-21T00:00:00Z"])
            self.assertEqual(code, 0)
            cbom = json.loads((out / "cypqcready.cyclonedx-1.7.json").read_text())
            self.assertEqual(cbom["bomFormat"], "CycloneDX")
            self.assertTrue(any(
                c["name"].startswith("MD5") for c in cbom["components"]))

    def test_bad_json_exit_1(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "bad.json"
            src.write_text("nope{")
            code, _, err = self.run_cli(["import-semgrep", str(src)])
            self.assertEqual(code, 1)
            self.assertIn("error", err)


class TestValidateCommand(CliCase):
    def _write(self, tmp, doc):
        p = Path(tmp) / "doc.json"
        p.write_text(json.dumps(doc))
        return p

    def test_valid_cbom(self):
        from test_validate import good_cdx  # sibling test module helper
        with tempfile.TemporaryDirectory() as tmp:
            p = self._write(tmp, good_cdx())
            code, out, _ = self.run_cli(["validate", str(p)])
            self.assertEqual(code, 0)
            self.assertIn("OK", out)

    def test_invalid_cbom(self):
        from test_validate import good_cdx
        doc = good_cdx()
        doc["serialNumber"] = "bogus"
        with tempfile.TemporaryDirectory() as tmp:
            p = self._write(tmp, doc)
            code, out, _ = self.run_cli(["validate", str(p)])
            self.assertEqual(code, 1)
            self.assertIn("serialNumber", out)

    def test_garbage_file_exit_1(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "x.json"
            p.write_text("{broken")
            code, _, _ = self.run_cli(["validate", str(p)])
            self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
