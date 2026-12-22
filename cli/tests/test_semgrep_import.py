import json
import os
import shutil
import subprocess
import unittest
from pathlib import Path

from cypqcready import load_registry, load_rules
from cypqcready.engine import Engine
from cypqcready import semgrep_import

REPO = Path(__file__).resolve().parents[2]
DEMO = REPO / "examples" / "demo-app"
SEMGREP = os.environ.get("CYPQCREADY_SEMGREP", shutil.which("semgrep") or "")


def make_engine() -> Engine:
    return Engine(load_registry(), load_rules())


CANNED_SEMGREP = {
    "results": [
        {
            "check_id": "cypqcready-rsa-usage",
            "path": str(DEMO / "app" / "checkout.js"),
            "start": {"line": 6},
            "extra": {
                "severity": "WARNING",
                # semgrep OSS often returns the literal placeholder:
                "lines": "requires login",
                "metadata": {"cypqcready": {
                    "ruleId": "CQR-RSA-USE", "severity": "high",
                    "category": "shor", "algorithm": "RSA-Generic",
                    "phase": 3, "label": "RSA public-key cryptography",
                    "recommendation": "Migrate to ML-DSA-65 / ML-KEM-768.",
                }},
            },
        },
        {
            "check_id": "cypqcready-md5-usage",
            "path": "app/other.java",
            "start": {"line": 4},
            "extra": {
                "severity": "ERROR",
                "lines": "MessageDigest md = MessageDigest.getInstance(\"MD5\");",
                "metadata": {"cypqcready": {
                    "ruleId": "CQR-MD5", "severity": "critical",
                    "category": "deprecated", "algorithm": "MD5",
                    "phase": 1, "label": "MD5 hash",
                    "recommendation": "Remove MD5.",
                }},
            },
        },
    ],
    "errors": [],
}


class TestSemgrepImport(unittest.TestCase):
    def setUp(self):
        self.eng = make_engine()
        self.demo_py = str(DEMO / "app" / "payments.py")

    def test_parse_canned(self):
        findings = semgrep_import.parse_semgrep_json(CANNED_SEMGREP, self.eng)
        self.assertEqual(len(findings), 2)
        by_rule = {f["ruleId"]: f for f in findings}
        self.assertEqual(by_rule["CQR-RSA-USE"]["severity"], "high")
        self.assertEqual(by_rule["CQR-RSA-USE"]["engine"], "semgrep")
        self.assertEqual(by_rule["CQR-MD5"]["algorithm"], "MD5")
        self.assertEqual(by_rule["CQR-MD5"]["phase"], 1)

    def test_requires_login_placeholder_resolved_from_file(self):
        findings = semgrep_import.parse_semgrep_json(CANNED_SEMGREP, self.eng)
        by_rule = {f["ruleId"]: f for f in findings}
        # checkout.js line 6 contains generateKeyPair(1024); the importer
        # reads the real line when semgrep gates the snippet
        self.assertIn("rsa", by_rule["CQR-RSA-USE"]["match"].lower())

    def test_fallback_severity_mapping(self):
        doc = {"results": [{
            "check_id": "unknown-rule", "path": "x.py",
            "start": {"line": 1},
            "extra": {"severity": "INFO", "lines": "EVP_PKEY_EC ec stuff",
                      "metadata": {}},
        }]}
        findings = semgrep_import.parse_semgrep_json(doc, self.eng)
        self.assertEqual(findings[0]["severity"], "low")
        self.assertTrue(findings[0]["label"].startswith("Semgrep finding"))

    def test_algorithm_fallback_from_line(self):
        doc = {"results": [{
            "check_id": "unknown-rule", "path": "x.py",
            "start": {"line": 1},
            "extra": {"severity": "WARNING",
                      "lines": "kem = ml_kem_768.generate()",
                      "metadata": {}},
        }]}
        findings = semgrep_import.parse_semgrep_json(doc, self.eng)
        self.assertEqual(findings[0]["algorithm"], "ML-KEM-768")

    def test_foreign_severity_sanitized(self):
        # m6 regression: metadata severities outside the enum must not
        # crash build_readiness (KeyError) downstream
        doc = {"results": [{
            "check_id": "r", "path": "x.py", "start": {"line": 1},
            "extra": {"severity": "WARNING", "lines": "md5(x)",
                      "metadata": {"cypqcready": {
                          "severity": "P1", "category": "deprecated",
                          "algorithm": "MD5", "phase": 1,
                          "label": "x", "recommendation": "y"}}},
        }]}
        findings = semgrep_import.parse_semgrep_json(doc, self.eng)
        self.assertEqual(findings[0]["severity"], "low")
        stats = {"target": "t", "filesScanned": 1, "filesSkipped": 0,
                 "binaryFiles": 0, "bytes": 0, "skippedExts": {}, "excludes": []}
        inv = semgrep_import.import_inventory(doc, self.eng, stats,
                                              "2026-12-21T00:00:00Z")
        self.assertIn(inv["readiness"]["severityCounts"]["low"], (0, 1))

    def test_match_truncation_matches_util(self):
        # m2 regression: long lines truncate identically to util.truncate
        long_line = "rsa" + "x" * 300 + "2048"
        doc = {"results": [{
            "check_id": "r", "path": "x.py", "start": {"line": 1},
            "extra": {"severity": "WARNING", "lines": long_line,
                      "metadata": {}},
        }]}
        findings = semgrep_import.parse_semgrep_json(doc, self.eng)
        from cypqcready.util import truncate
        self.assertEqual(findings[0]["match"], truncate(long_line.strip(), 160))
        self.assertEqual(findings[0]["snippet"], truncate(long_line, 200))

    def test_import_inventory_shape(self):
        stats = {"target": "semgrep-import", "filesScanned": 0,
                 "filesSkipped": 0, "binaryFiles": 0, "bytes": 0,
                 "skippedExts": {}, "excludes": []}
        inv = semgrep_import.import_inventory(
            CANNED_SEMGREP, self.eng, stats, "2026-12-21T00:00:00Z")
        self.assertEqual(inv["readiness"]["findingsCount"], 2)
        self.assertTrue(inv["assets"])
        self.assertEqual(len(inv["roadmap"]), 5)

    def test_missing_file_read_is_tolerated(self):
        doc = {"results": [{
            "check_id": "r", "path": "/nonexistent/file.py",
            "start": {"line": 3},
            "extra": {"severity": "WARNING", "lines": "requires login",
                      "metadata": {}},
        }]}
        findings = semgrep_import.parse_semgrep_json(doc, self.eng)
        self.assertEqual(findings[0]["match"], "")

    @unittest.skipUnless(SEMGREP, "semgrep not installed (set CYPQCREADY_SEMGREP)")
    def test_real_semgrep_run_imports(self):
        # Scan from inside the corpus directory: the repo-root
        # Scan from inside the corpus directory: result paths become
        # corpus-relative ("app/payments.py"), which the importer handles
        # like any other path. (Fixture lines carry inline `nosemgrep`
        # markers where they intentionally trip the pack's own rules; the
        # builtin engine still reports those.)
        out = subprocess.run(
            [SEMGREP, "scan",
             "--config", str(REPO / "semgrep" / "cypqcready-code.yml"),
             "--config", str(REPO / "semgrep" / "cypqcready-configs.yml"),
             ".", "--json"],
            capture_output=True, text=True, timeout=300, cwd=str(DEMO))
        data = json.loads(out.stdout)
        self.assertEqual(data.get("errors"), [])
        inv = semgrep_import.import_inventory(
            data, self.eng,
            {"target": "semgrep", "filesScanned": 0, "filesSkipped": 0,
             "binaryFiles": 0, "bytes": 0, "skippedExts": {}, "excludes": []},
            "2026-12-21T00:00:00Z")
        self.assertGreater(inv["readiness"]["findingsCount"], 10)
        rule_ids = {f["ruleId"] for f in inv["findings"]}
        # Config analyzers and unsuppressed lines must fire; note that RSA
        # lines in the fixture carry inline `nosemgrep` markers (the corpus
        # is an intentional SAST fixture), so the semgrep RSA rules are
        # suppressed there while the builtin engine still reports them.
        for expected in ("CQR-MD5", "CQR-SSH-KEX", "CQR-IPSEC",
                         "CQR-OPENSSL-SECLEVEL", "CQR-TLS-RSA-KEX",
                         "CQR-MLKEM"):
            self.assertIn(expected, rule_ids)


if __name__ == "__main__":
    unittest.main()
