"""Golden regression tests + data synchronization guard.

These tie the CLI, the generated console data bundle, and the demo corpus
golden numbers together, catching:
- accidental detection changes (golden counts),
- stale generated artifacts (console/js/data.js, demo-data.js, cli data copy).
"""

import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO / "cli") not in sys.path:
    sys.path.insert(0, str(REPO / "cli"))

from cypqcready import load_registry, load_rules  # noqa: E402
from cypqcready.engine import Engine  # noqa: E402

DEMO = REPO / "examples" / "demo-app"


class TestGeneratedArtifactsInSync(unittest.TestCase):
    def test_sync_data_check(self):
        r = subprocess.run(
            [sys.executable, str(REPO / "scripts" / "sync_data.py"), "--check"],
            capture_output=True, text=True)
        self.assertEqual(r.returncode, 0,
                         f"generated artifacts stale:\n{r.stdout}{r.stderr}")

    def test_cli_package_data_matches_source(self):
        for name in ("registry.json", "rules.json", "certin-map.json",
                     "vulndb.json", "pact-map.json"):
            src = (REPO / "data" / name).read_text(encoding="utf-8")
            copy = (REPO / "cli" / "cypqcready" / "data" / name).read_text(
                encoding="utf-8")
            self.assertEqual(src, copy, f"cli data copy stale: {name}")


class TestGoldenCorpus(unittest.TestCase):
    """Locked numbers for examples/demo-app — change intentionally only."""

    GOLDEN = {
        "filesScanned": 12,
        "filesSkipped": 1,
        "findings": 89,
        "score": 0,
        "grade": "F",
        "severity": {"critical": 27, "high": 30, "medium": 17, "low": 2,
                     "info": 13},
        "classifications": {"acceptable": 3, "classical-broken": 5,
                            "grover-weakened": 5, "hybrid": 1, "material": 3,
                            "quantum-ready": 2, "quantum-vulnerable": 9},
    }

    @classmethod
    def setUpClass(cls):
        eng = Engine(load_registry(), load_rules())
        findings, stats = eng.scan_root(str(DEMO))
        cls.inv = eng.build_inventory(findings, stats, "2026-12-21T00:00:00Z")
        cls.stats = stats
        cls.readiness = cls.inv["readiness"]

    def test_counts(self):
        self.assertEqual(self.stats["filesScanned"], self.GOLDEN["filesScanned"])
        self.assertEqual(self.stats["filesSkipped"], self.GOLDEN["filesSkipped"])
        self.assertEqual(len(self.inv["findings"]), self.GOLDEN["findings"])

    def test_readiness(self):
        self.assertEqual(self.readiness["score"], self.GOLDEN["score"])
        self.assertEqual(self.readiness["grade"], self.GOLDEN["grade"])
        self.assertEqual(self.readiness["severityCounts"], self.GOLDEN["severity"])
        self.assertEqual(self.readiness["classificationCounts"],
                         self.GOLDEN["classifications"])

    def test_expected_rules_fire(self):
        rule_ids = {f["ruleId"] for f in self.inv["findings"]}
        expected_rules = ("CQR-RSA-USE", "CQR-ECC-USE", "CQR-DH-USE",
                          "CQR-MD5", "CQR-SHA1", "CQR-DES", "CQR-RC4",
                          "CQR-AES128", "CQR-ECB-MODE", "CQR-TLS-RSA-KEX",
                          "CQR-TLS-LEGACY", "CQR-EXPORT-CIPHER",
                          "CQR-MLKEM", "CQR-HYBRID-KEX", "CQR-PRIVATE-KEY",
                          "CQR-CERTIFICATE", "CQR-NGX-PROTO",
                          "CQR-CIPHER-STRING", "CQR-SSH-KEX",
                          "CQR-SSH-CIPHERS", "CQR-IPSEC",
                          "CQR-OPENSSL-GROUPS", "CQR-OPENSSL-SECLEVEL")
        for expected in expected_rules:
            self.assertIn(expected, rule_ids,
                          f"expected rule {expected} to fire on demo corpus")

    def test_expected_algorithm_assets(self):
        asset_ids = {a["id"] for a in self.inv["assets"]}
        for expected in ("RSA-1024", "RSA-Generic", "MD5", "SHA-1",
                         "3DES-TDEA", "AES-128-Generic", "ML-KEM-768",
                         "X25519MLKEM768", "ECDH-X25519", "Ed25519",
                         "FFDH-1024", "@certificate", "@private-key"):
            self.assertIn(expected, asset_ids)


if __name__ == "__main__":
    unittest.main()
