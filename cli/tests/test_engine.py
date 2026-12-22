import json
import unittest
from pathlib import Path

from cypqcready import load_registry, load_rules
from cypqcready.engine import Engine

REPO = Path(__file__).resolve().parents[2]
DEMO = REPO / "examples" / "demo-app"


def make_engine() -> Engine:
    return Engine(load_registry(), load_rules())


class TestEngineData(unittest.TestCase):
    def setUp(self):
        self.eng = make_engine()

    def test_registry_integrity(self):
        for alg in self.eng.registry["algorithms"]:
            self.assertIn("id", alg)
            self.assertIn("primitive", alg)
            self.assertIn("impact", alg)
            self.assertIn("status", alg)
        ids = [a["id"] for a in self.eng.registry["algorithms"]]
        self.assertEqual(len(ids), len(set(ids)))

    def test_rules_compile(self):
        for rule in self.eng.rules["rules"]:
            self.eng._patterns(rule)  # must not raise

    def test_rule_algorithms_exist(self):
        for rule in self.eng.rules["rules"]:
            alg = rule.get("algorithm")
            if alg and alg != "ECC":
                self.assertIn(alg, self.eng.algorithms, rule["id"])
            for variant in (rule.get("bitsVariants") or {}).values():
                self.assertIn(variant, self.eng.algorithms, rule["id"])

    def test_aliases_resolve(self):
        for key, target in self.eng.registry["aliases"].items():
            if target is not None:
                self.assertIn(target, self.eng.algorithms, key)


class TestClassification(unittest.TestCase):
    def setUp(self):
        self.eng = make_engine()

    def test_quantum_ready(self):
        self.assertEqual(self.eng.classify(self.eng.entry("ML-KEM-768")),
                         "quantum-ready")

    def test_hybrid(self):
        self.assertEqual(self.eng.classify(self.eng.entry("X25519MLKEM768")),
                         "hybrid")

    def test_shor(self):
        self.assertEqual(self.eng.classify(self.eng.entry("RSA-2048")),
                         "quantum-vulnerable")
        self.assertEqual(self.eng.classify(self.eng.entry("ECDSA-P256")),
                         "quantum-vulnerable")

    def test_broken(self):
        self.assertEqual(self.eng.classify(self.eng.entry("MD5")),
                         "classical-broken")
        self.assertEqual(self.eng.classify(self.eng.entry("RC4")),
                         "classical-broken")

    def test_grover(self):
        self.assertEqual(self.eng.classify(self.eng.entry("AES-128-GCM")),
                         "grover-weakened")

    def test_acceptable(self):
        self.assertEqual(self.eng.classify(self.eng.entry("AES-256-GCM")),
                         "acceptable")
        self.assertEqual(self.eng.classify(self.eng.entry("SHA-384")),
                         "acceptable")

    def test_material_for_unknown(self):
        self.assertEqual(self.eng.classify(None), "material")


class TestResolvers(unittest.TestCase):
    def setUp(self):
        self.eng = make_engine()

    def test_alias_longest_first(self):
        # x25519mlkem768 (14 chars) must beat mlkem768 (8 chars)
        self.assertEqual(self.eng.resolve_alias("group X25519MLKEM768"),
                         "X25519MLKEM768")

    def test_alias_normalization(self):
        self.assertEqual(self.eng.resolve_alias("ML-KEM-768"), "ML-KEM-768")
        self.assertEqual(self.eng.resolve_alias("mlkem768"), "ML-KEM-768")
        self.assertEqual(self.eng.resolve_alias("ml_kem 768"), "ML-KEM-768")
        self.assertIsNone(self.eng.resolve_alias("nothing to see"))

    def test_alias_keys_normalize_separators(self):
        # m1 regression: hyphenated alias keys must match normalized text
        self.assertEqual(self.eng.resolve_alias("HMAC-SHA1"), "HMAC-SHA1")
        self.assertEqual(self.eng.resolve_alias("hmacsha1"), "HMAC-SHA1")
        self.assertEqual(self.eng.resolve_alias("AES-128-CBC"), "AES-128-CBC")
        self.assertEqual(self.eng.resolve_alias("des-ede3"), "3DES-TDEA")
        self.assertEqual(self.eng.resolve_alias("sha3-256"), "SHA3-256")

    def test_ecc_curve_variants(self):
        self.assertEqual(self.eng.resolve_ecc("sign with ECDSA secp256r1"),
                         "ECDSA-P256")
        self.assertEqual(self.eng.resolve_ecc("ECDH P-384 key exchange"),
                         "ECDH-P384")
        self.assertEqual(self.eng.resolve_ecc("X25519()"), "ECDH-X25519")
        self.assertEqual(self.eng.resolve_ecc("ed25519 keys"), "Ed25519")
        self.assertEqual(self.eng.resolve_ecc("ECDSA sign"), "ECDSA-Generic")
        self.assertEqual(self.eng.resolve_ecc("ECDH compute"), "ECDH-Generic")


class TestScanText(unittest.TestCase):
    def setUp(self):
        self.eng = make_engine()

    def _algos(self, findings):
        return {(f["ruleId"], f["algorithm"]) for f in findings}

    def test_rsa_keybits_extraction(self):
        findings = self.eng.scan_text(
            "t.py", "k = RSA.generate(1024)\n", "code")
        rsa = [f for f in findings if f["ruleId"] == "CQR-RSA-USE"]
        self.assertTrue(rsa)
        self.assertTrue(any(f["algorithm"] == "RSA-1024" for f in rsa))
        weak = [f for f in rsa if f["algorithm"] == "RSA-1024"]
        self.assertEqual(weak[0]["severity"], "critical")

    def test_rsa_strong_not_escalated(self):
        findings = self.eng.scan_text(
            "t.py", "k = rsa.generate_private_key(65537, 2048)\n", "code")
        rsa = [f for f in findings if f["ruleId"] == "CQR-RSA-USE"]
        self.assertTrue(any(f["severity"] == "high" for f in rsa))
        self.assertFalse(any(f["severity"] == "critical" for f in rsa))

    def test_md5_and_sha1(self):
        findings = self.eng.scan_text(
            "t.java", "MessageDigest.getInstance(\"MD5\");\n"
                      "MessageDigest.getInstance(\"SHA-1\");\n", "code")
        algos = self._algos(findings)
        self.assertIn(("CQR-MD5", "MD5"), algos)
        self.assertIn(("CQR-SHA1", "SHA-1"), algos)

    def test_ecb_mode(self):
        findings = self.eng.scan_text(
            "t.py", "cipher = AES.new(k, AES.MODE_ECB)\n", "code")
        self.assertTrue(any(f["ruleId"] == "CQR-ECB-MODE" for f in findings))

    def test_pem_material(self):
        key = "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----\n"
        findings = self.eng.scan_text("k.pem", key, "config")
        pk = [f for f in findings if f["ruleId"] == "CQR-PRIVATE-KEY"]
        self.assertEqual(len(pk), 1)
        self.assertEqual(pk[0]["assetType"], "related-crypto-material")

    def test_encrypted_pem_is_info(self):
        key = "-----BEGIN ENCRYPTED PRIVATE KEY-----\nabc\n-----END ENCRYPTED PRIVATE KEY-----\n"
        findings = self.eng.scan_text("k.pem", key, "config")
        pk = [f for f in findings if f["ruleId"] == "CQR-PRIVATE-KEY"]
        self.assertEqual(pk[0]["severity"], "info")

    def test_pq_detection_via_alias(self):
        findings = self.eng.scan_text(
            "t.py", "kem = ml_kem_768.generate_keypair()\n", "code")
        mlkem = [f for f in findings if f["ruleId"] == "CQR-MLKEM"]
        self.assertEqual(mlkem[0]["algorithm"], "ML-KEM-768")

    def test_hybrid_detection(self):
        findings = self.eng.scan_text(
            "t.go", "group := \"X25519MLKEM768\"\n", "code")
        hyb = [f for f in findings if f["ruleId"] == "CQR-HYBRID-KEX"]
        self.assertEqual(hyb[0]["algorithm"], "X25519MLKEM768")
        self.assertEqual(hyb[0]["category"], "hybrid")

    def test_ecdhe_maps_to_ecdh_not_ffdh(self):
        findings = self.eng.scan_text(
            "t.py", "suite = 'ECDHE-RSA-AES128-GCM-SHA256'\n", "code")
        dh = [f for f in findings if f["ruleId"] == "CQR-DH-USE"]
        self.assertEqual(dh, [])
        ecc = [f for f in findings if f["ruleId"] == "CQR-ECC-USE"]
        self.assertTrue(any(f["algorithm"] == "ECDH-Generic" for f in ecc))

    def test_one_finding_per_rule_per_line(self):
        # both md5 words on the same line -> single MD5 finding
        findings = self.eng.scan_text(
            "t.py", "h = hashlib.md5(a); h2 = hashlib.md5(b)\n", "code")
        md5 = [f for f in findings if f["ruleId"] == "CQR-MD5"]
        self.assertEqual(len(md5), 1)

    def test_config_rules_do_not_fire_on_code_kind_and_vice_versa(self):
        # analyzer rules target config; a code-kind scan must not run them
        findings = self.eng.scan_text(
            "t.py", "ssl_protocols SSLv3 TLSv1;\n", "code")
        self.assertFalse(any(f["ruleId"] == "CQR-NGX-PROTO" for f in findings))

    def test_finding_ids_stable(self):
        f1 = self.eng.scan_text("t.py", "hashlib.md5(x)\n", "code")
        f2 = self.eng.scan_text("t.py", "hashlib.md5(x)\n", "code")
        self.assertEqual(f1[0]["id"], f2[0]["id"])


class TestInventory(unittest.TestCase):
    def setUp(self):
        self.eng = make_engine()
        self.findings, self.stats = self.eng.scan_root(str(DEMO))
        self.inv = self.eng.build_inventory(
            self.findings, self.stats, "2026-12-21T00:00:00Z")

    def test_golden_corpus_numbers(self):
        # Golden values: catch accidental detection regressions.
        self.assertEqual(self.stats["filesScanned"], 12)
        self.assertEqual(self.stats["filesSkipped"], 1)
        self.assertEqual(len(self.inv["findings"]), 89)
        self.assertEqual(self.inv["readiness"]["severityCounts"], {
            "critical": 27, "high": 30, "medium": 17, "low": 2, "info": 13})
        self.assertEqual(self.inv["readiness"]["classificationCounts"], {
            "acceptable": 3, "classical-broken": 5, "grover-weakened": 5,
            "hybrid": 1, "material": 3, "quantum-ready": 2,
            "quantum-vulnerable": 9})

    def test_score_and_grade(self):
        r = self.inv["readiness"]
        self.assertEqual(r["score"], 0)
        self.assertEqual(r["grade"], "F")

    def test_findings_sorted_deterministically(self):
        keys = [(f["file"], f["line"], f["ruleId"], f["match"], f["severity"])
                for f in self.inv["findings"]]
        self.assertEqual(keys, sorted(keys))

    def test_assets_have_registry_data(self):
        md5 = next(a for a in self.inv["assets"] if a["id"] == "MD5")
        self.assertEqual(md5["algorithm"]["oid"], "1.2.840.113549.2.5")
        self.assertEqual(md5["algorithm"]["status"], "broken")
        mlkem = next(a for a in self.inv["assets"] if a["id"] == "ML-KEM-768")
        self.assertEqual(mlkem["algorithm"]["oid"],
                         "2.16.840.1.101.3.4.4.2")
        self.assertEqual(mlkem["algorithm"]["nistCategory"], 3)

    def test_roadmap_phases(self):
        self.assertEqual([p["phase"] for p in self.inv["roadmap"]],
                         [0, 1, 2, 3, 4])
        phase1 = self.inv["roadmap"][1]
        self.assertTrue(phase1["actions"])

    def test_timeline_present(self):
        self.assertTrue(self.inv["timeline"])
        self.assertIn("2030", self.inv["timeline"][1]["date"])

    def test_determinism_same_input(self):
        inv2 = self.eng.build_inventory(
            self.findings, self.stats, "2026-12-21T00:00:00Z")
        self.assertEqual(json.dumps(self.inv, sort_keys=True),
                         json.dumps(inv2, sort_keys=True))


if __name__ == "__main__":
    unittest.main()
