import unittest

from cypqcready import load_registry, load_rules
from cypqcready.engine import ANALYZERS, Engine


def make_engine() -> Engine:
    return Engine(load_registry(), load_rules())


class AnalyzerCase(unittest.TestCase):
    def setUp(self):
        self.eng = make_engine()

    def run_analyzer(self, name, rule_id, captured):
        rule = self.eng.rules_by_id[rule_id]
        return ANALYZERS[name](self.eng, rule, captured, "line", "match")


class TestTlsProtocols(AnalyzerCase):
    def test_sslv3_critical(self):
        out = self.run_analyzer("tls-protocols", "CQR-NGX-PROTO",
                                "SSLv3 TLSv1")
        self.assertTrue(any(e["severity"] == "critical" for e in out))

    def test_tlsv1_medium(self):
        out = self.run_analyzer("tls-protocols", "CQR-NGX-PROTO", "TLSv1.1")
        self.assertTrue(any(e["severity"] == "medium" for e in out))

    def test_modern_ok_low_note(self):
        out = self.run_analyzer("tls-protocols", "CQR-NGX-PROTO",
                                "TLSv1.2 TLSv1.3")
        self.assertFalse(any(e["severity"] in ("critical", "medium") for e in out))

    def test_all_token_low(self):
        out = self.run_analyzer("tls-protocols", "CQR-NGX-PROTO", "all")
        self.assertTrue(any(e["severity"] == "low" for e in out))


class TestCipherString(AnalyzerCase):
    def test_broken_suites(self):
        out = self.run_analyzer("cipher-string", "CQR-CIPHER-STRING",
                                "ALL:!aNULL:RC4+RSA:+EXP")
        self.assertTrue(any(e["severity"] == "critical" for e in out))
        self.assertTrue(any(e["algorithm"] == "RC4" for e in out))

    def test_tls13_suite_assets(self):
        out = self.run_analyzer("cipher-string", "CQR-CIPHER-STRING",
                                "TLS_AES_128_GCM_SHA256")
        algos = [e["algorithm"] for e in out]
        self.assertIn("AES-128-GCM", algos)
        self.assertIn("ECDH-Generic", algos)
        self.assertTrue(any(e["severity"] == "medium"
                            for e in out if e["algorithm"] == "AES-128-GCM"))

    def test_static_rsa_kex(self):
        out = self.run_analyzer(
            "cipher-string", "CQR-CIPHER-STRING",
            "TLS_RSA_WITH_AES_256_GCM_SHA384")
        self.assertTrue(any(e["algorithm"] == "RSA-Generic"
                            and e["severity"] == "medium" for e in out))
        self.assertTrue(any(e["algorithm"] == "AES-256-GCM" for e in out))

    def test_3des_critical(self):
        out = self.run_analyzer(
            "cipher-string", "CQR-CIPHER-STRING",
            "TLS_RSA_WITH_3DES_EDE_CBC_SHA")
        self.assertTrue(any(e["algorithm"] == "3DES-TDEA"
                            and e["severity"] == "critical" for e in out))

    def test_sha1_mac_medium(self):
        out = self.run_analyzer("cipher-string", "CQR-CIPHER-STRING",
                                "ECDHE-RSA-AES128-SHA")
        self.assertTrue(any(e["algorithm"] == "SHA-1"
                            and e["severity"] == "medium" for e in out))

    def test_seclevel_in_list(self):
        out = self.run_analyzer("cipher-string", "CQR-CIPHER-STRING",
                                "DEFAULT:@SECLEVEL=1")
        self.assertTrue(any(e["severity"] == "critical" for e in out))

    def test_modern_suite_info_only(self):
        out = self.run_analyzer("cipher-string", "CQR-CIPHER-STRING",
                                "ECDHE-RSA-AES256-GCM-SHA384")
        self.assertFalse(any(e["severity"] in ("critical", "medium") for e in out))

    def test_openssl_legacy_name(self):
        out = self.run_analyzer("cipher-string", "CQR-CIPHER-STRING",
                                "DES-CBC3-SHA")
        self.assertTrue(any(e["algorithm"] == "3DES-TDEA"
                            and e["severity"] == "critical" for e in out))


class TestSshKex(AnalyzerCase):
    def test_group1_critical_and_no_pq_note(self):
        out = self.run_analyzer("ssh-kex", "CQR-SSH-KEX",
                                "diffie-hellman-group1-sha1,curve25519-sha256")
        self.assertTrue(any(e["severity"] == "critical"
                            and e["algorithm"] == "FFDH-1024" for e in out))
        self.assertTrue(any(e["algorithm"] == "ML-KEM-768" for e in out))

    def test_pq_kex_no_no_pq_note(self):
        out = self.run_analyzer(
            "ssh-kex", "CQR-SSH-KEX",
            "mlkem768x25519-sha256,sntrup761x25519-v01@openssh.com")
        self.assertFalse(any(e["algorithm"] == "ML-KEM-768"
                             and "no PQ" in e["note"] for e in out))
        self.assertTrue(any(e["algorithm"] == "sntrup761x25519-OpenSSH"
                            for e in out))


class TestSshCiphers(AnalyzerCase):
    def test_broken_ciphers(self):
        out = self.run_analyzer("ssh-ciphers", "CQR-SSH-CIPHERS",
                                "3des-cbc,arcfour128,aes128-cbc")
        algos = [(e["algorithm"], e["severity"]) for e in out]
        self.assertIn(("3DES-TDEA", "critical"), algos)
        self.assertIn(("RC4", "critical"), algos)
        self.assertIn(("AES-128-CBC", "medium"), algos)

    def test_mac_rule(self):
        out = self.run_analyzer("ssh-ciphers", "CQR-SSH-CIPHERS",
                                "hmac-sha1,hmac-sha2-256")
        self.assertTrue(any(e["algorithm"] == "HMAC-SHA1"
                            and e["severity"] == "medium" for e in out))
        self.assertTrue(any(e["algorithm"] == "HMAC-SHA256" for e in out))


class TestIpsec(AnalyzerCase):
    def test_weak_proposal(self):
        out = self.run_analyzer("ipsec-ike", "CQR-IPSEC",
                                "aes128-sha1-modp1024")
        algos = [(e["algorithm"], e["severity"]) for e in out]
        self.assertIn(("AES-128-Generic", "medium"), algos)
        self.assertIn(("SHA-1", "medium"), algos)
        self.assertIn(("FFDH-1024", "critical"), algos)

    def test_3des_esp(self):
        out = self.run_analyzer("ipsec-ike", "CQR-IPSEC", "3des-sha1")
        self.assertTrue(any(e["algorithm"] == "3DES-TDEA"
                            and e["severity"] == "critical" for e in out))

    def test_strong_proposal(self):
        out = self.run_analyzer("ipsec-ike", "CQR-IPSEC",
                                "aes256-sha256-modp2048")
        self.assertFalse(any(e["severity"] in ("critical", "medium") for e in out))

    def test_ec_group(self):
        out = self.run_analyzer("ipsec-ike", "CQR-IPSEC", "aes256-sha256-dh19")
        self.assertTrue(any(e["algorithm"] == "ECDH-P256" for e in out))


class TestOpensslGroups(AnalyzerCase):
    def test_no_pq_group_flagged(self):
        out = self.run_analyzer("openssl-groups", "CQR-OPENSSL-GROUPS",
                                "P-256:X25519")
        self.assertTrue(any(e["algorithm"] == "ML-KEM-768"
                            and e["severity"] == "medium" for e in out))
        self.assertTrue(any(e["algorithm"] == "ECDH-X25519" for e in out))

    def test_pq_group_present(self):
        out = self.run_analyzer("openssl-groups", "CQR-OPENSSL-GROUPS",
                                "X25519:P-256:X25519MLKEM768")
        self.assertFalse(any(e["algorithm"] == "ML-KEM-768"
                             and "no PQ" in e["note"] for e in out))
        self.assertTrue(any(e["algorithm"] == "X25519MLKEM768" for e in out))


class TestSeclevel(AnalyzerCase):
    def test_level_0_critical(self):
        out = self.run_analyzer("seclevel", "CQR-OPENSSL-SECLEVEL", "0")
        self.assertEqual(out[0]["severity"], "critical")

    def test_level_1_critical(self):
        out = self.run_analyzer("seclevel", "CQR-OPENSSL-SECLEVEL", "1")
        self.assertEqual(out[0]["severity"], "critical")

    def test_level_2_low(self):
        out = self.run_analyzer("seclevel", "CQR-OPENSSL-SECLEVEL", "2")
        self.assertEqual(out[0]["severity"], "low")

    def test_level_3_nothing(self):
        out = self.run_analyzer("seclevel", "CQR-OPENSSL-SECLEVEL", "3")
        self.assertEqual(out, [])


if __name__ == "__main__":
    unittest.main()
