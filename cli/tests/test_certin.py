"""CERT-In v2.0 conformance tests: certin helpers, org config, ASN.1/PEM
parsing, CBOM emission fields, and the validate --profile cert-in gate.
"""

import json
import tempfile
import unittest
from pathlib import Path

try:
    import jsonschema  # noqa: F401
    HAVE_JSONSCHEMA = True
except ImportError:
    HAVE_JSONSCHEMA = False

from cypqcready import asn1min, certin, config as config_mod
from cypqcready import load_registry, load_rules
from cypqcready import emit_cdx, emit_report, emit_spdx
from cypqcready import validate as validate_mod
from cypqcready.engine import Engine

REPO = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).resolve().parent / "fixtures"
DEMO = REPO / "examples" / "demo-app"
NOW = "2026-12-21T00:00:00Z"

ORG = {
    "supplier": {"name": "Acme Corp"},
    "author": {"name": "Security Team"},
    "namespace": "AcmeCorp",
    "license": "Apache-2.0",
    "componentVersion": "2.1.0",
}
BOM = {"level": "complete", "class": "source"}


def make_inventory(org=None, bom=None):
    from cypqcready import load_vulndb
    eng = Engine(load_registry(), load_rules(), load_vulndb())
    findings, stats = eng.scan_root(str(DEMO))
    return eng, eng.build_inventory(findings, stats, NOW, org=org, bom=bom)


class TestCertinHelpers(unittest.TestCase):
    def test_eol_dates_follow_ir8547(self):
        self.assertEqual(certin.eol_date("deprecated-2030"), "2035-12-31")
        self.assertEqual(certin.eol_date("disallowed-2030"), "2030-12-31")
        self.assertEqual(certin.eol_date("broken"), "immediate")
        self.assertEqual(certin.eol_date("approved"), "unknown")
        self.assertEqual(certin.eol_date(None), "unknown")

    def test_criticality_bands(self):
        self.assertEqual(certin.criticality("critical"), "critical")
        self.assertEqual(certin.criticality("info"), "low")
        self.assertEqual(certin.criticality(None), "low")

    def test_patch_status(self):
        self.assertEqual(certin.patch_status("ML-DSA-65"), "update-available")
        self.assertEqual(certin.patch_status(None), "none-known")

    def test_mode_from_id_and_registry(self):
        self.assertEqual(certin.mode_for_id("AES-128-GCM"), "gcm")
        self.assertEqual(certin.mode_for_id("AES-256-CBC"), "cbc")
        self.assertIsNone(certin.mode_for_id("AES-128-Generic"))
        self.assertEqual(certin.mode_for_id("ChaCha20-Poly1305", "aead"), "aead")
        self.assertEqual(certin.mode_for_id("RSA-Generic"), None)

    def test_crypto_functions_by_primitive(self):
        self.assertEqual(certin.crypto_functions("hash"), ["digest"])
        self.assertEqual(certin.crypto_functions("kem"),
                         ["key-encapsulation", "key-decapsulation"])
        self.assertEqual(certin.crypto_functions(None), ["unknown"])
        self.assertEqual(certin.crypto_functions("exotic"), ["unknown"])

    def test_purl_matches_certin_table3_style(self):
        purl = certin.certin_purl(
            "Apache Software Foundation", "Apache Tomcat", "9.0.71",
            {"os": "linux", "arch": "x86_64"})
        # Whitespace is removed (CERT-In Table 3 example concatenates
        # name parts), qualifiers sorted, case and dots preserved.
        self.assertEqual(
            purl,
            "pkg:supplier/ApacheSoftwareFoundation/ApacheTomcat@9.0.71"
            "?arch=x86_64&os=linux")
        self.assertEqual(certin.certin_purl("Acme Corp", "demo/app"),
                         "pkg:supplier/AcmeCorp/demo%2Fapp")

    def test_split_id_version(self):
        self.assertEqual(certin.split_id_version("RSA-1024"), ("RSA", "1024"))
        self.assertEqual(certin.split_id_version("ML-KEM-768"),
                         ("ML-KEM", "768"))
        self.assertEqual(certin.split_id_version("SHA-256"), ("SHA", "256"))
        self.assertEqual(certin.split_id_version("MD5"), ("MD5", None))

    def test_usage_restrictions(self):
        self.assertIn("2035", certin.usage_restriction("deprecated-2030"))
        self.assertEqual(certin.usage_restriction("approved"), "unknown")


class TestCertinProperties(unittest.TestCase):
    def test_all_table5_fields_present(self):
        _, inv = make_inventory(ORG, BOM)
        for asset in inv["assets"]:
            names = {p["name"] for p in certin.certin_properties(asset, ORG)}
            for field in ("supplier", "license", "origin", "dependencies",
                          "vulnerabilities", "patchStatus", "releaseDate",
                          "eolDate", "criticality", "usageRestrictions",
                          "checksums", "comments", "authorOfData",
                          "executable", "archive", "structured"):
                self.assertIn(f"cypqcready:certin:{field}", names)

    def test_unique_identifier_needs_namespace(self):
        _, inv = make_inventory(ORG, BOM)
        props = certin.certin_properties(inv["assets"][0], ORG)
        uids = [p["value"] for p in props
                if p["name"] == "cypqcready:certin:uniqueIdentifier"]
        self.assertTrue(uids and uids[0].startswith("pkg:supplier/AcmeCorp/"))
        no_ns = certin.certin_properties(inv["assets"][0], {"supplier": {}})
        self.assertNotIn(
            "cypqcready:certin:uniqueIdentifier",
            [p["name"] for p in no_ns])

    def test_roles_surfaced(self):
        _, inv = make_inventory(ORG, BOM)
        tls = next(a for a in inv["assets"] if a["id"] == "@tls-config")
        self.assertEqual(tls["roles"], ["use"])
        md5 = next(a for a in inv["assets"] if a["id"] == "MD5")
        # MD5 appears both as code usage (implement) and inside TLS cipher
        # lists (use) in the demo corpus — both roles must surface.
        self.assertIn("implement", md5["roles"])
        self.assertIn("use", md5["roles"])


class TestOrgConfig(unittest.TestCase):
    def test_missing_file_is_empty_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = config_mod.load_config(None, tmp)
            self.assertEqual(cfg, {"org": {}, "bom": {}})

    def test_explicit_missing_file_errors(self):
        with self.assertRaises(config_mod.ConfigError):
            config_mod.load_config("/nonexistent/cypqcready.json")

    def test_roundtrip_and_overrides(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cypqcready.json"
            path.write_text(json.dumps({
                "supplier": {"name": "Config Corp"},
                "namespace": "ConfigNS",
                "bom": {"level": "delivery", "class": "build"},
                "license": "MIT",
            }), encoding="utf-8")
            cfg = config_mod.load_config(str(path))
            self.assertEqual(cfg["org"]["supplier"]["name"], "Config Corp")
            merged = config_mod.apply_overrides(
                cfg, supplier="Flag Corp", bom_level="complete")
            self.assertEqual(merged["org"]["supplier"]["name"], "Flag Corp")
            self.assertEqual(merged["org"]["namespace"], "ConfigNS")
            self.assertEqual(merged["bom"]["level"], "complete")

    def test_invalid_values_rejected(self):
        bad = [
            {"bom": {"level": "bogus"}},
            {"bom": {"class": "bogus"}},
            {"supplier": "not-an-object"},
            {"namespace": "  "},
            {"unknownKey": 1},
        ]
        for data in bad:
            with self.assertRaises(config_mod.ConfigError, msg=data):
                config_mod._validate(data, "test")

    def test_malformed_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cypqcready.json"
            path.write_text("{not json", encoding="utf-8")
            with self.assertRaises(config_mod.ConfigError):
                config_mod.load_config(str(path))


class TestAsn1Min(unittest.TestCase):
    # Synthetic DER builders: the parser only walks structure, so tests can
    # construct deterministic keys without shipping any key material
    # (aidc-scan/semgrep rightly block committed private-key files).

    @staticmethod
    def _der(tag: int, content: bytes) -> bytes:
        if len(content) < 0x80:
            return bytes([tag, len(content)]) + content
        length = len(content).to_bytes((len(content).bit_length() + 7) // 8,
                                       "big")
        return bytes([tag, 0x80 | len(length)]) + length + content

    @classmethod
    def _int(cls, value: bytes) -> bytes:
        if value[0] & 0x80:
            value = b"\x00" + value
        return cls._der(0x02, value)

    @classmethod
    def _oid(cls, dotted: str) -> bytes:
        arcs = [int(x) for x in dotted.split(".")]
        body = bytes([arcs[0] * 40 + arcs[1]])
        for arc in arcs[2:]:
            chunk = b""
            while arc:
                chunk = bytes([arc & 0x7F]) + chunk
                arc >>= 7
            # set continuation bits except on the final byte
            out = b""
            for i, b in enumerate(chunk):
                out += bytes([b | (0x80 if i < len(chunk) - 1 else 0)])
            body += out
        return cls._der(0x06, body)

    @classmethod
    def _pem(cls, label: str, der: bytes) -> str:
        import base64
        body = base64.b64encode(der).decode()
        lines = "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
        return f"-----BEGIN {label}-----\n{lines}\n-----END {label}-----"

    MODULUS = bytes([0xC7]) + bytes(range(1, 256))  # 2048 bits, deterministic

    @classmethod
    def synth_rsa_pkcs1(cls) -> str:
        seq = cls._int(b"\x00") + cls._int(cls.MODULUS) + cls._int(b"\x01\x00\x01")
        return cls._pem("RSA PRIVATE KEY", cls._der(0x30, seq))

    @classmethod
    def synth_rsa_pkcs8(cls) -> str:
        algid = cls._der(0x30, cls._oid("1.2.840.113549.1.1.1") +
                         cls._der(0x05, b""))
        inner = cls._der(0x30, cls._int(b"\x00") + cls._int(cls.MODULUS)
                         + cls._int(b"\x01\x00\x01"))
        seq = cls._int(b"\x00") + algid + cls._der(0x04, inner)
        return cls._pem("PRIVATE KEY", cls._der(0x30, seq))

    @classmethod
    def synth_ec_pkcs8(cls) -> str:
        algid = cls._der(0x30, cls._oid("1.2.840.10045.2.1")
                         + cls._oid("1.2.840.10045.3.1.7"))  # P-256 params
        inner = cls._der(0x30, cls._int(b"\x01")
                         + cls._der(0x04, b"\x11" * 32)
                         + cls._der(0xA0, cls._oid("1.2.840.10045.3.1.7")))
        seq = cls._int(b"\x00") + algid + cls._der(0x04, inner)
        return cls._pem("PRIVATE KEY", cls._der(0x30, seq))

    def test_ec_certificate_fields(self):
        fields = asn1min.parse_certificate_pem(
            (FIXTURES / "ec-p256.crt").read_text(encoding="utf-8"))
        self.assertIsNotNone(fields)
        self.assertEqual(fields["signatureAlgorithm"], "ecdsa-with-SHA256")
        self.assertIn("CN=ec.test", fields["subject"])
        self.assertEqual(fields["algorithm"], "P-256")
        self.assertEqual(fields["keyBits"], 256)
        self.assertIn("T", fields["notValidBefore"])
        self.assertLess(fields["notValidBefore"], fields["notValidAfter"])

    def test_rsa_certificate_fields(self):
        fields = asn1min.parse_certificate_pem(
            (DEMO / "secrets" / "demo.crt").read_text(encoding="utf-8"))
        self.assertIsNotNone(fields)
        self.assertEqual(fields["signatureAlgorithm"],
                         "sha256WithRSAEncryption")
        self.assertEqual(fields["algorithm"], "rsaEncryption")
        self.assertEqual(fields["keyBits"], 2048)

    def test_private_key_variants(self):
        pkcs1 = asn1min.parse_private_key_pem(self.synth_rsa_pkcs1())
        self.assertEqual(pkcs1["algorithm"], "rsaEncryption")
        self.assertEqual(pkcs1["keyBits"], 2048)
        self.assertFalse(pkcs1["encrypted"])
        pkcs8 = asn1min.parse_private_key_pem(self.synth_rsa_pkcs8())
        self.assertEqual(pkcs8["algorithm"], "rsaEncryption")
        self.assertEqual(pkcs8["keyBits"], 2048)
        ec = asn1min.parse_private_key_pem(self.synth_ec_pkcs8())
        self.assertEqual(ec["algorithm"], "P-256")
        self.assertEqual(ec["keyBits"], 256)
        self.assertFalse(ec["encrypted"])

    def test_garbage_never_fabricates(self):
        fake_key = (DEMO / "secrets" / "legacy_server.key").read_text(
            encoding="utf-8")
        self.assertIsNone(asn1min.parse_private_key_pem(fake_key))
        self.assertIsNone(asn1min.parse_certificate_pem("no pem here"))
        self.assertIsNone(asn1min.parse_certificate_pem(
            "-----BEGIN CERTIFICATE-----\n%not-base64%\n"
            "-----END CERTIFICATE-----"))

    def test_malformed_der_fails_closed(self):
        import base64

        def block(der: bytes) -> str:
            body = base64.b64encode(der).decode()
            return ("-----BEGIN CERTIFICATE-----\n" + body + "\n"
                    "-----END CERTIFICATE-----")

        # Empty / short content.
        self.assertIsNone(asn1min.parse_certificate_der(b""))
        self.assertIsNone(asn1min.parse_certificate_der(b"\x30\x05\x30"))
        # Not a SEQUENCE.
        self.assertIsNone(asn1min.parse_certificate_der(b"\x02\x01\x00"))
        # SEQUENCE whose first child is not a SEQUENCE (no tbsCertificate).
        self.assertIsNone(asn1min.parse_certificate_der(b"\x30\x03\x02\x01\x00"))
        # Truncated TLV body.
        self.assertIsNone(asn1min.parse_certificate_der(
            b"\x30\x10\x30\x0e\x02"))
        # Long-form length overrun.
        self.assertIsNone(asn1min.parse_certificate_der(
            b"\x30\x84\xff\xff\xff\xff"))
        # Certificate whose tbs lacks issuer/validity/subject entirely:
        # parses structurally but yields no fields -> None.
        self.assertIsNone(asn1min.parse_certificate_der(
            b"\x30\x03\x30\x01\x05"))

    def test_malformed_oid_and_time_fails_closed(self):
        with self.assertRaises(asn1min.DerError):
            asn1min.decode_oid(b"")
        # Trailing continuation nibble (high bit set on last byte).
        with self.assertRaises(asn1min.DerError):
            asn1min.decode_oid(b"\x2a\x86")
        with self.assertRaises(asn1min.DerError):
            asn1min._decode_time(asn1min.TAG_IA5, b"not-a-time")
        with self.assertRaises(asn1min.DerError):
            asn1min._decode_time(asn1min.TAG_UTC, b"99")
        with self.assertRaises(asn1min.DerError):
            asn1min._decode_time(asn1min.TAG_UTC, b"991332999999Z")
        with self.assertRaises(asn1min.DerError):
            asn1min._decode_time(asn1min.TAG_INTEGER, b"240101000000Z")

    def test_times_and_ranges(self):
        self.assertEqual(asn1min._decode_time(asn1min.TAG_UTC, b"240101000000Z"),
                         "2024-01-01T00:00:00Z")
        self.assertEqual(asn1min._decode_time(asn1min.TAG_UTC, b"991231235959Z"),
                         "1999-12-31T23:59:59Z")
        self.assertEqual(
            asn1min._decode_time(asn1min.TAG_GENERALIZED, b"20600101000000Z"),
            "2060-01-01T00:00:00Z")

    def test_rsa_edge_cases(self):
        with self.assertRaises(asn1min.DerError):
            asn1min._bits_from_rsa_public_key(b"\x00\x02\x01\x00")  # no SEQ
        with self.assertRaises(asn1min.DerError):
            asn1min._bits_from_rsa_public_key(b"\x00\x30\x00")  # empty SEQ

    def test_dn_fails_closed(self):
        with self.assertRaises(asn1min.DerError):
            asn1min._dn(b"\x31\x00")  # empty SET-of-RDNs

    def test_encrypted_key_reported(self):
        text = ("-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
                "AAAA\n-----END ENCRYPTED PRIVATE KEY-----")
        self.assertEqual(asn1min.parse_private_key_pem(text),
                         {"encrypted": True})

    def test_line_scoped_block_lookup(self):
        t1 = (FIXTURES / "ec-p256.crt").read_text(encoding="utf-8")
        t2 = (DEMO / "secrets" / "demo.crt").read_text(encoding="utf-8")
        combined = t1 + "\n" + t2
        n1 = t1.count("\n")  # zero-based line index of the separator line
        self.assertIn("ec.test", asn1min.cert_fields_for_line(combined, 1)
                      ["subject"])
        self.assertIn("demo.internal",
                      asn1min.cert_fields_for_line(combined, n1 + 2)["subject"])
        self.assertIsNone(asn1min.cert_fields_for_line(combined, n1 + 1))

    def test_oid_labels_unknown_stay_dotted(self):
        self.assertEqual(asn1min.oid_name("1.2.3.4.5"), "1.2.3.4.5")
        self.assertEqual(asn1min.oid_name("1.2.840.113549.1.1.11"),
                         "sha256WithRSAEncryption")


class TestCdxCertinFields(unittest.TestCase):
    def setUp(self):
        self.eng, self.inv = make_inventory(ORG, BOM)

    def test_table9_certificate_fields(self):
        doc = emit_cdx.emit(self.inv, "1.7")
        cert = next(c for c in doc["components"]
                    if c["bom-ref"] == "cqr:crypto:certificate")
        cp = cert["cryptoProperties"]["certificateProperties"]
        self.assertEqual(cp["certificateFormat"], "X.509")
        self.assertIn("CN=demo.internal", cp["subjectName"])
        self.assertIn("CN=demo.internal", cp["issuerName"])
        self.assertTrue(cp["notValidBefore"])
        self.assertTrue(cp["notValidAfter"])
        # bom-ref cross-references only when both assets exist in the doc
        refs = {c["bom-ref"] for c in doc["components"]}
        if "signatureAlgorithmRef" in cp:
            self.assertIn(cp["signatureAlgorithmRef"], refs)
        if "subjectPublicKeyRef" in cp:
            self.assertIn(cp["subjectPublicKeyRef"], refs)
        names = {p["name"]: p["value"] for p in cert["properties"]}
        self.assertIn("sha256WithRSAEncryption",
                      names["cypqcready:certin:signatureAlgorithm"])
        self.assertIn("2048 bits",
                      names["cypqcready:certin:subjectPublicKey"])

    def test_table9_key_fields(self):
        doc = emit_cdx.emit(self.inv, "1.7")
        pk = next(c for c in doc["components"]
                  if c["bom-ref"] == "cqr:crypto:private-key")
        # The demo key is deliberately fake: size stays absent (never
        # fabricated), key* properties carry explicit unknowns.
        self.assertNotIn("size",
                         pk["cryptoProperties"]
                         ["relatedCryptoMaterialProperties"])
        names = {p["name"]: p["value"] for p in pk["properties"]}
        self.assertEqual(names["cypqcready:certin:keyState"], "unknown")
        self.assertEqual(names["cypqcready:certin:keySize"], "unknown")

    def test_table9_protocol_fields(self):
        doc = emit_cdx.emit(self.inv, "1.7")
        tls = next(c for c in doc["components"]
                   if c["bom-ref"] == "cqr:crypto:tls-config")
        names = {p["name"]: p["value"] for p in tls["properties"]}
        # Every weak version configured in the demo corpus (nginx
        # "SSLv3 TLSv1 TLSv1.1" + openssl MinProtocol TLSv1) — the whole
        # line is scanned, not just the first regex hit.
        self.assertEqual(names["cypqcready:certin:protocolVersions"],
                         "SSLv3, TLS 1.0, TLS 1.1")
        self.assertTrue(names["cypqcready:certin:cipherSuites"])

    def test_algorithm_mode_and_functions(self):
        doc = emit_cdx.emit(self.inv, "1.7")
        by_ref = {c["bom-ref"]: c for c in doc["components"]}
        aes_cbc = by_ref["cqr:crypto:aes-128-cbc"]
        names = {p["name"]: p["value"] for p in aes_cbc["properties"]}
        self.assertEqual(names["cypqcready:certin:mode"], "cbc")
        self.assertEqual(names["cypqcready:certin:cryptoFunctions"],
                         "encryption, decryption")
        md5 = by_ref["cqr:crypto:md5"]
        names = {p["name"]: p["value"] for p in md5["properties"]}
        self.assertEqual(names["cypqcready:certin:mode"], "unknown")
        self.assertEqual(names["cypqcready:certin:cryptoFunctions"], "digest")
        self.assertEqual(names["cypqcready:certin:eolDate"], "immediate")
        self.assertEqual(names["cypqcready:certin:criticality"], "critical")

    def test_unique_identifier_purl(self):
        doc = emit_cdx.emit(self.inv, "1.7")
        md5 = next(c for c in doc["components"]
                   if c["bom-ref"] == "cqr:crypto:md5")
        uid = next(p for p in md5["properties"]
                   if p["name"] == "cypqcready:certin:uniqueIdentifier")
        self.assertEqual(
            uid["value"],
            "pkg:supplier/AcmeCorp/MD5"
            "?classification=classical-broken&oid=1.2.840.113549.2.5")

    def test_metadata_supplier_lifecycle_target(self):
        doc = emit_cdx.emit(self.inv, "1.7")
        self.assertEqual(doc["metadata"]["supplier"], {"name": "Acme Corp"})
        # CERT-In class "source" maps to CycloneDX pre-build phase.
        self.assertEqual(doc["metadata"]["lifecycles"], [{"phase": "pre-build"}])
        target = doc["metadata"]["component"]
        self.assertEqual(target["supplier"], {"name": "Acme Corp"})
        self.assertEqual(target["version"], "2.1.0")
        self.assertEqual(target["purl"],
                         "pkg:supplier/AcmeCorp/demo-app@2.1.0")
        self.assertEqual(target["licenses"], [{"expression": "Apache-2.0"}])

    def test_without_org_fields_still_present(self):
        _, inv = make_inventory(None, None)
        doc = emit_cdx.emit(inv, "1.7")
        md5 = next(c for c in doc["components"]
                   if c["bom-ref"] == "cqr:crypto:md5")
        names = {p["name"]: p["value"] for p in md5["properties"]}
        self.assertEqual(names["cypqcready:certin:supplier"], "unknown")
        self.assertNotIn("cypqcready:certin:uniqueIdentifier", names)
        self.assertNotIn("supplier", doc["metadata"])

    def test_deterministic(self):
        d1 = emit_cdx.emit(self.inv, "1.7")
        d2 = emit_cdx.emit(self.inv, "1.7")
        self.assertEqual(d1, d2)


class TestSpdxCertinFields(unittest.TestCase):
    def setUp(self):
        self.eng, self.inv = make_inventory(ORG, BOM)

    def test_package_url_and_props(self):
        doc = emit_spdx.emit(self.inv)
        packages = [e for e in doc["@graph"] if e["type"] == "software_Package"]
        target = next(e for e in packages if e["spdxId"].endswith(":target"))
        self.assertEqual(target["software_packageUrl"],
                         "pkg:supplier/AcmeCorp/demo-app@2.1.0")
        self.assertEqual(target["software_supplier"], "Acme Corp")
        self.assertEqual(target["software_packageVersion"], "2.1.0")
        asset = next(e for e in packages if e != target and e.get("extension"))
        names = {p["cdxPropName"] for p in asset["extension"][0]["cdxProperty"]}
        self.assertIn("cypqcready:certin:uniqueIdentifier", names)
        self.assertIn("cypqcready:certin:eolDate", names)
        self.assertIn("software_packageUrl", asset)

    def test_sbom_type_follows_classification(self):
        doc = emit_spdx.emit(self.inv)
        sbom = next(e for e in doc["@graph"] if e["type"] == "software_Sbom")
        self.assertEqual(sbom["software_sbomType"], ["source"])
        _, inv2 = make_inventory(None, None)
        sbom2 = next(e for e in emit_spdx.emit(inv2)["@graph"]
                     if e["type"] == "software_Sbom")
        self.assertEqual(sbom2["software_sbomType"], ["analyzed"])


class TestCertInProfile(unittest.TestCase):
    def test_conformant_cbom_passes(self):
        _, inv = make_inventory(ORG, BOM)
        doc = json.dumps(emit_cdx.emit(inv, "1.7"))
        kind, issues = "cyclonedx", validate_mod.validate_cdx(json.loads(doc))
        self.assertEqual(issues, [])
        profile_issues = validate_mod.certin_profile(doc)
        self.assertEqual(profile_issues, [])

    def test_missing_org_flagged(self):
        _, inv = make_inventory(None, None)
        issues = validate_mod.certin_profile(
            json.dumps(emit_cdx.emit(inv, "1.7")))
        self.assertTrue(any("metadata.supplier" in i for i in issues))
        self.assertTrue(any("uniqueIdentifier" in i for i in issues))
        # Table 5 fields must still all be present (unknown-marked).
        self.assertFalse(any("certin:criticality" in i for i in issues))

    def test_stripped_fields_flagged(self):
        _, inv = make_inventory(ORG, BOM)
        doc = emit_cdx.emit(inv, "1.7")
        for comp in doc["components"]:
            comp["properties"] = [p for p in comp["properties"]
                                  if not p["name"].startswith(
                                      "cypqcready:certin:")]
        issues = validate_mod.certin_profile(json.dumps(doc))
        self.assertTrue(any("criticality" in i for i in issues))
        self.assertTrue(any("eolDate" in i for i in issues))

    def test_non_cdx_document(self):
        self.assertEqual(validate_mod.certin_profile('{"schema": "x"}'),
                         ["cert-in profile applies to CycloneDX CBOM documents"])

    def test_profile_applies_to_spdx_documents(self):
        # The gate must not silently pass non-CBOM documents: an SPDX file
        # gets the explicit wrong-format issue (exit 1 via the CLI).
        _, inv = make_inventory(ORG, BOM)
        issues = validate_mod.certin_profile(
            json.dumps(emit_spdx.emit(inv)))
        self.assertEqual(
            issues, ["cert-in profile applies to CycloneDX CBOM documents"])


class TestReportCertinSection(unittest.TestCase):
    def test_section_present_and_deterministic(self):
        _, inv = make_inventory(ORG, BOM)
        md = emit_report.emit(inv)
        self.assertIn("## CERT-In conformance", md)
        self.assertIn("Acme Corp", md)
        self.assertIn("--profile cert-in", md)
        self.assertEqual(md, emit_report.emit(inv))

    def test_without_org_guides_user(self):
        _, inv = make_inventory(None, None)
        md = emit_report.emit(inv)
        self.assertIn("--supplier", md)


class TestVulndbMapping(unittest.TestCase):
    def setUp(self):
        from cypqcready import load_vulndb
        eng = Engine(load_registry(), load_rules(), load_vulndb())
        findings, stats = eng.scan_root(str(DEMO))
        self.inv = eng.build_inventory(findings, stats, NOW,
                                       org=ORG, bom=BOM)

    def test_algorithm_conditioned_attachments(self):
        by_id = {a["id"]: a for a in self.inv["assets"]}
        self.assertIn("CVE-2017-15361", by_id["RSA-1024"]["vulnerabilityIds"])
        self.assertIn("CVE-2008-0166", by_id["RSA-1024"]["vulnerabilityIds"])
        self.assertIn("CVE-2016-2183", by_id["3DES-TDEA"]["vulnerabilityIds"])
        self.assertIn("CVE-2013-2564", by_id["RC4"]["vulnerabilityIds"])
        self.assertIn("CVE-2020-0601", by_id["ECDH-X25519"]["vulnerabilityIds"])
        # A pure PQ KEM must not attract classical CVEs (the vulndb has no
        # PQC-keyed entries).
        self.assertEqual(by_id["ML-KEM-768"]["vulnerabilityIds"], [])
        # Logjam is finite-field-DH only: the anchored DHE regex must not
        # match inside ECDHE tokens, and EC assets must stay clean.
        for aid in ("ECDH-Generic", "ECDH-X25519", "ECDH-P256",
                    "ECDSA-Generic", "ECDSA-P256"):
            self.assertNotIn("CVE-2015-4000",
                             by_id[aid]["vulnerabilityIds"], aid)
        self.assertIn("CVE-2015-4000",
                      by_id["FFDH-1024"]["vulnerabilityIds"])

    def test_tls_version_conditioned(self):
        by_id = {a["id"]: a for a in self.inv["assets"]}
        self.assertIn("CVE-2014-3566", by_id["@tls-config"]["vulnerabilityIds"])

    def test_cbom_vulnerabilities_section(self):
        doc = emit_cdx.emit(self.inv, "1.7")
        vulns = doc["vulnerabilities"]
        ids = {v["id"] for v in vulns}
        self.assertIn("CVE-2017-15361", ids)
        roca = next(v for v in vulns if v["id"] == "CVE-2017-15361")
        self.assertTrue(any(a["ref"] == "cqr:crypto:rsa-1024"
                            for a in roca["affects"]))
        self.assertTrue(all(v["source"]["name"] == "NVD" for v in vulns))
        refs = {c["bom-ref"] for c in doc["components"]}
        for v in vulns:
            for a in v["affects"]:
                self.assertIn(a["ref"], refs)

    def test_certin_property_lists_mapped_cves(self):
        rsa = next(a for a in self.inv["assets"] if a["id"] == "RSA-1024")
        props = {p["name"]: p["value"]
                 for p in certin.certin_properties(rsa, ORG)}
        self.assertIn("CVE-2017-15361",
                      props["cypqcready:certin:vulnerabilities"])

    def test_unmapped_assets_are_explicit(self):
        mlkem = next(a for a in self.inv["assets"] if a["id"] == "ML-KEM-768")
        props = {p["name"]: p["value"]
                 for p in certin.certin_properties(mlkem, ORG)}
        self.assertIn("none-mapped", props["cypqcready:certin:vulnerabilities"])


class TestVexEmitter(unittest.TestCase):
    def setUp(self):
        from cypqcready import load_vulndb, emit_vex
        eng = Engine(load_registry(), load_rules(), load_vulndb())
        findings, stats = eng.scan_root(str(DEMO))
        self.inv = eng.build_inventory(findings, stats, NOW, org=ORG,
                                       bom=BOM)
        self.emit_vex = emit_vex
        self.doc = emit_vex.emit(self.inv, "1.7")

    def _statement(self, bom_ref):
        return next(v for v in self.doc["vulnerabilities"]
                    if v.get("bom-ref") == bom_ref)

    def _status(self, statement):
        return next(p["value"] for p in statement["properties"]
                    if p["name"] == "cypqcready:vex:status")

    def test_four_cert_in_statuses_present(self):
        statuses = {self._status(v) for v in self.doc["vulnerabilities"]
                    if v.get("analysis")}
        # "fixed" is deliberately NOT emitted: a replacement primitive in
        # the corpus does not remediate the live vulnerable usage, and
        # CycloneDX "resolved" would misstate it to VEX consumers.
        self.assertEqual(statuses, {"affected", "not_affected",
                                    "under_investigation"})
        self.assertNotIn("fixed", statuses)

    def test_cdx_analysis_state_mapping(self):
        md5 = self._statement("cqr:vex:md5")
        self.assertEqual(self._status(md5), "affected")
        self.assertEqual(md5["analysis"]["state"], "exploitable")
        mlkem = self._statement("cqr:vex:ml-kem-768")
        self.assertEqual(self._status(mlkem), "not_affected")
        self.assertEqual(mlkem["analysis"]["state"], "not_affected")

    def test_affected_assets_name_their_replacement(self):
        md5 = self._statement("cqr:vex:md5")
        self.assertEqual(md5["recommendation"], "SHA-384")
        self.assertEqual(md5["analysis"]["state"], "exploitable")

    def test_tls_config_is_affected(self):
        tls = self._statement("cqr:vex:tls-config")
        self.assertEqual(self._status(tls), "affected")
        self.assertIn("X25519MLKEM768", tls["recommendation"])

    def test_material_refines_on_parsed_key(self):
        cert_stmt = self._statement("cqr:vex:certificate")
        # The demo cert parses as RSA-2048 → quantum-affected, not
        # under_investigation.
        self.assertEqual(self._status(cert_stmt), "affected")

    def test_affects_refs_resolve(self):
        refs = {c["bom-ref"] for c in self.doc["components"]}
        for v in self.doc["vulnerabilities"]:
            for a in v.get("affects") or []:
                self.assertIn(a["ref"], refs)

    def test_deterministic(self):
        self.assertEqual(self.emit_vex.emit(self.inv, "1.7"),
                         self.emit_vex.emit(self.inv, "1.7"))

    @unittest.skipUnless(HAVE_JSONSCHEMA, "jsonschema not installed")
    def test_official_schema_validation(self):
        import tempfile
        from jsonschema import Draft7Validator, RefResolver
        cache = Path(tempfile.gettempdir()) / "cqr-cdx-schemas"
        cache.mkdir(exist_ok=True)
        try:
            schema = json.loads((cache / "bom-1.7.schema.json").read_text(
                encoding="utf-8"))
            defs = json.loads(
                (cache / "cryptography-defs.schema.json").read_text(
                    encoding="utf-8"))
            spdx = json.loads((cache / "spdx.schema.json").read_text(
                encoding="utf-8"))
            jsf = json.loads((cache / "jsf-0.82.schema.json").read_text(
                encoding="utf-8"))
        except OSError:
            self.skipTest("CycloneDX schemas not cached (offline)")
        store = {
            "http://cyclonedx.org/schema/cryptography-defs.schema.json": defs,
            "http://cyclonedx.org/schema/spdx.schema.json": spdx,
            "http://cyclonedx.org/schema/jsf-0.82.schema.json": jsf,
            schema.get("$id", ""): schema,
        }
        errors = sorted(Draft7Validator(
            schema, resolver=RefResolver.from_schema(schema, store=store)
        ).iter_errors(self.doc), key=lambda e: str(e.path))
        self.assertEqual(errors, [], "; ".join(
            f"{list(e.absolute_path)}: {e.message}" for e in errors[:5]))


class TestQbomEmitter(unittest.TestCase):
    META = {
        "modelName": "Q-Stack 9000",
        "version": "2.0.1",
        "vendorOrigin": "Example Quantum Systems",
        "licenseInformation": "Proprietary",
        "communicationProtocol": "TLS 1.3 over gRPC",
        "hardware": "QPU + cryostat",
        "softwareDependencies": "qstack-sdk 3.1",
        "environmentalImpact": "~25 kW",
    }

    def test_table8_elements_present(self):
        from cypqcready import emit_qbom
        _, inv = make_inventory(ORG, BOM)
        doc = emit_qbom.emit(inv, self.META, "1.7")
        system = doc["metadata"]["component"]
        self.assertEqual(system["type"], "device")
        self.assertEqual(system["name"], "Q-Stack 9000")
        self.assertEqual(system["version"], "2.0.1")
        names = {p["name"]: p["value"] for p in system["properties"]}
        for element, value in self.META.items():
            self.assertEqual(names[f"cypqcready:qbom:{element}"], value)
        self.assertEqual(names["cypqcready:qbom:profile"], "cert-in-2.0")
        self.assertIn("cypqcready sign",
                      names["cypqcready:qbom:attestations"])
        # Table 9 auto-fill: full crypto asset list + system dependencies.
        self.assertEqual(len(doc["components"]), len(inv["assets"]))
        self.assertEqual(doc["dependencies"][0]["ref"], "cqr:qbom:system")
        # Structured vulnerability records (not just the CSV property).
        vuln_ids = {v["id"] for v in doc.get("vulnerabilities") or []}
        self.assertIn("CVE-2017-15361", vuln_ids)
        refs = {c["bom-ref"] for c in doc["components"]}
        for v in doc.get("vulnerabilities") or []:
            for a in v.get("affects") or []:
                self.assertIn(a["ref"], refs)

    def test_missing_elements_explicit_unknown(self):
        from cypqcready import emit_qbom
        _, inv = make_inventory(ORG, BOM)
        doc = emit_qbom.emit(inv, {}, "1.7")
        names = {p["name"]: p["value"]
                 for p in doc["metadata"]["component"]["properties"]}
        self.assertEqual(names["cypqcready:qbom:modelName"], "unknown")
        self.assertEqual(names["cypqcready:qbom:hardware"], "unknown")

    def test_meta_validation(self):
        from cypqcready import emit_qbom
        self.assertEqual(emit_qbom.load_qbom_meta(None), {})
        with tempfile.NamedTemporaryFile("w", suffix=".json",
                                         delete=False) as fh:
            fh.write('{"modelName": 5}')
            bad = fh.name
        with self.assertRaises(config_mod.ConfigError):
            emit_qbom.load_qbom_meta(bad)
        with tempfile.NamedTemporaryFile("w", suffix=".json",
                                         delete=False) as fh:
            fh.write('{"notAnElement": "x"}')
            bad2 = fh.name
        with self.assertRaises(config_mod.ConfigError):
            emit_qbom.load_qbom_meta(bad2)
        Path(bad).unlink()
        Path(bad2).unlink()


class TestCsafEmitter(unittest.TestCase):
    _PRODUCT_STATUS_BUCKET = {
        "affected": "known_affected",
        "not_affected": "known_not_affected",
        "under_investigation": "under_investigation",
    }

    def setUp(self):
        from cypqcready import emit_csaf, load_vulndb
        self.emit_csaf = emit_csaf
        eng = Engine(load_registry(), load_rules(), load_vulndb())
        findings, stats = eng.scan_root(str(DEMO))
        self.inv = eng.build_inventory(findings, stats, NOW, org=ORG,
                                       bom=BOM)
        self.doc = emit_csaf.emit(self.inv, "1.7")

    def test_document_min_elements(self):
        doc = self.doc["document"]
        self.assertEqual(doc["category"], "csaf_security_advisory")
        self.assertEqual(doc["csaf_version"], "2.0")
        self.assertEqual(doc["tracking"]["status"], "draft")
        self.assertEqual(doc["tracking"]["version"], "1")
        self.assertTrue(doc["tracking"]["revision_history"])
        self.assertTrue(doc["tracking"]["id"].startswith("CQR-"))
        publisher = doc["publisher"]
        self.assertTrue(publisher["name"])
        # namespace is a tag URI derived deterministically from the org
        self.assertEqual(publisher["namespace"], "tag:acmecorp,2026:csaf")
        self.assertIn("issuing_authority", publisher)

    def test_product_tree_uses_canonical_ids(self):
        names = self.doc["product_tree"]["full_product_names"]
        # CSAFPID-0001 is the scanned target (also satisfies schema
        # minItems for empty scans); assets follow from 0002.
        self.assertEqual(names[0]["product_id"], "CSAFPID-0001")
        self.assertIn("scanned target", names[0]["name"])
        for i, entry in enumerate(names[1:], start=2):
            self.assertEqual(entry["product_id"], f"CSAFPID-{i:04d}")
            self.assertTrue(entry["name"])
        self.assertEqual(len(names), len(self.inv["assets"]) + 1)

    def test_product_status_buckets_mirror_vex(self):
        pid_by_asset = {
            a["id"]: f"CSAFPID-{i:04d}"
            for i, a in enumerate(self.inv["assets"], start=2)
        }
        from cypqcready import certin
        for vuln in self.doc["vulnerabilities"]:
            if "cve" in vuln:
                continue  # CVE entries carry known_affected context only
            asset_id = vuln["ids"][0]["text"]
            asset = next(a for a in self.inv["assets"]
                         if a["id"] == asset_id)
            expected_bucket = TestCsafEmitter._PRODUCT_STATUS_BUCKET[
                certin.vex_status(asset)]
            self.assertEqual(vuln["product_status"],
                             {expected_bucket: [pid_by_asset[asset_id]]})

    def test_affected_assets_have_mitigations(self):
        asset_by_id = {a["id"]: a for a in self.inv["assets"]}
        from cypqcready import certin
        for vuln in self.doc["vulnerabilities"]:
            if "cve" in vuln or "remediations" not in vuln:
                continue
            text = vuln["ids"][0]["text"]
            status = certin.vex_status(asset_by_id[text])
            self.assertEqual(status, "affected")
            self.assertTrue(vuln["remediations"][0]["details"])

    def test_cve_entries_reference_nvd(self):
        cves = [v for v in self.doc["vulnerabilities"] if "cve" in v]
        self.assertTrue(cves)
        for vuln in cves:
            self.assertRegex(vuln["cve"], r"^CVE-\d{4}-\d{4,}$")
            self.assertTrue(vuln["product_status"]["known_affected"])
            self.assertTrue(vuln["references"][0]["url"].startswith("https://"))

    def test_empty_scan_keeps_schema_minitems(self):
        # A scan with zero crypto assets: the scanned target is the
        # subject product and an honest under_investigation statement
        # keeps full_product_names/vulnerabilities at minItems 1.
        from cypqcready import load_vulndb
        eng = Engine(load_registry(), load_rules(), load_vulndb())
        empty_stats = {"target": "empty-target", "filesScanned": 0,
                       "filesSkipped": 0, "binaryFiles": 0, "bytes": 0,
                       "skippedExts": {}, "excludes": []}
        inv = eng.build_inventory([], empty_stats, NOW, org=ORG, bom=BOM)
        doc = self.emit_csaf.emit(inv, "1.7")
        names = doc["product_tree"]["full_product_names"]
        self.assertEqual(len(names), 1)
        self.assertEqual(names[0]["product_id"], "CSAFPID-0001")
        self.assertEqual(len(doc["vulnerabilities"]), 1)
        self.assertEqual(doc["vulnerabilities"][0]["product_status"],
                         {"under_investigation": ["CSAFPID-0001"]})

    def test_deterministic(self):
        self.assertEqual(self.emit_csaf.emit(self.inv, "1.7"),
                         self.emit_csaf.emit(self.inv, "1.7"))

    @unittest.skipUnless(HAVE_JSONSCHEMA, "jsonschema not installed")
    def test_official_schema_validation(self):
        import os
        import tempfile
        from jsonschema import Draft7Validator
        cache = Path(tempfile.gettempdir()) / "cqr-cdx-schemas"
        cache.mkdir(exist_ok=True)
        csaf_path = cache / "csaf_2.0.schema.json"
        if not csaf_path.exists():
            import subprocess
            tmp_path = csaf_path.with_suffix(".tmp")
            try:
                subprocess.run(
                    ["curl", "-sfL", "-o", str(tmp_path),
                     "https://docs.oasis-open.org/csaf/csaf/v2.0/"
                     "csaf_json_schema.json"],
                    check=True, timeout=60)
                os.replace(tmp_path, csaf_path)
            except Exception as e:
                self.skipTest(f"CSAF schema unavailable: {e}")
            finally:
                if tmp_path.exists():
                    tmp_path.unlink()
        try:
            schema = json.loads(csaf_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as e:
            # Corrupt/partial cache entry: drop it so the next run
            # re-fetches instead of erroring forever.
            csaf_path.unlink(missing_ok=True)
            self.skipTest(f"CSAF schema cache unusable: {e}")
        errors = sorted(Draft7Validator(schema)
                        .iter_errors(self.doc), key=lambda e: str(e.path))
        self.assertEqual(errors, [], "; ".join(
            f"{list(e.absolute_path)}: {e.message}" for e in errors[:5]))


class TestSignCommand(unittest.TestCase):
    def test_digest_only_when_no_key(self):
        import os
        import subprocess
        import sys
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO / "cli")
        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / "doc.json"
            target.write_text('{"bomFormat": "CycloneDX"}', encoding="utf-8")
            r = subprocess.run(
                [sys.executable, "-m", "cypqcready", "sign", str(target),
                 "--now", NOW],
                capture_output=True, text=True, env=env)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("wrote", r.stderr)

    def test_attestation_deterministic_and_verifiable(self):
        import hashlib
        from cypqcready import cli as cli_mod
        target = Path(tempfile.mkdtemp()) / "doc.json"
        target.write_text('{"bomFormat": "CycloneDX"}', encoding="utf-8")
        # Absence case: openssl lookup returns None -> digest-only, exit 0.
        original = cli_mod._find_openssl
        cli_mod._find_openssl = lambda: None
        try:
            code = cli_mod.cmd_sign(type("A", (), {
                "file": str(target), "sign_key": "ignored.pem",
                "out": str(target) + ".att.json", "now": NOW})())
        finally:
            cli_mod._find_openssl = original
        self.assertEqual(code, 0)
        att = json.loads((target.parent / "doc.json.att.json").read_text(
            encoding="utf-8"))
        self.assertEqual(att["sha256"],
                         hashlib.sha256(target.read_bytes()).hexdigest())
        self.assertNotIn("signature", att)

    def test_detached_signature_via_stub_openssl(self):
        from cypqcready import cli as cli_mod
        tmp = Path(tempfile.mkdtemp())
        target = tmp / "doc.json"
        target.write_text('{"bomFormat": "CycloneDX"}', encoding="utf-8")
        stub = tmp / "fake-openssl"
        # Stub that ignores its inputs and emits a fixed "signature" —
        # exercises the plumbing without any real crypto.
        stub.write_text("#!/bin/sh\nprintf 'FAKESIG'\n", encoding="utf-8")
        stub.chmod(0o755)
        original = cli_mod._find_openssl
        cli_mod._find_openssl = lambda: str(stub)
        try:
            code = cli_mod.cmd_sign(type("A", (), {
                "file": str(target), "sign_key": "key.pem",
                "out": str(tmp / "att.json"), "now": NOW})())
        finally:
            cli_mod._find_openssl = original
        self.assertEqual(code, 0)
        att = json.loads((tmp / "att.json").read_text(encoding="utf-8"))
        import base64
        self.assertEqual(base64.b64decode(att["signature"]["value"]),
                         b"FAKESIG")
        self.assertEqual(att["signature"]["keyId"], "key.pem")

    def test_missing_file_errors(self):
        from cypqcready import cli as cli_mod
        code = cli_mod.cmd_sign(type("A", (), {
            "file": "/nonexistent/doc.json", "sign_key": None,
            "out": None, "now": NOW})())
        self.assertEqual(code, 1)

    def test_failing_openssl_degrades_to_digest_only(self):
        from cypqcready import cli as cli_mod
        tmp = Path(tempfile.mkdtemp())
        target = tmp / "doc.json"
        target.write_text('{"bomFormat": "CycloneDX"}', encoding="utf-8")
        stub = tmp / "failing-openssl"
        stub.write_text("#!/bin/sh\necho 'bad key' >&2\nexit 1\n",
                        encoding="utf-8")
        stub.chmod(0o755)
        original = cli_mod._find_openssl
        cli_mod._find_openssl = lambda: str(stub)
        try:
            code = cli_mod.cmd_sign(type("A", (), {
                "file": str(target), "sign_key": "key.pem",
                "out": str(tmp / "att.json"), "now": NOW})())
        finally:
            cli_mod._find_openssl = original
        # Degradation, not failure: digest manifest still written, exit 0.
        self.assertEqual(code, 0)
        att = json.loads((tmp / "att.json").read_text(encoding="utf-8"))
        self.assertNotIn("signature", att)


class TestReviewCommand(unittest.TestCase):
    def _write_cboms(self, tmp):
        _, inv = make_inventory(ORG, BOM)
        current = emit_cdx.emit(inv, "1.7")
        previous = json.loads(json.dumps(current))
        # Simulate last quarter: MD5 not yet inventoried. ML-KEM stays in
        # both (its addition is not a regression — it is quantum-ready).
        previous["components"] = [
            c for c in previous["components"]
            if c["bom-ref"] != "cqr:crypto:md5"]
        prev_path = tmp / "previous.json"
        curr_path = tmp / "current.json"
        prev_path.write_text(json.dumps(previous), encoding="utf-8")
        curr_path.write_text(json.dumps(current), encoding="utf-8")
        return str(prev_path), str(curr_path)

    def test_no_regressions_exit_0(self):
        from cypqcready import cli as cli_mod
        with tempfile.TemporaryDirectory() as d:
            _, inv = make_inventory(ORG, BOM)
            doc = emit_cdx.emit(inv, "1.7")
            prev = Path(d) / "previous.json"
            curr = Path(d) / "current.json"
            prev.write_text(json.dumps(doc), encoding="utf-8")
            curr.write_text(json.dumps(doc), encoding="utf-8")
            out = Path(d) / "review.md"
            code = cli_mod.cmd_review(type("A", (), {
                "previous": str(prev), "current": str(curr), "out": str(out),
                "now": NOW})())
            self.assertEqual(code, 0)
            report = out.read_text(encoding="utf-8")
            self.assertIn("Days to IR 8547 deadlines", report)
            self.assertIn("_None._", report)

    def test_new_vulnerable_asset_is_regression(self):
        from cypqcready import cli as cli_mod
        with tempfile.TemporaryDirectory() as d:
            prev, curr = self._write_cboms(Path(d))
            code = cli_mod.cmd_review(type("A", (), {
                "previous": prev, "current": curr, "out": None,
                "now": NOW})())
            # MD5 was "added" since last quarter; classical-broken ->
            # regression -> exit 2.
            self.assertEqual(code, 2)

    def test_non_cbom_rejected(self):
        from cypqcready import cli as cli_mod
        with tempfile.TemporaryDirectory() as d:
            bad = Path(d) / "spdx.json"
            bad.write_text('{"@graph": []}', encoding="utf-8")
            code = cli_mod.cmd_review(type("A", (), {
                "previous": str(bad), "current": str(bad), "out": None,
                "now": NOW})())
            self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
