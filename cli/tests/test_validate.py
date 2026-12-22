import json
import unittest
from pathlib import Path

from cypqcready import validate as V

REPO = Path(__file__).resolve().parents[2]
DEMO = REPO / "examples" / "demo-app"
NOW = "2026-12-21T00:00:00Z"


def good_cdx(spec="1.7"):
    import sys
    sys.path.insert(0, str(REPO / "cli"))
    from cypqcready import load_registry, load_rules
    from cypqcready.engine import Engine
    from cypqcready import emit_cdx
    eng = Engine(load_registry(), load_rules())
    findings, stats = eng.scan_root(str(DEMO))
    inv = eng.build_inventory(findings, stats, NOW)
    return emit_cdx.emit(inv, spec)


def good_spdx():
    import sys
    sys.path.insert(0, str(REPO / "cli"))
    from cypqcready import load_registry, load_rules
    from cypqcready.engine import Engine
    from cypqcready import emit_spdx
    eng = Engine(load_registry(), load_rules())
    findings, stats = eng.scan_root(str(DEMO))
    inv = eng.build_inventory(findings, stats, NOW)
    return emit_spdx.emit(inv)


class TestValidateCdx(unittest.TestCase):
    def test_our_output_is_clean(self):
        self.assertEqual(V.validate_cdx(good_cdx("1.7")), [])
        self.assertEqual(V.validate_cdx(good_cdx("1.6")), [])

    def test_bad_bom_format(self):
        doc = good_cdx()
        doc["bomFormat"] = "SPDX"
        issues = V.validate_cdx(doc)
        self.assertTrue(any("bomFormat" in i for i in issues))

    def test_bad_serial(self):
        doc = good_cdx()
        doc["serialNumber"] = "not-a-uuid"
        self.assertTrue(any("serialNumber" in i for i in V.validate_cdx(doc)))

    def test_bad_timestamp(self):
        doc = good_cdx()
        doc["metadata"]["timestamp"] = "yesterday"
        self.assertTrue(any("timestamp" in i for i in V.validate_cdx(doc)))

    def test_duplicate_ref(self):
        doc = good_cdx()
        doc["components"][1]["bom-ref"] = doc["components"][0]["bom-ref"]
        self.assertTrue(any("duplicate bom-ref" in i
                            for i in V.validate_cdx(doc)))

    def test_bad_primitive(self):
        doc = good_cdx()
        comp = next(c for c in doc["components"]
                    if c["cryptoProperties"]["assetType"] == "algorithm")
        comp["cryptoProperties"]["algorithmProperties"]["primitive"] = "warp"
        self.assertTrue(any("primitive" in i for i in V.validate_cdx(doc)))

    def test_bad_quantum_level(self):
        doc = good_cdx()
        comp = next(c for c in doc["components"]
                    if c["cryptoProperties"]["assetType"] == "algorithm")
        ap = comp["cryptoProperties"]["algorithmProperties"]
        if "nistQuantumSecurityLevel" in ap:
            ap["nistQuantumSecurityLevel"] = 9
            self.assertTrue(any("nistQuantumSecurityLevel" in i
                                for i in V.validate_cdx(doc)))
        else:
            ap["nistQuantumSecurityLevel"] = 9
            self.assertTrue(any("nistQuantumSecurityLevel" in i
                                for i in V.validate_cdx(doc)))

    def test_missing_occurrence_location(self):
        doc = good_cdx()
        comp = next(c for c in doc["components"]
                    if (c.get("evidence") or {}).get("occurrences"))
        comp["evidence"]["occurrences"][0].pop("location")
        self.assertTrue(any("location" in i for i in V.validate_cdx(doc)))


class TestValidateSpdx(unittest.TestCase):
    def test_our_output_is_clean(self):
        self.assertEqual(V.validate_spdx(good_spdx()), [])

    def test_missing_element_ref(self):
        doc = good_spdx()
        sbom = next(e for e in doc["@graph"] if e["type"] == "software_Sbom")
        sbom["element"].append("urn:nowhere:x")
        self.assertTrue(any("nowhere" in i for i in V.validate_spdx(doc)))

    def test_unknown_relationship_type(self):
        doc = good_spdx()
        rel = next(e for e in doc["@graph"] if e["type"] == "Relationship")
        rel["relationshipType"] = "teleports"
        self.assertTrue(any("relationshipType" in i for i in V.validate_spdx(doc)))


class TestValidateFile(unittest.TestCase):
    def test_file_roundtrip(self, tmp=None):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".json",
                                         delete=False) as fh:
            json.dump(good_cdx(), fh)
            path = fh.name
        try:
            kind, issues = V.validate_file(path)
            self.assertEqual(kind, "cyclonedx")
            self.assertEqual(issues, [])
        finally:
            Path(path).unlink(missing_ok=True)

    def test_invalid_json(self, tmp=None):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".json",
                                         delete=False) as fh:
            fh.write("{not json")
            path = fh.name
        try:
            kind, issues = V.validate_file(path)
            self.assertEqual(kind, "unknown")
            self.assertTrue(issues)
        finally:
            Path(path).unlink(missing_ok=True)

    def test_inventory_kind(self):
        import tempfile
        doc = {"schema": "cypqcready.inventory/1", "readiness": {},
               "assets": [], "findings": [], "roadmap": []}
        with tempfile.NamedTemporaryFile("w", suffix=".json",
                                         delete=False) as fh:
            json.dump(doc, fh)
            path = fh.name
        try:
            kind, issues = V.validate_file(path)
            self.assertEqual(kind, "inventory")
            self.assertEqual(issues, [])
        finally:
            Path(path).unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
