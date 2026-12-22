import json
import subprocess
import unittest
from pathlib import Path

from cypqcready import load_registry, load_rules
from cypqcready.engine import Engine
from cypqcready import emit_cdx, emit_report, emit_sarif, emit_spdx

REPO = Path(__file__).resolve().parents[2]
DEMO = REPO / "examples" / "demo-app"
NOW = "2026-12-21T00:00:00Z"

try:
    import jsonschema  # noqa: F401
    HAVE_JSONSCHEMA = True
except ImportError:
    HAVE_JSONSCHEMA = False


def make_inventory():
    eng = Engine(load_registry(), load_rules())
    findings, stats = eng.scan_root(str(DEMO))
    return eng, eng.build_inventory(findings, stats, NOW)


class TestEmitCdx(unittest.TestCase):
    def setUp(self):
        self.eng, self.inv = make_inventory()

    def test_structure_17(self):
        doc = emit_cdx.emit(self.inv, "1.7")
        self.assertEqual(doc["bomFormat"], "CycloneDX")
        self.assertEqual(doc["specVersion"], "1.7")
        self.assertTrue(doc["serialNumber"].startswith("urn:uuid:"))
        self.assertEqual(len(doc["components"]), len(self.inv["assets"]))
        self.assertEqual(doc["dependencies"][0]["ref"], "cqr:target")
        comp = doc["components"][0]
        self.assertEqual(comp["type"], "cryptographic-asset")
        self.assertIn("cryptoProperties", comp)
        self.assertIn("evidence", comp)
        self.assertTrue(comp["evidence"]["occurrences"])

    def test_algorithm_component_fields(self):
        doc = emit_cdx.emit(self.inv, "1.7")
        by_ref = {c["bom-ref"]: c for c in doc["components"]}
        md5 = by_ref["cqr:crypto:md5"]
        ap = md5["cryptoProperties"]["algorithmProperties"]
        self.assertEqual(ap["primitive"], "hash")
        self.assertEqual(ap["algorithmFamily"], "MD5")
        self.assertIn("cypqcready:oid",
                      [p["name"] for p in md5["properties"]])

    def test_16_keeps_oid_and_drops_family(self):
        doc = emit_cdx.emit(self.inv, "1.6")
        self.assertEqual(doc["specVersion"], "1.6")
        md5 = next(c for c in doc["components"] if c["bom-ref"] == "cqr:crypto:md5")
        ap = md5["cryptoProperties"]["algorithmProperties"]
        self.assertNotIn("algorithmFamily", ap)
        self.assertEqual(md5["cryptoProperties"]["assetType"], "algorithm")

    def test_material_components(self):
        doc = emit_cdx.emit(self.inv, "1.7")
        by_ref = {c["bom-ref"]: c for c in doc["components"]}
        pk = by_ref["cqr:crypto:private-key"]
        self.assertEqual(pk["cryptoProperties"]["assetType"],
                         "related-crypto-material")
        self.assertEqual(
            pk["cryptoProperties"]["relatedCryptoMaterialProperties"]["type"],
            "private-key")

    def test_deterministic_serial(self):
        d1 = emit_cdx.emit(self.inv, "1.7")
        d2 = emit_cdx.emit(self.inv, "1.7")
        self.assertEqual(d1["serialNumber"], d2["serialNumber"])

    def test_serial_varies_with_content(self):
        inv2 = json.loads(json.dumps(self.inv))
        inv2["findings"] = inv2["findings"][:-1]
        inv2["assets"] = self.eng.build_assets(inv2["findings"])
        d1 = emit_cdx.emit(self.inv, "1.7")
        d2 = emit_cdx.emit(inv2, "1.7")
        self.assertNotEqual(d1["serialNumber"], d2["serialNumber"])

    @unittest.skipUnless(HAVE_JSONSCHEMA, "jsonschema not installed")
    def test_official_schema_validation(self):
        """Validate against the official CycloneDX 1.7 JSON schema.

        Schemas are fetched on first use and cached under /tmp; skip cleanly
        when offline and not cached (hermeticity over false failure).
        """
        import tempfile
        from jsonschema import Draft7Validator, RefResolver

        cache = Path(tempfile.gettempdir()) / "cqr-cdx-schemas"
        cache.mkdir(exist_ok=True)

        def get(name):
            p = cache / name
            if not p.exists():
                # curl instead of urllib: the schema set is a fixed,
                # literal whitelist below (kept out of dynamic-URL audits)
                urls = {
                    "bom-1.7.schema.json": "https://raw.githubusercontent.com/CycloneDX/specification/1.7/schema/bom-1.7.schema.json",
                    "cryptography-defs.schema.json": "https://raw.githubusercontent.com/CycloneDX/specification/1.7/schema/cryptography-defs.schema.json",
                    "spdx.schema.json": "https://raw.githubusercontent.com/CycloneDX/specification/1.7/schema/spdx.schema.json",
                    "jsf-0.82.schema.json": "https://raw.githubusercontent.com/CycloneDX/specification/1.7/schema/jsf-0.82.schema.json",
                }
                if name not in urls:
                    raise KeyError(name)
                subprocess.run(["curl", "-sfL", "-o", str(p), urls[name]],
                               check=True, timeout=60)
            return json.loads(p.read_text(encoding="utf-8"))

        try:
            v17 = get("bom-1.7.schema.json")
            defs = get("cryptography-defs.schema.json")
            spdx17 = get("spdx.schema.json")
            jsf17 = get("jsf-0.82.schema.json")
        except Exception as e:  # offline and no cache
            self.skipTest(f"CycloneDX schemas unavailable: {e}")

        def validate(schema, refs, doc, label):
            store = dict(refs)
            store[schema.get("$id", "")] = schema
            resolver = RefResolver.from_schema(schema, store=store)
            errors = sorted(Draft7Validator(schema, resolver=resolver)
                            .iter_errors(doc), key=lambda e: str(e.path))
            self.assertEqual(
                errors, [],
                f"{label}: " + "; ".join(
                    f"{list(e.absolute_path)}: {e.message}" for e in errors[:5]))

        # The 1.6 siblings share filenames with the 1.7 ones; store the 1.6
        # copies under distinct names so the caches don't collide.
        p16 = cache / "bom-1.6.schema.json"
        jsf16_path = cache / "jsf-0.82-1.6.schema.json"
        spdx16_path = cache / "spdx-1.6.schema.json"
        if not (p16.exists() and jsf16_path.exists() and spdx16_path.exists()):
            try:
                subprocess.run(["curl", "-sfL", "-o", str(p16),
                                "https://raw.githubusercontent.com/CycloneDX/specification/1.6/schema/bom-1.6.schema.json"],
                               check=True, timeout=60)
                subprocess.run(["curl", "-sfL", "-o", str(jsf16_path),
                                "https://raw.githubusercontent.com/CycloneDX/specification/1.6/schema/jsf-0.82.schema.json"],
                               check=True, timeout=60)
                subprocess.run(["curl", "-sfL", "-o", str(spdx16_path),
                                "https://raw.githubusercontent.com/CycloneDX/specification/1.6/schema/spdx.schema.json"],
                               check=True, timeout=60)
            except Exception as e:
                self.skipTest(f"CycloneDX 1.6 schemas unavailable: {e}")

        validate(v17, {
            "http://cyclonedx.org/schema/cryptography-defs.schema.json": defs,
            "http://cyclonedx.org/schema/spdx.schema.json": spdx17,
            "http://cyclonedx.org/schema/jsf-0.82.schema.json": jsf17,
        }, emit_cdx.emit(self.inv, "1.7"), "CycloneDX 1.7")

        v16 = json.loads(p16.read_text(encoding="utf-8"))
        validate(v16, {
            "http://cyclonedx.org/schema/spdx.schema.json":
                json.loads(spdx16_path.read_text(encoding="utf-8")),
            "http://cyclonedx.org/schema/jsf-0.82.schema.json":
                json.loads(jsf16_path.read_text(encoding="utf-8")),
        }, emit_cdx.emit(self.inv, "1.6"), "CycloneDX 1.6")


class TestEmitSpdx(unittest.TestCase):
    def setUp(self):
        self.eng, self.inv = make_inventory()

    def test_structure(self):
        doc = emit_spdx.emit(self.inv)
        self.assertIn("spdx.org/rdf/3.0.1", doc["@context"])
        graph = doc["@graph"]
        self.assertEqual(graph[0]["type"], "CreationInfo")
        self.assertEqual(graph[0]["specVersion"], "3.0.1")
        types = [e["type"] for e in graph]
        self.assertIn("SpdxDocument", types)
        self.assertIn("software_Sbom", types)

    def test_unique_spdx_ids(self):
        doc = emit_spdx.emit(self.inv)
        ids = [e["spdxId"] for e in doc["@graph"] if e.get("spdxId")]
        self.assertEqual(len(ids), len(set(ids)))

    def test_relationship_contains_assets(self):
        doc = emit_spdx.emit(self.inv)
        rels = [e for e in doc["@graph"] if e["type"] == "Relationship"]
        self.assertEqual(len(rels), len(self.inv["assets"]))
        for r in rels:
            self.assertEqual(r["relationshipType"], "contains")

    def test_asset_extension_carries_crypto_props(self):
        doc = emit_spdx.emit(self.inv)
        assets = [e for e in doc["@graph"]
                  if e["type"] == "software_Package" and e.get("extension")]
        self.assertTrue(assets)
        props = assets[0]["extension"][0]["cdxProperty"]
        names = [p["cdxPropName"] for p in props]
        self.assertIn("cypqcready:classification", names)
        self.assertIn("cypqcready:primitive", names)

    def test_deterministic(self):
        d1 = json.dumps(emit_spdx.emit(self.inv), sort_keys=True)
        d2 = json.dumps(emit_spdx.emit(self.inv), sort_keys=True)
        self.assertEqual(d1, d2)


class TestEmitSarif(unittest.TestCase):
    def setUp(self):
        self.eng, self.inv = make_inventory()

    def test_structure(self):
        doc = emit_sarif.emit(self.inv)
        self.assertEqual(doc["version"], "2.1.0")
        run = doc["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "cypqcready")
        self.assertEqual(len(run["results"]), len(self.inv["findings"]))

    def test_severity_mapping(self):
        doc = emit_sarif.emit(self.inv)
        levels = {r["level"] for r in doc["runs"][0]["results"]}
        self.assertTrue(levels <= {"error", "warning", "note"})
        by_rule = {r["ruleId"]: r for r in doc["runs"][0]["results"]}
        crit = next(r for r in by_rule.values()
                    if r["properties"]["cypqcready-severity"] == "critical")
        self.assertEqual(crit["level"], "error")

    def test_rule_descriptors_sorted(self):
        doc = emit_sarif.emit(self.inv)
        ids = [r["id"] for r in doc["runs"][0]["tool"]["driver"]["rules"]]
        self.assertEqual(ids, sorted(ids))


class TestEmitReport(unittest.TestCase):
    def setUp(self):
        self.eng, self.inv = make_inventory()

    def test_sections(self):
        md = emit_report.emit(self.inv)
        for section in ("## Readiness", "## Crypto asset inventory",
                        "## Migration roadmap", "## Key findings",
                        "## NIST IR 8547 transition timeline",
                        "## Methodology & limitations"):
            self.assertIn(section, md)

    def test_grade_and_score_in_report(self):
        md = emit_report.emit(self.inv)
        self.assertIn("**F**", md)
        self.assertIn(str(self.inv["readiness"]["score"]), md)

    def test_deterministic(self):
        self.assertEqual(emit_report.emit(self.inv),
                         emit_report.emit(self.inv))


if __name__ == "__main__":
    unittest.main()
