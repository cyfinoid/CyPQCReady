"""Structural validation for CycloneDX CBOM and SPDX 3.0.1 documents.

This is not a schema validator (that requires the full JSON Schemas plus a
validator library). It checks the structural invariants CyPQCReady relies on
and the enum constraints that matter for crypto reasoning, with precise,
actionable error messages.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from . import pact as _pact

UUID_PATTERN = re.compile(
    r"^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
ISO_TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$")

CDX_ASSET_TYPES = {"algorithm", "certificate", "protocol", "related-crypto-material"}
CDX_PRIMITIVES = {
    # 1.6 + 1.7 union (1.7 adds key-wrap)
    "drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash", "pke",
    "xof", "kdf", "key-agree", "kem", "ae", "combiner", "key-wrap",
    "other", "unknown",
}
CDX_SPEC_VERSIONS = {"1.7", "1.6", "1.4-cbom-1.0"}
SPDX_RELATIONSHIPS = {
    "contains", "describes", "dependsOn", "generates", "hasFile", "builds",
}


def validate_cdx(doc: dict) -> list[str]:
    issues: list[str] = []
    if doc.get("bomFormat") not in ("CycloneDX", "CBOM"):
        issues.append(f"bomFormat must be CycloneDX or CBOM, got {doc.get('bomFormat')!r}")
    spec = doc.get("specVersion")
    if spec not in CDX_SPEC_VERSIONS:
        issues.append(f"unsupported specVersion {spec!r} (supported: {sorted(CDX_SPEC_VERSIONS)})")
    if not UUID_PATTERN.match(doc.get("serialNumber", "")):
        issues.append("serialNumber must match urn:uuid:<uuid>")
    if not ISO_TS.match((doc.get("metadata") or {}).get("timestamp", "")):
        issues.append("metadata.timestamp must be ISO-8601")
    refs: set[str] = set()
    components = doc.get("components") or []
    for i, comp in enumerate(components):
        where = f"components[{i}]"
        ref = comp.get("bom-ref")
        if not ref:
            issues.append(f"{where}: missing bom-ref")
        elif ref in refs:
            issues.append(f"{where}: duplicate bom-ref {ref!r}")
        else:
            refs.add(ref)
        if comp.get("type") != "cryptographic-asset":
            issues.append(f"{where}: type should be 'cryptographic-asset' for CBOM components")
        cp = comp.get("cryptoProperties")
        if not cp:
            issues.append(f"{where}: missing cryptoProperties")
            continue
        at = cp.get("assetType")
        if at not in CDX_ASSET_TYPES:
            issues.append(f"{where}: cryptoProperties.assetType {at!r} not in {sorted(CDX_ASSET_TYPES)}")
        ap = cp.get("algorithmProperties") or {}
        prim = ap.get("primitive")
        if prim is not None and prim not in CDX_PRIMITIVES:
            issues.append(f"{where}: primitive {prim!r} not a CycloneDX primitive")
        cq = ap.get("classicalSecurityLevel")
        if cq is not None and (not isinstance(cq, int) or cq < 0):
            issues.append(f"{where}: classicalSecurityLevel must be a non-negative integer")
        nq = ap.get("nistQuantumSecurityLevel")
        if nq is not None and (not isinstance(nq, int) or not 0 <= nq <= 6):
            issues.append(f"{where}: nistQuantumSecurityLevel must be an integer 0-6")
        ev = comp.get("evidence") or {}
        for j, occ in enumerate(ev.get("occurrences") or []):
            if not occ.get("location"):
                issues.append(f"{where}.evidence.occurrences[{j}]: missing location")
    for d in doc.get("dependencies") or []:
        ref = d.get("ref")
        if ref and ref not in refs and not any(
            (c.get("bom-ref") == ref or c.get("name") == ref)
            for c in [doc.get("metadata", {}).get("component") or {}]
        ):
            issues.append(f"dependencies: ref {ref!r} not found among components")
    return issues


def validate_spdx(doc: dict) -> list[str]:
    issues: list[str] = []
    ctx = doc.get("@context", "")
    if "spdx.org/rdf" not in str(ctx):
        issues.append(f"@context should be an SPDX RDF context, got {ctx!r}")
    graph = doc.get("@graph")
    if not isinstance(graph, list) or not graph:
        issues.append("@graph must be a non-empty array")
        return issues
    ids: set[str] = {}
    for el in graph:
        spdx_id = el.get("spdxId")
        if spdx_id:
            if spdx_id in ids:
                issues.append(f"duplicate spdxId {spdx_id!r}")
            ids[spdx_id] = el
    for el in graph:
        if el.get("type") == "Relationship":
            if el.get("relationshipType") not in SPDX_RELATIONSHIPS:
                issues.append(f"relationship {el.get('spdxId')}: unknown relationshipType "
                              f"{el.get('relationshipType')!r}")
            for field in ("from", "to"):
                target = el.get(field)
                targets = target if isinstance(target, list) else [target]
                for t in targets:
                    if t and t not in ids and not t.startswith("_:"):
                        issues.append(f"relationship {el.get('spdxId')}: {field} {t!r} not in graph")
    for el in graph:
        if el.get("type") in ("software_Sbom", "SpdxDocument"):
            for ref in el.get("element", []):
                if ref not in ids and not ref.startswith("_:"):
                    issues.append(f"{el.get('spdxId')}: element ref {ref!r} missing from graph")
    return issues


def validate_file(path: str) -> tuple[str, list[str]]:
    text = Path(path).read_text(encoding="utf-8")
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as e:
        return "unknown", [f"invalid JSON: {e}"]
    if isinstance(doc, dict) and doc.get("bomFormat") in ("CycloneDX", "CBOM"):
        return "cyclonedx", validate_cdx(doc)
    if isinstance(doc, dict) and \
            str(doc.get("$schema", "")).startswith("cypqcready.pact-programme"):
        return "pact-programme", _pact.structural_issues(doc)
    if isinstance(doc, dict) and "@graph" in doc:
        return "spdx", validate_spdx(doc)
    if isinstance(doc, dict) and doc.get("schema", "").startswith("cypqcready.inventory"):
        issues = []
        for key in ("readiness", "assets", "findings", "roadmap"):
            if key not in doc:
                issues.append(f"inventory document missing {key!r}")
        return "inventory", issues
    return "unknown", ["document is neither CycloneDX CBOM, SPDX 3.x, "
                       "a PACT programme document, nor a cypqcready "
                       "inventory document"]


# ------------------------------------------------------- PACT profile
# docs/pact-plan.md Phase B: full programme consistency checks
# (referential integrity, dates, enums). Delegates to pact.validate_programme.

def pact_profile(text: str) -> list[str]:
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as e:
        return [f"invalid JSON: {e}"]
    if not isinstance(doc, dict) or \
            not str(doc.get("$schema", "")).startswith(
                "cypqcready.pact-programme"):
        return ["pact profile applies to PACT programme documents "
                f"({_pact.PROGRAMME_SCHEMA})"]
    return _pact.validate_programme(doc)


# ------------------------------------------------------- CERT-In profile
# data/certin-map.json is the clause-level source of truth (synced into the
# package data dir by scripts/sync_data.py).

CERTIN_PREFIX = "cypqcready:certin:"


def _load_certin_map() -> dict:
    path = Path(__file__).resolve().parent / "data" / "certin-map.json"
    return json.loads(path.read_text(encoding="utf-8"))


def _component_properties(comp: dict) -> dict[str, str]:
    return {p.get("name", ""): str(p.get("value", ""))
            for p in comp.get("properties") or []}


def _native_present(comp: dict, cp: dict, path: str) -> bool:
    """True when the dot-path exists on the component or cryptoProperties.
    'component.*' resolves on the component; 'cryptoProperties.*' (and bare
    cryptoProperties leaves) resolve inside cryptoProperties. Composite
    paths ('a|b') pass when either alternative exists."""
    for alt in path.split("|"):
        if alt.startswith("component."):
            node: object = comp
            parts = alt[len("component."):]
        else:
            node = cp
            parts = alt
            if parts.startswith("cryptoProperties."):
                parts = parts[len("cryptoProperties."):]
        ok = True
        for part in parts.split("."):
            if not isinstance(node, dict) or part not in node:
                ok = False
                break
            node = node[part]
        if ok:
            return True
    return False


def certin_profile(text: str) -> list[str]:
    """CERT-In v2.0 minimum-element conformance issues for a CycloneDX CBOM.

    Checks Table 5 §4.2 data fields (as cypqcready:certin:* properties) and
    Table 9 per-asset-type elements (native cryptoProperties fields or
    properties). Values of "unknown" are permitted — the guideline's fields
    must be *present*; honest unknowns are auditable — but the §3.3.2.2
    unique identifier must resolve beyond "unknown".
    """
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as e:
        return [f"invalid JSON: {e}"]
    if doc.get("bomFormat") not in ("CycloneDX", "CBOM"):
        return ["cert-in profile applies to CycloneDX CBOM documents"]
    cmap = _load_certin_map()
    prefix = cmap["meta"].get("propertyPrefix", CERTIN_PREFIX)
    unknown = cmap["meta"].get("unknownMarker", "unknown")

    issues: list[str] = []

    def missing_field(where: str, field_id: str, label: str, clause: str):
        issues.append(f"{where}: CERT-In {clause} field {label!r} "
                      f"({prefix}{field_id}) missing")

    for i, comp in enumerate(doc.get("components") or []):
        where = f"components[{i}] ({comp.get('name', '?')})"
        props = _component_properties(comp)
        for field in cmap["sbomDataFields"]:
            fid = field["id"]
            if "property" not in field:
                continue  # native fields: presence checked structurally
            key = f"{prefix}{fid}"
            if key not in props:
                missing_field(where, fid, field["label"], field["clause"])
        cp = comp.get("cryptoProperties") or {}
        at = cp.get("assetType")
        elements = cmap["cryptoAssetElements"].get(at) or []
        for el in elements:
            if not el.get("required", True):
                continue  # conditional elements (e.g. classicalSecurityLevel
                # when unknown) are report-level, not profile failures
            if "property" in el:
                key = el.get("propertyName") or f"{prefix}{el['id']}"
                if key not in props:
                    issues.append(f"{where}: CERT-In {el['clause']} "
                                  f"{at} element {el['label']!r} "
                                  f"({key}) missing")
            elif "native" in el and not _native_present(comp, cp, el["native"]):
                issues.append(f"{where}: CERT-In {el['clause']} {at} "
                              f"element {el['label']!r} "
                              f"({el['native']}) missing")
        uid = props.get(f"{prefix}uniqueIdentifier")
        if uid == unknown:
            issues.append(f"{where}: CERT-In §3.3.2.2 unique identifier is "
                          f"{unknown!r} — provide supplier/namespace in "
                          f"cypqcready.json or via --supplier/--namespace")

    # Document-level: Table 5 timestamp and the §4.2.16 author of data.
    md = doc.get("metadata") or {}
    if not md.get("timestamp"):
        issues.append("metadata: CERT-In Table 5 §4.2.17 Timestamp missing")
    supplier = (md.get("supplier") or {}).get("name")
    if not supplier:
        issues.append("metadata.supplier: CERT-In §4.2.4 supplier missing — "
                      "set it in cypqcready.json (or --supplier)")
    return issues
