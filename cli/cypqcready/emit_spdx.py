"""SPDX 3.0.1 JSON-LD emitter with crypto assets.

SPDX 3.0.1 has no normative cryptographic profile yet (the SPDX Cryptography
Group's Cryptographic Algorithms List is the vocabulary; a profile is in
development). We therefore emit a valid SPDX 3.0.1 document and express each
crypto asset as a software_Package carrying the standard
extension_CdxPropertiesExtension mechanism (cdxProperty name/value entries)
with a documented 'cypqcready:' prefix aligned field-for-field with the
CycloneDX 1.7 cryptoProperties. See docs/spdx3-guide.md.

Serialization shapes verified against the official 3.0.1 example
(examples/jsonld/package_sbom.json) and spdx-context.jsonld.
"""

from __future__ import annotations

from . import TOOL_NAME, __version__
from .util import fnv1a32, slugify

CONTEXT = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"

_STATUS_LABEL = {
    "approved": "NIST-approved",
    "approved-note": "NIST-approved (with caveats)",
    "deprecated-2030": "deprecated after 2030, disallowed after 2035 (IR 8547)",
    "disallowed-2030": "disallowed in 2030 (IR 8547 112-bit symmetric)",
    "deprecated": "deprecated by NIST",
    "disallowed": "disallowed by NIST",
    "broken": "classically broken",
    "pending": "pending standardization",
    "not-nist": "not a NIST standard",
}


def _asset_props(asset: dict) -> list[dict]:
    entry = asset.get("algorithm") or {}
    pairs: list[tuple[str, str]] = [
        ("cypqcready:classification", asset["classification"]),
        ("cypqcready:occurrences", str(asset["occurrences"])),
    ]
    if entry:
        pairs += [
            ("cypqcready:assetType", "algorithm"),
            ("cypqcready:primitive", entry.get("primitive") or "unknown"),
        ]
        if entry.get("family"):
            pairs.append(("cypqcready:algorithmFamily", entry["family"]))
        if entry.get("classicalBits") is not None:
            pairs.append(("cypqcready:classicalSecurityLevel", str(entry["classicalBits"])))
        if entry.get("nistCategory") is not None:
            pairs.append(("cypqcready:nistQuantumSecurityLevel", str(entry["nistCategory"])))
        if entry.get("status"):
            pairs.append(("cypqcready:status", entry["status"]))
            pairs.append(("cypqcready:statusLabel",
                          _STATUS_LABEL.get(entry["status"], entry["status"])))
        if entry.get("transition"):
            pairs.append(("cypqcready:transition", entry["transition"]))
        if entry.get("replacement"):
            pairs.append(("cypqcready:replacement", entry["replacement"]))
        if entry.get("calId"):
            pairs.append(("cypqcready:calId", entry["calId"]))
        if entry.get("oid"):
            pairs.append(("cypqcready:oid", entry["oid"]))
    else:
        pseudo_type = {
            "@certificate": "certificate",
            "@private-key": "related-crypto-material",
            "@keystore": "related-crypto-material",
            "@tls-config": "protocol",
        }.get(asset["id"], "other")
        pairs.append(("cypqcready:assetType", pseudo_type))
    files = ";".join(asset["files"][:16])
    if files:
        pairs.append(("cypqcready:files", files))
    return [
        {
            "type": "extension_CdxPropertyEntry",
            "cdxPropName": name,
            "cdxPropValue": value,
        }
        for name, value in pairs
    ]


def emit(inventory: dict) -> dict:
    base = "urn:cypqcready:" + fnv1a32(
        "".join(f["id"] for f in inventory["findings"])
    )
    tool_id = f"{base}:tool"
    doc_id = f"{base}:document"
    sbom_id = f"{base}:sbom"
    target_name = inventory["meta"].get("target") or "scan-target"
    target_id = f"{base}:target"

    creation = {
        "type": "CreationInfo",
        "@id": "_:creationinfo",
        "createdBy": [tool_id],
        "specVersion": "3.0.1",
        "created": inventory["generated"],
    }
    tool = {
        "type": "Tool",
        "spdxId": tool_id,
        "creationInfo": "_:creationinfo",
        "name": f"{TOOL_NAME}-{__version__}",
    }

    asset_ids = []
    asset_elements = []
    for asset in inventory["assets"]:
        aid = f"{base}:asset:" + slugify(asset["id"])
        asset_ids.append(aid)
        asset_elements.append({
            "type": "software_Package",
            "spdxId": aid,
            "creationInfo": "_:creationinfo",
            "name": asset["name"],
            "software_primaryPurpose": "other",
            "extension": [{
                "type": "extension_CdxPropertiesExtension",
                "cdxProperty": _asset_props(asset),
            }],
        })

    relationships = [
        {
            "type": "Relationship",
            "spdxId": f"{base}:relationship:contains:{i + 1}",
            "creationInfo": "_:creationinfo",
            "from": target_id,
            "relationshipType": "contains",
            "to": [aid],
        }
        for i, aid in enumerate(asset_ids)
    ]

    target_pkg = {
        "type": "software_Package",
        "spdxId": target_id,
        "creationInfo": "_:creationinfo",
        "name": target_name,
        "software_downloadLocation": "NOASSERTION",
        "software_primaryPurpose": "application",
        "software_copyrightText": "NOASSERTION",
    }

    sbom = {
        "type": "software_Sbom",
        "spdxId": sbom_id,
        "creationInfo": "_:creationinfo",
        "rootElement": [target_id],
        "element": [target_id] + asset_ids,
        "software_sbomType": ["analyzed"],
    }

    document = {
        "type": "SpdxDocument",
        "spdxId": doc_id,
        "creationInfo": "_:creationinfo",
        "rootElement": [sbom_id],
        "element": [tool_id, sbom_id, target_id] + asset_ids
                   + [r["spdxId"] for r in relationships],
        "profileConformance": ["core", "software", "extension"],
    }

    return {
        "@context": CONTEXT,
        "@graph": [creation, tool, document, sbom, target_pkg]
                  + asset_elements + relationships,
    }
