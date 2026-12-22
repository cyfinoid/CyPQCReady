"""SPDX 3.0.1 JSON-LD emitter with crypto assets and CERT-In v2.0 fields.

SPDX 3.0.1 has no normative cryptographic profile yet (the SPDX Cryptography
Group's Cryptographic Algorithms List is the vocabulary; a profile is in
development). We therefore emit a valid SPDX 3.0.1 document and express each
crypto asset as a software_Package carrying the standard
extension_CdxPropertiesExtension mechanism (cdxProperty name/value entries)
with a documented 'cypqcready:' prefix aligned field-for-field with the
CycloneDX 1.7 cryptoProperties and the CERT-In Table 5/9 element set. See
docs/spdx3-guide.md.

Serialization shapes verified against the official 3.0.1 example
(examples/jsonld/package_sbom.json) and spdx-context.jsonld.
"""

from __future__ import annotations

from . import TOOL_NAME, __version__
from . import certin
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


def _asset_props(asset: dict, org: dict | None) -> list[dict]:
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
        pairs.append(("cypqcready:oid",
                      entry.get("oid") or certin.UNKNOWN))
        mode = entry.get("mode") or certin.mode_for_id(asset["id"])
        pairs.append(("cypqcready:certin:mode",
                      mode or certin.UNKNOWN))
        pairs.append(("cypqcready:certin:cryptoFunctions",
                      ", ".join(certin.crypto_functions(entry.get("primitive")))))
    else:
        pseudo_type = {
            "@certificate": "certificate",
            "@private-key": "related-crypto-material",
            "@keystore": "related-crypto-material",
            "@material": "related-crypto-material",
            "@tls-config": "protocol",
        }.get(asset["id"], "other")
        pairs.append(("cypqcready:assetType", pseudo_type))
        cert = asset.get("cert") or {}
        if cert:
            pairs += [
                ("cypqcready:certin:subjectName", cert.get("subject") or certin.UNKNOWN),
                ("cypqcready:certin:issuerName", cert.get("issuer") or certin.UNKNOWN),
                ("cypqcready:certin:notValidBefore",
                 cert.get("notValidBefore") or certin.UNKNOWN),
                ("cypqcready:certin:notValidAfter",
                 cert.get("notValidAfter") or certin.UNKNOWN),
                ("cypqcready:certin:signatureAlgorithm",
                 cert.get("signatureAlgorithm") or certin.UNKNOWN),
                ("cypqcready:certin:subjectPublicKey",
                 (cert.get("algorithm") or certin.UNKNOWN)
                 + (f", {cert['keyBits']} bits"
                    if cert.get("keyBits") is not None else "")),
            ]
        key = asset.get("key") or {}
        if key:
            pairs += [
                ("cypqcready:certin:keyAlgorithm",
                 key.get("algorithm") or certin.UNKNOWN),
                ("cypqcready:certin:keySize",
                 str(key["keyBits"]) if key.get("keyBits") else certin.UNKNOWN),
                ("cypqcready:certin:keyState", certin.UNKNOWN),
            ]
        if asset["id"] == "@tls-config":
            proto = asset.get("protocol") or {}
            pairs += [
                ("cypqcready:certin:protocolVersions",
                 ", ".join(proto.get("versions") or []) or certin.UNKNOWN),
                ("cypqcready:certin:cipherSuites",
                 ", ".join(proto.get("cipherSuites") or []) or certin.UNKNOWN),
                ("cypqcready:certin:protocolOid", certin.UNKNOWN),
            ]
    pairs += [(p["name"], p["value"])
              for p in certin.certin_properties(asset, org)]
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
    meta = inventory.get("meta") or {}
    org = meta.get("org") or {}
    bom = meta.get("bom") or {}
    target_name = meta.get("target") or "scan-target"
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
        package = {
            "type": "software_Package",
            "spdxId": aid,
            "creationInfo": "_:creationinfo",
            "name": asset["name"],
            "software_primaryPurpose": "other",
            "extension": [{
                "type": "extension_CdxPropertiesExtension",
                "cdxProperty": _asset_props(asset, org),
            }],
        }
        ns = org.get("namespace") or (org.get("supplier") or {}).get("name")
        if ns:
            name_for_purl, version = certin.split_id_version(asset["id"])
            package["software_packageUrl"] = certin.certin_purl(
                ns, name_for_purl, version)
        asset_elements.append(package)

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
    if org.get("componentVersion"):
        target_pkg["software_packageVersion"] = org["componentVersion"]
    supplier = org.get("supplier") or {}
    if supplier.get("name"):
        target_pkg["software_supplier"] = supplier["name"]
    ns = org.get("namespace") or supplier.get("name")
    if ns:
        target_pkg["software_packageUrl"] = certin.certin_purl(
            ns, target_name.rsplit("/", 1)[-1], org.get("componentVersion"))

    sbom_type = bom.get("class", "analyzed")
    sbom = {
        "type": "software_Sbom",
        "spdxId": sbom_id,
        "creationInfo": "_:creationinfo",
        "rootElement": [target_id],
        "element": [target_id] + asset_ids,
        "software_sbomType": [sbom_type],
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
