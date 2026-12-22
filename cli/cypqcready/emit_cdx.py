"""CycloneDX 1.7 (and 1.6 legacy) CBOM emitter.

Verified structures against:
- bom-1.7.schema.json: component.type includes 'cryptographic-asset';
  cryptoProperties.{assetType, algorithmProperties, certificateProperties,
  protocolProperties, relatedCryptoMaterialProperties}; evidence.occurrences
  entries {location, line, offset, symbol, additionalContext}.
- bom-1.6.schema.json: cryptoProperties also has top-level 'oid'; no
  algorithmFamily (registry field added in 1.7); primitives lack 'key-wrap'.
- 1.7 algorithmFamily values come from cryptography-defs.schema.json.
"""

from __future__ import annotations

from . import TOOL_NAME, __version__
from .util import fnv1a32, slugify, uuid_from_hash

# registry status -> short CBOM property label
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


def _occurrences(asset, by_id, limit: int = 32) -> list[dict]:
    out = []
    for fid in asset.get("findingIds", []):
        f = by_id.get(fid)
        if f is None:
            continue
        out.append({
            "location": f"{f['file']}:{f['line']}",
            "line": f["line"],
            "additionalContext": (f.get("note") or f.get("match", ""))[:512],
        })
        if len(out) >= limit:
            break
    return out


def build_components(inventory: dict, spec_version: str = "1.7") -> list[dict]:
    """One CycloneDX component per inventoried crypto asset."""
    is_16 = spec_version == "1.6"
    by_id = {f["id"]: f for f in inventory["findings"]}
    components = []
    for asset in inventory["assets"]:
        ref = "cqr:crypto:" + slugify(asset["id"])
        entry = asset.get("algorithm") or {}
        alg_props = {"primitive": entry.get("primitive", "unknown")}
        if not asset["id"].startswith("@"):
            alg_props["parameterSetIdentifier"] = asset["id"]
        if entry.get("classicalBits") is not None:
            alg_props["classicalSecurityLevel"] = entry["classicalBits"]
        if entry.get("nistCategory") is not None:
            alg_props["nistQuantumSecurityLevel"] = entry["nistCategory"]
        if not is_16 and entry.get("family"):
            alg_props["algorithmFamily"] = entry["family"]

        if asset["id"] == "@certificate":
            crypto = {
                "assetType": "certificate",
                "certificateProperties": {"certificateFormat": "X.509"},
            }
        elif asset["id"] == "@private-key":
            crypto = {
                "assetType": "related-crypto-material",
                "relatedCryptoMaterialProperties": {"type": "private-key", "format": "PEM"},
            }
        elif asset["id"] in ("@keystore", "@material"):
            crypto = {
                "assetType": "related-crypto-material",
                "relatedCryptoMaterialProperties": {"type": "other"},
            }
        elif asset["id"] == "@tls-config":
            crypto = {"assetType": "protocol", "protocolProperties": {"type": "tls"}}
        else:
            crypto = {"assetType": "algorithm", "algorithmProperties": alg_props}

        properties = [
            {"name": "cypqcready:classification", "value": asset["classification"]},
            {"name": "cypqcready:occurrences", "value": str(asset["occurrences"])},
        ]
        if entry:
            if entry.get("status"):
                properties.append({"name": "cypqcready:status",
                                   "value": _STATUS_LABEL.get(entry["status"], entry["status"])})
            if entry.get("transition"):
                properties.append({"name": "cypqcready:transition",
                                   "value": entry["transition"]})
            if entry.get("replacement"):
                properties.append({"name": "cypqcready:replacement",
                                   "value": entry["replacement"]})
            if entry.get("calId"):
                properties.append({"name": "cypqcready:calId", "value": entry["calId"]})
            if entry.get("oid"):
                properties.append({"name": "cypqcready:oid", "value": entry["oid"]})

        comp = {
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": asset["name"],
            "cryptoProperties": crypto,
            "properties": properties,
        }
        occ = _occurrences(asset, by_id)
        if occ:
            comp["evidence"] = {"occurrences": occ}
        components.append(comp)
    return components


def emit(inventory: dict, spec_version: str = "1.7") -> dict:
    target_name = inventory["meta"].get("target") or "scan-target"
    content = "".join(
        f"{f['ruleId']}|{f['file']}|{f['line']}|{f['match']}"
        for f in inventory["findings"]
    )
    serial = uuid_from_hash(fnv1a32(content))
    components = build_components(inventory, spec_version)
    refs = [c["bom-ref"] for c in components]
    return {
        "$schema": f"https://cyclonedx.org/schema/bom-{spec_version}.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": spec_version,
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "timestamp": inventory["generated"],
            "tools": {
                "components": [{
                    "type": "application",
                    "name": TOOL_NAME,
                    "version": __version__,
                    "description": "Post-quantum readiness scanner (CBOM emitter)",
                }],
            },
            "component": {
                "type": "application",
                "bom-ref": "cqr:target",
                "name": target_name,
                "properties": [
                    {"name": "cypqcready:readinessScore",
                     "value": str(inventory["readiness"]["score"])},
                    {"name": "cypqcready:readinessGrade",
                     "value": inventory["readiness"]["grade"]},
                ],
            },
        },
        "components": components,
        "dependencies": [{"ref": "cqr:target", "dependsOn": refs}],
    }
