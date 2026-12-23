"""CycloneDX 1.7 (and 1.6 legacy) CBOM emitter with CERT-In v2.0 fields.

Verified structures against:
- bom-1.7.schema.json: component.type includes 'cryptographic-asset';
  cryptoProperties.{assetType, algorithmProperties, certificateProperties,
  protocolProperties, relatedCryptoMaterialProperties}; evidence.occurrences
  entries {location, line, offset, symbol, additionalContext}.
- bom-1.6.schema.json: cryptoProperties also has top-level 'oid'; no
  algorithmFamily (registry field added in 1.7); primitives lack 'key-wrap'.
- 1.7 algorithmFamily values come from cryptography-defs.schema.json.
- CERT-In Table 5 §4.2 data fields and Table 9 crypto-asset elements are
  emitted as cypqcready:certin:* properties or native cryptoProperties
  fields; data/certin-map.json is the clause-level source of truth.
"""

from __future__ import annotations

from . import TOOL_NAME, __version__
from . import certin
from .util import fnv1a32, slugify, uuid_from_hash

# Lookup for the CBOM vulnerabilities section: asset id -> vulnerability
# entries. Entries come from data/vulndb.json (curated, offline).


def _vuln_entries(inventory: dict) -> tuple[list[dict], dict]:
    """(vulnerabilities[], by_id) for every mapped CVE. Affects refs list
    every asset whose findings matched the entry. Refs are derived from
    the inventory assets directly (the emitted component list is the
    single source of bom-refs)."""
    vulndb = {e["id"]: e for e in
              (inventory.get("vulndb") or {}).get("entries", [])}
    order: list[str] = []
    affects: dict[str, list[str]] = {}
    for asset in inventory["assets"]:
        ref = "cqr:crypto:" + slugify(asset["id"])
        for vid in asset.get("vulnerabilityIds") or []:
            if vid not in affects:
                affects[vid] = []
                order.append(vid)
            if ref not in affects[vid]:
                affects[vid].append(ref)
    vulns = []
    for vid in order:
        entry = vulndb.get(vid)
        if entry is None:
            continue  # unknown id in asset data — never fabricate details
        vuln = {
            "bom-ref": "cqr:vuln:" + slugify(vid),
            "id": vid,
            "source": {"name": "NVD", "url": entry["ref"]},
            "description": f"{entry['note']} Applies when: "
                           f"{entry['condition']}.",
            "ratings": [{"severity": entry["severity"]}],
            "affects": [{"ref": r} for r in affects[vid]],
        }
        vulns.append(vuln)
    return vulns, {v["id"]: v for v in vulns}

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

# Parsed certificate signature-algorithm label -> registry algorithm id.
# Only used to link bom-refs when both assets exist in the same document.
_SIG_ALG_ASSET = {
    "md5WithRSAEncryption": "MD5",
    "sha1WithRSAEncryption": "SHA-1",
    "sha256WithRSAEncryption": "SHA-256",
    "sha384WithRSAEncryption": "SHA-384",
    "sha512WithRSAEncryption": "SHA-512",
}

# Parsed certificate public-key algorithm -> registry asset id pattern.
def _pubkey_asset_id(alg: str | None, bits: int | None) -> str | None:
    if alg == "rsaEncryption" and bits:
        return f"RSA-{bits}"
    if alg and alg.startswith("P-"):
        return f"ECDSA-{alg[2:]}"
    return None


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


def _asset_description(asset: dict) -> str:
    entry = asset.get("algorithm") or {}
    cls = asset["classification"]
    bits = entry.get("classicalBits")
    head = f"{asset['name']} — {cls}"
    if entry.get("status"):
        head += f" ({_STATUS_LABEL.get(entry['status'], entry['status'])})"
    if bits is not None:
        head += f"; classical security {bits} bits"
    return head[:512]


def _pact_properties(asset: dict, per_asset: dict) -> list[dict]:
    """cypqcready:pact:* properties for an attributed asset (plan Phase B).
    Empty when the asset has no attribution — unmatched findings stay
    unassigned, they are never guessed onto an estate. `exception` lists
    active accepted departures covering every finding of the asset
    (plan Phase D)."""
    att = per_asset.get(asset["id"])
    if not att:
        return []
    props: list[dict] = []
    if att["estates"]:
        props.append({"name": "cypqcready:pact:estate",
                      "value": ", ".join(att["estates"])})
    if att["uses"]:
        props.append({"name": "cypqcready:pact:use",
                      "value": ", ".join(att["uses"])})
    if att["outcomes"]:
        props.append({"name": "cypqcready:pact:outcomes",
                      "value": ", ".join(att["outcomes"])})
    if att.get("exceptions"):
        props.append({"name": "cypqcready:pact:exception",
                      "value": ", ".join(att["exceptions"])})
    return props


def build_components(inventory: dict, spec_version: str = "1.7") -> list[dict]:
    """One CycloneDX component per inventoried crypto asset."""
    is_16 = spec_version == "1.6"
    by_id = {f["id"]: f for f in inventory["findings"]}
    org = (inventory.get("meta") or {}).get("org") or {}
    # Per-asset PACT attribution comes precomputed in the inventory's pact
    # block (see pact.build_pact_block) — emitters never re-run match rules.
    per_asset: dict = {a["id"]: a
                       for a in (inventory.get("pact") or {}).get("assets")
                       or []}
    ref_by_asset = {"cqr:crypto:" + slugify(a["id"]): a["id"]
                    for a in inventory["assets"]}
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

        extra_props: list[dict] = []
        if asset["id"] == "@certificate":
            cert_props = {"certificateFormat": "X.509"}
            cert = asset.get("cert") or {}
            cert_props["subjectName"] = cert.get("subject") or certin.UNKNOWN
            cert_props["issuerName"] = cert.get("issuer") or certin.UNKNOWN
            cert_props["notValidBefore"] = \
                cert.get("notValidBefore") or certin.UNKNOWN
            cert_props["notValidAfter"] = \
                cert.get("notValidAfter") or certin.UNKNOWN
            sig_id = _SIG_ALG_ASSET.get(cert.get("signatureAlgorithm"))
            if sig_id and f"cqr:crypto:{slugify(sig_id)}" in ref_by_asset:
                cert_props["signatureAlgorithmRef"] = \
                    f"cqr:crypto:{slugify(sig_id)}"
            pk_id = _pubkey_asset_id(cert.get("algorithm"),
                                     cert.get("keyBits"))
            if pk_id and f"cqr:crypto:{slugify(pk_id)}" in ref_by_asset:
                cert_props["subjectPublicKeyRef"] = \
                    f"cqr:crypto:{slugify(pk_id)}"
            crypto = {
                "assetType": "certificate",
                "certificateProperties": cert_props,
            }
            extra_props += [
                {"name": "cypqcready:certin:signatureAlgorithm",
                 "value": (cert.get("signatureAlgorithm") or certin.UNKNOWN)
                          + (f" ({cert['signatureAlgorithmOid']})"
                             if cert.get("signatureAlgorithmOid") else "")},
                {"name": "cypqcready:certin:subjectPublicKey",
                 "value": (cert.get("algorithm") or certin.UNKNOWN)
                          + (f", {cert['keyBits']} bits"
                             if cert.get("keyBits") is not None else "")},
                {"name": "cypqcready:certin:certificateExtension",
                 "value": ", ".join(asset.get("certExts") or [certin.UNKNOWN])},
            ]
        elif asset["id"] == "@private-key":
            key = asset.get("key") or {}
            key_props: dict = {"type": "private-key", "format": "PEM"}
            if key.get("encrypted") is False and key.get("keyBits"):
                key_props["size"] = key["keyBits"]
            crypto = {
                "assetType": "related-crypto-material",
                "relatedCryptoMaterialProperties": key_props,
            }
            extra_props += [
                {"name": "cypqcready:certin:keyId",
                 "value": fnv1a32("|".join(asset["findingIds"][:4]))},
                {"name": "cypqcready:certin:keyState", "value": certin.UNKNOWN},
                {"name": "cypqcready:certin:keyAlgorithm",
                 "value": key.get("algorithm") or certin.UNKNOWN},
                {"name": "cypqcready:certin:keySize",
                 "value": (str(key["keyBits"]) if key.get("keyBits")
                           else certin.UNKNOWN)},
                {"name": "cypqcready:certin:keyCreationDate",
                 "value": certin.UNKNOWN},
                {"name": "cypqcready:certin:keyActivationDate",
                 "value": certin.UNKNOWN},
            ]
        elif asset["id"] in ("@keystore", "@material"):
            crypto = {
                "assetType": "related-crypto-material",
                "relatedCryptoMaterialProperties": {"type": "other"},
            }
        elif asset["id"] == "@tls-config":
            crypto = {"assetType": "protocol", "protocolProperties": {"type": "tls"}}
            proto = asset.get("protocol") or {}
            extra_props += [
                {"name": "cypqcready:certin:protocolVersions",
                 "value": ", ".join(proto.get("versions") or [certin.UNKNOWN])},
                {"name": "cypqcready:certin:cipherSuites",
                 "value": ", ".join(proto.get("cipherSuites") or [certin.UNKNOWN])},
                {"name": "cypqcready:certin:protocolOid",
                 "value": certin.UNKNOWN},
            ]
        else:
            crypto = {"assetType": "algorithm", "algorithmProperties": alg_props}
            mode = entry.get("mode") or certin.mode_for_id(asset["id"])
            extra_props.append({"name": "cypqcready:certin:mode",
                                "value": mode or certin.UNKNOWN})
            extra_props.append({
                "name": "cypqcready:certin:cryptoFunctions",
                "value": ", ".join(certin.crypto_functions(
                    entry.get("primitive"))),
            })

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
            properties.append({"name": "cypqcready:oid",
                               "value": entry.get("oid") or certin.UNKNOWN})

        properties += certin.certin_properties(asset, org)
        properties += _pact_properties(asset, per_asset)
        properties += extra_props

        comp = {
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": asset["name"],
            "description": _asset_description(asset),
            "cryptoProperties": crypto,
            "properties": properties,
        }
        occ = _occurrences(asset, by_id)
        if occ:
            comp["evidence"] = {"occurrences": occ}
        components.append(comp)
    return components


def _target_component(inventory: dict) -> dict:
    target_name = (inventory.get("meta") or {}).get("target") or "scan-target"
    org = (inventory.get("meta") or {}).get("org") or {}
    bom = (inventory.get("meta") or {}).get("bom") or {}
    supplier = org.get("supplier") or {}
    props = [
        {"name": "cypqcready:readinessScore",
         "value": str(inventory["readiness"]["score"])},
        {"name": "cypqcready:readinessGrade",
         "value": inventory["readiness"]["grade"]},
        {"name": "cypqcready:certin:bomLevel",
         "value": bom.get("level", certin.UNKNOWN)},
        {"name": "cypqcready:certin:bomClass",
         "value": bom.get("class", "analyzed")},
        {"name": "cypqcready:certin:authorOfData",
         "value": (org.get("author") or {}).get("name") or certin.UNKNOWN},
    ]
    pact_block = inventory.get("pact") or {}
    if pact_block.get("programme"):
        props.append({"name": "cypqcready:pact:dataset",
                      "value": pact_block["programme"]["datasetId"]})
        # Dated roadmap state (plan Phase C): one entry per phase with a
        # structured deadline; unresolved stays explicit.
        entries = []
        for ph in inventory.get("roadmap") or []:
            if not ph.get("deadlineDate"):
                continue
            entries.append(f"p{ph['phase']}:{ph['resolution']}:"
                           f"{ph['requiredStart'] or '-'}:{ph['urgency']}")
        if entries:
            props.append({"name": "cypqcready:pact:roadmapTiming",
                          "value": "; ".join(entries)})
        threat = (pact_block.get("timing") or {}).get("threatScenarioDate")
        if threat:
            props.append({"name": "cypqcready:pact:threatScenarioDate",
                          "value": threat})
        exc_block = pact_block.get("exceptions")
        if exc_block:
            for key in ("active", "expired", "undated"):
                props.append({"name": f"cypqcready:pact:exceptions{key.capitalize()}",  # noqa: E501
                              "value": str(len(exc_block[key]))})
            expired_ids = [e["id"] for e in exc_block["expired"]
                           if e.get("id") is not None]
            if expired_ids:
                props.append({"name": "cypqcready:pact:exceptionsExpiredIds",  # noqa: E501
                              "value": ", ".join(expired_ids)})
    # Evidence record annotations (plan Phase E) — always present (every
    # scan carries an evidence record); the review gate reads these from
    # the CBOMs to date the supersession.
    evidence = inventory.get("evidence") or {}
    props.append({"name": "cypqcready:pact:evidenceMethod",
                  "value": evidence.get("method") or certin.UNKNOWN})
    props.append({"name": "cypqcready:pact:evidenceCollected",
                  "value": evidence.get("collectedAt") or certin.UNKNOWN})
    props.append({"name": "cypqcready:pact:evidenceFingerprint",
                  "value": evidence.get("fingerprint") or certin.UNKNOWN})
    comp = {
        "type": "application",
        "bom-ref": "cqr:target",
        "name": target_name,
        "properties": props,
    }
    if org.get("componentVersion"):
        comp["version"] = org["componentVersion"]
    if supplier.get("name"):
        comp["supplier"] = {"name": supplier["name"]}
    ns = org.get("namespace") or supplier.get("name")
    if ns:
        # PURL name segment: the target basename (CERT-In Table 3 names are
        # single path segments; scan targets may be filesystem paths).
        comp["purl"] = certin.certin_purl(
            ns, target_name.rsplit("/", 1)[-1], org.get("componentVersion"))
    if org.get("license"):
        comp["licenses"] = [{"expression": org["license"]}]
    return comp


def emit(inventory: dict, spec_version: str = "1.7") -> dict:
    content = "".join(
        f"{f['ruleId']}|{f['file']}|{f['line']}|{f['match']}"
        for f in inventory["findings"]
    )
    serial = uuid_from_hash(fnv1a32(content))
    components = build_components(inventory, spec_version)
    refs = [c["bom-ref"] for c in components]
    org = inventory["meta"].get("org") or {}
    bom = inventory["meta"].get("bom") or {}
    vulns, _ = _vuln_entries(inventory)
    metadata: dict = {
        "timestamp": inventory["generated"],
        "tools": {
            "components": [{
                "type": "application",
                "name": TOOL_NAME,
                "version": __version__,
                "description": "Post-quantum readiness scanner (CBOM emitter)",
            }],
        },
        "component": _target_component(inventory),
    }
    supplier = org.get("supplier") or {}
    if supplier.get("name"):
        metadata["supplier"] = {"name": supplier["name"]}
    bclass = bom.get("class", "analyzed")
    phase = certin.CDX_LIFECYCLE_BY_CLASS.get(bclass, "post-build")
    metadata["lifecycles"] = [{"phase": phase}]
    doc = {
        "$schema": f"https://cyclonedx.org/schema/bom-{spec_version}.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": spec_version,
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": metadata,
        "components": components,
        "dependencies": [{"ref": "cqr:target", "dependsOn": refs}],
    }
    if vulns:
        doc["vulnerabilities"] = vulns
    return doc
