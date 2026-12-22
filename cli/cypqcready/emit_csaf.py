"""CSAF 2.0 advisory emitter — CERT-In 7.1.6 / 8.4.1.5 / 10.4.1.5 (best-effort).

A minimal, schema-valid CSAF 2.0 security advisory derived from the same
data as the VEX emitter: one vulnerability entry per inventoried crypto
asset (product_status bucket = the CERT-In VEX status) plus the curated
vulndb CVEs. Full CSAF tooling (product trees with branch logic,
CVSS scoring, distributor metadata) is deliberately out of scope — this
is the machine-readable advisory companion to the VEX document.

Verified structures against the official CSAF 2.0 JSON schema
(https://docs.oasis-open.org/csaf/csaf/v2.0/csaf_json_schema.json):
- document: category, csaf_version, publisher{name,namespace,
  issuing_authority}, title, tracking{id,status,version,dates,
  revision_history,generator}. (product_tree/vulnerabilities are
  required for csaf_security_advisory per CSAF *spec* prose, not a
  schema if/then — the base schema only mandates `document`; we always
  emit both anyway.)
- product_tree.full_product_names[{product_id, name}] — canonical
  CSAFPID-#### ids (no assumptions about id character patterns); the
  scanned target is CSAFPID-0001 so even empty scans satisfy the
  schema's minItems.
- vulnerabilities[].product_status buckets (known_affected /
  known_not_affected / under_investigation), remediations
  (category=mitigation), references, cve. Prose goes through
  notes[{category: "description"}] — CSAF has no `description` field
  on vulnerabilities.
"""

from __future__ import annotations

import re

from . import TOOL_NAME, __version__
from . import certin
from .util import fnv1a32, truncate

CSAF_SCHEMA = "https://docs.oasis-open.org/csaf/csaf/v2.0/csaf_json_schema.json"
IR8547_REF = {
    "category": "external",
    "summary": "NIST IR 8547 transition to post-quantum cryptography standards",
    "url": "https://doi.org/10.6028/NIST.IR.8547",
}

# CERT-In VEX status -> CSAF product_status bucket.
_PRODUCT_STATUS_BUCKET = {
    "affected": "known_affected",
    "not_affected": "known_not_affected",
    "under_investigation": "under_investigation",
}


def build_csaf(inventory: dict, spec_version: str = "1.7") -> dict:
    _ = spec_version  # CSAF is version-independent of the CycloneDX spec
    meta = inventory.get("meta") or {}
    org = meta.get("org") or {}
    supplier = org.get("supplier") or {}
    target = meta.get("target") or "scan-target"
    generated = inventory["generated"]
    year = generated[:4] or "1970"

    namespace_seed = (org.get("namespace") or supplier.get("name")
                      or target)
    # ASCII-only slug — must match the JS mirror's [^a-z0-9]+ regex
    # byte-for-byte (str.isalnum would be Unicode-aware).
    seed_slug = re.sub(r"[^a-z0-9]+", "-", namespace_seed.lower()).strip("-") \
        or "unknown"
    publisher_name = supplier.get("name") or certin.UNKNOWN

    hash8 = fnv1a32("".join(f["id"] for f in inventory["findings"]) + "|csaf")
    tracking_id = f"CQR-{hash8.upper()}"

    product_names = []
    pid_by_asset = {}
    # The scanned target is the advisory's subject product (CSAFPID-0001);
    # assets follow. This also satisfies the schema's minItems even when a
    # scan finds no crypto assets.
    product_names.append({
        "product_id": "CSAFPID-0001",
        "name": f"{target} (scanned target)",
    })
    for index, asset in enumerate(inventory["assets"], start=2):
        pid = f"CSAFPID-{index:04d}"
        pid_by_asset[asset["id"]] = pid
        product_names.append({
            "product_id": pid,
            "name": f"{asset['name']} ({asset['id'].lstrip('@')})",
        })

    statements = []
    if not inventory["assets"]:
        # No inventoried crypto assets: the honest statement is that the
        # exposure assessment is incomplete, not that the target is safe.
        statements.append({
            "ids": [{"system_name": "cypqcready",
                     "text": "no-crypto-assets-inventoried"}],
            "title": "No cryptographic assets inventoried",
            "notes": [{
                "category": "description",
                "text": "Static analysis found no inventoriable "
                        "cryptographic assets; the exposure assessment "
                        "is incomplete and requires manual review.",
            }],
            "product_status": {"under_investigation": ["CSAFPID-0001"]},
            "references": [dict(IR8547_REF)],
        })
    for asset in inventory["assets"]:
        status = certin.vex_status(asset)
        bucket = _PRODUCT_STATUS_BUCKET[status]
        pid = pid_by_asset[asset["id"]]
        entry = asset.get("algorithm") or {}
        recommendation = entry.get("replacement") \
            or "Review this cryptographic asset for post-quantum migration."
        if asset["id"] == "@tls-config":
            recommendation = ("Migrate to TLS 1.3 with PQ key exchange "
                              "(X25519MLKEM768 hybrid); remove SSLv2/v3 "
                              "and TLS 1.0/1.1.")
        vulnerability = {
            "ids": [{"system_name": "cypqcready",
                     "text": asset["id"]}],
            "title": f"Post-quantum exposure: {asset['name']}",
            # CSAF has no `description` on vulnerabilities — prose goes
            # through notes with the description category (spec-enforced).
            "notes": [{
                "category": "description",
                "text": (
                    f"Classification {asset['classification']}. "
                    + (entry.get("transition")
                       or "Static-analysis exposure assessment.")
                ),
            }],
            "product_status": {bucket: [pid]},
            "references": [dict(IR8547_REF)],
        }
        if status == "affected":
            vulnerability["remediations"] = [{
                "category": "mitigation",
                "details": truncate(recommendation, 512),
                "product_ids": [pid],
            }]
        statements.append(vulnerability)

    # Curated CVEs from the vulndb ride along as their own advisories.
    vulndb = {e["id"]: e for e in
              (inventory.get("vulndb") or {}).get("entries", [])}
    cve_seen: dict[str, list[str]] = {}
    for asset in inventory["assets"]:
        pid = pid_by_asset[asset["id"]]
        for vid in asset.get("vulnerabilityIds") or []:
            cve_seen.setdefault(vid, []).append(pid)
    for vid, pids in cve_seen.items():
        entry = vulndb.get(vid)
        if entry is None:
            continue  # unknown id in asset data — never fabricate details
        statements.append({
            "cve": vid,
            "title": entry["condition"],
            "notes": [{
                "category": "description",
                "text": entry["note"],
            }],
            "product_status": {"known_affected": sorted(pids)},
            "references": [{
                "category": "external",
                "summary": f"NVD entry for {vid}",
                "url": entry["ref"],
            }],
        })

    return {
        "$schema": CSAF_SCHEMA,
        "document": {
            "category": "csaf_security_advisory",
            "csaf_version": "2.0",
            "lang": "en",
            "publisher": {
                "category": "other",
                "issuing_authority": (
                    f"Auto-generated by {TOOL_NAME} {__version__} from "
                    "static analysis of the scanned target; advisory "
                    "context for CERT-In 7.1.6 / 8.4.1.5."
                ),
                "name": publisher_name,
                "namespace": f"tag:{seed_slug},{year}:csaf",
            },
            "title": f"Cryptographic exposure advisory — {target}",
            "tracking": {
                "current_release_date": generated,
                "generator": {
                    "date": generated,
                    "engine": {"name": TOOL_NAME, "version": __version__},
                },
                "id": tracking_id,
                "initial_release_date": generated,
                "revision_history": [{
                    "date": generated,
                    "number": "1",
                    "summary": "Initial auto-generated advisory.",
                }],
                "status": "draft",
                "version": "1",
            },
        },
        "product_tree": {"full_product_names": product_names},
        "vulnerabilities": statements,
    }


def emit(inventory: dict, spec_version: str = "1.7") -> dict:
    return build_csaf(inventory, spec_version)
