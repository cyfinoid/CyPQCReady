"""CycloneDX VEX emitter — CERT-In §6 / 7.1.6 / 8.4.1.6.

One vulnerability statement per inventoried crypto asset expressing its
quantum/classical exposure with the CERT-In VEX status (not affected /
affected / fixed / under investigation). CycloneDX expresses the state in
its own analysis.state enum; the guideline's vocabulary travels verbatim
in a cypqcready:vex:status property (mapping table in certin.py). Mapped
CVEs from the curated vulndb ride along as plain vulnerability records.

Verified structures against bom-1.7.schema.json: vulnerabilities[].{
bom-ref, id, source{name,url}, ratings[{severity}], description,
recommendation, analysis{state, justification?, detail?}, affects[{ref}]}.
Note: CycloneDX keeps `recommendation` at the vulnerability level, NOT
inside analysis (schema-enforced additionalProperties:false).
analysis.state enum: resolved | resolved_with_pedigree | exploitable |
in_triage | false_positive | not_affected.
"""

from __future__ import annotations

from . import TOOL_NAME, __version__
from . import certin
from .emit_cdx import _vuln_entries, build_components
from .util import fnv1a32, slugify, truncate, uuid_from_hash

_VEX_SOURCE = {
    "name": "NIST IR 8547 transition status (post-quantum exposure)",
    "url": "https://doi.org/10.6028/NIST.IR.8547",
}
_VEX_RATING_BY_SEVERITY = {
    "critical": "critical", "high": "high", "medium": "medium",
    "low": "low", "info": "info",
}


def _detail(asset: dict) -> str:
    entry = asset.get("algorithm") or {}
    parts = [f"Classification: {asset['classification']}"]
    if entry.get("status"):
        parts.append(f"NIST status: {entry['status']}")
    if entry.get("transition"):
        parts.append(entry["transition"])
    return truncate("; ".join(parts), 512)


def build_vex(inventory: dict, spec_version: str = "1.7") -> dict:
    doc = {
        "$schema": f"https://cyclonedx.org/schema/bom-{spec_version}.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": spec_version,
        "serialNumber": "urn:uuid:" + uuid_from_hash(fnv1a32(
            "".join(f["id"] for f in inventory["findings"]) + "|vex")),
        "version": 1,
        "metadata": {
            "timestamp": inventory["generated"],
            "tools": {"components": [{
                "type": "application",
                "name": TOOL_NAME,
                "version": __version__,
                "description": "Post-quantum readiness scanner (VEX emitter)",
            }]},
            "component": {
                "type": "application",
                "bom-ref": "cqr:target",
                "name": (inventory["meta"].get("target") or "scan-target"),
                "properties": [
                    {"name": "cypqcready:vex:profile", "value": "cert-in-2.0"},
                ],
            },
        },
        # Components carry the statements' subjects (affects refs resolve).
        "components": build_components(inventory, spec_version),
    }

    asset_ids = {a["id"] for a in inventory["assets"]}
    statements = []
    for asset in inventory["assets"]:
        ref = "cqr:crypto:" + slugify(asset["id"])
        status = certin.vex_status(asset, asset_ids)
        entry = asset.get("algorithm") or {}
        recommendation = entry.get("replacement") \
            or "Review this cryptographic asset for post-quantum migration."
        if asset["id"] == "@tls-config":
            recommendation = ("Migrate to TLS 1.3 with PQ key exchange "
                              "(X25519MLKEM768 hybrid); remove SSLv2/v3 and "
                              "TLS 1.0/1.1.")
        statement = {
            "bom-ref": "cqr:vex:" + slugify(asset["id"]),
            # The 'vulnerability' is the algorithm's quantum/classical
            # exposure; the registry id (or pseudo-asset) identifies it.
            "id": asset["id"].lstrip("@") or "material",
            "source": dict(_VEX_SOURCE),
            "ratings": [{"severity":
                         _VEX_RATING_BY_SEVERITY.get(asset.get("severity")
                                                     or "", "unknown")}],
            "description": _detail(asset),
            # CycloneDX keeps recommendation at the vulnerability level;
            # analysis carries only state/detail (schema-enforced).
            "recommendation": truncate(recommendation, 512),
            "analysis": {
                "state": certin.CDX_ANALYSIS_STATE[status],
                "detail": truncate(
                    f"CERT-In VEX status: {status}. " + _detail(asset), 512),
            },
            "affects": [{"ref": ref}],
            "properties": [
                {"name": "cypqcready:vex:status", "value": status},
            ],
        }
        statements.append(statement)

    # Curated CVEs from the vulndb ride along without analysis statements
    # (they are advisory context; the quantum exposure above is the
    # CERT-In VEX subject).
    vulns, _ = _vuln_entries(inventory)
    doc["vulnerabilities"] = statements + vulns
    return doc


def emit(inventory: dict, spec_version: str = "1.7") -> dict:
    return build_vex(inventory, spec_version)
