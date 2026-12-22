"""QBOM emitter — CERT-In §8.3 Table 8 (quantum system profile).

A QBOM documents a quantum device/system: its identity, vendor, license,
communication protocol, hardware, software dependencies, environmental
impact, the cryptographic assets it employs (Table 9, auto-filled by the
scanner), mapped vulnerabilities, and attestations.

CyPQCReady can discover the cryptographic assets and vulnerabilities; the
system-level facts are operator-provided via `--qbom-meta qbom.json`
(JSON, not TOML — keeps the stdlib-only contract for Python 3.10, same
decision as cypqcready.json). Elements the operator does not provide are
emitted as explicit `unknown` values, never silently omitted.

Output shape: a CycloneDX document whose metadata.component is the
quantum system (type `device`) carrying cypqcready:qbom:* properties,
plus the full CBOM crypto-asset component list (Table 9) and the mapped
vulnerabilities — one machine-readable document covering Table 8 + 9.
"""

from __future__ import annotations

from . import TOOL_NAME, __version__
from . import certin
from .config import ConfigError
from .emit_cdx import _vuln_entries, build_components

QBOM_ELEMENTS = (
    "modelName", "version", "vendorOrigin", "licenseInformation",
    "communicationProtocol", "hardware", "softwareDependencies",
    "environmentalImpact",
)


def load_qbom_meta(path: str | None) -> dict:
    """Load and validate qbom-meta JSON. Missing path -> empty meta (all
    elements become explicit unknowns). Unknown keys are rejected."""
    if path is None:
        return {}
    import json
    from pathlib import Path
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        raise ConfigError(f"{path}: invalid JSON: {e}") from e
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: must contain a JSON object")
    allowed = set(QBOM_ELEMENTS)
    unknown = set(data) - allowed
    if unknown:
        raise ConfigError(
            f"{path}: unknown qbom-meta keys {sorted(unknown)} "
            f"(allowed: {sorted(allowed)})")
    out: dict = {}
    for key in QBOM_ELEMENTS:
        value = data.get(key)
        if value is not None and not isinstance(value, str):
            raise ConfigError(f"{path}: {key} must be a string")
        if value:
            out[key] = value.strip()
    return out


def build_qbom(inventory: dict, meta: dict,
               spec_version: str = "1.7") -> dict:
    """CBOM document whose subject is the quantum system (Table 8) with
    the scanner-discovered crypto assets (Table 9) as components."""
    org = (inventory.get("meta") or {}).get("org") or {}
    supplier = org.get("supplier") or {}
    vendor = meta.get("vendorOrigin") or supplier.get("name") or ""

    def prop(key: str) -> dict:
        return {"name": f"cypqcready:qbom:{key}",
                "value": meta.get(key) or certin.UNKNOWN}

    vulns = sorted({v for a in inventory["assets"]
                    for v in a.get("vulnerabilityIds") or []})
    properties = [prop(k) for k in QBOM_ELEMENTS] + [
        {"name": "cypqcready:qbom:vulnerabilities",
         "value": ", ".join(vulns) if vulns
         else "none-mapped-by-vulndb (see data/vulndb.json policy)"},
        {"name": "cypqcready:qbom:attestations",
         "value": "unsigned (run `cypqcready sign` to attach a SHA-256 "
                  "digest manifest and optional detached signature)"},
        {"name": "cypqcready:qbom:profile", "value": "cert-in-2.0"},
    ]

    system = {
        "type": "device",
        "bom-ref": "cqr:qbom:system",
        "name": meta.get("modelName") or certin.UNKNOWN,
        "properties": properties,
    }
    if meta.get("version"):
        system["version"] = meta["version"]
    if vendor:
        system["supplier"] = {"name": vendor}

    components = build_components(inventory, spec_version)
    refs = [c["bom-ref"] for c in components]
    doc = {
        "$schema": f"https://cyclonedx.org/schema/bom-{spec_version}.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": spec_version,
        "serialNumber": "urn:uuid:" + certin_uuid(
            inventory, "|qbom"),
        "version": 1,
        "metadata": {
            "timestamp": inventory["generated"],
            "tools": {"components": [{
                "type": "application",
                "name": TOOL_NAME,
                "version": __version__,
                "description": "Post-quantum readiness scanner (QBOM emitter)",
            }]},
            "component": system,
        },
        "components": components,
        "dependencies": [{"ref": "cqr:qbom:system", "dependsOn": refs}],
    }
    vulns, _ = _vuln_entries(inventory)
    if vulns:
        doc["vulnerabilities"] = vulns
    return doc


def certin_uuid(inventory: dict, suffix: str) -> str:
    """Deterministic serial from the finding set + a profile suffix."""
    from .util import fnv1a32, uuid_from_hash
    content = "".join(
        f"{f['ruleId']}|{f['file']}|{f['line']}|{f['match']}"
        for f in inventory["findings"]) + suffix
    return uuid_from_hash(fnv1a32(content))


def emit(inventory: dict, qbom_meta: dict | None = None,
         spec_version: str = "1.7") -> dict:
    return build_qbom(inventory, qbom_meta or {}, spec_version)
