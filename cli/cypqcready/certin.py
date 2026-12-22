"""CERT-In v2.0 mapping tables and helpers shared by the emitters.

Source of truth: CERT-In "Technical Guidelines on | SBOM | QBOM & CBOM |
AIBOM | HBOM |" Version 2.0 (09.07.2025) — Tables 3/5/9 and §4.2. Clause
references used by the validator and the report live in
data/certin-map.json (synced to cli/cypqcready/data/ and console bundles
by scripts/sync_data.py).

This module is the canonical implementation; console/js/core.js mirrors it
function-for-function (parity-tested byte-for-byte).
"""

from __future__ import annotations

import re
from urllib.parse import quote

TOOL_NS = "cypqcready"

# CERT-In Table 9 "Classical security level" is emitted natively; these
# tables cover the mandated fields that have no CycloneDX-native home.

# IR 8547 / NIST status -> mandated End-of-Life date (§4.2.11). "overdue"
# and "immediate" are deliberate non-date labels for already-expired
# statuses; "unknown" where no deadline is defined.
EOL_BY_STATUS = {
    "approved": "unknown",
    "approved-note": "unknown",
    "deprecated-2030": "2035-12-31",
    "disallowed-2030": "2030-12-31",
    "deprecated": "overdue",
    "disallowed": "overdue",
    "broken": "immediate",
    "pending": "unknown",
    "not-nist": "unknown",
}

# Finding/asset severity -> Table 5 §4.2.12 Criticality bands.
CRITICALITY_BY_SEVERITY = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "info": "low",
}

# Registry primitive -> Table 9 "Crypto Functions" (per-asset type:
# Algorithms). Order is fixed so both engines emit identical lists.
CRYPTO_FUNCTIONS_BY_PRIMITIVE = {
    "hash": ["digest"],
    "mac": ["mac"],
    "block-cipher": ["encryption", "decryption"],
    "stream-cipher": ["encryption", "decryption"],
    "ae": ["encryption", "decryption", "authentication-tag-generation"],
    "signature": ["signing", "verification"],
    "pke": ["encryption", "decryption"],
    "kem": ["key-encapsulation", "key-decapsulation"],
    "key-agree": ["key-agreement"],
    "kdf": ["key-derivation"],
    "drbg": ["random-generation"],
    "combiner": ["combining"],
}

# Table 9 "Mode" — only meaningful where the parameter set encodes one.
# Keys are normalized cipher-suite style tokens; see registry modes below.
MODE_BY_TOKEN = {
    "GCM": "gcm",
    "CBC": "cbc",
    "CCM": "ccm",
    "CCM8": "ccm",
    "ECB": "ecb",
    "CTR": "ctr",
    "CFB": "cfb",
    "OFB": "ofb",
    "POLY1305": "aead",
}

# Table 5 §4.2.9 Patch status, derived from the registry replacement.
PATCH_STATUS_WITH_REPLACEMENT = "update-available"
PATCH_STATUS_OK = "none-known"

# CycloneDX lifecycle phase for each CERT-In §3.2 SBOM classification.
# (runtime has no dedicated CycloneDX phase; operations is the closest —
# documented in docs/cert-in-compliance-plan.md.)
CDX_LIFECYCLE_BY_CLASS = {
    "design": "design",
    "source": "pre-build",
    "build": "build",
    "analyzed": "post-build",
    "deployed": "operations",
    "runtime": "operations",
}

# SPDX 3.0 software_sbomType accepts the CERT-In classes verbatim.
SPDX_BOM_TYPES = ("design", "source", "build", "analyzed", "deployed",
                  "runtime")

BOM_LEVELS = ("top-level", "n-level", "delivery", "transitive", "complete")

# ------------------------------------------------------------- VEX (§6)
# CERT-In 7.1.6/8.4.1.6 statuses; the guideline's four VEX states are
# first-class while CycloneDX analysis.state uses its own enum, so both
# vocabularies travel: cypqcready:vex:status carries the quadruple,
# analysis.state carries the CycloneDX counterpart (official mapping:
# affected→exploitable, fixed→resolved, under investigation→in_triage).
VEX_STATUS_BY_CLASS = {
    "quantum-vulnerable": "affected",
    "classical-broken": "affected",
    "grover-weakened": "affected",
    "acceptable": "not_affected",
    "quantum-ready": "not_affected",
    "hybrid": "not_affected",
    "material": "under_investigation",
}
CDX_ANALYSIS_STATE = {
    "affected": "exploitable",
    "fixed": "resolved",
    "not_affected": "not_affected",
    "under_investigation": "in_triage",
}


def vex_status(asset: dict, asset_ids: set) -> str:
    """CERT-In VEX status for one asset. Material assets refine on their
    parsed public-key algorithm (RSA/EC → affected); the TLS protocol
    asset is affected whenever it exists (classical key establishment is
    configured). Deliberately NO affected→fixed upgrade: a replacement
    primitive present elsewhere in the corpus does not remediate the
    live usage of the vulnerable asset, and CycloneDX `resolved` would
    misstate it to VEX consumers (the recommendation field names the
    replacement instead)."""
    aid = asset.get("id", "")
    if aid == "@tls-config":
        # Classical key establishment is still configured (the protocol
        # asset exists because TLS config findings fired).
        return "affected"
    classification = asset.get("classification", "material")
    status = VEX_STATUS_BY_CLASS.get(classification, "under_investigation")
    if status == "under_investigation" and aid in ("@certificate",
                                                   "@private-key"):
        parsed = asset.get("cert") or asset.get("key") or {}
        alg = (parsed.get("algorithm") or "")
        if alg.startswith(("rsa", "ecdsa", "id-ec", "P-")) \
                or (aid == "@private-key" and alg):
            status = "affected"
    return status

# Unknown-marker mandated fields (§4.2): emitted explicitly rather than
# omitted, so the checklist in the validator/report is auditable.
UNKNOWN = "unknown"

# Mode extraction from a registry algorithm id such as "AES-128-GCM".
_MODE_IN_ID = re.compile(r"-(GCM|CBC|CCM8|CCM|ECB|CTR|CFB|OFB|POLY1305)$")


def mode_for_id(algorithm_id: str, mode: str | None = None) -> str | None:
    """Registry mode field wins; else derive from an id-embedded mode token."""
    if mode:
        return mode
    m = _MODE_IN_ID.search(algorithm_id or "")
    if not m:
        return None
    return MODE_BY_TOKEN.get(m.group(1))


def crypto_functions(primitive: str | None) -> list[str]:
    """Table 9 Crypto Functions for an algorithm primitive (never empty)."""
    return list(CRYPTO_FUNCTIONS_BY_PRIMITIVE.get(primitive or "", [])
                ) or ["unknown"]


def eol_date(status: str | None) -> str:
    return EOL_BY_STATUS.get(status or "", UNKNOWN)


def criticality(severity: str | None) -> str:
    return CRITICALITY_BY_SEVERITY.get(severity or "info", "low")


def patch_status(replacement: str | None) -> str:
    return (PATCH_STATUS_WITH_REPLACEMENT if replacement
            else PATCH_STATUS_OK)


def usage_restriction(status: str | None) -> str:
    """§4.2.13 usage restrictions implied by the transition status."""
    return {
        "deprecated-2030": "deprecated after 2030; disallowed after 2035 (IR 8547)",
        "disallowed-2030": "disallowed after 2030 (IR 8547)",
        "deprecated": "deprecated by NIST - do not use in new designs",
        "disallowed": "disallowed by NIST",
        "broken": "classically broken - remove immediately",
    }.get(status or "", UNKNOWN)


def _enc(text: str) -> str:
    """Percent-encode exactly like JavaScript's encodeURIComponent.

    encodeURIComponent leaves A-Za-z0-9 and - _ . ! ~ * ' ( ) untouched;
    Python's quote() needs the same safe set so the JS mirror produces
    identical strings. Verified against the CERT-In Table 3 example, which
    preserves case and dots (pkg:supplier/ApacheSoftwareFoundation/
    ApacheTomcat@9.0.71?arch=x86_64&os=linux).
    """
    return quote(str(text), safe="-._~!'()*")


def certin_purl(namespace: str, name: str, version: str | None = None,
                qualifiers: dict[str, str] | None = None) -> str:
    """CERT-In §3.3.2.2 unique identifier:
    pkg:supplier/<Namespace>/<Name>@<version>?k=v&k=v

    The supplier PURL type and the space-free CamelCase naming follow the
    guideline's own Table 3 example (pkg:supplier/ApacheSoftwareFoundation/
    ApacheTomcat@9.0.71?arch=x86_64&os=linux): whitespace inside namespace
    and name is removed, remaining disallowed characters are
    percent-encoded (encodeURIComponent-compatible so the JS mirror
    matches); qualifiers are sorted for determinism; empty values drop out.
    """
    ns = re.sub(r"\s+", "", (namespace or UNKNOWN).strip())
    pkg = re.sub(r"\s+", "", (name or UNKNOWN).strip())
    purl = f"pkg:supplier/{_enc(ns)}/{_enc(pkg)}"
    if version:
        purl += f"@{_enc(version)}"
    qual = {k: v for k, v in sorted((qualifiers or {}).items()) if v}
    if qual:
        purl += "?" + "&".join(f"{_enc(k)}={_enc(str(v))}"
                               for k, v in qual.items())
    return purl


def split_id_version(algorithm_id: str) -> tuple[str, str | None]:
    """'RSA-1024' -> ('RSA', '1024'); 'ML-KEM-768' -> ('ML-KEM', '768');
    ids without a trailing number keep the full id and no version."""
    parts = (algorithm_id or "").rsplit("-", 1)
    if len(parts) == 2 and parts[1].isdigit():
        return parts[0], parts[1]
    return algorithm_id, None


def certin_properties(asset: dict, org: dict | None) -> list[dict]:
    """Table 5 §4.2 data-field properties for one inventory asset.

    Fields that static analysis cannot know are emitted as explicit
    'unknown' values — CERT-In §7.1.4 requires the fields to be present,
    and honest unknowns are auditable where silent omission is not.
    """
    entry = asset.get("algorithm") or {}
    org = org or {}
    supplier = org.get("supplier") or {}
    author = org.get("author") or {}
    severity = asset.get("severity")
    status = entry.get("status")
    vulns = sorted(set(asset.get("vulnerabilityIds") or []))

    props = [
        {"name": f"{TOOL_NS}:certin:supplier",
         "value": supplier.get("name") or UNKNOWN},
        {"name": f"{TOOL_NS}:certin:license", "value": UNKNOWN},
        {"name": f"{TOOL_NS}:certin:origin", "value": UNKNOWN},
        {"name": f"{TOOL_NS}:certin:dependencies", "value": UNKNOWN},
        {"name": f"{TOOL_NS}:certin:vulnerabilities",
         "value": ", ".join(vulns) if vulns
         else "none-mapped-by-vulndb (see data/vulndb.json policy)"},
        {"name": f"{TOOL_NS}:certin:patchStatus",
         "value": patch_status(entry.get("replacement"))},
        {"name": f"{TOOL_NS}:certin:releaseDate", "value": UNKNOWN},
        {"name": f"{TOOL_NS}:certin:eolDate", "value": eol_date(status)},
        {"name": f"{TOOL_NS}:certin:criticality",
         "value": criticality(severity)},
        {"name": f"{TOOL_NS}:certin:usageRestrictions",
         "value": usage_restriction(status)},
        {"name": f"{TOOL_NS}:certin:checksums", "value": UNKNOWN},
        {"name": f"{TOOL_NS}:certin:comments", "value": UNKNOWN},
        {"name": f"{TOOL_NS}:certin:authorOfData",
         "value": author.get("name") or UNKNOWN},
        {"name": f"{TOOL_NS}:certin:executable", "value": UNKNOWN},
        {"name": f"{TOOL_NS}:certin:archive", "value": UNKNOWN},
        {"name": f"{TOOL_NS}:certin:structured", "value": UNKNOWN},
    ]

    roles = sorted(set(asset.get("roles") or []))
    if roles:
        props.append({"name": f"{TOOL_NS}:certin:role",
                      "value": ",".join(roles)})

    # Table 9 — unique identifier (§3.3.2.2 syntax). Only emitted when the
    # organization namespace is known; validate --profile cert-in flags
    # documents that omit it.
    ns = org.get("namespace") or supplier.get("name")
    if ns:
        name_for_purl, version = split_id_version(asset["id"])
        props.append({"name": f"{TOOL_NS}:certin:uniqueIdentifier",
                      "value": certin_purl(
                          ns, name_for_purl, version,
                          qualifiers={
                              "classification": asset.get("classification"),
                              "oid": entry.get("oid"),
                          })})
    return props
