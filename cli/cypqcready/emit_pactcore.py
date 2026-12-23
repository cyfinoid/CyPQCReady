"""PACT Core v1.0 export (docs/pact-plan.md Phase F, optional capstone).

Emits a `urn:pact:core:1.0`-shaped dataset from the inventory: the
programme context (when a programme file is loaded), synthesized parties,
estates/outcomes/uses/dependencies, every discovered crypto asset as a
component with one recorded state, and every finding as an occurrence
with a `present` assertion backed by the scan evidence record. Accepted
exceptions are summarised in the dataset description rather than exported
as issues (the PACT Core issue model requires accept-decision and
criterion links; this tool deliberately does not model decisions — see
docs/pact-companion.md).

Mapping decisions (kept honest, deterministic, and mirrored byte-for-byte
in console/js/core.js):

- Owners in the programme file are free-text strings; the export
  synthesizes one party per distinct string (roles reflect where the
  string appears). The programme's owner_ref falls back to the first
  estate's owner, then to the scanner party.
- Occurrence attribution is always `proposed`: static analysis claims
  presence in code/configuration, never confirmed runtime behaviour.
- Required-but-unknown strings are emitted as "Not recorded" (PACT
  philosophy: omitted facts mean unknown, never absent, safe or passed).
- Exceptions are NOT exported as issues: the PACT Core issue model
  requires accept-decision and criterion links for `kind: "exception"`
  (schema allOf + semantic rule R10), and this tool deliberately does
  not model decisions. Dependency update logs are likewise not exported
  (PACT Core items are readiness records with their own ids/evidence).
  Both stay authoritative in CyPQCReady's own outputs and are described
  in the dataset description.
- IDs are slugified (util.slugify) into the dataset-wide namespace with
  deterministic collision suffixes.

The dataset structure follows the PACT Core Data Model v1.0 published
inside the HKMA/HKUST machine-readable companion (see NOTICE.md —
referenced, not redistributed; test-time schema validation is skipped
unless the local reference copy and the jsonschema test dependency are
both available).
"""

from __future__ import annotations

from . import TOOL_NAME, __version__
from .util import slugify

PACT_CORE_SCHEMA = "urn:pact:core:1.0"
PACT_CORE_VERSION = "1.0"

TOOL_PARTY_ID = "party-cypqcready"
EVIDENCE_ID = "evidence-scan"
PROGRAMME_ID = "programme"

NOT_RECORDED = "Not recorded"


def _party_id(owner: str, used: set[str], suffixes: dict[str, int]) -> str:
    slug = slugify("party-" + (owner or "unknown"))
    if slug not in used:
        used.add(slug)
        suffixes[owner] = 1
        return slug
    suffixes[owner] = suffixes.get(owner, 1) + 1
    slug = f"{slug}-{suffixes[owner]}"
    used.add(slug)
    return slug


def _crypto_for(asset: dict) -> dict:
    """PACT Core crypto object per asset (mirror of CycloneDX assetType
    mapping in emit_cdx; the sub-objects carry what we know)."""
    aid = asset["id"]
    if aid == "@tls-config":
        proto = asset.get("protocol") or {}
        versions = ", ".join(proto.get("versions") or [])
        out: dict = {"asset_type": "protocol"}
        if versions:
            out["protocol"] = {"version": versions}
        return out
    if aid == "@certificate":
        cert = asset.get("cert") or {}
        cert_out = {}
        for src, dst in (("subject", "subject"), ("issuer", "issuer"),
                         ("notValidBefore", "not_before"),
                         ("notValidAfter", "not_after")):
            if cert.get(src):
                cert_out[dst] = cert[src]
        return {"asset_type": "certificate", "certificate": cert_out}
    if aid in ("@private-key", "@keystore", "@material"):
        mt = {"@private-key": "private-key", "@keystore": "keystore"}.get(
            aid, "other")
        return {"asset_type": "related_crypto_material",
                "related_crypto_material": {"material_type": mt}}
    entry = asset.get("algorithm") or {}
    alg: dict = {}
    if entry.get("primitive"):
        alg["primitive"] = entry["primitive"]
    if not aid.startswith("@"):
        alg["parameter_set"] = aid
    if entry.get("oid"):
        alg["oid"] = entry["oid"]
    return {"asset_type": "algorithm", "algorithm": alg}


def emit(inventory: dict) -> dict:
    """Pure function of the inventory (mirrored in console/js/core.js)."""
    meta = inventory.get("meta") or {}
    org = meta.get("org") or {}
    target = meta.get("target") or "scan-target"
    now = inventory.get("generated")
    pact = inventory.get("pact") or {}
    programme = pact.get("programme") or {}
    evidence = inventory.get("evidence") or {}
    findings = inventory.get("findings") or []
    assets = inventory.get("assets") or []

    estates_in = pact.get("estates") or []
    outcomes_in = pact.get("outcomes") or []
    uses_in = pact.get("uses") or []
    deps_in = pact.get("dependencies") or []
    exceptions = pact.get("exceptions") or {"active": [], "expired": [],
                                            "undated": []}

    # ---- parties: the scanner first, then one per distinct owner string
    parties: list[dict] = [{
        "id": TOOL_PARTY_ID,
        "title": f"{TOOL_NAME} (automated scanner)",
        "kind": "organisation",
        "roles": ["Evidence collection (static analysis)"],
    }]
    used_ids: set[str] = {TOOL_PARTY_ID}
    suffixes: dict[str, int] = {}
    party_by_owner: dict[str, str] = {}

    def owner_party(owner: object, role: str) -> str:
        if not isinstance(owner, str) or not owner.strip():
            return TOOL_PARTY_ID
        if owner not in party_by_owner:
            pid = _party_id(owner, used_ids, suffixes)
            party_by_owner[owner] = pid
            parties.append({
                "id": pid,
                "title": owner,
                "kind": "team",
                "roles": [role],
            })
        else:
            for party in parties:
                if party["id"] == party_by_owner[owner] and \
                        role not in party["roles"]:
                    party["roles"].append(role)
        return party_by_owner[owner]

    estate_parties = [owner_party(est.get("owner"),
                                  "Cryptographic estate owner")
                      for est in estates_in]
    for out in outcomes_in:
        owner_party(out.get("owner"), "Protected outcome owner")
    for dep in deps_in:
        owner_party(dep.get("internalOwner"), "Internal dependency owner")
        owner_party(dep.get("controller"), "External dependency controller")

    programme_owner = estate_parties[0] if estate_parties else TOOL_PARTY_ID

    # ---- programme record
    undated_count = len(exceptions.get("undated") or [])
    active_count = len(exceptions.get("active") or [])
    expired_count = len(exceptions.get("expired") or [])
    method_disp = evidence.get("method") or "static analysis"
    description = (
        f"Cryptographic inventory and programme context exported from a "
        f"{TOOL_NAME} scan of {target} ({method_disp}). "
        f"{len(findings)} finding(s) across {len(assets)} crypto asset(s). "
        + (f"{active_count + expired_count + undated_count} accepted "
           f"exception(s) ({active_count} active / {expired_count} expired "
           f"/ {undated_count} undated) are recorded in the programme file "
           f"and the {TOOL_NAME} outputs; they are not exported as PACT "
           f"Core issues because that model requires accept-decision and "
           f"criterion links. " if active_count + expired_count
           + undated_count else "")
        + "Decisions, approvals and governance remain with the "
          "organisation; this export carries scanner evidence only.")
    programme_rec = {
        "id": PROGRAMME_ID,
        "title": programme.get("title")
        or f"{TOOL_NAME} scan programme for {target}",
        "institution": (org.get("supplier") or {}).get("name")
        or NOT_RECORDED,
        "owner_ref": programme_owner,
        "scope": f"Scanned target {target}: "
                 f"{(evidence.get('coverage') or {}).get('filesScanned', 0)} "
                 f"file(s) scanned, "
                 f"{(evidence.get('coverage') or {}).get('filesSkipped', 0)} "
                 "skipped.",
        "exclusions": list((evidence.get("coverage") or {})
                           .get("skippedExtensions") or {}),
        "governance": ("Decisions and approvals remain with the "
                       "organisation's own governance records; this export "
                       "carries scanner evidence only."),
        "review": ("Re-scan and compare with `cypqcready review` at least "
                   "quarterly, and after material changes."),
        "requirements": [],
    }

    # ---- estates / outcomes / uses / dependencies
    estates_out = []
    for est, owner_pid in zip(estates_in, estate_parties):
        estates_out.append({
            "id": est.get("id"),
            "title": est.get("title") or est.get("id"),
            "owner_ref": owner_pid,
            "scope": est.get("scope") or est.get("title") or NOT_RECORDED,
            "exclusions": list(est.get("exclusions") or []),
        })

    outcomes_out = []
    for out in outcomes_in:
        outcomes_out.append({
            "id": out.get("id"),
            "title": out.get("title") or out.get("id"),
            "owner_ref": owner_party(out.get("owner"),
                                     "Protected outcome owner"),
            "protection": out.get("protection") or NOT_RECORDED,
            "consequences": out.get("consequences") or NOT_RECORDED,
            "protection_period": out.get("protectionPeriod")
            or NOT_RECORDED,
        })

    uses_out = []
    for use in uses_in:
        uses_out.append({
            "id": use.get("id"),
            "title": use.get("title") or use.get("id"),
            "estate_ref": use.get("estateRef"),
            "outcome_refs": list(use.get("outcomeRefs") or []),
            "purpose": use.get("purpose") or use.get("title")
            or NOT_RECORDED,
            "scope": "Match rules are applied at scan time; see the "
                     "inventory's pact block for per-use counts.",
        })

    deps_out = []
    for dep in deps_in:
        dep_rec = {
            "id": dep.get("id"),
            "title": dep.get("title") or dep.get("id"),
            "use_refs": list(dep.get("useRefs") or []),
            "controller_ref": owner_party(dep.get("controller"),
                                          "External dependency controller"),
            "internal_owner_ref": owner_party(dep.get("internalOwner"),
                                              "Internal dependency owner"),
            "required_capability": dep.get("requiredCapability")
            or NOT_RECORDED,
            "constraints": list(dep.get("constraints") or []),
            # updates are not exported: PACT Core items are `readiness`
            # records requiring their own ids/evidence links, which our
            # programme format's free-form update log does not carry.
            # The update history stays authoritative in the programme
            # file and the inventory's pact block.
        }
        # Date fields are strings-or-absent in the PACT Core model; an
        # absent commitment stays absent (never null, never invented).
        for src, dst in (("requiredBy", "required_by"),
                         ("supplierForecastBy", "supplier_forecast_by"),
                         ("supplierCommittedBy", "supplier_committed_by")):
            if dep.get(src):
                dep_rec[dst] = dep[src]
        deps_out.append(dep_rec)

    # ---- components (one per crypto asset) + one recorded state each
    components_out: list[dict] = []
    state_by_asset: dict[str, str] = {}
    for asset in assets:
        cid = "component-" + slugify(asset["id"])
        state_id = "state-" + slugify(asset["id"])
        state_by_asset[asset["id"]] = state_id
        components_out.append({
            "id": cid,
            "title": asset.get("name") or asset["id"],
            "kind": "cryptographic_asset",
            "crypto": _crypto_for(asset),
            "external_ids": [{"system": TOOL_NAME, "value": asset["id"]}],
            "states": [{
                "id": state_id,
                "title": f"{asset.get('name') or asset['id']} — as scanned",
                "instance": "as-scanned",
                "recorded_at": now,
                "context": {
                    "environment": "static analysis scan",
                    "path": "primary",
                    "boundary": ("source and configuration files of the "
                                 "scan target"),
                },
                "configuration": f"as recorded by the scan at {now}",
            }],
        })

    # ---- occurrences (one per finding) with a present assertion
    fid_to_asset: dict[str, str] = {}
    for asset in assets:
        for fid in asset.get("findingIds") or []:
            fid_to_asset[fid] = asset["id"]
    occurrences_out: list[dict] = []
    for f in findings:
        asset_id = fid_to_asset.get(f["id"])
        if asset_id is None:
            continue  # never fabricate an asset link
        oid = "occ-" + slugify(f["id"])
        occurrences_out.append({
            "id": oid,
            "title": f"{f.get('label') or f.get('ruleId')} in "
                     f"{f.get('file')}:{f.get('line')}",
            "asset_ref": "component-" + slugify(asset_id),
            "host_state_ref": state_by_asset[asset_id],
            "role": f.get("role") or "use",
            "location": f"{f.get('file')}:{f.get('line')}",
            "attribution": "proposed",
            "assertions": [{
                "id": "assert-" + slugify(f["id"]),
                "kind": "present",
                "result": "positive",
                "evidence_refs": [EVIDENCE_ID],
                "rationale": f"Matched by rule {f.get('ruleId')} at "
                             f"{f.get('file')}:{f.get('line')}.",
            }],
        })

    # ---- evidence: the scan record itself
    cov = evidence.get("coverage") or {}
    skipped = cov.get("skippedExtensions") or {}
    ext_disp = ", ".join(f"{k} ({v})" for k, v in skipped.items()) or "none"
    evidence_rec = {
        "id": EVIDENCE_ID,
        "title": f"{TOOL_NAME} scan evidence for {target}",
        "source": {
            "name": f"{TOOL_NAME} scan",
            "owner_ref": TOOL_PARTY_ID,
            "document_id": f"{TOOL_NAME}-inventory",
            "version": __version__,
            "format": "cypqcready inventory JSON",
            "refresh": ("Regenerate on every scan; compare with "
                        "`cypqcready review`."),
            "confidence_basis": ("Static analysis of the scanned files at "
                                 "collection time; standing limitations "
                                 "are listed on this record."),
        },
        "collected_at": evidence.get("collectedAt") or now,
        "period_start": evidence.get("collectedAt") or now,
        "period_end": evidence.get("collectedAt") or now,
        "method": evidence.get("method") or NOT_RECORDED,
        "subject_refs": [c["id"] for c in components_out],
        "coverage": (f"{cov.get('filesScanned', 0)} file(s) scanned, "
                     f"{cov.get('filesSkipped', 0)} skipped "
                     f"({cov.get('binaryFiles', 0)} binary); skipped "
                     f"extensions: {ext_disp}"),
        "limitations": list(evidence.get("limitations") or []),
        # The evidence content is the inventory itself (see source); the
        # fingerprint identifies it deterministically. The PACT Core
        # evidence model requires content or uri; `digest` would have to
        # be sha256-prefixed, which our fnv1a32 fingerprint is not — so
        # only content is emitted.
        "content": evidence.get("fingerprint") or NOT_RECORDED,
    }

    # ---- issues: NOT exported. The PACT Core issue model requires
    # accept-decision and criterion links for kind "exception" (schema
    # allOf + semantic rule R10); this tool deliberately does not model
    # decisions or criteria. The register stays in the programme file,
    # the inventory's pact block, the report and the CBOM annotations,
    # and is summarised in the dataset description above.

    return {
        "$schema": PACT_CORE_SCHEMA,
        "schema_version": PACT_CORE_VERSION,
        "dataset_id": programme.get("datasetId")
        or "cypqcready-" + slugify(target),
        "exported_at": now,
        "provenance": programme.get("provenance") or "operational",
        "description": description,
        "programme": programme_rec,
        "parties": parties,
        "estates": estates_out,
        "outcomes": outcomes_out,
        "uses": uses_out,
        "dependencies": deps_out,
        "components": components_out,
        "occurrences": occurrences_out,
        "evidence": [evidence_rec],
        # issues deliberately not exported — see the comment above.
    }
