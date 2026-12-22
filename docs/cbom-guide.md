# CBOM guide — CycloneDX 1.7 / 1.6 output

CyPQCReady emits **Cryptographic Bills of Materials** using CycloneDX's
native cryptography support (the `cryptographic-asset` component type and
`cryptoProperties`), validated against the official JSON schemas
(`bom-1.7.schema.json` / `bom-1.6.schema.json` — asserted in the test suite).

```bash
cypqcready scan . --format cbom -o cbom.json                 # CycloneDX 1.7 (default)
cypqcready scan . --format cbom --cdx 1.6 -o cbom16.json     # legacy consumers
```

## Document shape

```json
{
  "$schema": "https://cyclonedx.org/schema/bom-1.7.schema.json",
  "bomFormat": "CycloneDX",
  "specVersion": "1.7",
  "serialNumber": "urn:uuid:5fd1c6f0-…",
  "version": 1,
  "metadata": {
    "timestamp": "2026-12-21T00:00:00Z",
    "tools": { "components": [ { "type": "application", "name": "cypqcready", … } ] },
    "component": {
      "type": "application",
      "bom-ref": "cqr:target",
      "name": "path/to/scanned/target",
      "properties": [
        { "name": "cypqcready:readinessScore", "value": "0" },
        { "name": "cypqcready:readinessGrade", "value": "F" }
      ]
    }
  },
  "components": [ … one per crypto asset … ],
  "dependencies": [ { "ref": "cqr:target", "dependsOn": ["cqr:crypto:…", …] } ]
}
```

The `serialNumber` is a **deterministic pseudo-UUID** derived from the
finding set (FNV-1a, format-compliant v5 nibbles): scanning an unchanged
corpus yields byte-identical CBOMs — CBOMs become diffable artifacts.

## Component per crypto asset

Algorithm example (`ML-KEM-768` found via a `ml_kem_768` import):

```json
{
  "type": "cryptographic-asset",
  "bom-ref": "cqr:crypto:ml-kem-768",
  "name": "ML-KEM-768 (FIPS 203)",
  "cryptoProperties": {
    "assetType": "algorithm",
    "algorithmProperties": {
      "primitive": "kem",
      "algorithmFamily": "ML-KEM",
      "parameterSetIdentifier": "ML-KEM-768",
      "classicalSecurityLevel": 192,
      "nistQuantumSecurityLevel": 3
    }
  },
  "properties": [
    { "name": "cypqcready:classification", "value": "quantum-ready" },
    { "name": "cypqcready:occurrences",    "value": "2" },
    { "name": "cypqcready:status",         "value": "NIST-approved" },
    { "name": "cypqcready:transition",     "value": "IR 8547 Table 5: approved…" },
    { "name": "cypqcready:calId",          "value": "ml-kem" },
    { "name": "cypqcready:oid",            "value": "2.16.840.1.101.3.4.4.2" }
  ],
  "evidence": {
    "occurrences": [
      { "location": "app/crypto.py:14", "line": 14,
        "additionalContext": "PQ hybrid KEX ml_kem_768" }
    ]
  }
}
```

Asset-type mapping:

| Inventory asset | `cryptoProperties.assetType` | details |
|---|---|---|
| algorithm findings | `algorithm` | `algorithmProperties` per CycloneDX enum |
| PEM certificates | `certificate` | parsed subject/issuer/validity/signature-alg/public-key (asn1min); `unknown` when unparseable |
| private keys | `related-crypto-material` | `type: "private-key"`, `format: "PEM"`, `size` when parseable |
| keystores | `related-crypto-material` | `type: "other"` |
| TLS config findings | `protocol` | versions + cipher suites as properties |

Protocol `cipherSuites` values are the suite tokens **as written in the
scanned configuration** (OpenSSL shorthand like `RC4+RSA:+EXP` is
recorded verbatim — normalizing it into IANA names would fabricate
detail the config did not state).

## CERT-In v2.0 fields (Tables 5/9, §3.3.2.2, §4.2)

Every crypto-asset component additionally carries the CERT-In Table 5
§4.2 data fields as `cypqcready:certin:*` properties — supplier, license,
origin, dependencies, vulnerabilities, patch status, release date,
**EOL date** (derived from the IR 8547 status: e.g. `deprecated-2030` →
`2035-12-31`), criticality (from finding severity), usage restrictions,
checksums, comments, author-of-data, executable/archive/structured flags,
and role (`implement` vs `use`, 8.4.2.4). Fields static analysis cannot
know are emitted as explicit `unknown` — present but honest. The §3.3.2.2
unique identifier (`pkg:supplier/<Namespace>/<Name>@<version>?…`) is
emitted once supplier/namespace metadata is provided via
`cypqcready.json` or CLI flags.

Document-level additions: `metadata.supplier`, `metadata.lifecycles`
(mapped from `--bom-class`, e.g. `source` → `pre-build`), and a target
component with supplier, version, license expression, and PURL.

Enforcement in CI:

```bash
cypqcready validate cbom.json --profile cert-in   # exit 1 on missing fields
```

The clause-level map lives in `data/certin-map.json`; scope and phased
plan in [docs/cert-in-compliance-plan.md](docs/cert-in-compliance-plan.md).

## 1.7 vs 1.6 differences

| Field | 1.7 | 1.6 |
|---|---|---|
| `algorithmProperties.algorithmFamily` | registry enum (`ML-KEM`, `AES`, …) | absent — omitted |
| OID | `properties[cypqcready:oid]` | same (schema has no crypto OID field in 1.7) |
| `primitive` enum | includes `key-wrap` | no `key-wrap` (we never emit it) |
| `certificateProperties` | rich (fingerprint, state…) | minimal — subject/issuer/validity/extension exist in both (schema-tested); fingerprint/state fields unused |

The `parameterSetIdentifier` carries the concrete variant (`ML-KEM-768`,
`AES-128-GCM`) in both versions; `classicalSecurityLevel` /
`nistQuantumSecurityLevel` are integers per IR 8547 Tables 1–8. The
CERT-In fields ride on CycloneDX `properties` (identical in 1.6 and 1.7);
parsed certificate fields use `certificateProperties` fields that exist
in both schema versions.

## Validating outputs

```bash
cypqcready validate cbom.json                        # structural validation (offline)
cypqcready validate cbom.json --profile cert-in      # + CERT-In minimum elements
# full schema validation (jsonschema + official CycloneDX schemas):
python3 tests/…/test_emitters.py -k official
```

Structural validation covers: format/specVersion, UUID serial, ISO
timestamp, unique bom-refs, assetType/primitive enums, security-level
ranges, occurrence locations. The CERT-In profile additionally checks
Table 5 field presence (explicit `unknown` allowed) and Table 9
per-asset-type elements, requiring the §3.3.2.2 unique identifier to be
real (not `unknown`). Schema validation (optional test) validates
against the published CycloneDX schemas verbatim.
