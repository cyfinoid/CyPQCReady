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
| PEM certificates | `certificate` | `certificateProperties.certificateFormat: X.509` |
| private keys | `related-crypto-material` | `type: "private-key"`, `format: "PEM"` |
| keystores | `related-crypto-material` | `type: "other"` |
| TLS config findings | `protocol` | `protocolProperties.type: "tls"` |

## 1.7 vs 1.6 differences

| Field | 1.7 | 1.6 |
|---|---|---|
| `algorithmProperties.algorithmFamily` | registry enum (`ML-KEM`, `AES`, …) | absent — omitted |
| OID | `properties[cypqcready:oid]` | same (schema has no crypto OID field in 1.7) |
| `primitive` enum | includes `key-wrap` | no `key-wrap` (we never emit it) |
| `certificateProperties` | rich (fingerprint, state…) | minimal (format only) |

The `parameterSetIdentifier` carries the concrete variant (`ML-KEM-768`,
`AES-128-GCM`) in both versions; `classicalSecurityLevel` /
`nistQuantumSecurityLevel` are integers per IR 8547 Tables 1–8.

## Validating outputs

```bash
cypqcready validate cbom.json            # structural validation (offline)
# full schema validation (jsonschema + official CycloneDX schemas):
python3 tests/…/test_emitters.py -k official
```

Structural validation covers: format/specVersion, UUID serial, ISO
timestamp, unique bom-refs, assetType/primitive enums, security-level
ranges, occurrence locations. Schema validation (optional test) validates
against the published CycloneDX schemas verbatim.
