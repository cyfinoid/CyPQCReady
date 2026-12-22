# SPDX 3.0.1 output — crypto assets on the standard Extension mechanism

## Status of crypto in SPDX 3 (as of December 2026)

SPDX 3.0.1 does **not** yet define a normative cryptographic profile. The
SPDX Cryptography Group maintains the
[SPDX Cryptographic Algorithms List (CAL)](https://github.com/spdx/cryptographic-algorithm-list)
(CC0-1.0; 148 curated algorithm YAMLs with OIDs, classes, and PQC
classification) as the community vocabulary, and a profile is expected to
build on it. CyPQCReady therefore:

1. emits a **valid SPDX 3.0.1 JSON-LD** document (`spdx:SpdxDocument` +
   `software:Sbom`, `profileConformance: core, software, extension`),
2. expresses each crypto asset as a `software_Package` carrying the
   **standard `extension_CdxPropertiesExtension`** mechanism
   (`cdxProperty` name/value entries, `cypqcready:` prefix),
3. references CAL identifiers (`cypqcready:calId`) so the output joins
   cleanly with the future profile.

This mirrors the pattern CycloneDX CBOM data uses to interoperate with SPDX
consumers today, and is designed for a mechanical upgrade once the SPDX
crypto profile is normative.

## Document shape

```json
{
  "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
  "@graph": [
    {
      "type": "CreationInfo",
      "@id": "_:creationinfo",
      "createdBy": ["urn:cypqcready:<hash>:tool"],
      "specVersion": "3.0.1",
      "created": "2026-12-21T00:00:00Z"
    },
    { "type": "Tool", "spdxId": "urn:cypqcready:<hash>:tool",
      "creationInfo": "_:creationinfo", "name": "cypqcready-0.1.0" },
    {
      "type": "SpdxDocument",
      "spdxId": "urn:cypqcready:<hash>:document",
      "rootElement": ["urn:cypqcready:<hash>:sbom"],
      "element": ["…all element ids…"],
      "profileConformance": ["core", "software", "extension"]
    },
    {
      "type": "software_Sbom",
      "spdxId": "urn:cypqcready:<hash>:sbom",
      "rootElement": ["urn:cypqcready:<hash>:target"],
      "element": ["…target + assets…"],
      "software_sbomType": ["analyzed"]
    },
    {
      "type": "software_Package",
      "spdxId": "urn:cypqcready:<hash>:target",
      "name": "path/to/target",
      "software_downloadLocation": "NOASSERTION",
      "software_primaryPurpose": "application",
      "software_copyrightText": "NOASSERTION"
    },
    {
      "type": "software_Package",
      "spdxId": "urn:cypqcready:<hash>:asset:ml-kem-768",
      "name": "ML-KEM-768 (FIPS 203)",
      "software_primaryPurpose": "other",
      "extension": [{
        "type": "extension_CdxPropertiesExtension",
        "cdxProperty": [
          { "type": "extension_CdxPropertyEntry",
            "cdxPropName": "cypqcready:classification",
            "cdxPropValue": "quantum-ready" },
          { "type": "extension_CdxPropertyEntry",
            "cdxPropName": "cypqcready:primitive",
            "cdxPropValue": "kem" },
          { "type": "extension_CdxPropertyEntry",
            "cdxPropName": "cypqcready:algorithmFamily",
            "cdxPropValue": "ML-KEM" },
          { "type": "extension_CdxPropertyEntry",
            "cdxPropName": "cypqcready:nistQuantumSecurityLevel",
            "cdxPropValue": "3" },
          { "type": "extension_CdxPropertyEntry",
            "cdxPropName": "cypqcready:oid",
            "cdxPropValue": "2.16.840.1.101.3.4.4.2" },
          { "type": "extension_CdxPropertyEntry",
            "cdxPropName": "cypqcready:calId",
            "cdxPropValue": "ml-kem" },
          { "type": "extension_CdxPropertyEntry",
            "cdxPropName": "cypqcready:status",
            "cdxPropValue": "approved" }
        ]
      }]
    },
    { "type": "Relationship", "relationshipType": "contains",
      "from": "urn:cypqcready:<hash>:target",
      "to": ["urn:cypqcready:<hash>:asset:ml-kem-768"] }
  ]
}
```

## The `cypqcready:` property set

Field-for-field aligned with CycloneDX 1.7 `cryptoProperties` so inventories
round-trip between formats:

| Property | CycloneDX counterpart |
|---|---|
| `cypqcready:assetType` | `cryptoProperties.assetType` |
| `cypqcready:primitive` | `algorithmProperties.primitive` |
| `cypqcready:algorithmFamily` | `algorithmProperties.algorithmFamily` |
| `cypqcready:classicalSecurityLevel` | `algorithmProperties.classicalSecurityLevel` |
| `cypqcready:nistQuantumSecurityLevel` | `algorithmProperties.nistQuantumSecurityLevel` |
| `cypqcready:oid` | (1.6 `oid`; properties elsewhere) |
| `cypqcready:calId` | SPDX CAL identifier |
| `cypqcready:status` / `statusLabel` / `transition` | IR 8547 transition status |
| `cypqcready:replacement` | suggested successor algorithm |
| `cypqcready:classification` | quantum classification (this tool) |
| `cypqcready:occurrences` / `files` | occurrence counts / locations |

## Validation

```bash
cypqcready validate cypqcready.spdx.json
```

Checks: SPDX context, `specVersion: 3.0.1`, unique `spdxId`s, relationship
`from`/`to` referential integrity, known `relationshipType`s, and
`SpdxDocument`/`software_Sbom` element references. Serialization shapes
follow the official 3.0.1 example (`examples/jsonld/package_sbom.json` in
the spdx-spec repository).
