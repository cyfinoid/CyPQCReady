# NOTICE — CyPQCReady

This project includes or derives from the following third-party data and
standards. All attribution requirements are honored here.

## Data derived from SPDX Cryptographic Algorithms List (CC0-1.0)

- Source: https://github.com/spdx/cryptographic-algorithm-list
- License: CC0 1.0 Universal
- Used for: algorithm identifiers (`calId` field in `data/registry.json`),
  cross-checking algorithm names and classes.
- Copyright: SPDX Cryptography Group contributors.
- The SPDX Cryptographic Algorithms List is released into the public domain
  via CC0; no attribution is required, but it is gratefully given.

## Data derived from NIST publications (public domain / U.S. Government work)

- NIST IR 8547, "Transition to Post-Quantum Cryptography Standards" (final,
  October 2026): transition status ("deprecated after 2030 / disallowed
  after 2035"), security categories, and symmetric/hash strength tables.
  https://doi.org/10.6028/NIST.IR.8547
- NIST CSOR Algorithm Registration (updated September 2026): object
  identifiers (OIDs) for ML-KEM, ML-DSA, SLH-DSA, AES, SHA-2/SHA-3 arcs.
  https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration
- NIST FIPS 203/204/205: parameter set names and security categories.
- NIST material is not subject to copyright in the United States.

## Vulnerability map (`data/vulndb.json`)

- CVE identifiers, descriptions, and applicability conditions reference
  the National Vulnerability Database (NVD), https://nvd.nist.gov —
  U.S. Government work, not subject to copyright. Each entry cites its
  NVD record URL in the data file. The curation (which entries ship, the
  condition text, and severity phrasing) is this project's own; entries
  cover only long-established, algorithm-conditional vulnerabilities.
- CERT-In "Technical Guidelines on | SBOM | QBOM & CBOM | AIBOM | HBOM |"
  v2.0 (09.07.2025): clause references (§, Table numbers) in
  `data/certin-map.json` and the report output. Indian Computer Emergency
  Response Team, MeitY, Government of India — referenced, not
  redistributed. https://www.cert-in.org.in/

## PACT framework references (`data/pact-map.json`, report section)

- PACT Reference Manual — "PQC Accountability and Controlled Transition:
  A post-quantum cryptography transition framework for the banking
  industry" (HKUST + HKMA, November 2026): activity identifiers, section
  numbers and pillar names in `data/pact-map.json` and the report's
  "PACT programme contribution" section.
- © November 2026 HKUST and HKMA, All Rights Reserved. **Referenced, not
  redistributed**: the manual, its machine-readable companion, and its
  embedded schemas are not copied into this repository or its packages.
  `data/pact-map.json` and all related text are this project's own words.
  The framework itself states that using it establishes neither
  regulatory compliance nor cryptographic security; this tool's
  contributions are evidence only, not a conformance claim.

## Standards referenced (not redistributed)

- CycloneDX 1.7 (and 1.6) JSON schema — OWASP Foundation, Apache-2.0.
  Structures of `cryptoProperties`, `cryptographic-asset` component type and
  `evidence.occurrences` are emitted by this tool per the public spec at
  https://cyclonedx.org/
- SPDX 3.0.1 — SPDX Project. JSON-LD serialization patterns follow the
  public spec at https://spdx.dev/ (v3.0.1). Crypto assets are expressed
  with the standard `extension_CdxPropertiesExtension` mechanism.
- RFC 8410 (EdDSA/X25519/X448 OIDs), RFC 5480 (EC curve OIDs), RFC 3370
  (MD5, SHA-1, 3DES, RC4 OIDs) — IETF, BSD-style license; OIDs only.

## Inspired by (consulted during design; not redistributed here)

The `references/` directory (not part of the repository or distribution)
contains third-party projects studied during development: IBM CBOM examples,
Santander CryptoMon / cryptobom-forge / cryptoinventory.datamodel, PQCA
cbomkit, GitHub advanced-security cbom-action, PQC-Toolkit, PQC-LEO,
PQCTools index, TLS-Data-Gatherer, noble-post-quantum, quantumready.
Each retains its own license; CyPQCReady contains no copied code from them.

## Trademarks

"NIST", "CycloneDX", "SPDX", and project names mentioned above are the
marks of their respective organizations. CyPQCReady is not affiliated with
or endorsed by NIST, OWASP, or the SPDX Project.
