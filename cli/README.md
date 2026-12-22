# cypqcready — CLI

Post-quantum cryptography readiness scanner: discover cryptographic assets
in code and configuration, classify them against the NIST IR 8547
transition timeline, and generate migration artifacts.

```bash
pip install cypqcready

cypqcready scan path/to/repo                 # readiness table
cypqcready scan . --format cbom -o cbom.json # CycloneDX 1.7 CBOM
cypqcready import-semgrep semgrep.json --format sarif
cypqcready validate cbom.json
cypqcready scan . --fail-on high             # CI gate (exit 2 on breach)
```

This distribution is the **Python CLI only** (stdlib-only, no runtime
dependencies, fully offline). The web console and semgrep rule packs live
in the source repository — see
<https://github.com/cyfinoid/CyPQCReady> for the full platform,
including the fully client-side console and CBOM/SPDX format guides.

What it detects: RSA/DSA/DH/ECC/EdDSA usage (Shor-vulnerable, with
key-size extraction), AES-128 (Grover, NIST category 1), MD5/SHA-1/DES/
3DES/RC4/ECB/export suites (broken), ML-KEM/ML-DSA/SLH-DSA/hybrid KEX
(post-quantum), private keys, certificates, and TLS/SSH/IPsec/OpenSSL
configuration. Each finding carries its registry-backed classification,
OID, and NIST IR 8547 transition status.

## Outputs

| Format | Flag | Standard |
|---|---|---|
| Readiness table | (default) | — |
| Inventory JSON | `--format json` | `cypqcready.inventory/1` |
| CBOM | `--format cbom` (`--cdx 1.6` for legacy) | CycloneDX 1.7/1.6 |
| SPDX document | `--format spdx` | SPDX 3.0.1 JSON-LD |
| SARIF | `--format sarif` | SARIF 2.1.0 |
| Report | `--format report` | Markdown |

Apache-2.0. Standards data: NIST IR 8547 (public domain), NIST CSOR,
SPDX Cryptographic Algorithms List (CC0) — see NOTICE in the repository.
