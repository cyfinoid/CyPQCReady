# Semgrep rules — CBOM-ready crypto detection

The `semgrep/` packs give higher-precision detection on supported languages
than pure regex scanning, and every rule carries a `metadata.cypqcready`
block that the CLI imports **directly** into the inventory and CBOM — no
mapping tables, no drift.

## Usage

```bash
# scan a repository
semgrep scan --config semgrep/cypqcready-code.yml \
             --config semgrep/cypqcready-configs.yml \
             path/to/repo --json > semgrep.json

# turn it into an inventory / CBOM / SARIF / report
cypqcready import-semgrep semgrep.json --format cbom -o cbom.json
cypqcready import-semgrep semgrep.json --format table
cypqcready import-semgrep semgrep.json --fail-on high   # CI gate
```

## Packs

| Pack | Scope | Rules |
|---|---|---|
| `cypqcready-code.yml` | Python, JS/TS, Go, Java, C, C#, Ruby, PHP | RSA (+1024-bit keygen), ECDSA/ECDH, Ed25519, MD5, SHA-1, DES/3DES, RC4, AES-128, ML-KEM, ML-DSA, hybrid KEX |
| `cypqcready-configs.yml` | generic, scoped to `*.conf/*.cnf/*.yml/sshd_config/…` | legacy TLS protocols, broken cipher strings, static-RSA suites, weak SSH KEX/ciphers, weak IPsec proposals, `@SECLEVEL`, missing PQ TLS groups |

## The metadata contract

```yaml
metadata:
  category: security
  technology: [cryptography]
  cypqcready:
    ruleId: CQR-RSA-USE        # maps to the built-in rule registry
    severity: high             # critical|high|medium|low|info
    category: shor             # shor|grover|deprecated|tls|pq|hybrid|material
    algorithm: RSA-Generic     # registry id (see data/registry.json)
    phase: 3                   # roadmap phase 0–4
    label: "RSA public-key cryptography"
    recommendation: "Migrate to ML-DSA-65 / ML-KEM-768…"
```

The importer prefers these fields; when they are absent (e.g. foreign
rules), it falls back to semgrep severity mapping (ERROR→high,
WARNING→medium, INFO→low) and registry-alias resolution from the matched
line — so **any** SARIF/semgrep output still produces a reasonable
inventory.

> Note: semgrep OSS may gate code snippets behind login
> (`extra.lines == "requires login"`). The importer detects this and reads
> the matched line directly from the local file, so run the import with the
> same working directory as the semgrep scan.

## CI recipes

GitHub Actions (fail the build on high+ findings and upload artifacts):

```yaml
name: pqc-readiness
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - run: pip install semgrep && pip install ./cli
      - run: >
          semgrep scan --config semgrep/cypqcready-code.yml
          --config semgrep/cypqcready-configs.yml . --json --output semgrep.json
      - run: >
          cypqcready import-semgrep semgrep.json --format cbom --format sarif
          --format report --out pqc-artifacts --fail-on high
      - uses: actions/upload-artifact@v4
        if: always()
        with: { name: pqc-artifacts, path: pqc-artifacts/ }
```

GitLab CI:

```yaml
pqc-readiness:
  image: python:3.12
  script:
    - pip install semgrep && pip install ./cli
    - semgrep scan --config semgrep/ . --json --output semgrep.json
    - cypqcready import-semgrep semgrep.json --format cbom -o cbom.json --fail-on high
  artifacts:
    paths: [cbom.json, semgrep.json]
    when: always
```

SARIF output can be uploaded to GitHub code scanning with
`github/codeql-action/upload-sarif@v3`.
