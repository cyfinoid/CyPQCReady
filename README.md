# CyPQCReady 🛡️

**Enterprise readiness for the post-quantum era — discover, classify, plan.**

CyPQCReady helps organizations find every cryptographic asset they operate,
classify it against the [NIST IR 8547](https://doi.org/10.6028/NIST.IR.8547)
transition timeline (quantum-vulnerable public-key crypto: **deprecated after
2030, disallowed after 2035**), and generate a prioritized migration roadmap —
with exportable cryptographic bills of materials (CBOM) in **CycloneDX 1.7/1.6**
and **SPDX 3.0.1**.

![CyPQCReady console](docs/screenshot.png)

## Why

"Harvest now, decrypt later" means data with long confidentiality
requirements captured **today** is exposed to a future quantum computer.
EO 14412 and OMB M-26-15 require US federal high-value assets to move to
PQ **key establishment by Dec 31, 2030** and PQ **signatures by Dec 31,
2031** — and every migration starts with the same question: *what crypto do
we actually run, and where?* CyPQCReady answers that question from code and
configuration, without sending a single byte anywhere.

## Components

| Component | What it is | Where |
|---|---|---|
| **Web Console** | Fully client-side HTML/JS/CSS (zero dependencies, works offline from `file://`). Point it at a GitHub repo (`owner/repo` or a full URL — branch/subdir supported), or drop files / a semgrep JSON / SARIF / a CBOM → dashboard, inventory, roadmap, CBOM/SPDX/SARIF/report export. **Sources are fetched straight into the browser tab and scanned there; nothing is uploaded anywhere.** The hosted GitHub Pages deployment additionally counts anonymous, cookieless page views with Plausible (injected only on `cyfinoid.github.io`); local `file://`/localhost use and the CLI make no analytics or telemetry calls. | [`console/`](console/index.html) |
| **CLI** | `cypqcready` — Python **stdlib-only** scanner: scans code + configs, emits inventory JSON, CycloneDX CBOM (1.7/1.6), SPDX 3.0.1, SARIF 2.1.0, markdown readiness report, CI gate (`--fail-on`), CBOM validator, semgrep importer. | [`cli/`](cli/) |
| **Semgrep rules** | CBOM-ready detection rules with `metadata.cypqcready` blocks that map 1:1 into the inventory/CBOM. | [`semgrep/`](semgrep/) |
| **Hosted console** | The console is also published to GitHub Pages by the included [`deploy-pages.yml`](.github/workflows/deploy-pages.yml) workflow (deploys only when `console/` changes, refuses stale data bundles). One-time enable: Settings → Pages → Source: *GitHub Actions*; it then lives at `https://cyfinoid.github.io/CyPQCReady/`. | workflow |

One data model, two engines: the browser console and the CLI implement the
**identical rule set, classifier, scoring, and emitters**, and the e2e test
suite asserts their outputs are byte-identical for the same corpus.

## Quick start

### Web console (nothing to install)

Open [`console/index.html`](console/index.html) in any modern browser
(double-click works — no server needed), or use the hosted copy once
GitHub Pages is enabled (the included `deploy-pages.yml` workflow keeps it
in sync with `main`), then:

- **Scan a GitHub repo — selectively** — type `owner/repo` or paste a
  `github.com/owner/repo/tree/branch` URL. Repositories are **not**
  downloaded whole: a token-gated tree listing plus a handful of pointed
  code-search queries rank crypto-relevant files, and only the top slice
  is fetched — capped (default 300 of however many scannable, adjustable
  25–1000) and shown for confirmation before anything is fetched.
  Cancel any time mid-fetch.
- **GitHub token (required for repo scans)** — a fine-grained token with
  *zero permissions* is enough: it grants nothing, it only lifts the API
  quota from 60 to 5,000 requests/hour (pointed scans use the trees and
  code-search APIs, which unauthenticated quota cannot cover). It stays
  in memory, is never stored, and is sent only to `api.github.com`; file
  contents come from `raw.githubusercontent.com` (no API quota), with the
  git-blob API as fallback. If `raw` is unreachable the token keeps you
  under quota.
- or drop files / a semgrep `--json` output / SARIF / CBOM onto it,
- **Load demo corpus** — scans the bundled vulnerable sample,
- export CycloneDX 1.7 CBOM, SPDX 3.0.1, SARIF, or a markdown report from the
  *Export CBOM* tab.

### CLI

```bash
pip install ./cli          # stdlib-only: no dependencies
cypqcready scan examples/demo-app                 # human-readable table
cypqcready scan . --format cbom -o cbom.json      # CycloneDX 1.7 CBOM
cypqcready scan . --format vex                    # VEX (CERT-In §6 statuses)
cypqcready scan . --format csaf                   # CSAF 2.0 advisory
cypqcready scan . --format qbom --qbom-meta qbom.json   # QBOM (Table 8)
cypqcready scan . --format spdx --format report --out artifacts/
cypqcready scan . --format pact-core                       # PACT Core 1.0 dataset (HKMA/HKUST-shaped)
cypqcready scan . --fail-on high                  # CI gate, exit 2 on breach
cypqcready scan . --supplier "Acme Corp" --namespace AcmeCorp \
                 --bom-level complete --bom-class source --format cbom
cypqcready validate cbom.json                     # structural validation
cypqcready validate cbom.json --profile cert-in   # + CERT-In v2.0 minimum elements
cypqcready validate pact-programme.json --profile pact  # + PACT programme consistency
cypqcready sign cbom.json --sign-key release.pem  # digest manifest + detached sig
cypqcready review --previous q1.cbom.json --current q2.cbom.json  # exit 2 on regressions
cypqcready selftest                               # verify data integrity
```

CERT-In organization metadata (supplier, author, unique-identifier
namespace) can also live in a `cypqcready.json` next to the scanned target
— see [examples/cypqcready.example.json](examples/cypqcready.example.json).
PACT programme context (estates, outcomes, uses, dependencies) lives in a
`pact-programme.json` (`--programme`, auto-discovered next to the target):
findings are attributed to what they protect and the report gains a
per-estate exposure view with the three-date dependency discipline —
guide: [docs/pact-companion.md](docs/pact-companion.md).
End-to-end walkthrough: [docs/cert-in-compliance.md](docs/cert-in-compliance.md).

### Semgrep (high-precision mode)

```bash
semgrep scan --config semgrep/ . --json > semgrep.json
cypqcready import-semgrep semgrep.json --format cbom -o cbom.json
```

See [docs/semgrep.md](docs/semgrep.md) for the metadata contract and CI
recipes (GitHub Actions, GitLab).

## What it detects

31 built-in rules across code (Python, JavaScript/TypeScript, Java, Go, C, C#, Ruby,
PHP) and configuration (nginx, Apache, sshd, strongSwan/OpenSwan IPsec,
OpenSSL), covering:

- **Shor-vulnerable public-key crypto** — RSA, DSA, DH/FFDH, ECDSA/ECDH,
  EdDSA, X25519/X448 (with key-size extraction: RSA-1024 escalates to
  critical), TLS static-RSA suites,
- **Grover-weakened symmetric crypto** — AES-128 (NIST category 1),
- **Classically broken / deprecated** — MD5, SHA-1, DES/3DES, RC4, RC2,
  Blowfish, IDEA, ECB mode, export suites, legacy TLS protocols,
- **Post-quantum & hybrid** — ML-KEM/Kyber, ML-DSA/Dilithium, SLH-DSA/SPHINCS+,
  Falcon/FN-DSA, XMSS/LMS, X25519MLKEM768 and friends,
- **Key material & certificates** — PEM private keys (encrypted → info,
  plaintext → medium), X.509 certificates, keystores (JKS → migration note).

Every finding carries: registry-backed classification (quantum-vulnerable /
grover-weakened / quantum-ready / hybrid / classical-broken / acceptable /
material), classical security bits, NIST PQC security category, OID, the IR
8547 transition status, and a concrete replacement recommendation.

## Standards & data sources (verified, not from memory)

- **CycloneDX 1.7/1.6 CBOM** — `cryptographic-asset` components with
  `cryptoProperties`, `evidence.occurrences`; emitted CBOMs validate against
  the official JSON schemas (tested in CI).
- **SPDX 3.0.1** — valid JSON-LD `sbom:SBOM` documents; crypto assets ride on
  the standard `extension_CdxPropertiesExtension` mechanism with a documented
  `cypqcready:` field set aligned to CycloneDX cryptoProperties
  ([docs/spdx3-guide.md](docs/spdx3-guide.md)).
- **CERT-In SBOM/QBOM & CBOM/AIBOM/HBOM v2.0 (09.07.2025)** — Table 5 §4.2
  data fields, Table 9 crypto-asset elements (parsed certificate
  subject/issuer/validity, key sizes, protocol versions/cipher suites,
  algorithm mode/crypto-functions), Table 3 unique identifiers
  (`pkg:supplier/...`), implement-vs-use roles (8.4.2.4), SBOM
  level/classification (§3.1/§3.2), VEX statements with the CERT-In
  statuses (§6/7.1.6), CSAF 2.0 advisories (schema-validated against
  the official OASIS schema), a curated offline CVE map
  (7.1.7/8.4.1.7), QBOM profile (Table 8), digest+detached-signature
  attestations (5.3.3.2/§5.4), a quarterly-review drift gate
  (8.4.2.8), and the `validate --profile cert-in` CI conformance check.
  Organization metadata comes from `cypqcready.json`
  ([example](examples/cypqcready.example.json)) or CLI flags
  (`--supplier/--author/--namespace/--bom-level/--bom-class`). Guide:
  [docs/cert-in-compliance.md](docs/cert-in-compliance.md); clause map
  and scope: [docs/cert-in-compliance-plan.md](docs/cert-in-compliance-plan.md).
- **PACT (HKMA/HKUST, November 2026)** — activity identifiers and pillar
  structure in `data/pact-map.json` and the report (referenced, not
  redistributed — see NOTICE.md); `--programme` context file, dated
  roadmap, exception register, evidence records and the `--format
  pact-core` export follow the framework's machine-readable data model.
  Guide: [docs/pact-companion.md](docs/pact-companion.md); adoption plan
  and scope decisions: [docs/pact-plan.md](docs/pact-plan.md).
- **NIST IR 8547 (final, October 2026)** — transition statuses and security
  categories (Tables 1–8); **NIST CSOR** — algorithm OIDs (ML-KEM
  `2.16.840.1.101.3.4.4.x`, ML-DSA `…4.3.17–19`, SLH-DSA `…4.3.20–31`, AES/SHA
  arcs); **SPDX Cryptographic Algorithms List** (CC0) — algorithm
  cross-references. See [NOTICE.md](NOTICE.md).

## Scoring model

```
score = max(0, 100 − (25·critical + 10·high + 4·medium + 1·low))
```

Grades: A ≥ 90 (quantum-ready baseline) · B ≥ 75 · C ≥ 60 · D ≥ 40 · F < 40.
Info-level findings build the inventory but do not affect the score.
Full model and limitations: [docs/readiness-methodology.md](docs/readiness-methodology.md).

## Repository layout

```
console/          web console (index.html + js/core.js engine + css)
cli/              cypqcready Python package (engine mirrors core.js)
  cypqcready/data/    registry + rules (synced from data/)
semgrep/          semgrep rule packs (code + configs)
data/             source of truth: registry.json, rules.json
scripts/sync_data.py   regenerates cli copy + console bundles (CI-checked)
examples/demo-app deliberately vulnerable demo corpus
tests/e2e         Playwright browser tests + Python↔JS parity checks
docs/             architecture, CBOM guide, SPDX guide, methodology, semgrep
```

## Development

```bash
python3 scripts/sync_data.py        # regenerate bundles after editing data/
PYTHONPATH=cli python3 -m pytest cli/tests tests/e2e -v
python3 -m playwright install chromium   # for the e2e suite
```

Parity is enforced twice: `scripts/sync_data.py --check` (data files in sync)
and `TestDeepParity` (JS and Python engines emit byte-identical inventory,
CycloneDX 1.7/1.6, SPDX, SARIF, and report for the demo corpus).

Publishing the CLI to PyPI uses Trusted Publishing (OIDC, no API tokens) and
ships **only** the `cli/` package — see [docs/publishing.md](docs/publishing.md).

## Scope & honest limitations

- Static analysis finds **usage in code and configuration**, not runtime
  negotiation — pair with network monitoring (e.g. CryptoMon) for ground truth.
- Regex detection has inherent false positives/negatives; the semgrep pack
  gives higher precision on supported languages. Confidence is documented per
  rule, and every finding cites its reference (IR 8547 table, FIPS, RFC).
- SPDX 3.0.1 has **no normative crypto profile yet**; our extension follows
  the standard Extension mechanism and is documented for round-tripping.

## License

Apache-2.0 — see [LICENSE](LICENSE) and [NOTICE.md](NOTICE.md) for data
attributions (SPDX CAL CC0, NIST public-domain publications).
