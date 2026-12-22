# CERT-In compliance guide — producing a conformant BOM package

How to use CyPQCReady to satisfy the deliverables in CERT-In's
*Technical Guidelines on | SBOM | QBOM & CBOM | AIBOM | HBOM |* v2.0
(09.07.2025). Clause map and scope: [cert-in-compliance-plan.md](cert-in-compliance-plan.md).
Supported today: the **SBOM chapters (§2–7)** and the **QBOM/CBOM
chapter (§8)**. AIBOM/HBOM are documented as out of product scope there.

## 1. One-time project setup

Provide the organization facts the guideline mandates (§4.2 supplier,
§4.2.16 author, Table 3 unique-identifier namespace) in a
`cypqcready.json` next to the scanned target (or in the working
directory) — see [examples/cypqcready.example.json](../examples/cypqcready.example.json):

```json
{
  "supplier": {"name": "Acme Corp", "url": "https://acme.example"},
  "author": {"name": "Security Team", "email": "security@acme.example"},
  "namespace": "AcmeCorp",
  "license": "Apache-2.0",
  "componentVersion": "2.1.0",
  "bom": {"level": "complete", "class": "source"}
}
```

CLI flags (`--supplier`, `--author`, `--namespace`, `--license`,
`--component-version`, `--bom-level`, `--bom-class`) override the file.

## 2. Scan + emit the CBOM / SBOM package (§7.1.4–7.1.5)

```bash
cypqcready scan . \
  --format cbom --format vex --format spdx --format report \
  --out artifacts/
```

- `cypqcready.cyclonedx-1.7.json` — CBOM with the full Table 5 §4.2
  data-field set on every crypto asset, Table 9 elements (parsed
  certificate subject/issuer/validity/signature-algorithm/public-key,
  key sizes, TLS protocol versions + cipher suites, algorithm mode +
  crypto-functions), §3.3.2.2 unique identifiers
  (`pkg:supplier/<Namespace>/...`), implement-vs-use roles (8.4.2.4),
  and the curated `vulnerabilities` section (7.1.7/8.4.1.7).
- `cypqcready.vex.json` — VEX document with one statement per crypto
  asset using the CERT-In statuses (§6 / 7.1.6): *not affected* for
  PQC/hybrid, *affected* for quantum-vulnerable/broken, *fixed* when the
  registry replacement is already present in the corpus, *under
  investigation* for unknown material. CycloneDX expresses these as
  `analysis.state` (affected→exploitable, fixed→resolved,
  under investigation→in_triage); the CERT-In vocabulary travels
  verbatim as `cypqcready:vex:status`.
- `cypqcready.spdx.json` — SPDX 3.0.1 counterpart (same fields via the
  standard extension mechanism).
- `cypqcready.report.md` — readiness report with the CERT-In section.

Fields static analysis cannot know are emitted as explicit `unknown` —
present (as §7.1.4 requires) but honest. Fill them in downstream if your
process needs real values.

## 3. Validate the conformance claim in CI

```bash
cypqcready validate artifacts/cypqcready.cyclonedx-1.7.json --profile cert-in
```

Exit 1 when any Table 5 field or Table 9 element is missing, or when the
unique identifier is not a real PURL. Non-CBOM documents are rejected
with an explicit message. Combine with `--fail-on` for the severity gate:

```bash
cypqcready scan . --format cbom -o cbom.json --fail-on high
cypqcready validate cbom.json --profile cert-in
```

## 4. QBOM for quantum systems (§8.3, Table 8)

```bash
cypqcready scan . --format qbom --qbom-meta qbom.json -o qbom.json
```

`qbom.json` carries the operator-side Table 8 facts (model name/version,
vendor & origin, license, communication protocol, hardware, software
dependencies, environmental impact) —
[examples/qbom-meta.example.json](../examples/qbom-meta.example.json).
The scanner auto-fills **Cryptographic Asset** (the Table 9 list) and
**Vulnerabilities** (vulndb-mapped, emitted both as structured CycloneDX
vulnerability records and the `cypqcready:qbom:vulnerabilities` id
list), plus the **Attestations** scaffold.
Anything you omit is emitted as explicit `unknown`. The console Export
tab offers the same QBOM/VEX downloads.

## 5. Sign the deliverables (5.3.3.2, §5.4, Table 8 Attestations)

```bash
cypqcready sign artifacts/cypqcready.cyclonedx-1.7.json
cypqcready sign artifacts/cypqcready.cyclonedx-1.7.json \
  --sign-key release-key.pem --out cbom.attestation.json
```

Always produces a SHA-256 digest manifest (verifiable with any stdlib
sha256 tool). With `--sign-key` *and* openssl on PATH it additionally
embeds a detached signature (`openssl dgst -sha256`), which consumers
verify with `openssl dgst -sha256 -verify <pub> -signature <sig> <bom>`.
If openssl is missing or the signing step fails, the tool warns on
stderr and degrades to digest-only — the manifest is still written.

## 6. Quarterly review (8.4.2.8, 7.1.15)

```bash
cypqcready review --previous last-quarter.cbom.json \
                  --current this-quarter.cbom.json \
                  --out review-q3.md
```

Reports added/removed/changed assets, days until each asset's IR 8547
disallow deadline, and exits **2** when the quarter introduced a new
vulnerable asset or a status regression — a ready-made CI gate for the
mandated ≥ quarterly review cycle.

## What remains manual

- **Fields that are genuinely unknown**: per-asset license/origin,
  key state/dates, checksums — the tool marks them `unknown` rather than
  guessing (§4.2 fields stay present; audits read the marker).
- **VEX for third-party components**: the VEX covers *this* corpus's
  crypto assets; supplier-issued VEXes for purchased software follow the
  CERT-In supplier flow (§5.4, 7.1.6) outside this tool.
- **AIBOM/HBOM**: out of product scope (see the plan doc's scope
  statement).
