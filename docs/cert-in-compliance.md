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
  --format cbom --format vex --format csaf --format spdx --format report \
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
  PQC/hybrid, *affected* for quantum-vulnerable/broken, *under
  investigation* for unknown material (*fixed* is never emitted — a
  replacement elsewhere in the corpus does not remediate live usage).
  CycloneDX expresses these as `analysis.state` (affected→exploitable,
  under investigation→in_triage); the CERT-In vocabulary travels
  verbatim as `cypqcready:vex:status`.
- `cypqcready.csaf.json` — CSAF 2.0 security advisory (schema-validated
  against the official OASIS schema) with the same per-asset statuses
  as product-status buckets, mitigation guidance, and vulndb CVEs —
  see §7 below.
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

## 7. CSAF advisory (7.1.6 / 8.4.1.5)

```bash
cypqcready scan . --format csaf -o advisory.json
```

Emits a minimal, schema-valid **CSAF 2.0 security advisory** (validated
against the official OASIS schema in CI) derived from the same data as
the VEX document: one vulnerability entry per crypto asset with the
product-status bucket mirroring its CERT-In status (known_affected /
known_not_affected / under_investigation), mitigation guidance (the
registry replacement), NIST IR 8547 references, plus the vulndb CVEs as
their own advisory entries. Product ids are canonical `CSAFPID-####`
strings; the tracking id is deterministic. The publisher block is
best-effort: name comes from your org metadata, the namespace is a
`tag:` URI derived from it, and `issuing_authority` states plainly that
the advisory is auto-generated — treat it as a draft for human review
before distribution.

## 8. Adjacent BOMs — AIBOM (§9) and HBOM (§10)

Out of product scope by decision (see the plan's scope statement), with
the linkage documented instead:

- **HBOM (§10):** the CBOM's certificate/key assets are exactly what an
  HBOM's firmware-crypto entries reference. Recipe: keep this CBOM as a
  sibling document and reference it from your HBOM via a CycloneDX
  `externalReference` (`{"type": "documentation", "url": "cbom.json",
  "comment": "CBOM: crypto assets of this system"}` — `type` and `url`
  are required in CycloneDX 1.7) or aggregate both under a CycloneDX
  `composition`. HBOM-required facts (manufacturer, serials, technology
  node, power) are physical-world data no code scanner can derive.
- **AIBOM (§9):** model provenance, datasets, and performance metrics
  are training-pipeline facts. If you maintain AIBOMs, reuse this CBOM
  for the security slice (model-signing algorithms, dataset-integrity
  hashes, TLS config of serving infrastructure) — the same
  externalReference pattern applies.

## 9. CERT-In advisories and vulndb refresh (7.1.7 / 8.4.1.7)

The CLI is offline-first: `data/vulndb.json` is its only vulnerability
source. The documented refresh workflow:

1. Subscribe to CERT-In vulnerability notes and advisories
   (cert-in.org.in — advisories/vulnerability notes sections) alongside
   the NVD feeds you already watch.
2. When a note describes an algorithm-conditional crypto weakness with a
   public CVE record, add one entry to `data/vulndb.json` with all of:
   `id`, a matcher (`algorithmPrefixes` / `tlsVersions` / `suiteRegex`
   — anchor suite regexes so substrings like `DHE`-in-`ECDHE` cannot
   mismatch), the applicability `condition` text, `severity`,
   `note` (both feed VEX/QBOM output), and the NVD `ref`. Bump
   `meta.version` and run `python3 scripts/sync_data.py`.
3. Entries without a public CVE record stay out — the map carries no
   speculation. `cypqcready selftest` validates the entry shape
   (id, condition, severity, note, ref, matcher).

## What remains manual

- **Fields that are genuinely unknown**: per-asset license/origin,
  key state/dates, checksums — the tool marks them `unknown` rather than
  guessing (§4.2 fields stay present; audits read the marker).
- **VEX for third-party components**: the VEX covers *this* corpus's
  crypto assets; supplier-issued VEXes for purchased software follow the
  CERT-In supplier flow (§5.4, 7.1.6) outside this tool.
- **AIBOM/HBOM**: out of product scope (see the plan doc's scope
  statement).
