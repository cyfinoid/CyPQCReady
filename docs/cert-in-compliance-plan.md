# CERT-In Compliance Plan — SBOM / QBOM & CBOM / AIBOM / HBOM v2.0

Target document: *Technical Guidelines on | SBOM | QBOM & CBOM | AIBOM | HBOM |*,
Version 2.0, dated 09.07.2025, Indian CERT-In (MeitY).
<https://www.cert-in.org.in/PDF/TechnicalGuidelines-on-SBOM,QBOM&CBOM,AIBOM_and_HBOM_ver2.0.pdf>

This plan maps every tool-relevant requirement in the guidelines to
CyPQCReady's current state, identifies gaps, and sequences the work into
three phases. Clause references use the guideline's own numbering.

---

## 1. Current state vs. the guidelines

The tool already satisfies the structural core of the CBOM chapters:

| CERT-In requirement | Clause | CyPQCReady today |
|---|---|---|
| BOMs generated in SPDX or CycloneDX | 7.1.5, 8.4.1.5, 9.4.1.5 | ✅ CycloneDX 1.7/1.6 + SPDX 3.0.1 emitters, schema-validated in CI |
| Machine-readable / automation support | Table 5 (Automation Support) | ✅ CLI, SARIF, CI gate (`--fail-on`), semgrep importer |
| CBOM = inventory of algorithms, keys, protocols, certificates | §8.1 | ✅ static analysis of code + config, CycloneDX `cryptographic-asset` components |
| Cryptographic-asset minimum elements (subset) | Table 9 | ◐ name, assetType, primitive, classical security level, OID, NIST category, IR 8547 status |
| Quantum-readiness / migration strategy | §8.5 | ✅ NIST IR 8547 classification + phased roadmap with 2030/2035 deadlines |
| SBOM generation at SDLC stages | §3.2, 7.2.2 | ◐ static/"analyzed" only (SPDX `software_sbomType: ["analyzed"]`); no CycloneDX lifecycle annotation |
| Unique identifiers | §3.3.2.2, Table 3, §4.2 #21 | ✗ `bom-ref` is `cqr:crypto:*`, not the CERT-In `pkg:supplier/…` PURL syntax |
| SBOM data fields (21 fields) | Table 5, §4.2, 7.1.4 | ◐ partial (name, timestamp, occurrences, notes); missing supplier, license, origin, dependencies, vulnerabilities, patch status, release/EOL dates, criticality, usage restrictions, executable/archive/structured properties |
| Crypto-asset minimum elements (rest of Table 9) | Table 9 | ✗ mode, crypto functions, key id/state/dates, protocol version/cipher suites/OID, certificate subject/issuer/validity/signature-algorithm/public-key-ref/extension |
| VEX documents (4 statuses) | §6, 7.1.6, 8.4.1.6, 9.4.1.6 | ✗ not emitted |
| Integration with vulnerability databases / CERT-In notes | 7.1.7, 8.4.1.7, 9.4.1.7 | ✗ no CVE mapping |
| QBOM minimum elements | Table 8 | ✗ no QBOM profile (CBOM only) |
| Attestations (digital signature of BOM) | Table 8, Table 10, 5.3.3.2, 5.4 | ✗ unsigned |
| Distinguish *implement* vs *use* | 8.4.2.4 | ✗ single classification per finding |
| Periodic review / timely updates (≥ quarterly) | 8.4.2.8, 7.1.15, §2.3 | ◐ roadmap deadlines exist; no drift/review workflow |
| License management practices | §3.4 | ◐ SPDX ids supported conceptually; not surfaced in output metadata |
| AIBOM | Ch. 9 | ✗ out of core scope (see §6) |
| HBOM | Ch. 10 | ✗ out of scope (see §6) |

Hard constraints that shape every phase:

- **stdlib-only CLI** — no new Python dependencies; hand-rolled parsing where needed.
- **Console parity** — the browser console (`console/js/core.js`) and the Python CLI must emit byte-identical documents (`TestDeepParity`); every emitter change lands in both engines.
- **`data/` is the source of truth**, synced to `cli/cypqcready/data/` and console bundles by `scripts/sync_data.py` (CI-checked).
- Deterministic outputs (`--now`), exit-code contract (0/1/2), and the existing rule/registry metadata contract with the semgrep pack.

---

## 2. Phase 0 — Baseline, mapping, and decisions

**Status: DONE (implemented).** The four open decisions were taken as
follows (all four landed in this codebase):

1. **Organization metadata: flags + JSON config.** `cypqcready.json`
   (lookup: `--config` path → target directory → CWD) provides supplier,
   author, namespace, license, componentVersion and bom level/class; CLI
   flags (`--supplier`, `--author`, `--namespace`, `--license`,
   `--component-version`, `--bom-level`, `--bom-class`) override file
   values. JSON (not TOML) keeps the stdlib-only contract intact for
   Python 3.10 (`tomllib` needs 3.11+). Example:
   [examples/cypqcready.example.json](../examples/cypqcready.example.json).
2. **Signing: digest + optional openssl** — scheduled with Phase 2
   (`cypqcready sign`): always a SHA-256 digest manifest (stdlib-verifiable),
   plus a detached openssl-CLI signature when the tool is available
   (injectable lookup, absence-case tested).
3. **CVE policy: curated static, offline-first** — Phase 2 `vulndb.json`
   ships in `data/`, refreshed via normal PRs with NOTICE.md attribution;
   no network in the CLI core.
4. **AIBOM: out of product scope, docs only** — no AIBOM emitter; the
   compliance documentation states the linkage instead.

Deliverables shipped with Phase 0:

1. `data/certin-map.json` — the machine-readable clause→feature map
   (Table 5 fields, Table 9 per-asset-type elements, QBOM elements, clause
   index), synced to `cli/cypqcready/data/` and the console bundle by
   `scripts/sync_data.py`; consumed by the validator profile and the
   report section.
2. PURL scheme decision: the §3.3.2.2 syntax follows the guideline's own
   Table 3 example — supplier PURL type fixed, whitespace removed from
   namespace/name (CamelCase concat, `ApacheSoftwareFoundation` style),
   dots preserved in versions, qualifiers sorted and
   encodeURIComponent-compatible (byte-parity with the JS console).
3. cryptoFunctions derive from the registry `primitive` in
   `cli/cypqcready/certin.py` (single canonical map, mirrored in
   `console/js/core.js`) rather than being duplicated across 104 registry
   entries; `mode` is stored explicitly per registry entry (nullable).

---

## 3. Phase 1 — CBOM conformance (Table 9 + Table 5 data fields)

**Status: DONE (implemented).** The largest phase: make the CBOM carry
every Table 9 element for the four crypto-asset types, and the Table 5
baseline fields for every component.

Shipped (deviations from the original sketch noted inline):

1. **Unique identifiers (§3.3.2.2, Table 3/4, §4.2 #21).** Emit a CERT-In
   style PURL per asset, e.g.
   `pkg:supplier/<Org>/<AssetName>@<versionOrParam>?key-size=2048&os=<target>`
   into a `cypqcready:purl` property (and CycloneDX `purl` where the asset is
   package-like). Registry entries that already have `calId` gain a stable
   package name; pseudo-assets (`@certificate`, `@private-key`, `@tls-config`)
   derive theirs from detected symbol/file.
2. **Algorithm elements — Mode & Crypto Functions (Table 9).**
   - `data/registry.json`: add `mode` (e.g. `gcm`, `ecb`, `cbc`) and
     `cryptoFunctions` (encrypt/decrypt/kex/sign/verify/mac/digest) per
     algorithm entry; rules that already detect ECB/export suites feed mode.
   - `emit_cdx.py`/`emit_spdx.py`: emit `algorithmProperties.mode` (CDX 1.7)
     and the `cypqcready:cryptoFunctions` property.
3. **Key elements — id, state, size, dates (Table 9).**
   - `id`: deterministic hash (fnv1a32 → hex, existing util) of
     file+line+symbol of the key finding.
   - `size`: already extracted for RSA/EC; generalize via existing
     `keyBits` registry field and surface into
     `relatedCryptoMaterialProperties.size`.
   - `state`: static analysis cannot know revocation — emit `unknown` with a
     documented note rather than fabricating `active` (honest-limitation
     principle from the README).
   - `creationDate`/`activationDate`: **deferred** — emitted as explicit
     `unknown`; the sketched `--use-mtime` opt-in was dropped because file
     mtime is neither stable nor meaningful as key-creation time (and it
     would break deterministic output).
4. **Protocol elements — version, cipher suites, OID (Table 9).**
   - New/extended rules already detect TLS protocol levels and static-RSA
     suites: extract version (canonical labels, e.g. `TLS 1.0/1.1/1.2`,
     from the full config line so multi-token directives keep every
     version) and the observed cipher-suite list (as written in the
     config) into `cypqcready:certin:protocolVersions` /
     `cypqcready:certin:cipherSuites`.
   - Protocol/cipher-suite OID table: **deferred** — `protocolOid` is
     emitted as explicit `unknown` (protocols have no single standard
     OID); a suite-OID table can be added in Phase 2 if a verified source
     is found.
5. **Certificate elements (Table 9).** Hand-rolled **minimal ASN.1/DER
   reader** (stdlib-only, ~200 lines, `cli/cypqcready/asn1min.py`) extracting:
   subject DN, issuer DN, notBefore/notAfter, signature-algorithm OID, and
   public-key algorithm+size from PEM certificates found by the existing
   `@certificate` analyzer. Populate `certificateProperties`
   (`subjectName`, `issuerName`, `notValidBefore`, `notValidAfter`,
   `signatureAlgorithmRef`, `subjectPublicKeyRef`). `certificateExtension`
   comes from the file extension. Files that fail to parse keep today's
   minimal output (graceful degradation, confidence stays documented).
6. **Table 5 baseline fields on every component** (as `cypqcready:*`
   properties + native fields where CycloneDX/SPDX have them):
   - `description` (registry `name` + impact), `supplier`/`author`
     (Phase 0 metadata; `metadata.supplier`, `metadata.author`), `license`
     (`NOASSERTION` for assets; top-level target component gets the
     project license), `origin` (`open-source`/`in-house`/`unknown`),
     per-asset `dependencies` (files/library relations already in findings),
     `criticality` (derived from finding severity), `patchStatus`
     (`replacement` exists → `update-available`, else `none-known`),
     **`eolDate` — derivable, not guessable: IR 8547 transition deadlines
     (2030/2035) from `ir8547Timeline`**, `usageRestrictions`
     (e.g. "disallowed after 2035" for deprecated statuses),
     `executable`/`archive`/`structured` booleans from what the analyzer
     saw (config file vs source vs key material), `comments` (existing
     `additionalContext`).
7. **SBOM level & classification (§3.1/§3.2).** `--bom-level
   top-level|n-level|delivery|transitive|complete` and `--bom-class
   design|source|build|analyzed|deployed|runtime` flags; emit CycloneDX
   `metadata.lifecycle` + properties, SPDX `software_sbomType`. Default:
   `source`+`analyzed` (truthful for a static scanner).
8. **Implement vs use (8.4.2.4).** Add optional `role: implement|use` to
   rule metadata (`data/rules.json`); library-import rules → `implement`,
   config directives → `use`. Surface as `cypqcready:role` property and in
   `evidence.occurrences.additionalContext`.
9. **Every-instance listing (7.2.16).** The 32-occurrence cap stands;
   **`cypqcready:occurrencesTotal` and `--full-occurrences` are deferred
   to Phase 2** — the inventory JSON already carries the full finding
   list, so no instance is lost, only the CBOM evidence slice is capped.
10. **Validator.** `cypqcready validate --profile cert-in <cbom.json>`:
    checks Table 9 completeness per asset type and Table 5 field presence,
    citing clause numbers from `certin-map.json`; exit 1 with a per-element
    report. Also usable in CI to fail incomplete CBOMs.
11. **Report.** Markdown report gains a "CERT-In §4.2 data-field coverage"
    table and a "Table 9 completeness" matrix.

Testing: unit tests per emitter field; golden-file fixtures for each asset
type; extend `TestDeepParity` (JS ↔ Python byte-identical for the new
fields — including a dedicated org-metadata parity case); `aidc-scan`
clean. Docs: `docs/cbom-guide.md`, `docs/spdx3-guide.md`, README
"Standards" section. New tests live in `cli/tests/test_certin.py` (43
cases: helpers, config, ASN.1/PEM parsing incl. failure modes, CBOM/SPDX
fields, validator profile, report section); `selftest` now enforces rule
roles and registry `mode` presence; the semgrep packs carry explicit
`role:` metadata.

---

## 4. Phase 2 — VEX, vulnerability data, QBOM profile, quarterly review

**Status: DONE (implemented).** Deviations from the sketch noted inline.

1. **Vulnerability mapping (7.1.7, 8.4.1.7).** New curated
   `data/vulndb.json` (synced like the registry, CC0/PUBLIC-DOMAIN-sourced
   entries documented in `NOTICE.md`): CVE id, affected algorithm/protocol
   id, severity, short note, reference URL — only crypto-relevant,
   algorithm-conditional CVEs (e.g. ROCA for RSA keygen, protocol-level
   downgrade CVEs). Inventory gains `vulnerabilities`; CycloneDX output
   gains the standard `vulnerabilities` section linked by `bom-ref`; SARIF
   gains related rule locations. Offline-first: no network fetch in the CLI
   core; a documented refresh workflow updates `data/vulndb.json` only.
2. **VEX emission (§6, 7.1.6, 8.4.1.6, 9.4.1.6).** New
   `cli/cypqcready/emit_vex.py` (CycloneDX VEX document; SPDX counterpart
   documented in `docs/spdx3-guide.md`). Status mapping, conservative by
   design:
   - `affected` — quantum-vulnerable / classically broken asset, with
     `recommendation` = registry `replacement` and IR 8547 deadline;
   - `fixed` — same corpus also contains the replacement primitive;
   - `not_affected` — PQC/hybrid assets (justification:
     quantum-resistant per FIPS 203/204/205);
   - `under_investigation` — low-confidence findings.
   The four CERT-In statuses map 1:1; the mapper is a data table so the
   console parity is trivial.
3. **QBOM profile (Table 8).** The scanner cannot know quantum-device
   metadata, so the QBOM is operator-completed: `--qbom-meta meta.toml`
   accepts model name/version, vendor & origin, license, communication
   protocol, hardware, software dependencies, environmental impact. The
   tool auto-fills **Cryptographic Asset** (the Table 9 asset list) and
   **Vulnerabilities**; emits `cypqcready:qbom:*` properties plus the
   attestation scaffold (item 4). Template shipped as
   `examples/qbom-meta.toml`. Elements the operator does not provide are
   emitted as explicit `unknown` fields — never omitted silently.
4. **Attestations (Table 8/10, 5.3.3.2, 5.4).** `cypqcready sign
   <bom.json>`: canonicalize (stable JSON), compute SHA-256 digest, and —
   when an external signer is available — produce a detached signature
   via the `openssl` CLI (tool lookup is injectable and tested for the
   absence case per repo guidance). Always emit a digest manifest so
   integrity is verifiable stdlib-only. Documented as the tool's
   "digitally sign the document" fulfillment.
5. **Quarterly review workflow (8.4.2.8, 7.1.15).** `cypqcready review
   --previous old-cbom.json --current new-cbom.json` (or `--diff` in scan):
   drift report (added/removed assets, classification changes, CVE deltas),
   days-until-IR-8547-deadline per asset, exit 2 on regressions — a CI gate
   for the mandated periodic review.
6. **Console parity + tests** for every item; docs:
   [docs/cert-in-compliance.md](cert-in-compliance.md) end-user guide
   (CBOM + VEX + QBOM package walkthrough), changelog entries.

Shipped specifics (with deviations from the original sketch):
- `data/vulndb.json` — 12 curated entries (ROCA, Debian PRNG, POODLE,
  DROWN, FREAK, Logjam, Sweet32, RC4 biases, SLOTH, two OpenSSL DH
  reuses, Curveball), each with an explicit applicability condition and
  NVD reference; matched at finding level via algorithm prefixes, TLS
  versions, or cipher-suite regex; aggregated onto assets
  (`vulnerabilityIds`), emitted as the CycloneDX `vulnerabilities`
  section and into the `cypqcready:certin:vulnerabilities` field
  (`none-mapped-by-vulndb` when nothing matches). SARIF enrichment was
  **deferred** — SARIF already carries the rule locations; adding CVE
  links there is polish, not conformance.
- `emit_vex.py` / `CQR.emitVex` — one statement per asset; CycloneDX
  `analysis.state` uses the schema's enum (affected→exploitable,
  under investigation→in_triage, not_affected stays); the CERT-In
  quadruple travels as `cypqcready:vex:status`. **Deliberately no
  affected→fixed upgrade**: the sketched "replacement present in corpus
  → fixed" was dropped — live vulnerable usage is not remediated by a
  replacement elsewhere, and CycloneDX `resolved` would misstate it to
  VEX consumers (the statement's `recommendation` names the replacement
  instead). CVE records ride along without analysis. `recommendation`
  sits at the vulnerability level (the schema forbids it inside
  `analysis` — caught by the official-schema test).
- QBOM: `--qbom-meta qbom.json` (**JSON, not TOML** — same
  stdlib-3.10 decision as cypqcready.json), `--format qbom` emits a
  CycloneDX document whose subject is the quantum system (`device`
  component with `cypqcready:qbom:*` properties) plus the auto-filled
  Table 9 asset list and mapped vulnerabilities; unknowns stay explicit.
  Console Export tab offers VEX + QBOM downloads.
- `cypqcready sign` — SHA-256 digest manifest always; optional detached
  signature via an injectable openssl lookup (absence-case tested; a
  stub-executable test covers the plumbing; the real path was verified
  manually against `openssl dgst -verify`).
- `cypqcready review` — CBOM-vs-CBOM drift (added/removed/changed),
  days-to-IR-8547-deadline table, exit 2 on regressions (new
  vulnerable-class assets, status-rank regressions).

---

## 5. Phase 3 — Adjacent BOMs and advisory integration

**Status: DONE (implemented).** Deviations: AIBOM was dropped to
docs-only by decision (recorded in Phase 0), so Phase 3 shipped the
CSAF emitter, the HBOM/AIBOM linkage documentation, and the CERT-In
advisory ingestion workflow — no AIBOM scaffold.

1. **CSAF advisory (7.1.6, 10.4.1.5) — DONE.** `emit_csaf.py` /
   `CQR.emitCsaf`, `--format csaf`: minimal CSAF 2.0 security advisory
   (validated against the official OASIS JSON schema in CI) derived
   from the same per-asset statuses as VEX — product-status buckets
   (known_affected / known_not_affected / under_investigation),
   mitigation guidance = registry replacement, IR 8547 + NVD
   references, canonical `CSAFPID-####` product ids, deterministic
   tracking id. Publisher block is best-effort (org metadata name,
   `tag:` namespace URI, explicit auto-generated issuing authority);
   status `draft` (the 1.7-era `preliminary` I first guessed is not in
   the schema enum — caught by the schema test). Console Export tab
   offers the download; parity-tested.
2. **AIBOM (Ch. 9) — out of scope by decision** (Phase 0 record);
   linkage documented in the compliance guide instead.
3. **HBOM (Ch. 10) — out of scope, linkage documented:** the compliance
   guide carries the recipe (CBOM as sibling document referenced via
   CycloneDX externalReference/composition; physical facts are
   non-derivable).
4. **CERT-In advisories ingestion — DONE (docs-only, offline-first):**
   the compliance guide documents the subscribe → curate → PR → sync
   workflow for folding CERT-In vulnerability notes into
   `data/vulndb.json`; entries without public CVE records stay out;
   `selftest` guards entry shape.

---

## 6. Scope statement (AIBOM / HBOM)

CyPQCReady is a cryptographic-asset discovery and quantum-readiness tool.
AIBOM and HBOM minimum elements are mostly *not derivable from code*
(model provenance, datasets, physical components). The plan therefore:
(a) fully implements the SBOM and QBOM/CBOM chapters, which overlap the
tool's core; (b) provides signed, standard-format AIBOM/HBOM *scaffolds*
where partial automation is honest; (c) states clearly in README/docs what
is out of scope, mirroring the existing "Scope & honest limitations"
section.

## 7. Success criteria (clause checklist)

- [ ] CBOM/SPDX emitted in SPDX or CycloneDX (7.1.5, 8.4.1.5) — already true
- [ ] Every Table 5 data field present or explicitly `unknown` with a
      documented reason (7.1.4, §4.2)
- [ ] Every Table 9 element present for algorithms, keys, protocols,
      certificates — or `unknown` + limitation note
- [ ] CERT-In-style unique identifier per component (§3.3.2.2) — done
- [ ] `--format vex` with the CERT-In statuses, no false `fixed` (7.1.6, 8.4.1.6) — done
- [ ] `vulndb.json` mapping surfaced in CBOM/VEX (7.1.7, 8.4.1.7) — done
- [ ] QBOM profile covers all Table 8 elements (§8.3) — done
- [ ] Signed BOM + digest manifest (5.3.3.2, 5.4) — done
- [ ] `review` drift command supports the ≥ quarterly cycle (8.4.2.8) — done
- [ ] `validate --profile cert-in` enforces the above in CI — done
- [ ] `--format csaf` advisory validates against the official OASIS
      CSAF 2.0 schema (7.1.6 / 10.4.1.5) — done
- [ ] JS/Python parity holds for every new emitter (repo invariant) —
      done (TestDeepParity + org-metadata case cover CBOM/SPDX/VEX/
      QBOM/CSAF/report)
- [ ] README/docs state exactly which clauses are covered and which are
      operator responsibilities — done (docs/cert-in-compliance.md)
