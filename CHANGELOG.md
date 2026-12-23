# Changelog

All notable changes to this project are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Keep this file high-level: one bullet per user-visible change, grouped under the
right heading. Record the blow-by-blow detail (commands, diffs, reasoning) in
`DETAILED_CHANGELOG.md` instead.

## [Unreleased]

## [0.2.1] — 2026-12-23

### Added

- **Plausible analytics on the hosted deployment only.** The GitHub
  Pages version of the console now counts anonymous, cookieless page
  views via Plausible. The loader is injected at runtime and gated on
  the project's Pages host (`cqrIsHostedDeployment` — exact
  `cyfinoid.github.io` match): local `file://`/localhost usage, fork
  deployments and the CLI never contact plausible.io. The
  `console-smoke` CI audit was extended to enforce the gate (no
  absolute `src`/`href` attributes may appear; the loader must stay
  runtime-injected and host-gated), and an e2e test covers the gate's
  truth table including suffix-spoofed hostnames.

### Fixed

- **Release pipeline: two CI fixes for the 0.2.1 release.** The uv
  post-publish smoke test passed `--extra-index` to `uv tool install`,
  which uv does not accept (its flag is `--extra-index-url`; the uv-native
  `--index` already resolves *in addition to* the default PyPI index).
  Any TestPyPI dry run reaching this step therefore burned all 5
  attempts (4 retries) on a deterministic CLI error and failed the job
  even though the publish itself and the pip verification had passed. The uv step now uses only
  `--index https://test.pypi.org/simple/` + `unsafe-best-match`, with the
  default index (PyPI) consulted alongside TestPyPI as intended.
  Separately, dispatch-mode dry runs whose version input differs from
  the committed version (e.g. `0.2.0.dev1`) failed the version-sync
  tests because the dispatch rewrite left the generated console bundle
  stale; the dispatch step now regenerates the artifacts
  (`scripts/sync_data.py`) after the rewrite, with a staleness check and
  a bundle-version guard.

## [0.2.0] — 2026-12-23

### Added

- **PACT adoption plan** — reviewed the HKMA/HKUST *PACT Digital
  Companion* (machine-readable PACT Reference Manual + embedded PACT
  Core Data Model v1.0, local copy under gitignored `references/`) and
  sequenced what CyPQCReady should and should not take from it:
  adopt a business-context layer (estates/outcomes/uses with
  attribution match rules), a dated required-start timing model
  (deadline − migration − contingency, explicit `unresolved`), an
  exception register with expiry integrated into the CI/drift gates,
  formal evidence provenance with supersession, and the three-date
  supplier-dependency discipline; skip the governance workflow
  (decisions/approvals/packages), HK QPI scoring, and any
  redistribution of manual text or schema (manual is All Rights
  Reserved). Plan, phases and verification: `docs/pact-plan.md`.
- **PACT programme context + attribution (plan Phase B).** New
  `--programme` flag (auto-discovered `pact-programme.json`) declares
  estates, outcomes, uses (with path/rule match rules) and external
  dependencies; every finding and crypto asset is attributed to what it
  protects — unmatched findings stay explicitly `unassigned`, never
  guessed. The inventory gains a `pact` block (per-estate
  findings/assets/severity counts, per-use counts, dependency
  `forecastLagDays` = forecast − required-by, per-asset attribution), the
  report gains a "PACT programme context" section (estate table +
  three-date dependency table, `+15d`-style lag), CBOM components gain
  `cypqcready:pact:estate/use/outcomes` properties and the target gains
  `cypqcready:pact:dataset`. New `cypqcready validate --profile pact`
  CI gate (unique dataset-wide IDs, referential integrity, real calendar
  dates, enums, glob sanity). Console engine mirrors everything
  byte-identically (new e2e programme parity test); drops of
  `pact-programme.json` alongside sources apply it in the browser too.
  Example + guide: `examples/pact-programme.example.json`,
  `docs/pact-companion.md`.
- **PACT activity map + report section (plan Phase A).** New
  `data/pact-map.json` maps all 23 PACT workstream activities to the tool
  features that contribute evidence for each (17 of 23; governance,
  approvals, feasibility, capability exercises honestly contribute
  nothing). The readiness report gains a "PACT programme contribution"
  section driven by the map, mirrored byte-identically in the console
  engine; `selftest` validates the map's integrity (unique IDs, pillar
  coverage, defined feature tokens); `NOTICE.md` records the
  referenced-not-redistributed licensing position.

- **PACT dated roadmap (plan Phase C).** Roadmap phases carry structured
  IR 8547 deadlines and, when the programme file declares `timing`
  (global or per-phase `migrationDays`/`contingencyDays`/`urgency`, plus
  a `threatScenarioDate` planning assumption), a computed required-start
  date: `deadline − migration − contingency`. Without estimates the phase
  stays explicitly `unresolved` — never silently zero; contingency always
  echoes explicitly in the computed line. Urgency is per-phase
  (defaults from the phase's protection role, overridable). Surfaced as
  report timing lines, the CBOM's `cypqcready:pact:roadmapTiming` /
  `cypqcready:pact:threatScenarioDate` target properties, the inventory's
  normalised `pact.timing` echo, and the console roadmap. Methodology
  documented (urgency ≠ migration difficulty ≠ required start ≠ delivery
  order). Byte-parity extended (e2e programme parity covers the timing
  path); example programme now exercises the full timing format.

- **PACT exception register in the gates (plan Phase D).** Programme file
  `exceptions` declare accepted departures (scope by rule ids and/or
  paths, owner, safeguards, expiry, free-text decision reference into
  your own governance records). `--fail-on` honours only *active*
  exceptions — expired or undated ones always re-flag — and the stderr
  policy line reports suppressed counts; the quarterly `review` reports
  the register from the CBOMs and fails (exit 2) when exceptions expired
  since the previous review. The inventory `pact` block carries the
  register grouped by status with covered finding/asset counts and
  per-asset active-exception ids; the report gains an Exceptions table;
  CBOM components fully covered by an active exception gain
  `cypqcready:pact:exception` and the target gains
  `cypqcready:pact:exceptions{Active,Expired,Undated}`
  (`…ExpiredIds` when non-empty). Status is recorded as of the scan date
  in outputs; the gate evaluates at run time. Byte-parity extended
  (e2e programme parity covers the register).

- **PACT evidence record + supersession (plan Phase E).** Every scan now
  carries a formal, dated evidence record — method (static regex vs
  semgrep import, auto-detected), coverage (files scanned/skipped,
  skipped extensions, binaries), the four standing limitations of static
  analysis, collection time, and a content fingerprint (the same
  fingerprint the CBOM serial uses) — independent of any programme
  file. It surfaces as a "Scan evidence" report section and as
  `cypqcready:pact:evidence{Method,Collected,Fingerprint}` properties on
  every CBOM target component. `cypqcready review` reads those
  annotations and dates the supersession: "previous `<fp>` (collected)
  superseded by current `<fp>` (collected)", degrading deterministically
  for pre-Phase-E documents. Byte-parity extended (e2e parity covers the
  record and annotations).

- **PACT Core 1.0 export (plan Phase F, capstone).** New
  `cypqcready scan --format pact-core` (console Export tab too) emits a
  `urn:pact:core:1.0`-shaped dataset: the programme record, parties
  synthesized one-per-distinct-owner-string (roles reflect where each
  appears; the scanner is its own organisation party), estates /
  outcomes / uses / dependencies from the programme file, every crypto
  asset as a component with typed `crypto` details (algorithm /
  protocol / certificate / related_crypto_material) and one recorded
  state, and every finding as an occurrence with a `present` assertion
  backed by the scan evidence record. Occurrence attribution is always
  `proposed` — static analysis never claims confirmed runtime
  behaviour; unknown required strings are explicit `Not recorded`.
  Accepted exceptions are summarised in the dataset description instead
  of being exported as issues, and dependency update logs stay out of
  the export: the PACT Core issue/readiness models require
  accept-decision, criterion and evidence links this tool deliberately
  does not model (verified against the published schema's conditional
  requirements and semantic rule R10). Byte-parity extended (e2e
  programme parity covers the export); the emitted dataset validates
  against the published model in CI when the local reference copy and
  the optional `jsonschema` test dependency are available.

### Changed

- **Release engineering: version single-source-of-truth.** The console
  previously hardcoded `0.1.0` in ten places (`core.js`, footer);
  `scripts/sync_data.py` now injects the release version from
  `cli/pyproject.toml` into the bundle (`CQR.VERSION` / footer), so a
  version bump is one edit and CLI↔console versions can never drift.
  Version 0.2.0.
- **Console restyled with sbomplay's design system** (hand-rolled CSS —
  no framework, no npm, offline-safe): adopted the cyfinoid/sbomplay
  palette as theme variables (light default `#fafafa/#ffffff/#f5f5f5`
  with dark `#121212/#1e1e1e/#2a2a2a` via `[data-theme]`), severity
  tokens (critical red `#d63c53`, high dirty-yellow `#b6a189`, medium
  yellow `#fdcb52`, low green), borderless soft-shadow cards, rounded
  table wrappers with tertiary header fills, solid 12px-radius
  classification/severity badges, green primary buttons with hover
  lift, 2px-border form controls with green focus rings, left-border
  accent roadmap phases, and sbomplay's bold+underline active-nav
  treatment. Sen font used when installed locally, system stack
  otherwise (no Google-Fonts import — the console stays fully offline
  from `file://`). New light/dark toggle in the nav (inline pre-paint
  init, `localStorage` persistence wrapped in try/catch, theme-only
  storage). All element IDs, classes used by the engines and e2e
  selectors preserved; screenshot regenerated.

- **Console UI simplified to a one-page layout** (sbomplay-style): the

  five display-toggled tabs became always-rendered sections reached by a
  pill anchor-nav; the loader card lost its three paragraphs of token
  prose (one line now) and pairs the GitHub input with a compact
  dropzone; the token field, max-files and quota check moved into a
  collapsible "GitHub token" card (open by default — the token is
  required for repo scans). Every element ID and workflow is preserved,
  so the e2e suite needed only a load-signal fix: scans now set
  `body[data-loaded="1"]` and tests wait on that instead of a selector
  that is statically present. README screenshot regenerated.

- **CERT-In v2.0 Phase 3 — CSAF 2.0 advisories + linkage docs.**
  `cypqcready scan --format csaf` emits a minimal CSAF 2.0 security
  advisory validated against the official OASIS JSON schema: one
  vulnerability per crypto asset with product-status buckets mirroring
  the CERT-In VEX statuses, mitigation guidance (registry replacement),
  IR 8547 + NVD references, canonical `CSAFPID-####` product ids, and a
  deterministic tracking id. Console Export tab gains the CSAF
  download; byte-parity extended. Docs: `docs/cert-in-compliance.md`
  gains the CSAF section, the HBOM/AIBOM linkage recipes
  (externalReference/composition patterns), and the CERT-In advisory
  ingestion workflow for `vulndb.json`. This completes all three plan
  phases (AIBOM remains docs-only by decision).
- **CERT-In v2.0 Phase 2 — VEX, vulndb, QBOM, signing, quarterly review.**
  `cypqcready scan --format vex` emits one VEX statement per crypto asset
  with the CERT-In statuses (§6/7.1.6: not affected / affected / fixed /
  under investigation; CycloneDX `analysis.state` carries the mapped
  enum, the guideline vocabulary rides on `cypqcready:vex:status`).
  New curated offline `data/vulndb.json` (12 algorithm-conditional CVEs
  with explicit applicability conditions + NVD references) maps onto
  findings/assets and surfaces as the CycloneDX `vulnerabilities`
  section (7.1.7/8.4.1.7). `--format qbom --qbom-meta qbom.json` emits a
  CERT-In Table 8 quantum-system profile with the auto-filled Table 9
  asset list (operator facts unknown-marked). `cypqcready sign` attaches
  a SHA-256 digest manifest plus an optional openssl detached signature
  (5.3.3.2/§5.4). `cypqcready review --previous X --current Y` diffs two
  CBOMs with days-to-IR-8547-deadline and exits 2 on regressions
  (8.4.2.8 quarterly gate). `selftest` validates vulndb integrity.
  Console parity extended: VEX/QBOM emitters mirrored in `core.js` and
  offered in the Export tab. Guide: `docs/cert-in-compliance.md`.
- **CERT-In v2.0 CBOM conformance (Phase 0 + Phase 1)** — the tool now
  emits the CERT-In Table 5 §4.2 SBOM data fields on every crypto asset
  (supplier, patch status, EOL date derived from IR 8547 deadlines,
  criticality, usage restrictions, … explicit `unknown` where static
  analysis cannot know), the full Table 9 crypto-asset elements (parsed
  X.509 subject/issuer/validity/signature-algorithm/public-key with bom-ref
  cross-references, key sizes, TLS protocol versions + cipher suites,
  algorithm mode + crypto-functions), §3.3.2.2 unique identifiers
  (`pkg:supplier/…`, Table 3 style), §3.1/§3.2 SBOM level/classification
  (`--bom-level/--bom-class` → CycloneDX `metadata.lifecycles` + SPDX
  `sbomType`), and 8.4.2.4 implement-vs-use roles. New:
  `--supplier/--author/--namespace/--license/--component-version` flags +
  `cypqcready.json` project config,
  `cypqcready validate --profile cert-in` CI gate, a CERT-In conformance
  report section, `data/certin-map.json` clause map, and a stdlib-only
  X.509/key parser (`asn1min.py`). Console engine mirrors everything —
  byte-parity extended to org-configured emission. Clause map & scope:
  `docs/cert-in-compliance-plan.md`.
- `docs/cert-in-compliance-plan.md` — gap analysis and phased plan for
  CERT-In *Technical Guidelines on SBOM, QBOM & CBOM, AIBOM and HBOM
  v2.0* (09.07.2025): maps every tool-relevant clause (Table 5 SBOM data
  fields, Table 9 crypto-asset elements, PURL unique identifiers, VEX,
  QBOM profile, attestations, quarterly review) to current capability and
  sequences the work into three phases with a clause-level checklist.
- **TestPyPI dry runs via `workflow_dispatch`** (`release-pypi.yml`, pattern
  from cyfinoid/keychecker): manual trigger with a `version` input (e.g.
  `0.1.1.dev0`) rewrites the version in `cli/pyproject.toml` before build and
  publishes **only** to TestPyPI — production `pypi` is now gated to tag
  pushes, so a manual run can never reach PyPI and dry runs no longer need
  throwaway tags.
- **Post-publish install verification** in `release-pypi.yml` (both indexes):
  the exact uploaded version is installed back off the index with pip and
  uv, then `cypqcready --version` + `selftest` must pass and match — catches
  broken/mismatched uploads before a human notices. Includes a small retry
  loop for index CDN propagation. pipx deliberately skipped: pipx ≥1.19
  resolves through uv, so it adds no second resolver beyond the uv pass
  (upstream makes its pipx pass meaningful via exact pin +
  `unsafe-best-match` — the uv invocation run directly here).
- **Least-privilege token permissions** in `release-pypi.yml`: top-level
  `permissions: {}` (no default) with `contents: read` per job — matches
  the keychecker hardening pattern.
- `docs/publishing.md` — workflow_dispatch dry-run instructions and the
  post-publish verification step.

### Fixed

- **Injection vectors in the console inventory table** (`console/js/app.js`):
  `algorithm.classicalBits` and `algorithm.nistCategory` were interpolated
  into `innerHTML` **unescaped**, so a malicious imported/pasted inventory
  JSON could inject markup into the page. The inventory table and overview
  severity bars are now built with DOM nodes (`createElement`/`textContent`)
  instead of innerHTML string concatenation — every rendered value is an
  inert text node. Also clears both CodeQL "DOM text reinterpreted as
  HTML" alerts. DOM structure/classes unchanged — 19/19 e2e tests pass.

- **ci was red on every push** (`test` jobs erroring in `TestDistribution`
  setup — it had never been green): the distribution tests' build-
  availability guard used `find_spec("build")`, which false-positives on
  the in-tree `cli/build/` directory that the selftest step's
  `pip install ./cli` leaves behind — `python -m build` then ran that
  namespace directory instead of the build package and exited 1, failing
  the job (fail-fast cancelled the other matrix legs, so it looked
  3.10-specific; it wasn't). Fixed by installing `build` +
  `setuptools>=77` in ci (so the distribution tests now actually run and
  audit the artifacts on every push) and making the guard import
  `build.__main__`, which only succeeds for the real package.
- `cypqcready.__version__` — the CLI `--version` (and the version embedded
  in CBOM/SPDX/SARIF/report output) is now resolved at import time from
  installed-distribution metadata, falling back to `cli/pyproject.toml` in
  source trees; it was a hardcoded `0.1.0` constant that silently went
  stale on every release bump. Guarded by a new packaging test.

- **Selective GitHub repo scanning** (console gh-loader): a GitHub token is
  now **mandatory** and big repositories are no longer downloaded whole.
  A tree listing plus pointed code-search queries rank crypto-relevant
  files (search hits → crypto-named paths → configs → general fill), the
  ranked plan is shown for **explicit confirmation** before fetching
  (cap default 300, adjustable 25–1000), and fetches can be cancelled
  mid-run.
- **GitHub Pages deployment for the web console** (`deploy-pages.yml`):
  deploys `console/` on `console/`-affecting changes, gates on fresh data
  bundles (`sync_data.py --check`) and the offline-capability audit; needs
  one-time "Source: GitHub Actions" enablement in repo settings.
- **Claims audit** (under-promise, over-perform pass): replaced
  approximations with measured figures (31 built-in rules, 22 semgrep
  rules, 104 registry parameter sets) and removed one unverifiable claim
  (TestPyPI database wipes).
- **PyPI Trusted Publishing** for the Python CLI: `release-pypi.yml` builds
  `cli/` on version tags, audits that artifacts contain **only** the
  `cypqcready` package, and publishes via OIDC (`id-token: write`, PEP 740
  attestations) — no API tokens.
- Self-contained, installable CLI distribution: package-specific README and
  vendored LICENSE (with drift guard), SPDX license expression
  (PEP 639), explicit `include = ["cypqcready*"]` package filter, project
  URLs, and artifact-boundary packaging tests.
- `docs/publishing.md` — one-time pending-publisher setup, release flow,
  and local dry-run instructions.

- **CyPQCReady 0.1.0** — post-quantum readiness platform: crypto asset
  discovery, IR 8547 classification, and CBOM generation.
  - Fully client-side web console (`console/`): scans a GitHub repo you
    point it at (branch/subdir; optional no-scope token just to raise the
    API quota) or local files / semgrep/SARIF/CBOM JSON imports; dashboard,
    inventory, findings, 5-phase roadmap, and one-click exports; zero
    dependencies, works offline from `file://`.
  - `cypqcready` CLI (Python, stdlib-only): `scan` (table/json/cbom/spdx/
    sarif/report, `--fail-on` CI gate, deterministic outputs),
    `import-semgrep`, `validate`, `selftest`.
  - CycloneDX **1.7** and 1.6 CBOM emission with `cryptoProperties`,
    `evidence.occurrences`, and deterministic serial numbers; outputs
    validate against the official CycloneDX JSON schemas.
  - SPDX **3.0.1** JSON-LD emission with crypto assets on the standard
    `extension_CdxPropertiesExtension` mechanism and SPDX CAL references.
  - SARIF 2.1.0 output for GitHub code scanning.
  - Semgrep rule packs (`semgrep/`) with a CBOM-ready `metadata.cypqcready`
    contract for Python/JS/TS/Java/Go/C/C#/Ruby/PHP + config files.
  - Algorithm registry (~100 parameter sets) with NIST CSOR OIDs, IR 8547
    transition statuses, classical bits, and NIST PQC categories; SPDX CAL
    cross-references (CC0).
  - Deterministic Python↔JS engine parity, enforced by Playwright e2e tests
    (byte-identical inventory/CBOM/SPDX/SARIF/report).
  - Demo corpus (`examples/demo-app`), docs suite, CI workflow.

### Changed

- `cli/pyproject.toml` modernized: PEP 639 license expression
  (`setuptools>=77`), package-local `README.md` (the previous
  `../README.md` reference broke builds from the monorepo subdirectory).
