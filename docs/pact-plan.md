# PACT Adoption Plan — cherry-picking from the HKMA/HKUST PACT Digital Companion

Target documents (local copy under `references/Machine-readable_Manual/`,
**gitignored — see §7 Licensing**):

- `PACT_Digital_Companion_v1_0.json` — machine-readable companion to the
  *PACT Reference Manual* (**P**QC **A**ccountability and **C**ontrolled
  **T**ransition; HKUST + HKMA, November 2026, 117 pages).
- `PACT_Digital_Companion_v1_0.schema.json` — Draft 2020-12 schema for the
  companion, which embeds the complete **PACT Core Data Model v1.0**
  (`urn:pact:core:1.0`) as `$defs/core_dataset_schema`.

**Goal and framing:** CyPQCReady is *not* becoming a Hong Kong compliance
tool. PACT is a management framework for banks; the manual's own disclaimer
states that using it establishes neither regulatory compliance nor
cryptographic security. We take only the pieces that make scanner output
more actionable for any organization running a crypto-migration programme —
business context, dated timing, exceptions, provenance — and leave the
governance workflow to the tools that already own it.

---

## 1. What the two documents contain

| Section | Contents |
|---|---|
| `manual` | Full text of all 117 pages with tables and figure transcriptions (the Reference Manual itself) |
| `catalogue` | 43 entries: 4 pillars, **23 workstream activities**, 7 principles, 5 concepts, 4 pillar reviews. Each activity carries a summary, roles, **accountability rows** (responsibility → intended result → evidence expectation → source page), qualifications and cross-references |
| `core_mapping` | Per activity: which Core record types and field pointers support it — each mapping states its *limitations*, typically "banks keep this in their existing governance/records systems" |
| `example` | A dependency-readiness walkthrough (fictional bank payment connection) using the Core data model: brief → provider response → assessment (`unknown`) → issue → follow-up work item |
| `validation` | Format checks (`date`, `date-time`, `uri`) plus 4 record checks: unique catalogue IDs, mappings resolve into the Core schema, example links resolve, unique native IDs |
| schema `$defs/core_dataset_schema` | **PACT Core Data Model v1.0**: programme, parties, estates, outcomes, components, uses, occurrences, dependencies, packages, work_items, evidence, assessments, decisions, issues — with timing, target, criterion, configuration, mechanism(_set), state, source, assertion, result, execution, condition, approval sub-records |

Two PACT Core design choices map directly onto stances this project already
takes:

- *"Omitted technical facts mean unknown or not collected, never absent,
  safe or passed."* — we already emit explicit `unknown` values (CERT-In
  org fields); PACT generalizes the same honesty.
- *"Private keys, passwords and other secret values are excluded."* — we
  already report key material as findings without emitting contents.

The `occurrence.attribution` vocabulary — `unassigned / proposed /
confirmed / conflicting` — is a clean standard vocabulary for discovery
confidence that we can adopt verbatim.

## 2. Current state vs. PACT concepts

| PACT concept | Core records | CyPQCReady today | Gap |
|---|---|---|---|
| Discovery assertions tied to assets and evidence | `component`, `occurrence`, `state`, `assertion` | findings + aggregated crypto assets; CycloneDX `evidence.occurrences` | small (attribution vocabulary) |
| **Business context of a crypto use** (what it protects, for whom, until when) | `outcome`, `use`, `estate` (owners, protection, consequences, protection_period) | nothing — findings carry file/rule/severity only | **large, high value** |
| **Dated timing model** | `timing`: urgency, `required_start` = deadline − migration_days − contingency_days, `threat_scenario_date`, `resolution: calculated \| unresolved` | roadmap phases with IR 8547 deadlines as free text; no start dates, no urgency | **high value, computable** |
| **Accepted exceptions with expiry** | `issue` (`kind: gap/finding/exception`, safeguards, `expires_at`, decision linkage) | `--fail-on` gate fails on any breach; no accepted-exception concept | **high value for CI** |
| External dependencies and supplier dates | `dependency`: `required_by` vs `supplier_forecast_by` vs `supplier_committed_by`, dated `updates` | nothing | medium |
| Evidence provenance and supersession | `evidence`: source, method, coverage, limitations, period, digest, `supersedes_ref` | `meta` (files scanned/skipped, excludes), per-rule refs, docs-level limitations only | medium |
| Target states and completion criteria | `target`, `criterion` (protection/operation/retirement/records/ownership/adaptability) | roadmap action text + registry `replacement` | medium |
| Governance workflow (who may approve what) | `decision`, `approval`, `condition`, `package`, `work_item`, `party` roles | nothing, deliberately | skip — GRC territory |
| HK Quantum Preparedness Index (QPI) | manual §1, catalogue note | readiness score A–F | skip — HK-specific benchmark |

## 3. Decisions — adopt / adapt / skip

**Adopt (implements something we lack):**

1. Business-context layer: estates / outcomes / uses with match rules that
   attribute scanned findings to what they protect and who owns it.
2. Timing model: required-start dates computed from deadlines minus
   migration + contingency estimates, with explicit `unresolved` when
   inputs are missing, and quantum-threat dates kept as documented
   planning assumptions (PACT: *"quantum-threat dates are approved
   planning assumptions, not predictions"*).
3. Exception register with owner, safeguards and expiry, integrated into
   the CI gate and the quarterly `review` drift gate.
4. Evidence provenance as a formal record (method, coverage, limitations,
   period, digest) with supersession between scans.
5. External-dependency records with the three-date discipline
   (`required_by` / `supplier_forecast_by` / `supplier_committed_by` —
   never conflated; this is the core of the companion's worked example).
6. The `unassigned/proposed/confirmed/conflicting` attribution vocabulary
   and PACT's referential record checks (unique IDs, refs resolve).

**Adapt (use the idea, our own shape):** the programme input file is
*inspired by* PACT Core but simplified to what a scanner can consume
(see Phase B). We do not claim PACT Core conformance; where useful we
offer Phase F's export so banks can fold our output into their own
PACT records.

**Skip (with reasons):**

- **Decisions / approvals / authority workflow, packages, work items,
  parties management** — this is a GRC/change-management system. The
  companion's own `core_mapping` limitations say banks keep these in
  existing governance records; we emit *evidence*, never *authority*.
- **QPI (Quantum Preparedness Index) scoring** — Hong Kong sector
  benchmark; explicitly out of scope per project direction. Our A–F score
  already covers the same "awareness → practical preparedness" arc
  generically.
- **Bundling manual text, catalogue or the companion schema in the
  package** — rights (§7) and the stdlib-only contract. We cite; users
  fetch the original themselves.
- **Multi-programme portfolio management** — out of product scope.

## 4. Phases

Hard constraints (identical to `docs/cert-in-compliance-plan.md`):
stdlib-only CLI; byte-parity console ↔ CLI (`TestDeepParity` extended per
phase); `data/` is the source of truth, synced by `scripts/sync_data.py`;
deterministic outputs (`--now`); exit-code contract 0/1/2; every phase
ships with tests covering happy path, edge cases and error handling.

### Phase A — PACT feature map + docs (≈ 0.5 day)

**Status: DONE (commit `96a241d`).**

- `data/pact-map.json`: machine-readable map of the 23 PACT activities to
  the tool features that contribute evidence for each (mirrors the
  `certin-map.json` pattern; synced to `cli/cypqcready/data/` and console
  bundle). Written in our own words — no manual text copied.
- `docs/pact-companion.md`: what we adopt, what we don't, the programme
  file format, and an activity → evidence map (generated from
  `pact-map.json`).
- Report gains a short "PACT contribution" section (same pattern as the
  CERT-In conformance section) driven by `pact-map.json`.
- `NOTICE.md`: attribution for the framework (HKUST/HKMA, November 2026),
  no redistribution.

### Phase B — Programme context + attribution (≈ 2–3 days) — the core pick

**Status: DONE (commit `1bd18ac`).**

- New optional input file (e.g. `pact-programme.json`, `--programme <path>`
  or auto-discovered next to the target; JSON keeps stdlib-only):
  - `estates`: id, title, owner, scope, exclusions
  - `outcomes`: id, title, owner, protection, consequences,
    protection_period
  - `uses`: id, title, estate_ref, outcome_refs, purpose, and **match
    rules** (path globs and/or rule ids) that bind findings to uses
  - `dependencies`: id, use_refs, controller (party), internal owner,
    required capability, `required_by` / `supplier_forecast_by` /
    `supplier_committed_by`, constraints, dated updates
- Attribution engine: finding/asset → use → estate via match rules;
  unmatched findings stay `unassigned` (PACT vocabulary, not an error).
- Outputs: per-estate/per-use section in the markdown report; CBOM
  component properties (`cypqcready:pact:*`); `pact` block in inventory.
- `cypqcready validate --profile pact` for the programme file: hand-rolled
  referential checks mirroring PACT's record checks (unique IDs, refs
  resolve, ISO dates, `use → estate`/`outcome` integrity). Explicit
  unknowns stay legal.
- Console parity: same parser in `core.js`, per-estate dashboard/report
  rendering.

### Phase C — Dated roadmap (timing model) (≈ 1–2 days)

**Status: DONE (commit `caf5487`).** Scope note: timing inputs are
programme-file only (the plan's "or CLI" alternative was dropped —
planning assumptions belong in the reviewed programme file, and the
console inherits them via programme drops).

- Roadmap data gains a structured `deadlineDate` (ISO, nullable — Phase 0
  and 1 stay non-dated) alongside the human-readable string.
- New inputs (programme file or CLI): `migration_days` and
  `contingency_days` per phase or per classification; optional
  `protection_required_by` overrides; `threat_scenario_date` as a
  documented assumption.
- Compute `required_start = deadline − migration_days − contingency_days`
  and a derived urgency; emit `resolution: calculated | unresolved`
  (unresolved when estimates are missing — never silently zero).
- Surface in report roadmap and CBOM annotations; document in
  `docs/readiness-methodology.md` that urgency, migration difficulty,
  required start and delivery order are distinct quantities (PACT
  qualification).

### Phase D — Exception register in the gate (≈ 1–2 days)

**Status: DONE (commit `17a7c5d`).**

- Exception records (in the programme file or a dedicated list): scope
  (rule id / algorithm / fingerprint), owner, safeguards, `expires_at`,
  optional decision reference (free-text pointer into the bank's own
  governance records — we do not model approvals).
- `--fail-on` honors only *active* exceptions; expired or undated ones
  re-flag. `review --previous --current` flags exceptions that expired
  between scans.
- Exceptions surface in report, CBOM annotations and VEX-style statuses.

### Phase E — Evidence record + supersession (≈ 1 day)

**Status: DONE.** Note: the JS/tests/review side landed inside the
Phase F commit; the Python engine/report/CBOM side is the follow-up
"Phase E" commit — see `logs/2026-12-23-pact-phases-a-f.md`.

- Inventory gains a formal evidence block: method (static regex /
  semgrep), coverage (files scanned/skipped, skipped extensions, binary
  count), limitations (existing honest-limits text), collected_at,
  content digest.
- `review` marks the prior scan's evidence as superseded
  (`supersedes_ref` concept) and dates the drift it reports.

### Phase F (optional capstone) — `--format pact-core` (≈ 2–3 days)

**Status: DONE (commit `9f6ff8e`).** Deliberate omissions vs the
published model (verified against its conditional requirements):
no `issues` family, no dependency update logs, no `digest` — the model
demands accept-decision/criterion/readiness-record/sha256 constructs
this tool does not produce; both are described in the dataset
description and stay authoritative in CyPQCReady's own outputs.

- Emit a PACT Core v1.0-shaped dataset: components + occurrences from
  assets/findings (attribution per rule confidence: proposed/confirmed;
  unmatched = unassigned), configurations + mechanism sets from
  cryptoProperties, estates/outcomes/uses from the programme file,
  dependencies, issues/exceptions, timing.
- Producers are our own code; test-time structural validation runs
  against the schema from `references/` **when present locally** and
  skips when absent, so tests stay hermetic on any machine and nothing
  copyrighted is committed or shipped.
- Value: banks running PACT get a drop-in contribution to their programme
  records without us becoming a GRC tool.

Sequencing: **A → B → C → D → E → (F)**. B and C deliver the most user
value; A is quick context that makes the rest legible.

## 5. Verification per phase

- Unit tests: attribution matching (globs, rule ids, unmatched),
  timing arithmetic incl. unresolved paths, exception expiry logic
  (active/expired/undated), programme-file validation errors.
- Parity: `TestDeepParity` extended to every new emitter/section.
- Sync: `scripts/sync_data.py --check` covers `pact-map.json`.
- Determinism: fixed-clock byte-identical reruns.
- Hermeticity: no network, no host tools; Phase F validation skips
  cleanly without the local reference copy.

## 6. Out of scope (recap)

Decisions/approvals workflow, packages, work items, parties management,
QPI scoring, HK-conformance profile, redistribution of manual text or
schema, new runtime dependencies.

## 7. Licensing constraint (verified)

The manual is **© November 2026 HKUST and HKMA, All Rights Reserved**.
`references/` is gitignored (checked), so the copied companion stays
local-only. Rules that follow for every phase:

- Never commit or ship the companion JSON, its schema, or manual text —
  including inside test fixtures or data bundles.
- Derived artifacts (`pact-map.json`, programme-file schema, docs,
  report sections) are written in our own words and cite the published
  manual by name and date; users download the original from HKMA/HKUST
  themselves.
- The embedded PACT Core schema may be read locally for Phase F test-time
  validation, with a clean skip when the file is absent.
