# Detailed Changelog

The long-form companion to `CHANGELOG.md`. Where `CHANGELOG.md` says *what*
changed in one line, this file records *why* and *how* — enough for a future
reader to audit, reproduce, or roll back any change without re-deriving it.

Add a new entry (newest first) for every meaningful change. Use the template
below; drop sections that genuinely don't apply.

---

## 2026-12-23 — release-pypi: fix uv index flag in TestPyPI post-publish verification

**Summary:** The `Verify installation from TestPyPI` step of
`.github/workflows/release-pypi.yml` failed on every `workflow_dispatch`
dry run even though the OIDC publish and the pip smoke test had both
succeeded. The uv pass passed `--extra-index https://pypi.org/simple/` to
`uv tool install`; uv has no such flag, so the command died with
`error: unexpected argument '--extra-index' found` before any network
activity, the `install_with_retries` helper retried it 5× (15 s apart,
~1 min; mislabelled as "index may still be propagating"), and the job
went red. The uv step now
runs `uv tool install --index https://test.pypi.org/simple/
--index-strategy unsafe-best-match cypqcready==$EXPECTED` — one index flag,
because uv's `--index` adds an index *in addition to* the default index
(PyPI), which is exactly the {TestPyPI, PyPI} set the old pip-style pair
intended. A comment in the workflow records the flag semantics and the
uv version they were verified against, so the pip-style `--extra-index`
doesn't get reintroduced.

**Symptom (CI log):** pip pass green ("pip verification passed (installed:
0.2.0)"), then the same `error: unexpected argument '--extra-index' found`
from uv on every retry (its own tip pointed at `--extra-index-url`), then
`install failed after 5 attempts`. Trusted publishing itself was
innocent — the wheel was on TestPyPI and installable.

**Why one flag instead of `--extra-index-url`:** the minimal fix (rename
`--extra-index` → `--extra-index-url`) would work but uses a flag uv
already marks deprecated, and it double-lists PyPI (`--index` adds TestPyPI
to the default PyPI; `--extra-index-url pypi` adds PyPI again). Verified
against local uv 0.10.12 `uv tool install --help` — index options are
`--index` / `--default-index` (new-style) and deprecated pip-compat
`--index-url` / `--extra-index-url`; no `--extra-index` exists. The
runner's usage line in the failing log (`uv tool install --index <INDEX>
--extra-index-url <EXTRA_INDEX_URL> <PACKAGE>`) matches that help text,
so the same flags apply there. With
`unsafe-best-match` the designation (default vs added) is irrelevant —
best version across all indexes — so the uv pass still resolves the exact
pin `==0.2.0` off TestPyPI alongside PyPI, matching the pip pass's index
set (pip: TestPyPI primary + PyPI extra).

**Commands:**
- Reproduce locally: `uv tool install --index https://test.pypi.org/simple/ --extra-index https://pypi.org/simple/ --index-strategy unsafe-best-match cypqcready==0.2.0` → same `unexpected argument` error as CI.
- Verify fix end-to-end against TestPyPI (with `UV_TOOL_DIR`/`UV_TOOL_BIN_DIR` redirected to `/tmp/opencode`): `uv tool install --index https://test.pypi.org/simple/ --index-strategy unsafe-best-match cypqcready==0.2.0` → `+ cypqcready==0.2.0`, executable runs, `cypqcready --version` → `cypqcready 0.2.0`, `cypqcready selftest` OK, then `uv tool uninstall cypqcready`.
- Workflow validation: `yaml.safe_load` parse + `bash -n` over all 10 embedded `run:` scripts (system python lacked pyyaml; scratch venv at `/tmp/opencode/verify-venv`); `shellcheck -S warning -s bash` on the extracted changed step → clean.

**Verification:** local before/after reproduction (broken flag errors out;
fixed flag installs the exact 0.2.0 wheel from TestPyPI and passes
`--version` + `selftest`); YAML + `bash -n` + shellcheck clean;
`aidc-scan` clean (semgrep + gitleaks; no other scanners in scope).

**Notes:** The production `publish-pypi` verify step was never affected —
it installs with the default index only and never passes extra-index
flags. Left as-is (deliberate, not forgotten): the `install_with_retries`
helper cannot distinguish deterministic CLI usage errors from transient
CDN propagation, so a bad flag still burns ~1 min of retries before
failing; exit codes don't discriminate at all (clap, pip and uv
usage/network errors all exit 2 — verified), so a fix would need fragile
stderr matching. Worth revisiting only if this bites again — the flag is
now correct and guarded by a comment.

---

## 2026-12-22 — docs: PACT adoption plan (HKMA/HKUST Digital Companion review)

**Summary:** Reviewed the two documents the user copied from the HKMA/HKUST
*PACT* framework into `references/Machine-readable_Manual/` (gitignored):
`PACT_Digital_Companion_v1_0.json` (117-page manual text + 43-entry
catalogue: 4 pillars / 23 activities / 7 principles / 5 concepts / 4 pillar
reviews, with per-activity accountability rows and Core mappings) and
`PACT_Digital_Companion_v1_0.schema.json` (Draft 2020-12 companion schema
embedding the full PACT Core Data Model v1.0, `urn:pact:core:1.0` — 14
record families). Wrote `docs/pact-plan.md`, modeled on
`docs/cert-in-compliance-plan.md`, mapping PACT concepts onto current
CyPQCReady state and sequencing six phases.

**Why this framing:** the user explicitly does *not* want HK compliance;
the goal is to cherry-pick what makes scanner output more actionable for
any organization. The manual's disclaimer (use establishes neither
compliance nor security) matches the project's honest-limits stance, and
PACT Core's data philosophy ("omitted facts mean unknown, never absent,
safe or passed"; no secret material in records) matches existing stances
(explicit CERT-In `unknown`s; keys reported without contents).

**Key decisions (adopt / adapt / skip):**
- *Adopt:* business-context layer (estates/outcomes/uses + attribution
  match rules — findings currently carry no business context); dated
  timing model (`required_start = deadline − migration_days −
  contingency_days`, `resolution: calculated|unresolved`, threat dates as
  documented planning assumptions); exception register with
  owner/safeguards/`expires_at` integrated into `--fail-on` and the
  `review` drift gate; formal evidence provenance with `supersedes_ref`
  semantics between scans; dependency three-date discipline
  (`required_by` / `supplier_forecast_by` / `supplier_committed_by`, the
  core of the companion's worked example); the
  `unassigned/proposed/confirmed/conflicting` attribution vocabulary and
  PACT's referential record checks.
- *Skip:* decisions/approvals/authority workflow, packages, work items,
  parties management (GRC territory — the companion's own `core_mapping`
  limitations say banks keep these in existing systems; we emit evidence,
  never authority); HK QPI scoring (HK-specific benchmark);
  redistribution of manual text/catalogue/schema.
- *Licensing (verified):* manual is © November 2026 HKUST and HKMA, All
  Rights Reserved; `git check-ignore` confirms `references/` is
  gitignored, so the companion stays local-only. All derived artifacts
  (`data/pact-map.json`, docs) are written in our own words and cite the
  published manual; Phase F test-time schema validation reads the local
  copy only when present and skips cleanly otherwise (hermeticity).

**Phases (docs/pact-plan.md §4):** A — `data/pact-map.json` (23
activities → tool features, `certin-map.json` pattern) + `docs/pact-companion.md`
+ report section + NOTICE attribution (≈0.5d); B — programme context file
(`pact-programme.json`: estates/outcomes/uses/dependencies + match rules)
with attribution engine, CBOM `cypqcready:pact:*` properties, per-estate
report, `validate --profile pact` hand-rolled referential checks, console
parity (≈2–3d, highest value); C — dated roadmap (`deadlineDate` in
roadmap data, timing inputs, urgency + `required_start`, explicit
unresolved; methodology doc updated) (≈1–2d); D — exception register in
the gates (≈1–2d); E — evidence block + supersession in `review` (≈1d);
F — optional `--format pact-core` PACT Core-shaped export (≈2–3d). Both
engines (CLI + `console/js/core.js`) per phase; `TestDeepParity`
extended; stdlib-only and determinism constraints unchanged.

**Commands run (exploration):** `git check-ignore -v references/…`
(gitignored, verified); Python inspection of both JSON documents (catalogue
inventory, `core_mapping` 23 mappings, example dataset/links/walkthrough,
`validation` record checks, `core_dataset_schema` $defs: occurrence,
component, timing, dependency, mechanism_set, evidence, issue); read of
`engine.py` ROADMAP (deadlines are free-text — Phase C adds structured
`deadlineDate`), `emit_report.py`, `docs/cert-in-compliance-plan.md`
(style template), `CHANGELOG.md`/`DETAILED_CHANGELOG.md` (format).

**Verification:** docs-only change — no behavior, no dependencies, no
security surface; `aidc-scan` run on the diff; diff self-reviewed against
the pre-completion checklist (no code paths touched; intent statements in
the plan match repo constraints: stdlib-only, byte parity, data/ sync,
determinism, exit-code contract).

---


**Summary:** Fixed the two code-scanning alerts "DOM text reinterpreted as
HTML" (#3 `app.js` overview severity bars, #4 inventory table) by replacing
innerHTML string-building with DOM-node construction (`createElement` +
`textContent`, via a small `elt()` helper). The rewrite also removed two
genuinely unescaped interpolations the string version had: `algorithm.classicalBits`
and `algorithm.nistCategory` (alert #4's snippet) went into `innerHTML` raw,
so an imported/pasted inventory JSON with markup in those fields could
inject HTML into the page — a real vector, not just lint noise.

**Scope discipline:** the demo-corpus CodeQL alerts (#1 weak algorithm
AES-ECB, #2 RSA-1024 in `examples/demo-app/app/payments.py`) were NOT
"fixed" — that corpus is deliberately vulnerable by design (scanner
fixture; semgrep suppressed inline via `# nosemgrep`, gitleaks via
`.gitleaksignore`). Correct handling is CodeQL dismissal (reason
`used_in_tests`) or a default-setup path exclusion `examples/**` — no
inline suppression mechanism exists for CodeQL on Python. Not done from
here: needs repo admin (UI or `gh api` with a `security_events` token).

**How:** `elt(tag, className, text)` helper (textContent-only, className
set when provided); `renderOverview` severity block and `renderInventory`
now build `div`s/`tr`/`td` and append; the no-matching-assets fallback row
and all CSS classes (`sev-row`, `sev-label sev-*`, `sev-bar`, `sev-fill`
+ `style.width`, `sev-count`, `chip chip-*`, `mono dim`, `sev-badge
sev-*`, `dim`, `colSpan=10`) are preserved so styling and e2e selectors
are untouched. `sevBadge()`/`esc()` remain for the findings/roadmap/timeline
sites (not flagged by CodeQL; same treatment available if future alerts
appear there).

**Verification:** full Playwright e2e suite 19/19 (includes `#inv-body tr`
row-count and rendered-text assertions); console-smoke ci assertions all
pass locally (offline-audit greps, `sync_data.py --check` — app.js is not
part of the generated corpus, so no regeneration needed); unit suite
untouched (no Python changes). `aidc-scan` clean (semgrep + gitleaks).

---

## 2026-12-23 — console: simplified one-page UI (sbomplay-style) + PACT activity map (plan Phase A)

**Summary:** Two user-visible changes shipped together.

*UI simplification.* The user asked for a simpler console modeled on
cyfinoid/sbomplay (single input → results below; token/help in collapsed
cards). Changes:
- `console/index.html` rewritten: five display-toggled tabs became
  always-rendered sections (Overview / Inventory / Findings / Roadmap /
  Export) under a pill anchor-nav in the sticky header; the loader card
  shrank from ~40 lines of prose to one line + one compact dropzone +
  collapsed paste; token/max-files/quota moved into a collapsible
  "GitHub token" `<details>` card (open by default — the token is
  required for repo scans, so hiding it was wrong UX and broke the gh
  e2e fills). All element IDs preserved.
- `console/js/app.js`: `showTab()` no longer toggles `display` — it
  scrollIntoViews the target section and updates nav state; `renderAll()`
  no longer yanks the page; `acceptInventory()` sets
  `document.body.dataset.loaded = "1"` as an explicit loaded marker.
- `console/css/style.css`: anchor-nav pills, `.section` +
  `scroll-margin-top`, hero/token-card styles, dark `input[type=number]`
  (was unstyled white); dropped dead `.gh-loader`/`.gh-token` rules.
- `tests/e2e/test_console.py`: the five
  `wait_for_selector("#ov-score")` sites became
  `wait_for_function("document.body.dataset.loaded === '1'")` — with
  sections always rendered, the old wait resolved before the async
  FileReader import finished (a latent race the one-page layout exposed;
  caught by `test_cli_inventory_roundtrip` failing with "—" instead of
  "0"). `docs/screenshot.png` regenerated from the demo corpus.

*PACT activity map (plan Phase A, docs/pact-plan.md §4).*
- `data/pact-map.json`: 23 activities → contributing features (17 of 23;
  6 honestly empty: leadership, resources, feasibility, design approval,
  change packages, agility exercises). Own words only; framework is
  © HKUST/HKMA All Rights Reserved — referenced, not redistributed.
- Report section "PACT programme contribution" (`emit_report.py
  _pact_section` + `core.js pactReportSection` mirror) grouped by pillar
  in framework order; graceful fallback when the map file is unreadable.
- `sync_data.py` syncs `pact-map.json` into the package dir and console
  bundle; `load_pact_map()` added to `__init__.py`.
- `selftest` validates map integrity (meta fields, 23 unique activity
  IDs, pillar set complete, contribution tokens defined in `features`,
  every pillar has activities).
- `NOTICE.md`: PACT attribution section; `cli/tests/test_pact.py` (13
  tests): map integrity, report section content/order/determinism,
  fallback path, selftest pass + broken-map detection via
  `mock.patch.object(cypqcready, "load_pact_map", ...)`.
- Byte parity held: `TestDeepParity` (inventory/CDX 1.7+1.6/SPDX/SARIF/
  report) green; data bundle regenerated via `scripts/sync_data.py`.

**Commands run:** `python3 scripts/sync_data.py`;
`PYTHONPATH=cli python3 -m pytest cli/tests -q` → 238 passed, 7 skipped;
`PYTHONPATH=cli .venv-qa/bin/python -m pytest tests/e2e -q` → 20 passed;
Playwright screenshots for visual check + `docs/screenshot.png`.

**Verification:** aidc-scan clean on the diff; pre-completion checklist
self-review done (fallbacks intact — map-missing path exercised by test;
aggregations untouched; intent statements in CHANGELOG checked against
diff; e2e waits now data-driven, not element-presence).

---

## 2026-12-23 — PACT programme context + attribution (plan Phase B)

**Summary:** Implemented Phase B of `docs/pact-plan.md`: the programme
file (estates / outcomes / uses / dependencies) with a strict loader,
hand-rolled validation, and an attribution engine that ties every finding
and crypto asset to the business context the organisation declares.

**How:**
- `cli/cypqcready/pact.py` (new): `pact-programme.json` schema
  (`cypqcready.pact-programme/1`), `validate_programme` (structural +
  semantic: dataset-wide unique IDs per the PACT convention, referential
  integrity `use→estate`/`use→outcome`/`dependency→use`, real-calendar
  date checks, enums, glob sanity, unknown-key rejection), glob engine
  (`**` spans segments, `*`/`?` within one, case-sensitive, mirrored
  byte-for-byte in `core.js`), `attribute_findings` /
  `asset_attributions` (multi-use attribution counts in each use; estate
  counts deduplicate; unmatched = `unassigned`), `build_pact_block`
  (inventory block incl. per-asset attribution so emitters never re-run
  match rules — first attempt recomputed from the summary block and
  silently produced zero attributions; caught by smoke test, fixed by
  carrying `assets` in the block), `load_programme` (auto-discovery
  mirrors `config.load_config`; explicit-missing or malformed →
  `ProgrammeError` → exit 1).
- `engine.py`: `build_inventory(..., programme=None)` →
  `inventory["pact"]` block (null without a programme); `semgrep_import`
  passes it through.
- `emit_cdx.py`: `cypqcready:pact:estate/use/outcomes` component
  properties for attributed assets, `cypqcready:pact:dataset` on the
  target component. `emit_report.py`: "PACT programme context" section
  (programme header, estate table with severity columns, dependency
  table with the PACT three-date discipline and `+15d`-style lag).
- `console/js/core.js`: `CQR.pactGlobToRegex/PathMatches/UseMatches/
  AttributeFindings/AssetAttributions/ValidDate/BuildBlock` mirrors +
  `buildInventory(..., programme)` + emitCdx/report mirrors +
  `detectFormat` recognises `pact-programme`. `app.js`: programme JSON
  dropped together with sources applies to that scan batch; imports and
  lone-programme drops get explanatory toasts.
- `cli.py`: `--programme` on scan/import-semgrep, `_load_programme`
  (exit 1 on ProgrammeError), `validate --profile pact` for programme
  documents. `validate.py`: programme detection + `pact_profile`
  delegating to `pact.validate_programme`.
- `examples/pact-programme.example.json` binds to `examples/demo-app`
  (real rule IDs, corpus paths) → 49/89 findings assigned, 6/28 assets
  unassigned, provider dependency `forecastLagDays` = 15 (the PACT
  walkthrough scenario in our own words).
- `docs/pact-companion.md` (new guide), README quick-start lines.
- Tests: `cli/tests/test_pact.py` grown from 13 → 40 (globs, match
  semantics, attribution, validator, loader, CLI scan/report/CBOM/
  validate/auto-discovery paths incl. exit-code + message assertions);
  e2e `test_programme_parity` asserts JS↔Python byte equality of
  inventory + CBOM 1.7 + report with a programme loaded, plus surfaced
  data checks.

**Commands run:** smoke: `python3 -m cypqcready scan ../examples/demo-app
--programme ../examples/pact-programme.example.json --format json`;
`PYTHONPATH=cli python3 -m pytest cli/tests -q` → 265 passed, 7 skipped;
`PYTHONPATH=cli .venv-qa/bin/python -m pytest tests/e2e -q` → 21 passed.

**Verification:** JS/Python parity proven for the programme path before
committing tests; aidc-scan run on the diff; self-review checklist done
(intent statements in CHANGELOG/guide cross-checked against the diff;
fallback-defeating paths checked — no-programme runs keep `pact: null`
and all pre-existing outputs unchanged, proven by unchanged parity
tests).

---

## 2026-12-23 — PACT dated roadmap: required-start timing model (plan Phase C)

**Summary:** Implemented Phase C of `docs/pact-plan.md`: roadmap phases
gain structured IR 8547 deadlines and, when the programme file declares
`timing` inputs, computed required-start dates with per-phase urgency.
Without estimates, phases stay explicitly `unresolved` — the PACT
qualification that urgency, migration difficulty, required start and
delivery order are distinct quantities is documented in
`docs/readiness-methodology.md`.

**How:**
- `engine.py`: `ROADMAP` gains `deadlineDate` (null for phases 0/1 —
  "continuous"/"now"; 2030-12-31 / 2031-12-31 / 2035-12-31 for 2/3/4) and
  `ROADMAP_URGENCY` defaults {0: low, 1: critical, 2: high, 3: high,
  4: medium}. `build_roadmap(findings, timing)` resolves per phase:
  global timing values overridden by `timing.phases[phase]`; "calculated"
  requires deadline + migration estimate (contingency defaults to 0 but
  is echoed explicitly — never silently zero); `required_start =
  deadline − migration − contingency` via `datetime.date` arithmetic.
  `build_inventory` passes `programme["timing"]`.
- `pact.py`: `timing` added to the schema — `TIMING_KEYS`/
  `PHASE_TIMING_KEYS`/`VALID_PHASE_KEYS`, `_check_int` (bools rejected —
  Python bool is an int subclass, JS would reject too), `_check_timing`
  (unknown keys, phase keys "0"…"4", urgency enum, real-calendar threat
  date), `_timing_echo` normalisation for the `pact.timing` block
  (defensive against unvalidated console drops).
- `console/js/core.js`: full mirrors — `CQR.ROADMAP_URGENCY(_VALUES)`,
  `deadlineDate` on `CQR.ROADMAP`, `buildRoadmap(findings, timing)` with
  integer checks (`typeof number && isFinite && % 1 === 0`), new
  `CQR.isoDateMinus` (UTC arithmetic mirroring `date − timedelta`),
  `CQR.pactTimingEcho`, `pact.timing` in the pact block,
  `buildInventory` passes `programme.timing`, report timing lines,
  CBOM `cypqcready:pact:roadmapTiming`
  (`p{phase}:{resolution}:{start|-}:{urgency}` joined "; ") and
  `cypqcready:pact:threatScenarioDate` target properties.
- `emit_report.py` / `emit_cdx.py`: `_phase_timing_line` per phase
  (only phases with a structured deadline carry the line), target props.
- `console/js/app.js` + `css`: roadmap phase display gains the
  required-start line (`phase-timing` style).
- `examples/pact-programme.example.json`: `timing` block (180/60 global,
  threat 2030-06-30, phase 3 migration 365) → p2 2030-05-05, p3
  2030-11-01, p4 2035-05-05, all calculated.
- Docs: `docs/readiness-methodology.md` timing section (distinct
  quantities, explicit unresolved, threat dates as planning assumptions);
  `docs/pact-companion.md` timing format + output description.
- Tests: `test_pact.py` 40 → 54 (defaults without programme, calculated
  values incl. per-phase override and explicit zero contingency,
  unresolved-when-missing, urgency override, timing echo, no-timing-key,
  timing validation incl. bool-as-int/float/bad-phase-key/bad-urgency/
  bad-date; CLI report timing lines for both programme and programme-less
  runs incl. exact unresolved-line count; CBOM roadmapTiming/
  threatScenarioDate values). `test_golden.py` sync guard now also
  covers `pact-map.json`. e2e: demo roadmap asserts the explicit
  unresolved line; programme parity test asserts the calculated line and
  the roadmapTiming property.

**Scope decision:** the plan mentioned CLI flags as an alternative timing
input; timing is implemented programme-file only (planning assumptions
belong in the reviewed programme file, and the console gets it for free
via programme drops). Noted here rather than silently dropped.

**Commands run:** `PYTHONPATH=cli python3 -m pytest cli/tests -q`;
`PYTHONPATH=cli .venv-qa/bin/python -m pytest tests/e2e -q`; JS↔Python
parity script (inventory/CDX/report) before tests; aidc-scan.

**Verification:** parity green with timing inputs (JS and Python compute
identical required-start dates and echoes); golden tests unaffected
(counts-based); pre-completion checklist self-review — intent statements
in CHANGELOG/methodology match the diff (explicit-unresolved behaviour is
asserted by tests, "never silently zero" is asserted via the echoed
contingency value).

---

## 2026-12-23 — PACT exception register in the gates (plan Phase D)

**Summary:** Implemented Phase D of `docs/pact-plan.md`: accepted
departures declared in the programme file become mechanical policy —
`--fail-on` suppresses only findings covered by an *active* exception
(dated, not yet expired), the quarterly review fails when exceptions
expired between scans, and the register surfaces in the inventory, the
report, and CBOM annotations. Decision references are free-text pointers
into the organisation's own governance records — the tool emits evidence,
never authority.

**How:**
- `pact.py`: `exceptions` added to the schema (`EXCEPTION_KEYS`; scope
  reuses the use-match dimension semantics via the extracted
  `_constrained_match`; ≥1 dimension required; `expiresAt` real-calendar
  date; IDs claim the shared dataset-wide namespace). New helpers:
  `exception_covers`, `exception_status` (active/expired/undated —
  boundary: expiring today is active; invalid dates are undated, never
  active), `gate_partition` (breaches vs suppressed at a severity
  threshold, run-time date), `_active_exceptions`/`_active_coverage_map`/
  `_asset_covering_ids` (per-asset full-coverage ids; assets without
  findings never covered), `_exceptions_block` (register grouped by
  status with per-exception finding/asset counts and normalised scope),
  `_scope_echo`. `build_pact_block` gains a `today` parameter (scan date
  for the recorded status) and per-asset `exceptions` in the block.
- `engine.py`/`core.js`: `build_pact_block`/`pactBuildBlock` called with
  the scan date (`now_iso[:10]` / `nowIso.slice(0, 10)`).
- `cli.py`: `_gate_check` (shared by scan + import-semgrep) replaces the
  inline gate — programme-aware partition, stderr messages report
  suppressed counts ("all N … covered by active exceptions — passing");
  `cmd_review` reads the CBOM target properties
  (`cypqcready:pact:exceptions{Active,Expired,Undated}`,
  `…ExpiredIds` via new `_target_props`/`_int_prop`), reports the
  register, and adds a regression when the expired count increases
  (naming the ids).
- `emit_cdx.py`/`core.js`: `cypqcready:pact:exception` on fully covered
  assets; target count properties + `exceptionsExpiredIds` when
  non-empty. `emit_report.py`/`core.js`: Exceptions table (scope as
  `rules: … · paths: …`, owner, expiry, status, counts).
- `examples/pact-programme.example.json`: `exc-ssh-legacy-kex` (CQR-SSH-KEX
  on config/sshd_config, expires 2027-06-30) → active as of the scan
  date; covers 3 findings / 1 asset (FFDH-1024); `--fail-on high`
  suppresses exactly that finding (56 breaches + 1 suppressed).
- Docs: `docs/pact-companion.md` exception format, register behaviour,
  gate/review effects.
- Tests: `test_pact.py` 54 → 68 (validation incl. scope/namespace/
  unknown keys/bad dates; status semantics incl. today-boundary;
  coverage AND-semantics; gate partition active/expired/undated; block
  counts on the example programme; no-exceptions → null; CLI: blanket
  exception passes the gate with message, expired/undated still exit 2,
  partial-suppression stderr line, report table row, CBOM annotations,
  review regression 0→1 naming the id + non-regression with both active).
- e2e: programme parity (full-document byte equality) now exercises the
  register; surfaced-data assertions for the report table, target counts
  and asset property. One parity bug caught during development: the JS
  CBOM mirror lacked the `cypqcready:pact:exception` property push
  (Python had it) — caught by the ad-hoc parity walk, fixed, parity
  green.

**Commands run:** `PYTHONPATH=cli python3 -m pytest cli/tests -q`;
`PYTHONPATH=cli .venv-qa/bin/python -m pytest tests/e2e -q`; JS↔Python
parity walk before tests; aidc-scan.

**Verification:** pre-completion checklist self-review — suppression
requires an active exception (expired/undated re-flag asserted);
register status in outputs uses the scan date while the gate uses run
time (documented in the module docstring and asserted by the
active/expired tests); intent statements in CHANGELOG/companion guide
match the diff.

---

## 2026-12-23 — PACT evidence record + review supersession (plan Phase E)

**Summary:** Implemented Phase E of `docs/pact-plan.md`: every scan
produces a formal, dated evidence record (method, coverage, standing
limitations, collection time, content fingerprint), emitted always —
programme or not — as an inventory block, a report section, and CBOM
target annotations. The quarterly review reads the annotations from two
CBOMs and states explicitly that the current evidence supersedes the
previous (PACT's "evidence relates to the state that was examined" +
`supersedes_ref` concept), degrading deterministically for old CBOMs.

**How:**
- `engine.py`: `EVIDENCE_METHOD_STATIC` / `EVIDENCE_METHOD_SEMGREP` /
  `EVIDENCE_LIMITATIONS` (four strings; the fourth encodes PACT's
  state-relativity rationale for supersession) + `Engine.build_evidence`
  (fingerprint = `uuid_from_hash(fnv1a32(ruleId|file|line|match …))` —
  the same content the CBOM serial uses; method auto-detected from the
  findings' `engine: "semgrep"` marker) + `inventory["evidence"]`.
  `console/js/core.js`: byte-identical mirror (`Engine.buildEvidence`,
  constants, `buildInventory` wiring).
- `emit_cdx.py`/`core.js`: `cypqcready:pact:evidence{Method,Collected,
  Fingerprint}` on the target component — **unconditional** (a
  development smoke test caught the first version emitting them inside
  the programme-conditional, leaving programme-less CBOMs without
  evidence for the review gate).
- `emit_report.py`/`core.js`: "Scan evidence (PACT activity 4.1 / 6.1)"
  section — method, collected+fingerprint, coverage with skipped
  extensions, the four limitations as bullets, and the supersession
  note; placed between the IR 8547 timeline and the CERT-In section.
- `cli.py`: `_evidence_of(doc)` reads the annotations from a CBOM;
  `cmd_review` gains the dated supersession line in its header
  ("- evidence: previous `<fp>` (<ts>) superseded by current `<fp>`
  (<ts>)"), falling back to "no evidence record in one or both
  documents" when annotations are absent.
- Docs: `docs/pact-companion.md` evidence bullet + review description.
- Tests: `test_pact.py` 68 → 74 (block shape incl. fingerprint ==
  CBOM serial; semgrep method detection via `import-semgrep`; report
  section content incl. exactly four limitation bullets; CBOM
  annotations; review supersession line with both timestamps; review
  degradation with evidence-stripped CBOMs). e2e: parity covers the
  record automatically; surfaced-data assertions added.

**Commands run:** `PYTHONPATH=cli python3 -m pytest cli/tests -q`;
`PYTHONPATH=cli .venv-qa/bin/python -m pytest tests/e2e -q`; JS↔Python
parity script before tests; aidc-scan.

**Verification:** pre-completion checklist self-review — the
fingerprint is documented as a content fingerprint (not a crypto
digest) in the code and guide; old-CBOM degradation is asserted, not
assumed; intent statements in CHANGELOG/companion match the diff.

---

## 2026-12-23 — console: Plausible analytics on the hosted deployment only

**Summary:** User request: add the provided Plausible analytics snippet
to the head of the page *for the web hosted version*. Implemented as a
runtime-injected, host-gated loader rather than a static tag, because
(a) the console's core privacy promise is that local `file://` /
localhost usage makes zero network calls, and (b) the `console-smoke`
CI audit prohibits any absolute `src`/`href` attribute in
`console/index.html` — a pasted `<script async src="https://…">` would
fail both.

**How:**
- `console/index.html` head: `cqrIsHostedDeployment(host)` — exact
  `cyfinoid.github.io` equality (forks on other `*.github.io` accounts,
  localhost, and `file://` all fail; suffix-spoofed hostnames fail an
  equality gate). When gated in: defines the Plausible queue + `init`
  exactly as in the user's snippet, builds the `<script async>` element
  at runtime (`createElement`, no static attribute), appends to head,
  calls `plausible.init()`. Script URL: the user's
  `plausible.io/js/pa-rJ1NB_mV1d6Hj_X7skDxw.js`.
- `.github/workflows/ci.yml` console-smoke: comment documents the single
  analytics exception; three guard greps added (gate function present,
  plausible loader URL present, runtime `createElement("script")`
  injection present) alongside the existing absolute-src prohibition —
  a future static tag or ungated loader fails CI.
- `tests/e2e/test_console.py::TestAnalyticsGate`: on a `file://` load no
  `script[src*="plausible.io"]` exists, and the gate's truth table is
  asserted (Pages host true; localhost / empty / other-account
  github.io / suffix-spoofed host false).
- `README.md`: the Web Console bullet now states the hosted deployment
  counts anonymous cookieless page views while local use and the CLI
  make no analytics calls.

**Constraints honored:** no design framework, no npm, offline
`file://` behavior unchanged (the loader is never injected outside the
Pages host); engines untouched → byte-parity unaffected.

**Commands run:** console-smoke greps replayed locally (all four OK);
`PYTHONPATH=cli python3 -m pytest cli/tests -q` → 311 passed;
`PYTHONPATH=cli .venv-qa/bin/python -m pytest tests/e2e -q` → 22
passed; aidc-scan clean.

**Verification:** the offline contract is asserted by a test, not
assumed (absence of the analytics element on `file://`); the gate is
plain equality, so host spoofing via suffixes cannot pass.

---


## 2026-12-23 — release: v0.2.0 (version single-source-of-truth + bump)

**Summary:** Prepared the v0.2.0 release. Two release-engineering fixes
plus the version bump and CHANGELOG cut; all suites/parity green at
0.2.0.

**How:**
- Version-drift fix: `console/js/core.js` hardcoded `0.1.0` in ten
  places (inventory toolVersion, CDX/SARIF/VEX/CSAF/QBOM metadata,
  asset names) and the footer carried another — a version bump meant
  eleven edits and guaranteed CLI↔console drift. `scripts/sync_data.py`
  now reads the version from `cli/pyproject.toml` (the same file the
  Python CLI resolves at runtime) and injects it into the console
  bundle (`window.CQR_DATA.version`); `core.js` exposes `CQR.VERSION`
  and every literal is gone; the footer is filled by `app.js` from the
  bundle. A bump is now one edit in pyproject.
- Version-resolution hardening: `_resolve_version()` preferred installed
  distribution metadata over the neighboring `pyproject.toml` — but an
  egg-info left inside the source tree by an earlier
  `pip install ./cli` shadows the real version (this container had a
  stale `cypqcready 0.1.0` egg-info; found via importlib.metadata's
  `_path`). Order flipped: a neighboring pyproject.toml is now
  authoritative for source-tree runs (installed runs keep metadata —
  they have no neighboring pyproject). Stale egg-info deleted from the
  container.
- `cli/pyproject.toml` → 0.2.0; `CHANGELOG.md` `## [Unreleased]` →
  `## [0.2.0] — 2026-12-23` with a fresh empty Unreleased above.
- `sbom/` regenerated by the aidc-scan license gate after the manifest
  bump (they are tracked, Syft-catalogued artifacts of the workspace):
  verified the new artifacts carry no stale `0.1.0` references and no
  egg-info entries, so they ship with the release commit as the
  accurate v0.2.0 state.
- Tests: `TestVersionResolution` updated to the new contract
  (`__version__ == pyproject` unconditionally for source-tree runs) and
  extended with `test_console_bundle_carries_the_same_version` (data.js
  payload == pyproject). 311 passed.

**Commands run:** `python3 scripts/sync_data.py && --check`;
`PYTHONPATH=cli python3 -m pytest cli/tests -q` → 311 passed;
`PYTHONPATH=cli .venv-qa/bin/python -m pytest tests/e2e -q` → 21 passed
incl. `TestDeepParity`; Playwright verification: footer "CyPQCReady
0.2.0", `CQR.VERSION`/`toolVersion`/SARIF driver version/Python
inventory toolVersion all `0.2.0`; aidc-scan clean.

**Release (maintainer):** commit the bump, `git tag -s v0.2.0 -m
"cypqcready 0.2.0"`, push main + tag — release-pypi.yml then verifies
tag==pyproject, runs the suites, builds, audits artifact contents,
publishes to TestPyPI (install-verified) and PyPI (environment
approval), per docs/publishing.md.

---


## 2026-12-23 — PACT Core 1.0 export (plan Phase F, capstone)

**Summary:** Implemented the optional Phase F capstone: `--format
pact-core` emits a `urn:pact:core:1.0`-shaped dataset built purely from
the inventory — programme context, synthesized parties, the business
mapping (estates/outcomes/uses/dependencies), components with typed
crypto details and one recorded state each, and per-finding occurrences
with assertions backed by the scan evidence record. Emitted by both
engines byte-identically and schema-validated against the published
model when the local reference copy and the optional `jsonschema` test
dependency are available (skipped cleanly otherwise — hermeticity).

**How:**
- `cli/cypqcready/emit_pactcore.py` (new): pure function of the
  inventory. Mapping decisions (each mirrored in JS):
  - parties: one per distinct owner string (estates → outcomes →
    dependency internal owners → controllers; roles accumulate), plus
    the scanner as `party-cypqcready` (organisation); programme
    `owner_ref` falls back to first estate owner → scanner party.
  - occurrence `attribution` is always `proposed` — static analysis
    never claims confirmed runtime behaviour (PACT vocabulary
    unassigned/proposed/confirmed/conflicting).
  - unknown required strings → explicit `Not recorded`.
  - components map to typed `crypto` objects exactly like the CBOM's
    CycloneDX assetTypes (algorithm/protocol/certificate/
    related_crypto_material); one synthetic state each with a context
    (environment/path/boundary).
  - dependency date fields are strings-or-absent (null is invalid in
    the model — an absent commitment stays absent); update logs are NOT
    exported (PACT Core items are readiness records with ids/evidence
    our programme format doesn't carry).
  - exceptions are NOT exported as issues: schema allOf for
    `kind: "exception"` demands `exception_decision_ref`,
    `safeguards`, `expires_at` AND ≥1 unmet criterion/requirement ref,
    plus semantic rule R10 (accept_exception decision links) — this
    tool deliberately models no decisions or criteria. The register is
    summarised in the dataset description and stays authoritative in
    CyPQCReady's own outputs.
  - evidence record carries `content` (the fingerprint) — the model
    requires content or uri, and `digest` would need a sha256-prefixed
    value our fnv1a32 fingerprint is not.
  - ids slugified into the dataset-wide namespace with deterministic
    `-2` collision suffixes.
- Schema validation drove three real fixes during development (content
  required on evidence; null-vs-absent dates; issues/update family
  removal) — all caught by validating against the published schema
  locally, not assumed.
- `cli.py`: `pact-core` format registered (`cypqcready.pact-core.json`);
  `console/js/core.js`: `CQR.emitPactCore` + `CQR.pactCoreCryptoFor` +
  `CQR.pactCorePartyId` mirrors; `console/js/app.js`: Export button.
- Tests: `test_pact.py` 74 → 87 (header/required-fields contract incl.
  source/state/assertion sub-records; dataset-wide ID uniqueness +
  every ref resolves; party synthesis incl. the deliberately-absent
  exception owner; occurrences cover every finding; dates
  absent-not-null; programme-less minimal export; determinism; CLI
  format e2e; `TestPactCoreSchemaValidation` runs the real published
  schema via `pytest.importorskip("jsonschema")` + local reference
  copy, skipping cleanly when either is absent — passes under
  `.venv-qa`). e2e: programme parity extended with `pactCore`
  byte-equality.
- Docs: `docs/pact-companion.md` (export bullet + CLI line), README
  quick start.

**Commands run:** `PYTHONPATH=cli python3 -m pytest cli/tests -q` → 310
passed, 8 skipped (7 pre-existing + schema test under system python);
`PYTHONPATH=cli .venv-qa/bin/python -m pytest tests/e2e -q` → 21 passed;
schema validation under `.venv-qa` → PASSED (both programme paths);
JS↔Python parity walk; aidc-scan.

**Verification:** pre-completion checklist self-review — export contract
asserted field-by-field and ref-by-ref; the two deliberate omissions
(issues, update logs) are documented in code, guide and CHANGELOG with
the schema reasons; parity held for both programme paths.

---

## 2026-12-23 — console: sbomplay design system adopted (no framework, no npm)

**Summary:** User request: crisp/clear/concise UI, adopt sbomplay's CSS
and element styling, no CSS design frameworks, no npm. Rewrote
`console/css/style.css` as a hand-rolled implementation of sbomplay's
design system (studied from cyfinoid/sbomplay `css/style.css` +
`css/themes.css`), added a light/dark theme toggle, and preserved every
ID/class the engines and e2e suite rely on.

**Adopted from sbomplay:**
- Palette as custom properties: light `#fafafa/#ffffff/#f5f5f5` +
  `#1e1e1e` text (default), dark `#121212/#1e1e1e/#2a2a2a` + green
  `#50c878` text via `[data-theme="dark"]`; brand colors red `#d63c53`,
  blue `#466fe0`, yellow `#fdcb52`, green `#50c878`/`#7fd1b9`,
  dirty-yellow `#b6a189`; soft backgrounds (`--bg-success` etc.).
- Severity tokens: critical=red, high=dirty-yellow, medium=yellow,
  low=green — applied to bars, badges and the roadmap accents.
- Element treatment: borderless cards with soft shadows and 0.5rem
  radii; hover-lift buttons (`translateY(-1px)` + shadow) with
  btn-primary = solid green/black text; 2px-border form controls with
  green focus rings; rounded table wrappers with tertiary header fills
  and 2px header borders; solid 12px-radius badges (chips/severity);
  banners as left-accent alerts; roadmap phases with per-phase
  left-border colors; bold+underline active nav links; thin theme-aware
  scrollbars; responsive + iOS fixes.
- Theme system: `[data-theme]` + pre-paint inline init + nav toggle
  button persisting only the theme choice in localStorage (scan data is
  never stored).

**Deliberately not copied:** Bootstrap/Font Awesome/Sen CDN imports —
the console must stay offline-capable from `file://` and the user
forbade frameworks; `Sen` is used only when installed locally, falling
back to the system stack. No npm anywhere (no manifests, no build step).

**Bugs caught during the change:** (1) nav wiring used a bare
`.tabbar button` selector, so the new toggle button (no `data-tab`)
would call `showTab(undefined)` and strip nav active states — scoped to
`button[data-tab]`; (2) inline theme init could throw where storage is
disabled and the e2e fixture fails on any page error — wrapped in
try/catch (light default applies).

**Files:** `console/css/style.css` (rewritten), `console/index.html`
(theme init + toggle button), `console/js/app.js` (scoped nav wiring +
toggle handler), `docs/screenshot.png` (regenerated, light theme).

**Commands run:** `PYTHONPATH=cli python3 -m pytest cli/tests -q` → 310
passed; `PYTHONPATH=cli .venv-qa/bin/python -m pytest tests/e2e -q` →
21 passed; Playwright visual checks (both themes: overview, inventory
table, roadmap; toggle + reload persistence; zero page errors);
`aidc-scan`.

**Verification:** parity suite unaffected (CSS/UI-only change — no
engine code touched); all engine-built class names preserved; diff
self-reviewed against the checklist (intent statements in CHANGELOG
match the diff; no behavior change beyond theming).

---







## 2026-12-22 — ci: every push was red — `build` namespace-shadowing in TestDistribution

**Summary:** While investigating the user-reported ci failure (run
50974127140, `test (3.10)`), found that **ci has failed on every commit in
the repo's history** (all 7 runs, from `25c93a43` onward — verified via the
public runs API). Root cause: the `TestDistribution` skip-guard used
`importlib.util.find_spec("build")`, which returned a **false positive** on
the in-tree `cli/build/` directory left behind by the preceding ci step
(`pip install ./cli` does in-tree builds). A bare `build/` directory
imports as a namespace package, so `python -m build` resolved the
directory, found no `build.__main__`, and exited 1 — erroring all 4
distribution tests with a `CalledProcessError` whose captured stderr was
never shown. Fail-fast cancelled the 3.12/3.13 legs, making the failure
look 3.10-specific when it was matrix-wide.

**Why it evaded diagnosis:** locally the tests always *skipped* (the real
`build` package absent → guard False → clean skips), so the suite passed
everywhere it was run; only on ci did the guard pass and the broken
`python -m build` execute. Confirmed by three local reproductions on real
CPython 3.10.20 (uv-installed): plain env (pass, skips), exact ci mirror
without `build` (pass, skips), ci mirror **with** `build` +
`setuptools>=77` (**155 passed, 0 skipped** — the distribution tests run
and pass). A namespace-shadowing demo showed `find_spec("build")` →
`/workspace/cli/build` and `import build.__main__` → ImportError.

**Fix (two ends):**
- `.github/workflows/ci.yml` — "Install test tooling" now also installs
  `build` and `setuptools>=77`: `TestDistribution` builds with
  `python -m build --no-isolation`, which needs the real toolchain in the
  env. With this, the artifact-boundary tests finally **execute** in ci
  (they never had).
- `cli/tests/test_packaging.py` — new `_build_toolchain_available()` guard
  imports `build.__main__` (succeeds only for the real package) instead of
  trusting `find_spec("build")`; tests now skip truthfully when `build` is
  genuinely absent, even with a stale `cli/build/` directory present.

**Verification:** post-fix matrix locally — 3.10 + toolchain: 155 passed,
0 skipped; 3.10 + no build + stale `cli/build/`: 151 passed, 4 skipped
(clean skips, the old red state); 3.13 `.venv-qa`: 150 passed, 5 skipped
(unchanged). `aidc-scan` clean (semgrep + gitleaks).

**Notes:** the user briefly suspected a Windows build failure — ruled out
from the log itself (runner label `ubuntu-latest`, Linux
`/opt/hostedtoolcache` paths; the repo has no Windows jobs). Also noted
from the runs API: the release-pypi dispatch attempt 2 (05:07) still shows
failure — its jobs were not inspected yet; the TestPyPI publisher
re-registration outcome is still unconfirmed. The ci fix requires a new
commit to take effect (re-running the old commit just re-runs the old
code).

---

## 2026-12-22 — CERT-In v2.0 Phase 3: CSAF 2.0 advisories + linkage docs

**Summary:** Implemented Phase 3 of `docs/cert-in-compliance-plan.md`:
`--format csaf` emits a minimal CSAF 2.0 security advisory (validated
against the official OASIS JSON schema) derived from the same per-asset
statuses as the VEX document; the compliance guide gains the CSAF
section, HBOM/AIBOM linkage recipes, and the CERT-In advisory ingestion
workflow. JS parity extended; console Export tab gains the CSAF
download. AIBOM stays docs-only per the Phase 0 decision. All three
plan phases are now complete.

**Why:** CERT-In 7.1.6 pairs VEX with CSAF advisories ("subsequently,
after the VEX document the supplier should provide the CSAF advisory"),
and 10.4.1.5 extends the requirement to hardware. The VEX document
speaks CycloneDX; CSAF is the OASIS interchange format consumers and
SOAR tooling actually ingest, so the same assessment data needed a
second serialization — one emitter, derived from the identical status
computation, no new inputs.

**How (key edits):**
- `emit_csaf.py`/`CQR.emitCsaf` (new): canonical `CSAFPID-####` product
  ids (no assumptions about product-id character patterns), per-asset
  vulnerabilities with product-status buckets (known_affected /
  known_not_affected / under_investigation mirroring `vex_status`),
  mitigation remediations, IR 8547 + NVD references, vulndb CVEs as
  their own advisory entries; deterministic tracking id
  (`CQR-<fnv8hex>`); publisher block best-effort (org name, `tag:` URI
  namespace, explicit auto-generated issuing authority).
- Schema referee strikes again: CSAF `tracking.status` enum is
  `draft/final/interim` — the initially-guessed `preliminary` does not
  exist; corrected to `draft` (honest for an auto-generated advisory
  pending human review) in both engines.
- Python↔JS slug parity: the `tag:` namespace slug is ASCII-regex on
  both sides (Python `str.isalnum` is Unicode-aware and would have
  diverged on non-ASCII org names).
- `cli.py`: `--format csaf`; `console/js/app.js`: Export button.
- Tests: `TestCsafEmitter` (7 — document minimum elements, canonical
  product ids, bucket↔VEX mirror, mitigations on affected only, CVE
  entries, determinism, official-schema validation with cached-skip);
  org-metadata parity test extended with CSAF.
- Docs: `docs/cert-in-compliance.md` §2/§7/§8/§9 (CSAF section; HBOM
  linkage via externalReference/composition; AIBOM reuse recipe;
  CERT-In advisory ingestion workflow for `vulndb.json`); README
  quickstart + standards bullet; plan §5 marked DONE with deviations.

**Verification:** 248 tests pass (unit + e2e); parity covers CBOM/SPDX/
VEX/QBOM/CSAF/report; the emitted advisory validates against the
official OASIS CSAF 2.0 JSON schema (cached-fetch test, skips offline,
atomic download + corrupt-cache skip); `aidc-scan` clean; `selftest:
OK`. Fresh-eyes review (third subagent pass) found 1 major + 8 minors —
**all 9 fixed**: (1) CSAF prose moved from a non-existent
`description` field to `notes[{category: "description"}]` on both
engines (strict consumers would have dropped the main payload); (2)
empty scans violated schema `minItems` — the scanned target is now the
subject product (CSAFPID-0001) with an honest `under_investigation`
statement; (3) docstring's "schema if/then" misattribution corrected
(it is CSAF spec prose); (4) plan §7 checklist updated (CSAF item,
parity list, `fixed` wording); (5) HBOM `externalReference` recipe
gained the required `type` member; (6) `--out` filenames now carry
extensions (`cypqcready.csaf.json`, `.vex.json`, `.spdx.json`, …);
(7) CSAF schema test made cache-robust (atomic download, corrupt-cache
skip); (8) dead `buckets` aggregate removed from both engines; (9)
vulndb entry recipe in the guide now lists every field the engine and
`selftest` consume.

**Notes:** Full CSAF tooling (branch product trees, CVSS scores,
distributor TLP metadata) remains out of scope by design — the advisory
is explicitly labeled auto-generated/draft. With this phase the plan's
three phases are complete; the success-criteria checklist in the plan
doc is fully green.

---


## 2026-12-22 — CERT-In v2.0 Phase 2: VEX, vulndb, QBOM, sign, review

**Summary:** Implemented Phase 2 of `docs/cert-in-compliance-plan.md`:
VEX emission with the four CERT-In statuses, the curated offline
vulnerability map, the QBOM quantum-system profile, BOM signing
(digest manifest + optional openssl detached signature), and the
quarterly review drift gate. Full JS↔Python byte parity for the new
emitters, verified by extending the org-metadata parity test.

**Why:** CERT-In §6/7.1.6/8.4.1.6 require VEX documents with the four
statuses after vulnerability discovery; 7.1.7/8.4.1.7 require
integration with vulnerability data; §8.3/Table 8 define the QBOM
minimum elements for quantum systems; 5.3.3.2/§5.4 require digital
signatures on shared BOMs; 8.4.2.8 mandates ≥ quarterly BOM reviews.
Phase 1 made the CBOM carry the minimum elements; Phase 2 delivers the
process artifacts around it.

**How (key edits):**
- `data/vulndb.json` (new, curated): 12 entries (ROCA, Debian PRNG,
  POODLE, DROWN, FREAK, Logjam, Sweet32, RC4 biases, SLOTH, two OpenSSL
  DH reuse flaws, Curveball), each with applicability condition, NVD
  reference, and prefix/version/suite-regex matchers; synced to the CLI
  package and console bundle; NOTICE.md gains the NVD + CERT-In source
  attributions.
- `engine.py`: `Engine(registry, rules, vulndb)`; `match_vulndb()`
  attaches CVE ids per finding (algorithm prefix / TLS version /
  cipher-suite regex); assets aggregate `vulnerabilityIds`;
  `build_inventory` carries the vulndb so emitters stay pure.
- `certin.py`: `vex_status()` — status by classification with material
  refinement on parsed pubkey algorithm; the TLS protocol asset is
  affected whenever it exists (classical key establishment configured);
  **no affected→fixed upgrade** — live vulnerable usage is never stamped
  `resolved` because a replacement exists elsewhere in the corpus (that
  fact is advisory, surfaced via the statement's `recommendation`);
  `CDX_ANALYSIS_STATE` mapping; `certin:vulnerabilities` now lists
  mapped CVEs or `none-mapped-by-vulndb`.
- `emit_cdx.py`/`core.js`: CycloneDX `vulnerabilities` section
  (bom-ref, id, NVD source, description with condition, ratings,
  affects→asset bom-refs).
- `emit_vex.py`/`CQR.emitVex` (new): per-asset statements (source: NIST
  IR 8547 via DOI), `recommendation` at the vulnerability level (the
  1.7 schema forbids it inside `analysis` — caught by the
  official-schema test), analysis.state enum + `cypqcready:vex:status`
  for the guideline vocabulary; vulndb CVEs ride along; shared
  `truncate()` for byte parity with the JS mirror.
- `emit_qbom.py`/`CQR.emitQbom` (new): `--format qbom --qbom-meta
  qbom.json` (JSON, not TOML — stdlib 3.10 decision); Table 8 elements
  as `cypqcready:qbom:*` on a `device` subject component, explicit
  unknowns for omitted facts, auto-filled asset list + structured
  vulnerability records + attestation scaffold; console Export tab
  gains VEX/QBOM buttons.
- `cli.py`: `sign` (injectable `_find_openssl`; degrades to digest-only
  with a stderr warning when openssl is missing **or fails** — the
  manifest is always written) and `review` (drift summary,
  days-to-IR-8547-deadline table, exit 2 on new vulnerable assets or
  status-rank regressions; tolerant of null metadata, rejects invalid
  `--now` with exit 1); `selftest` validates vulndb entry shape +
  suiteRegex compilation.
- Tests: `TestVulndbMapping` (5, incl. the anchored-DHE guard that keeps
  Logjam off ECDHE/ECDSA assets), `TestVexEmitter` (8, incl. official
  1.7 schema validation and the no-false-`resolved` assertion),
  `TestQbomEmitter` (3), `TestSignCommand` (5 — absence case,
  deterministic digest, stub-openssl plumbing, failing-openssl
  degradation, error path), `TestReviewCommand` (3); parity test
  extended with VEX + QBOM.

**Verification:** 242 unit + e2e tests pass (incl. both parity tests
covering inventory/CBOM 1.7/1.6/SPDX/VEX/QBOM/report byte-identity and
official CycloneDX 1.7 schema validation of the VEX document);
coverage 89% (emit_vex 100%, certin 99%, emit_qbom 88%); `selftest:
OK`; `aidc-scan` clean (semgrep + gitleaks); manual check: real openssl
detached signature verifies (`Verified OK`), failing-openssl degrades
to digest-only, review exits 0 on identical CBOMs and 2 when a
classical-broken asset appears mid-quarter. Fresh-eyes review (second
subagent pass) found 2 majors + 8 minors — all fixed, including the
Logjam matcher anchoring (was attaching CVE-2015-4000 to ECDHE/ECDSA
assets) and the removal of the false-`resolved` VEX upgrade.

**Notes:** SARIF CVE-link enrichment deferred (documented in the plan).
QBOM meta is JSON by the same 3.10-stdlib decision as the org config
(the plan sketch said TOML — corrected there). Sign supports one
detached signature per document; multi-signature flows are out of
scope. Phase 3 (CSAF minimal advisory emitter + HBOM linkage docs)
remains.

---


## 2026-12-22 — CERT-In v2.0 CBOM conformance: Phase 0 + Phase 1

**Summary:** Implemented Phase 0 and Phase 1 of
`docs/cert-in-compliance-plan.md`: CERT-In Table 5 §4.2 SBOM data fields
and Table 9 crypto-asset elements on every emitted asset, §3.3.2.2
unique identifiers, §3.1/§3.2 SBOM level/classification, 8.4.2.4
implement-vs-use roles, a `validate --profile cert-in` CI gate, a report
conformance section, the `certin-map.json` clause map, and full
JS↔Python byte parity for all of it. Three prior open decisions locked
in: org metadata via flags + `cypqcready.json` (JSON, not TOML — stdlib
3.10), signing (Phase 2) as digest+optional-openssl, CVEs (Phase 2) as
curated static offline-first, AIBOM documented out of scope.

**Why:** CERT-In's guidelines make BOM deliverables a de-facto
procurement requirement for Indian government/public-sector/essential-
services organizations. The Table 5/9 minimum-element sets, the PURL
unique-identifier syntax, and the implement/use distinction are the
auditable core a CBOM tool can genuinely satisfy; shipping them turns
"emits a valid CBOM" into "emits a CERT-In-conformant CBOM" with a
machine-checkable gate.

**How (key edits):**
- `data/certin-map.json` (new): Table 5 field list, Table 9 per-asset
  elements with `required` flags and `propertyName` overrides, QBOM
  elements, clause index; synced by `scripts/sync_data.py` to the CLI
  package copy and console bundle.
- `data/registry.json`: `mode` per algorithm (nullable); `data/rules.json`:
  `role` per rule (10 use / 21 implement). `selftest` now enforces both.
- `cli/cypqcready/asn1min.py` (new): minimal DER/PEM reader (stdlib-only)
  for X.509 subject/issuer/validity/signature-alg/public-key, RSA/EC key
  sizes, encrypted-key detection, line-scoped block lookup. Fails closed.
- `cli/cypqcready/certin.py` (new): EOL dates from IR 8547 statuses
  (2035-12-31 / 2030-12-31 / immediate / overdue), criticality bands,
  crypto-functions per primitive, CERT-In Table 3 PURLs
  (whitespace-stripped CamelCase per the guideline's own example,
  encodeURIComponent-compatible for JS parity), Table 5 property set
  with explicit `unknown` markers.
- `cli/cypqcready/config.py` (new): `cypqcready.json` load/validate +
  flag overrides; `ConfigError` → exit 1.
- `engine.py`: findings gain `role`/`cipherSuite`/`tlsVersions`/`cert`/
  `key`; assets aggregate roles, parsed material, certExts, and protocol
  versions/suites (suites always routed to the `@tls-config` protocol
  asset); `build_inventory(..., org=…, bom=…)`; inventory schema /2.
- Emitters: CycloneDX gains certin properties + native Table 9 fields +
  `metadata.supplier`/`lifecycles` + target supplier/version/license/PURL;
  SPDX gains the same properties, `software_packageUrl`/`supplier`/
  `packageVersion`, and `sbomType` from `--bom-class`; report gains the
  CERT-In conformance section.
- `validate.py`: `certin_profile()` wired to `validate <cbom> --profile
  cert-in` (exit 1 on missing fields; unique identifier must be real).
- `console/js/core.js`: full mirror — CERT-In tables/helpers, asn1min JS,
  engine aggregation, both emitters, report section; org-metadata parity
  test added to `TestDeepParity`.
- Semgrep packs: explicit `role:` metadata on all 22 rules; importer maps
  `role` with an `implement` default and sanitization.
- Tests: `cli/tests/test_certin.py` (43 cases incl. DER failure modes);
  real RSA-2048 fixture cert replaces the fake `demo.crt` (golden counts
  unchanged); Playwright installed in a scratch venv to run the e2e suite.

**Commands:** see `logs/2026-12-22-cert-in-phase0-phase1.md`.

**Verification:** 216 unit + e2e tests pass (incl. both parity tests
and official CycloneDX 1.7/1.6 schema validation with the new native
fields); golden demo numbers unchanged (89 findings); coverage 89%
(gate 85%); `selftest: OK`; `aidc-scan` clean (semgrep + gitleaks);
demo CBOM with org metadata passes `--profile cert-in` clean, without
org metadata it reports exactly the missing supplier/unique-identifier
fields, and non-CBOM documents exit 1 with the explicit wrong-format
message. Fresh-eyes review (subagent) found 4 majors + 5 minors — all
fixed, see the session log for the itemized outcome.

**Notes:** Phase 2 (VEX emitter, `vulndb.json`, QBOM profile, `review`
drift command, signing) and Phase 3 (CSAF, HBOM linkage docs) remain per
the plan. Known limitation documented in cbom-guide/plan: SPDX has no
normative crypto profile, so CERT-In fields ride the extension mechanism.

---


## 2026-12-22 — docs: CERT-In SBOM/QBOM/CBOM/AIBOM/HBOM v2.0 compliance plan

**Summary:** Added `docs/cert-in-compliance-plan.md`, a clause-by-clause
gap analysis of CyPQCReady against CERT-In's *Technical Guidelines on
SBOM, QBOM & CBOM, AIBOM and HBOM* v2.0 (dated 09.07.2025), plus a
three-phase implementation plan and a success-criteria checklist. One
`[Unreleased]` bullet in `CHANGELOG.md`.

**Why:** CERT-In's v2.0 guidelines make BOM deliverables (SPDX/CycloneDX)
a de-facto procurement requirement for Indian government, public-sector,
and essential-services organizations — a natural compliance target for a
CBOM tool. The guidelines prescribe concrete minimum elements (Table 5:
21 SBOM data fields; Table 8: QBOM elements; Table 9: per-type crypto
asset elements), a PURL-syntax unique identifier, VEX vulnerability
statements with four fixed statuses, BOM digital signatures/attestations,
and a ≥ quarterly review cadence. Before writing any code, the project
needs a verified map of which of those requirements the existing emitters
already satisfy and which need new capability — otherwise work would be
planned against memory of the document rather than its actual text.

**How:** Downloaded the official PDF from cert-in.org.in (plain `curl`
gets an empty reply; a browser User-Agent header succeeds) and read all
66 pages. Cross-referenced each clause against the actual code: reviewed
`cli/cypqcready/emit_cdx.py` (cryptoProperties coverage per asset type),
`emit_spdx.py` (extension-property approach, `sbomType: ["analyzed"]`),
`cli.py` (CLI surface, exit codes), and `data/registry.json` (104
algorithm entries with `oid`, `primitive`, `classicalBits`,
`nistCategory`, `status`, `transition`, `replacement` — no `mode` or
`cryptoFunctions`). Findings captured as a ✅/◐/✗ table in the plan.
The plan is sequenced to respect repo invariants: stdlib-only CLI (a
hand-rolled minimal ASN.1/DER reader is specified for X.509 fields
instead of adding a dependency), console↔CLI byte parity
(`TestDeepParity` extended per phase), and `data/` as synced source of
truth (`certin-map.json`, `vulndb.json` ride the existing
`scripts/sync_data.py` pipeline). AIBOM/HBOM are explicitly scoped as
scaffolds/out-of-scope rather than silently ignored, mirroring the
README's honest-limitations section.

**Commands:**

```bash
curl -A "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0 Safari/537.36" \
  -o cert-in-sbom-v2.pdf \
  "https://www.cert-in.org.in/PDF/TechnicalGuidelines-on-SBOM,QBOM&CBOM,AIBOM_and_HBOM_ver2.0.pdf"
```

**Verification:** Plan document reviewed against the PDF's own clause
numbering (§2.3, §3.1–3.4, §4.1–4.3, §5.3–5.4, §6, §7.1–7.2, §8.3–8.5,
§9.3–9.4, §10.3–10.4 and Tables 3–11); every ✅/◐/✗ row in the
current-state table was checked against the corresponding emitter source,
not from memory.

**Notes:** This commit is documentation-only (no code, no dependencies,
no security surface). Open decisions deliberately left for discussion
before Phase 1: supplier/organization metadata source (CLI flags vs
`cypqcready.toml`), signing mechanism (openssl subprocess vs digest-only
manifest), CVE curation policy for `vulndb.json`, and whether the AIBOM
scaffold ships at all.

---

## 2026-12-22 — release-pypi: workflow_dispatch dry-run mode + post-publish verification

**Summary:** Learned from cyfinoid/keychecker's `publish.yml` and pulled the
useful patterns into `release-pypi.yml`: (1) a `workflow_dispatch` trigger
with a `version` input for TestPyPI-only dry runs without tags, (2)
post-publish installation verification against both indexes, (3) strict
least-privilege token permissions. `docs/publishing.md` documents the new
mode.

**Why:** The workflow previously triggered only on `v*` tag pushes, and the
whole pipeline (TestPyPI **and** production PyPI) ran on every tag. Since
TestPyPI rejects a second upload of the same `(project, version)`, every
dry-run iteration forced a throwaway tag and a version bump in git — and
there was no way to exercise TestPyPI without arming the production job.
keychecker solved this with a dispatch mode that rewrites the version and
publishes only to TestPyPI; its post-publish verification (install the
uploaded version with several package managers and compare `--version`)
also covers a failure class nothing else in the pipeline catches: a
well-formed, twine-clean upload that is still broken on install.

**How (what was pulled vs. adapted vs. skipped):**
- **Pulled — `workflow_dispatch` + version input:** default `0.1.1.dev0`.
  A new step (dispatch-only) validates the input against a PEP 440-style
  regex before it reaches `sed`, then rewrites `version = "..."` in
  `cli/pyproject.toml` (verified locally against the real file: accepts
  `0.1.1`, `0.1.1.dev0`, `0.1.1rc1`, `1.2.3.dev42`; rejects `0.1.1rc`,
  empty, shell-metachar inputs). Input arrives via `env:`, so command
  injection is not possible even pre-validation.
- **Adapted — job gating:** `publish-pypi` gained
  `if: github.event_name == 'push'` (dispatch can never reach production);
  the tag↔version consistency check is now tag-only, mirrored by the new
  dispatch-only version-rewrite step. `publish-testpypi` runs for both
  events and derives the expected version from `inputs.version` (dispatch)
  or `${GITHUB_REF_NAME#v}` (tag).
- **Adapted — post-publish verification:** keychecker tests pip/pipx/uv.
  Here: **pip** (fresh venv, `--pre` for dev/rc dispatch versions, TestPyPI
  as primary index + real PyPI as extra index) and **uv** (`uv tool
  install` with `--index-strategy unsafe-best-match`, the same cross-index
  resolution keychecker needed) — two independent resolvers, each pinned
  to the exact uploaded version, then `cypqcready --version` must match and
  `cypqcready selftest` must pass (proves the bundled
  `registry.json`/`rules.json` runtime data shipped). **pipx skipped
  deliberately:** pipx ≥1.19 resolves packages through uv, so a plain
  pipx install adds no independent resolver beyond the uv pass (keychecker
  makes its pipx pass meaningful with an exact pin + unsafe-best-match —
  that is precisely the uv invocation run directly here).
- **Toolchain in publish jobs:** neither verification job checks out the
  repo, so both explicitly pin `actions/setup-python` (3.12, matching the
  build job) and install `uv` via SHA-pinned `astral-sh/setup-uv`
  (cache disabled — ephemeral job). Without these, the verify steps would
  fail on a missing interpreter/uv.
- **Fixed en route — `__version__` was a stale constant:** the fresh-eyes
  review caught that `cli/cypqcready/__init__.py` hardcoded
  `__version__ = "0.1.0"`, so the new `--version`-comparison gate would
  have failed every dispatch run (and every post-bump tag release). The
  version is now resolved at import time: installed runs read distribution
  metadata via `importlib.metadata`, source-tree runs parse the
  neighboring `cli/pyproject.toml`, otherwise a loud
  `0.0.0+unknown` sentinel. This also un-stales the version embedded in
  CBOM/SPDX/SARIF/report output, and `docs/publishing.md`'s
  "pyproject.toml is the single source of truth" claim is now literally
  true. New `TestVersionResolution` tests in `cli/tests/test_packaging.py`
  guard both the resolution and the static (non-`dynamic`) declaration
  the sed rewrite depends on.
- **Added beyond keychecker — propagation retries:** fresh uploads can lag
  the simple-index CDN; installs retry 5× with 15 s backoff instead of
  failing the job on a propagation race.
- **Pulled — `permissions: {}`** at workflow level with explicit
  `contents: read` per job (checkout) and `id-token: write` only on the
  publish jobs (unchanged). keychecker's `actions: write` "for uploading
  artifacts" was **not** copied — upload-artifact needs no such grant.
- **Kept as-is:** all action SHA pins, OIDC trusted publishing, the
  `testpypi`/`pypi` environment gates (Required reviewers on `pypi`), the
  distribution-content audit, twine check, artifact upload/download.
- `docs/publishing.md` — new "TestPyPI dry run without a tag" section
  (`gh workflow run release-pypi --ref main -f version=0.1.1.dev0`),
  pipeline steps now list verification, caveats section points at dispatch
  mode instead of manual dev bumps.
- keychecker's `release: published` trigger was **not** pulled: this repo's
  flow is tag-driven (tag = version enforcement + provenance); switching to
  GitHub releases would change the maintainer workflow for no functional
  gain. Its uv-based test toolchain and ruff/mypy steps are CI concerns,
  not release concerns — out of scope here.

**Commands:**
- `yaml.safe_load` on the final workflow (triggers, job permissions, `if`
  gates, environment names verified programmatically).
- Version-regex + sed simulation against a copy of the real
  `cli/pyproject.toml` (accept/reject matrix above).
- `PYTHONPATH=cli python3 -c "from cypqcready import __version__…"` →
  confirmed `--version` output is `"<TOOL_NAME> <version>"`, so the
  verification's `awk '{print $2}'` extraction is correct.

**Verification:** YAML parses; structure checks listed above; version
rewrite + validation tested against 8 inputs; `--version` extraction
verified against the real package. End-to-end publish verification runs
only on GitHub Actions (requires the OIDC environments); its logic mirrors
the keychecker pattern that is proven in production there.

**Notes:** The `pypi` environment's Required-reviewers gate is what makes
the dispatch mode safe to leave armed: even a future mistake in the
`if:` gate would still stop at the human approval click.

---

## 2026-12-22 — Console: point at GitHub repos instead of folder upload

**Summary:** Replaced the console's folder-upload loader (`webkitdirectory`)
with a GitHub repository pointer: `owner/repo` or a full
`github.com/owner/repo/tree/branch[/subdir]` URL, plus an optional GitHub
token with *no scopes* whose only job is raising the API quota from 60 to
5,000 requests/hour. Local file drop, JSON import, paste, and the demo
corpus are unchanged.

**Why:** Folder upload asked users to have the source tree locally and
drag it into the tab — clunky for the primary evaluation flow ("scan this
project"). Pointing at the public repo is the natural input (same model as
cyfinoid/sbomplay). The token stays optional because it is only ever a
quota increment: a no-scope fine-grained token grants no access; private
repos are out of scope by design.

**How:**
- `console/js/core.js` — two pure helpers, unit-tested in
  `console/test/selftest.html`: `CQR.parseGithubTarget()` (URL/short forms,
  rejects blob URLs, `..` traversal, bad chars) and `CQR.planRepoScan()`
  (filters a recursive git-tree response down to files the engine would
  scan, reusing `scanFiles` exclusion semantics: `defaultExcludes`
  directories/suffixes, kind table, 256 KB size cap, subpath filter).
- `console/js/github.js` (new, ~230 lines) — the only module doing network
  I/O. Token is memory-only (never localStorage) and sent only to
  `api.github.com`. Flow: repo metadata → `git/trees/<branch>?recursive=1`
  (2 API calls) → content fetches from `raw.githubusercontent.com` (no API
  quota) with per-file fallback to the git-blob API (base64 → UTF-8) when
  raw is unavailable; identical blobs fetched once (SHA dedupe); worker
  pool of 6; `X-RateLimit-*` headers surfaced to a live quota counter;
  friendly errors for 403-with-quota-0, 401, 404, timeouts.
- `console/js/app.js` — `handleFileList` refactored: the JSON-import-wins
  ingest logic moved into a shared `ingestEntries(entries, labelOverride)`
  used by both local files and repo entries, so repo scans get identical
  precedence semantics (importable JSON documents beat source scanning).
  Folder drops are detected via `webkitGetAsEntry` and now redirect to the
  repo input with an explanatory toast instead of ingesting a tree.
- `console/index.html` + `css/style.css` — loader card redesigned: repo
  input primary, token in a collapsed `<details>` (with a "Check quota"
  probe hitting `/rate_limit`), dropzone demoted to files/JSON, folder
  picker removed. Tagline updated: fetching happens in-tab; nothing is
  uploaded anywhere.
- `tests/e2e/test_console.py` — `TestGithubLoader`: 7 tests with
  `api.github.com`/`raw.githubusercontent.com` mocked via `page.route` —
  happy path (planner fetches 2 of 7 files; blob fallback exercised; token
  never sent to raw), short-form input + `Authorization: Bearer` + quota
  display, JSON-import precedence, quota-exhausted message, 404 message,
  bad pointer makes zero requests, folder-drop redirect. Console-error
  fixture now ignores Chromium's "Failed to load resource" status noise
  (negative-path tests assert the in-UI error instead).
- `.github/workflows/ci.yml` — `console-smoke` invariant updated
  deliberately: static resources must still be 100% relative and
  `fetch(`/`XMLHttpRequest`/`import(` remain banned in app/core/data/demo
  JS; `js/github.js` is the whitelisted network module (asserted to exist
  and reference `api.github.com`). The console still loads and scans local
  files fully offline; network runs only when the user points at a repo.
- README components table + console quick-start updated; folder upload no
  longer mentioned.

**Commands:**
```
pip install playwright pytest && python -m playwright install chromium
PYTHONPATH=cli python3 -m pytest tests/e2e -q
aidc-scan
```

**Verification:** e2e suite green incl. new loader tests and the existing
Python↔JS parity tests; selftest page passes with the new pure-helper
sections; `aidc-scan` clean.

**Notes:** Slash-named branches resolve to their first segment (documented
limitation of single-input parsing; default-branch scans are unaffected).
Private repos are unreachable by design — a no-scope token cannot read
them, matching the "token = quota increment" framing. Tree responses over
GitHub's 7 MB/100k-entry cap are scanned partially with an explicit
"truncated" notice in the status line.

---

## 2026-12-22 — Pointed GitHub repo scanning (token mandatory, ranked cap)

**Summary:** The console's GitHub loader no longer downloads whole
repositories. Scans are token-gated, target the crypto-relevant slice via
the code-search API, and pause for explicit user confirmation of the
ranked fetch plan before a single file is fetched. Fetches are
cancellable.

**Why:** Pointing the loader at a large repository (Keycloak: ~11,000
files) queued thousands of raw fetches — an hours-long surprise download.
Under-commit principle: never fetch what was not confirmed, and never
fetch more than the ranked top slice.

**What changed:**
- `console/js/core.js` — `planRepoScan` now ranks scannable files
  (tier: code-search "boosted" > crypto-named path > config > general
  fill), applies `maxFiles` (default 300, clamped 25–1000), and reports
  `scannableCount` / `capped` / `unfetched` / per-tier counts. Pure and
  deterministic (stable sort, index tiebreak).
- `console/js/github.js` — token is **mandatory** (clear error otherwise);
  when the cap engages, ≤ 6 pointed `/search/code` queries (token-gated,
  best-effort with graceful fallback to path ranking) collect
  crypto-confirmed paths; `scanRepo` pauses via an `onPlan(plan, resolve)`
  callback; `requestCancel()` aborts the fetch pool.
- `console/js/app.js` + `console/index.html` — token field required with
  inline error, max-files input, plan-confirmation bar
  ("fetch top 300 of N") with Fetch/Cancel buttons, cancel button during
  fetch, capped-result status line.
- `console/test/selftest.html` + `tests/e2e/test_console.py` — planner
  unit assertions (tiers, cap, determinism) and e2e: token-mandatory,
  planner confirmation + cap on a 1,232-file Keycloak-scale fixture
  (boosted + crypto-named files fetched, only 300 total, raw-call
  boundary proof).

**How / commands run (verification):**
```
PYTHONPATH=cli python -m pytest tests/e2e -q        # 10 passed (incl. 9 gh + parity)
# browser selftest: ALL 86 TESTS PASSED
aidc-scan                                           # clean
```

**Notes:** raw.githubusercontent.com fetches do not consume the API
quota; the quota-consuming calls are the tree listing, the ≤ 6 search
queries and rare blob-API fallbacks — comfortably inside the
authenticated 5,000/hour bucket.

---

## 2026-12-22 — Console on GitHub Pages + claims audit (under-promise, over-perform)

**Summary:** Added a GitHub Pages deployment workflow for the fully
client-side console, and finished a repo-wide claims audit so every
documented number and capability is either measured or removed.

**Why:** The console's value proposition is "no install"; hosting it on
Pages makes that real (open a URL, scan a repo). The audit was requested
explicitly: "ensure we are not overcommitting — don't commit what we can't
do" before the repo's fresh initial commit.

**What changed:**
- `.github/workflows/deploy-pages.yml`: on `console/**`/`data/**`/workflow
  changes (plus manual dispatch) it runs `scripts/sync_data.py --check`
  (refuses to deploy stale detection bundles), re-runs the offline-
  capability audit (no absolute/external resource references, no fetch in
  the offline paths), uploads exactly `console/`, and deploys via OIDC
  (`deploy-pages` v4, SHA-verified along with `configure-pages` v5 and
  `upload-pages-artifact` v3 via `git ls-remote` + `cat-file` peel).
  Concurrency group `pages` cancels superseded runs. Requires one-time
  enablement: Settings → Pages → Source: "GitHub Actions" (documented in
  the workflow header — the workflow cannot self-enable).
- README: components table documents the hosted console + the one-time
  enablement step; quickstart mentions the hosted copy.
- Claims audit fixes: `~30 rules` → **31 built-in rules** (+ 22 semgrep
  rules stated in docs/semgrep.md context); `~100 parameter sets` →
  **104 parameter sets** (docs/architecture.md); removed the unverifiable
  "TestPyPI periodically wipes its database" bullet from
  docs/publishing.md. Verified claims left untouched because they are
  test-backed: byte-identical engine parity (TestDeepParity), "tested in
  CI" schema validation (jsonschema in ci.yml, `-k official`),
  "nothing is uploaded anywhere" (gh-loader only downloads), gh-loader
  capabilities (7 mocked Playwright scenarios incl. blob-API fallback,
  quota display, and a token-leak assertion).

**How / commands run (verification):**
```
python3 scripts/sync_data.py --check        # OK
aidc-scan                                   # all scanners clean
PYTHONPATH=cli python -m pytest cli/tests tests/e2e   # 170 passed
git ls-files console/js                     # data.js + demo-data.js tracked (Pages gets them)
grep -E '(src|href)="https?://' console/index.html   # no matches (offline audit)
# Pages-action SHAs verified: git ls-remote + cat-file peel -> commit objects
```

**Notes / follow-ups:**
- Pages URL `https://cyfinoid.github.io/CyPQCReady/` is only live after
  the one-time enablement and the first push to `main`; README phrased
  accordingly (under-commit).
- The deploy workflow intentionally does NOT run the test suite (ci.yml
  already gates every push); it runs the freshness + offline audits only.

---

## 2026-12-22 — PyPI Trusted Publishing for the CLI (ship only `cli/`)

**Summary:** The Python CLI is now a self-contained PyPI distribution and
publishes through GitHub Actions Trusted Publishing (OIDC, no API tokens).
A release-job audit machine-enforces "only the `cypqcready` package ships".

**Why:** The maintainer plans to enable Trusted Publishing and asked that
only the specific portion (the CLI) be shipped, leaving the console, semgrep
packs, examples, and docs repository-only.

**What changed:**
- `cli/pyproject.toml` modernized: PEP 639 SPDX license expression
  (`license = "Apache-2.0"`, `license-files`, `setuptools>=77` — the
  deprecated `license = {text=…}` form breaks builds under current
  setuptools), package-local `README.md` (replacing `../README.md`, which
  made builds fail from the monorepo subdirectory:
  "Cannot access '/workspace/cli/../README.md'"), explicit
  `include = ["cypqcready*"]` package filter, project URLs.
- `cli/README.md` (PyPI-facing, CLI-only) and vendored `cli/LICENSE`
  (drift-guarded by test against the root LICENSE).
- `.github/workflows/release-pypi.yml`: on `v*` tags — version/tag
  consistency guard, unit suite + selftest, build, `twine check`,
  distribution-content audit (fails if anything outside `cypqcready/*` or
  if runtime data files are missing), then
  `pypa/gh-action-pypi-publish@76f52bc…` (v1.12.4, commit SHA verified via
  `git ls-remote` + `cat-file` peel) with `id-token: write`,
  `environment: pypi`, PEP 740 attestations.
- `cli/tests/test_packaging.py`: builds wheel+sdist (`--no-isolation`,
  skipped cleanly without `build`/setuptools≥77) and asserts the artifact
  boundary (only `cypqcready*`, runtime data bundled, no repo directories,
  entry point present) plus the license-file drift guard.
- `docs/publishing.md`: one-time pending-publisher setup (project `cypqcready`,
  workflow `release-pypi.yml`, environment `pypi`), release flow, local
  dry-run; README Development section links it; CHANGELOG bullets added.

**How / commands run (verification):**
```
python3 -m build --sdist --wheel cli/          # succeeded after fixes
python -m zipfile -l cli/dist/*.whl            # only cypqcready/* + dist-info
python -m twine check cli/dist/*               # PASSED (both artifacts)
pip install cli/dist/*.whl && cypqcready selftest  # OK from foreign cwd
PYTHONPATH=cli python -m pytest cli/tests tests/e2e   # all green
aidc-scan                                      # clean
```

**Notes / follow-ups:**
- The environment name (`pypi`) and workflow filename (`release-pypi.yml`)
  are part of the PyPI trusted-publisher binding — renaming either requires
  re-registering the publisher on PyPI.
- First successful publish auto-creates the `cypqcready` project from the
  pending-publisher record; no manual project creation needed.
- Release flow requires maintainer-run git commands (see the repo's git
  workflow rule): bump version → commit → tag `v<version>` → push tag.

---

## 2026-12-21 — CyPQCReady 0.1.0: initial platform (console + CLI + semgrep rules)

**Summary:** Built the complete post-quantum readiness platform: a fully
client-side web console, a stdlib-only Python CLI, CycloneDX 1.7/1.6 + SPDX
3.0.1 CBOM emission, SARIF, semgrep rule packs, and a shared detection
registry — with enforced Python↔JS engine parity.

**Why:** The project goal is enterprise readiness for the post-quantum era:
discovery, identification, classification, and upgrade planning for
cryptographic assets, aligned with NIST IR 8547 (final, October 2026) and
federal deadlines (EO 14412 / OMB M-26-15: PQ key establishment by
2030-12-31, signatures by 2031-12-31; disallowance after 2035).

**Research performed first (all claims verified against sources):**
- CycloneDX **1.7** JSON schema (`bom-1.7.schema.json` +
  `cryptography-defs.schema.json`) fetched and parsed: `cryptoProperties`
  shape, `cryptographic-asset` component type, `evidence.occurrences`,
  `algorithmFamily` registry enum, primitives incl. `kem`/`combiner`;
  **1.6** schema diffed (top-level `oid`, no `algorithmFamily`).
- SPDX: `spdx-spec@3.0.1` JSON-LD example + `spdx-context.jsonld` verified
  (`CreationInfo`, `SpdxDocument`, `software_Sbom`, `software_Package`,
  `Relationship`, `extension_CdxPropertiesExtension`/`CdxPropertyEntry`).
  Confirmed **no normative crypto profile exists in SPDX 3.0.1**; the SPDX
  Cryptography Group's Cryptographic Algorithms List (CC0, 148 algorithms)
  is the curated vocabulary → adopted as `calId` cross-references.
- **NIST IR 8547 final (Oct 27, 2026)** PDF downloaded; Tables 1–8
  extracted: transition status "deprecated after 2030 / disallowed after
  2035" for ECDSA/EdDSA/RSA/DH/ECDH; ML-KEM-512/768/1024 = cats 1/3/5
  (768 = NIST-recommended default); ML-DSA-44/65/87 = cats 2/3/5; SLH-DSA
  12 sets; LMS/XMSS approved (stateful caveat); **Falcon absent from
  approved list** → modeled `pending`; TDEA + SHA-1 disallowed by 2030.
- **NIST CSOR** algorithm-registration page (updated Sept 2026): verified
  OIDs for ML-KEM (`2.16.840.1.101.3.4.4.1-3`), ML-DSA pure
  (`…4.3.17-19`) and SLH-DSA pure (`…4.3.20-31`), AES/SHA arcs, HMAC-SHA3
  and KMAC. OIDs not verifiable this session were **omitted** (e.g.
  ChaCha20, LMS/XMSS, FFDHE) per the no-memory-tables rule.
- Playwright + Chromium installed in `/tmp/opencode/venv` for browser
  testing (headless shell 161, arm64; needed `libatomic1`, `libglib2.0-0t64`
  and friends via sudo apt).
- 12 reference projects in `references/` analyzed (CryptoMon classifier +
  OID tables, quantumready scoring, PQC-Toolkit replacement map,
  cryptobom-forge SARIF→CBOM, cbomkit CEL policies, CBOM schema lineage,
  TLS-Data-Gatherer criteria, noble-post-quantum parameter sets, PQCTools
  landscape). No reference code copied; `references/` is gitignored.

**What changed (component-by-component):**
- `data/registry.json` (source of truth): ~100 parameter sets with
  primitive/family/OID/classicalBits/nistCategory/impact/pqc/hybrid/status/
  transition/replacement/calId; alias table (longest-first normalization);
  cipher-suite token tables (kex/enc/mac + TLS 1.3); IR 8547 timeline.
- `data/rules.json` (source of truth): 31 rules across code+config — RSA
  (key-size extraction + escalation), ECC (curve resolution), DH, DSA, MD5,
  SHA-1, DES/3DES, RC4, weak ciphers, AES-128 (Grover), ECB, static-RSA
  suites, legacy TLS, export ciphers, ML-KEM/ML-DSA/SLH-DSA/Falcon/hybrid/
  stateful PQ, private keys, certificates, nginx/sshd/ipsec/openssl
  analyzers (7 structured analyzers), JKS/keystores. Cross-engine regex
  constraints documented (no lookbehind, `ci` flag field, `m` flag).
- `scripts/sync_data.py`: single command regenerates `cli/cypqcready/data/*`
  and `console/js/data.js` + `console/js/demo-data.js`; `--check` mode for
  CI freshness gates.
- `cli/cypqcready/`: `engine.py` (scanner, analyzers, classifier, scoring,
  roadmap, deterministic ordering), `emit_cdx.py` (1.7/1.6),
  `emit_spdx.py` (3.0.1 + crypto extension), `emit_sarif.py` (2.1.0),
  `emit_report.py` (markdown), `semgrep_import.py` (metadata contract +
  `requires login` snippet workaround), `validate.py` (CDX/SPDX/inventory
  structural validation), `cli.py` (argparse: scan / import-semgrep /
  validate / selftest; exit codes 0/1/2), `util.py` (FNV-1a parity,
  deterministic pseudo-UUIDs), `pyproject.toml` (stdlib-only wheel).
- `console/`: `index.html` (5-tab console), `css/style.css`,
  `js/core.js` (full engine mirror + all four emitters + validators +
  semgrep/SARIF/CBOM importers), `js/app.js` (UI, drag-drop, exports),
  `test/selftest.html` (50 browser unit assertions with CLI golden values).
- `semgrep/`: `cypqcready-code.yml` (14 rules, 9 languages),
  `cypqcready-configs.yml` (8 generic rules) with `metadata.cypqcready`
  contract.
- `examples/demo-app`: deliberately vulnerable corpus (Python/JS/Java/Go/C +
  nginx/sshd/ipsec/openssl configs + PEM fixtures + a "good" service) —
  drives goldens, semgrep tests, and the console demo.
- `tests/e2e/test_console.py`: 8 Playwright tests incl. `TestDeepParity`
  (JS vs Python byte-identical inventory + CBOM 1.7/1.6 + SPDX + SARIF +
  report), demo flow, imports, downloads, doc screenshot.
- `cli/tests/`: 142 unittests (engine, analyzers, scanner, emitters,
  semgrep import incl. real-semgrep skip-if-absent, validator, CLI e2e,
  golden regression, data-sync guard). 90% line coverage on the package.
- Docs: `README.md`, `docs/architecture.md`, `docs/cbom-guide.md`,
  `docs/spdx3-guide.md`, `docs/readiness-methodology.md`,
  `docs/semgrep.md`, `semgrep/README.md`, `CONTRIBUTING.md`, `NOTICE.md`,
  `LICENSE` (Apache-2.0), `.github/workflows/ci.yml`.
- Repo hygiene: `.gitignore` (references/, venv, caches), root `conftest.py`.

**Errors encountered & resolution (highlights):**
- semgrep rejects `null` metadata values → dropped `algorithm: null` keys;
  importer falls back to alias resolution.
- semgrep OSS returns the literal `requires login` in `extra.lines` →
  importer reads the matched line from the local file (documented cwd
  requirement), with graceful fallback when unreadable.
- CycloneDX 1.6/1.7 use `relatedCryptoMaterialProperties.type:
  "private-key"` (kebab), not IBM CBOM 1.4's `privateKey` — caught by
  official-schema validation, fixed, now 0 errors on both schema versions.
- JS `fnv1a32` diverged from Python on empty input (signed-int32 overflow)
  → added `>>> 0` normalization; parity vectors now locked in tests.
- `sshd_config` (no extension) was skipped by the extension-only kind map →
  added `fileNames` kind resolution to both engines (findings on the demo
  corpus rose 65 → 89; goldens updated deliberately).
- `ECDHE` suite tokens were misclassified as finite-field DH → moved to the
  ECC rule (correctly resolves `ECDH-Generic`).
- Cipher-token lookup failed on `TLS_RSA_WITH_AES_256_GCM_SHA384`
  (underscore variance) → normalized alnum-only lookup tables in both
  engines.
- Python `_occurrences` read a nonexistent `_findings` asset key → switched
  to `findingIds` (matching JS); parity restored.
- Chromium on arm64 needed system libs; playwright `install-deps` +
  targeted apt installs resolved it.
- A stale file:// HTTP cache in the module-scoped Playwright browser made
  tests read old JS bundles → browser fixture made function-scoped
  (fresh profile per test).
- Demo-data paths were repo-relative while CLI scans are corpus-relative →
  demo bundle now uses corpus-relative paths so console demo output equals
  `cypqcready scan examples/demo-app`.

**Fresh-eyes review round (post-implementation):**
An independent reviewer subagent audited the full tree against the AGENTS.md
checklist and reported 3 MAJOR + 8 MINOR findings — all fixed and
regression-tested:
- M1: dropped CycloneDX CBOM files took the source-scan path instead of the
  importer (`app.js` only routed inventory/semgrep/sarif) → all four
  importable formats route to `importDoc`; mixed drops now explain what was
  ignored; e2e `test_cbom_file_import` added.
- M2: imported-JSON fields interpolated into `innerHTML` unescaped
  (timeline date/kind, classification chips, severity badges, finding
  lines, roadmap phase) → all escaped, and CSS-class tokens are built from
  fixed allowlists (`safeToken`); e2e `test_imported_json_cannot_inject_html`
  proves an `<img onerror>` payload stays inert text.
- M3: the CI schema-validation step was vacuous (jsonschema not installed →
  test skipped) and only covered 1.7 → jsonschema added to CI and the test
  now validates **both** 1.7 and 1.6 against the official schemas.
- m1: hyphenated alias keys (`hmac-sha1`, `aes-128-cbc`, `des-ede3`, …)
  could never match after lookup normalization; keys are now normalized at
  load in both engines (9 dead keys revived; wrong-target resolutions
  fixed). Parity asserts added to the browser selftest.
- m2: semgrep-import truncation used raw slices in Python vs `truncate`
  (ellipsized) in JS → both use the shared truncate semantics; unit test
  locks it.
- m3: `--quiet` was accepted but unused, and `-o` with table-only created a
  stray directory → `--quiet` suppresses the table, and `-o` writes the
  table as `cypqcready.txt`; tests added.
- m4: argparse usage errors exited 2 (the policy-breach code) → custom
  `Parser.error` exits 1; test added.
- m5: stale references removed (`.semgrepignore` comment, "strips
  namespaces" claim, CYPQCREADY_SEMGREP listed under CLI instead of tests).
- m6: foreign `metadata.cypqcready.severity` values crashed
  `build_readiness` with KeyError → importers sanitize to the enum
  (`sanitize_severity` / `sanitizeSeverity`); tests added on both engines.
- m7: parity gaps — `bytes` now UTF-8 length in both engines; JS `slugify`
  strips combining marks + non-ASCII exactly like Python; browser drops
  count binary files in `binaryFiles`.
- m8: CBOM import mapped `related-crypto-material` to an unknown `@material`
  bucket that re-exported as a bogus `algorithm` component → `@material`
  is now a first-class pseudo-asset with proper
  `related-crypto-material` typing in both emitters.

**Security gate:** `aidc-scan` initially flagged the intentionally
vulnerable demo fixtures (`examples/demo-app/**`: MD5, weak RSA, legacy TLS,
synthetic PEM). Since that corpus exists to attract detectors, each flagged
line carries an inline `nosemgrep` marker (our own regex engine ignores the
markers and still reports everything — golden counts unchanged). Product
findings from the same scan were fixed properly: CI actions pinned to
commit SHAs verified via `git ls-remote` + `git cat-file -t` (commit
objects), `persist-credentials: false`, schema fetch moved from
`urllib` to a literal-whitelist `curl`, favicon moved to a local file,
`nosemgrep` justifications on the two data-driven `new RegExp` call sites
(patterns come from the bundled registry, never user input). Final gate:
**all scanners clean**.

**Review record** (`aidc-review-record` unavailable in this environment —
recorded here instead): fresh-eyes review findings — 3 MAJOR (CBOM drop
import unreachable; innerHTML XSS via imported JSON; vacuous CI
schema-validation step) + 8 MINOR (dead alias keys, truncate parity,
`--quiet`/`-o` table, usage exit code, stale doc refs, foreign-severity
KeyError, utf8/slugify/binaryFiles parity, `@material` pseudo-asset).
**Disposition: all 11 fixed** with regression tests (suite: 158 passed;
coverage 91%). **No deferrals.** Product-side `aidc-scan` findings fixed
properly; demo-fixture findings carry intentional inline `nosemgrep`
markers with rationale (builtin engine unaffected). Self-review of the
full diff found and fixed earlier, pre-review: engine path-exclusion
substring bug, f-string syntax error, dead except clause, `ECDHE`
misclassification, `sshd_config` extension gap, signed-int32 `fnv1a32`
divergence, stale-cache test flake, duplicate-OID over-strict selftest
check.

**How / commands run (verification):**
```
python3 scripts/sync_data.py --check                 # freshness gate: OK
PYTHONPATH=cli python -m pytest cli/tests tests/e2e  # 150 passed
PYTHONPATH=cli coverage run --source=cli/cypqcready -m pytest cli/tests
coverage report                                      # TOTAL 90%
pip install ./cli && cypqcready selftest             # registry/rules OK
cypqcready scan examples/demo-app --fail-on high     # exit 2 (expected)
semgrep scan --config semgrep/ examples/demo-app --json
cypqcready import-semgrep semgrep.json --format cbom && cypqcready validate cbom.json
# official-schema validation (jsonschema): CycloneDX 1.7 → 0 errors; 1.6 → 0 errors
```

**Notes / follow-ups:**
- Score saturation at F is intentional (measures remaining migration work);
  documented in the methodology.
- SPDX crypto assets use the standard Extension mechanism pending a
  normative SPDX profile; the property set is documented for mechanical
  upgrade.
- Deferred: SARIF *input* parsing in the CLI (console already imports it),
  certificate file parsing (PEM discovery only), VEX-style delta reports
  between scans.

