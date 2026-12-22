# Architecture

CyPQCReady is a three-component monorepo built around one data model (the
inventory) and two interoperable engines (Python and JavaScript).

```
                    ┌──────────────────────────────┐
                    │  data/registry.json          │   source of truth
                    │  data/rules.json             │   (hand-authored,
                    └──────────────┬───────────────┘    source-verified)
                                   │ scripts/sync_data.py
              ┌────────────────────┼─────────────────────┐
              ▼                    ▼                     ▼
   cli/cypqcready/data/*.json   console/js/data.js   console/js/demo-data.js
              │                    │
              ▼                    ▼
   ┌─────────────────┐   ┌──────────────────────┐
   │  CLI engine     │   │  Console engine      │      identical logic
   │  (engine.py)    │   │  (js/core.js)        │      (parity-tested)
   └───────┬─────────┘   └──────────┬───────────┘
           │                        │
    scan / import            scan / import
    (files, semgrep JSON)    (files, semgrep/SARIF/CBOM JSON)
           │                        │
           ▼                        ▼
   ┌──────────────────────────────────────────────┐
   │  Inventory  {findings, assets, readiness,    │
   │              roadmap, timeline, meta}        │
   └───────┬──────────────────────────────────────┘
           │ emitters (identical in both engines)
           ├── CycloneDX 1.7 / 1.6 CBOM   (emit_cdx)
           ├── SPDX 3.0.1 JSON-LD         (emit_spdx)
           ├── SARIF 2.1.0                (emit_sarif)
           ├── readiness report (MD)      (emit_report)
           └── inventory JSON             (native schema)
```

## Data model

`data/rules.json` — declarative detection rules:

- `patterns`: any-of regexes written to be **valid in both Python `re` and
  JavaScript RegExp** (no inline flags — `ci` field; no lookbehind; `m` flag
  for multiline anchors),
- `target`: `any` (code+config) or `config` (config files only),
- `analyzer`: optional structured analyzer for config lines
  (cipher-string, ssh-kex, ipsec-ike, openssl-groups, tls-protocols,
  seclevel) that maps captured content to per-asset findings,
- `bitsVariants`/`extract`: key-size extraction (e.g. `RSA.generate(1024)`
  → `RSA-1024`) with `escalate` thresholds,
- `algorithm`: registry id (or `ECC` → resolved from the matched line),
- metadata: `severity`, `category`, `phase` (roadmap), `recommendation`,
  `ref` (citation).

`data/registry.json` — the algorithm registry (104 parameter sets):
per algorithm: CycloneDX `primitive`/`algorithmFamily`, OID (verified against
NIST CSOR), classical security bits and NIST PQC category (IR 8547
Tables 1–8), `impact` (shor | grover | none), `pqc`/`hybrid` flags,
`status` (approved, deprecated-2030, broken, pending, …), `transition`
(human-readable IR 8547 wording), `replacement`, SPDX CAL `calId`,
plus alias table (`kyber768 → ML-KEM-768`, longest-first) and
cipher-suite token tables for the suite analyzer.

## Scan pipeline

1. **Walk** — skip excluded dirs (`node_modules/`, `.git/`, …) and suffix
   excludes (`.min.js`); kind by exact filename (`sshd_config` → config)
   then extension; skip unknown extensions (counted per-ext) and binaries
   (NUL byte in first 8 KiB).
2. **Match** — per line, per applicable rule: first matching pattern fires;
   analyzer rules expand one match into per-asset findings.
3. **Normalize** — ECC resolution (curve + family from the line), PQ alias
   resolution (longest-first), key-size extraction/escalation.
4. **Dedupe & sort** — one finding per (rule, file, line); global
   deterministic order by (file, line, ruleId, match, severity) so both
   engines and repeated runs emit identical documents.
5. **Aggregate** — assets group findings by algorithm (pseudo-assets for
   certificates/keys/keystores/TLS-config); readiness score/grade;
   5-phase roadmap (mirroring the IR 8547 timeline); skipped-file stats.

## Determinism & parity

- Findings carry stable ids (`rule|file|line|fnv1a32(match)`);
  CBOM `serialNumber` is a deterministic pseudo-UUID from a 32-bit FNV-1a of
  the finding set — same corpus ⇒ byte-identical CBOM (diffable in git).
- `--now ISO` (CLI) / explicit `generated` (JS) pins the timestamp, making
  the full output reproducible.
- `TestDeepParity` (Playwright) runs both engines on the same corpus and
  asserts deep equality of inventory + all four artifact types.
- `scripts/sync_data.py --check` fails CI if any generated artifact
  (cli data copy, console bundles) is stale relative to `data/*.json`.

## Trust & security posture

- CLI: stdlib-only, no network I/O, no eval; the semgrep *test* invocation is
  injectable (`CYPQCREADY_SEMGREP`) and skipped cleanly when absent.
- Console: no dependencies, no CDN, no telemetry; works from `file://`;
  data never leaves the tab. Script order is fixed (data → demo → core → app).
- Generated files are marked as such and CI-checked against their sources.
