# PACT Programme Context — guide

How CyPQCReady consumes a **PACT programme file** and attributes scan
results to what they protect. Reference: `docs/pact-plan.md` (what we
adopt from the HKMA/HKUST *PACT* framework and why), activity map:
`data/pact-map.json`.

> **Not HK compliance, not a conformance claim.** We take the pieces of
> PACT that make scanner output actionable for any organization. The
> framework itself states that using it establishes neither regulatory
> compliance nor cryptographic security. The PACT Reference Manual is
> © November 2026 HKUST and HKMA, All Rights Reserved — referenced, never
> redistributed (see `NOTICE.md`).

---

## 1. The idea in one paragraph

PACT's central observation: knowing *that* RSA-1024 appears in
`app/payments.py` is useless until you know **what it protects** (the
payment connection), **who owns it** (the payments platform team), and
**what is blocking its migration** (the provider's test release). The
programme file lets you declare that context once; the scanner then
attributes every finding and crypto asset to it and reports per-estate
exposure plus the dependency dates that drive timing.

## 2. The programme file (`pact-programme.json`)

```jsonc
{
  "$schema": "cypqcready.pact-programme/1",
  "datasetId": "payment-platform-example",   // required, unique
  "title": "Example payment-platform PACT programme",  // required
  "provenance": "fictional",                 // optional: fictional|operational (default operational)
  "classification": "internal",              // optional string
  "timing": {                                // optional: dated-roadmap inputs (plan Phase C)
    "migrationDays": 180,                    // estimate per phase (global default)
    "contingencyDays": 60,                   // separate allowance (0 when unset, shown explicitly)
    "threatScenarioDate": "2030-06-30",      // documented planning assumption, not a prediction
    "phases": {
      "3": { "migrationDays": 365 }          // per-phase overrides: migrationDays / contingencyDays / urgency
    }
  },

  "estates": [                               // who owns a group of crypto uses
    { "id": "estate-payments", "title": "Payment-connection estate",
      "owner": "Payments platform team", "scope": "…",
      "exclusions": ["Batch legacy interface"] }
  ],
  "outcomes": [                              // what is being protected
    { "id": "outcome-payment-confidentiality",
      "title": "Confidentiality of payment messages",
      "owner": "Payments platform team",
      "protection": "Payment messages in transit…",
      "consequences": "Unauthorised disclosure…",
      "protectionPeriod": "7 years after capture" }
  ],
  "uses": [                                  // how crypto serves the outcomes
    { "id": "use-payment-key-establishment",
      "title": "Payment-connection key establishment",
      "estateRef": "estate-payments",        // required, must resolve
      "outcomeRefs": ["outcome-payment-confidentiality"],
      "purpose": "TLS key establishment for the payment connection",
      "match": {                             // what the scanner attributes to this use
        "paths": ["app/payments.py", "config/nginx.conf"],
        "ruleIds": ["CQR-RSA-USE", "CQR-TLS-LEGACY"] } }
  ],
  "dependencies": [                          // what the migration waits on
    { "id": "dependency-provider-release",
      "title": "Provider test release for joint testing",
      "useRefs": ["use-payment-key-establishment"],
      "controller": "Acme Payments GmbH (payment provider)",
      "internalOwner": "Payments platform team",
      "requiredCapability": "Provider test release with PQ key establishment…",
      "requiredBy": "2027-03-31",            // when the bank needs it
      "supplierForecastBy": "2027-04-15",    // what the provider stated
      "supplierCommittedBy": null,           // what was agreed (absent = none)
      "constraints": ["No agreed delivery commitment yet."],
      "updates": [ { "at": "2026-12-22T10:00:00Z", "state": "unknown",
                     "rationale": "Forecast lands 15 days late." } ] }
  ]
}
```

Full runnable example: [`examples/pact-programme.example.json`](../examples/pact-programme.example.json)
— it binds to `examples/demo-app`, so `cypqcready scan examples/demo-app`
with it produces real attribution.

### Format rules

- **IDs share one namespace** across all record types (`e1` cannot be both
  an estate and an outcome). Pattern: `[A-Za-z0-9][A-Za-z0-9._:-]{0,127}`.
- **Dates are `YYYY-MM-DD`** and must be real calendar dates.
- **A use claims nothing without match rules** — `match.paths` and/or
  `match.ruleIds`, at least one entry. A use with no `match` is
  organisational context only.
- **Globs**: `**` spans path segments, `*` stays within one segment, `?`
  is one character; matching is case-sensitive. Patterns match the scan's
  corpus-relative paths (`app/payments.py`).
- **Timing inputs** (optional): `migrationDays` ≥ 1, `contingencyDays` ≥ 0,
  `threatScenarioDate` a real calendar date; `phases` keyed `"0"…"4"` with
  the same fields plus `urgency` (`critical|high|medium|low`). The roadmap
  computes `required_start = deadline − migration − contingency` per dated
  phase; without an estimate the phase stays explicitly `unresolved`.
- Unknown keys are rejected (fail fast, no silent drift), matching the
  `cypqcready.json` config behaviour.
- Paths match against **what a finding satisfies**: when a use constrains
  both dimensions, *both* must hold.

## 3. Attribution semantics

- A finding is attributed to **every use whose match rules it satisfies**
  (a shared component can legitimately serve several uses) — and thereby
  to each use's estate and outcomes.
- Findings that match nothing are **`unassigned`**, never guessed onto an
  estate. Unassigned is a result, not an error.
- Assets inherit the union of their findings' attributions, so an asset
  touching both assigned and unassigned files still shows its estate.
- Estate counts deduplicate: a finding matched by two uses of the same
  estate counts once per estate (and once per use).

## 4. CLI usage

```bash
cypqcready scan . --programme pact-programme.json          # explicit
cypqcready scan .                                          # auto-discovered:
                                                           #   <target>/pact-programme.json, then CWD
cypqcready scan . --format report                          # "PACT programme context" section
cypqcready scan . --format cbom                            # cypqcready:pact:* component properties
cypqcready validate pact-programme.json --profile pact     # CI consistency gate (exit 1 on issues)
```

`import-semgrep` accepts `--programme` too. Errors exit 1: a malformed
programme (broken JSON, dangling refs, bad dates) aborts the scan.

## 5. What you get back

- **Inventory JSON** gains a `pact` block: the programme summary, per-estate
  finding/asset counts with severity breakdowns, per-use counts, the
  unassigned remainder, dependencies with `forecastLagDays` (forecast minus
  required-by), per-asset attribution, and the normalised `timing` inputs.
- **Markdown report** gains a *PACT programme context* section: estate
  table and the dependency table with the three dates kept separate. Each
  dated roadmap phase gains a *Required start* line — computed
  (`deadline − migration − contingency`) when estimates exist, explicitly
  `unresolved` otherwise.
- **CycloneDX CBOM** gains `cypqcready:pact:estate` / `cypqcready:pact:use`
  / `cypqcready:pact:outcomes` properties on attributed crypto-asset
  components, and `cypqcready:pact:dataset` /
  `cypqcready:pact:roadmapTiming` / `cypqcready:pact:threatScenarioDate`
  on the target component.
- The **web console** renders the same sections byte-identically when a
  `pact-programme.json` is dropped together with source files (or
  understands the example corpus + example programme). Note: files picked
  through the file chooser carry only their basename (`payments.py`, not
  `app/payments.py`) — path globs with directories match on repo scans
  (GitHub URL), folder-relative corpora like the demo, or CLI scans.

## 6. What this deliberately does not do

- **No governance workflow.** Owners recorded here are declarations, not
  appointments; decisions and approvals stay in your systems. The scanner
  emits evidence, never authority.
- **No runtime truth.** Attribution is static analysis of declared match
  rules; negotiated protocol outcomes need network monitoring.
- **No PACT Core conformance claim.** The file format is an independent,
  simplified shape inspired by the framework's data model, versioned under
  `cypqcready.pact-programme/1`.
