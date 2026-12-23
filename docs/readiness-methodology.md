# Readiness methodology

This document defines exactly how CyPQCReady classifies assets, computes the
readiness score, builds the roadmap, and — just as importantly — where the
model ends.

## Detection

Rules are line-oriented patterns over code and configuration (see
`data/rules.json`; the same file drives both engines). Each rule declares:

- **severity** — quantum-**migration urgency**, not classical
  exploitability: `critical` (broken/deprecated now, or weak parameters),
  `high` (Shor-vulnerable public-key usage), `medium` (static-RSA key
  exchange, AES-128 category-1 symmetric, SHA-1), `low` (floor/config
  hygiene), `info` (inventory-only: PQ usage, certificates, keystores),
- **category** — `shor`, `grover`, `deprecated`, `tls`, `pq`, `hybrid`,
  `material`,
- **phase** — the roadmap phase the finding feeds (0–4).

Refinements: key-size extraction upgrades `RSA.generate(1024)` to
`RSA-1024` + `critical` (escalation < 2048); encrypted private keys
(`-----BEGIN ENCRYPTED PRIVATE KEY-----`) downgrade to `info`; curve
detection picks `ECDSA-P256` vs `ECDH-X25519` etc.; PQ alias resolution maps
`kyber768 → ML-KEM-768` (longest-first so `X25519MLKEM768` wins over
`ML-KEM-768`).

Config analyzers decode structured lines (cipher lists, SSH KEX/ciphers,
IPsec proposals, OpenSSL groups/SECLEVEL) into per-primitive findings:
`TLS_RSA_WITH_3DES_EDE_CBC_SHA` yields a static-RSA finding **and** a
3DES finding **and** a SHA-1 MAC finding — three assets, three severities.

## Classification

Every asset maps to exactly one classification (registry-driven):

| Classification | Rule | Examples |
|---|---|---|
| `classical-broken` | status `broken`/`disallowed` | MD5, RC4, RSA-1024, DES |
| `quantum-ready` | `pqc` and not hybrid | ML-KEM-768, ML-DSA-65, SLH-DSA |
| `hybrid` | `pqc` and `hybrid` | X25519MLKEM768, sntrup761x25519 |
| `quantum-vulnerable` | impact `shor` | RSA-2048, ECDSA-P256, Ed25519, FFDH |
| `grover-weakened` | impact `grover` | AES-128 (cat 1), SHA-256 (cat 2) |
| `acceptable` | everything else approved | AES-256-GCM, SHA-384, ChaCha20 |
| `material` | non-algorithm assets | certificates, private keys, keystores |

## Scoring

```
score    = max(0, 100 − (25·critical + 10·high + 4·medium + 1·low))
grade    = A ≥ 90 · B ≥ 75 · C ≥ 60 · D ≥ 40 · F < 40
```

- Each finding counts **once** (dedup by rule+file+line).
- `info` findings are inventory, not risk: weight 0.
- The score measures **remaining quantum-migration work**, so a fully
  vulnerable codebase saturates at F — that is the intended signal; the
  inventory and roadmap carry the nuance.

## Roadmap

Five phases mirroring the IR 8547 timeline (exact dates from the final
October 2026 report; EO 14412 / OMB M-26-15 deadlines apply to US federal
high-value assets):

| Phase | Focus | Anchor |
|---|---|---|
| 0 | Discovery & inventory | continuous |
| 1 | Critical cleanup (MD5/SHA-1/3DES/RC4/ECB/export/legacy TLS) | SHA-1 + 112-bit symmetric disallowed by 2030 |
| 2 | Quantum-safe **key establishment** (ML-KEM-768, hybrid groups) | 2030-12-31 (federal KEST), deprecation after 2030 |
| 3 | Quantum-safe **signatures** (ML-DSA-65/87, SLH-DSA) | 2031-12-31 (federal), disallowed after 2035 |
| 4 | Symmetric hardening (AES-256) & decommission classical | 2035 |

Actions are grouped by algorithm with counts, example files, the registry
replacement, and the citation (e.g. "IR 8547 Table 4").

## Transition statuses (verified sources)

- IR 8547 (final, Oct 2026) Tables 2/4: ECDSA, EdDSA, RSA, FF-DH/MQV,
  EC-DH/MQV ≥112-bit classical — **deprecated after 2030, disallowed after
  2035**.
- IR 8547 Table 5: ML-KEM-512/768/1024 approved (768 = NIST-recommended
  default); HQC selected, pending publication.
- IR 8547 Table 3: ML-DSA-44/65/87, SLH-DSA (12 sets), LMS/HSS, XMSS/XMSSMT
  approved; Falcon **absent** → `pending` (FIPS 206 draft).
- IR 8547 §112-bit symmetric: TDEA/3DES **disallowed in 2030**; SHA-1
  disallowed in FIPS-validated modules after 2030 (Table 8 note).
- OIDs: NIST CSOR algorithm registration (updated Sept 2026) + RFC 8410,
  RFC 5480, RFC 3370, RFC 1321 for externally-assigned identifiers.

## Limitations (read before quoting numbers)

1. **Static ≠ runtime.** A suite listed in a cipher string may never be
   negotiated; a library import may be dead code. Pair with traffic
   monitoring for ground truth.
2. **Regex precision.** Word-boundary guards eliminate common collisions
   (`\bdsa\b` does not match `ecdsa`; `idea` is only matched in cipher
   contexts) but exotic cases remain. Semgrep rules give higher precision
   where available.
3. **Suite-level approximations.** Suite tokens imply certificate/key sizes
   we cannot see (static-RSA suites report `RSA-Generic`).
4. **Score saturation.** Large vulnerable codebases hit F quickly; track
   score **trend** and phase progression, not the absolute number.
5. **Inventory-only assets** (certificates, keys) inform discovery but not
   scoring.

## Dated roadmap (required-start timing)

Each roadmap phase carries a structured deadline (`2030-12-31`,
`2031-12-31`, `2035-12-31` per NIST IR 8547) and, when the programme file
supplies estimates, a computed required-start date:

```
required_start = deadline − migration_days − contingency_days
```

- **Urgency, migration difficulty, required start and feasible delivery
  order are distinct quantities** — urgency comes from the phase's
  protection role (per-phase default, overridable via
  `timing.phases[phase].urgency`), required start is pure arithmetic, and
  delivery order additionally depends on dependencies and capacity.
- **Unresolved stays explicit.** Without a migration estimate the phase
  reports `resolution: "unresolved"` with no invented date — a missing
  estimate is never silently zero.
- **Quantum-threat dates are approved planning assumptions, not
  predictions** (`timing.threatScenarioDate` is echoed as a documented
  assumption in outputs).
- Contingency defaults to 0 when unset but is always shown explicitly in
  the computed line (`migration 180d + contingency 60d`), so a zero
  allowance is a visible choice, not an accident.

Inputs live in the programme file (`pact-programme.json`, `timing` key) —
see `docs/pact-companion.md`. Per PACT's qualification: changing the
schedule does not change the underlying protection need or binding
deadline.

Change any of the above by editing `data/rules.json` /
`data/registry.json`, regenerating with `scripts/sync_data.py`, and
updating the golden tests (`cli/tests/test_golden.py`,
`console/test/selftest.html`) — they intentionally fail when detection
changes so the change is a conscious one.
