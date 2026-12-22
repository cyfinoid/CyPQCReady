# Contributing to CyPQCReady

Thanks for helping make the post-quantum transition auditable!

## Ground rules

- **Python CLI**: stdlib-only. No runtime dependencies, ever — the CLI must
  install and run air-gapped. Tests may use dev-only tools (pytest,
  playwright).
- **Web console**: vanilla HTML/CSS/JS, zero dependencies, no CDN, no build
  step, must keep working from `file://`.
- **Every data claim needs a source.** Algorithm statuses, security
  categories, and OIDs must cite NIST IR 8547 / FIPS / CSOR / RFC / SPDX CAL
  in `refs`. No memory-sourced table entries.

## Changing the registry or rules

`data/registry.json` and `data/rules.json` are the **single source of
truth**. After editing them:

```bash
python3 scripts/sync_data.py     # regenerates cli copies + console bundles
```

CI fails if generated artifacts are stale (`sync_data.py --check`).

The regexes in `rules.json` must run identically in Python `re` and
JavaScript RegExp: no inline flags (use `"ci": true`), no lookbehind, no
named groups, no `\A`/`\z`.

**Golden tests will fail** if detection counts change
(`cli/tests/test_golden.py`, `console/test/selftest.html`). That is by
design: update the goldens in the same PR and explain the delta.

## Testing

```bash
python3 -m playwright install chromium        # once, for e2e
PYTHONPATH=cli python3 -m pytest cli/tests tests/e2e -v
```

- New CLI code needs unittest coverage (happy path + edge cases + error
  paths); run `coverage run --source=cli/cypqcready -m pytest cli/tests`.
- New rules need at least one fixture in `examples/demo-app` (or a unit
  test) that fires them, and one that must **not** fire.
- Semgrep rule changes: `cli/tests/test_semgrep_import.py` runs the real
  semgrep when available (skipped otherwise).

## Security-sensitive contributions

We accept crypto-detection improvements, registry corrections with
citations, and new emitters. We do **not** accept: code that phones home,
runtime dependencies for the CLI, or dynamic code execution
(`eval`/`new Function`) in the console.

## Changelog

User-visible changes update both `CHANGELOG.md` (one bullet) and
`DETAILED_CHANGELOG.md` (dated long-form entry, newest first).
