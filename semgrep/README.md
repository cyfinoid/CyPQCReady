# semgrep rules — CyPQCReady pack

CBOM-ready semgrep rules for post-quantum migration discovery. See
[`../docs/semgrep.md`](../docs/semgrep.md) for full usage, the metadata
contract, and CI recipes.

```bash
# from the repository root
semgrep scan --config semgrep/cypqcready-code.yml \
             --config semgrep/cypqcready-configs.yml \
             path/to/repo --json > semgrep.json
cypqcready import-semgrep semgrep.json --format cbom -o cbom.json
```

Rules are tested against `examples/demo-app` in the CI test suite
(`cli/tests/test_semgrep_import.py::test_real_semgrep_run_imports`, skipped
cleanly when semgrep is not installed — injectable via
`CYPQCREADY_SEMGREP=/path/to/semgrep`).
