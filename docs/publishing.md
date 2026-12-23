# Publishing the CLI to PyPI (Trusted Publishing)

The Python CLI (`cli/`) publishes to PyPI as the `cypqcready` distribution
using **Trusted Publishing** (OpenID Connect): the GitHub Actions workflow
authenticates directly to PyPI — **no API tokens are stored anywhere**.
The web console and semgrep packs are *not* part of the distribution; a
release-job audit step fails the build if anything outside `cypqcready/*`
ends up in the artifacts.

## One-time setup

Trusted Publishing bindings are **per registry** — TestPyPI and PyPI are
separate services with separate accounts, separate pending-publisher
records, and (by design) **separate GitHub environment names**. The
workflow filename is the same for both: `release-pypi.yml`.

1. **GitHub environments** — create two environments
   (Settings → Environments):
   - `testpypi` — no extra protection needed (dry-run target)
   - `pypi` — recommended: **Required reviewers** (you) so production
     publishes need a manual approval click after TestPyPI looks good
2. **TestPyPI pending publisher** — register at
   <https://test.pypi.org> (⚠ TestPyPI accounts are separate from PyPI —
   create one if you don't have it): *Account settings → Publishing →
   Add a new pending publisher*:
   | Field | Value |
   |---|---|
   | PyPI project name | `cypqcready` |
   | Owner | `cyfinoid` |
   | Repository | `CyPQCReady` |
   | Workflow filename | `release-pypi.yml` |
   | Environment name | `testpypi` |
3. **PyPI pending publisher** — same fields on <https://pypi.org>, except
   Environment name: `pypi`

> If a project already exists on an index (e.g. you uploaded manually
> once), add the trusted publisher on the **project's** Publishing page
> instead of using a pending publisher.

## Releasing

```bash
# 1. bump the version in cli/pyproject.toml (keep cli/README.md in sync if needed)
# 2. commit the bump (maintainers run this themselves)
git add cli/pyproject.toml
git commit -S -m "chore(release): cypqcready <version>"

# 3. tag and push the tag — this triggers release-pypi.yml
#    (-s: signed tag; the project signs every release tag)
git tag -s "v<version>" -m "cypqcready <version>"
git push origin "v<version>"
```

The pipeline then:
1. fails unless the tag equals `cli/pyproject.toml`'s version,
2. runs the unit suite + `cypqcready selftest`,
3. builds sdist + wheel from `cli/`,
4. runs `twine check`,
5. **audits artifact contents** — anything outside `cypqcready/*` (console,
   semgrep packs, examples, tests, repo `data/`) fails the release,
6. publishes to **TestPyPI** (environment `testpypi`) — your dry run,
7. **verifies the upload** — installs the exact published version back off
   the index with pip and uv and runs `cypqcready --version` + `selftest`,
8. publishes to **PyPI** (environment `pypi`) — if you enabled Required
   reviewers on that environment, this job waits for your approval —
   then repeats the same install verification against PyPI.

### TestPyPI dry run without a tag (workflow_dispatch)

For iterate-and-test loops you can trigger the workflow manually from the
GitHub UI/CLI — no commit, no tag:

```bash
gh workflow run release-pypi \
  --ref main \
  -f version=0.1.1.dev0     # any PEP 440-style version, e.g. 0.1.1rc1
```

In dispatch mode the workflow:

- rewrites `version = "..."` in `cli/pyproject.toml` to the input before
  building, so the **committed version is not touched**;
- publishes **only to TestPyPI** — the production `pypi` job is skipped
  (`publish-pypi` is gated to tag pushes), so a manual run can never reach
  production;
- verifies the upload with pip + uv as above (dev/rc versions install with
  `--pre`, since they are pre-releases per PEP 440).

Each `(project, version)` can still only be uploaded once — use a fresh dev
version (`0.1.1.dev0`, `0.1.1.dev1`, …) for each re-run of the same
content.

## Troubleshooting trusted publishing

**Error:** `Trusted publishing exchange failure: ... invalid-publisher:
valid token, but no corresponding publisher (Publisher with matching
claims was not found)`

The OIDC token itself was valid — GitHub's side (workflow, environment,
permissions) is correct. The registry you were publishing **to** has no
registered publisher matching the token's claims. Check, in order:

1. **Right site?** TestPyPI and PyPI are separate services with separate
   accounts. A publisher registered on pypi.org does nothing for a
   test.pypi.org upload (and vice versa). The failing job tells you which
   registry rejected the token (`repository-url` in the publish step).
2. **Registered at all?** If the project does not exist on that index yet
   (check `https://test.pypi.org/pypi/<name>/json` — 404 means it doesn't),
   you need a *pending publisher*: Account settings → Publishing → Add a
   new pending publisher. If the project already exists, add the trusted
   publisher on the **project's** Publishing page instead — a pending
   publisher is never consumed for an existing project.
3. **Exact strings?** Map the debug claims from the failure log onto the
   form fields — every one must match, case-sensitive (worked example from
   the first dispatch dry run, 2026-12-22):

   | Token claim | Form field | Must be |
   |---|---|---|
   | `repository_owner`: `cyfinoid` | Owner | `cyfinoid` |
   | `repository`: `CyPQCReady` | Repository | `CyPQCReady` |
   | `workflow_ref`: `.../release-pypi.yml@...` | Workflow filename | `release-pypi.yml` |
   | `sub`: `...:environment:testpypi` | Environment name | `testpypi` (TestPyPI) / `pypi` (PyPI) |
   | — | PyPI project name | `cypqcready` |

   The environment name differs **per registry** (`testpypi` vs `pypi`) —
   registering one on both sites with the same environment name is the
   classic mistake.

   ⚠ **Repository and Owner are exact, case-sensitive matches.** GitHub's
   OIDC claims use the repository's canonical casing — for this repo
   `cyfinoid/CyPQCReady` — regardless of how the form field was typed
   (hit in practice on 2026-12-22: a pending publisher registered as
   `cyfinoid/cypqcready` was rejected with exactly this error until it was
   re-registered as `cyfinoid/CyPQCReady`). Project-name casing is
   normalized per PEP 503, but register `cypqcready` (the distribution
   name in `cli/pyproject.toml`) to avoid confusion — and note the
   project is **created at first token mint using the form's spelling**,
   so a wrong-case registration permanently misnames the PyPI project
   (verified against warehouse's `mint_token` / `lookup_by_claims`,
   2026-12-22).

After fixing the registration, re-run the failed job (Actions → the failed
run → Re-run failed jobs) — no new dispatch or tag needed. The first
successful upload consumes the pending publisher and creates the project;
from then on the publisher lives in the project's own settings.

## TestPyPI caveats

- **One upload per (project, version).** A repeated dry run of the same
  version is rejected ("file already exists"). Use the `workflow_dispatch`
  mode above and bump a dev version for each re-run (`0.1.1.dev0`,
  `0.1.1.dev1`, …) — dev releases are hidden from `pip install` by default.
- Trust boundary note: TestPyPI is a shared playground — never install
  packages from it blindly; always combine with the real PyPI index as in
  the command above.

## Local dry run

```bash
python3 scripts/sync_data.py            # data bundles fresh
pip install build twine
python -m build --sdist --wheel cli/
python -m twine check cli/dist/*
pip install cli/dist/*.whl              # smoke test from another directory
cypqcready selftest && cypqcready --version
```

## Trust model notes

- The publish job has `id-token: write` scoped only to the `pypi`
  environment; PyPI validates the (repo, workflow, environment) triple
  against the pending-publisher record before accepting uploads.
- Version in `cli/pyproject.toml` is the single source of truth; the tag is
  just a pointer, and the workflow enforces they agree.
- `cli/LICENSE` is vendored for the sdist; a unit test fails if it drifts
  from the root `LICENSE`.
