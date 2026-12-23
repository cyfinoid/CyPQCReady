"""CyPQCReady — enterprise readiness toolkit for the post-quantum transition.

Discovers cryptographic assets in code and configuration, classifies them
against NIST IR 8547 transition timelines, and emits CycloneDX CBOM,
SPDX 3.0.1, SARIF, and readiness reports. Fully offline, stdlib-only.
"""

import json as _json
import pathlib as _pl
import re as _re

PKG_DATA = _pl.Path(__file__).resolve().parent / "data"

TOOL_NAME = "cypqcready"
INVENTORY_SCHEMA = "cypqcready.inventory/2"


def _resolve_version() -> str:
    # The version must always agree with cli/pyproject.toml (the release
    # pipeline enforces tag==pyproject and verifies it post-publish), so it
    # is never hardcoded here. A neighboring pyproject.toml is
    # authoritative for source-tree runs: an egg-info left in the tree by
    # an earlier build would otherwise shadow the real version with stale
    # metadata. Installed runs (no neighboring pyproject) read the
    # distribution metadata. If neither is available, fail loudly via the
    # sentinel rather than reporting a stale number.
    import importlib.metadata as _metadata

    pyproject = _pl.Path(__file__).resolve().parent.parent / "pyproject.toml"
    if pyproject.is_file():
        m = _re.search(r'^version = "(.+)"',
                       pyproject.read_text(encoding="utf-8"), _re.M)
        if m:
            return m.group(1)
    try:
        return _metadata.version("cypqcready")
    except _metadata.PackageNotFoundError:
        pass
    return "0.0.0+unknown"


__version__ = _resolve_version()


def load_registry() -> dict:
    return _json.loads((PKG_DATA / "registry.json").read_text(encoding="utf-8"))


def load_rules() -> dict:
    return _json.loads((PKG_DATA / "rules.json").read_text(encoding="utf-8"))


def load_vulndb() -> dict:
    return _json.loads((PKG_DATA / "vulndb.json").read_text(encoding="utf-8"))


def load_pact_map() -> dict:
    return _json.loads((PKG_DATA / "pact-map.json").read_text(encoding="utf-8"))
