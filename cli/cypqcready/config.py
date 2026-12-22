"""Project configuration for CERT-In conformance fields (cypqcready.json).

CERT-In §4.2 mandates SBOM data fields (supplier, author of data, unique
identifier namespace) that static analysis cannot discover. Organizations
provide them once per project in a `cypqcready.json` file; CLI flags
override file values. JSON keeps the stdlib-only contract intact for
Python 3.10 (tomllib needs 3.11+).

Lookup order: --config PATH, else cypqcready.json in the target directory,
else in the current working directory. Missing file is not an error — the
emitters then record the mandated fields as explicit "unknown" and
`validate --profile cert-in` flags them.
"""

from __future__ import annotations

import json
from pathlib import Path

CONFIG_FILENAME = "cypqcready.json"

BOM_LEVELS = ("top-level", "n-level", "delivery", "transitive", "complete")
BOM_CLASSES = ("design", "source", "build", "analyzed", "deployed", "runtime")


class ConfigError(ValueError):
    """Raised for malformed configuration content (exit 1, not a crash)."""


def _org_entity(value: object, where: str) -> dict:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"{where} must be an object with a 'name' field")
    name = value.get("name")
    out: dict = {}
    if name is not None:
        if not isinstance(name, str) or not name.strip():
            raise ConfigError(f"{where}.name must be a non-empty string")
        out["name"] = name.strip()
    for key in ("url", "email"):
        if value.get(key) is not None:
            if not isinstance(value[key], str):
                raise ConfigError(f"{where}.{key} must be a string")
            out[key] = value[key]
    return out


def _validate(data: object, where: str) -> dict:
    if not isinstance(data, dict):
        raise ConfigError(f"{where} must contain a JSON object")
    out: dict = {"org": {}, "bom": {}}
    org = out["org"]
    org["supplier"] = _org_entity(data.get("supplier"), "supplier")
    org["author"] = _org_entity(data.get("author"), "author")
    if data.get("namespace") is not None:
        if not isinstance(data["namespace"], str) \
                or not data["namespace"].strip():
            raise ConfigError("namespace must be a non-empty string")
        org["namespace"] = data["namespace"].strip()
    if data.get("license") is not None:
        if not isinstance(data["license"], str) \
                or not data["license"].strip():
            raise ConfigError("license must be a non-empty SPDX id string")
        org["license"] = data["license"].strip()
    if data.get("componentVersion") is not None:
        if not isinstance(data["componentVersion"], str) \
                or not data["componentVersion"].strip():
            raise ConfigError("componentVersion must be a non-empty string")
        org["componentVersion"] = data["componentVersion"].strip()
    bom = out["bom"]
    if data.get("bom") is not None:
        if not isinstance(data["bom"], dict):
            raise ConfigError("bom must be an object")
        level = data["bom"].get("level")
        if level is not None:
            if level not in BOM_LEVELS:
                raise ConfigError(
                    f"bom.level must be one of {BOM_LEVELS}, got {level!r}")
            bom["level"] = level
        bclass = data["bom"].get("class")
        if bclass is not None:
            if bclass not in BOM_CLASSES:
                raise ConfigError(
                    f"bom.class must be one of {BOM_CLASSES}, got {bclass!r}")
            bom["class"] = bclass
    unknown = set(data) - {
        "supplier", "author", "namespace", "license", "componentVersion",
        "bom",
    }
    if unknown:
        raise ConfigError(f"unknown configuration keys: {sorted(unknown)}")
    return out


def load_config(explicit: str | None = None,
                target: str | None = None) -> dict:
    """Load and validate cypqcready.json. Never raises FileNotFoundError:
    a missing file yields the empty config ({'org': {}, 'bom': {}})."""
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit))
    else:
        if target:
            p = Path(target)
            base = p if p.is_dir() else p.parent
            candidates.append(base / CONFIG_FILENAME)
        candidates.append(Path.cwd() / CONFIG_FILENAME)
    for path in candidates:
        if not path.is_file():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as e:
            raise ConfigError(f"{path}: invalid JSON: {e}") from e
        return _validate(data, str(path))
    if explicit:
        raise ConfigError(f"config file not found: {explicit}")
    return {"org": {}, "bom": {}}


def apply_overrides(cfg: dict, supplier: str | None = None,
                    author: str | None = None, namespace: str | None = None,
                    license_id: str | None = None,
                    component_version: str | None = None,
                    bom_level: str | None = None,
                    bom_class: str | None = None) -> dict:
    """Merge CLI flag overrides into a loaded config (flags win)."""
    out = json.loads(json.dumps(cfg))  # deep copy
    org, bom = out["org"], out["bom"]
    if supplier:
        org.setdefault("supplier", {})
        org["supplier"]["name"] = supplier
    if author:
        org.setdefault("author", {})
        org["author"]["name"] = author
    if namespace:
        org["namespace"] = namespace
    if license_id:
        org["license"] = license_id
    if component_version:
        org["componentVersion"] = component_version
    if bom_level:
        bom["level"] = bom_level
    if bom_class:
        bom["class"] = bom_class
    return out
