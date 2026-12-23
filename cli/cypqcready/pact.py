"""PACT programme context: loading, validation, attribution, summaries.

Implements the programme-file feature from docs/pact-plan.md Phase B
(estates / outcomes / uses / dependencies + attribution). Inspired by the
HKMA/HKUST PACT Core Data Model but an independent, simplified shape owned
by this project (see NOTICE.md — referenced, not redistributed).

Design points carried over from the framework deliberately:
- Omitted technical facts mean unknown or not collected, never safe/passed.
- All record IDs share one dataset-wide namespace.
- External dependencies keep the three dates separate: requiredBy (the
  bank's need), supplierForecastBy (provider's calendar statement) and
  supplierCommittedBy (an agreed commitment) are never conflated.

Validation runs in full on load (strict — a malformed programme aborts the
scan with exit 1 via ProgrammeError) and is exposed through
`cypqcready validate --profile pact` for CI use. The browser console never
validates programmes; it only consumes them, so parity constraints apply
to the emitted inventory/CBOM/report, not to this module's error messages.

Glob matching for use.match.paths is hand-rolled here and mirrored in
console/js/core.js (CQR.pactGlobToRegex): `**` spans path segments,
`*` stays within one segment, `?` is one non-separator character.
Matching is case-sensitive on both engines.
"""

from __future__ import annotations

import datetime as _dt
import json
import re
from pathlib import Path

PROGRAMME_SCHEMA = "cypqcready.pact-programme/1"
PROGRAMME_FILENAME = "pact-programme.json"

ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

PROVENANCE_VALUES = ("fictional", "operational")
URGENCY_VALUES = ("critical", "high", "medium", "low")

TOP_LEVEL_KEYS = {"$schema", "datasetId", "title", "provenance",
                  "classification", "estates", "outcomes", "uses",
                  "dependencies", "timing", "exceptions"}
ESTATE_KEYS = {"id", "title", "owner", "scope", "exclusions"}
OUTCOME_KEYS = {"id", "title", "owner", "protection", "consequences",
                "protectionPeriod"}
USE_KEYS = {"id", "title", "estateRef", "outcomeRefs", "purpose", "match"}
DEPENDENCY_KEYS = {"id", "title", "useRefs", "controller", "internalOwner",
                   "requiredCapability", "requiredBy", "supplierForecastBy",
                   "supplierCommittedBy", "constraints", "updates"}
MATCH_KEYS = {"paths", "ruleIds"}
UPDATE_KEYS = {"at", "state", "rationale"}
TIMING_KEYS = {"migrationDays", "contingencyDays", "threatScenarioDate",
               "phases"}
PHASE_TIMING_KEYS = {"migrationDays", "contingencyDays", "urgency"}
VALID_PHASE_KEYS = {"0", "1", "2", "3", "4"}
EXCEPTION_KEYS = {"id", "title", "scope", "owner", "safeguards",
                  "expiresAt", "decisionRef"}
EXCEPTION_STATUS_VALUES = ("active", "expired", "undated")


class ProgrammeError(ValueError):
    """Raised for a malformed programme file (exit 1, not a crash)."""


def _nonempty_string(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _string_list(value: object) -> bool:
    return isinstance(value, list) and all(
        _nonempty_string(v) for v in value)


def _check_date(value: object, where: str, issues: list[str]) -> None:
    if value is None:
        return
    if not isinstance(value, str) or not DATE_RE.match(value):
        issues.append(f"{where}: date must be YYYY-MM-DD, got {value!r}")
        return
    try:
        _dt.date.fromisoformat(value)
    except ValueError:
        issues.append(f"{where}: {value!r} is not a real calendar date")


def _check_record_common(rec: object, where: str, issues: list[str]) -> None:
    if not isinstance(rec, dict):
        issues.append(f"{where}: must be an object")
        return
    rid = rec.get("id")
    if not isinstance(rid, str) or not ID_RE.match(rid or ""):
        issues.append(f"{where}.id: must match {ID_RE.pattern!r}, got {rid!r}")
    if not _nonempty_string(rec.get("title")):
        issues.append(f"{where}.title: must be a non-empty string")


def _check_int(value: object, where: str, minimum: int,
               issues: list[str]) -> None:
    if value is None:
        return
    # bool is an int subclass in Python — reject it like JS would.
    if not isinstance(value, int) or isinstance(value, bool) or \
            value < minimum:
        issues.append(f"{where}: must be an integer >= {minimum}, "
                      f"got {value!r}")


def _check_timing(timing: object, issues: list[str]) -> None:
    if not isinstance(timing, dict):
        issues.append("timing: must be an object")
        return
    unknown = set(timing) - TIMING_KEYS
    if unknown:
        issues.append(f"timing: unknown keys {sorted(unknown)}")
    _check_int(timing.get("migrationDays"), "timing.migrationDays", 1,
               issues)
    _check_int(timing.get("contingencyDays"), "timing.contingencyDays", 0,
               issues)
    _check_date(timing.get("threatScenarioDate"),
                "timing.threatScenarioDate", issues)
    phases = timing.get("phases")
    if phases is not None:
        if not isinstance(phases, dict):
            issues.append("timing.phases: must be an object keyed by "
                          'phase number ("0"…"4")')
            return
        for key, value in phases.items():
            if key not in VALID_PHASE_KEYS:
                issues.append(f"timing.phases.{key}: unknown phase key "
                              f'(valid: "0"…"4")')
                continue
            if not isinstance(value, dict):
                issues.append(f"timing.phases.{key}: must be an object")
                continue
            unknown_p = set(value) - PHASE_TIMING_KEYS
            if unknown_p:
                issues.append(f"timing.phases.{key}: unknown keys "
                              f"{sorted(unknown_p)}")
            _check_int(value.get("migrationDays"),
                       f"timing.phases.{key}.migrationDays", 1, issues)
            _check_int(value.get("contingencyDays"),
                       f"timing.phases.{key}.contingencyDays", 0, issues)
            if value.get("urgency") is not None and \
                    value["urgency"] not in URGENCY_VALUES:
                issues.append(f"timing.phases.{key}.urgency: must be one "
                              f"of {URGENCY_VALUES}, got "
                              f"{value['urgency']!r}")


def validate_programme(data: object) -> list[str]:
    """Full structural + semantic validation. Returns a list of issues;
    an empty list means the programme is well-formed and internally
    consistent."""
    issues: list[str] = []
    if not isinstance(data, dict):
        return ["programme must contain a JSON object"]
    if data.get("$schema") != PROGRAMME_SCHEMA:
        issues.append(f"$schema must be {PROGRAMME_SCHEMA!r}, "
                      f"got {data.get('$schema')!r}")
    if not _nonempty_string(data.get("datasetId")):
        issues.append("datasetId: must be a non-empty string")
    if not _nonempty_string(data.get("title")):
        issues.append("title: must be a non-empty string")
    if data.get("provenance") is not None and \
            data.get("provenance") not in PROVENANCE_VALUES:
        issues.append(f"provenance must be one of {PROVENANCE_VALUES}, "
                      f"got {data.get('provenance')!r}")
    if data.get("classification") is not None and \
            not _nonempty_string(data["classification"]):
        issues.append("classification: must be a non-empty string when set")
    if data.get("timing") is not None:
        _check_timing(data["timing"], issues)
    unknown = set(data) - TOP_LEVEL_KEYS
    if unknown:
        issues.append(f"unknown top-level keys: {sorted(unknown)}")

    # ---- records + the shared dataset-wide ID namespace
    seen_ids: dict[str, str] = {}

    def claim(rid: object, where: str) -> None:
        if isinstance(rid, str) and ID_RE.match(rid):
            if rid in seen_ids:
                issues.append(f"{where}: id {rid!r} already used by "
                              f"{seen_ids[rid]} (IDs share one namespace)")
            else:
                seen_ids[rid] = where

    estates = data.get("estates") or []
    outcomes = data.get("outcomes") or []
    uses = data.get("uses") or []
    dependencies = data.get("dependencies") or []
    for key, value in (("estates", estates), ("outcomes", outcomes),
                       ("uses", uses), ("dependencies", dependencies)):
        if not isinstance(value, list):
            issues.append(f"{key}: must be an array")

    for i, est in enumerate(estates):
        where = f"estates[{i}]"
        _check_record_common(est, where, issues)
        if isinstance(est, dict):
            claim(est.get("id"), where)
            for key in ("owner", "scope"):
                if est.get(key) is not None and \
                        not _nonempty_string(est[key]):
                    issues.append(f"{where}.{key}: must be a non-empty "
                                  f"string when set")
            if est.get("exclusions") is not None and \
                    not _string_list(est["exclusions"]):
                issues.append(f"{where}.exclusions: must be an array of "
                              f"non-empty strings")
    for i, out in enumerate(outcomes):
        where = f"outcomes[{i}]"
        _check_record_common(out, where, issues)
        if isinstance(out, dict):
            claim(out.get("id"), where)
            for key in ("owner", "protection", "consequences",
                        "protectionPeriod"):
                if out.get(key) is not None and \
                        not _nonempty_string(out[key]):
                    issues.append(f"{where}.{key}: must be a non-empty "
                                  f"string when set")
    for i, use in enumerate(uses):
        where = f"uses[{i}]"
        _check_record_common(use, where, issues)
        if not isinstance(use, dict):
            continue
        claim(use.get("id"), where)
        if not _nonempty_string(use.get("estateRef")):
            issues.append(f"{where}.estateRef: must be a non-empty string")
        refs = use.get("outcomeRefs")
        if refs is not None and not _string_list(refs):
            issues.append(f"{where}.outcomeRefs: must be an array of "
                          f"non-empty strings")
        if use.get("purpose") is not None and \
                not _nonempty_string(use["purpose"]):
            issues.append(f"{where}.purpose: must be a non-empty string "
                          f"when set")
        match = use.get("match")
        if match is not None:
            if not isinstance(match, dict):
                issues.append(f"{where}.match: must be an object")
            else:
                unknown_m = set(match) - MATCH_KEYS
                if unknown_m:
                    issues.append(f"{where}.match: unknown keys "
                                  f"{sorted(unknown_m)}")
                paths = match.get("paths") or []
                rule_ids = match.get("ruleIds") or []
                if "paths" in match and not _string_list(paths):
                    issues.append(f"{where}.match.paths: must be an array "
                                  f"of non-empty strings")
                if "ruleIds" in match and not _string_list(rule_ids):
                    issues.append(f"{where}.match.ruleIds: must be an "
                                  f"array of non-empty strings")
                if not paths and not rule_ids:
                    issues.append(f"{where}.match: needs at least one of "
                                  f"paths / ruleIds")
                for pat in (paths if isinstance(paths, list) else []):
                    try:
                        glob_to_regex(pat)
                    except re.error as e:
                        issues.append(f"{where}.match.paths: {pat!r} is "
                                      f"not a valid glob ({e})")
    for i, dep in enumerate(dependencies):
        where = f"dependencies[{i}]"
        _check_record_common(dep, where, issues)
        if not isinstance(dep, dict):
            continue
        claim(dep.get("id"), where)
        refs = dep.get("useRefs")
        if not _string_list(refs) or not refs:
            issues.append(f"{where}.useRefs: must be a non-empty array of "
                          f"non-empty strings")
        for key in ("controller", "internalOwner", "requiredCapability"):
            if dep.get(key) is not None and not _nonempty_string(dep[key]):
                issues.append(f"{where}.{key}: must be a non-empty string "
                              f"when set")
        for key in ("requiredBy", "supplierForecastBy",
                    "supplierCommittedBy"):
            _check_date(dep.get(key), f"{where}.{key}", issues)
        if dep.get("constraints") is not None and \
                not _string_list(dep["constraints"]):
            issues.append(f"{where}.constraints: must be an array of "
                          f"non-empty strings")
        updates = dep.get("updates")
        if updates is not None:
            if not isinstance(updates, list):
                issues.append(f"{where}.updates: must be an array")
            else:
                for j, upd in enumerate(updates):
                    uwhere = f"{where}.updates[{j}]"
                    if not isinstance(upd, dict):
                        issues.append(f"{uwhere}: must be an object")
                        continue
                    unknown_u = set(upd) - UPDATE_KEYS
                    if unknown_u:
                        issues.append(f"{uwhere}: unknown keys "
                                      f"{sorted(unknown_u)}")
                    if not _nonempty_string(upd.get("at")):
                        issues.append(f"{uwhere}.at: must be a non-empty "
                                      f"timestamp")
                    if not _nonempty_string(upd.get("state")):
                        issues.append(f"{uwhere}.state: must be a "
                                      f"non-empty string")
                    if upd.get("rationale") is not None and \
                            not _nonempty_string(upd["rationale"]):
                        issues.append(f"{uwhere}.rationale: must be a "
                                      f"non-empty string when set")

    exceptions = data.get("exceptions") or []
    if data.get("exceptions") is not None and \
            not isinstance(data.get("exceptions"), list):
        issues.append("exceptions: must be an array")
    for i, exc in enumerate(exceptions):
        where = f"exceptions[{i}]"
        _check_record_common(exc, where, issues)
        if not isinstance(exc, dict):
            continue
        claim(exc.get("id"), where)
        unknown_e = set(exc) - EXCEPTION_KEYS
        if unknown_e:
            issues.append(f"{where}: unknown keys {sorted(unknown_e)}")
        scope = exc.get("scope")
        if not isinstance(scope, dict):
            issues.append(f"{where}.scope: must be an object with "
                          f"ruleIds and/or paths")
        else:
            unknown_s = set(scope) - MATCH_KEYS
            if unknown_s:
                issues.append(f"{where}.scope: unknown keys "
                              f"{sorted(unknown_s)}")
            paths = scope.get("paths") or []
            rule_ids = scope.get("ruleIds") or []
            if "paths" in scope and not _string_list(paths):
                issues.append(f"{where}.scope.paths: must be an array of "
                              f"non-empty strings")
            if "ruleIds" in scope and not _string_list(rule_ids):
                issues.append(f"{where}.scope.ruleIds: must be an array "
                              f"of non-empty strings")
            if not paths and not rule_ids:
                issues.append(f"{where}.scope: needs at least one of "
                              f"paths / ruleIds")
            for pat in (paths if isinstance(paths, list) else []):
                try:
                    glob_to_regex(pat)
                except re.error as e:
                    issues.append(f"{where}.scope.paths: {pat!r} is not a "
                                  f"valid glob ({e})")
        if exc.get("owner") is not None and not _nonempty_string(exc["owner"]):
            issues.append(f"{where}.owner: must be a non-empty string "
                          f"when set")
        if exc.get("safeguards") is not None and \
                not _string_list(exc["safeguards"]):
            issues.append(f"{where}.safeguards: must be an array of "
                          f"non-empty strings")
        _check_date(exc.get("expiresAt"), f"{where}.expiresAt", issues)
        if exc.get("decisionRef") is not None and \
                not _nonempty_string(exc["decisionRef"]):
            issues.append(f"{where}.decisionRef: must be a non-empty "
                          f"string when set")

    # ---- referential integrity (PACT record-check analogue)
    estate_ids = {e.get("id") for e in estates
                  if isinstance(e, dict) and isinstance(e.get("id"), str)}
    outcome_ids = {o.get("id") for o in outcomes
                   if isinstance(o, dict) and isinstance(o.get("id"), str)}
    use_ids = {u.get("id") for u in uses
               if isinstance(u, dict) and isinstance(u.get("id"), str)}
    for i, use in enumerate(uses):
        if not isinstance(use, dict):
            continue
        where = f"uses[{i}]"
        if isinstance(use.get("estateRef"), str) and \
                use["estateRef"] not in estate_ids:
            issues.append(f"{where}.estateRef: {use['estateRef']!r} does "
                          f"not resolve to any estate")
        for ref in (use.get("outcomeRefs") or []):
            if isinstance(ref, str) and ref not in outcome_ids:
                issues.append(f"{where}.outcomeRefs: {ref!r} does not "
                              f"resolve to any outcome")
    for i, dep in enumerate(dependencies):
        if not isinstance(dep, dict):
            continue
        for ref in (dep.get("useRefs") or []):
            if isinstance(ref, str) and ref not in use_ids:
                issues.append(f"dependencies[{i}].useRefs: {ref!r} does "
                              f"not resolve to any use")

    return issues


def structural_issues(data: object) -> list[str]:
    """Light checks for `validate` without a profile (document shape only)."""
    if not isinstance(data, dict):
        return ["programme must contain a JSON object"]
    issues: list[str] = []
    if data.get("$schema") != PROGRAMME_SCHEMA:
        issues.append(f"$schema must be {PROGRAMME_SCHEMA!r}, "
                      f"got {data.get('$schema')!r}")
    if not _nonempty_string(data.get("datasetId")):
        issues.append("datasetId: must be a non-empty string")
    if not _nonempty_string(data.get("title")):
        issues.append("title: must be a non-empty string")
    return issues


# --------------------------------------------------------------- glob engine
# Mirrored in console/js/core.js (CQR.pactGlobToRegex / CQR.pactPathMatches).
# `**` spans separators, `*` and `?` do not; everything else is literal.

def glob_to_regex(pattern: str) -> "re.Pattern[str]":
    # `**` spans path segments; `*` stays within one; `?` is exactly one
    # non-separator character. Everything else is literal (escaped).
    out = []
    for ch in pattern:
        if ch in ("*", "?"):
            out.append(ch)
        else:
            out.append(re.escape(ch))
    src = "".join(out)
    src = (src.replace("**", "\x00")
              .replace("*", "[^/]*")
              .replace("?", "[^/]")
              .replace("\x00", ".*"))
    return re.compile(src + "$")


def path_matches(patterns: list[str], path: str) -> bool:
    return any(glob_to_regex(p).match(path) for p in patterns)


def _constrained_match(rules: dict, finding: dict) -> bool:
    """Shared dimension semantics for use match rules and exception
    scopes: the subject satisfies every dimension that is constrained
    (paths and/or ruleIds); a rule set constraining nothing matches
    nothing."""
    paths = rules.get("paths") or []
    rule_ids = rules.get("ruleIds") or []
    if not paths and not rule_ids:
        return False
    if paths and not path_matches(paths, str(finding.get("file", ""))):
        return False
    if rule_ids and finding.get("ruleId") not in rule_ids:
        return False
    return True


def use_matches_finding(use: dict, finding: dict) -> bool:
    """A use with match rules claims a finding when the finding satisfies
    every dimension the use constrains (paths and/or ruleIds); a use
    without match rules is organisational context and claims nothing."""
    match = use.get("match")
    if not isinstance(match, dict):
        return False
    return _constrained_match(match, finding)


def exception_covers(exc: dict, finding: dict) -> bool:
    """An accepted exception covers a finding when the finding satisfies
    its scope (same dimension semantics as use match rules)."""
    scope = exc.get("scope")
    if not isinstance(scope, dict):
        return False
    return _constrained_match(scope, finding)


def exception_status(exc: dict, today: str) -> str:
    """active = dated and not yet expired (expiresAt >= today);
    expired = dated but past; undated = no expiry. Suppression requires
    active — expired or undated exceptions always re-flag."""
    expires = exc.get("expiresAt")
    if not isinstance(expires, str) or not DATE_RE.match(expires):
        return "undated"
    if not _real_date(expires):
        return "undated"
    return "active" if expires >= today else "expired"


def _real_date(value: str) -> bool:
    try:
        _dt.date.fromisoformat(value)
    except ValueError:
        return False
    return True


# ------------------------------------------------------------- CI gate

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3,
                 "info": 4}


def gate_partition(findings: list[dict], programme: dict, threshold: int,
                   today: str) -> tuple[list[dict], list[dict]]:
    """Split findings at/above the severity threshold into (breaches,
    suppressed). Only ACTIVE exceptions suppress; expired or undated ones
    re-flag. `today` is the policy reference date (the gate evaluates at
    run time; the inventory block records status as of the scan date)."""
    exceptions = _active_exceptions(programme, today)
    breaches: list[dict] = []
    suppressed: list[dict] = []
    for f in findings:
        rank = SEVERITY_RANK.get(f.get("severity"), 9)
        if rank > threshold:
            continue
        covered = any(exception_covers(e, f) for e in exceptions)
        (suppressed if covered else breaches).append(f)
    return breaches, suppressed


# --------------------------------------------------------------- attribution

def attribute_findings(programme: dict,
                       findings: list[dict]) -> dict[str, dict]:
    """finding id -> {uses, estates, outcomes}, programme order preserved.
    A finding claimed by several uses appears under each (a shared
    component can legitimately serve several uses); estates are the
    deduplicated estates of those uses."""
    uses = programme.get("uses") or []
    estate_of = {}
    for u in uses:
        if isinstance(u, dict):
            estate_of[u.get("id")] = u.get("estateRef")

    result: dict[str, dict] = {}
    for f in findings:
        hit_uses: list[str] = []
        for u in uses:
            if isinstance(u, dict) and use_matches_finding(u, f):
                uid = u.get("id")
                if uid and uid not in hit_uses:
                    hit_uses.append(uid)
        if not hit_uses:
            continue
        estates: list[str] = []
        for uid in hit_uses:
            ref = estate_of.get(uid)
            if ref and ref not in estates:
                estates.append(ref)
        uses_by_id = _uses_by_id(uses)
        outcomes: list[str] = []
        for uid in hit_uses:
            for ref in ((uses_by_id.get(uid) or {}).get("outcomeRefs")
                        or []):
                if ref not in outcomes:
                    outcomes.append(ref)
        result[f["id"]] = {"uses": hit_uses, "estates": estates,
                           "outcomes": outcomes}
    return result


def _uses_by_id(uses: list) -> dict:
    return {u.get("id"): u for u in uses if isinstance(u, dict)}


def asset_attributions(programme: dict, assets: list[dict],
                       by_finding: dict[str, dict] | None = None,
                       findings: list[dict] | None = None) -> dict[str, dict]:
    """asset id -> {estates, uses, outcomes} — union of the attributions
    of the asset's findings. `by_finding` may be passed when already
    computed (attribute_findings); otherwise it is derived from
    `findings`."""
    if by_finding is None:
        if findings is None:
            raise TypeError("asset_attributions needs by_finding or findings")
        by_finding = attribute_findings(programme, findings)
    out: dict[str, dict] = {}
    for a in assets:
        estates: list[str] = []
        uses: list[str] = []
        outcomes: list[str] = []
        for fid in a.get("findingIds", []):
            att = by_finding.get(fid)
            if not att:
                continue
            for key, bag in (("estates", estates), ("uses", uses),
                             ("outcomes", outcomes)):
                for v in att[key]:
                    if v not in bag:
                        bag.append(v)
        if estates or uses or outcomes:
            out[a["id"]] = {"estates": estates, "uses": uses,
                            "outcomes": outcomes}
    return out


def _timing_echo(timing: object) -> dict:
    """Normalised timing inputs for the inventory pact block (mirrored in
    core.js). Defensive against console-dropped unvalidated programmes."""
    def _int_or_none(value: object) -> object:
        return value if isinstance(value, int) and \
            not isinstance(value, bool) else None

    if not isinstance(timing, dict):
        return None
    phases = timing.get("phases")
    phases_out: dict = {}
    if isinstance(phases, dict):
        for key in sorted(phases):
            value = phases[key]
            if not isinstance(value, dict):
                continue
            phases_out[key] = {
                "migrationDays": _int_or_none(value.get("migrationDays")),
                "contingencyDays": _int_or_none(value.get("contingencyDays")),
                "urgency": value.get("urgency")
                if value.get("urgency") in URGENCY_VALUES else None,
            }
    threat = timing.get("threatScenarioDate")
    return {
        "migrationDays": _int_or_none(timing.get("migrationDays")),
        "contingencyDays": _int_or_none(timing.get("contingencyDays")),
        "threatScenarioDate": threat if isinstance(threat, str)
        and DATE_RE.match(threat) else None,
        "phases": phases_out,
    }


def _active_exceptions(programme: dict, today: str) -> list[dict]:
    return [e for e in (programme.get("exceptions") or [])
            if isinstance(e, dict)
            and exception_status(e, today) == "active"]


def _active_coverage_map(programme: dict, findings: list[dict],
                         today: str) -> tuple[list[dict], dict]:
    """(active exceptions, finding id -> active exception ids covering
    it), exception/programme order preserved."""
    exceptions = _active_exceptions(programme, today)
    active_by_finding: dict[str, list] = {}
    for f in findings:
        ids = [e.get("id") for e in exceptions if exception_covers(e, f)]
        if ids:
            active_by_finding[f["id"]] = ids
    return exceptions, active_by_finding


def _asset_covering_ids(exceptions: list[dict],
                        active_by_finding: dict[str, list],
                        assets: list[dict]) -> dict[str, list]:
    """asset id -> active exception ids covering EVERY finding of the
    asset (assets without findings are never covered)."""
    covering: dict[str, list] = {}
    for a in assets:
        fids = a.get("findingIds") or []
        if not fids:
            continue
        ids = [e.get("id") for e in exceptions
               if all(e.get("id") in active_by_finding.get(fid, [])
                      for fid in fids)]
        if ids:
            covering[a["id"]] = ids
    return covering


def _exceptions_block(programme: dict, findings: list[dict],
                      assets: list[dict], today: str) -> dict | None:
    """Accepted-departure register (plan Phase D), grouped by status as of
    `today`. Per-exception counts: findings covered by an ACTIVE
    exception; assets fully covered by it (every finding). Expired or
    undated exceptions stay listed — they never suppress."""
    exceptions = [e for e in (programme.get("exceptions") or [])
                  if isinstance(e, dict)]
    if not exceptions:
        return None
    _, active_by_finding = _active_coverage_map(programme, findings, today)
    covering_by_asset = _asset_covering_ids(
        _active_exceptions(programme, today), active_by_finding, assets)
    out: dict = {"active": [], "expired": [], "undated": []}
    for exc in exceptions:
        eid = exc.get("id")
        status = exception_status(exc, today)
        f_n = sum(1 for f in findings
                  if eid in active_by_finding.get(f["id"], []))
        a_n = sum(1 for a in assets
                  if eid in covering_by_asset.get(a["id"], []))
        out[status].append({
            "id": eid,
            "title": exc.get("title"),
            "owner": exc.get("owner"),
            "scope": _scope_echo(exc.get("scope")),
            "safeguards": list(exc.get("safeguards") or []),
            "expiresAt": exc.get("expiresAt"),
            "decisionRef": exc.get("decisionRef"),
            "findings": f_n,
            "assets": a_n,
        })
    return out


def _scope_echo(scope: object) -> dict:
    """Normalised exception scope (mirrored in core.js)."""
    if not isinstance(scope, dict):
        return {"paths": [], "ruleIds": []}
    paths = scope.get("paths")
    rule_ids = scope.get("ruleIds")
    return {
        "paths": list(paths) if _string_list(paths) else [],
        "ruleIds": list(rule_ids) if _string_list(rule_ids) else [],
    }


def build_pact_block(programme: dict, findings: list[dict],
                     assets: list[dict], today: str | None = None) -> dict:
    """The inventory['pact'] block. Pure function of (programme, findings,
    assets) so both engines can emit it byte-identically."""
    by_finding = attribute_findings(programme, findings)
    per_asset = asset_attributions(programme, assets, by_finding=by_finding)

    estates_out = []
    for est in programme.get("estates") or []:
        eid = est.get("id")
        est_findings = [f for f in findings
                        if eid in by_finding.get(f["id"], {}).get("estates",
                                                                  [])]
        est_assets = [a for a in assets
                      if eid in per_asset.get(a["id"], {}).get("estates",
                                                               [])]
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0,
                  "info": 0}
        for f in est_findings:
            sev = f.get("severity")
            if sev in counts:
                counts[sev] += 1
        estates_out.append({
            "id": eid,
            "title": est.get("title"),
            "owner": est.get("owner"),
            "findings": len(est_findings),
            "assets": len(est_assets),
            "severityCounts": counts,
        })

    uses_out = []
    for u in programme.get("uses") or []:
        uid = u.get("id")
        uses_out.append({
            "id": uid,
            "title": u.get("title"),
            "estateRef": u.get("estateRef"),
            "outcomeRefs": list(u.get("outcomeRefs") or []),
            "findings": sum(1 for f in findings
                            if uid in by_finding.get(f["id"], {})
                            .get("uses", [])),
        })

    outcomes_out = []
    for out in programme.get("outcomes") or []:
        oid = out.get("id")
        outcomes_out.append({
            "id": oid,
            "title": out.get("title"),
            "owner": out.get("owner"),
            "uses": [u.get("id") for u in (programme.get("uses") or [])
                     if isinstance(u, dict)
                     and oid in (u.get("outcomeRefs") or [])],
        })

    deps_out = []
    for dep in programme.get("dependencies") or []:
        lag = None
        req, fc = dep.get("requiredBy"), dep.get("supplierForecastBy")
        if isinstance(req, str) and isinstance(fc, str) and \
                DATE_RE.match(req) and DATE_RE.match(fc):
            try:
                lag = (_dt.date.fromisoformat(fc)
                       - _dt.date.fromisoformat(req)).days
            except ValueError:
                lag = None
        deps_out.append({
            "id": dep.get("id"),
            "title": dep.get("title"),
            "useRefs": list(dep.get("useRefs") or []),
            "controller": dep.get("controller"),
            "internalOwner": dep.get("internalOwner"),
            "requiredCapability": dep.get("requiredCapability"),
            "requiredBy": req,
            "supplierForecastBy": fc,
            "supplierCommittedBy": dep.get("supplierCommittedBy"),
            "forecastLagDays": lag,
            "updates": list(dep.get("updates") or []),
        })

    assigned = len(by_finding)
    unassigned_assets = sum(1 for a in assets if a["id"] not in per_asset)
    active_exceptions, active_by_finding = _active_coverage_map(
        programme, findings, today) if today else ((), {})
    asset_covering = _asset_covering_ids(active_exceptions,
                                         active_by_finding,
                                         assets) if today else {}
    return {
        "programme": {
            "datasetId": programme.get("datasetId"),
            "title": programme.get("title"),
            "provenance": programme.get("provenance") or "operational",
            "classification": programme.get("classification"),
        },
        "estates": estates_out,
        "outcomes": outcomes_out,
        "uses": uses_out,
        "unassigned": {
            "findings": len(findings) - assigned,
            "assets": unassigned_assets,
        },
        "dependencies": deps_out,
        # Timing inputs (plan Phase C), normalised: global estimates,
        # threat-scenario planning date, and per-phase overrides. The
        # resolved required-start dates live on the roadmap phases.
        "timing": _timing_echo(programme.get("timing"))
        if programme.get("timing") is not None else None,
        # Accepted-departure register (plan Phase D), status as of the
        # scan date (the CI gate evaluates at its own run time).
        "exceptions": _exceptions_block(programme, findings, assets,
                                        today) if today else None,
        # Per-asset attribution (only assets with at least one attributed
        # finding, in asset order) so emitters read it without recomputing
        # match rules. `exceptions` lists active accepted departures that
        # cover every finding of the asset (plan Phase D).
        "assets": [
            {"id": a["id"],
             "estates": per_asset[a["id"]]["estates"],
             "uses": per_asset[a["id"]]["uses"],
             "outcomes": per_asset[a["id"]]["outcomes"],
             "exceptions": asset_covering.get(a["id"], [])}
            for a in assets if a["id"] in per_asset
        ],
    }


# ------------------------------------------------------------------- loading

def load_programme(explicit: str | None = None,
                   target: str | None = None) -> dict | None:
    """Load and fully validate a programme file. Auto-discovery mirrors
    config.load_config: explicit --programme path, else
    pact-programme.json in the target directory, else in the CWD.
    A missing file returns None (never an error); an explicit path that
    does not exist, or any validation issue, raises ProgrammeError."""
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit))
    else:
        if target:
            p = Path(target)
            base = p if p.is_dir() else p.parent
            candidates.append(base / PROGRAMME_FILENAME)
        candidates.append(Path.cwd() / PROGRAMME_FILENAME)
    for path in candidates:
        if not path.is_file():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as e:
            raise ProgrammeError(f"{path}: invalid JSON: {e}") from e
        issues = validate_programme(data)
        if issues:
            raise ProgrammeError(f"{path}: " + "; ".join(issues))
        return data
    if explicit:
        raise ProgrammeError(f"programme file not found: {explicit}")
    return None
