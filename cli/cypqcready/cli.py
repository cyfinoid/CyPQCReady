"""Command-line interface for CyPQCReady.

Exit codes:
  0 — success (no policy threshold crossed)
  1 — usage / IO / validation errors
  2 — --fail-on threshold met (CI gate)
"""

from __future__ import annotations

import argparse
import base64
import datetime as _dt
import hashlib
import io
import json
import pathlib
import re
import shutil
import subprocess
import sys
from contextlib import redirect_stdout

from . import INVENTORY_SCHEMA, TOOL_NAME, __version__
from . import emit_cdx, emit_csaf, emit_qbom, emit_report, emit_sarif, \
    emit_spdx, emit_vex, emit_pactcore
from . import semgrep_import, validate as _validate
from . import config as _config
from . import pact as _pact
from .pact import PROGRAMME_SCHEMA
from .engine import Engine, SEVERITY_ORDER
from .util import truncate

SEV_RANK = {s: i for i, s in enumerate(
    ["critical", "high", "medium", "low", "info"])}


class Parser(argparse.ArgumentParser):
    """Argument parser whose usage errors exit 1 (documented code) instead
    of argparse's default 2, which this CLI reserves for policy breaches."""

    def error(self, message):  # pragma: no cover - exercised via main()
        self.print_usage(sys.stderr)
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        raise SystemExit(1)


def _now_iso(now: str | None) -> str:
    if now:
        return now
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _build_engine() -> Engine:
    from . import load_registry, load_rules, load_vulndb
    return Engine(load_registry(), load_rules(), load_vulndb())


def _load_org_config(args, target: str | None = None) -> tuple[dict, dict]:
    """cypqcready.json + CLI flag overrides -> (org, bom) for the inventory."""
    try:
        cfg = _config.load_config(getattr(args, "config", None), target)
        cfg = _config.apply_overrides(
            cfg,
            supplier=getattr(args, "supplier", None),
            author=getattr(args, "author", None),
            namespace=getattr(args, "namespace", None),
            license_id=getattr(args, "license", None),
            component_version=getattr(args, "component_version", None),
            bom_level=getattr(args, "bom_level", None),
            bom_class=getattr(args, "bom_class", None),
        )
        args.qbom_meta_loaded = emit_qbom.load_qbom_meta(
            getattr(args, "qbom_meta", None))
    except _config.ConfigError as e:
        print(f"error: {e}", file=sys.stderr)
        raise SystemExit(1)
    return cfg.get("org", {}), cfg.get("bom", {})


def _load_programme(args, target: str | None = None) -> dict | None:
    """pact-programme.json (docs/pact-plan.md Phase B): explicit
    --programme path, else auto-discovered in the target directory, then
    the CWD. Missing file is fine; malformed file exits 1."""
    try:
        return _pact.load_programme(getattr(args, "programme", None), target)
    except _pact.ProgrammeError as e:
        print(f"error: {e}", file=sys.stderr)
        raise SystemExit(1)


def _format_doc(inventory: dict, fmt: str, cdx_version: str,
                qbom_meta: dict | None = None):
    if fmt == "json":
        return json.dumps(inventory, indent=2, ensure_ascii=False) + "\n"
    if fmt == "cbom":
        return json.dumps(emit_cdx.emit(inventory, cdx_version), indent=2) + "\n"
    if fmt == "vex":
        return json.dumps(emit_vex.emit(inventory, cdx_version), indent=2) + "\n"
    if fmt == "csaf":
        return json.dumps(emit_csaf.emit(inventory, cdx_version), indent=2) + "\n"
    if fmt == "qbom":
        return json.dumps(
            emit_qbom.emit(inventory, qbom_meta, cdx_version), indent=2) + "\n"
    if fmt == "spdx":
        return json.dumps(emit_spdx.emit(inventory), indent=2) + "\n"
    if fmt == "pact-core":
        return json.dumps(emit_pactcore.emit(inventory), indent=2) + "\n"
    if fmt == "sarif":
        return json.dumps(emit_sarif.emit(inventory), indent=2) + "\n"
    if fmt == "report":
        return emit_report.emit(inventory)
    raise ValueError(f"unsupported format {fmt!r}")


FORMATS = ("table", "json", "cbom", "vex", "csaf", "qbom", "spdx",
           "pact-core", "sarif", "report")


_OUTPUT_SUFFIX = {
    "json": "cypqcready.json",
    "cbom": "cypqcready.cyclonedx-{cdx}.json",
    "vex": "cypqcready.vex.json",
    "csaf": "cypqcready.csaf.json",
    "qbom": "cypqcready.qbom.json",
    "spdx": "cypqcready.spdx.json",
    "pact-core": "cypqcready.pact-core.json",
    "sarif": "cypqcready.sarif.json",
    "report": "cypqcready.report.md",
    "table": "cypqcready.txt",
}


def _output_filename(fmt: str, cdx_version: str) -> str:
    return _OUTPUT_SUFFIX[fmt].format(cdx=cdx_version)


def _print_table(inventory: dict, color: bool = True) -> None:
    r = inventory["readiness"]
    out = sys.stdout

    def c(code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if color else text

    grade_code = {"A": "32", "B": "32", "C": "33", "D": "33", "F": "31"}.get(
        r["grade"], "0")
    out.write(c("1;36", f"\n  {TOOL_NAME} {__version__} — post-quantum readiness\n"))
    out.write(f"  target   : {inventory['meta'].get('target', '')}\n")
    out.write(f"  files    : {r['filesScanned']} scanned, "
              f"{r['filesSkipped']} skipped\n")
    out.write(f"  findings : {r['findingsCount']}\n")
    sc = r["severityCounts"]
    out.write(f"  severity : " + c("31", f"crit {sc['critical']}") + "  "
              + c("91", f"high {sc['high']}") + "  "
              + c("33", f"med {sc['medium']}") + "  "
              + c("90", f"low {sc['low']}") + "  "
              + c("90", f"info {sc['info']}") + "\n")
    out.write(f"  readiness: score {r['score']}/100 → grade "
              + c("1;" + grade_code, f"{r['grade']} ({r['gradeLabel']})") + "\n")
    if not r["pqPresent"]:
        out.write(c("33",
                    "  note     : no post-quantum primitives detected — see Phase 2/3\n"))

    cc = r.get("classificationCounts") or {}
    if cc:
        out.write("\n  assets by classification:\n")
        for k in sorted(cc, key=lambda x: -cc[x]):
            out.write(f"    {k:<22} {cc[k]}\n")

    out.write("\n  top findings:\n")
    top = sorted(inventory["findings"],
                 key=lambda f: (SEV_RANK.get(f["severity"], 9),
                                f["file"], f["line"]))[:12]
    for f in top:
        sev_color = {"critical": "31", "high": "91", "medium": "33",
                     "low": "90", "info": "90"}.get(f["severity"], "0")
        sev_padded = f"{f['severity']:<8}"
        out.write(f"    [{c(sev_color, sev_padded)}] {f['file']}:{f['line']} "
                  f"{truncate(f['label'] + ' — ' + (f['note'] or f['match']), 72)}\n")
    if r["findingsCount"] > len(top):
        out.write(f"    … and {r['findingsCount'] - len(top)} more\n")

    out.write("\n  roadmap:\n")
    for ph in inventory["roadmap"]:
        n = sum(a["count"] for a in ph["actions"])
        out.write(f"    {ph['phase']}: {ph['title']} — {n} finding(s)"
                  + ("" if n == 0 else f"  [{truncate(ph['deadline'], 48)}]") + "\n")
    out.write("\n  next steps: --format cbom|spdx|sarif|report|json (see --help)\n\n")


def _table_text(inventory, color: bool = False) -> str:
    buf = io.StringIO()
    with redirect_stdout(buf):
        _print_table(inventory, color=color)
    return buf.getvalue()


def _emit_outputs(args, inventory: dict) -> list[tuple[str, str]]:
    """Return [(filename, content)] for the requested formats."""
    outputs: list[tuple[str, str]] = []
    formats = args.format or ["table"]
    for fmt in formats:
        if fmt == "table":
            if args.out:  # table can be written to a file like any format
                outputs.append(("cypqcready.txt",
                                _table_text(inventory, color=False)))
            continue
        outputs.append((_output_filename(fmt, args.cdx),
                        _format_doc(inventory, fmt, args.cdx,
                                    getattr(args, 'qbom_meta_loaded',
                                            None))))
    return outputs


def _gate_check(args, findings: list[dict],
                programme: dict | None) -> int:
    """--fail-on policy gate (exit 2). With a programme, findings covered
    by an ACTIVE exception (owner + expiry in the programme register) do
    not breach; expired or undated exceptions always re-flag (plan Phase
    D). The gate evaluates at run time."""
    if not args.fail_on:
        return 0
    threshold = SEV_RANK[args.fail_on]
    today = _dt.date.today().isoformat()
    if programme:
        breaches, suppressed = _pact.gate_partition(
            findings, programme, threshold, today)
    else:
        breaches = [f for f in findings
                    if SEV_RANK.get(f["severity"], 9) <= threshold]
        suppressed = []
    if breaches:
        msg = (f"policy: {len(breaches)} finding(s) at or above "
               f"'{args.fail_on}' — failing (exit 2)")
        if suppressed:
            msg += (f"; {len(suppressed)} covered by active exceptions "
                    f"(programme register)")
        print(msg, file=sys.stderr)
        return 2
    if suppressed:
        print(f"policy: all {len(suppressed)} finding(s) at or above "
              f"'{args.fail_on}' covered by active exceptions — passing",
              file=sys.stderr)
    return 0


def cmd_scan(args) -> int:
    engine = _build_engine()
    target = pathlib.Path(args.path)
    if not target.exists():
        print(f"error: path does not exist: {target}", file=sys.stderr)
        return 1
    org, bom = _load_org_config(args, str(target))
    programme = _load_programme(args, str(target))
    findings, stats = engine.scan_root(str(target), excludes=args.exclude)
    inventory = engine.build_inventory(findings, stats, _now_iso(args.now),
                                       org=org, bom=bom,
                                       programme=programme)

    formats = args.format or ["table"]
    outputs = _emit_outputs(args, inventory)
    if args.out:
        out = pathlib.Path(args.out)
        if out.suffix and len(outputs) == 1:
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(outputs[0][1], encoding="utf-8")
            print(f"wrote {out}", file=sys.stderr)
        else:
            out.mkdir(parents=True, exist_ok=True)
            for name, content in outputs:
                (out / name).write_text(content, encoding="utf-8")
                print(f"wrote {out / name}", file=sys.stderr)
    else:
        for fmt in formats:
            if fmt == "table":
                if not args.quiet:
                    _print_table(inventory, color=not args.no_color)
            else:
                sys.stdout.write(_format_doc(
                    inventory, fmt, args.cdx,
                    getattr(args, 'qbom_meta_loaded', None)))
    # (stdout carries exactly the requested formats; summaries go to stderr
    #  only via policy messages)

    return _gate_check(args, findings, programme)


def cmd_import_semgrep(args) -> int:
    engine = _build_engine()
    try:
        data = semgrep_import.load(args.semgrep_json)
    except (OSError, json.JSONDecodeError) as e:
        print(f"error: cannot read semgrep JSON: {e}", file=sys.stderr)
        return 1
    stats = {"target": args.semgrep_json, "filesScanned": 0,
             "filesSkipped": 0, "binaryFiles": 0, "bytes": 0,
             "skippedExts": {}, "excludes": []}
    org, bom = _load_org_config(args)
    programme = _load_programme(args)
    inventory = semgrep_import.import_inventory(data, engine, stats,
                                                _now_iso(args.now),
                                                org=org, bom=bom,
                                                programme=programme)
    outputs = _emit_outputs(args, inventory)
    if args.out:
        out = pathlib.Path(args.out)
        if out.suffix and len(outputs) == 1:
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(outputs[0][1], encoding="utf-8")
            print(f"wrote {out}", file=sys.stderr)
        else:
            out.mkdir(parents=True, exist_ok=True)
            for name, content in outputs:
                (out / name).write_text(content, encoding="utf-8")
                print(f"wrote {out / name}", file=sys.stderr)
    else:
        for fmt in args.format or ["json"]:
            if fmt == "table":
                _print_table(inventory, color=not args.no_color)
            else:
                sys.stdout.write(_format_doc(
                    inventory, fmt, args.cdx,
                    getattr(args, 'qbom_meta_loaded', None)))
    if args.fail_on:
        return _gate_check(args, inventory["findings"], programme)
    return 0


def cmd_validate(args) -> int:
    try:
        kind, issues = _validate.validate_file(args.file)
        if args.profile == "cert-in":
            issues = issues + _validate.certin_profile(
                pathlib.Path(args.file).read_text(encoding="utf-8"))
        elif args.profile == "pact":
            if kind != "pact-programme":
                print("error: --profile pact applies to PACT programme "
                      f"documents ({PROGRAMME_SCHEMA}); got {kind}",
                      file=sys.stderr)
                return 1
            issues = issues + _validate.pact_profile(
                pathlib.Path(args.file).read_text(encoding="utf-8"))
    except OSError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    if kind == "unknown" and issues:
        for issue in issues:
            print(f"error: {issue}", file=sys.stderr)
        return 1
    if issues:
        print(f"{kind}: {len(issues)} issue(s) in {args.file}:")
        for issue in issues:
            print(f"  - {issue}")
        return 1
    print(f"OK: {args.file} is a structurally valid {kind} document")
    return 0


def _find_openssl() -> str | None:
    """Injectable openssl lookup (tests monkeypatch this; absence-case
    tested per the repo's hermeticity guidance)."""
    return shutil.which("openssl")


def cmd_sign(args) -> int:
    """CERT-In 5.3.3.2 / Table 8 Attestations: attach a SHA-256 digest
    manifest to a BOM document, optionally plus a detached signature via
    the openssl CLI (only when available; graceful digest-only fallback).
    """
    path = pathlib.Path(args.file)
    try:
        data = path.read_bytes()
    except OSError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    attestation = {
        "document": path.name,
        "sha256": hashlib.sha256(data).hexdigest(),
        "algorithm": "SHA-256",
        "tool": f"{TOOL_NAME} {__version__}",
        "created": _now_iso(args.now),
    }
    if args.sign_key:
        openssl = _find_openssl()
        if not openssl:
            print("warning: openssl not found — writing digest-only "
                  "attestation (install openssl or point PATH at it to "
                  "add a detached signature)", file=sys.stderr)
        else:
            try:
                proc = subprocess.run(
                    [openssl, "dgst", "-sha256", "-sign", args.sign_key,
                     str(path)],
                    capture_output=True, timeout=60, check=True)
            except subprocess.CalledProcessError as e:
                detail = (e.stderr or b"").decode(errors="replace").strip()
                print(f"warning: openssl signing failed "
                      f"({detail or e}) — writing digest-only "
                      f"attestation", file=sys.stderr)
            except (subprocess.TimeoutExpired, OSError) as e:
                print(f"warning: openssl signing failed ({e}) — writing "
                      f"digest-only attestation", file=sys.stderr)
            else:
                attestation["signature"] = {
                    "algorithm": "detached (openssl dgst -sha256)",
                    "value": base64.b64encode(proc.stdout).decode("ascii"),
                    "keyId": pathlib.Path(args.sign_key).name,
                }
    out = pathlib.Path(args.out) if args.out else \
        pathlib.Path(str(path) + ".attestation.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(attestation, indent=2) + "\n",
                   encoding="utf-8")
    print(f"wrote {out}", file=sys.stderr)
    return 0


# CBOM properties carry the human status labels (emit_cdx._STATUS_LABEL),
# so the review gate ranks/deadlines by label. Keys mirror that table.
_STATUS_LABEL_RANK = {
    "NIST-approved": 0,
    "NIST-approved (with caveats)": 1,
    "pending standardization": 2,
    "not a NIST standard": 2,
    "deprecated after 2030, disallowed after 2035 (IR 8547)": 3,
    "disallowed in 2030 (IR 8547 112-bit symmetric)": 4,
    "deprecated by NIST": 5,
    "disallowed by NIST": 6,
    "classically broken": 7,
}
_DEADLINE_BY_LABEL = {
    "deprecated after 2030, disallowed after 2035 (IR 8547)": "2035-12-31",
    "disallowed in 2030 (IR 8547 112-bit symmetric)": "2030-12-31",
}


def _load_cbom(path: str) -> tuple[dict | None, str | None]:
    try:
        text = pathlib.Path(path).read_text(encoding="utf-8")
    except OSError as e:
        return None, f"cannot read {path}: {e}"
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as e:
        return None, f"{path}: invalid JSON: {e}"
    if not isinstance(doc, dict) or \
            doc.get("bomFormat") not in ("CycloneDX", "CBOM"):
        return None, f"{path}: not a CycloneDX CBOM document"
    return doc, None


def _target_props(doc: dict) -> dict[str, str]:
    comp = (doc.get("metadata") or {}).get("component") or {}
    return {p.get("name"): str(p.get("value", ""))
            for p in comp.get("properties") or []}


def _int_prop(props: dict[str, str], name: str) -> int:
    try:
        return int(props.get(name, "0") or "0")
    except ValueError:
        return 0


def _evidence_of(doc: dict) -> dict:
    """Evidence record carried in a CBOM's target properties
    (cypqcready:pact:evidence* — plan Phase E)."""
    props = _target_props(doc)
    return {
        "fingerprint": props.get("cypqcready:pact:evidenceFingerprint")
        or None,
        "collected": props.get("cypqcready:pact:evidenceCollected") or None,
        "method": props.get("cypqcready:pact:evidenceMethod") or None,
    }


def cmd_review(args) -> int:
    """CERT-In 8.4.2.8 / 7.1.15: quarterly review gate. Diff two CBOMs,
    report drift and days-to-IR-8547-deadline; exit 2 on regressions."""
    previous, err = _load_cbom(args.previous)
    if err:
        print(f"error: {err}", file=sys.stderr)
        return 1
    current, err = _load_cbom(args.current)
    if err:
        print(f"error: {err}", file=sys.stderr)
        return 1

    def summarize(doc: dict) -> dict:
        out = {}
        for comp in doc.get("components") or []:
            props = {p.get("name"): str(p.get("value", ""))
                     for p in comp.get("properties") or []}
            out[comp.get("bom-ref") or comp.get("name", "?")] = {
                "name": comp.get("name", "?"),
                "classification": props.get("cypqcready:classification",
                                            "unknown"),
                "status": props.get("cypqcready:status", ""),
            }
        return out

    prev, curr = summarize(previous), summarize(current)
    now_raw = _now_iso(args.now) or ""
    today = now_raw[:10] if now_raw else _dt.date.today().isoformat()
    try:
        _dt.date.fromisoformat(today)
    except ValueError:
        print(f"error: --now must be ISO-8601 (got {args.now!r})",
              file=sys.stderr)
        return 1
    prev_ev, curr_ev = _evidence_of(previous), _evidence_of(current)
    if prev_ev["fingerprint"] and curr_ev["fingerprint"]:
        evidence_line = (f"- evidence: previous `{prev_ev['fingerprint']}` "
                         f"({prev_ev['collected'] or '?'}) superseded by "
                         f"current `{curr_ev['fingerprint']}` "
                         f"({curr_ev['collected'] or '?'})")
    else:
        evidence_line = ("- evidence: no evidence record in one or both "
                         "documents (regenerate with a current version)")
    lines = [f"# CERT-In quarterly review — {today}", "",
             f"- previous: `{args.previous}` "
             f"({(previous.get('metadata') or {}).get('timestamp', '?')})",
             f"- current : `{args.current}` "
             f"({(current.get('metadata') or {}).get('timestamp', '?')})",
             evidence_line,
             ""]

    added = [r for r in curr if r not in prev]
    removed = [r for r in prev if r not in curr]
    changed = [r for r in curr if r in prev and curr[r] != prev[r]]
    lines.append(f"## Drift ({len(added)} added, {len(removed)} removed, "
                 f"{len(changed)} changed)")
    lines.append("")
    for r in sorted(added):
        lines.append(f"- **added** {curr[r]['name']} "
                     f"({curr[r]['classification']})")
    for r in sorted(removed):
        lines.append(f"- **removed** {prev[r]['name']} "
                     f"({prev[r]['classification']})")
    for r in sorted(changed):
        lines.append(f"- **changed** {curr[r]['name']}: "
                     f"{prev[r]['classification']}/{prev[r]['status']} → "
                     f"{curr[r]['classification']}/{curr[r]['status']}")
    lines.append("")

    lines.append("## Days to IR 8547 deadlines (current CBOM)")
    lines.append("")
    deadline_rows = []
    for r, info in sorted(curr.items(), key=lambda kv: kv[1]["name"]):
        deadline = _DEADLINE_BY_LABEL.get(info["status"])
        if deadline:
            days = (_dt.date.fromisoformat(deadline)
                    - _dt.date.fromisoformat(today)).days
            deadline_rows.append((info["name"], deadline, days))
    if deadline_rows:
        lines.append("| Asset | Disallow-by | Days left |")
        lines.append("|---|---|---:|")
        for name, deadline, days in deadline_rows:
            lines.append(f"| {name} | {deadline} | {days} |")
    else:
        lines.append("_No assets carry an IR 8547 disallow deadline._")
    lines.append("")

    # Exception register drift (plan Phase D): flag exceptions that
    # expired since the previous review. Counts come from the CBOMs'
    # target component properties (emitted when a programme is loaded).
    prev_props, curr_props = _target_props(previous), _target_props(current)
    prev_expired = _int_prop(prev_props, "cypqcready:pact:exceptionsExpired")
    curr_expired = _int_prop(curr_props, "cypqcready:pact:exceptionsExpired")
    curr_active = _int_prop(curr_props, "cypqcready:pact:exceptionsActive")
    curr_undated = _int_prop(curr_props, "cypqcready:pact:exceptionsUndated")
    expired_ids_raw = curr_props.get(
        "cypqcready:pact:exceptionsExpiredIds", "")
    expired_ids = [x.strip() for x in expired_ids_raw.split(",")
                   if x.strip()] if expired_ids_raw else []
    lines.append("## Exception register (current CBOM)")
    lines.append("")
    if curr_props.get("cypqcready:pact:exceptionsActive") is not None:
        lines.append(f"- active: {curr_active} · expired: {curr_expired} · "
                     f"undated: {curr_undated}")
        if expired_ids:
            lines.append(f"- expired since this scan: "
                         f"{', '.join(expired_ids)}")
    else:
        lines.append("_No exception register in this CBOM (no programme "
                     "loaded)._")
    lines.append("")

    regressions = []
    for r in added:
        info = curr[r]
        if info["classification"] in ("quantum-vulnerable",
                                      "classical-broken", "grover-weakened"):
            regressions.append(f"new vulnerable asset: {info['name']} "
                               f"({info['classification']})")
    for r in changed:
        before, after = prev[r], curr[r]
        old_rank = _STATUS_LABEL_RANK.get(before["status"], 0)
        new_rank = _STATUS_LABEL_RANK.get(after["status"], 0)
        if new_rank > old_rank:
            regressions.append(f"status regression: {after['name']} "
                               f"{before['status'] or '-'} → "
                               f"{after['status'] or '-'}")
    if curr_expired > prev_expired:
        detail = (f" ({', '.join(expired_ids)})" if expired_ids else "")
        regressions.append(f"exceptions expired since previous review: "
                           f"{prev_expired} → {curr_expired}{detail}")
    if regressions:
        lines.append(f"## Regressions ({len(regressions)})")
        lines.append("")
        for reg in regressions:
            lines.append(f"- {reg}")
        lines.append("")
        report = "\n".join(lines)
        if args.out:
            pathlib.Path(args.out).write_text(report + "\n",
                                              encoding="utf-8")
            print(f"wrote {args.out}", file=sys.stderr)
        else:
            sys.stdout.write(report + "\n")
        print(f"policy: {len(regressions)} regression(s) since previous "
              f"review — failing (exit 2)", file=sys.stderr)
        return 2

    lines.append("## Regressions")
    lines.append("")
    lines.append("_None._ Quarterly review passes (exit 0). "
                 "Recurrence: at least quarterly per CERT-In 8.4.2.8.")
    report = "\n".join(lines)
    if args.out:
        pathlib.Path(args.out).write_text(report + "\n", encoding="utf-8")
        print(f"wrote {args.out}", file=sys.stderr)
    else:
        sys.stdout.write(report + "\n")
    return 0


def cmd_selftest(_args) -> int:
    engine = _build_engine()
    ok = True
    reg = engine.registry
    for alg in reg["algorithms"]:
        for field in ("id", "name", "primitive", "impact", "status", "mode"):
            if field not in alg:
                print(f"registry: algorithm {alg.get('id')!r} missing {field}")
                ok = False
    # OIDs are legitimately shared across entries: parameter-set variants
    # (RSA-2048/3072/4096) share rsaEncryption, and curve OIDs are used by
    # both the ECDH and ECDSA entries. The checkable invariant is syntax.
    oid_re = re.compile(r"^\d+(\.\d+)+$")
    for a in reg["algorithms"]:
        oid = a.get("oid")
        if oid and not oid_re.match(oid):
            print(f"registry: {a['id']} has malformed OID {oid!r}")
            ok = False
    ids = [a["id"] for a in reg["algorithms"]]
    if len(ids) != len(set(ids)):
        print("registry: duplicate algorithm ids")
        ok = False
    for rule in engine.rules["rules"]:
        try:
            engine._patterns(rule)
        except re.error as e:
            print(f"rules: {rule['id']} pattern fails to compile: {e}")
            ok = False
    # CERT-In 8.4.2.4 implement-vs-use roles are mandatory rule metadata.
    for rule in engine.rules["rules"]:
        if rule.get("role") not in ("implement", "use"):
            print(f"rules: {rule['id']} missing/invalid role "
                  f"{rule.get('role')!r}")
            ok = False
    # Vulnerability map entries (CERT-In 7.1.7/8.4.1.7) need id + condition
    # + reference and at least one matcher.
    for entry in engine.vulndb.get("entries", []):
        for field in ("id", "condition", "severity", "note", "ref"):
            if field not in entry:
                print(f"vulndb: entry {entry.get('id', '?')!r} missing "
                      f"{field}")
                ok = False
        if not any(k in entry for k in ("algorithmPrefixes", "tlsVersions",
                                        "suiteRegex")):
            print(f"vulndb: entry {entry.get('id', '?')!r} has no matcher")
            ok = False
        if entry.get("suiteRegex"):
            try:
                re.compile(entry["suiteRegex"])
            except re.error as e:
                print(f"vulndb: {entry['id']} suiteRegex fails to compile: "
                      f"{e}")
                ok = False
    # PACT activity map integrity (docs/pact-plan.md Phase A): ids unique,
    # pillars/sections present, contribution tokens defined, pillar set
    # complete.
    from . import load_pact_map
    pact = load_pact_map()
    pact_features = set(pact.get("features") or {})
    pact_pillars = set(pact.get("pillars") or {})
    seen_pact_ids = set()
    for act in pact.get("activities") or []:
        aid = act.get("id")
        for field in ("id", "pillar", "section", "title", "contributes",
                      "detail"):
            if field not in act:
                print(f"pact-map: activity {aid!r} missing {field}")
                ok = False
        if aid in seen_pact_ids:
            print(f"pact-map: duplicate activity id {aid!r}")
            ok = False
        seen_pact_ids.add(aid)
        if act.get("pillar") not in pact_pillars:
            print(f"pact-map: {aid!r} references unknown pillar "
                  f"{act.get('pillar')!r}")
            ok = False
        unknown_tokens = [t for t in (act.get("contributes") or [])
                          if t not in pact_features]
        if unknown_tokens:
            print(f"pact-map: {aid!r} references undefined features "
                  f"{unknown_tokens}")
            ok = False
    for pillar_key in pact.get("pillars") or {}:
        if not any((a.get("pillar") == pillar_key)
                   for a in pact.get("activities") or []):
            print(f"pact-map: pillar {pillar_key!r} has no activities")
            ok = False
    from .engine import ANALYZERS
    for rule in engine.rules["rules"]:
        if rule.get("analyzer") and rule["analyzer"] not in ANALYZERS:
            print(f"rules: {rule['id']} references unknown analyzer "
                  f"{rule['analyzer']!r}")
            ok = False
    for rule in engine.rules["rules"]:
        alg = rule.get("algorithm")
        if alg and alg != "ECC" and alg not in engine.algorithms:
            print(f"rules: {rule['id']} references unknown algorithm {alg!r}")
            ok = False
        for variant in (rule.get("bitsVariants") or {}).values():
            if variant not in engine.algorithms:
                print(f"rules: {rule['id']} bitsVariant {variant!r} unknown")
                ok = False
    # alias targets must exist
    for k, v in reg.get("aliases", {}).items():
        if v is not None and v not in engine.algorithms:
            print(f"registry: alias {k!r} -> unknown id {v!r}")
            ok = False
    print("selftest: " + ("OK" if ok else "FAILED"))
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    ap = Parser(
        prog=TOOL_NAME,
        description="Post-quantum cryptography readiness scanner: discover, "
                    "classify, and plan migration of cryptographic assets.",
        epilog=f"Inventory schema: {INVENTORY_SCHEMA}. "
               f"Standards: CycloneDX 1.7/1.6 CBOM, SPDX 3.0.1, SARIF 2.1.0. "
               f"Transition statuses per NIST IR 8547 (final, Oct 2026).")
    ap.add_argument("--version", action="version",
                    version=f"{TOOL_NAME} {__version__}")
    sub = ap.add_subparsers(dest="command", required=True,
                            parser_class=Parser)

    fmt_help = "output formats (repeatable; default: table)"
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--format", action="append", choices=FORMATS,
                        help=fmt_help)
    common.add_argument("-o", "--out", default=None,
                        help="output file (single format) or directory (multiple)")
    common.add_argument("--cdx", choices=["1.7", "1.6"], default="1.7",
                        help="CycloneDX spec version for --format cbom (default 1.7)")
    common.add_argument("--fail-on", choices=list(SEV_RANK), default=None,
                        help="exit 2 if any finding at or above this severity")
    common.add_argument("--now", default=None,
                        help="override timestamp (ISO-8601) for deterministic output")
    common.add_argument("--config", default=None,
                        help="path to cypqcready.json (default: target dir, then CWD)")
    common.add_argument("--supplier", default=None,
                        help="supplier name for CERT-In §4.2 data fields (overrides config)")
    common.add_argument("--author", default=None,
                        help="author-of-SBOM-data name for CERT-In §4.2.16 (overrides config)")
    common.add_argument("--namespace", default=None,
                        help="namespace for CERT-In unique identifiers, pkg:supplier/<ns>/... (overrides config)")
    common.add_argument("--license", default=None, dest="license",
                        help="SPDX license id for the scanned component (overrides config)")
    common.add_argument("--component-version", default=None,
                        help="version of the scanned component (overrides config)")
    common.add_argument("--bom-level", default=None,
                        choices=list(_config.BOM_LEVELS),
                        help="CERT-In §3.1 SBOM level (overrides config)")
    common.add_argument("--bom-class", default=None,
                        choices=list(_config.BOM_CLASSES),
                        help="CERT-In §3.2 SBOM classification (default analyzed)")
    common.add_argument("--qbom-meta", default=None, dest="qbom_meta",
                        help="path to qbom.json quantum-system metadata "
                             "(CERT-In Table 8; enables --format qbom)")
    common.add_argument("--programme", default=None, dest="programme",
                        help="path to pact-programme.json (PACT estates/"
                             "outcomes/uses/dependencies; default: "
                             "auto-discovered next to the target, then CWD)")
    common.add_argument("--no-color", action="store_true",
                        help="disable ANSI colors in table output")
    common.add_argument("--quiet", action="store_true",
                        help="suppress the table when writing other formats")

    p_scan = sub.add_parser("scan", parents=[common],
                            help="scan a file or directory")
    p_scan.add_argument("path", help="file or directory to scan")
    p_scan.add_argument("--exclude", action="append", default=[],
                        help="additional directory name to exclude (repeatable)")

    p_imp = sub.add_parser("import-semgrep", parents=[common],
                           help="convert semgrep --json output into an inventory")
    p_imp.add_argument("semgrep_json", help="path to semgrep JSON output")

    p_val = sub.add_parser("validate", help="validate a CBOM/SPDX/inventory file")
    p_val.add_argument("file")
    p_val.add_argument("--profile", choices=["cert-in", "pact"], default=None,
                       help="also check CERT-In v2.0 minimum-element "
                            "conformance (CBOM) or PACT programme "
                            "consistency (pact-programme.json)")

    p_sign = sub.add_parser(
        "sign", help="attach a SHA-256 digest manifest (CERT-In "
                     "5.3.3.2/§5.4 attestation); optional detached "
                     "signature when openssl and --sign-key are available")
    p_sign.add_argument("file")
    p_sign.add_argument("--sign-key", default=None,
                        help="private key PEM for a detached signature "
                             "(requires openssl on PATH)")
    p_sign.add_argument("--out", default=None,
                        help="attestation path (default: <file>.attestation.json)")
    p_sign.add_argument("--now", default=None, dest="now",
                        help="override timestamp (ISO-8601) for deterministic output")

    p_rev = sub.add_parser(
        "review", help="quarterly review gate (CERT-In 8.4.2.8): diff two "
                       "CBOMs, report drift, days to IR 8547 deadlines, "
                       "the PACT exception register and evidence "
                       "supersession; exit 2 on regressions")
    p_rev.add_argument("--previous", required=True,
                       help="previous CBOM (e.g. last quarter's)")
    p_rev.add_argument("--current", required=True, help="current CBOM")
    p_rev.add_argument("--out", default=None, help="write the report to a file")
    p_rev.add_argument("--now", default=None, dest="now",
                       help="override date (YYYY-MM-DD prefix used) for "
                            "deterministic output")

    sub.add_parser("selftest", help="verify registry/rules integrity")

    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    handlers = {
        "scan": cmd_scan,
        "import-semgrep": cmd_import_semgrep,
        "validate": cmd_validate,
        "sign": cmd_sign,
        "review": cmd_review,
        "selftest": cmd_selftest,
    }
    return handlers[args.command](args)
