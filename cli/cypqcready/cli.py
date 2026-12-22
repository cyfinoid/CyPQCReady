"""Command-line interface for CyPQCReady.

Exit codes:
  0 — success (no policy threshold crossed)
  1 — usage / IO / validation errors
  2 — --fail-on threshold met (CI gate)
"""

from __future__ import annotations

import argparse
import datetime as _dt
import io
import json
import pathlib
import re
import sys
from contextlib import redirect_stdout

from . import INVENTORY_SCHEMA, TOOL_NAME, __version__
from . import emit_cdx, emit_report, emit_sarif, emit_spdx
from . import semgrep_import, validate as _validate
from . import config as _config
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
    from . import load_registry, load_rules
    return Engine(load_registry(), load_rules())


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
    except _config.ConfigError as e:
        print(f"error: {e}", file=sys.stderr)
        raise SystemExit(1)
    return cfg.get("org", {}), cfg.get("bom", {})


def _format_doc(inventory: dict, fmt: str, cdx_version: str):
    if fmt == "json":
        return json.dumps(inventory, indent=2, ensure_ascii=False) + "\n"
    if fmt == "cbom":
        return json.dumps(emit_cdx.emit(inventory, cdx_version), indent=2) + "\n"
    if fmt == "spdx":
        return json.dumps(emit_spdx.emit(inventory), indent=2) + "\n"
    if fmt == "sarif":
        return json.dumps(emit_sarif.emit(inventory), indent=2) + "\n"
    if fmt == "report":
        return emit_report.emit(inventory)
    raise ValueError(f"unsupported format {fmt!r}")


FORMATS = ("table", "json", "cbom", "spdx", "sarif", "report")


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
        outputs.append((f"cypqcready.{fmt}"
                        if fmt != "cbom" else f"cypqcready.cyclonedx-{args.cdx}.json",
                        _format_doc(inventory, fmt, args.cdx)))
    return outputs


def cmd_scan(args) -> int:
    engine = _build_engine()
    target = pathlib.Path(args.path)
    if not target.exists():
        print(f"error: path does not exist: {target}", file=sys.stderr)
        return 1
    org, bom = _load_org_config(args, str(target))
    findings, stats = engine.scan_root(str(target), excludes=args.exclude)
    inventory = engine.build_inventory(findings, stats, _now_iso(args.now),
                                       org=org, bom=bom)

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
                sys.stdout.write(_format_doc(inventory, fmt, args.cdx))
    # (stdout carries exactly the requested formats; summaries go to stderr
    #  only via policy messages)

    if args.fail_on:
        threshold = SEV_RANK[args.fail_on]
        breaches = [f for f in findings
                    if SEV_RANK.get(f["severity"], 9) <= threshold]
        if breaches:
            print(f"policy: {len(breaches)} finding(s) at or above "
                  f"'{args.fail_on}' — failing (exit 2)", file=sys.stderr)
            return 2
    return 0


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
    inventory = semgrep_import.import_inventory(data, engine, stats,
                                                _now_iso(args.now),
                                                org=org, bom=bom)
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
                sys.stdout.write(_format_doc(inventory, fmt, args.cdx))
    if args.fail_on:
        threshold = SEV_RANK[args.fail_on]
        breaches = [f for f in inventory["findings"]
                    if SEV_RANK.get(f["severity"], 9) <= threshold]
        if breaches:
            print(f"policy: {len(breaches)} finding(s) at or above "
                  f"'{args.fail_on}' — failing (exit 2)", file=sys.stderr)
            return 2
    return 0


def cmd_validate(args) -> int:
    try:
        kind, issues = _validate.validate_file(args.file)
        if args.profile == "cert-in":
            issues = issues + _validate.certin_profile(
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
    p_val.add_argument("--profile", choices=["cert-in"], default=None,
                       help="also check CERT-In v2.0 minimum-element "
                            "conformance (Table 5 data fields, Table 9 "
                            "crypto-asset elements)")

    sub.add_parser("selftest", help="verify registry/rules integrity")

    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    handlers = {
        "scan": cmd_scan,
        "import-semgrep": cmd_import_semgrep,
        "validate": cmd_validate,
        "selftest": cmd_selftest,
    }
    return handlers[args.command](args)
