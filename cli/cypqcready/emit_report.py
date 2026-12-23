"""Markdown readiness report emitter (deterministic given fixed timestamp)."""

from __future__ import annotations

import json
import pathlib

from .util import truncate

_CLASS_LABEL = {
    "quantum-vulnerable": "Quantum-vulnerable (Shor)",
    "grover-weakened": "Grover-weakened",
    "quantum-ready": "Quantum-ready (PQC)",
    "hybrid": "Hybrid PQ+classical",
    "acceptable": "Acceptable",
    "classical-broken": "Classically broken/deprecated",
    "material": "Key material / certificates",
}


def _certin_section(inventory: dict) -> list[str]:
    """CERT-In v2.0 conformance summary (clauses per data/certin-map.json)."""
    lines: list[str] = []
    meta = inventory.get("meta") or {}
    org = meta.get("org") or {}
    bom = meta.get("bom") or {}

    cmap_path = pathlib.Path(__file__).resolve().parent / "data" / \
        "certin-map.json"
    try:
        cmap = json.loads(cmap_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        cmap = None

    lines.append("## CERT-In conformance (v2.0, 09.07.2025)")
    lines.append("")
    lines.append(f"Formats (7.1.5 / 8.4.1.5): CycloneDX (`--format cbom`) and "
                 f"SPDX (`--format spdx`). VEX (§6 / 7.1.6) emission is "
                 f"planned (plan Phase 2); the migration-roadmap statuses "
                 f"below already correspond to the four VEX states "
                 f"(*not affected / affected / fixed / under "
                 f"investigation*).")
    lines.append("")
    supplier = (org.get("supplier") or {}).get("name")
    author = (org.get("author") or {}).get("name")
    ns = org.get("namespace") or supplier
    supplier_disp = supplier or "not set — add a cypqcready.json or pass --supplier"
    author_disp = author or "not set — pass --author"
    ns_disp = ns or "not set — pass --namespace"
    level_disp = bom.get("level") or "not set — pass --bom-level"
    class_disp = bom.get("class") or "analyzed (default)"
    lines.append("| §4.2 organization field | Value |")
    lines.append("|---|---|")
    lines.append(f"| Supplier (§4.2.4) | {supplier_disp} |")
    lines.append(f"| Author of SBOM data (§4.2.16) | {author_disp} |")
    lines.append(f"| Unique-identifier namespace (Table 3) | {ns_disp} |")
    lines.append(f"| SBOM level (§3.1) | {level_disp} |")
    lines.append(f"| SBOM classification (§3.2) | {class_disp} |")
    lines.append("")

    if cmap:
        lines.append("### Table 9 crypto-asset element coverage")
        lines.append("")
        lines.append("Emitted with every CBOM (`cypqcready:certin:*` "
                     "properties / native cryptoProperties fields); values "
                     "static analysis cannot know are recorded as explicit "
                     "`unknown` (§7.1.4 requires presence, not invention).")
        lines.append("")
        for atype, elements in cmap["cryptoAssetElements"].items():
            ids = ", ".join(e["id"] for e in elements)
            lines.append(f"- **{atype}**: {ids}")
        lines.append("")
        lines.append("### Table 5 data-field emission (§4.2)")
        lines.append("")
        fields = ", ".join(f["id"] for f in cmap["sbomDataFields"])
        lines.append(f"All 21 fields: {fields}")
        lines.append("")
    lines.append("Run `cypqcready validate <cbom.json> --profile cert-in` "
                 "to enforce the minimum-element conformance in CI "
                 "(exit 1 on missing fields; unique identifiers additionally "
                 "require supplier/namespace). See "
                 "docs/cert-in-compliance-plan.md for the clause map.")
    lines.append("")
    return lines


def _evidence_section(inventory: dict) -> list[str]:
    """Scan evidence record (plan Phase E): what was examined, how, when,
    and what the findings cannot establish."""
    ev = inventory.get("evidence") or {}
    cov = ev.get("coverage") or {}
    skipped = cov.get("skippedExtensions") or {}
    ext_disp = ", ".join(f"{k} ({v})" for k, v in skipped.items()) or "none"
    lines: list[str] = []
    lines.append("## Scan evidence (PACT activity 4.1 / 6.1)")
    lines.append("")
    lines.append(f"- Method: {ev.get('method') or '—'}")
    lines.append(f"- Collected: {ev.get('collectedAt') or '—'} · "
                 f"fingerprint: {ev.get('fingerprint') or '—'}")
    lines.append(
        f"- Coverage: {cov.get('filesScanned', 0)} file(s) scanned, "
        f"{cov.get('filesSkipped', 0)} skipped "
        f"({cov.get('binaryFiles', 0)} binary); skipped extensions: "
        f"{ext_disp}")
    lines.append("- Limitations:")
    for lim in ev.get("limitations") or []:
        lines.append(f"  - {lim}")
    lines.append("- Supersession: a newer scan of the same target "
                 "supersedes this record (see `cypqcready review`).")
    lines.append("")
    return lines


def _pact_section(inventory: dict) -> list[str]:
    """PACT programme contribution summary (activities per data/pact-map.json)."""
    lines: list[str] = []
    lines.append("## PACT programme contribution")
    lines.append("")
    pmap_path = pathlib.Path(__file__).resolve().parent / "data" / \
        "pact-map.json"
    try:
        pmap = json.loads(pmap_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        pmap = None

    if not pmap:
        lines.append("PACT activity map (`data/pact-map.json`) is not "
                     "available in this installation.")
        lines.append("")
        return lines

    pillars = pmap["pillars"]
    activities = pmap["activities"]
    contributing = [a for a in activities if a["contributes"]]
    total = len(activities)
    lines.append(
        "The PACT Reference Manual (PQC Accountability and Controlled "
        "Transition, HKUST + HKMA, November 2026) organises a bank's "
        f"post-quantum transition into {total} workstream activities "
        "across four pillars. This tool contributes machine-verifiable "
        f"evidence to {len(contributing)} of them; governance, approvals "
        "and delivery remain with the organisation's own records. "
        "Not a conformance claim — see the framework's own disclaimer.")
    lines.append("")
    for pillar_key in pillars:
        label = pillars[pillar_key]
        rows = [a for a in contributing if a["pillar"] == pillar_key]
        if not rows:
            continue
        lines.append(f"### {label}")
        lines.append("")
        lines.append("| Activity (§) | Evidence this tool contributes |")
        lines.append("|---|---|")
        for a in rows:
            lines.append(
                f"| {a['title']} ({a['section']}) "
                f"| {', '.join(a['contributes'])} |")
        lines.append("")
    lines.append("Feature key and per-activity details: `data/pact-map.json` "
                 "· adoption plan: `docs/pact-plan.md` · guide: "
                 "`docs/pact-companion.md`.")
    lines.append("")
    return lines


def _pact_programme_section(inventory: dict) -> list[str]:
    """PACT programme context (plan Phase B): estates, attribution and the
    three-date dependency view. Emitted only when a programme is loaded."""
    pact = inventory.get("pact")
    if not pact or not pact.get("programme"):
        return []
    prog = pact["programme"]
    lines: list[str] = []
    lines.append("## PACT programme context")
    lines.append("")
    lines.append(
        f"- Programme: {prog['title']} (`{prog['datasetId']}`) — "
        f"provenance: {prog['provenance']}, "
        f"classification: {prog['classification'] or '—'}")
    findings_total = len(inventory.get("findings") or [])
    assigned = findings_total - pact["unassigned"]["findings"]
    assets_total = len(inventory.get("assets") or [])
    lines.append(
        f"- {len(pact['estates'])} estate(s) · {len(pact['outcomes'])} "
        f"outcome(s) · {len(pact['uses'])} use(s) · "
        f"{len(pact['dependencies'])} dependency(ies) — attribution: "
        f"{assigned} of {findings_total} finding(s) assigned to estates "
        f"({pact['unassigned']['assets']} of {assets_total} asset(s) "
        f"unassigned)")
    lines.append("")
    if pact["estates"]:
        lines.append("### Estates")
        lines.append("")
        lines.append("| Estate | Owner | Findings | Assets | crit | high "
                     "| med | low | info |")
        lines.append("|---|---|---:|---:|---:|---:|---:|---:|---:|")
        for est in pact["estates"]:
            sc = est["severityCounts"]
            lines.append(
                f"| {est['title']} ({est['id']}) "
                f"| {est['owner'] or '—'} "
                f"| {est['findings']} | {est['assets']} "
                f"| {sc['critical']} | {sc['high']} | {sc['medium']} "
                f"| {sc['low']} | {sc['info']} |")
        lines.append("")
    if pact["dependencies"]:
        lines.append("### Dependencies")
        lines.append("")
        lines.append("Three dates stay separate (PACT discipline): what the "
                     "bank needs, the supplier's forecast, and an agreed "
                     "commitment.")
        lines.append("")
        lines.append("| Dependency | Controller | Internal owner | Required "
                     "by | Forecast | Committed | Lag |")
        lines.append("|---|---|---|---|---|---|---:|")
        for dep in pact["dependencies"]:
            lag = dep["forecastLagDays"]
            lag_disp = f"{lag:+d}d" if lag is not None else "—"
            lines.append(
                f"| {dep['title']} ({dep['id']}) "
                f"| {dep['controller'] or '—'} "
                f"| {dep['internalOwner'] or '—'} "
                f"| {dep['requiredBy'] or '—'} "
                f"| {dep['supplierForecastBy'] or '—'} "
                f"| {dep['supplierCommittedBy'] or '—'} "
                f"| {lag_disp} |")
        lines.append("")
    exc_block = pact.get("exceptions")
    if exc_block:
        lines.append("### Exceptions")
        lines.append("")
        lines.append("Accepted departures; the decision reference points "
                     "at your own governance records. Expired or undated "
                     "exceptions do not suppress the CI gate.")
        lines.append("")
        lines.append("| Exception | Owner | Scope | Expires | Status | "
                     "Findings | Assets |")
        lines.append("|---|---|---|---|---|---:|---:|")
        for status in ("active", "expired", "undated"):
            for exc in exc_block[status]:
                scope = exc["scope"]
                parts = []
                if scope["ruleIds"]:
                    parts.append("rules: " + ", ".join(scope["ruleIds"]))
                if scope["paths"]:
                    parts.append("paths: " + ", ".join(scope["paths"]))
                scope_disp = " · ".join(parts) or "—"
                lines.append(
                    f"| {exc['title']} ({exc['id']}) "
                    f"| {exc['owner'] or '—'} "
                    f"| {scope_disp} "
                    f"| {exc['expiresAt'] or '—'} "
                    f"| {status} "
                    f"| {exc['findings']} | {exc['assets']} |")
        lines.append("")
    lines.append("Programme file format and examples: "
                 "docs/pact-companion.md · example: "
                 "examples/pact-programme.example.json.")
    lines.append("")
    return lines


def _phase_timing_line(ph: dict) -> str:
    """Required-start line for a roadmap phase (plan Phase C). Only phases
    with a structured deadline carry timing; unresolved stays explicit."""
    if not ph.get("deadlineDate"):
        return ""
    if ph.get("resolution") == "calculated":
        t = ph["timing"]
        return (f"*Required start: {ph['requiredStart']} "
                f"(urgency: {ph['urgency']}; "
                f"migration {t['migrationDays']}d + contingency "
                f"{t['contingencyDays']}d)*")
    return (f"*Required start: unresolved — add migration estimates to "
            f"the programme file (deadline {ph['deadlineDate']}, "
            f"urgency: {ph['urgency']})*")


def emit(inventory: dict) -> str:
    r = inventory["readiness"]
    lines: list[str] = []
    lines.append(f"# CyPQCReady readiness report")
    lines.append("")
    lines.append(f"- **Target:** `{inventory['meta'].get('target', '')}`")
    lines.append(f"- **Generated:** {inventory['generated']}")
    lines.append(f"- **Tool:** {inventory['tool']} {inventory['toolVersion']} "
                 f"(inventory schema {inventory['schema']})")
    lines.append("")
    lines.append("## Readiness")
    lines.append("")
    lines.append(f"| Score | Grade | Meaning |")
    lines.append(f"|------:|:-----:|---------|")
    lines.append(f"| {r['score']} | **{r['grade']}** | {r['gradeLabel']} |")
    lines.append("")
    sc = r["severityCounts"]
    lines.append(f"Findings: **{r['findingsCount']}** "
                 f"(critical {sc['critical']}, high {sc['high']}, "
                 f"medium {sc['medium']}, low {sc['low']}, info {sc['info']}) · "
                 f"files scanned {r['filesScanned']} (skipped {r['filesSkipped']}) · "
                 f"PQC present: {'yes' if r['pqPresent'] else 'no'}")
    lines.append("")

    lines.append("## Crypto asset inventory")
    lines.append("")
    lines.append("| Asset | Classification | Occurrences | Classical bits | NIST cat | IR 8547 status |")
    lines.append("|---|---|---:|---:|---:|---|")
    for a in inventory["assets"]:
        e = a.get("algorithm") or {}
        lines.append(
            f"| {a['name']} | {_CLASS_LABEL.get(a['classification'], a['classification'])} "
            f"| {a['occurrences']} "
            f"| {e.get('classicalBits') if e.get('classicalBits') is not None else '—'} "
            f"| {e.get('nistCategory') if e.get('nistCategory') is not None else '—'} "
            f"| {e.get('status', '—')} |"
        )
    lines.append("")

    lines.append("## Migration roadmap (NIST IR 8547)")
    lines.append("")
    for ph in inventory["roadmap"]:
        lines.append(f"### {ph['title']}")
        lines.append("")
        lines.append(f"*Deadline: {ph['deadline']}*")
        timing_line = _phase_timing_line(ph)
        if timing_line:
            lines.append(timing_line)
        lines.append("")
        lines.append(ph["summary"])
        lines.append("")
        if not ph["actions"]:
            lines.append("_No action items from this scan._")
            lines.append("")
            continue
        lines.append("| Action items | Count | Top files | Replacement |")
        lines.append("|---|---:|---|---|")
        for act in ph["actions"]:
            files = ", ".join(f"`{f}`" for f in act["files"])
            lines.append(
                f"| {act['label']} — {truncate(act['action'], 140)} "
                f"| {act['count']} | {files or '—'} "
                f"| {act.get('replacement') or '—'} |"
            )
        if ph.get("moreActions"):
            lines.append(f"| _…and {ph['moreActions']} more distinct action items_ "
                         f"| | | |")
        lines.append("")

    lines.append("## Key findings")
    lines.append("")
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    ordered = sorted(inventory["findings"],
                     key=lambda f: (sev_rank.get(f["severity"], 9), f["file"], f["line"]))
    for f in ordered[:50]:
        loc = f"{f['file']}:{f['line']}"
        note = f" — {f['note']}" if f.get("note") else ""
        lines.append(f"- **[{f['severity'].upper()}] {f['ruleId']}** `{loc}` "
                     f"— {f['label']}{note} · `{truncate(f['match'], 80)}`")
    total = len(inventory["findings"])
    if total > 50:
        lines.append(f"- _…and {total - 50} more findings (see JSON/SARIF outputs)_")
    lines.append("")

    lines.append("## NIST IR 8547 transition timeline")
    lines.append("")
    for t in inventory.get("timeline", []):
        lines.append(f"- **{t['date']}** — {t['event']}")
    lines.append("")

    lines += _evidence_section(inventory)

    lines += _certin_section(inventory)

    lines += _pact_section(inventory)

    lines += _pact_programme_section(inventory)

    lines.append("## Methodology & limitations")
    lines.append("")
    lines.append("Scoring: `score = max(0, 100 - (25·critical + 10·high + 4·medium + 1·low))`; "
                 "info findings are inventory-only. Regex-based detection finds *usage* in "
                 "code and configuration, not runtime negotiation — pair with traffic "
                 "monitoring (e.g. CryptoMon) for ground truth. Statuses and deadlines are "
                 "from NIST IR 8547 (final, October 2026); OIDs from NIST CSOR. "
                 "See docs/readiness-methodology.md for the full model.")
    lines.append("")
    return "\n".join(lines)
