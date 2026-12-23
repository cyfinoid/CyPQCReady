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

    lines += _certin_section(inventory)

    lines += _pact_section(inventory)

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
