"""Markdown readiness report emitter (deterministic given fixed timestamp)."""

from __future__ import annotations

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
