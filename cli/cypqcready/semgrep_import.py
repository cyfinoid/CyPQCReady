"""Import semgrep --json output into a CyPQCReady inventory.

Semgrep rules under semgrep/ carry a metadata.cypqcready block:
    metadata:
      cypqcready:
        ruleId: CQR-RSA-USE
        severity: high        # critical|high|medium|low|info
        category: shor
        algorithm: RSA-Generic
        phase: 3
        recommendation: "..."
        label: RSA public-key cryptography
The importer prefers this metadata; when absent it maps semgrep severities
and resolves algorithms from the matched line via registry aliases.
"""

from __future__ import annotations

import json

from .util import fnv1a32, truncate

_SEV_MAP = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
KNOWN_SEVERITIES = ("critical", "high", "medium", "low", "info")
_IMPACT_TO_CATEGORY = {
    "shor": "shor", "grover": "grover", "none": "pq",
}


def sanitize_severity(value: str | None, default: str = "low") -> str:
    """Clamp imported severities to the known enum (M-6: foreign metadata
    must not crash inventory building downstream)."""
    v = str(value or "").lower()
    return v if v in KNOWN_SEVERITIES else default


def _read_line(path: str, line_no: int) -> str:
    """Best-effort read of the matched line from the local file.

    semgrep OSS populates extra.lines with 'requires login' when snippets
    are cloud-gated, so we cannot trust it for content.
    """
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for i, line in enumerate(fh, start=1):
                if i == line_no:
                    return line.rstrip("\n")
    except OSError:
        pass
    return ""


def parse_semgrep_json(data: dict, engine: "Engine") -> list[dict]:
    """Convert parsed semgrep JSON to CyPQCReady findings."""
    findings: list[dict] = []
    for res in data.get("results", []):
        extra = res.get("extra", {}) or {}
        meta = (extra.get("metadata", {}) or {}).get("cypqcready", {}) or {}
        check_id = res.get("check_id", "unknown")
        path = res.get("path", "<unknown>")
        line = int((res.get("start", {}) or {}).get("line", 0))
        raw_lines = (extra.get("lines", "") or "").strip("\n")
        # semgrep OSS may return the literal placeholder 'requires login'
        # instead of the snippet; fall back to reading the file directly.
        if not raw_lines or raw_lines.strip() == "requires login":
            matched_line = _read_line(path, line)
        else:
            matched_line = raw_lines
        match_text = truncate(matched_line.strip(), 160)

        algorithm = meta.get("algorithm") or engine.resolve_alias(matched_line)
        entry = engine.entry(algorithm)
        category = meta.get("category")
        if not category:
            impact = (entry or {}).get("impact")
            category = _IMPACT_TO_CATEGORY.get(impact, "material")

        label = meta.get("label") or f"Semgrep finding ({check_id})"
        recommendation = meta.get("recommendation") or (
            (entry or {}).get("transition")
            or "Review this cryptographic usage for post-quantum migration."
        )
        fid = f"{check_id}|{path}|{line}|{fnv1a32(match_text)}"
        findings.append({
            "id": fid,
            "ruleId": meta.get("ruleId") or check_id,
            "severity": sanitize_severity(
                meta.get("severity")
                or _SEV_MAP.get((extra.get("severity") or "INFO").upper(), "low")),
            "category": category,
            "label": label,
            "file": path,
            "line": line,
            "match": match_text,
            "snippet": truncate(matched_line, 200),
            "note": "",
            "algorithm": algorithm,
            "assetType": "algorithm",
            "role": sanitize_role(meta.get("role")),
            "recommendation": recommendation,
            "phase": int(meta.get("phase", 2)),
            "ref": meta.get("ref", "semgrep"),
            "engine": "semgrep",
        })
    return findings


def sanitize_role(value: object) -> str:
    """CERT-In 8.4.2.4 implement-vs-use role; unknown metadata -> implement
    (semgrep rules are code rules; config packs declare role: use)."""
    v = str(value or "").lower()
    return v if v in ("implement", "use") else "implement"


def import_inventory(data: dict, engine: "Engine", stats_base: dict,
                     now_iso: str, org: dict | None = None,
                     bom: dict | None = None,
                     programme: dict | None = None) -> dict:
    findings = parse_semgrep_json(data, engine)
    paths = sorted({f["file"] for f in findings})
    stats = dict(stats_base)
    stats["target"] = "semgrep-import"
    stats["filesScanned"] = len(paths)
    return engine.build_inventory(findings, stats, now_iso,
                                  org=org, bom=bom, programme=programme)


def load(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)
