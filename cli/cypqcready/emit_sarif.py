"""SARIF 2.1.0 emitter for CI integration (GitHub code scanning, etc.)."""

from __future__ import annotations

from . import TOOL_NAME, __version__

_SARIF_LEVEL = {
    "critical": "error", "high": "error",
    "medium": "warning", "low": "note", "info": "note",
}
_SECURITY_SEVERITY = {
    "critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "1.0",
}


def emit(inventory: dict) -> dict:
    rules = {}
    for f in inventory["findings"]:
        if f["ruleId"] not in rules:
            src = None
            rules[f["ruleId"]] = {
                "id": f["ruleId"],
                "name": f["label"],
                "shortDescription": {"text": f["label"]},
                "fullDescription": {"text": f["recommendation"]},
                "helpUri": "https://github.com/cyfinoid/CyPQCReady",
                "properties": {
                    "security-severity": _SECURITY_SEVERITY.get(f["severity"], "3.0"),
                    "cypqcready-category": f["category"],
                    "cypqcready-phase": str(f["phase"]),
                },
            }
    results = []
    for f in inventory["findings"]:
        message = f["label"]
        if f.get("note"):
            message += f" — {f['note']}"
        results.append({
            "ruleId": f["ruleId"],
            "ruleIndex": sorted(rules).index(f["ruleId"]),
            "level": _SARIF_LEVEL.get(f["severity"], "note"),
            "message": {"text": message},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f["file"]},
                    "region": {"startLine": f["line"]},
                },
            }],
            "partialFingerprints": {"cqrFindingId": f["id"]},
            "properties": {
                "cypqcready-algorithm": f.get("algorithm"),
                "cypqcready-severity": f["severity"],
            },
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": TOOL_NAME,
                    "version": __version__,
                    "informationUri": "https://github.com/cyfinoid/CyPQCReady",
                    "rules": [rules[k] for k in sorted(rules)],
                },
            },
            "invocations": [{
                "executionSuccessful": True,
                "endTimeUtc": inventory["generated"],
                "properties": {
                    "cypqcready-target": inventory["meta"].get("target", ""),
                    "cypqcready-readinessScore": inventory["readiness"]["score"],
                    "cypqcready-readinessGrade": inventory["readiness"]["grade"],
                },
            }],
            "results": results,
        }],
    }
