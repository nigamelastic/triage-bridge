"""SARIF 2.1.0 report renderer."""

from __future__ import annotations

from typing import Any

from triage_bridge.models import Finding

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"


def _level(severity: str) -> str:
    if severity in {"critical", "high"}:
        return "error"
    if severity == "medium":
        return "warning"
    if severity == "low":
        return "note"
    return "none"


def render_sarif(ranked: list[tuple[Finding, dict[str, Any]]]) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f, ex in ranked:
        rule_id = f.tool_finding_id or f.id
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": rule_id.replace("/", "-")[:128],
                "shortDescription": {"text": f.title[:512]},
                "fullDescription": {"text": f.plain_meaning[:1024]},
                "defaultConfiguration": {"level": _level(f.severity.value)},
                "properties": {"severity": f.severity.value, "source": f.source_tool},
            }
        results.append(
            {
                "ruleId": rule_id,
                "level": _level(f.severity.value),
                "message": {"text": f"{f.title} - {f.remediation.summary}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.target},
                        }
                    }
                ],
                "properties": {
                    "id": f.id,
                    "confidence": f.confidence,
                    "priorityScore": ex["score"],
                    "status": f.status.value,
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {"driver": {"name": "triage-bridge", "rules": list(rules.values())}},
                "results": results,
            }
        ],
    }
