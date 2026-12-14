"""JSON report renderer."""

from __future__ import annotations

import json
from typing import Any

from triage_bridge.history import DiffResult
from triage_bridge.models import SCHEMA_VERSION, Finding

NOTICE = "Triage aid, not a risk model. Verify findings before taking action."


def render_json(
    ranked: list[tuple[Finding, dict[str, Any]]],
    *,
    diff: DiffResult | None = None,
) -> str:
    payload = {
        "schema_version": SCHEMA_VERSION,
        "notice": NOTICE,
        "summary": {
            "total": len(ranked),
            "by_severity": _count_by_severity([f for f, _ in ranked]),
        },
        "findings": [
            {
                **f.model_dump(mode="json"),
                "priority": ex,
            }
            for f, ex in ranked
        ],
    }
    if diff is not None:
        payload["diff"] = {
            "new": [f.model_dump(mode="json") for f in diff.new],
            "fixed": [f.model_dump(mode="json") for f in diff.fixed],
            "unchanged": [f.model_dump(mode="json") for f in diff.unchanged],
        }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def _count_by_severity(findings: list[Finding]) -> dict[str, int]:
    out: dict[str, int] = {}
    for f in findings:
        out[f.severity.value] = out.get(f.severity.value, 0) + 1
    return out
