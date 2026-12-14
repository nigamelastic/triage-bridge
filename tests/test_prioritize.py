from __future__ import annotations

from triage_bridge.models import (
    Effort,
    Exploitability,
    Finding,
    Remediation,
    Severity,
    SeveritySource,
    Status,
    compute_finding_id,
)
from triage_bridge.prioritize import explain, rank_findings


def _f(
    severity=Severity.HIGH,
    exploit=Exploitability.UNKNOWN,
    effort=Effort.MEDIUM,
    tags=None,
    confidence=0.7,
    tid="id1",
):
    return Finding(
        id=compute_finding_id("t", tid, "192.0.2.1"),
        source_tool="t",
        tool_finding_id=tid,
        target="192.0.2.1",
        title="Test",
        severity=severity,
        severity_source=SeveritySource.MAPPED,
        confidence=confidence,
        exploitability=exploit,
        plain_meaning="Meaning.",
        remediation=Remediation(summary="Fix it.", effort=effort),
        first_seen="2026-01-01T00:00:00Z",
        last_seen="2026-01-01T00:00:00Z",
        status=Status.NEW,
        tags=tags or [],
    )


def test_score_reproducible() -> None:
    f = _f()
    assert explain(f)["score"] == explain(f)["score"]


def test_ranking_order() -> None:
    low = _f(severity=Severity.LOW, tid="low")
    high = _f(
        severity=Severity.CRITICAL,
        tid="high",
        exploit=Exploitability.PUBLIC_EXPLOIT,
        tags=["internet-facing"],
        confidence=0.95,
    )
    ranked = rank_findings([low, high])
    assert ranked[0][0].id == high.id
    assert ranked[0][1]["score"] > ranked[1][1]["score"]


def test_config_override_changes_score() -> None:
    f = _f(severity=Severity.HIGH)
    base = explain(f)["score"]
    cfg = {
        "prioritize": {
            "weights": {
                "severity_high": 10,
                "severity_multiplier": 4,
                "exposure_multiplier": 3,
                "exploitability_multiplier": 2,
                "confidence_multiplier": 2,
                "effort_multiplier": 1,
                "exposure_unknown": 0,
                "exploit_unknown": 0,
                "effort_medium": 1,
            }
        }
    }
    boosted = explain(f, config=cfg)["score"]
    assert boosted > base
