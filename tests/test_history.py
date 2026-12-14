from __future__ import annotations

from pathlib import Path

from triage_bridge.history import record_run
from triage_bridge.models import (
    Effort,
    Finding,
    Remediation,
    Severity,
    SeveritySource,
    Status,
    compute_finding_id,
)


def _f(tid="id1", target="192.0.2.1"):
    return Finding(
        id=compute_finding_id("t", tid, target),
        source_tool="t",
        tool_finding_id=tid,
        target=target,
        title="Test",
        severity=Severity.HIGH,
        severity_source=SeveritySource.MAPPED,
        confidence=0.7,
        plain_meaning="Meaning.",
        remediation=Remediation(summary="Fix it.", effort=Effort.MEDIUM),
        first_seen="2026-01-01T00:00:00Z",
        last_seen="2026-01-01T00:00:00Z",
        status=Status.NEW,
    )


def test_diff_new_fixed_unchanged(tmp_path: Path) -> None:
    db = tmp_path / "h.db"
    f1 = _f("a")
    f2 = _f("b")

    _, d1 = record_run([f1, f2], db_path=db)
    assert len(d1.new) == 2
    assert len(d1.fixed) == 0

    # second run: keep f1, drop f2, add f3
    f3 = _f("c")
    _, d2 = record_run([f1, f3], db_path=db)
    assert {f.tool_finding_id for f in d2.new} == {"c"}
    assert {f.tool_finding_id for f in d2.fixed} == {"b"}
    assert {f.tool_finding_id for f in d2.unchanged} == {"a"}
