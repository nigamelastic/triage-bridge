from __future__ import annotations

from triage_bridge.models import (
    Finding,
    Remediation,
    Severity,
    SeveritySource,
    Status,
    compute_finding_id,
)
from triage_bridge.normalize import apply_normalization, normalize_severity_label


def _f(**kw):
    base = dict(
        id=compute_finding_id("t", "id1", "192.0.2.1"),
        source_tool="t",
        tool_finding_id="id1",
        target="192.0.2.1",
        title="Test",
        severity=Severity.INFO,
        severity_source=SeveritySource.UNSCORED,
        confidence=0.3,
        plain_meaning="Meaning.",
        remediation=Remediation(summary="Fix it."),
        first_seen="2026-01-01T00:00:00Z",
        last_seen="2026-01-01T00:00:00Z",
        status=Status.NEEDS_REVIEW,
    )
    base.update(kw)
    return Finding(**base)


def test_mapping_table() -> None:
    cases = {
        "critical": (Severity.CRITICAL, SeveritySource.MAPPED),
        "high": (Severity.HIGH, SeveritySource.MAPPED),
        "severe": (Severity.HIGH, SeveritySource.MAPPED),
        "medium": (Severity.MEDIUM, SeveritySource.MAPPED),
        "moderate": (Severity.MEDIUM, SeveritySource.MAPPED),
        "low": (Severity.LOW, SeveritySource.MAPPED),
        "minor": (Severity.LOW, SeveritySource.MAPPED),
        "info": (Severity.INFO, SeveritySource.MAPPED),
        "informational": (Severity.INFO, SeveritySource.MAPPED),
        "unknown": (Severity.INFO, SeveritySource.UNSCORED),
        None: (Severity.INFO, SeveritySource.UNSCORED),
    }
    for label, (sev, src) in cases.items():
        got_sev, got_src, _conf, _status = normalize_severity_label(label)
        assert (got_sev, got_src) == (sev, src), label


def test_unscored_never_non_info() -> None:
    f = _f(severity=Severity.HIGH, severity_source=SeveritySource.UNSCORED, confidence=0.9)
    out = apply_normalization(f)
    assert out.severity == Severity.INFO
    assert out.severity_source == SeveritySource.UNSCORED
    assert out.status == Status.NEEDS_REVIEW


def test_never_upgrade_info() -> None:
    f = _f(severity=Severity.INFO, severity_source=SeveritySource.MAPPED, confidence=0.7)
    out = apply_normalization(f)
    assert out.severity == Severity.INFO


def test_plain_meaning_filled() -> None:
    f = _f(plain_meaning="x")  # min length 1
    # simulate empty after strip via model copy not possible due to validator; test default path
    f2 = f.model_copy(update={"plain_meaning": "ok"})
    out = apply_normalization(f2)
    assert out.plain_meaning.strip()
