"""Tests for the Finding data contract (SPEC §5)."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from triage_bridge.models import (
    SCHEMA_VERSION,
    Effort,
    Finding,
    Remediation,
    Severity,
    SeveritySource,
    Status,
    compute_finding_id,
)


def _minimal_finding(**overrides: object) -> Finding:
    data: dict[str, object] = {
        "id": compute_finding_id("nuclei", "CVE-2026-12345", "192.0.2.10:443"),
        "source_tool": "nuclei",
        "tool_finding_id": "CVE-2026-12345",
        "target": "192.0.2.10:443",
        "title": "Outdated OpenSSL version",
        "severity": Severity.HIGH,
        "severity_source": SeveritySource.CVSS,
        "confidence": 0.95,
        "plain_meaning": "An old encryption library is reachable from the internet.",
        "remediation": Remediation(
            summary="Upgrade OpenSSL to a supported version.",
            steps=["Check package version", "Apply vendor update"],
            effort=Effort.MEDIUM,
        ),
        "first_seen": "2026-12-06T10:00:00Z",
        "last_seen": "2026-12-06T10:00:00Z",
        "status": Status.NEW,
    }
    data.update(overrides)
    return Finding(**data)  # type: ignore[arg-type]


def test_valid_finding() -> None:
    finding = _minimal_finding()
    assert finding.severity == Severity.HIGH
    assert finding.confidence == 0.95
    assert finding.remediation.summary.startswith("Upgrade")


def test_id_is_stable() -> None:
    a = compute_finding_id("nuclei", "tmpl-1", "192.0.2.10:443")
    b = compute_finding_id("nuclei", "tmpl-1", "192.0.2.10:443")
    c = compute_finding_id("nuclei", "tmpl-2", "192.0.2.10:443")
    assert a == b
    assert a != c
    assert len(a) == 64


def test_invalid_enum_rejected() -> None:
    with pytest.raises(ValidationError):
        _minimal_finding(severity="urgent")  # type: ignore[arg-type]


def test_confidence_bounds() -> None:
    with pytest.raises(ValidationError):
        _minimal_finding(confidence=1.5)
    with pytest.raises(ValidationError):
        _minimal_finding(confidence=-0.1)


def test_timestamp_normalized_to_utc() -> None:
    finding = _minimal_finding(
        first_seen="2026-12-06T10:00:00+02:00",
        last_seen="2026-12-06T10:00:00+02:00",
    )
    assert finding.first_seen.tzinfo == UTC
    assert finding.first_seen.hour == 8


def test_naive_timestamp_treated_as_utc() -> None:
    finding = _minimal_finding(
        first_seen=datetime(2026, 12, 6, 10, 0, 0),
        last_seen=datetime(2026, 12, 6, 10, 0, 0),
    )
    assert finding.first_seen.tzinfo == UTC


def test_last_seen_before_first_seen_rejected() -> None:
    with pytest.raises(ValidationError):
        _minimal_finding(
            first_seen="2026-12-06T10:00:00Z",
            last_seen="2026-12-06T09:00:00Z",
        )


def test_invalid_id_rejected() -> None:
    with pytest.raises(ValidationError):
        _minimal_finding(id="not-a-hash")


def test_schema_version_exported() -> None:
    assert SCHEMA_VERSION == "1.0"
