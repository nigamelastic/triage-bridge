from __future__ import annotations

from pathlib import Path

import pytest

from triage_bridge.parsers.osv import parse_osv
from triage_bridge.parsers.trivy import parse_trivy
from triage_bridge.parsers.zap import parse_zap

FIXTURES = Path(__file__).parent / "fixtures"


def test_osv_vector_only_is_not_guessed() -> None:
    findings = parse_osv(FIXTURES / "osv_vector_only.json")
    assert len(findings) == 1
    f = findings[0]
    assert f.cvss is None
    assert f.cvss_vector is not None
    assert f.severity.value == "info"
    assert f.severity_source.value == "unscored"
    assert f.status.value == "needs_review"


def test_zap_malformed_raises_value_error() -> None:
    with pytest.raises(ValueError):
        parse_zap(FIXTURES / "zap_malformed.json")


def test_trivy_malformed_raises_value_error() -> None:
    with pytest.raises(ValueError):
        parse_trivy(FIXTURES / "trivy_malformed.json")
