"""Parser tests (T-03..T-07)."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest

from triage_bridge.parsers.grype import parse_grype
from triage_bridge.parsers.nmap import parse_nmap
from triage_bridge.parsers.nuclei import parse_nuclei
from triage_bridge.parsers.osv import parse_osv
from triage_bridge.parsers.sarif import parse_sarif
from triage_bridge.parsers.trivy import parse_trivy
from triage_bridge.parsers.zap import parse_zap

FIXTURES = Path(__file__).parent / "fixtures"


def test_nmap_parses_open_ports() -> None:
    findings = parse_nmap(FIXTURES / "nmap_sample.xml")
    assert len(findings) == 2  # 22 and 443 open; 8080 closed
    targets = {f.target for f in findings}
    assert "192.0.2.10:22" in targets
    assert "192.0.2.10:443" in targets
    assert all(f.source_tool == "nmap" for f in findings)
    assert all(f.severity_source.value == "unscored" for f in findings)


def test_nmap_malformed_returns_empty_with_warning(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        findings = parse_nmap(FIXTURES / "nmap_malformed.xml")
    assert findings == []
    assert any("malformed" in r.message.lower() for r in caplog.records)


def test_nuclei_parses_and_redacts(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        findings = parse_nuclei(FIXTURES / "nuclei_sample.jsonl")
    assert len(findings) == 3
    assert sum("malformed" in r.message.lower() for r in caplog.records) == 1
    # curl-command must not be stored raw
    assert all("SECRET_TOKEN_123456" not in f.evidence_redacted for f in findings)
    # CVSS score mapped
    cve = next(f for f in findings if f.tool_finding_id == "cve-2026-12345")
    assert cve.cvss == 7.5
    assert cve.severity.value == "high"
    assert cve.severity_source.value == "cvss"


def test_zap_riskcode_mapping() -> None:
    findings = parse_zap(FIXTURES / "zap_sample.json")
    assert len(findings) == 2
    by_name = {f.title: f for f in findings}
    low = by_name["X-Content-Type-Options Header Missing"]
    med = by_name["Content Security Policy Not Set"]
    assert low.severity.value == "low"
    assert med.severity.value == "medium"
    assert all(f.source_tool == "zap" for f in findings)
    summary = med.remediation.summary.lower()
    assert "nosniff" in summary or "content security" in summary


def test_osv_cvss_produces_cvss_source() -> None:
    findings = parse_osv(FIXTURES / "osv_sample.json")
    assert len(findings) == 1
    f = findings[0]
    assert f.severity_source.value == "cvss"
    assert f.cvss == 7.5
    assert f.source_tool == "osv"
    assert "openssl" in f.asset


def test_sarif_unscored_needs_review() -> None:
    findings = parse_sarif(FIXTURES / "sarif_sample.json")
    assert len(findings) == 2
    no_level = next(f for f in findings if f.tool_finding_id == "py.no-severity")
    assert no_level.severity_source.value == "unscored"
    assert no_level.status.value == "needs_review"
    with_level = next(f for f in findings if f.tool_finding_id == "py.insecure-tempfile")
    assert with_level.severity.value == "medium"


def test_grype_parses_fix_versions() -> None:
    findings = parse_grype(FIXTURES / "grype_sample.json")
    assert len(findings) == 2
    fixed = next(f for f in findings if "1.2.4" in f.remediation.summary)
    assert fixed.severity.value == "high"
    assert fixed.source_tool == "grype"
    assert "1.2.4" in " ".join(fixed.remediation.steps)


def test_trivy_parses_and_dedupes() -> None:
    findings = parse_trivy(FIXTURES / "trivy_sample.json")
    assert len(findings) == 1
    f = findings[0]
    assert f.source_tool == "trivy"
    assert f.tool_finding_id == "CVE-2026-2222"
    assert "1.2.4-r2" in f.remediation.summary
    # dedupe by id
    assert len({x.id for x in findings}) == len(findings)
