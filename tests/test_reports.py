from __future__ import annotations

from triage_bridge.models import (
    Effort,
    Finding,
    Remediation,
    Severity,
    SeveritySource,
    Status,
    compute_finding_id,
)
from triage_bridge.prioritize import rank_findings
from triage_bridge.reports.html_report import render_html
from triage_bridge.reports.markdown import render_markdown
from triage_bridge.reports.sarif_report import render_sarif


def _f():
    return Finding(
        id=compute_finding_id("t", "id1", "192.0.2.1"),
        source_tool="t",
        tool_finding_id="id1",
        target="192.0.2.1",
        title="<script>alert(1)</script>",
        severity=Severity.HIGH,
        severity_source=SeveritySource.MAPPED,
        confidence=0.7,
        evidence_redacted="token=***REDACTED***",
        plain_meaning="Meaning <b>bad</b>.",
        remediation=Remediation(summary="Fix <script>.", effort=Effort.MEDIUM),
        first_seen="2026-01-01T00:00:00Z",
        last_seen="2026-01-01T00:00:00Z",
        status=Status.NEW,
    )


def test_html_escapes_untrusted() -> None:
    ranked = rank_findings([_f()])
    html = render_html(ranked)
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_markdown_contains_notice() -> None:
    ranked = rank_findings([_f()])
    md = render_markdown(ranked)
    assert "Triage aid, not a risk model" in md


def test_sarif_shape() -> None:
    ranked = rank_findings([_f()])
    sarif = render_sarif(ranked)
    assert sarif["version"] == "2.1.0"
    assert "$schema" in sarif
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "triage-bridge"
