from __future__ import annotations

from pathlib import Path

from triage_bridge.parsers.sarif import parse_sarif

FIXTURES = Path(__file__).parent / "fixtures"


def test_semgrep_sarif_fixture_parses() -> None:
    findings = parse_sarif(FIXTURES / "semgrep_sample.sarif")
    assert len(findings) == 1
    f = findings[0]
    assert f.source_tool == "semgrep"
    assert f.severity.value == "high"
    assert f.target == "app/run.py"
