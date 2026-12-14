from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from triage_bridge.cli import app

runner = CliRunner()


def test_cli_scan_json(tmp_path: Path) -> None:
    fixtures = Path(__file__).parent / "fixtures"
    out = tmp_path / "report.json"
    result = runner.invoke(
        app,
        [
            "scan",
            str(fixtures / "nmap_sample.xml"),
            str(fixtures / "nuclei_sample.jsonl"),
            "--format",
            "json",
            "--out",
            str(out),
            "--allow-absolute",
        ],
    )
    assert result.exit_code == 0, result.output
    data = json.loads(out.read_text())
    assert data["schema_version"] == "1.0"
    assert data["summary"]["total"] >= 5


def test_cli_scan_diff(tmp_path: Path) -> None:
    fixtures = Path(__file__).parent / "fixtures"
    db = tmp_path / "h.db"
    out = tmp_path / "r.md"
    r1 = runner.invoke(
        app,
        [
            "scan",
            str(fixtures / "nmap_sample.xml"),
            "--history",
            str(db),
            "--out",
            str(out),
            "--allow-absolute",
        ],
    )
    assert r1.exit_code == 0, r1.output
    r2 = runner.invoke(
        app,
        [
            "scan",
            str(fixtures / "nmap_sample.xml"),
            "--history",
            str(db),
            "--diff",
            "--out",
            str(out),
            "--allow-absolute",
        ],
    )
    assert r2.exit_code == 0, r2.output
    text = out.read_text()
    assert "New: 0" in text
    assert "Unchanged" in text
