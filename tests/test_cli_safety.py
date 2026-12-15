from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from triage_bridge.cli import app

runner = CliRunner()


def test_rejects_absolute_path_without_flag(tmp_path: Path) -> None:
    out = tmp_path / "out.md"
    result = runner.invoke(app, ["scan", str(tmp_path), "--out", str(out)])
    assert result.exit_code == 3


def test_config_error_exit_code(tmp_path: Path) -> None:
    bad = tmp_path / "bad.toml"
    bad.write_text("not = [valid", encoding="utf-8")
    result = runner.invoke(
        app,
        ["scan", str(tmp_path), "--config", str(bad), "--allow-absolute"],
    )
    assert result.exit_code == 2


def test_explain_matches_tool_finding_id(tmp_path: Path) -> None:
    fixtures = Path(__file__).parent / "fixtures"
    result = runner.invoke(
        app,
        ["explain", "CVE-2026-2222", str(fixtures / "trivy_sample.json"), "--allow-absolute"],
    )
    assert result.exit_code == 0
    assert "CVE-2026-2222" in result.output
