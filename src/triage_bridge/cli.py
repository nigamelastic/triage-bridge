"""Command-line interface for triage-bridge."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer

from triage_bridge import __version__
from triage_bridge.history import record_run
from triage_bridge.models import Finding
from triage_bridge.normalize import apply_normalization
from triage_bridge.parsers import detect_and_parse
from triage_bridge.prioritize import explain as explain_finding
from triage_bridge.prioritize import load_config, rank_findings
from triage_bridge.reports.html_report import render_html
from triage_bridge.reports.json_report import render_json
from triage_bridge.reports.markdown import render_markdown
from triage_bridge.reports.sarif_report import render_sarif

app = typer.Typer(
    name="triage-bridge",
    help=(
        "One clear to-do list from all your free security scanners.\n\n"
        "Reads scanner output files offline. Does not scan, exploit, or modify systems."
    ),
    add_completion=False,
    no_args_is_help=True,
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(__version__)
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option("--version", callback=_version_callback, is_eager=True, help="Show version."),
    ] = False,
) -> None:
    """Triage scanner outputs into one prioritized, plain-language report."""


def _validate_path(path: Path, *, allow_absolute: bool, label: str) -> Path:
    p = path
    if not allow_absolute and p.is_absolute():
        typer.echo(f"Unsafe {label} path (absolute paths require --allow-absolute): {p}", err=True)
        raise typer.Exit(code=3)
    resolved = p.resolve()
    cwd = Path.cwd().resolve()
    if not allow_absolute:
        try:
            resolved.relative_to(cwd)
        except ValueError as exc:
            typer.echo(f"Unsafe {label} path outside working directory: {p}", err=True)
            raise typer.Exit(code=3) from exc
    return resolved


_SUPPORTED_EXTENSIONS = {".json", ".jsonl", ".xml", ".sarif"}


def _collect_inputs(inputs: list[Path]) -> list[Path]:
    files: list[Path] = []
    for inp in inputs:
        if inp.is_dir():
            for child in sorted(inp.rglob("*")):
                if child.is_file() and child.suffix.lower() in _SUPPORTED_EXTENSIONS:
                    files.append(child)
        elif inp.is_file():
            files.append(inp)
        else:
            typer.echo(f"Input not found: {inp}", err=True)
            raise typer.Exit(code=1)
    return files


def _load_findings(inputs: list[Path], *, allow_absolute: bool) -> list[Finding]:
    validated = [_validate_path(p, allow_absolute=allow_absolute, label="input") for p in inputs]
    files = _collect_inputs(validated)
    findings: list[Finding] = []
    errors: list[str] = []
    for path in files:
        try:
            _, parsed = detect_and_parse(path)
            findings.extend(parsed)
        except ValueError as exc:
            errors.append(f"{path.name}: {exc}")
        except Exception as exc:
            errors.append(f"{path.name}: unexpected parse error: {exc}")
    for err in errors:
        typer.echo(f"warning: {err}", err=True)
    return findings


@app.command("scan")
def scan_cmd(
    inputs: Annotated[list[Path], typer.Argument(help="Scanner output files or directories.")],
    out: Annotated[Path | None, typer.Option("--out", help="Write report to this file.")] = None,
    format_: Annotated[str, typer.Option("--format", help="markdown|json|sarif|html")] = "markdown",
    history: Annotated[
        Path | None, typer.Option("--history", help="SQLite history DB path.")
    ] = None,
    diff: Annotated[bool, typer.Option("--diff", help="Include new/fixed/unchanged diff.")] = False,
    config: Annotated[Path | None, typer.Option("--config", help="Config TOML overrides.")] = None,
    allow_absolute: Annotated[
        bool, typer.Option("--allow-absolute", help="Allow absolute/outside-cwd paths.")
    ] = False,
    allow_network: Annotated[
        bool,
        typer.Option("--allow-network", help="Opt-in network enrichment (unused; off by default)."),
    ] = False,
    redact_level: Annotated[
        str, typer.Option("--redact-level", help="strict|standard (default strict).")
    ] = "strict",
) -> None:
    """Normalize scanner outputs into a prioritized report."""
    _ = allow_network  # explicit opt-in flag; no network calls are made.
    if redact_level not in {"strict", "standard"}:
        typer.echo("Invalid --redact-level (use strict|standard).", err=True)
        raise typer.Exit(code=2)
    fmt = format_.lower().strip()
    if fmt not in {"markdown", "json", "sarif", "html"}:
        typer.echo("Invalid --format (use markdown|json|sarif|html).", err=True)
        raise typer.Exit(code=2)

    cfg = None
    if config is not None:
        config_path = _validate_path(config, allow_absolute=allow_absolute, label="config")
        try:
            cfg = load_config(config_path)
        except Exception as exc:
            typer.echo(f"Config error: {exc}", err=True)
            raise typer.Exit(code=2) from exc

    findings = _load_findings(inputs, allow_absolute=allow_absolute)
    # Apply normalization (centralized).
    findings = [apply_normalization(f, config=cfg) for f in findings]
    # Note: redact_level is accepted; parsers already redact evidence. We keep the
    # flag for forward compatibility and explicit user control.
    ranked = rank_findings(findings, config=cfg)

    diff_result = None
    if history is not None:
        history_path = _validate_path(history, allow_absolute=allow_absolute, label="history")
        _, diff_result = record_run([f for f, _ in ranked], db_path=history_path)
        if not diff:
            diff_result = None
    elif diff:
        typer.echo("--diff requires --history.", err=True)
        raise typer.Exit(code=2)

    if fmt == "markdown":
        output = render_markdown(ranked, diff=diff_result)
    elif fmt == "json":
        output = render_json(ranked, diff=diff_result)
    elif fmt == "html":
        output = render_html(ranked, diff=diff_result)
    else:
        output = json.dumps(render_sarif(ranked), indent=2, ensure_ascii=False) + "\n"

    if out is None:
        typer.echo(output)
    else:
        out_path = _validate_path(out, allow_absolute=allow_absolute, label="output")
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(output, encoding="utf-8")
        typer.echo(f"Wrote {out_path}")


@app.command("explain")
def explain_cmd(
    finding_id: Annotated[str, typer.Argument(help="Finding ID (full or prefix).")],
    inputs: Annotated[list[Path] | None, typer.Argument(help="Optional inputs to search.")] = None,
    config: Annotated[Path | None, typer.Option("--config", help="Config TOML overrides.")] = None,
    allow_absolute: Annotated[
        bool, typer.Option("--allow-absolute", help="Allow absolute/outside-cwd paths.")
    ] = False,
) -> None:
    """Explain how a finding was scored."""
    cfg = None
    if config is not None:
        config_path = _validate_path(config, allow_absolute=allow_absolute, label="config")
        try:
            cfg = load_config(config_path)
        except Exception as exc:
            typer.echo(f"Config error: {exc}", err=True)
            raise typer.Exit(code=2) from exc

    if not inputs:
        typer.echo("Provide input files/directories so the finding can be located.", err=True)
        raise typer.Exit(code=2)
    findings = _load_findings(inputs, allow_absolute=allow_absolute)
    findings = [apply_normalization(f, config=cfg) for f in findings]
    matches = [
        f
        for f in findings
        if f.id == finding_id or f.id.startswith(finding_id) or f.tool_finding_id == finding_id
    ]
    if not matches:
        typer.echo(f"No finding matched id: {finding_id}", err=True)
        raise typer.Exit(code=1)
    payload = []
    for f in matches:
        ex = explain_finding(f, config=cfg)
        payload.append({"finding": f.model_dump(mode="json"), "priority": ex})
    typer.echo(json.dumps(payload, indent=2))


if __name__ == "__main__":
    app()
