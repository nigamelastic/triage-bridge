"""Command-line interface for triage-bridge.

This is a minimal bootstrap stub. Full wiring is implemented in T-12.
"""

from __future__ import annotations

import typer

app = typer.Typer(
    name="triage-bridge",
    help="One clear to-do list from all your free security scanners.",
    add_completion=False,
    no_args_is_help=True,
)


@app.callback()
def main() -> None:
    """Triage scanner outputs into one prioritized, plain-language report."""


@app.command("version")
def version_cmd() -> None:
    """Show the installed version."""
    from triage_bridge import __version__

    typer.echo(__version__)
