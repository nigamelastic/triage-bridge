"""Parser registry.

Parsers read tool output files and return ``Finding`` objects. They do not
normalize across tools (beyond setting source-obvious fields), do not write
files, and do not make network calls.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from triage_bridge.models import Finding
from triage_bridge.parsers.grype import parse_grype
from triage_bridge.parsers.nmap import parse_nmap
from triage_bridge.parsers.nuclei import parse_nuclei
from triage_bridge.parsers.osv import parse_osv
from triage_bridge.parsers.sarif import parse_sarif
from triage_bridge.parsers.trivy import parse_trivy
from triage_bridge.parsers.zap import parse_zap

Parser = Callable[[Path], list[Finding]]

# Order matters for auto-detection: more specific shapes first.
_PARSERS: list[tuple[str, Parser]] = [
    ("nmap", parse_nmap),
    ("nuclei", parse_nuclei),
    ("zap", parse_zap),
    ("osv", parse_osv),
    ("trivy", parse_trivy),
    ("grype", parse_grype),
    ("sarif", parse_sarif),
]

PARSER_NAMES = [name for name, _ in _PARSERS]


def get_parser(name: str) -> Parser:
    for key, parser in _PARSERS:
        if key == name:
            return parser
    raise KeyError(f"unknown parser: {name}")


def detect_and_parse(path: Path) -> tuple[str, list[Finding]]:
    """Detect the parser for *path* and return (parser_name, findings).

    Detection is heuristic and based on file shape. Raises ValueError when no
    parser recognizes the file.
    """
    errors: list[str] = []
    for name, parser in _PARSERS:
        try:
            findings = parser(path)
        except Exception as exc:
            errors.append(f"{name}: {exc}")
            continue
        # A parser that recognizes the format but finds nothing is still a match
        # only when it returned an empty list intentionally; we use a sentinel:
        # parsers raise ValueError for "not my format".
        return name, findings
    detail = "; ".join(errors[-3:]) if errors else "no parser matched"
    raise ValueError(f"Could not detect format for {path.name}: {detail}")


__all__ = [
    "PARSER_NAMES",
    "detect_and_parse",
    "get_parser",
    "parse_grype",
    "parse_nmap",
    "parse_nuclei",
    "parse_osv",
    "parse_sarif",
    "parse_trivy",
    "parse_zap",
]
