# Getting Started

## Install

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Requires Python 3.12+.

## Basic use

Scan local scanner output files or a directory:

```bash
python -m triage_bridge scan scan-results/ --out report.md
```

If you pass absolute paths, add `--allow-absolute` intentionally:

```bash
python -m triage_bridge scan /path/to/scan-results --out report.md --allow-absolute
```

## Track progress over time

Save history in a local SQLite file and compare runs:

```bash
python -m triage_bridge scan scan-results/ --history .triage/history.db --out report.md
python -m triage_bridge scan scan-results/ --history .triage/history.db --diff --out report.md
```

The diff shows **new**, **fixed**, and **unchanged** findings.

## Output formats

```bash
python -m triage_bridge scan scan-results/ --format markdown --out report.md
python -m triage_bridge scan scan-results/ --format json --out report.json
python -m triage_bridge scan scan-results/ --format sarif --out results.sarif
python -m triage_bridge scan scan-results/ --format html --out report.html
```

## Explain a finding

```bash
python -m triage_bridge explain CVE-2026-12345 scan-results/ --allow-absolute
```

This shows the score components and why the finding was ranked where it is.
