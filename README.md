# triage-bridge

**One clear to-do list from all your free security scanners.**

`triage-bridge` is a free, offline, open-source tool for people who run security scanners but don't have a security team. It reads the files your scanners already produce, turns them into one standard format, ranks them, remembers results between runs, and writes a short report that says what to fix first and how.

---

## Why this exists

Small organizations — rural clinics, school districts, town offices, small utilities — have access to excellent free scanners. What they lack is:

- the expertise to run them and interpret pages of raw output,
- a common severity scale across tools that each use their own labels,
- any memory between runs, so nobody can tell if last month's fixes worked.

The software is free; the expertise to turn output into a decision is not. `triage-bridge` closes that last mile. (Evidence: `../../SOURCES.md`.)

---

## What it does

- **Reads** Nmap XML, Nuclei JSONL, ZAP JSON, OSV-Scanner JSON/SARIF, Grype JSON, Trivy JSON, Semgrep SARIF.
- **Normalizes** every finding into one documented schema with a severity, a confidence level, and a plain-English explanation.
- **Ranks** findings using a transparent, configurable formula — no black box.
- **Remembers** results in a local SQLite file and shows new / fixed / unchanged.
- **Reports** as Markdown (human), JSON/SARIF (machines), and a simple local HTML page.
- **Runs offline.** No telemetry, no uploads, no accounts.

## What it deliberately does NOT do

- It does not run scanners or scan anything itself.
- It does not exploit anything or generate attack payloads.
- It does not change the systems it reads about.
- It does not guess a CVSS score when the source didn't provide one.

---

## Intended users

| User | How they use it |
|---|---|
| One-person IT at a small clinic | Weekly: drop scanner outputs in a folder, get a one-page to-do list |
| School district tech lead | Track whether last month's fixes actually reduced findings |
| OSS maintainer | Combine dependency scan results into one SARIF upload |
| Security volunteer at a small nonprofit | Explain findings to leadership in plain language |

---

## Quickstart

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# Scan local scanner output files/directories and write a Markdown report
python -m triage_bridge scan tests/fixtures --out report.md --allow-absolute

# Keep history and show new/fixed/unchanged on the next run
python -m triage_bridge scan tests/fixtures --history .triage/history.db --diff --out report.md --allow-absolute

# Machine-readable output
python -m triage_bridge scan tests/fixtures --format sarif --out results.sarif --allow-absolute

# Explain how a finding was scored (use an ID from JSON output)
python -m triage_bridge explain <finding-id-prefix> tests/fixtures --allow-absolute
```

Notes:
- Runs offline by default. No scanning, no exploitation, no network calls.
- Use `--allow-absolute` only when you intentionally pass paths outside the current working directory.

---

## Project status

**Status: MVP implemented (offline CLI + parsers + normalization + ranking + history + reports).**

See `SPEC.md`, `ROADMAP.md`, and `TASKS.md` for scope and remaining polish.

Architecture diagram: [triage-bridge pipeline](docs/triage-bridge-architecture.svg)

---

## Documentation

- [GitHub Wiki](https://github.com/nigamelastic/triage-bridge/wiki)
- [Getting started](docs/wiki/Getting-Started.md)
- [How it works](docs/wiki/How-It-Works.md)
- [Safety and privacy](docs/wiki/Safety-and-Privacy.md)
- [Finding JSON Schema](docs/schema/finding.schema.json) (`schema_version` 1.0)

## How to contribute

Read `AGENTS.md` (rules) and `CONTRIBUTING.md` (workflow). Pick one task from `TASKS.md`, announce it, and implement it to its acceptance criteria.

**Safety:** only use synthetic or public sample data. Never commit real scan output containing internal hostnames or credentials. Never scan systems you don't own.

---

## License

Apache-2.0. Detection data and docs should avoid embedding third-party proprietary content.
