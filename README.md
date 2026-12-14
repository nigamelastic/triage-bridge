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

## Planned CLI

```bash
# First run: establish a baseline
triage-bridge scan-results/ --out report.md --history .triage/history.db

# Later runs: see what's new and what got fixed
triage-bridge scan-results/ --out report.md --history .triage/history.db --diff

# Machine-readable output
triage-bridge scan-results/ --format sarif --out results.sarif

# Show how a severity was decided
triage-bridge explain CVE-2026-12345
```

---

## Project status

**Status: specification complete — implementation not started.**

All milestones and assignable task cards are in `ROADMAP.md` and `TASKS.md`. Start with `T-01`.

---

## How to contribute

Read `AGENTS.md` first — it is the authoritative rule set for AI agents and humans alike. Then pick one task from `TASKS.md`, announce it, and implement it to its acceptance criteria.

**Safety:** only use synthetic or public sample data. Never commit real scan output containing internal hostnames or credentials. Never scan systems you don't own.

---

## License

Apache-2.0. Detection data and docs should avoid embedding third-party proprietary content.
