# AGENTS.md — triage-bridge

**This file is the authoritative instruction set for any AI agent working on this project.** If another document conflicts with it, this file wins.

---

## 1. Mission

Build a free, offline, open-source CLI that takes output from the security scanners people already use and produces **one clear, prioritized to-do list** in plain language.

One-sentence product: *"One to-do list from all your free security scanners."*

The problem we solve: small organizations have free scanners but no expertise, no common severity scale, and no memory between runs. We turn tool output into a decision, not another dashboard.

---

## 2. Scope guard — read before writing code

**IN SCOPE**
- Parsing output files produced by other tools (offline, read-only).
- Normalizing findings into one documented schema.
- Ranking findings with a transparent, configurable formula.
- Diffing current results against stored history.
- Reporting: Markdown, JSON, SARIF, and a simple local HTML page.
- Tests with synthetic or public sample fixtures.

**OUT OF SCOPE — do not implement, do not "helpfully" add**
- Running scanners or any active network scanning.
- Exploitation, proof-of-concept attacks, or payload generation.
- Auto-remediation (changing the scanned system).
- Cloud upload, telemetry, analytics, or license checks.
- Storing credentials or secrets of any kind.

If a task appears to require any out-of-scope action: **stop, do not act, and report the conflict to a human.**

---

## 3. Technical conventions

| Area | Decision |
|---|---|
| Language | Python 3.12+ |
| Layout | `src/triage_bridge/` package, `tests/` mirror structure |
| CLI | `typer` with `rich` formatting |
| Validation | `pydantic` v2 models for all data contracts |
| Storage | SQLite via stdlib `sqlite3`, local file only |
| Testing | `pytest`, `pytest-cov`, coverage ≥ 85% on parsers |
| Lint/format | `ruff check` + `ruff format` + `mypy --strict` on `src/` |
| Dependencies | Keep minimal. Justify every new dependency in the PR. |
| Docs | Markdown. Every claim links to `../../SOURCES.md` where relevant. |
| License | Apache-2.0 |

**Commands (once bootstrapped):**
```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
ruff check src tests && ruff format --check src tests
mypy --strict src
pytest -q
python -m triage_bridge --help
```

---

## 4. Working protocol

1. Read `README.md`, `SPEC.md`, `ROADMAP.md`, `TASKS.md` after this file.
2. Choose **one** task ID from `TASKS.md`. Announce it before starting.
3. Create a branch named `task/T-0X-short-name`.
4. Implement only that task. Touch only the files listed in the task card.
5. Add tests first where practical (fixture → parser → assertion).
6. Run all four checks (ruff, format check, mypy, pytest) before declaring done.
7. Update the task's status line in `TASKS.md` from `[planned]` to `[review]`.
8. Stop. Do not start the next task unless a human assigns it.

**Commit style:** `T-03: add Nuclei JSONL parser` — task ID prefix, imperative verb, under 72 chars.

---

## 5. Non-negotiable rules

1. **Never invent precision.** If a source has no CVSS score, set `severity_source = "tool_unscored"` and `cvss = null`. Never guess.
2. **Never store raw secrets.** Redact tokens, API keys, passwords and auth headers from raw evidence before writing to disk. Use `redact.py` helpers.
3. **Offline by default.** No network calls in any code path except explicitly documented optional enrichment, which must be opt-in via `--allow-network`.
4. **No unsafe HTML.** Escape all finding fields before rendering the HTML report.
5. **No path traversal.** Resolve and validate every input path; reject paths outside the working directory unless `--allow-absolute` is given.
6. **Synthetic fixtures only.** Never commit real customer data, real scan outputs with internal hostnames, or real credentials.
7. **Explain, don't just label.** Every finding in the report gets a one-sentence "what this means" and a concrete "what to do" line.

---

## 6. Definition of done (every task)

- [ ] Acceptance criteria from the task card all satisfied.
- [ ] New behaviour covered by tests; fixtures are synthetic.
- [ ] `ruff check`, `ruff format --check`, `mypy --strict`, `pytest` all pass.
- [ ] Docs updated if user-facing behaviour changed.
- [ ] No secrets, no telemetry, no new unjustified dependency.
- [ ] Task status moved to `[review]` with a one-line summary of what changed.

---

## 7. Task dispatch

| ID | Task | Primary files |
|---|---|---|
| T-01 | Bootstrap Python project + CI | `pyproject.toml`, `.github/workflows/ci.yml`, `src/triage_bridge/__init__.py` |
| T-02 | Finding schema + redaction helpers | `src/triage_bridge/models.py`, `redact.py`, `tests/test_models.py` |
| T-03 | Nmap XML parser | `parsers/nmap.py`, `tests/fixtures/nmap_sample.xml` |
| T-04 | Nuclei JSONL parser | `parsers/nuclei.py`, fixtures |
| T-05 | ZAP JSON parser | `parsers/zap.py`, fixtures |
| T-06 | OSV-Scanner JSON + SARIF parsers | `parsers/osv.py`, `parsers/sarif.py`, fixtures |
| T-07 | Grype + Trivy JSON parsers | `parsers/grype.py`, `parsers/trivy.py`, fixtures |
| T-08 | Severity normalizer + confidence | `normalize.py`, `tests/test_normalize.py` |
| T-09 | Prioritization engine | `prioritize.py`, `tests/test_prioritize.py` |
| T-10 | History store + diff | `history.py`, `tests/test_history.py` |
| T-11 | Reporters: Markdown, JSON, SARIF, HTML | `reports/`, `tests/test_reports.py` |
| T-12 | CLI wiring + end-to-end smoke test | `cli.py`, `tests/test_e2e.py` |

---

## 8. Stop conditions

Stop work and ask a human if:
- A fixture contains what looks like a real credential or internal hostname.
- A dependency requires network access at install or runtime unexpectedly.
- A task's acceptance criteria conflicts with this file.
- You find a real vulnerability in a dependency — report privately, do not publicize.
- You are asked to run a scanner against anything not owned by the project.

---

## 9. Vocabulary

| Term | Meaning here |
|---|---|
| Finding | One normalized security issue from any source tool. |
| Raw evidence | The original snippet from the source tool, redacted before storage. |
| Severity source | Where a severity came from: `cvss`, `tool_label`, `mapped`, or `unscored`. |
| Confidence | How much we trust the normalization, from 0.0 to 1.0. |
| Diff | New / fixed / unchanged findings compared with the previous run. |
