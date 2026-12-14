# ROADMAP.md — triage-bridge

Milestones are sequential. Do not start a later milestone while an earlier exit gate is failing.

---

## M0 — Bootstrap *(tasks T-01, T-02)*

**Goal:** a clean, installable Python package with CI and the core data model.

**Deliverables**
- `pyproject.toml` with `dev` extra, Apache-2.0 license metadata.
- CI workflow: ruff, mypy, pytest, socket-guard test.
- `models.py` with `Finding` and enums; `redact.py` with redaction helpers.
- Fixture policy documented in `tests/fixtures/README.md`.

**Exit gate**
- `pip install -e ".[dev]"` works from a clean venv.
- All four checks pass on an empty test suite.
- A unit test proves a sample token is redacted.

---

## M1 — Five parsers *(tasks T-03 → T-07)*

**Goal:** read the outputs real users already have.

**Deliverables**
- Parsers for Nmap XML, Nuclei JSONL, ZAP JSON, OSV-Scanner JSON + SARIF, Grype JSON, Trivy JSON, Semgrep SARIF.
- Synthetic fixture per parser, including one malformed-input fixture each.
- Parser registry with auto-detection by file shape.

**Exit gate**
- ≥90% of fixture findings parse into a `Finding` without manual mapping.
- Malformed fixture produces a warning, not a crash.
- Parser tests ≥85% coverage.
- No parser writes files or opens sockets (asserted in tests).

---

## M2 — Normalize & rank *(tasks T-08, T-09)*

**Goal:** one scale, transparent ranking.

**Deliverables**
- `normalize.py` implementing the rules in SPEC §6.
- `prioritize.py` implementing SPEC §7 with `config.toml` overrides.
- `--explain ID` command showing score components and severity source.

**Exit gate**
- Mapping table is fully unit-tested, including `unscored` never gaining fake precision.
- Two findings with identical inputs produce identical scores.
- Report includes score breakdown for top 10.

---

## M3 — Memory & reports *(tasks T-10, T-11)*

**Goal:** show progress over time and output in useful formats.

**Deliverables**
- SQLite history with run records and `first_seen` / `last_seen`.
- `--diff` showing new / fixed / unchanged.
- Markdown, JSON, SARIF 2.1.0, and escaped HTML reporters.

**Exit gate**
- Running the same input twice yields zero new findings.
- Removing a finding from input and re-running marks it `fixed`.
- SARIF validates against a published schema check.
- HTML report escapes `<script>` and other markup from a hostile fixture.

---

## M4 — CLI polish & pilot *(task T-12)*

**Goal:** someone without a security background can use it successfully.

**Deliverables**
- Full CLI wiring, `--help` examples, README quickstart with sample files.
- End-to-end smoke test on a synthetic mini-project.
- `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`.
- Pilot with 2–3 small organizations; collect feedback in `docs/pilot-notes.md`.

**Exit gate**
- A tester who has never seen the tool produces a correct report in < 15 minutes from the README alone.
- No tester mistakes an `info` finding for a critical issue.
- All safety rules in AGENTS.md verified by review checklist.

---

## M5 — Plugins & stability *(future, unassigned)*

**Goal:** community-extendable without changing core.

**Deliverables**
- Parser plugin interface with entry points.
- `schema_version` stability guarantee and migration policy.
- Localization of report text (start with ES, FR).
- Optional `--allow-network` enrichment providers, fully isolated.

**Exit gate**
- A third-party plugin can be added without editing core.
- Schema v1 readers still work with v2 output.

---

## Milestone dependency graph

```
M0 ──► M1 ──► M2 ──► M3 ──► M4 ──► M5
              │             │
              └──► (quiet-triage may start after M2)
                            └──► (sbom-lite may reuse reporters)
```
