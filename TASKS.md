# TASKS.md — triage-bridge

Each card is self-contained. Claim **one** card, implement it, run its checks, then stop. Status: `[planned]` → `[in progress]` → `[review]` → `[done]`.

---

## T-01 — Bootstrap Python project and CI `[review]`

**Goal:** installable package with enforced quality checks from day one.

**Context:** no code exists yet. Establish conventions before parsers multiply.

**Steps**
1. Create `pyproject.toml`: Python ≥3.12, Apache-2.0, packages under `src/triage_bridge`, `[project.optional-dependencies] dev = pytest, pytest-cov, ruff, mypy, bandit, pip-audit`.
2. Create `src/triage_bridge/__init__.py` exporting `__version__ = "0.1.0"`.
3. Create `.github/workflows/ci.yml` running ruff check, ruff format --check, mypy --strict src, pytest -q, bandit -r src, on push and PR.
4. Create `tests/conftest.py` with a fixture ensuring no socket is opened during tests (monkeypatch `socket.socket.connect` to raise).
5. Create `CHANGELOG.md`, `SECURITY.md`, and a minimal `LICENSE` reference.

**Acceptance criteria**
- `pip install -e ".[dev]"` succeeds in a clean venv.
- `pytest -q` passes (a trivial smoke test is fine).
- CI YAML is syntactically valid and lists all five checks.

**Files:** as listed above. **Estimate:** 1–2 h. **Depends on:** none.

---

## T-02 — Finding schema and redaction helpers `[planned]`

**Goal:** implement the data contract in SPEC §5.

**Steps**
1. `models.py`: `Finding` pydantic model with all fields, enums, validators for confidence bounds and timestamp normalization to UTC.
2. Stable `id` computed as SHA-256 of `source_tool + tool_finding_id + target`.
3. `redact.py`: `redact(text, level)` replacing bearer tokens, Authorization headers, key=value secrets, private key blocks, emails, and long hex strings.
4. `tests/test_models.py`: valid Finding, invalid enum, timestamp conversion, ID stability.
5. `tests/test_redact.py`: each secret pattern has a test; a clean string is unchanged.

**Acceptance criteria**
- Every required field in SPEC §5 exists and validates.
- All redaction patterns covered by tests.
- No raw credential appears in any test assertion output.

**Files:** `models.py`, `redact.py`, two test files. **Estimate:** 2–3 h. **Depends on:** T-01.

---

## T-03 — Nmap XML parser `[planned]`

**Steps**
1. Parse `-oX` XML safely with `xml.etree.ElementTree`; reject DTD/entity declarations (use `defusedxml` if added, justify dependency).
2. Extract host, port, service, version, script output.
3. Create one Finding per port/service; title from service/version; severity `info` + `unscored` unless a script produced a CVSS score.
4. Fixture `tests/fixtures/nmap_sample.xml` with **synthetic** private addresses from `192.0.2.0/24`.
5. Fixture `tests/fixtures/nmap_malformed.xml` to test graceful warning.

**Acceptance criteria**
- All synthetic hosts/ports become Findings with `source_tool="nmap"`.
- Malformed XML returns empty list + warning, no exception.
- No network calls, no writes.

**Files:** `parsers/nmap.py`, `parsers/__init__.py`, fixtures, `tests/test_nmap.py`. **Estimate:** 2 h. **Depends on:** T-02.

---

## T-04 — Nuclei JSONL parser `[planned]`

**Steps**
1. Read line-delimited JSON; skip blank/malformed lines with counted warnings.
2. Map `template-id`, `matched-at`, `info.severity`, `info.description`, `curl-command` (redact the command!).
3. Preserve `cvss-score` if present; else map `info.severity`.
4. Synthetic fixture with 3 findings and one malformed line.

**Acceptance criteria**
- 3 findings parsed, warning count = 1.
- No `curl-command` value stored unreplaced.
- Severity matches SPEC §6 mapping.

**Files:** `parsers/nuclei.py`, fixtures, tests. **Estimate:** 2 h. **Depends on:** T-02.

---

## T-05 — ZAP JSON parser `[planned]`

**Steps**
1. Parse ZAP JSON report format (`@version`, `site[].alerts[]`).
2. Map `alert`, `url`, `riskcode`/`riskdesc`, `confidence`, `desc`, `solution`, `cweid`, `sourceid`.
3. riskcode mapping: 3=high, 2=medium, 1=low, 0=info. Never upgrade info.
4. Synthetic fixture with 2 alerts.

**Acceptance criteria**
- riskcode mapping exactly as specified and unit-tested.
- Remediation summary comes from `solution`.
- Malformed JSON fails gracefully.

**Files:** `parsers/zap.py`, fixtures, tests. **Estimate:** 2 h. **Depends on:** T-02.

---

## T-06 — OSV-Scanner JSON and SARIF parsers `[planned]`

**Steps**
1. `parsers/osv.py`: handle `results[].packages[].vulnerabilities[]`, map `id`, `summary`, `severity[]` CVSS vectors, `package.name` into `asset`, with `affected[package]` PURL where available.
2. `parsers/sarif.py`: generic SARIF 2.1.0 reader for `runs[].results[]`, mapping `ruleId`, `level`, `message.text`, `locations[].physicalLocation`.
3. SARIF `level` mapping: error=high, warning=medium, note=low, none=info.
4. Synthetic fixtures for both.

**Acceptance criteria**
- OSV CVSS vector produces `severity_source="cvss"`.
- SARIF with no severity produces `unscored` + `needs_review`.
- Both parsers skip unknown fields without crashing.

**Files:** `parsers/osv.py`, `parsers/sarif.py`, fixtures, tests. **Estimate:** 3 h. **Depends on:** T-02.

---

## T-07 — Grype and Trivy JSON parsers `[planned]`

**Steps**
1. `parsers/grype.py`: `matches[]` → vulnerability id, severity, artifact name/version, fix availability in remediation steps.
2. `parsers/trivy.py`: `Results[].Vulnerabilities[]`, map `VulnerabilityID`, `Severity`, `PkgName`, `InstalledVersion`, `FixedVersion`.
3. Note "fix available" in `remediation.steps` when a fixed version is present.
4. Synthetic fixtures for both.

**Acceptance criteria**
- Both produce `source_tool` set correctly and stable IDs.
- Fix versions appear in remediation text.
- No duplicate findings from a repeated package entry (dedupe by ID).

**Files:** `parsers/grype.py`, `parsers/trivy.py`, fixtures, tests. **Estimate:** 3 h. **Depends on:** T-02.

---

## T-08 — Severity normalizer and confidence `[planned]`

**Steps**
1. Implement SPEC §6 exactly, with the mapping table in `config.toml`.
2. Confidence rules: cvss=0.95, tool_label mapped=0.7, unscored=0.3.
3. Generate `plain_meaning` from a template dictionary keyed by category, with the raw title inserted safely.
4. Mark findings needing review when confidence < 0.5.
5. Tests cover every enum value and the "never upgrade info" rule.

**Acceptance criteria**
- All mapping-table rows have a test.
- `unscored` never produces a non-info severity.
- Every normalized Finding has a non-empty `plain_meaning`.

**Files:** `normalize.py`, `config.toml`, `tests/test_normalize.py`. **Estimate:** 3 h. **Depends on:** T-03–T-07 (needs parsers to test against).

---

## T-09 — Prioritization engine `[planned]`

**Steps**
1. Implement SPEC §7 formula; read weights from `config.toml`.
2. `explain(finding) -> dict` returning each component and the final score.
3. Stable sort: score descending, then `id` ascending for ties.
4. Tests for each weight boundary and for config overrides.

**Acceptance criteria**
- Score reproducible across runs.
- Top findings include visible component breakdown.
- Config override changes ranking predictably.

**Files:** `prioritize.py`, `tests/test_prioritize.py`. **Estimate:** 2–3 h. **Depends on:** T-08.

---

## T-10 — History store and diff `[planned]`

**Steps**
1. SQLite schema: `runs(id, started_at, config_hash)`, `findings(run_id, finding_id, data_json, status)`.
2. On import, compute first_seen/last_seen and set status: new / unchanged / fixed.
3. `--diff` output: counts of new, fixed, unchanged, plus lists for new and fixed.
4. Store DB with restrictive permissions; never store secret-bearing raw fields.
5. Tests: repeat run → 0 new; removed finding → fixed; changed severity → unchanged with new data.

**Acceptance criteria**
- All three diff scenarios tested.
- No raw evidence with secrets written to DB (assert with a redaction fixture).

**Files:** `history.py`, `tests/test_history.py`. **Estimate:** 3 h. **Depends on:** T-02, T-08.

---

## T-11 — Reporters `[planned]`

**Steps**
1. `reports/markdown.py`: title, summary counts, top-10 table, per-finding "what it means" / "what to do", score breakdown, diff section if available, visible "triage aid, not a risk model" notice.
2. `reports/json.py`: full Finding list + metadata + `schema_version`.
3. `reports/sarif.py`: SARIF 2.1.0 with rules and results, stable rule IDs, URIs where available.
4. `reports/html.py`: self-contained single HTML file, all dynamic values escaped, no external assets, no JS network calls.
5. Tests for each format; hostile fixture containing `<script>` and a fake token.

**Acceptance criteria**
- SARIF output contains valid `$schema` and version fields.
- HTML output contains no unescaped `<script>` from fixture data.
- Markdown report readable by a non-expert (plain language check in review).

**Files:** `reports/`, `tests/test_reports.py`. **Estimate:** 4 h. **Depends on:** T-09, T-10.

---

## T-12 — CLI wiring and end-to-end smoke test `[planned]`

**Steps**
1. `cli.py` with all commands and flags from SPEC §8, including exit codes.
2. `--help` text with real examples and a safety reminder.
3. End-to-end test: synthetic input directory → report with 5+ findings, JSON and SARIF outputs, second run with `--diff`.
4. README quickstart updated with actual verified commands.
5. Final review against AGENTS.md §5 and §6 checklists.

**Acceptance criteria**
- `python -m triage_bridge --help` works.
- E2E test passes from a clean checkout.
- All AGENTS.md definition-of-done boxes verified.

**Files:** `cli.py`, `tests/test_e2e.py`, `README.md`. **Estimate:** 3 h. **Depends on:** T-01–T-11.
