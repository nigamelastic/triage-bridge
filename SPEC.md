# SPEC.md — triage-bridge

Requirements and data contracts. `AGENTS.md` overrides anything here.

---

## 1. Goals

| ID | Goal | Measurable success |
|---|---|---|
| G1 | Ingest the most common free scanner outputs | 5+ parsers with fixture coverage |
| G2 | One normalized finding model | ≥90% of fixture findings normalize without manual mapping |
| G3 | Transparent prioritization | Every score traceable to inputs; formula documented and tested |
| G4 | Memory between runs | New / fixed / unchanged diff across ≤2 runs |
| G5 | Plain-language output | Every finding has "what this means" + "what to do" |
| G6 | Zero-telemetry, offline-by-default | No network calls in default test suite; assert via socket guard |
| G7 | Machine interoperable | SARIF 2.1.0 and JSON export validate against schemas |

## 2. Non-goals

Explicitly **not** building: a scanner, an exploit engine, an auto-fixer, a cloud service, a web dashboard with accounts, a vulnerability database, or an alerting/notification system.

---

## 3. Personas & user stories

**P1 — One-person IT, rural clinic** (primary)
- "I ran Nmap and Nuclei. Tell me the five things to fix today, in words I can paste into a email to my board."

**P2 — Small nonprofit tech volunteer**
- "I don't know what 'CVSS 7.5' means. Explain it and tell me the safest first step."

**P3 — OSS maintainer**
- "Give me SARIF I can upload so findings land in the same place as my other checks."

**P4 — Security-conscious small business owner**
- "Show me whether what we fixed last month actually helped."

---

## 4. Architecture

```
inputs/ (user-provided scanner output files)
   │
   ▼
[parsers/]  one module per source tool → raw dicts
   │
   ▼
[normalize.py]  → Finding objects (pydantic), severity + confidence
   │
   ├──► [redact.py]   strip secrets from raw evidence
   ├──► [prioritize.py] → ranked list with reasons
   ├──► [history.py]  → SQLite: runs, findings, diffs
   └──► [reports/]    → Markdown | JSON | SARIF | HTML
```

Rules:
- Parsers **never** normalize; normalization is centralized in `normalize.py`.
- Parsers **never** write files.
- Reporters **never** compute scores or alter findings.
- All I/O is local filesystem. No sockets in default code paths.

---

## 5. The Finding data contract

```json
{
  "id": "sha256-of-source-tool-plus-tool-id-plus-target",
  "source_tool": "nuclei",
  "tool_finding_id": "CVE-2026-12345",
  "target": "192.0.2.10:443",
  "asset": "web-01",
  "title": "Outdated OpenSSL version",
  "category": "vulnerability",
  "severity": "high",
  "severity_source": "cvss",
  "cvss": 7.5,
  "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
  "confidence": 0.95,
  "exploitability": "public_exploit",
  "evidence_redacted": "Version banner: OpenSSL 1.0.2 (token=***REDACTED***)",
  "plain_meaning": "An old encryption library is reachable from the internet.",
  "remediation": {
    "summary": "Upgrade OpenSSL to a supported version.",
    "steps": ["Check package version", "Apply vendor update", "Restart service"],
    "effort": "medium",
    "references": ["https://example.org/advisory"]
  },
  "first_seen": "2026-12-06T10:00:00Z",
  "last_seen": "2026-12-06T10:00:00Z",
  "status": "new",
  "tags": ["internet-facing", "dependency"]
}
```

### Required fields
`id`, `source_tool`, `target`, `title`, `severity`, `severity_source`, `confidence`, `plain_meaning`, `remediation.summary`, `first_seen`, `last_seen`, `status`.

### Enums
- `severity`: `critical | high | medium | low | info`
- `severity_source`: `cvss | tool_label | mapped | unscored`
- `confidence`: float 0.0–1.0
- `exploitability`: `public_exploit | known | unknown | none`
- `effort`: `low | medium | high`
- `status`: `new | unchanged | fixed | needs_review`

### Redaction requirements
Before an `evidence_redacted` value is stored, replace matches for: bearer tokens, `Authorization` headers, `api_key`/`token`/`password`/`secret` key-values, private key blocks, and anything matching an email address or 40+ char hex string. Never store raw stdout that contains these.

---

## 6. Severity normalization rules

1. If source provides a valid CVSS v3.x/v4 vector or score → use it, set `severity_source = "cvss"`, confidence ≥ 0.9.
2. Else if source provides a named severity → map with the **documented mapping table** below, `severity_source = "mapped"`, confidence 0.6–0.8.
3. Else → `severity = "info"`, `severity_source = "unscored"`, `confidence = 0.3`, and flag `needs_review`.
4. Never convert an `info`/informational finding into a higher severity.
5. Any mapping change requires a test and a changelog entry.

### Mapping table (version 1)

| Source label | Normalized |
|---|---|
| critical | critical |
| high / severe | high |
| medium / moderate | medium |
| low / minor / info / informational | low or info per source semantics |
| unknown / missing | info + needs_review |

---

## 7. Prioritization formula (v1)

```
priority = 4*severity_weight + 3*exposure_weight + 2*exploitability_weight
           + 2*confidence - 1*effort_weight
```

- `severity_weight`: critical=4, high=3, medium=2, low=1, info=0
- `exposure_weight`: internet-facing=2, internal=1, unknown=0
- `exploitability_weight`: public_exploit=2, known=1, unknown=0, none=0
- `effort_weight`: low=0, medium=1, high=2
- All weights live in `config.toml` and are overrideable.
- The report must show the components of the top 10 scores so a human can audit the ranking.

**Explicit limitation:** this is a triage aid, not a risk model. Say so in every report.

---

## 8. CLI surface

| Command | Behaviour |
|---|---|
| `triage-bridge INPUT... --out FILE` | Normalize and write a report |
| `--format markdown\|json\|sarif\|html` | Choose output (default: markdown) |
| `--history PATH` | Read/write SQLite history |
| `--diff` | Add new/fixed/unchanged section |
| `--config PATH` | Override weights and mappings |
| `--explain ID` | Print how a finding was scored and normalized |
| `--allow-absolute` | Permit input paths outside cwd |
| `--allow-network` | Opt-in enrichment only; never default |
| `--redact-level strict\|standard` | Default: strict |

Exit codes: 0 success, 1 parse error, 2 config error, 3 unsafe path/secrets detected.

---

## 9. Performance & robustness

- 10,000 findings normalized and reported in < 2 s on a 2020-era laptop.
- A malformed input file produces a clear error and does not abort other inputs.
- Unknown source schema → skip with warning, never crash.
- Unicode-safe, timezone-aware timestamps, deterministic IDs.

---

## 10. Security requirements

- `bandit` static check clean (or documented suppressions).
- Dependency audit via `pip-audit` in CI, non-blocking at first, blocking from M3.
- No `eval`, no `pickle` loading of untrusted files, no shell=True.
- HTML output escapes all dynamic values.
- SQLite files created with `0600` permissions where the OS supports it.

---

## 11. Risks & mitigations

| Risk | Mitigation |
|---|---|
| False sense of safety from normalized scores | Visible confidence, "triage aid not risk model" notice, plain explanations |
| Raw sensitive data in reports | Strict redaction helpers, test that asserts no secrets in output |
| Parser drift when tools change formats | Version detection, fixture corpus, skip-with-warning behaviour |
| Scope creep into scanning | Out-of-scope list in AGENTS.md; CI test asserts no socket use |
| Weights favour wrong fixes | Configurable weights + visible score breakdown + pilot feedback |

---

## 12. Dependencies on other tools in this pack

- `quiet-triage` consumes this tool's JSON/SARIF output. Keep the schema stable from M2 onward; add a `schema_version` field.
