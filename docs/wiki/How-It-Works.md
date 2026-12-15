# How It Works

## Pipeline

1. **Read** scanner output files (offline).
2. **Parse** tool-specific formats into a common structure.
3. **Redact** secret-like evidence before storage/reporting.
4. **Normalize** severity and confidence using transparent rules.
5. **Prioritize** findings with a visible score formula.
6. **Remember** runs in local SQLite for new/fixed/unchanged diffs.
7. **Report** as Markdown, JSON, SARIF, or HTML.

## Supported inputs (MVP)

- Nmap XML (`-oX`)
- Nuclei JSONL
- OWASP ZAP JSON
- OSV-Scanner JSON
- SARIF 2.1.0 (generic)
- Grype JSON
- Trivy JSON

## Severity rules (plain language)

- If the source provides a real CVSS score/vector, we use it.
- If the source provides a label (high/medium/low etc.), we map it using a documented table.
- If severity is missing, we mark it as **unscored/info** and flag it for review.
- We never invent precision or upgrade an info finding into a higher severity.

## Priority score

The report includes score components. The default formula is:

```text
priority = 4*severity + 3*exposure + 2*exploitability + 2*confidence - 1*effort
```

This is a triage aid, not a full risk model. Humans should verify before action.
