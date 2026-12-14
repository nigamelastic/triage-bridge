# Contributing

Thanks for helping improve `triage-bridge`.

## Ground rules

- Read `AGENTS.md` first. It defines scope and safety rules.
- Work on one task from `TASKS.md` at a time.
- Use synthetic/public sample data only. Never commit real scan outputs, internal hostnames, or secrets.
- Keep the tool offline by default. No scanning, exploitation, telemetry, or auto-remediation.

## Development

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
ruff check src tests
ruff format --check src tests
mypy --strict src
pytest -q
```

## Pull requests

- Branch name: `task/T-0X-short-name`.
- Commit prefix: `T-0X: ...`
- Include tests for behavior changes.
- Update docs when user-facing behavior changes.
- Do not add dependencies without justification.
