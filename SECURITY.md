# Security Policy

## Scope

`triage-bridge` is an offline CLI that reads scanner output files. It must not
perform scanning, exploitation, or network calls in default operation.

## Reporting a vulnerability

If you find a security issue in this project:

1. **Do not open a public issue with exploit details.**
2. Report privately to the repository maintainers via the platform's private
   security advisory mechanism (preferred) or by email if listed.
3. Include: affected version/commit, reproduction steps with synthetic data,
   impact assessment, and any suggested fix.

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x (development) | Best effort |

## Security design rules

- No network access by default; `--allow-network` is opt-in and explicit.
- No `eval`, no `pickle` on untrusted data, no `shell=True`.
- Secrets/tokens are redacted before storage or reporting.
- Input paths are validated to prevent path traversal.
- HTML report output escapes all dynamic values.
- Dependencies are checked with `bandit` and `pip-audit` in CI.

## Handling sensitive scan data

Never commit real scan outputs, internal hostnames, or credentials to this
repository. Use synthetic fixtures under `tests/fixtures/`.
