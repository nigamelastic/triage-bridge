# Safety and Privacy

## Safety design

- **Offline by default.** No network calls in normal operation.
- **No scanning.** The tool reads files you already have.
- **No exploitation.** It does not generate payloads or attack systems.
- **No auto-remediation.** It does not change target systems.
- **Path safety.** Absolute/outside-working-directory paths require `--allow-absolute`.
- **No unsafe shell use.** No `shell=True`, no `eval`, no untrusted pickle.

## Privacy and secrets

Scanner outputs can contain secrets. triage-bridge redacts common secret patterns before storing evidence:

- bearer tokens / Authorization headers
- API keys, passwords, tokens in key/value form
- private key blocks
- emails and long hex strings (strict mode)

Use synthetic/public sample data when filing issues or sharing examples.

## Reporting security issues

Do not post exploit details publicly. See [SECURITY.md](https://github.com/nigamelastic/triage-bridge/blob/main/SECURITY.md).
