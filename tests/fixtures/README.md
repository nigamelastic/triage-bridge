# Test fixtures

All fixtures in this directory are **synthetic**.

Rules:
- Use RFC 5737 documentation IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
- Use `example.com` / `example.org` hostnames.
- Never include real credentials, tokens, internal hostnames, or customer data.
- If a scanner sample is adapted from public docs, keep only the structure and replace all identifying values.

Each parser fixture should have a matching malformed/edge-case fixture where practical.
