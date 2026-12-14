"""Redaction helpers.

These functions remove secret-like material before it is stored in
``Finding.evidence_redacted`` or written to history/reports.

The goal is defensive: avoid leaking credentials that may appear in scanner
output. Patterns are intentionally conservative and may over-redact; that is
preferable to leaking a secret.
"""

from __future__ import annotations

import re
from typing import Literal

RedactLevel = Literal["strict", "standard"]

_REDACTED = "***REDACTED***"

# Private key blocks (PEM-like). Non-greedy, bounded.
_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    flags=re.DOTALL,
)

# Authorization header values (Bearer/Basic/etc.).
_AUTH_HEADER_RE = re.compile(
    r"(?P<prefix>Authorization\s*:\s*)(?P<scheme>[A-Za-z]+)\s+[^\s,;\"']+",
    flags=re.IGNORECASE,
)

# Bearer token without explicit "Authorization:" label.
_BEARER_RE = re.compile(r"\bBearer\s+[A-Za-z0-9._\-+/=]{8,}", flags=re.IGNORECASE)

# Key/value secrets: api_key=..., token: ..., "password": "..."
# Value is captured until whitespace/quote/comma/semicolon or end.
_SECRET_KV_RE = re.compile(
    r"(?P<kq>[\"']?)"
    r"(?P<key>"
    r"(?i:api[_-]?key|api[_-]?secret|secret|token|password|passwd|pwd|access[_-]?key)"
    r")"
    r"(?P=kq)"
    r"(?P<sep>\s*[:=]\s*)"
    r"(?P<quote>[\"']?)"
    r"(?P<value>[^\s\"',;]{4,})"
    r"(?P=quote)",
)

# Email addresses (simple, practical pattern).
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")

# Long hex strings (40+ chars) - often hashes/keys/tokens.
_LONG_HEX_RE = re.compile(r"\b(?=[A-Fa-f0-9]{40,}\b)[A-Fa-f0-9]{40,}\b")


def _replace_private_keys(text: str) -> str:
    return _PRIVATE_KEY_RE.sub(_REDACTED, text)


def _replace_auth_headers(text: str) -> str:
    def repl(match: re.Match[str]) -> str:
        return f"{match.group('prefix')}{match.group('scheme')} {_REDACTED}"

    return _AUTH_HEADER_RE.sub(repl, text)


def _replace_bearer(text: str) -> str:
    return _BEARER_RE.sub(f"Bearer {_REDACTED}", text)


def _replace_secret_kv(text: str) -> str:
    def repl(match: re.Match[str]) -> str:
        kq = match.group("kq")
        quote = match.group("quote")
        return f"{kq}{match.group('key')}{kq}{match.group('sep')}{quote}{_REDACTED}{quote}"

    return _SECRET_KV_RE.sub(repl, text)


def _replace_emails(text: str) -> str:
    return _EMAIL_RE.sub(_REDACTED, text)


def _replace_long_hex(text: str) -> str:
    return _LONG_HEX_RE.sub(_REDACTED, text)


def redact(text: str, level: RedactLevel = "strict") -> str:
    """Redact secret-like patterns from *text*.

    Args:
        text: Raw text that may contain secrets.
        level: ``strict`` redacts all known patterns including emails and long
            hex strings. ``standard`` redacts credentials/keys but keeps emails
            and long hex strings (useful when they are non-secret identifiers).

    Returns:
        Redacted text. Returns the original object only when no changes were
        needed.
    """
    if not text:
        return text

    out = text
    out = _replace_private_keys(out)
    out = _replace_auth_headers(out)
    out = _replace_bearer(out)
    out = _replace_secret_kv(out)

    if level == "strict":
        out = _replace_emails(out)
        out = _replace_long_hex(out)
    elif level != "standard":
        raise ValueError(f"unknown redact level: {level}")

    return out


def looks_sensitive(text: str) -> bool:
    """Return True if *text* appears to contain secret-like material.

    This is a best-effort guard for tests and safety checks; it is not a
    substitute for ``redact()``.
    """
    if not text:
        return False
    probes = [
        _PRIVATE_KEY_RE,
        _AUTH_HEADER_RE,
        _BEARER_RE,
        _SECRET_KV_RE,
    ]
    return any(p.search(text) for p in probes)
