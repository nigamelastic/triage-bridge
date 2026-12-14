"""Tests for redaction helpers (SPEC §5, AGENTS.md §5.2)."""

from __future__ import annotations

import pytest

from triage_bridge.redact import looks_sensitive, redact


def test_clean_string_unchanged() -> None:
    text = "Version banner: OpenSSL 1.0.2"
    assert redact(text) == text


def test_empty_string() -> None:
    assert redact("") == ""


def test_bearer_token_redacted() -> None:
    text = "Authorization: Bearer abcdefghijklmnop.SECRET.payload"
    out = redact(text)
    assert "abcdefghijklmnop" not in out
    assert "***REDACTED***" in out


def test_authorization_basic_redacted() -> None:
    text = "Authorization: Basic dXNlcjpwYXNz"
    out = redact(text)
    assert "dXNlcjpwYXNz" not in out
    assert "Basic ***REDACTED***" in out


def test_api_key_kv_redacted() -> None:
    text = "api_key=sk_live_1234567890abcdef"
    out = redact(text)
    assert "sk_live_1234567890abcdef" not in out
    assert "api_key=***REDACTED***" in out


def test_password_json_style_redacted() -> None:
    text = '{"password": "supersecret123"}'
    out = redact(text)
    assert "supersecret123" not in out


def test_private_key_block_redacted() -> None:
    text = "-----BEGIN RSA PRIVATE KEY-----\nMIIBogIBAAJBALRI...\n-----END RSA PRIVATE KEY-----"
    out = redact(text)
    assert "MIIBogIBAAJBALRI" not in out
    assert "***REDACTED***" in out


def test_email_redacted_in_strict() -> None:
    text = "contact admin@example.internal for details"
    out = redact(text, level="strict")
    assert "admin@example.internal" not in out


def test_email_kept_in_standard() -> None:
    text = "contact admin@example.internal for details"
    out = redact(text, level="standard")
    assert "admin@example.internal" in out


def test_long_hex_redacted_in_strict() -> None:
    token = "a" * 40
    text = f"token_hash={token}"
    out = redact(text, level="strict")
    assert token not in out


def test_long_hex_kept_in_standard() -> None:
    # 40 hex chars not in key=value secret form but as a bare token
    token = "0123456789abcdef" * 3  # 48 chars
    text = f"commit {token}"
    out = redact(text, level="standard")
    assert token in out


def test_unknown_level_raises() -> None:
    with pytest.raises(ValueError):
        redact("x", level="nope")  # type: ignore[arg-type]


def test_looks_sensitive() -> None:
    assert looks_sensitive("Authorization: Bearer abcdefghijklmnop")
    assert looks_sensitive("password=hunter2hunter2")
    assert not looks_sensitive("OpenSSL 1.0.2")
