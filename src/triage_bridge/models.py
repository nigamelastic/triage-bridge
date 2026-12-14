"""Core data models for triage-bridge.

Implements SPEC §5. All finding data flowing through the system uses these
types. Parsers emit raw dicts; normalization produces ``Finding`` objects.
"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

SCHEMA_VERSION = "1.0"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class SeveritySource(StrEnum):
    CVSS = "cvss"
    TOOL_LABEL = "tool_label"
    MAPPED = "mapped"
    UNSCORED = "unscored"


class Exploitability(StrEnum):
    PUBLIC_EXPLOIT = "public_exploit"
    KNOWN = "known"
    UNKNOWN = "unknown"
    NONE = "none"


class Effort(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Status(StrEnum):
    NEW = "new"
    UNCHANGED = "unchanged"
    FIXED = "fixed"
    NEEDS_REVIEW = "needs_review"


class Remediation(BaseModel):
    """Actionable remediation guidance."""

    model_config = ConfigDict(extra="forbid")

    summary: str = Field(min_length=1)
    steps: list[str] = Field(default_factory=list)
    effort: Effort = Effort.MEDIUM
    references: list[str] = Field(default_factory=list)


def compute_finding_id(source_tool: str, tool_finding_id: str, target: str) -> str:
    """Return a deterministic SHA-256 ID for a finding.

    The ID is stable across runs for the same source/tool-id/target tuple.
    """
    raw = f"{source_tool}\n{tool_finding_id}\n{target}".encode()
    return hashlib.sha256(raw).hexdigest()


def _to_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        # Treat naive timestamps as UTC rather than guessing local time.
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


class Finding(BaseModel):
    """A normalized security finding (SPEC §5)."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=64, max_length=64)
    source_tool: str = Field(min_length=1)
    tool_finding_id: str = ""
    target: str = Field(min_length=1)
    asset: str = ""
    title: str = Field(min_length=1)
    category: str = "vulnerability"
    severity: Severity
    severity_source: SeveritySource
    cvss: float | None = Field(default=None, ge=0.0, le=10.0)
    cvss_vector: str | None = None
    confidence: float = Field(ge=0.0, le=1.0)
    exploitability: Exploitability = Exploitability.UNKNOWN
    evidence_redacted: str = ""
    plain_meaning: str = Field(min_length=1)
    remediation: Remediation
    first_seen: datetime
    last_seen: datetime
    status: Status = Status.NEW
    tags: list[str] = Field(default_factory=list)

    @field_validator("first_seen", "last_seen", mode="before")
    @classmethod
    def _parse_datetime(cls, value: Any) -> datetime:
        if isinstance(value, datetime):
            return _to_utc(value)
        if isinstance(value, str):
            s = value.strip()
            if s.endswith("Z"):
                s = s[:-1] + "+00:00"
            return _to_utc(datetime.fromisoformat(s))
        raise TypeError("datetime field must be a datetime or ISO-8601 string")

    @field_validator("id")
    @classmethod
    def _validate_id_hex(cls, value: str) -> str:
        if len(value) != 64 or any(c not in "0123456789abcdef" for c in value.lower()):
            raise ValueError("id must be a 64-char lowercase hex SHA-256 digest")
        return value.lower()

    @model_validator(mode="after")
    def _check_timestamps(self) -> Finding:
        if self.last_seen < self.first_seen:
            raise ValueError("last_seen must not be before first_seen")
        return self

    @classmethod
    def make_id(cls, source_tool: str, tool_finding_id: str, target: str) -> str:
        """Convenience wrapper for ``compute_finding_id``."""
        return compute_finding_id(source_tool, tool_finding_id, target)
