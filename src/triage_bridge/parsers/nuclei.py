"""Nuclei JSONL parser."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from triage_bridge.models import (
    Effort,
    Exploitability,
    Finding,
    Remediation,
    Severity,
    SeveritySource,
    Status,
    compute_finding_id,
)
from triage_bridge.redact import redact

logger = logging.getLogger(__name__)

_SEVERITY_MAP = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
    "informational": Severity.INFO,
    "unknown": Severity.INFO,
}


def _now_utc() -> datetime:
    return datetime.now(UTC)


def _coerce_severity(value: str | None) -> tuple[Severity, SeveritySource, float, Status]:
    if not value:
        return Severity.INFO, SeveritySource.UNSCORED, 0.3, Status.NEEDS_REVIEW
    mapped = _SEVERITY_MAP.get(value.strip().lower())
    if mapped is None:
        return Severity.INFO, SeveritySource.UNSCORED, 0.3, Status.NEEDS_REVIEW
    if mapped == Severity.INFO and value.strip().lower() in {"unknown"}:
        return Severity.INFO, SeveritySource.UNSCORED, 0.3, Status.NEEDS_REVIEW
    return mapped, SeveritySource.MAPPED, 0.7, Status.NEW


def parse_nuclei(path: Path) -> list[Finding]:
    """Parse a Nuclei JSONL output file."""
    text = path.read_text(encoding="utf-8", errors="replace")
    # Detection: JSONL where lines look like nuclei records.
    lines = text.splitlines()
    if not any(line.strip().startswith("{") for line in lines):
        raise ValueError("not a Nuclei JSONL file")

    now = _now_utc()
    findings: list[Finding] = []
    saw_nuclei = False

    for idx, line in enumerate(lines, start=1):
        raw = line.strip()
        if not raw:
            continue
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            logger.warning("nuclei: skipping malformed JSON line %d in %s", idx, path.name)
            continue
        if not isinstance(obj, dict):
            logger.warning("nuclei: skipping non-object line %d in %s", idx, path.name)
            continue

        # Heuristic: nuclei records have template-id or templateID and info/matched-at.
        template_id = str(obj.get("template-id") or obj.get("templateID") or "")
        matched_at = str(obj.get("matched-at") or obj.get("matched") or obj.get("host") or "")
        info_raw = obj.get("info")
        info: dict[str, Any] = info_raw if isinstance(info_raw, dict) else {}
        if not template_id and "info" not in obj:
            # Not obviously nuclei; ignore if we haven't seen nuclei lines.
            if not saw_nuclei:
                continue
            logger.warning("nuclei: skipping unrecognized line %d in %s", idx, path.name)
            continue
        saw_nuclei = True

        name = str(info.get("name") or template_id or "Nuclei finding")
        severity_raw = info.get("severity")
        description = str(info.get("description") or "")
        classification_raw = info.get("classification")
        classification: dict[str, Any] = (
            classification_raw if isinstance(classification_raw, dict) else {}
        )
        cvss_score = classification.get("cvss-score")
        cvss_vector = classification.get("cvss-metrics") or classification.get("cvss-vector")
        if cvss_score is None:
            cvss_score = info.get("cvss-score")
        # curl-command may contain secrets; always redact.
        curl_cmd = obj.get("curl-command") or obj.get("curl_command")
        evidence = (
            redact(str(curl_cmd)) if curl_cmd else redact(str(obj.get("extracted-results") or ""))
        )

        severity, severity_source, confidence, status = _coerce_severity(
            str(severity_raw) if severity_raw is not None else None
        )
        cvss_val: float | None = None
        if cvss_score is not None:
            try:
                cvss_val = float(cvss_score)
                severity_source = SeveritySource.CVSS
                confidence = 0.95
                status = Status.NEW
                # Derive severity from CVSS when present.
                if cvss_val >= 9.0:
                    severity = Severity.CRITICAL
                elif cvss_val >= 7.0:
                    severity = Severity.HIGH
                elif cvss_val >= 4.0:
                    severity = Severity.MEDIUM
                elif cvss_val > 0:
                    severity = Severity.LOW
                else:
                    severity = Severity.INFO
            except (TypeError, ValueError):
                cvss_val = None

        target = matched_at or str(obj.get("ip") or "unknown-target")
        tool_finding_id = template_id or name
        fid = compute_finding_id("nuclei", tool_finding_id, target)
        tags = []
        raw_tags = info.get("tags")
        if isinstance(raw_tags, list):
            tags = [str(t) for t in raw_tags]
        elif isinstance(raw_tags, str):
            tags = [t.strip() for t in raw_tags.split(",") if t.strip()]

        findings.append(
            Finding(
                id=fid,
                source_tool="nuclei",
                tool_finding_id=tool_finding_id,
                target=target,
                asset=target,
                title=name,
                category=str(info.get("type") or "vulnerability"),
                severity=severity,
                severity_source=severity_source,
                cvss=cvss_val,
                cvss_vector=str(cvss_vector) if cvss_vector else None,
                confidence=confidence,
                exploitability=Exploitability.UNKNOWN,
                evidence_redacted=evidence,
                plain_meaning=(
                    description.strip() or f"Nuclei template '{name}' matched at {target}."
                ),
                remediation=Remediation(
                    summary=str(info.get("remediation") or f"Review and remediate '{name}'."),
                    steps=["Review the finding details.", "Apply the vendor fix or mitigation."],
                    effort=Effort.MEDIUM,
                    references=[str(r) for r in (info.get("reference") or []) if r]
                    if isinstance(info.get("reference"), list)
                    else ([str(info.get("reference"))] if info.get("reference") else []),
                ),
                first_seen=now,
                last_seen=now,
                status=status,
                tags=tags,
            )
        )

    if not saw_nuclei and not findings:
        raise ValueError("not a Nuclei JSONL file")
    return findings
