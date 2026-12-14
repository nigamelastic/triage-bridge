"""Generic SARIF 2.1.0 parser."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from triage_bridge.models import (
    Effort,
    Finding,
    Remediation,
    Severity,
    SeveritySource,
    Status,
    compute_finding_id,
)
from triage_bridge.redact import redact

_LEVEL_MAP = {
    "error": (Severity.HIGH, SeveritySource.MAPPED, 0.7),
    "warning": (Severity.MEDIUM, SeveritySource.MAPPED, 0.7),
    "note": (Severity.LOW, SeveritySource.MAPPED, 0.7),
    "none": (Severity.INFO, SeveritySource.MAPPED, 0.7),
}


def _now_utc() -> datetime:
    return datetime.now(UTC)


def parse_sarif(path: Path) -> list[Finding]:
    """Parse a SARIF 2.1.0 file."""
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed SARIF JSON: {exc}") from exc

    if not isinstance(data, dict) or "runs" not in data:
        raise ValueError("not a SARIF file")
    runs = data.get("runs")
    if not isinstance(runs, list):
        raise ValueError("not a SARIF file")

    now = _now_utc()
    findings: list[Finding] = []

    for run in runs:
        if not isinstance(run, dict):
            continue
        tool_name = "sarif"
        tool = run.get("tool")
        if isinstance(tool, dict):
            driver = tool.get("driver")
            if isinstance(driver, dict) and driver.get("name"):
                tool_name = str(driver["name"])
        results = run.get("results", [])
        if not isinstance(results, list):
            continue
        for result in results:
            if not isinstance(result, dict):
                continue
            rule_id = str(result.get("ruleId") or "unknown-rule")
            level = result.get("level")
            if isinstance(level, str) and level.lower() in _LEVEL_MAP:
                severity, severity_source, confidence = _LEVEL_MAP[level.lower()]
                status = Status.NEW
            else:
                severity = Severity.INFO
                severity_source = SeveritySource.UNSCORED
                confidence = 0.3
                status = Status.NEEDS_REVIEW

            message = result.get("message")
            msg_text = ""
            if isinstance(message, dict):
                msg_text = str(message.get("text") or message.get("markdown") or "")
            elif isinstance(message, str):
                msg_text = message

            location_uri = ""
            locations = result.get("locations")
            if isinstance(locations, list) and locations:
                loc0 = locations[0]
                if isinstance(loc0, dict):
                    phys = loc0.get("physicalLocation")
                    if isinstance(phys, dict):
                        art = phys.get("artifactLocation")
                        if isinstance(art, dict):
                            location_uri = str(art.get("uri") or "")

            target = location_uri or tool_name
            fid = compute_finding_id(tool_name.lower(), rule_id, target)
            findings.append(
                Finding(
                    id=fid,
                    source_tool=tool_name.lower(),
                    tool_finding_id=rule_id,
                    target=target,
                    asset=target,
                    title=msg_text[:120] or rule_id,
                    category="code",
                    severity=severity,
                    severity_source=severity_source,
                    cvss=None,
                    confidence=confidence,
                    evidence_redacted=redact(msg_text[:1000]),
                    plain_meaning=msg_text[:280] or f"Rule {rule_id} reported a finding.",
                    remediation=Remediation(
                        summary=f"Review and address {rule_id}.",
                        steps=["Inspect the reported location.", "Apply the recommended fix."],
                        effort=Effort.MEDIUM,
                    ),
                    first_seen=now,
                    last_seen=now,
                    status=status,
                    tags=["sarif"],
                )
            )

    return findings
