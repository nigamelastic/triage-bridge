"""OWASP ZAP JSON report parser."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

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

_RISK_MAP = {
    3: (Severity.HIGH, SeveritySource.MAPPED, 0.7),
    2: (Severity.MEDIUM, SeveritySource.MAPPED, 0.7),
    1: (Severity.LOW, SeveritySource.MAPPED, 0.7),
    0: (Severity.INFO, SeveritySource.MAPPED, 0.7),
}


def _now_utc() -> datetime:
    return datetime.now(UTC)


def _as_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def parse_zap(path: Path) -> list[Finding]:
    """Parse a ZAP JSON report."""
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed ZAP JSON: {exc}") from exc

    if not isinstance(data, dict) or "site" not in data:
        raise ValueError("not a ZAP JSON report")

    sites = data.get("site")
    if not isinstance(sites, list):
        raise ValueError("not a ZAP JSON report")

    now = _now_utc()
    findings: list[Finding] = []

    for site in sites:
        if not isinstance(site, dict):
            continue
        site_name = str(site.get("@name") or site.get("name") or "")
        alerts = site.get("alerts", [])
        if not isinstance(alerts, list):
            continue
        for alert in alerts:
            if not isinstance(alert, dict):
                continue
            name = str(alert.get("alert") or alert.get("name") or "ZAP alert")
            riskcode = _as_int(alert.get("riskcode"), default=0)
            severity, severity_source, confidence = _RISK_MAP.get(
                riskcode, (Severity.INFO, SeveritySource.UNSCORED, 0.3)
            )
            # Never upgrade info.
            if riskcode == 0:
                severity = Severity.INFO

            url = ""
            instances = alert.get("instances")
            if isinstance(instances, list) and instances:
                first = instances[0]
                if isinstance(first, dict):
                    url = str(first.get("uri") or first.get("url") or "")
            target = url or site_name or "unknown-target"
            desc = redact(str(alert.get("desc") or ""))
            solution = str(alert.get("solution") or "Review the finding and apply a fix.")
            ref = str(alert.get("reference") or "")
            refs = [r.strip() for r in ref.splitlines() if r.strip()] if ref else []
            plugin_id = str(alert.get("pluginid") or alert.get("pluginId") or name)

            fid = compute_finding_id("zap", plugin_id, target)
            findings.append(
                Finding(
                    id=fid,
                    source_tool="zap",
                    tool_finding_id=plugin_id,
                    target=target,
                    asset=site_name or target,
                    title=name,
                    category="web",
                    severity=severity,
                    severity_source=severity_source,
                    cvss=None,
                    confidence=confidence,
                    evidence_redacted=desc[:1000],
                    plain_meaning=(desc.strip()[:280] or f"ZAP reported '{name}' on {target}."),
                    remediation=Remediation(
                        summary=solution.strip()[:300] or "Apply the recommended fix.",
                        steps=[solution.strip()[:500]] if solution.strip() else ["Review and fix."],
                        effort=Effort.MEDIUM,
                        references=refs[:10],
                    ),
                    first_seen=now,
                    last_seen=now,
                    status=(
                        Status.NEEDS_REVIEW
                        if severity_source == SeveritySource.UNSCORED
                        else Status.NEW
                    ),
                    tags=["web", "zap"],
                )
            )

    return findings
