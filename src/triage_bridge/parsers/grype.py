"""Grype JSON parser."""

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

_SEVERITY_MAP = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "negligible": Severity.LOW,
    "unknown": Severity.INFO,
}


def _now_utc() -> datetime:
    return datetime.now(UTC)


def parse_grype(path: Path) -> list[Finding]:
    """Parse a Grype JSON output file."""
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed Grype JSON: {exc}") from exc

    if not isinstance(data, dict) or "matches" not in data:
        raise ValueError("not a Grype JSON file")
    matches = data.get("matches")
    if not isinstance(matches, list):
        raise ValueError("not a Grype JSON file")

    now = _now_utc()
    findings: list[Finding] = []
    seen: set[str] = set()

    for match in matches:
        if not isinstance(match, dict):
            continue
        vuln = match.get("vulnerability", {})
        artifact = match.get("artifact", {})
        if not isinstance(vuln, dict):
            vuln = {}
        if not isinstance(artifact, dict):
            artifact = {}

        vuln_id = str(vuln.get("id") or "unknown-vuln")
        sev_raw = str(vuln.get("severity") or "unknown").lower()
        severity = _SEVERITY_MAP.get(sev_raw)
        if severity is None or sev_raw == "unknown":
            severity = Severity.INFO
            severity_source = SeveritySource.UNSCORED
            confidence = 0.3
            status = Status.NEEDS_REVIEW
        else:
            severity_source = SeveritySource.MAPPED
            confidence = 0.7
            status = Status.NEW

        name = str(artifact.get("name") or "unknown-package")
        version = str(artifact.get("version") or "")
        asset = f"{name}@{version}" if version else name
        target = asset

        fix = vuln.get("fix")
        fix_versions: list[str] = []
        if isinstance(fix, dict):
            versions = fix.get("versions")
            if isinstance(versions, list):
                fix_versions = [str(v) for v in versions if v]
        fix_text = (
            f"Update {name} to {fix_versions[0]}."
            if fix_versions
            else f"Update {name} to a fixed version if available."
        )
        steps = [fix_text, "Rebuild the image/package and re-scan."]
        if fix_versions:
            steps.insert(1, f"Known fixed versions: {', '.join(fix_versions[:5])}")

        fid = compute_finding_id("grype", vuln_id, target)
        if fid in seen:
            continue
        seen.add(fid)

        desc = str(vuln.get("description") or "")
        refs = [str(u) for u in (vuln.get("urls") or []) if u]
        findings.append(
            Finding(
                id=fid,
                source_tool="grype",
                tool_finding_id=vuln_id,
                target=target,
                asset=asset,
                title=f"{vuln_id} in {asset}",
                category="dependency",
                severity=severity,
                severity_source=severity_source,
                cvss=None,
                confidence=confidence,
                evidence_redacted=redact(desc[:1000]),
                plain_meaning=(
                    desc[:280] or f"Dependency {asset} has a known vulnerability ({vuln_id})."
                ),
                remediation=Remediation(
                    summary=fix_text,
                    steps=steps,
                    effort=Effort.LOW if fix_versions else Effort.MEDIUM,
                    references=refs[:10],
                ),
                first_seen=now,
                last_seen=now,
                status=status,
                tags=["dependency", "container"],
            )
        )

    return findings
