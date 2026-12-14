"""Trivy JSON parser."""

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
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "UNKNOWN": Severity.INFO,
}


def _severity_from_cvss(score: float) -> Severity:
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0:
        return Severity.LOW
    return Severity.INFO


def _now_utc() -> datetime:
    return datetime.now(UTC)


def parse_trivy(path: Path) -> list[Finding]:
    """Parse a Trivy JSON output file."""
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed Trivy JSON: {exc}") from exc

    if not isinstance(data, dict) or "Results" not in data:
        raise ValueError("not a Trivy JSON file")
    results = data.get("Results")
    if not isinstance(results, list):
        raise ValueError("not a Trivy JSON file")

    now = _now_utc()
    findings: list[Finding] = []
    seen: set[str] = set()

    for result in results:
        if not isinstance(result, dict):
            continue
        target_name = str(result.get("Target") or "unknown-target")
        vulns = result.get("Vulnerabilities") or []
        if not isinstance(vulns, list):
            continue
        for vuln in vulns:
            if not isinstance(vuln, dict):
                continue
            vuln_id = str(vuln.get("VulnerabilityID") or "unknown-vuln")
            sev_raw = str(vuln.get("Severity") or "UNKNOWN").upper()
            severity = _SEVERITY_MAP.get(sev_raw)
            if severity is None or sev_raw == "UNKNOWN":
                severity = Severity.INFO
                severity_source = SeveritySource.UNSCORED
                confidence = 0.3
                status = Status.NEEDS_REVIEW
            else:
                severity_source = SeveritySource.MAPPED
                confidence = 0.7
                status = Status.NEW

            pkg_name = str(vuln.get("PkgName") or "unknown-package")
            installed = str(vuln.get("InstalledVersion") or "")
            fixed = str(vuln.get("FixedVersion") or "")
            asset = f"{pkg_name}@{installed}" if installed else pkg_name
            target = target_name

            title = str(vuln.get("Title") or f"{vuln_id} in {asset}")
            desc = str(vuln.get("Description") or "")
            if fixed:
                fix_text = f"Update {pkg_name} to {fixed}."
                steps = [fix_text, f"Installed version: {installed}.", "Rebuild and re-scan."]
                effort = Effort.LOW
            else:
                fix_text = f"Update {pkg_name} to a fixed version if available."
                steps = [fix_text, "Monitor the advisory for a fix."]
                effort = Effort.MEDIUM

            fid = compute_finding_id("trivy", vuln_id, f"{target}:{asset}")
            if fid in seen:
                continue
            seen.add(fid)

            refs = [str(r) for r in (vuln.get("References") or []) if r]
            primary = vuln.get("PrimaryURL")
            if primary and str(primary) not in refs:
                refs.insert(0, str(primary))

            cvss_val: float | None = None
            cvss_field = vuln.get("CVSS")
            if isinstance(cvss_field, dict):
                # pick any numeric v3 score
                for _vendor, entry in cvss_field.items():
                    if isinstance(entry, dict):
                        for k in ("V3Score", "V30Score", "V31Score", "V40Score"):
                            v = entry.get(k)
                            if isinstance(v, (int, float)):
                                cvss_val = float(v)
                                severity = _severity_from_cvss(cvss_val)
                                severity_source = SeveritySource.CVSS
                                confidence = 0.95
                                status = Status.NEW
                                break
                    if cvss_val is not None:
                        break

            findings.append(
                Finding(
                    id=fid,
                    source_tool="trivy",
                    tool_finding_id=vuln_id,
                    target=target,
                    asset=asset,
                    title=title,
                    category="dependency",
                    severity=severity,
                    severity_source=severity_source,
                    cvss=cvss_val,
                    confidence=confidence,
                    evidence_redacted=redact(desc[:1000]),
                    plain_meaning=(
                        desc[:280] or f"Dependency {asset} has a known vulnerability ({vuln_id})."
                    ),
                    remediation=Remediation(
                        summary=fix_text,
                        steps=steps,
                        effort=effort,
                        references=refs[:10],
                    ),
                    first_seen=now,
                    last_seen=now,
                    status=status,
                    tags=["dependency", "trivy"],
                )
            )

    return findings
