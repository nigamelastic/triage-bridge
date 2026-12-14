"""OSV-Scanner JSON parser."""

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


def _now_utc() -> datetime:
    return datetime.now(UTC)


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


def _extract_cvss(vuln: dict[str, Any]) -> tuple[float | None, str | None]:
    # OSV severity entries: [{"type":"CVSS_V3","score":"CVSS:3.1/..."}] or numeric.
    for entry in vuln.get("severity", []) or []:
        if not isinstance(entry, dict):
            continue
        score = entry.get("score")
        if isinstance(score, (int, float)):
            return float(score), None
        if isinstance(score, str):
            # Sometimes the score field contains the vector.
            if score.startswith("CVSS"):
                # No numeric score available; keep vector.
                # Try to find a numeric score elsewhere.
                num = vuln.get("database_specific", {})
                if isinstance(num, dict):
                    n = num.get("cvss_score") or num.get("score")
                    if isinstance(n, (int, float)):
                        return float(n), score
                return None, score
            try:
                return float(score), None
            except ValueError:
                continue
    # Some formats put score in database_specific.
    db = vuln.get("database_specific")
    if isinstance(db, dict):
        n = db.get("cvss_score") or db.get("score")
        if isinstance(n, (int, float)):
            return float(n), None
    return None, None


def parse_osv(path: Path) -> list[Finding]:
    """Parse an OSV-Scanner JSON output file."""
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed OSV JSON: {exc}") from exc

    if not isinstance(data, dict) or "results" not in data:
        raise ValueError("not an OSV-Scanner JSON file")

    results = data.get("results")
    if not isinstance(results, list):
        raise ValueError("not an OSV-Scanner JSON file")

    now = _now_utc()
    findings: list[Finding] = []
    seen: set[str] = set()

    for result in results:
        if not isinstance(result, dict):
            continue
        source_path = ""
        src = result.get("source")
        if isinstance(src, dict):
            source_path = str(src.get("path") or src.get("name") or "")
        packages = result.get("packages", [])
        if not isinstance(packages, list):
            continue
        for pkg_entry in packages:
            if not isinstance(pkg_entry, dict):
                continue
            pkg = pkg_entry.get("package", {})
            if not isinstance(pkg, dict):
                pkg = {}
            pkg_name = str(pkg.get("name") or "unknown-package")
            pkg_version = str(pkg.get("version") or "")
            pkg_eco = str(pkg.get("ecosystem") or "")
            purl = str(pkg.get("purl") or "")
            asset = f"{pkg_name}@{pkg_version}" if pkg_version else pkg_name
            vulns = pkg_entry.get("vulnerabilities", [])
            if not isinstance(vulns, list):
                continue
            for vuln in vulns:
                if not isinstance(vuln, dict):
                    continue
                vuln_id = str(vuln.get("id") or "unknown-vuln")
                summary = str(vuln.get("summary") or vuln.get("details") or vuln_id)
                cvss, vector = _extract_cvss(vuln)

                if cvss is not None:
                    severity = _severity_from_cvss(cvss)
                    severity_source = SeveritySource.CVSS
                    confidence = 0.95
                    status = Status.NEW
                elif vector:
                    # Vector present but no numeric score: keep vector, do not guess score.
                    severity = Severity.INFO
                    severity_source = SeveritySource.UNSCORED
                    confidence = 0.3
                    status = Status.NEEDS_REVIEW
                else:
                    severity = Severity.INFO
                    severity_source = SeveritySource.UNSCORED
                    confidence = 0.3
                    status = Status.NEEDS_REVIEW

                target = source_path or asset
                fid = compute_finding_id("osv", vuln_id, f"{purl or pkg_name}@{pkg_version}")
                if fid in seen:
                    continue
                seen.add(fid)

                references = []
                for ref in vuln.get("references", []) or []:
                    if isinstance(ref, dict) and ref.get("url"):
                        references.append(str(ref["url"]))

                aliases = [str(a) for a in (vuln.get("aliases") or []) if a]
                findings.append(
                    Finding(
                        id=fid,
                        source_tool="osv",
                        tool_finding_id=vuln_id,
                        target=target,
                        asset=asset,
                        title=f"{vuln_id} in {asset}",
                        category="dependency",
                        severity=severity,
                        severity_source=severity_source,
                        cvss=cvss,
                        cvss_vector=vector,
                        confidence=confidence,
                        evidence_redacted=redact(summary[:1000]),
                        plain_meaning=(
                            summary[:280] or f"Dependency {asset} has a known issue ({vuln_id})."
                        ),
                        remediation=Remediation(
                            summary=f"Update {pkg_name} to a fixed version if available.",
                            steps=[
                                f"Check advisories for {vuln_id}.",
                                f"Update {pkg_name} and re-run the scan.",
                            ],
                            effort=Effort.MEDIUM,
                            references=references[:10],
                        ),
                        first_seen=now,
                        last_seen=now,
                        status=status,
                        tags=["dependency", pkg_eco, *aliases[:3]],
                    )
                )

    return findings
