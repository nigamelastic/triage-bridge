"""Nmap XML (-oX) parser."""

from __future__ import annotations

import xml.etree.ElementTree as ET  # nosec B405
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


def _reject_unsafe_xml(text: str) -> None:
    upper = text.upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        raise ValueError("Nmap XML contains DTD/entity declarations, which are not allowed")


def _now_utc() -> datetime:
    return datetime.now(UTC)


def parse_nmap(path: Path) -> list[Finding]:
    """Parse an Nmap XML output file into Findings.

    Returns an empty list with a warning-like exception only for malformed files
    that cannot be parsed at all; caller handles logging. For non-Nmap XML/shape
    mismatches, raises ValueError so auto-detection can try other parsers.
    """
    text = path.read_text(encoding="utf-8", errors="replace")
    if "<nmaprun" not in text:
        raise ValueError("not an Nmap XML file")

    _reject_unsafe_xml(text)

    try:
        root = ET.fromstring(text)  # nosec B314  # noqa: S314
    except ET.ParseError:
        # Malformed Nmap XML: return no findings (graceful warning).
        import logging

        logging.getLogger(__name__).warning("nmap: malformed XML in %s", path.name)
        return []

    if root.tag != "nmaprun":
        raise ValueError("not an Nmap XML file")

    now = _now_utc()
    findings: list[Finding] = []

    for host in root.findall("host"):
        addr_el = host.find("address")
        addr = addr_el.get("addr", "") if addr_el is not None else ""
        if not addr:
            continue
        hostname = ""
        hostnames = host.find("hostnames")
        if hostnames is not None:
            hn = hostnames.find("hostname")
            if hn is not None:
                hostname = hn.get("name", "")

        ports_el = host.find("ports")
        if ports_el is None:
            continue
        for port in ports_el.findall("port"):
            state_el = port.find("state")
            state = state_el.get("state", "") if state_el is not None else ""
            if state != "open":
                continue
            portid = port.get("portid", "")
            proto = port.get("protocol", "tcp")
            service_el = port.find("service")
            service_name = service_el.get("name", "") if service_el is not None else "unknown"
            product = service_el.get("product", "") if service_el is not None else ""
            version = service_el.get("version", "") if service_el is not None else ""
            extra = service_el.get("extrainfo", "") if service_el is not None else ""

            version_str = " ".join(p for p in [product, version, extra] if p).strip()
            target = f"{addr}:{portid}"
            title_parts = [f"Open {proto.upper()} port {portid}", service_name]
            if version_str:
                title_parts.append(f"({version_str})")
            title = " ".join(title_parts)

            # Collect script output as evidence (redacted).
            evidence_bits: list[str] = []
            for script in port.findall("script"):
                out = script.get("output", "")
                if out:
                    evidence_bits.append(f"{script.get('id', 'script')}: {out}")
            evidence = redact("\n".join(evidence_bits)) if evidence_bits else ""

            # Default: info/unscored. A script may indicate a CVE but we do not
            # guess CVSS; keep unscored unless explicitly provided (not common in Nmap).
            severity = Severity.INFO
            severity_source = SeveritySource.UNSCORED
            confidence = 0.3
            status = Status.NEEDS_REVIEW

            tool_finding_id = f"{proto}/{portid}/{service_name}"
            fid = compute_finding_id("nmap", tool_finding_id, target)
            findings.append(
                Finding(
                    id=fid,
                    source_tool="nmap",
                    tool_finding_id=tool_finding_id,
                    target=target,
                    asset=hostname or addr,
                    title=title,
                    category="exposure",
                    severity=severity,
                    severity_source=severity_source,
                    cvss=None,
                    confidence=confidence,
                    evidence_redacted=evidence,
                    plain_meaning=(
                        f"An open network service ({service_name}) was found on {target}. "
                        "Open services increase attack surface and should be reviewed."
                    ),
                    remediation=Remediation(
                        summary=f"Confirm whether {service_name} on port {portid} must be exposed.",
                        steps=[
                            "Verify the service is required.",
                            "Restrict access with firewall rules if not needed publicly.",
                            "Patch or harden the service if it must remain exposed.",
                        ],
                        effort=Effort.LOW,
                    ),
                    first_seen=now,
                    last_seen=now,
                    status=status,
                    tags=["network", "exposure"],
                )
            )

    return findings
