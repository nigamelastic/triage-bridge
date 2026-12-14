"""Severity normalization and plain-language enrichment (SPEC §6)."""

from __future__ import annotations

import tomllib
from importlib import resources
from typing import Any

from triage_bridge.models import Finding, Severity, SeveritySource, Status

_DEFAULT_CONFIG: dict[str, Any] | None = None


def _load_default_config() -> dict[str, Any]:
    global _DEFAULT_CONFIG
    if _DEFAULT_CONFIG is None:
        text = resources.files("triage_bridge").joinpath("config.toml").read_text(encoding="utf-8")
        _DEFAULT_CONFIG = tomllib.loads(text)
    return _DEFAULT_CONFIG


def _mapping(config: dict[str, Any]) -> dict[str, str]:
    normalize = config.get("normalize", {})
    mapping = normalize.get("mapping", {})
    if not isinstance(mapping, dict):
        return {}
    return {str(k).lower(): str(v).lower() for k, v in mapping.items()}


def normalize_severity_label(
    label: str | None, *, config: dict[str, Any] | None = None
) -> tuple[Severity, SeveritySource, float, Status]:
    """Map a tool-provided severity label to (severity, source, confidence, status)."""
    cfg = config or _load_default_config()
    conf = cfg.get("normalize", {})
    conf_mapped = float(conf.get("confidence_mapped", 0.7))
    conf_unscored = float(conf.get("confidence_unscored", 0.3))

    if not label:
        return Severity.INFO, SeveritySource.UNSCORED, conf_unscored, Status.NEEDS_REVIEW

    key = label.strip().lower()
    mapping = _mapping(cfg)
    mapped = mapping.get(key)

    if key == "unknown" or mapped is None:
        return Severity.INFO, SeveritySource.UNSCORED, conf_unscored, Status.NEEDS_REVIEW

    sev = Severity(mapped)
    # Never upgrade info; "info"/"informational" map to info by table.
    if mapped == "info":
        # info is a mapped label (not unknown); keep moderate confidence.
        src = SeveritySource.MAPPED
        return sev, src, conf_mapped, Status.NEW

    return sev, SeveritySource.MAPPED, conf_mapped, Status.NEW


def apply_normalization(finding: Finding, *, config: dict[str, Any] | None = None) -> Finding:
    """Enforce SPEC §6 rules on a finding.

    - CVSS-backed findings keep their severity/source/confidence.
    - Mapped/tool-label findings are normalized via mapping table.
    - Unscored findings become info + needs_review.
    - Never upgrades info to a higher severity.
    - Ensures plain_meaning is non-empty.
    """
    cfg = config or _load_default_config()
    conf = cfg.get("normalize", {})
    conf_cvss = float(conf.get("confidence_cvss", 0.95))
    conf_unscored = float(conf.get("confidence_unscored", 0.3))

    severity = finding.severity
    severity_source = finding.severity_source
    confidence = finding.confidence
    status = finding.status

    if severity_source == SeveritySource.CVSS:
        confidence = max(confidence, conf_cvss)
        # keep severity as provided (derived from CVSS by parser/normalizer)
        if status == Status.NEEDS_REVIEW:
            status = Status.NEW
    elif severity_source in (SeveritySource.MAPPED, SeveritySource.TOOL_LABEL):
        # Re-normalize through mapping to enforce "never upgrade info".
        mapped_sev, _mapped_source, mapped_conf, mapped_status = normalize_severity_label(
            severity.value, config=cfg
        )
        # If it was already a valid mapped severity, keep it but enforce bounds.
        if severity == Severity.INFO:
            mapped_sev = Severity.INFO
        severity = mapped_sev
        severity_source = SeveritySource.MAPPED
        confidence = mapped_conf
        if status != Status.FIXED:
            status = mapped_status
    elif severity_source == SeveritySource.UNSCORED:
        severity = Severity.INFO
        confidence = conf_unscored
        if status != Status.FIXED:
            status = Status.NEEDS_REVIEW
    else:
        # Defensive fallback
        severity = Severity.INFO
        severity_source = SeveritySource.UNSCORED
        confidence = conf_unscored
        status = Status.NEEDS_REVIEW

    # Never upgrade info.
    if finding.severity == Severity.INFO and severity_source != SeveritySource.CVSS:
        severity = Severity.INFO

    plain_meaning = finding.plain_meaning.strip() or _default_plain_meaning(finding)

    return finding.model_copy(
        update={
            "severity": severity,
            "severity_source": severity_source,
            "confidence": confidence,
            "status": status,
            "plain_meaning": plain_meaning,
        }
    )


def _default_plain_meaning(finding: Finding) -> str:
    target = finding.target or "the affected target"
    title = finding.title or "A security issue"
    return f"{title} was reported for {target}. Review it and confirm whether action is needed."
