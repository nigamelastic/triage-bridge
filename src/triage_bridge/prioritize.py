"""Prioritization engine (SPEC §7)."""

from __future__ import annotations

import tomllib
from importlib import resources
from pathlib import Path
from typing import Any

from triage_bridge.models import Effort, Exploitability, Finding, Severity

DEFAULT_CONFIG_PATH = None


def load_config(path: Path | None = None) -> dict[str, Any]:
    if path is None:
        text = resources.files("triage_bridge").joinpath("config.toml").read_text(encoding="utf-8")
        return tomllib.loads(text)
    return tomllib.loads(path.read_text(encoding="utf-8"))


def _weights(config: dict[str, Any]) -> dict[str, Any]:
    p = config.get("prioritize", {})
    w = p.get("weights", {})
    return w if isinstance(w, dict) else {}


def _severity_weight(severity: Severity, w: dict[str, Any]) -> int:
    defaults = {
        Severity.CRITICAL: 4,
        Severity.HIGH: 3,
        Severity.MEDIUM: 2,
        Severity.LOW: 1,
        Severity.INFO: 0,
    }
    key = f"severity_{severity.value}"
    val = w.get(key, defaults[severity])
    return int(val)


def _exposure_weight(tags: list[str], w: dict[str, Any]) -> int:
    lowered = {t.lower() for t in tags}
    if "internet-facing" in lowered or "internet" in lowered or "public" in lowered:
        return int(w.get("exposure_internet", 2))
    if "internal" in lowered:
        return int(w.get("exposure_internal", 1))
    return int(w.get("exposure_unknown", 0))


def _exploitability_weight(exploit: Exploitability, w: dict[str, Any]) -> int:
    defaults = {
        Exploitability.PUBLIC_EXPLOIT: 2,
        Exploitability.KNOWN: 1,
        Exploitability.UNKNOWN: 0,
        Exploitability.NONE: 0,
    }
    key = f"exploit_{exploit.value.replace('public_exploit', 'public')}"
    val = w.get(key, defaults[exploit])
    return int(val)


def _effort_weight(effort: Effort, w: dict[str, Any]) -> int:
    defaults = {Effort.LOW: 0, Effort.MEDIUM: 1, Effort.HIGH: 2}
    key = f"effort_{effort.value}"
    val = w.get(key, defaults[effort])
    return int(val)


def explain(finding: Finding, *, config: dict[str, Any] | None = None) -> dict[str, Any]:
    """Return score components and final score for a finding."""
    cfg = config or load_config()
    w = _weights(cfg)

    sev_w = _severity_weight(finding.severity, w)
    exp_w = _exposure_weight(finding.tags, w)
    ex_w = _exploitability_weight(finding.exploitability, w)
    conf = float(finding.confidence)
    eff_w = _effort_weight(finding.remediation.effort, w)

    sev_mult = int(w.get("severity_multiplier", 4))
    exp_mult = int(w.get("exposure_multiplier", 3))
    ex_mult = int(w.get("exploitability_multiplier", 2))
    conf_mult = int(w.get("confidence_multiplier", 2))
    eff_mult = int(w.get("effort_multiplier", 1))

    score = (
        sev_mult * sev_w + exp_mult * exp_w + ex_mult * ex_w + conf_mult * conf - eff_mult * eff_w
    )
    return {
        "id": finding.id,
        "severity_weight": sev_w,
        "exposure_weight": exp_w,
        "exploitability_weight": ex_w,
        "confidence": conf,
        "effort_weight": eff_w,
        "multipliers": {
            "severity": sev_mult,
            "exposure": exp_mult,
            "exploitability": ex_mult,
            "confidence": conf_mult,
            "effort": eff_mult,
        },
        "score": round(score, 4),
    }


def rank_findings(
    findings: list[Finding], *, config: dict[str, Any] | None = None
) -> list[tuple[Finding, dict[str, Any]]]:
    """Return findings sorted by priority (desc) then id (asc) with explanations."""
    cfg = config or load_config()
    explained = [(f, explain(f, config=cfg)) for f in findings]
    explained.sort(key=lambda item: (-float(item[1]["score"]), item[0].id))
    return explained
