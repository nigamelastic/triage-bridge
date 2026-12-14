"""Markdown report renderer."""

from __future__ import annotations

from typing import Any

from triage_bridge.history import DiffResult
from triage_bridge.models import Finding

NOTICE = "Triage aid, not a risk model. Verify findings before taking action."


def render_markdown(
    ranked: list[tuple[Finding, dict[str, Any]]],
    *,
    diff: DiffResult | None = None,
) -> str:
    lines: list[str] = []
    lines.append("# triage-bridge report")
    lines.append("")
    lines.append(f"> {NOTICE}")
    lines.append("")

    total = len(ranked)
    by_sev: dict[str, int] = {}
    for f, _ in ranked:
        by_sev[f.severity.value] = by_sev.get(f.severity.value, 0) + 1
    lines.append("## Summary")
    lines.append("")
    lines.append(f"- Total findings: **{total}**")
    for sev in ["critical", "high", "medium", "low", "info"]:
        if by_sev.get(sev):
            lines.append(f"- {sev.title()}: {by_sev[sev]}")
    if diff is not None:
        lines.append(
            f"- New: {len(diff.new)} | Fixed: {len(diff.fixed)} | Unchanged: {len(diff.unchanged)}"
        )
    lines.append("")

    lines.append("## Top priorities")
    lines.append("")
    lines.append("| # | Severity | Score | Target | Finding | What to do |")
    lines.append("|---:|---|---:|---|---|---|")
    for i, (f, ex) in enumerate(ranked[:10], start=1):
        title = f.title.replace("|", "\\|")
        target = f.target.replace("|", "\\|")
        action = f.remediation.summary.replace("|", "\\|")
        lines.append(
            f"| {i} | {f.severity.value} | {ex['score']} | {target} | {title} | {action} |"
        )
    if not ranked:
        lines.append("| - | - | - | - | No findings | - |")
    lines.append("")

    if ranked:
        lines.append("## Score breakdown (top 10)")
        lines.append("")
        for f, ex in ranked[:10]:
            m = ex["multipliers"]
            lines.append(
                f"- `{f.id[:12]}` {f.title}: score={ex['score']} "
                f"(sev {m['severity']}*{ex['severity_weight']} + "
                f"exp {m['exposure']}*{ex['exposure_weight']} + "
                f"exploit {m['exploitability']}*{ex['exploitability_weight']} + "
                f"conf {m['confidence']}*{ex['confidence']} - "
                f"effort {m['effort']}*{ex['effort_weight']})"
            )
        lines.append("")

    lines.append("## Findings")
    lines.append("")
    for f, _ex in ranked:
        lines.append(f"### {f.title}")
        lines.append("")
        lines.append(
            f"- Severity: **{f.severity.value}** "
            f"({f.severity_source.value}, confidence {f.confidence:.2f})"
        )
        lines.append(f"- Target: `{f.target}`")
        if f.asset:
            lines.append(f"- Asset: `{f.asset}`")
        lines.append(f"- Status: {f.status.value}")
        lines.append(f"- What this means: {f.plain_meaning}")
        lines.append(f"- What to do: {f.remediation.summary}")
        if f.remediation.steps:
            lines.append("- Steps:")
            for step in f.remediation.steps[:5]:
                lines.append(f"  - {step}")
        if f.remediation.references:
            lines.append(f"- References: {', '.join(f.remediation.references[:3])}")
        lines.append("")

    if diff is not None:
        lines.append("## Changes since last run")
        lines.append("")
        lines.append(f"- New: {len(diff.new)}")
        lines.append(f"- Fixed: {len(diff.fixed)}")
        lines.append(f"- Unchanged: {len(diff.unchanged)}")
        if diff.new:
            lines.append("")
            lines.append("### New")
            for f in diff.new[:50]:
                lines.append(f"- {f.severity.value}: {f.title} ({f.target})")
        if diff.fixed:
            lines.append("")
            lines.append("### Fixed")
            for f in diff.fixed[:50]:
                lines.append(f"- {f.title} ({f.target})")
        lines.append("")

    lines.append("---")
    lines.append(NOTICE)
    lines.append("")
    return "\n".join(lines)
