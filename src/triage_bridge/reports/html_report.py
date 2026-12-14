"""Self-contained HTML report renderer (no external assets, no JS network calls)."""

from __future__ import annotations

import html
from typing import Any

from triage_bridge.history import DiffResult
from triage_bridge.models import Finding

NOTICE = "Triage aid, not a risk model. Verify findings before taking action."


def _e(value: object) -> str:
    return html.escape(str(value), quote=True)


def render_html(
    ranked: list[tuple[Finding, dict[str, Any]]],
    *,
    diff: DiffResult | None = None,
) -> str:
    rows = []
    for f, ex in ranked:
        rows.append(
            "<tr>"
            f"<td>{_e(f.severity.value)}</td>"
            f"<td>{_e(ex['score'])}</td>"
            f"<td><code>{_e(f.target)}</code></td>"
            f"<td>{_e(f.title)}</td>"
            f"<td>{_e(f.plain_meaning)}</td>"
            f"<td>{_e(f.remediation.summary)}</td>"
            "</tr>"
        )
    rows_html = "\n".join(rows) or '<tr><td colspan="6">No findings</td></tr>'

    diff_html = ""
    if diff is not None:
        diff_html = (
            "<section>"
            "<h2>Changes since last run</h2>"
            f"<p>New: {_e(len(diff.new))} | Fixed: {_e(len(diff.fixed))} | "
            f"Unchanged: {_e(len(diff.unchanged))}</p>"
            "</section>"
        )

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>triage-bridge report</title>
  <style>
    body {{
      font-family: system-ui, -apple-system, sans-serif;
      margin: 2rem; line-height: 1.4; color: #111;
    }}
    .notice {{
      padding: .75rem 1rem; background: #fff8e1;
      border: 1px solid #f0d77a; border-radius: 6px;
    }}
    table {{ border-collapse: collapse; width: 100%; margin-top: 1rem; }}
    th, td {{ border: 1px solid #ddd; padding: .5rem; vertical-align: top; text-align: left; }}
    th {{ background: #f6f6f6; }}
    code {{ white-space: pre-wrap; }}
  </style>
</head>
<body>
  <h1>triage-bridge report</h1>
  <p class="notice">{_e(NOTICE)}</p>
  <p>Total findings: <strong>{_e(len(ranked))}</strong></p>
  {diff_html}
  <section>
    <h2>Findings</h2>
    <table>
      <thead>
        <tr>
          <th>Severity</th><th>Score</th><th>Target</th>
          <th>Finding</th><th>What this means</th><th>What to do</th>
        </tr>
      </thead>
      <tbody>
        {rows_html}
      </tbody>
    </table>
  </section>
</body>
</html>
"""
