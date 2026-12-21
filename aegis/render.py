"""Render a report as a self-contained HTML page or as a plain-text table.

The HTML has inline CSS and no scripts or external requests, so it can be
attached to a ticket or opened offline.
"""

from __future__ import annotations

from html import escape
from typing import Any

_CSS = """
body{font-family:system-ui,sans-serif;margin:24px;color:#1b1f24;background:#fff;line-height:1.45}
h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:28px 0 8px}
.meta{color:#57606a;font-size:13px;margin-bottom:16px}
.score{display:inline-block;padding:6px 12px;border-radius:6px;font-weight:600}
.verdict-fail{background:#ffebe9;color:#82071e}.verdict-pass{background:#dafbe1;color:#116329}
table{border-collapse:collapse;width:100%;font-size:13px}
th,td{border:1px solid #d0d7de;padding:6px 8px;text-align:left;vertical-align:top}
th{background:#f6f8fa}.sev-critical{color:#82071e;font-weight:700}.sev-high{color:#bc4c00;font-weight:600}
code{font-family:ui-monospace,monospace;font-size:12px;word-break:break-all}
"""


def _cell(value: Any) -> str:
    return escape(str(value))


def _findings_table(rows: list[dict[str, Any]], empty: str) -> str:
    if not rows:
        return f"<p>{escape(empty)}</p>"
    body = []
    for row in rows:
        body.append(
            "<tr>"
            f'<td class="sev-{_cell(row["severity"])}">{_cell(row["severity"])}</td>'
            f"<td>{_cell(row['control_id'])}</td>"
            f"<td><code>{_cell(row['resource'])}</code></td>"
            f"<td>{_cell(row['title'])}</td>"
            f"<td><code>{_cell(row.get('actual', ''))}</code></td>"
            f"<td>{_cell(row.get('remediation', ''))}</td>"
            "</tr>"
        )
    head = (
        "<table><thead><tr><th>Severity</th><th>Control</th><th>Resource</th>"
        "<th>Check</th><th>Actual</th><th>Remediation</th></tr></thead><tbody>"
    )
    return head + "".join(body) + "</tbody></table>"


def render_html(report: dict[str, Any], title: str = "Aegis posture report") -> str:
    verdict = str(report.get("verdict", "fail"))
    summary = report.get("summary", {})
    expired = report.get("expired_waivers", [])
    expired_rows = "".join(
        f"<tr><td>{_cell(w['id'])}</td><td>{_cell(w['control'])}</td><td>{_cell(w['owner'])}</td>"
        f"<td>{_cell(w['expires'])}</td></tr>"
        for w in expired
    )
    expired_html = (
        "<p>No expired exceptions.</p>"
        if not expired
        else "<table><thead><tr><th>Id</th><th>Control</th><th>Owner</th><th>Expired on</th></tr></thead>"
        f"<tbody>{expired_rows}</tbody></table>"
    )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{_cell(title)}</title><style>{_CSS}</style></head>
<body>
<h1>{_cell(title)}</h1>
<div class="meta">Source {_cell(report.get("source", ""))} &middot;
generated {_cell(report.get("generated_on", ""))}
&middot; {_cell(report.get("resource_count", 0))} resources &middot;
{_cell(report.get("control_count", 0))} controls</div>
<p><span class="score verdict-{_cell(verdict)}">Verdict {_cell(verdict.upper())} &middot;
risk score {_cell(report.get("risk_score", 0))}/100 ({_cell(report.get("risk_level", ""))})</span></p>
<p>Failed {_cell(summary.get("failed", 0))} (critical {_cell(summary.get("critical", 0))},
high {_cell(summary.get("high", 0))}, medium {_cell(summary.get("medium", 0))},
low {_cell(summary.get("low", 0))})
&middot; passed {_cell(summary.get("passed", 0))} &middot; excepted {_cell(summary.get("excepted", 0))}</p>
<h2>Findings</h2>
{_findings_table(report.get("findings", []), "No failing controls.")}
<h2>Excepted</h2>
{_findings_table(report.get("excepted", []), "No excepted findings.")}
<h2>Expired exceptions</h2>
{expired_html}
</body></html>
"""


def render_table(report: dict[str, Any]) -> str:
    """Plain-text table for the terminal."""
    lines = [
        f"Aegis scan: {report.get('source', '')}",
        f"resources={report.get('resource_count', 0)} controls={report.get('control_count', 0)}",
        "",
        f"{'SEVERITY':<9} {'CONTROL':<8} {'RESOURCE':<60} {'CHECK'}",
        "-" * 110,
    ]
    for row in report.get("findings", []):
        resource = row["resource"]
        if len(resource) > 60:
            resource = resource[:57] + "..."
        lines.append(f"{row['severity']:<9} {row['control_id']:<8} {resource:<60} {row['title']}")
    if not report.get("findings"):
        lines.append("no failing controls")
    summary = report.get("summary", {})
    lines += [
        "",
        f"failed={summary.get('failed', 0)} passed={summary.get('passed', 0)} "
        f"excepted={summary.get('excepted', 0)} risk_score={report.get('risk_score', 0)}/100",
        f"verdict={report.get('verdict', '')} exit_code={report.get('exit_code', 0)}",
    ]
    for waiver in report.get("expired_waivers", []):
        lines.append(f"EXPIRED EXCEPTION {waiver['id']} ({waiver['control']}) expired {waiver['expires']}")
    return "\n".join(lines) + "\n"
