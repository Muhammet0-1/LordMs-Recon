"""Machine-readable and human-readable reports."""

from __future__ import annotations

import html
from collections import Counter
from typing import Any

from .models import RESEARCH_VALUES, Target
from .runs import Run

REPORT_SCHEMA = "lordms-recon/report-v2"
DISCLAIMER = "Research-value ranking from heuristics. Signals are not findings and imply no severity."


def build_report(
    label: str,
    hosts: list[dict[str, Any]],
    targets: list[Target],
    decision: dict[str, Any],
    candidates: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "schema": REPORT_SCHEMA,
        "label": label,
        "disclaimer": DISCLAIMER,
        "activity": decision,
        "host_counts": dict(Counter(item["status"] for item in hosts)),
        "hosts": hosts,
        "target_count": len(targets),
        "targets": [target.to_dict() for target in targets],
        "candidates": candidates or [],
    }


def write_reports(run: Run, report: dict[str, Any]) -> dict[str, str]:
    paths = {
        "json": run.write_json("report.json", report),
        "html": run.write_text("report.html", render_html(report)),
        "review_queue": run.write_text("review-queue.md", render_review_queue(report)),
    }
    return {key: str(value.relative_to(run.folder)) for key, value in paths.items()}


def _signals(target: dict[str, Any]) -> list[str]:
    return [f"{s['detail']} [{s['evidence']}]" for s in target.get("signals", [])]


def render_review_queue(report: dict[str, Any]) -> str:
    lines = [
        f"# Review queue — {report['label']}",
        "",
        f"> {DISCLAIMER}",
        "",
        f"Activity: {report['activity']['state']} / {report['activity']['decision']}",
        "",
    ]
    for value in RESEARCH_VALUES:
        group = [t for t in report["targets"] if t.get("research_value") == value]
        lines.append(f"## {value} research value ({len(group)})")
        lines.append("")
        if not group:
            lines.append("_None._")
        for target in group:
            lines.append(f"- [ ] `{target['url']}` — HTTP {target['status_code']}, score {target['score']}")
            for signal in _signals(target):
                lines.append(f"  - {signal}")
        lines.append("")
    if report.get("candidates"):
        lines += ["## Scanner candidates (not validated)", ""]
        for item in report["candidates"]:
            lines.append(f"- [ ] `{item['matched_at']}` — {item['template_id']} ({item['status']})")
        lines.append("")
    excluded = [h for h in report["hosts"] if h["status"] != "IN_SCOPE"]
    if excluded:
        lines += ["## Not probed (scope)", ""]
        for item in excluded:
            lines.append(f"- `{item['host']}` — {item['status']}: {item['reason']}")
        lines.append("")
    return "\n".join(lines)


CSS = """
:root{color-scheme:dark;--bg:#07111f;--panel:#0e1b2d;--line:#263850;--text:#e7edf6;--muted:#9fb0c7}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 system-ui,sans-serif}
main{width:min(1500px,96vw);margin:32px auto}h1{margin:0 0 4px}h2{margin:28px 0 10px;font-size:18px}
.muted{color:var(--muted)}.panel{border:1px solid var(--line);border-radius:12px;background:var(--panel);padding:16px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px}
.kpi b{display:block;font-size:26px}.wrap{overflow:auto;border:1px solid var(--line);border-radius:12px;background:var(--panel)}
table{width:100%;border-collapse:collapse}th,td{padding:10px 12px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
th{position:sticky;top:0;background:#13243a}a{color:#7cc4ff}code{font-size:12px}
.badge{padding:2px 8px;border-radius:999px;font-weight:700;font-size:12px;white-space:nowrap}
.high{background:#542f12;color:#ffb17a}.medium{background:#4a3b0c;color:#ffe28a}.low{background:#153b2a;color:#8ef0b3}
.state{background:#1d2c4a;color:#9fc6ff}ul{margin:0;padding-left:18px}
"""


def render_html(report: dict[str, Any]) -> str:
    e = html.escape
    activity = report["activity"]
    counts = report.get("host_counts", {})
    kpis = "".join(
        f'<div class="panel kpi"><span class="muted">{e(name)}</span><b>{value}</b></div>'
        for name, value in [
            ("HTTP targets", report["target_count"]),
            ("In scope", counts.get("IN_SCOPE", 0)),
            ("Out of scope", counts.get("OUT_OF_SCOPE", 0)),
            ("URL entry only", counts.get("URL_SCOPE_ONLY", 0)),
            ("Unknown / third party", counts.get("THIRD_PARTY_OR_UNKNOWN", 0)),
            ("Scanner candidates", len(report.get("candidates", []))),
        ]
    )
    reasons = "".join(f"<li>{e(item)}</li>" for item in activity.get("reasons", []))
    restrictions = "".join(f"<li>{e(item)}</li>" for item in activity.get("restrictions", []))

    rows = []
    for t in report["targets"]:
        value = t.get("research_value") if t.get("research_value") in RESEARCH_VALUES else "LOW"
        signals = "".join(f"<li>{e(item)}</li>" for item in _signals(t)) or "<li>none</li>"
        rows.append(
            "<tr>"
            f'<td><a href="{e(t["url"], quote=True)}" rel="noreferrer noopener">{e(t["url"])}</a></td>'
            f"<td>{int(t['status_code'])}</td><td>{e(t['title'])}</td><td>{e(t['webserver']) or '—'}</td>"
            f"<td>{e(', '.join(t['technologies'])) or '—'}</td><td>{int(t['score'])}</td>"
            f'<td><span class="badge {value.lower()}">{value}</span></td><td><ul>{signals}</ul></td>'
            "</tr>"
        )
    empty = '<tr><td colspan="8" class="muted">No HTTP targets in this run.</td></tr>'

    host_rows = "".join(
        f"<tr><td><code>{e(h['host'])}</code></td><td>{e(h['status'])}</td>"
        f"<td>{e(h.get('matched') or '—')}</td><td>{e(h['reason'])}</td></tr>"
        for h in report["hosts"]
    )
    candidate_rows = "".join(
        f"<tr><td>{e(c['matched_at'])}</td><td><code>{e(c['template_id'])}</code></td>"
        f"<td>{e(c['name'])}</td><td>{e(c['status'])}</td></tr>"
        for c in report.get("candidates", [])
    )
    candidates = (
        "<h2>Scanner candidates</h2><p class='muted'>Template matches only. Reproduce independently before any claim.</p>"
        f"<div class='wrap'><table><thead><tr><th>Matched at</th><th>Template</th><th>Name</th><th>Status</th></tr></thead>"
        f"<tbody>{candidate_rows}</tbody></table></div>"
        if candidate_rows else ""
    )

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>LordMs Recon — {e(report['label'])}</title><style>{CSS}</style></head>
<body><main>
<h1>LordMs Recon</h1>
<p class="muted">{e(report['label'])} · {e(DISCLAIMER)}</p>
<div class="panel"><span class="badge state">{e(activity['state'])}</span> <b>{e(activity['decision'])}</b>
<ul>{reasons}{restrictions}</ul></div>
<h2>Summary</h2><div class="grid">{kpis}</div>
<h2>Targets by research value</h2>
<div class="wrap"><table><thead><tr><th>URL</th><th>Status</th><th>Title</th><th>Server</th><th>Technology</th>
<th>Score</th><th>Research value</th><th>Signals</th></tr></thead><tbody>{''.join(rows) or empty}</tbody></table></div>
{candidates}
<h2>Host scope decisions</h2>
<div class="wrap"><table><thead><tr><th>Host</th><th>Status</th><th>Matched entry</th><th>Reason</th></tr></thead>
<tbody>{host_rows}</tbody></table></div>
</main></body></html>
"""
