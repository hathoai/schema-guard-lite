"""
SchemaGuard Pro — Interactive Dark-Mode HTML5 Executive Audit Report Renderer.

Generates a print-ready / PDF-printable single-file HTML5 dashboard showing:
  - Overall Data Health Score (0-100) & Grade badge
  - PII Exposure Breakdown (Emails, Phones, Luhn Cards, SSN, IBAN, Tokens)
  - Column-by-Column Schema & Type Purity Telemetry
  - Optional Schema Drift Diff Panel (Breaking / Warning / Clean)
  - Cleaning & Deduplication Summary + Sample Preview Table
"""

from __future__ import annotations

import html
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence


def _esc(val: Any) -> str:
    return html.escape(str(val if val is not None else ""))


def render_audit_html(
    profile: Dict[str, Any],
    clean_summary: Optional[Dict[str, Any]] = None,
    drift_report: Optional[Dict[str, Any]] = None,
    preview_headers: Optional[Sequence[str]] = None,
    preview_rows: Optional[Sequence[Dict[str, Any]]] = None,
) -> str:
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    score = float(profile.get("health_score", 0.0))
    grade = _esc(profile.get("health_grade", "C"))
    score_color = "#10b981" if score >= 85 else "#f59e0b" if score >= 65 else "#ef4444"

    # Column telemetry rows
    col_rows_html = []
    for c in profile.get("columns", []):
        pii_badges = "".join(
            f'<span class="badge badge-danger">{_esc(k)}: {v}</span> '
            for k, v in (c.get("pii_findings") or {}).items()
        ) or '<span class="badge badge-ok">Clean</span>'
        stats = c.get("numeric_stats") or {}
        stat_str = (
            f"min={stats['min']} | med={stats['median']} | max={stats['max']}"
            if stats
            else f"{c.get('unique_count', 0)} unique"
        )
        col_rows_html.append(
            f"<tr>"
            f"<td><strong>{_esc(c['column'])}</strong></td>"
            f"<td><span class='pill'>{_esc(c['dominant_type'])}</span></td>"
            f"<td>{c['type_purity_pct']:.1f}%</td>"
            f"<td>{c['null_count']} ({c['null_pct']:.1f}%)</td>"
            f"<td>{pii_badges}</td>"
            f"<td class='mono'>{_esc(stat_str)}</td>"
            f"</tr>"
        )

    # Optional Drift Section
    drift_html = ""
    if drift_report:
        d_status = _esc(drift_report.get("drift_status", "CLEAN"))
        d_color = "#ef4444" if d_status == "BREAKING" else "#f59e0b" if d_status == "WARNING" else "#10b981"
        missing = ", ".join(drift_report.get("missing_columns") or []) or "None"
        added = ", ".join(drift_report.get("added_columns") or []) or "None"
        reg_items = "".join(
            f"<li><code>{_esc(r['column'])}</code>: {_esc(r['baseline_type'])} &rarr; "
            f"<strong>{_esc(r['target_type'])}</strong> ({_esc(r['severity'])})</li>"
            for r in (drift_report.get("type_regressions") or [])
        ) or "<li>No type regressions detected.</li>"
        drift_html = f"""
        <section class="panel">
          <div class="panel-head">
            <h2>Schema Drift Audit</h2>
            <span class="badge" style="background:{d_color}22;color:{d_color};border:1px solid {d_color}55;">{d_status}</span>
          </div>
          <div class="grid-3">
            <div class="mini-stat"><div class="label">Missing Columns</div><div class="val">{_esc(missing)}</div></div>
            <div class="mini-stat"><div class="label">Added Columns</div><div class="val">{_esc(added)}</div></div>
            <div class="mini-stat"><div class="label">Row Count Delta</div><div class="val">{drift_report.get('row_count_delta', 0):+d}</div></div>
          </div>
          <h3 style="margin-top:14px;font-size:14px;color:#cbd5e1;">Type Regressions</h3>
          <ul class="clean-list">{reg_items}</ul>
        </section>
        """

    # Optional Clean Summary + Preview
    clean_html = ""
    if clean_summary:
        clean_html = f"""
        <section class="panel">
          <h2>Cleaning &amp; PII Redaction Summary</h2>
          <div class="grid-4">
            <div class="mini-stat"><div class="label">Input Rows</div><div class="val">{clean_summary['input_rows']}</div></div>
            <div class="mini-stat"><div class="label">Output Rows</div><div class="val">{clean_summary['output_rows']}</div></div>
            <div class="mini-stat"><div class="label">Duplicates Removed</div><div class="val">{clean_summary['duplicates_removed']}</div></div>
            <div class="mini-stat"><div class="label">PII Cells Redacted</div><div class="val">{clean_summary['pii_cells_redacted']} ({_esc(clean_summary['pii_mode'])})</div></div>
          </div>
        </section>
        """

    preview_html = ""
    if preview_headers and preview_rows:
        th = "".join(f"<th>{_esc(h)}</th>" for h in preview_headers)
        trs = []
        for r in list(preview_rows)[:12]:
            tds = "".join(f"<td>{_esc(r.get(h, ''))}</td>" for h in preview_headers)
            trs.append(f"<tr>{tds}</tr>")
        preview_html = f"""
        <section class="panel">
          <h2>Cleaned Data Preview (First {min(12, len(preview_rows))} Rows)</h2>
          <div class="table-wrap">
            <table><thead><tr>{th}</tr></thead><tbody>{"".join(trs)}</tbody></table>
          </div>
        </section>
        """

    pii_pills = "".join(
        f'<span class="badge badge-danger">{_esc(k)}: {v}</span> '
        for k, v in (profile.get("pii_summary") or {}).items()
    ) or '<span class="badge badge-ok">Zero PII Detected</span>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>SchemaGuard Pro — Data Hygiene &amp; PII Audit Report</title>
<style>
  :root {{ --bg:#070d19; --card:#0f172a; --border:#1e293b; --text:#e2e8f0; --muted:#94a3b8; --accent:#38bdf8; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Inter,sans-serif; background:var(--bg); color:var(--text); padding:28px; }}
  .wrap {{ max-width:1160px; margin:0 auto; }}
  .hero {{ display:flex; justify-content:space-between; align-items:center; gap:20px; background:linear-gradient(135deg,#0f172a,#111c36); border:1px solid var(--border); border-radius:16px; padding:24px 28px; margin-bottom:20px; }}
  .hero h1 {{ margin:0 0 6px; font-size:26px; letter-spacing:-0.02em; }}
  .hero p {{ margin:0; color:var(--muted); font-size:13px; }}
  .score-box {{ text-align:center; background:#091122; border:2px solid {score_color}; border-radius:14px; padding:12px 22px; min-width:130px; }}
  .score-num {{ font-size:32px; font-weight:800; color:{score_color}; line-height:1; }}
  .score-sub {{ font-size:12px; color:var(--muted); margin-top:4px; }}
  .grid-4 {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(200px,1fr)); gap:14px; margin-bottom:20px; }}
  .grid-3 {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(240px,1fr)); gap:14px; }}
  .kpi, .mini-stat {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:16px; }}
  .label {{ font-size:11px; text-transform:uppercase; letter-spacing:0.06em; color:var(--muted); }}
  .val {{ font-size:22px; font-weight:700; margin-top:6px; color:#f8fafc; word-break:break-word; }}
  .panel {{ background:var(--card); border:1px solid var(--border); border-radius:14px; padding:20px; margin-bottom:20px; }}
  .panel-head {{ display:flex; justify-content:space-between; align-items:center; margin-bottom:12px; }}
  .panel h2 {{ margin:0 0 14px; font-size:18px; }}
  .table-wrap {{ overflow-x:auto; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th, td {{ text-align:left; padding:10px 12px; border-bottom:1px solid var(--border); }}
  th {{ color:var(--muted); font-weight:600; font-size:11px; text-transform:uppercase; letter-spacing:0.05em; }}
  .pill {{ background:#1e293b; color:#38bdf8; padding:3px 8px; border-radius:999px; font-size:11px; font-weight:600; }}
  .badge {{ display:inline-block; padding:3px 9px; border-radius:999px; font-size:11px; font-weight:700; }}
  .badge-danger {{ background:#ef444422; color:#f87171; border:1px solid #ef444444; }}
  .badge-ok {{ background:#10b98122; color:#34d399; border:1px solid #10b98144; }}
  .mono {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; color:#cbd5e1; }}
  .clean-list {{ margin:8px 0 0; padding-left:18px; color:#cbd5e1; font-size:13px; }}
  .footer {{ text-align:center; color:var(--muted); font-size:12px; margin-top:24px; }}
  @media print {{ body {{ background:#fff; color:#111; }} .panel,.kpi,.mini-stat,.hero {{ background:#fff; border-color:#cbd5e1; }} }}
</style>
</head>
<body>
<div class="wrap">
  <div class="hero">
    <div>
      <h1>SchemaGuard Pro — Executive Data Hygiene Report</h1>
      <p>File: <strong>{_esc(profile['filename'])}</strong> &bull; Format: {_esc(profile['format'].upper())} ({_esc(profile['encoding'])}) &bull; Generated: {now_str}</p>
      <div style="margin-top:10px;">{pii_pills}</div>
    </div>
    <div class="score-box">
      <div class="score-num">{score:.1f}</div>
      <div class="score-sub">Health Grade {grade}</div>
    </div>
  </div>

  <div class="grid-4">
    <div class="kpi"><div class="label">Rows &times; Columns</div><div class="val">{profile['row_count']} &times; {profile['column_count']}</div></div>
    <div class="kpi"><div class="label">Exact Duplicates</div><div class="val">{profile['exact_duplicate_rows']}</div></div>
    <div class="kpi"><div class="label">Total PII Cells</div><div class="val">{profile['total_pii_cells']}</div></div>
    <div class="kpi"><div class="label">Null / Ragged Repaired</div><div class="val">{profile['total_null_cells']} / {profile['ragged_rows_repaired']}</div></div>
  </div>

  {clean_html}
  {drift_html}

  <section class="panel">
    <h2>Column-Level Schema &amp; Quality Telemetry</h2>
    <div class="table-wrap">
      <table>
        <thead>
          <tr><th>Column</th><th>Inferred Type</th><th>Purity</th><th>Nulls</th><th>PII Findings</th><th>Stats / Cardinality</th></tr>
        </thead>
        <tbody>{"".join(col_rows_html)}</tbody>
      </table>
    </div>
  </section>

  {preview_html}

  <div class="footer">Generated 100% locally by SchemaGuard Pro v1.0 &bull; Zero Cloud Upload &bull; Print to PDF via Ctrl/Cmd+P</div>
</div>
</body>
</html>"""
