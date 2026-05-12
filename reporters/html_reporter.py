from __future__ import annotations
import os
import html
from checks.base import CheckResult

STATUS_COLOR = {
    "PASS": "#22c55e",
    "FAIL": "#ef4444",
    "ERROR": "#f97316",
    "NOT_APPLICABLE": "#94a3b8",
}
SEVERITY_COLOR = {
    "CRITICAL": "#7c3aed",
    "HIGH": "#dc2626",
    "MEDIUM": "#d97706",
    "LOW": "#2563eb",
}


def write(results: list[CheckResult], output_dir: str, metadata: dict) -> str:
    path = os.path.join(output_dir, "report.html")
    with open(path, "w", encoding="utf-8") as f:
        f.write(_render(results, metadata))
    return path


def _count(results: list[CheckResult]) -> dict:
    counts: dict[str, int] = {"PASS": 0, "FAIL": 0, "ERROR": 0, "NOT_APPLICABLE": 0}
    for r in results:
        counts[r.status] = counts.get(r.status, 0) + 1
    return counts


def _sev_counts(results: list[CheckResult]) -> dict:
    counts: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for r in results:
        if r.status == "FAIL":
            counts[r.severity] = counts.get(r.severity, 0) + 1
    return counts


def _e(s: str) -> str:
    return html.escape(str(s))


def _badge(text: str, color: str) -> str:
    return (
        f'<span style="background:{color};color:#fff;padding:2px 8px;'
        f'border-radius:9999px;font-size:0.75rem;font-weight:600">{_e(text)}</span>'
    )


def _render(results: list[CheckResult], metadata: dict) -> str:
    counts = _count(results)
    sev = _sev_counts(results)
    total = len(results)
    pass_pct = round(counts["PASS"] / total * 100) if total else 0

    rows_html = ""
    for r in sorted(results, key=lambda x: (x.status != "FAIL", x.control_id)):
        resources_html = ""
        if r.affected_resources:
            items = "".join(f"<li><code>{_e(res)}</code></li>" for res in r.affected_resources)
            resources_html = f"<ul style='margin:4px 0 0 0;padding-left:18px'>{items}</ul>"

        remediation_html = ""
        if r.remediation:
            remediation_html = (
                f'<div style="margin-top:8px"><strong>Remediation:</strong>'
                f'<pre style="background:#1e293b;color:#e2e8f0;padding:10px;border-radius:6px;'
                f'white-space:pre-wrap;font-size:0.8rem;margin:4px 0 0 0">{_e(r.remediation)}</pre></div>'
            )

        detail_id = f"detail-{_e(r.control_id)}-{_e(r.region)}".replace(" ", "-")
        status_col = STATUS_COLOR.get(r.status, "#94a3b8")
        sev_col = SEVERITY_COLOR.get(r.severity, "#64748b")

        rows_html += f"""
        <tr onclick="toggle('{detail_id}')" style="cursor:pointer;border-bottom:1px solid #e2e8f0">
          <td style="padding:10px 8px;font-weight:600;color:#1e40af">{_e(r.control_id)}</td>
          <td style="padding:10px 8px">{_e(r.title)}</td>
          <td style="padding:10px 8px;text-align:center">{_badge(r.severity, sev_col)}</td>
          <td style="padding:10px 8px;text-align:center">{_badge(r.status, status_col)}</td>
          <td style="padding:10px 8px;font-family:monospace;font-size:0.85rem">{_e(r.region)}</td>
          <td style="padding:10px 8px;text-align:center;color:#94a3b8">{len(r.affected_resources)}</td>
        </tr>
        <tr id="{detail_id}" style="display:none;background:#f8fafc">
          <td colspan="6" style="padding:12px 16px">
            <div><strong>Details:</strong> {_e(r.details)}</div>
            {resources_html}
            {remediation_html}
          </td>
        </tr>
        """

    donut_data = f"[{counts['PASS']},{counts['FAIL']},{counts['ERROR']},{counts['NOT_APPLICABLE']}]"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CIS AWS Benchmark Report</title>
<style>
  *{{box-sizing:border-box;margin:0;padding:0}}
  body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:#f1f5f9;color:#1e293b}}
  .header{{background:linear-gradient(135deg,#1e3a5f,#1e40af);color:#fff;padding:24px 32px}}
  .header h1{{font-size:1.6rem;font-weight:700}}
  .header p{{opacity:.8;font-size:.9rem;margin-top:4px}}
  .main{{max-width:1400px;margin:0 auto;padding:24px 16px}}
  .cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:16px;margin-bottom:24px}}
  .card{{background:#fff;border-radius:10px;padding:16px;box-shadow:0 1px 3px rgba(0,0,0,.1)}}
  .card .num{{font-size:2rem;font-weight:700}}
  .card .label{{font-size:.8rem;color:#64748b;margin-top:2px}}
  .section{{background:#fff;border-radius:10px;box-shadow:0 1px 3px rgba(0,0,0,.1);margin-bottom:24px;overflow:hidden}}
  .section-header{{padding:16px 20px;border-bottom:1px solid #e2e8f0;font-weight:600;font-size:1rem}}
  table{{width:100%;border-collapse:collapse}}
  th{{background:#f8fafc;padding:10px 8px;text-align:left;font-size:.8rem;color:#64748b;font-weight:600;text-transform:uppercase;letter-spacing:.05em}}
  tr:hover{{background:#fafafa}}
  .filter-bar{{padding:12px 20px;border-bottom:1px solid #e2e8f0;display:flex;gap:12px;flex-wrap:wrap}}
  select,input{{border:1px solid #e2e8f0;border-radius:6px;padding:6px 10px;font-size:.85rem}}
  .sev-grid{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;padding:16px 20px}}
  .sev-card{{border-radius:8px;padding:12px;color:#fff;text-align:center}}
  .sev-card .sn{{font-size:1.5rem;font-weight:700}}
  .sev-card .sl{{font-size:.75rem;opacity:.9}}
  canvas{{display:block;margin:0 auto}}
  .donut-wrap{{display:flex;align-items:center;gap:32px;padding:20px;flex-wrap:wrap}}
  .legend{{display:flex;flex-direction:column;gap:8px}}
  .legend-item{{display:flex;align-items:center;gap:8px;font-size:.85rem}}
  .legend-dot{{width:12px;height:12px;border-radius:50%}}
  pre{{overflow-x:auto}}
  @media(max-width:600px){{.cards{{grid-template-columns:1fr 1fr}}}}
</style>
</head>
<body>
<div class="header">
  <h1>CIS AWS Foundations Benchmark v5.0.0 — Security Report</h1>
  <p>Account: <strong>{_e(metadata.get('account_id','unknown'))}</strong> &nbsp;|&nbsp;
     Scan time: <strong>{_e(metadata.get('timestamp',''))}</strong> &nbsp;|&nbsp;
     Regions: <strong>{_e(', '.join(metadata.get('regions',[])))}</strong></p>
</div>
<div class="main">
  <!-- Summary cards -->
  <div class="cards">
    <div class="card"><div class="num" style="color:#1e40af">{total}</div><div class="label">Total Checks</div></div>
    <div class="card"><div class="num" style="color:#22c55e">{counts['PASS']}</div><div class="label">Passed</div></div>
    <div class="card"><div class="num" style="color:#ef4444">{counts['FAIL']}</div><div class="label">Failed</div></div>
    <div class="card"><div class="num" style="color:#f97316">{counts['ERROR']}</div><div class="label">Errors</div></div>
    <div class="card"><div class="num" style="color:#64748b">{counts['NOT_APPLICABLE']}</div><div class="label">N/A</div></div>
    <div class="card"><div class="num" style="color:{'#22c55e' if pass_pct>=80 else '#d97706' if pass_pct>=60 else '#ef4444'}">{pass_pct}%</div><div class="label">Pass Rate</div></div>
  </div>

  <!-- Donut + severity -->
  <div style="display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-bottom:24px" class="chart-row">
    <div class="section">
      <div class="section-header">Overall Status</div>
      <div class="donut-wrap">
        <canvas id="donut" width="180" height="180"></canvas>
        <div class="legend">
          <div class="legend-item"><div class="legend-dot" style="background:#22c55e"></div>Pass ({counts['PASS']})</div>
          <div class="legend-item"><div class="legend-dot" style="background:#ef4444"></div>Fail ({counts['FAIL']})</div>
          <div class="legend-item"><div class="legend-dot" style="background:#f97316"></div>Error ({counts['ERROR']})</div>
          <div class="legend-item"><div class="legend-dot" style="background:#94a3b8"></div>N/A ({counts['NOT_APPLICABLE']})</div>
        </div>
      </div>
    </div>
    <div class="section">
      <div class="section-header">Failing Checks by Severity</div>
      <div class="sev-grid">
        <div class="sev-card" style="background:#7c3aed"><div class="sn">{sev['CRITICAL']}</div><div class="sl">CRITICAL</div></div>
        <div class="sev-card" style="background:#dc2626"><div class="sn">{sev['HIGH']}</div><div class="sl">HIGH</div></div>
        <div class="sev-card" style="background:#d97706"><div class="sn">{sev['MEDIUM']}</div><div class="sl">MEDIUM</div></div>
        <div class="sev-card" style="background:#2563eb"><div class="sn">{sev['LOW']}</div><div class="sl">LOW</div></div>
      </div>
    </div>
  </div>

  <!-- Findings table -->
  <div class="section">
    <div class="section-header">Findings (click a row to expand details &amp; remediation)</div>
    <div class="filter-bar">
      <select id="statusFilter" onchange="filterTable()">
        <option value="">All Statuses</option>
        <option value="FAIL">FAIL</option>
        <option value="PASS">PASS</option>
        <option value="ERROR">ERROR</option>
        <option value="NOT_APPLICABLE">N/A</option>
      </select>
      <select id="sevFilter" onchange="filterTable()">
        <option value="">All Severities</option>
        <option value="CRITICAL">CRITICAL</option>
        <option value="HIGH">HIGH</option>
        <option value="MEDIUM">MEDIUM</option>
        <option value="LOW">LOW</option>
      </select>
      <input type="text" id="searchFilter" placeholder="Search control ID or title..." oninput="filterTable()" style="flex:1;min-width:200px">
    </div>
    <div style="overflow-x:auto">
    <table id="findingsTable">
      <thead>
        <tr>
          <th>Control</th><th>Title</th><th>Severity</th><th>Status</th><th>Region</th><th>Resources</th>
        </tr>
      </thead>
      <tbody>
        {rows_html}
      </tbody>
    </table>
    </div>
  </div>
</div>

<script>
function toggle(id) {{
  const el = document.getElementById(id);
  if (el) el.style.display = el.style.display === 'none' ? 'table-row' : 'none';
}}

function filterTable() {{
  const status = document.getElementById('statusFilter').value.toLowerCase();
  const sev = document.getElementById('sevFilter').value.toLowerCase();
  const search = document.getElementById('searchFilter').value.toLowerCase();
  const rows = document.querySelectorAll('#findingsTable tbody tr');
  let i = 0;
  while (i < rows.length) {{
    const row = rows[i];
    if (row.id && row.id.startsWith('detail-')) {{ i++; continue; }}
    const cells = row.querySelectorAll('td');
    if (cells.length < 4) {{ i++; continue; }}
    const ctrl = cells[0].textContent.toLowerCase();
    const title = cells[1].textContent.toLowerCase();
    const rowSev = cells[2].textContent.toLowerCase();
    const rowStatus = cells[3].textContent.toLowerCase();
    const visible = (!status || rowStatus.includes(status))
      && (!sev || rowSev.includes(sev))
      && (!search || ctrl.includes(search) || title.includes(search));
    row.style.display = visible ? '' : 'none';
    // hide detail row too
    if (i + 1 < rows.length && rows[i+1].id && rows[i+1].id.startsWith('detail-')) {{
      rows[i+1].style.display = 'none';
    }}
    i++;
  }}
}}

// Donut chart
(function() {{
  const canvas = document.getElementById('donut');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const data = {donut_data};
  const colors = ['#22c55e','#ef4444','#f97316','#94a3b8'];
  const total = data.reduce((a,b)=>a+b,0);
  if (total === 0) return;
  let start = -Math.PI/2;
  const cx = 90, cy = 90, r = 70, inner = 44;
  data.forEach((val, i) => {{
    if (val === 0) return;
    const angle = (val/total)*2*Math.PI;
    ctx.beginPath();
    ctx.moveTo(cx, cy);
    ctx.arc(cx, cy, r, start, start+angle);
    ctx.closePath();
    ctx.fillStyle = colors[i];
    ctx.fill();
    start += angle;
  }});
  // inner circle (donut hole)
  ctx.beginPath();
  ctx.arc(cx, cy, inner, 0, 2*Math.PI);
  ctx.fillStyle = '#fff';
  ctx.fill();
  // center text
  ctx.fillStyle = '#1e293b';
  ctx.font = 'bold 20px sans-serif';
  ctx.textAlign = 'center';
  ctx.textBaseline = 'middle';
  ctx.fillText('{pass_pct}%', cx, cy);
}})();
</script>
</body>
</html>"""
