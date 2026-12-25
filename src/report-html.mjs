// Self-Contained Interactive HTML Incident Postmortem Report (Zero External CDNs)

function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function safeJson(obj) {
  return JSON.stringify(obj).replace(/</g, "\\u003c").replace(/>/g, "\\u003e");
}

function buildTimelineSvg(buckets, incidents) {
  const width = 980;
  const height = 270;
  const pad = { top: 24, right: 64, bottom: 42, left: 56 };
  const plotW = width - pad.left - pad.right;
  const plotH = height - pad.top - pad.bottom;

  if (!buckets || buckets.length === 0) {
    return '<svg viewBox="0 0 980 120" class="chart"><text x="490" y="64" text-anchor="middle" fill="#94a3b8" font-size="14">No timestamped events to plot.</text></svg>';
  }

  const maxErr = Math.max(10, ...buckets.map((b) => b.errorRate || 0));
  const maxP95 = Math.max(100, ...buckets.map((b) => b.p95 || 0));
  const xStep = buckets.length > 1 ? plotW / (buckets.length - 1) : plotW;
  const xAt = (i) => pad.left + (buckets.length > 1 ? i * xStep : plotW / 2);
  const yErr = (v) => pad.top + plotH - ((v || 0) / maxErr) * plotH;
  const yP95 = (v) => pad.top + plotH - ((v || 0) / maxP95) * plotH;

  // Grid lines
  const gridLines = [];
  for (let i = 0; i <= 4; i++) {
    const y = pad.top + (plotH * i) / 4;
    const errLbl = (maxErr * (1 - i / 4)).toFixed(0) + "%";
    const p95Lbl = Math.round(maxP95 * (1 - i / 4)) + "ms";
    gridLines.push(`<line x1="${pad.left}" y1="${y.toFixed(1)}" x2="${width - pad.right}" y2="${y.toFixed(1)}" stroke="#1e293b" stroke-width="1"/>`);
    gridLines.push(`<text x="${pad.left - 8}" y="${(y + 4).toFixed(1)}" text-anchor="end" fill="#f87171" font-size="11">${errLbl}</text>`);
    gridLines.push(`<text x="${width - pad.right + 8}" y="${(y + 4).toFixed(1)}" text-anchor="start" fill="#38bdf8" font-size="11">${p95Lbl}</text>`);
  }

  // Red anomaly window shading
  const anomalyRects = [];
  for (const inc of incidents || []) {
    if (!inc.bucketIndices || inc.bucketIndices.length === 0) continue;
    const i0 = inc.bucketIndices[0];
    const i1 = inc.bucketIndices[inc.bucketIndices.length - 1];
    const x0 = Math.max(pad.left, xAt(i0) - xStep * 0.45);
    const x1 = Math.min(width - pad.right, xAt(i1) + xStep * 0.45);
    const w = Math.max(8, x1 - x0);
    anomalyRects.push(
      `<rect x="${x0.toFixed(1)}" y="${pad.top}" width="${w.toFixed(1)}" height="${plotH}" fill="rgba(239,68,68,0.18)" stroke="rgba(248,113,113,0.55)" stroke-dasharray="4 3"/>` +
      `<text x="${(x0 + w / 2).toFixed(1)}" y="${pad.top + 14}" text-anchor="middle" fill="#fca5a5" font-size="10" font-weight="600">${esc(inc.id)} (z=${inc.maxZScore})</text>`
    );
  }

  // Error rate polyline & area
  const errPts = buckets.map((b, i) => `${xAt(i).toFixed(1)},${yErr(b.errorRate).toFixed(1)}`).join(" ");
  const errArea = `${xAt(0).toFixed(1)},${(pad.top + plotH).toFixed(1)} ${errPts} ${xAt(buckets.length - 1).toFixed(1)},${(pad.top + plotH).toFixed(1)}`;

  // P95 polyline
  const p95Pts = buckets
    .map((b, i) => (b.p95 != null ? `${xAt(i).toFixed(1)},${yP95(b.p95).toFixed(1)}` : null))
    .filter(Boolean)
    .join(" ");

  // X-axis labels (up to 7 evenly spaced)
  const tickCount = Math.min(7, buckets.length);
  const xLabels = [];
  for (let t = 0; t < tickCount; t++) {
    const idx = tickCount === 1 ? 0 : Math.round((t * (buckets.length - 1)) / (tickCount - 1));
    const iso = buckets[idx].startIso || "";
    const shortTime = iso.slice(11, 16) || String(idx);
    xLabels.push(`<text x="${xAt(idx).toFixed(1)}" y="${height - 14}" text-anchor="middle" fill="#94a3b8" font-size="11">${esc(shortTime)} UTC</text>`);
  }

  return `<svg viewBox="0 0 ${width} ${height}" class="chart" role="img" aria-label="Error Rate and P95 Latency Timeline">
    <defs>
      <linearGradient id="errGrad" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="#ef4444" stop-opacity="0.35"/>
        <stop offset="100%" stop-color="#ef4444" stop-opacity="0.02"/>
      </linearGradient>
    </defs>
    ${gridLines.join("\n")}
    ${anomalyRects.join("\n")}
    <polygon points="${errArea}" fill="url(#errGrad)"/>
    <polyline points="${errPts}" fill="none" stroke="#f87171" stroke-width="2.2" stroke-linejoin="round"/>
    ${p95Pts ? `<polyline points="${p95Pts}" fill="none" stroke="#38bdf8" stroke-width="2.2" stroke-linejoin="round"/>` : ""}
    ${xLabels.join("\n")}
    <text x="${pad.left}" y="14" fill="#f87171" font-size="11" font-weight="600">Error Rate (%)</text>
    <text x="${width - pad.right}" y="14" text-anchor="end" fill="#38bdf8" font-size="11" font-weight="600">P95 Latency (ms)</text>
  </svg>`;
}

export function renderHtmlReport(analysis) {
  const { meta, summary, incidents, buckets, errorClusters, endpoints, traces, sampleLogs } = analysis;
  const svgTimeline = buildTimelineSvg(buckets, incidents);

  const incidentCards = incidents.length === 0
    ? '<p class="muted">No statistically significant anomaly windows detected at the current Z-score threshold.</p>'
    : incidents.map((inc) => `
      <div class="incident-card sev-${esc(inc.severity)}">
        <div class="incident-head">
          <span class="badge sev-${esc(inc.severity)}">${esc(inc.id)} &middot; ${esc(inc.severity.toUpperCase())}</span>
          <span class="mono">${esc(inc.startIso)} &rarr; ${esc(inc.endIso)}</span>
          <span class="mono">max Z=${inc.maxZScore}</span>
        </div>
        <div class="incident-metrics">
          <span><strong>Signals:</strong> ${esc(inc.signals.join(", "))}</span>
          <span><strong>Peak Error Rate:</strong> ${inc.peakErrorRate}%</span>
          <span><strong>Peak P95:</strong> ${inc.peakP95 != null ? inc.peakP95 + " ms" : "n/a"}</span>
          <span><strong>Errors in Window:</strong> ${inc.totalErrors} / ${inc.totalEvents}</span>
        </div>
        ${inc.topTemplates.length ? `<div class="incident-tpls"><strong>Top Error Templates:</strong><ul>${inc.topTemplates.map((t) => `<li><code class="tpl">${esc(t.template)}</code> <span class="muted">(${t.count})</span></li>`).join("")}</ul></div>` : ""}
      </div>
    `).join("");

  const clusterRows = errorClusters.length === 0
    ? '<tr><td colspan="5" class="muted">No error templates clustered.</td></tr>'
    : errorClusters.map((c) => `
      <tr class="clickable" data-template="${esc(c.template)}">
        <td class="mono">${esc(c.id)}</td>
        <td class="mono num">${c.count} <span class="muted">(${c.sharePct}%)</span></td>
        <td><code class="tpl">${esc(c.template)}</code><div class="sample-raw muted">Sample (L${c.sampleLineNo}): ${esc(c.sampleRaw.slice(0, 140))}</div></td>
        <td class="mono">${esc((c.firstSeen || "").slice(11, 19))}</td>
        <td class="mono">${esc((c.lastSeen || "").slice(11, 19))}</td>
      </tr>
    `).join("");

  const endpointRows = endpoints.length === 0
    ? '<tr><td colspan="6" class="muted">No HTTP path data found in logs.</td></tr>'
    : endpoints.map((ep) => `
      <tr>
        <td class="mono">${esc(ep.endpoint)}</td>
        <td class="mono num">${ep.count}</td>
        <td class="mono num ${ep.errorRate >= 5 ? "err-text" : ""}">${ep.errorRate}%</td>
        <td class="mono num">${ep.p50 != null ? ep.p50 + "ms" : "-"}</td>
        <td class="mono num">${ep.p95 != null ? ep.p95 + "ms" : "-"}</td>
        <td class="mono num">${ep.p99 != null ? ep.p99 + "ms" : "-"}</td>
      </tr>
    `).join("");

  const traceCards = traces.length === 0
    ? '<p class="muted">No distributed traceId / requestId fields found.</p>'
    : traces.slice(0, 6).map((tr) => `
      <div class="trace-card ${tr.hasError ? "trace-err" : ""}">
        <div class="trace-head">
          <span class="mono"><strong>${esc(tr.traceId)}</strong></span>
          <span class="badge ${tr.hasError ? "sev-critical" : "sev-ok"}">${tr.hasError ? "FAILED" : "OK"}</span>
          <span class="muted">${tr.spanCount} spans &middot; ${tr.totalDurationMs != null ? tr.totalDurationMs + " ms" : "n/a"} &middot; services: ${esc(tr.services.join(", ") || "unknown")}</span>
        </div>
        <div class="trace-spans">
          ${tr.spans.map((s) => `
            <div class="span-row ${s.isError ? "span-fail" : ""}">
              <span class="mono muted">+${s.deltaMs}ms</span>
              <span class="lvl lvl-${esc(s.level)}">${esc(s.level.toUpperCase())}</span>
              <span class="mono svc">${esc(s.service)}</span>
              <span class="span-msg">${esc(s.message)}</span>
            </div>
          `).join("")}
        </div>
      </div>
    `).join("");

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1.0"/>
<title>Incident Forensics Report — ${esc(meta.filePath)}</title>
<style>
  :root { --bg:#0b1120; --card:#111827; --border:#1f2937; --text:#e2e8f0; --muted:#94a3b8; --accent:#38bdf8; --red:#f87171; --amber:#fbbf24; --green:#34d399; }
  * { box-sizing: border-box; }
  body { margin:0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }
  .wrap { max-width: 1120px; margin: 0 auto; padding: 28px 20px 64px; }
  h1 { font-size: 1.65rem; margin: 0 0 6px; }
  h2 { font-size: 1.15rem; margin: 28px 0 12px; border-bottom: 1px solid var(--border); padding-bottom: 6px; }
  .muted { color: var(--muted); font-size: 0.88rem; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.85rem; }
  .num { text-align: right; white-space: nowrap; }
  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(165px, 1fr)); gap: 12px; margin: 18px 0 24px; }
  .kpi { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }
  .kpi .label { font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }
  .kpi .val { font-size: 1.45rem; font-weight: 700; margin-top: 4px; }
  .kpi.danger .val { color: var(--red); }
  .panel { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 16px; margin-bottom: 18px; overflow-x: auto; }
  .chart { width: 100%; height: auto; display: block; }
  .incident-card { background: #171f32; border-left: 4px solid var(--amber); border-radius: 8px; padding: 12px 14px; margin-bottom: 12px; }
  .incident-card.sev-critical { border-left-color: var(--red); }
  .incident-head { display: flex; flex-wrap: wrap; gap: 12px; align-items: center; margin-bottom: 6px; }
  .incident-metrics { display: flex; flex-wrap: wrap; gap: 18px; font-size: 0.88rem; }
  .incident-tpls ul { margin: 6px 0 0; padding-left: 18px; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.74rem; font-weight: 700; }
  .badge.sev-critical { background: rgba(239,68,68,0.2); color: #fca5a5; }
  .badge.sev-high { background: rgba(251,191,36,0.2); color: #fde68a; }
  .badge.sev-medium { background: rgba(56,189,248,0.2); color: #bae6fd; }
  .badge.sev-ok { background: rgba(52,211,153,0.2); color: #a7f3d0; }
  table { width: 100%; border-collapse: collapse; font-size: 0.88rem; }
  th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { color: var(--muted); font-weight: 600; font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; }
  tr.clickable { cursor: pointer; }
  tr.clickable:hover { background: rgba(56,189,248,0.08); }
  code.tpl { color: #93c5fd; word-break: break-word; }
  .sample-raw { font-size: 0.76rem; margin-top: 3px; word-break: break-all; }
  .err-text { color: var(--red); font-weight: 600; }
  .trace-card { background: #131c2e; border: 1px solid var(--border); border-radius: 8px; padding: 12px; margin-bottom: 10px; }
  .trace-card.trace-err { border-color: rgba(248,113,113,0.45); }
  .trace-head { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 8px; }
  .span-row { display: grid; grid-template-columns: 70px 64px 120px 1fr; gap: 8px; padding: 4px 6px; border-radius: 4px; font-size: 0.83rem; }
  .span-row.span-fail { background: rgba(239,68,68,0.16); color: #fecaca; }
  .lvl { font-weight: 700; font-size: 0.74rem; }
  .lvl-error, .lvl-fatal { color: var(--red); }
  .lvl-warn { color: var(--amber); }
  .lvl-info { color: var(--accent); }
  .lvl-debug, .lvl-trace { color: var(--muted); }
  .controls { display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 12px; }
  .controls input, .controls select, .controls button { background: #0f172a; color: var(--text); border: 1px solid #334155; border-radius: 6px; padding: 7px 10px; font-size: 0.88rem; }
  .controls input { flex: 1; min-width: 220px; }
  .controls button { cursor: pointer; }
  .controls button:hover { border-color: var(--accent); }
  #log-list { max-height: 420px; overflow-y: auto; border: 1px solid var(--border); border-radius: 6px; }
  .log-row { display: grid; grid-template-columns: 58px 155px 62px 110px 1fr; gap: 8px; padding: 6px 10px; border-bottom: 1px solid #182234; font-size: 0.81rem; }
  .log-row:nth-child(even) { background: rgba(255,255,255,0.015); }
</style>
</head>
<body>
<div class="wrap">
  <h1>Log Forensics Incident Report</h1>
  <div class="muted mono">Source: ${esc(meta.filePath)} ${meta.gzipped ? "(gzip)" : ""} &middot; Range: ${esc(summary.timeRange.start || "n/a")} &rarr; ${esc(summary.timeRange.end || "n/a")} &middot; Bucket: ${esc(summary.bucketSpec)}</div>

  <div class="kpis">
    <div class="kpi"><div class="label">Total Events</div><div class="val">${summary.totalEvents.toLocaleString()}</div></div>
    <div class="kpi ${summary.errorRate >= 5 ? "danger" : ""}"><div class="label">Error Rate</div><div class="val">${summary.errorRate}%</div></div>
    <div class="kpi"><div class="label">P95 Latency</div><div class="val">${summary.latency.p95 != null ? summary.latency.p95 + " ms" : "n/a"}</div></div>
    <div class="kpi ${summary.incidentCount > 0 ? "danger" : ""}"><div class="label">Incident Windows</div><div class="val">${summary.incidentCount}</div></div>
    <div class="kpi"><div class="label">Error Templates</div><div class="val">${summary.drainErrorStats.clusterCount}</div></div>
    <div class="kpi"><div class="label">Traced Requests</div><div class="val">${summary.totalTraces}</div></div>
  </div>

  <h2>Error Rate &amp; P95 Latency Timeline (Red = Anomaly Windows)</h2>
  <div class="panel">${svgTimeline}</div>

  <h2>Detected Incident Windows (Rolling Z-Score + EWMA)</h2>
  <div class="panel">${incidentCards}</div>

  <h2>Top Clustered Error Templates (Drain)</h2>
  <div class="panel">
    <div class="muted" style="margin-bottom:8px;">Click any template row to filter the Log Explorer below.</div>
    <table>
      <thead><tr><th>ID</th><th class="num">Count</th><th>Canonical Template</th><th>First Seen</th><th>Last Seen</th></tr></thead>
      <tbody>${clusterRows}</tbody>
    </table>
  </div>

  <h2>Slowest &amp; Most Error-Prone Endpoints</h2>
  <div class="panel">
    <table>
      <thead><tr><th>Endpoint</th><th class="num">Reqs</th><th class="num">Err %</th><th class="num">P50</th><th class="num">P95</th><th class="num">P99</th></tr></thead>
      <tbody>${endpointRows}</tbody>
    </table>
  </div>

  <h2>Distributed Trace Timelines</h2>
  <div class="panel">${traceCards}</div>

  <h2>Interactive Log Explorer</h2>
  <div class="panel">
    <div class="controls">
      <input id="log-search" type="text" placeholder="Filter by message, path, traceId, or template..."/>
      <select id="log-level">
        <option value="all">All Levels</option>
        <option value="fatal">FATAL</option>
        <option value="error">ERROR</option>
        <option value="warn">WARN</option>
        <option value="info">INFO</option>
        <option value="debug">DEBUG</option>
      </select>
      <button id="log-reset" type="button">Reset</button>
    </div>
    <div id="log-count" class="muted" style="margin-bottom:8px;"></div>
    <div id="log-list"></div>
  </div>
</div>

<script>
(function() {
  const LOGS = ${safeJson(sampleLogs)};
  const searchEl = document.getElementById("log-search");
  const levelEl = document.getElementById("log-level");
  const resetEl = document.getElementById("log-reset");
  const listEl = document.getElementById("log-list");
  const countEl = document.getElementById("log-count");

  function escHtml(s) {
    return String(s == null ? "" : s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;");
  }

  function render() {
    const q = (searchEl.value || "").trim().toLowerCase();
    const lvl = levelEl.value;
    const filtered = LOGS.filter(function(row) {
      if (lvl !== "all" && row.level !== lvl) return false;
      if (!q) return true;
      const hay = [row.message, row.path, row.traceId, row.service, row.template].join(" ").toLowerCase();
      return hay.indexOf(q) !== -1;
    });
    countEl.textContent = "Showing " + filtered.length + " of " + LOGS.length + " sampled log events";
    listEl.innerHTML = filtered.slice(0, 200).map(function(r) {
      const ts = r.timestamp ? r.timestamp.slice(11, 23) : "-";
      return '<div class="log-row">' +
        '<span class="mono muted">L' + r.lineNo + '</span>' +
        '<span class="mono muted">' + escHtml(ts) + '</span>' +
        '<span class="lvl lvl-' + escHtml(r.level) + '">' + escHtml(r.level.toUpperCase()) + '</span>' +
        '<span class="mono muted">' + escHtml(r.service || "-") + '</span>' +
        '<span class="mono">' + escHtml(r.message) + (r.traceId ? ' <span class="muted">[trace=' + escHtml(r.traceId) + ']</span>' : '') + '</span>' +
      '</div>';
    }).join("");
  }

  searchEl.addEventListener("input", render);
  levelEl.addEventListener("change", render);
  resetEl.addEventListener("click", function() {
    searchEl.value = "";
    levelEl.value = "all";
    render();
  });

  document.querySelectorAll("tr.clickable[data-template]").forEach(function(tr) {
    tr.addEventListener("click", function() {
      searchEl.value = tr.getAttribute("data-template") || "";
      levelEl.value = "all";
      render();
      searchEl.scrollIntoView({ behavior: "smooth", block: "center" });
    });
  });

  render();
})();
</script>
</body>
</html>`;
}
