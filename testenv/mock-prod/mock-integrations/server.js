// Zero-dependency local Mock 3rd-Party Receiver for Karon Fake Production Lab.
// Simulates Slack Incoming Webhooks, ServiceNow Table API (cmdb_ci_appl & incident), and DX (getdx.com) Entities API.
const http = require('http');

const PORT = Number(process.env.PORT || 9099);
const events = [];

function record(provider, path, method, headers, rawBody) {
  let payload = rawBody;
  try {
    payload = JSON.parse(rawBody);
  } catch {
    // keep raw text
  }
  const ev = {
    id: events.length + 1,
    received_at: new Date().toISOString(),
    provider,
    method,
    path,
    auth: headers.authorization ? headers.authorization.split(' ')[0] + ' ***' : 'none',
    payload,
  };
  events.unshift(ev);
  if (events.length > 200) events.pop();
  console.log(`[mock-integrations] #${ev.id} ${provider} ${method} ${path}`);
  return ev;
}

function renderHTML() {
  const counts = {
    slack: events.filter((e) => e.provider === 'slack').length,
    servicenow_cmdb: events.filter((e) => e.provider === 'servicenow-cmdb').length,
    servicenow_incident: events.filter((e) => e.provider === 'servicenow-incident').length,
    dx: events.filter((e) => e.provider === 'dx').length,
  };
  const rows = events
    .slice(0, 40)
    .map(
      (ev) => `
      <div class="card">
        <div class="meta">
          <span class="badge ${ev.provider}">${ev.provider.toUpperCase()}</span>
          <code>${ev.method} ${ev.path}</code>
          <span class="ts">${ev.received_at}</span>
        </div>
        <pre>${escapeHTML(typeof ev.payload === 'string' ? ev.payload : JSON.stringify(ev.payload, null, 2))}</pre>
      </div>`
    )
    .join('');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Karon Mock-Prod 3rd-Party Receiver (Slack · ServiceNow · DX)</title>
  <meta http-equiv="refresh" content="5" />
  <style>
    body { margin:0; font-family: ui-sans-serif, system-ui, sans-serif; background:#020617; color:#e2e8f0; padding:24px; }
    .wrap { max-width:1100px; margin:0 auto; }
    h1 { margin:0 0 6px; font-size:20px; }
    p { margin:0 0 20px; color:#94a3b8; font-size:13px; }
    .kpis { display:grid; grid-template-columns:repeat(4,1fr); gap:12px; margin-bottom:20px; }
    .kpi { background:#0f172a; border:1px solid #1e293b; border-radius:10px; padding:14px; }
    .kpi .label { font-size:11px; color:#94a3b8; text-transform:uppercase; }
    .kpi .val { font-size:26px; font-weight:700; margin-top:4px; color:#38bdf8; }
    .card { background:#0f172a; border:1px solid #1e293b; border-radius:10px; padding:14px; margin-bottom:12px; }
    .meta { display:flex; gap:10px; align-items:center; margin-bottom:8px; font-size:12px; }
    .ts { margin-left:auto; color:#64748b; font-family:monospace; }
    .badge { padding:2px 8px; border-radius:6px; font-size:10px; font-weight:700; font-family:monospace; }
    .badge.slack { background:#064e3b; color:#6ee7b7; }
    .badge.servicenow-cmdb { background:#164e63; color:#67e8f9; }
    .badge.servicenow-incident { background:#881337; color:#fda4af; }
    .badge.dx { background:#312e81; color:#a5b4fc; }
    pre { margin:0; background:#020617; border:1px solid #1e293b; border-radius:8px; padding:10px; overflow:auto; max-height:240px; font-size:11px; color:#a7f3d0; }
  </style>
</head>
<body>
  <div class="wrap">
    <h1>Karon Mock-Prod — Live 3rd-Party Receiver (Slack · ServiceNow · DX)</h1>
    <p>Auto-refreshes every 5s. Every Slack alert/digest, ServiceNow CMDB/Incident push, and DX entity sync sent by Karon appears here live ($0 sandbox).</p>
    <div class="kpis">
      <div class="kpi"><div class="label">Slack Webhooks</div><div class="val">${counts.slack}</div></div>
      <div class="kpi"><div class="label">ServiceNow CMDB CIs</div><div class="val">${counts.servicenow_cmdb}</div></div>
      <div class="kpi"><div class="label">ServiceNow Incidents</div><div class="val">${counts.servicenow_incident}</div></div>
      <div class="kpi"><div class="label">DX Catalog Entities</div><div class="val">${counts.dx}</div></div>
    </div>
    ${rows || '<div class="card"><p style="margin:0">No webhook deliveries yet — trigger Slack Digest, ServiceNow Sync, or DX Sync from Karon Console (http://127.0.0.1:8080/app) or run <code>make mock-prod-verify</code>.</p></div>'}
  </div>
</body>
</html>`;
}

function escapeHTML(str) {
  return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, `http://localhost:${PORT}`);
  if (req.method === 'GET' && url.pathname === '/health') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ status: 'ok', events: events.length }));
  }
  if (req.method === 'GET' && url.pathname === '/events') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ total: events.length, events }));
  }
  if (req.method === 'GET' && url.pathname === '/') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(renderHTML());
  }

  let body = '';
  req.on('data', (chunk) => {
    body += chunk;
    if (body.length > 4 * 1024 * 1024) req.destroy();
  });
  req.on('end', () => {
    if (url.pathname.startsWith('/slack')) {
      const ev = record('slack', url.pathname, req.method, req.headers, body);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ ok: true, id: ev.id }));
    }
    if (url.pathname.includes('/cmdb_ci_appl')) {
      const ev = record('servicenow-cmdb', url.pathname, req.method, req.headers, body);
      res.writeHead(201, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ result: { sys_id: `mock-ci-${ev.id}`, table: 'cmdb_ci_appl' } }));
    }
    if (url.pathname.includes('/incident')) {
      const ev = record('servicenow-incident', url.pathname, req.method, req.headers, body);
      res.writeHead(201, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ result: { sys_id: `mock-inc-${ev.id}`, number: `INC000${ev.id}` } }));
    }
    if (url.pathname.startsWith('/dx')) {
      const ev = record('dx', url.pathname, req.method, req.headers, body);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end(JSON.stringify({ ok: true, entity_id: ev.id }));
    }
    const ev = record('webhook', url.pathname, req.method, req.headers, body);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ ok: true, id: ev.id }));
  });
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`[mock-integrations] Listening on http://0.0.0.0:${PORT} (Slack + ServiceNow + DX)`);
});
