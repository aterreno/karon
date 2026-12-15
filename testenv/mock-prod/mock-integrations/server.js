// Zero-dependency local Mock 3rd-Party Receiver & Agentless Cloud/Hypervisor Emulator for Karon Mock-Prod Lab.
// Inbound receivers: Slack Webhooks, ServiceNow Table API (cmdb_ci_appl & incident), DX (getdx.com) Entities API.
// Outbound agentless emulators: VMware vCenter/ESXi REST API, AWS Lambda, GCP Cloud Functions/Run, Azure Functions ARM.
const http = require('http');

const PORT = Number(process.env.PORT || 9099);
const events = [];
const emulatorHits = { vcenter: 0, aws: 0, gcp: 0, azure: 0 };
const snowByKey = new Map(); // table|correlation_id -> { sys_id, payload }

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

function sendJSON(res, code, obj) {
  res.writeHead(code, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(obj));
}

function renderHTML() {
  const counts = {
    slack: events.filter((e) => e.provider === 'slack').length,
    servicenow_cmdb: events.filter((e) => e.provider === 'servicenow-cmdb').length,
    servicenow_incident: events.filter((e) => e.provider === 'servicenow-incident').length,
    dx: events.filter((e) => e.provider === 'dx').length,
    otlp: events.filter((e) => e.provider === 'otlp').length,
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
  <title>Karon Mock-Prod 3rd-Party Receiver &amp; Cloud/vCenter Emulator</title>
  <meta http-equiv="refresh" content="5" />
  <style>
    body { margin:0; font-family: ui-sans-serif, system-ui, sans-serif; background:#020617; color:#e2e8f0; padding:24px; }
    .wrap { max-width:1100px; margin:0 auto; }
    h1 { margin:0 0 6px; font-size:20px; }
    p { margin:0 0 18px; color:#94a3b8; font-size:13px; }
    .kpis { display:grid; grid-template-columns:repeat(4,1fr); gap:12px; margin-bottom:14px; }
    .kpi { background:#0f172a; border:1px solid #1e293b; border-radius:10px; padding:14px; }
    .kpi .label { font-size:11px; color:#94a3b8; text-transform:uppercase; }
    .kpi .val { font-size:24px; font-weight:700; margin-top:4px; color:#38bdf8; }
    .kpi.emu .val { color:#a78bfa; }
    .card { background:#0f172a; border:1px solid #1e293b; border-radius:10px; padding:14px; margin-bottom:12px; }
    .meta { display:flex; gap:10px; align-items:center; margin-bottom:8px; font-size:12px; }
    .ts { margin-left:auto; color:#64748b; font-family:monospace; }
    .badge { padding:2px 8px; border-radius:6px; font-size:10px; font-weight:700; font-family:monospace; }
    .badge.slack { background:#064e3b; color:#6ee7b7; }
    .badge.servicenow-cmdb { background:#164e63; color:#67e8f9; }
    .badge.servicenow-incident { background:#881337; color:#fda4af; }
    .badge.dx { background:#312e81; color:#a5b4fc; }
    .badge.otlp { background:#713f12; color:#fde047; }
    pre { margin:0; background:#020617; border:1px solid #1e293b; border-radius:8px; padding:10px; overflow:auto; max-height:240px; font-size:11px; color:#a7f3d0; }
  </style>
</head>
<body>
  <div class="wrap">
    <h1>Karon Mock-Prod — Live 3rd-Party Receiver &amp; Agentless Cloud/vSphere Emulator</h1>
    <p>Auto-refreshes every 5s. Shows inbound Slack/ServiceNow/DX deliveries plus outbound agentless polls from Karon's vCenter, AWS Lambda, GCP, and Azure collectors ($0 sandbox).</p>
    <div class="kpis" style="grid-template-columns:repeat(5,1fr)">
      <div class="kpi"><div class="label">Slack Webhooks</div><div class="val">${counts.slack}</div></div>
      <div class="kpi"><div class="label">ServiceNow CMDB CIs</div><div class="val">${counts.servicenow_cmdb}</div></div>
      <div class="kpi"><div class="label">ServiceNow Incidents</div><div class="val">${counts.servicenow_incident}</div></div>
      <div class="kpi"><div class="label">DX Catalog Entities</div><div class="val">${counts.dx}</div></div>
      <div class="kpi"><div class="label">OTLP Metric Batches</div><div class="val">${counts.otlp}</div></div>
    </div>
    <div class="kpis">
      <div class="kpi emu"><div class="label">VMware vCenter Polls</div><div class="val">${emulatorHits.vcenter}</div></div>
      <div class="kpi emu"><div class="label">AWS Lambda Polls</div><div class="val">${emulatorHits.aws}</div></div>
      <div class="kpi emu"><div class="label">GCP Serverless Polls</div><div class="val">${emulatorHits.gcp}</div></div>
      <div class="kpi emu"><div class="label">Azure Functions Polls</div><div class="val">${emulatorHits.azure}</div></div>
    </div>
    ${rows || '<div class="card"><p style="margin:0">No outbound webhook deliveries yet — click Test / Send Digest or Test ServiceNow Sync in Karon Console (http://localhost:8080/app) or run <code>make mock-prod-verify</code>.</p></div>'}
  </div>
</body>
</html>`;
}

function escapeHTML(str) {
  return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, `http://localhost:${PORT}`);
  const p = url.pathname;

  // --- Health & Inspector UI ---
  if (req.method === 'GET' && p === '/health') {
    return sendJSON(res, 200, { status: 'ok', events: events.length, emulator_hits: emulatorHits });
  }
  if (req.method === 'GET' && p === '/events') {
    return sendJSON(res, 200, { total: events.length, emulator_hits: emulatorHits, events });
  }
  if (req.method === 'GET' && p === '/') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(renderHTML());
  }

  // --- Agentless Emulator 1: VMware vCenter 7.0.3 + ESXi 6.5 [EOL] / 7.0.3 [EOL] / 8.0.3 ---
  if (req.method === 'POST' && (p === '/api/session' || p === '/rest/com/vmware/cis/session')) {
    emulatorHits.vcenter++;
    return sendJSON(res, 200, 'mock-vsphere-session-token');
  }
  if (req.method === 'DELETE' && (p === '/api/session' || p === '/rest/com/vmware/cis/session')) {
    res.writeHead(204);
    return res.end();
  }
  if (req.method === 'GET' && (p === '/api/appliance/system/version' || p === '/rest/appliance/system/version')) {
    return sendJSON(res, 200, {
      version: '7.0.3.01900',
      product: 'VMware vCenter Server',
      build: '24026615',
      type: 'vCenter Server Appliance',
      summary: 'VMware vCenter Server 7.0 Update 3',
      releasedate: '2024-06-18',
    });
  }
  if (req.method === 'GET' && (p === '/api/vcenter/host' || p === '/rest/vcenter/host')) {
    return sendJSON(res, 200, [
      { host: 'host-101', name: 'esxi-dc1-01.mock.internal', connection_state: 'CONNECTED', power_state: 'POWERED_ON', version: '8.0.3', build: '24022510', cpu_count: 64, memory_size_MiB: 524288, cluster: 'prod-dc1-core' },
      { host: 'host-102', name: 'esxi-dc2-02.mock.internal', connection_state: 'CONNECTED', power_state: 'POWERED_ON', version: '7.0.3', build: '23794027', cpu_count: 32, memory_size_MiB: 262144, cluster: 'prod-dc2-erp' },
      { host: 'host-103', name: 'esxi-legacy-03.mock.internal', connection_state: 'CONNECTED', power_state: 'POWERED_ON', version: '6.5.0', build: '20502893', cpu_count: 16, memory_size_MiB: 131072, cluster: 'legacy-dmz' },
    ]);
  }
  if (req.method === 'GET' && (p === '/api/vcenter/vm' || p === '/rest/vcenter/vm')) {
    return sendJSON(res, 200, [
      { vm: 'vm-1', name: 'erp-app-01', power_state: 'POWERED_ON', host: 'host-102', cpu_count: 8, memory_size_MiB: 32768 },
      { vm: 'vm-2', name: 'legacy-pos-01', power_state: 'POWERED_ON', host: 'host-103', cpu_count: 4, memory_size_MiB: 16384 },
      { vm: 'vm-3', name: 'k8s-worker-01', power_state: 'POWERED_ON', host: 'host-101', cpu_count: 16, memory_size_MiB: 65536 },
    ]);
  }

  // --- Agentless Emulator 2: AWS Lambda (eu-west-2) ---
  if (req.method === 'GET' && p === '/2015-03-31/functions') {
    emulatorHits.aws++;
    return sendJSON(res, 200, {
      Functions: [
        {
          FunctionName: 'checkout-webhooks',
          FunctionArn: 'arn:aws:lambda:eu-west-2:123456789012:function:checkout-webhooks',
          Runtime: 'nodejs18.x',
          Handler: 'index.handler',
          MemorySize: 512,
          LastModified: '2023-03-15T11:20:00.000+0000',
          PackageType: 'Zip',
          Architectures: ['x86_64'],
        },
        {
          FunctionName: 'invoice-pdf-gen',
          FunctionArn: 'arn:aws:lambda:eu-west-2:123456789012:function:invoice-pdf-gen',
          Runtime: 'python3.8',
          Handler: 'invoice.lambda_handler',
          MemorySize: 1024,
          LastModified: '2022-07-01T08:15:00.000+0000',
          PackageType: 'Zip',
          Architectures: ['x86_64'],
        },
        {
          FunctionName: 'stock-sync-go',
          FunctionArn: 'arn:aws:lambda:eu-west-2:123456789012:function:stock-sync-go',
          Runtime: 'provided.al2023',
          Handler: 'bootstrap',
          MemorySize: 256,
          LastModified: '2026-01-10T14:00:00.000+0000',
          PackageType: 'Zip',
          Architectures: ['arm64'],
        },
      ],
    });
  }

  // --- Agentless Emulator 3: Google Cloud Functions v2 & Cloud Run ---
  if (req.method === 'GET' && p.startsWith('/v2/projects/') && p.endsWith('/functions')) {
    emulatorHits.gcp++;
    return sendJSON(res, 200, {
      functions: [
        {
          name: 'projects/acme-retail-prod/locations/europe-west2/functions/loyalty-points-fn',
          state: 'ACTIVE',
          updateTime: '2023-01-12T10:00:00Z',
          environment: 'GEN_2',
          buildConfig: { runtime: 'python39', entryPoint: 'award_points' },
          serviceConfig: { uri: 'https://loyalty-points-fn-eu2.a.run.app', availableMemory: '512Mi' },
        },
      ],
    });
  }
  if (req.method === 'GET' && p.startsWith('/v2/projects/') && p.endsWith('/services')) {
    return sendJSON(res, 200, {
      services: [
        {
          name: 'projects/acme-retail-prod/locations/europe-west2/services/store-locator-run',
          uri: 'https://store-locator-run-eu2.a.run.app',
          updateTime: '2026-02-01T09:00:00Z',
          latestReadyRevision: 'store-locator-run-00018',
          template: { containers: [{ image: 'europe-west2-docker.pkg.dev/acme-retail-prod/apps/store-locator:2.4.1' }] },
        },
      ],
    });
  }

  // --- Agentless Emulator 4: Microsoft Azure Functions & App Service (ARM) ---
  if (req.method === 'GET' && p.includes('/providers/Microsoft.Web/sites')) {
    emulatorHits.azure++;
    return sendJSON(res, 200, {
      value: [
        {
          id: '/subscriptions/11112222-3333-4444-5555-666677778888/resourceGroups/rg-finance-prod/providers/Microsoft.Web/sites/azure-billing-fn',
          name: 'azure-billing-fn',
          kind: 'functionapp,linux',
          location: 'UK South',
          properties: {
            state: 'Running',
            defaultHostName: 'azure-billing-fn.azurewebsites.net',
            lastModifiedTimeUtc: '2022-11-08T12:00:00Z',
            siteConfig: { linuxFxVersion: 'DOTNET-ISOLATED|6.0' },
          },
        },
        {
          id: '/subscriptions/11112222-3333-4444-5555-666677778888/resourceGroups/rg-finance-prod/providers/Microsoft.Web/sites/supplier-edi-app',
          name: 'supplier-edi-app',
          kind: 'app,linux',
          location: 'UK South',
          properties: {
            state: 'Running',
            defaultHostName: 'supplier-edi-app.azurewebsites.net',
            lastModifiedTimeUtc: '2023-05-20T15:30:00Z',
            siteConfig: { linuxFxVersion: 'NODE|18-lts' },
          },
        },
      ],
    });
  }

  // --- ServiceNow Table API idempotent lookup (GET ?sysparm_query=correlation_id=...) ---
  if (req.method === 'GET' && p.startsWith('/api/now/table/')) {
    const table = p.replace('/api/now/table/', '').split('/')[0];
    const q = url.searchParams.get('sysparm_query') || '';
    const match = q.match(/correlation_id=(.+)$/);
    if (match) {
      const existing = snowByKey.get(`${table}|${match[1]}`);
      if (existing) {
        return sendJSON(res, 200, { result: [{ sys_id: existing.sys_id }] });
      }
    }
    return sendJSON(res, 200, { result: [] });
  }

  // --- Inbound 3rd-Party Webhook Receivers (Slack, ServiceNow, DX, OpenTelemetry OTLP) ---
  let body = '';
  req.on('data', (chunk) => {
    body += chunk;
    if (body.length > 4 * 1024 * 1024) req.destroy();
  });
  req.on('end', () => {
    if (p.startsWith('/slack')) {
      const ev = record('slack', p, req.method, req.headers, body);
      return sendJSON(res, 200, { ok: true, id: ev.id });
    }
    if (p.includes('/cmdb_ci_appl')) {
      const ev = record('servicenow-cmdb', p, req.method, req.headers, body);
      const sysId = `mock-ci-${ev.id}`;
      if (ev.payload && ev.payload.correlation_id && !snowByKey.has(`cmdb_ci_appl|${ev.payload.correlation_id}`)) {
        snowByKey.set(`cmdb_ci_appl|${ev.payload.correlation_id}`, { sys_id: sysId, payload: ev.payload });
      }
      return sendJSON(res, req.method === 'PATCH' ? 200 : 201, { result: { sys_id: sysId, table: 'cmdb_ci_appl' } });
    }
    if (p.includes('/incident')) {
      const ev = record('servicenow-incident', p, req.method, req.headers, body);
      const sysId = `mock-inc-${ev.id}`;
      if (ev.payload && ev.payload.correlation_id && !snowByKey.has(`incident|${ev.payload.correlation_id}`)) {
        snowByKey.set(`incident|${ev.payload.correlation_id}`, { sys_id: sysId, payload: ev.payload });
      }
      return sendJSON(res, req.method === 'PATCH' ? 200 : 201, { result: { sys_id: sysId, number: `INC000${ev.id}` } });
    }
    if (p.startsWith('/dx')) {
      const ev = record('dx', p, req.method, req.headers, body);
      return sendJSON(res, 200, { ok: true, entity_id: ev.id });
    }
    if (p.startsWith('/otlp')) {
      const ev = record('otlp', p, req.method, req.headers, body);
      return sendJSON(res, 200, { partialSuccess: {}, id: ev.id });
    }
    const ev = record('webhook', p, req.method, req.headers, body);
    return sendJSON(res, 200, { ok: true, id: ev.id });
  });
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`[mock-integrations] Listening on http://0.0.0.0:${PORT} (Slack + ServiceNow + DX + vCenter + AWS/GCP/Azure Emulators)`);
});
