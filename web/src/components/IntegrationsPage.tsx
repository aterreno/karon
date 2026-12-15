import { useEffect, useState } from 'react';
import {
  Bot,
  Check,
  Copy,
  Download,
  ExternalLink,
  FileText,
  GitPullRequest,
  MessageSquare,
  Send,
  ServerCog,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { api } from '../api';
import type { AuditLogResponse, ServiceNowPreviewResponse, SlackDigestResponse } from '../types';

export function IntegrationsPage({
  canAdmin = true,
  role = 'admin',
}: {
  canAdmin?: boolean;
  role?: string;
} = {}) {
  const canReadAudit = role === 'admin' || role === 'security_auditor';
  const [slack, setSlack] = useState<SlackDigestResponse | null>(null);
  const [snow, setSnow] = useState<ServiceNowPreviewResponse | null>(null);
  const [orgPreset, setOrgPreset] = useState<Record<string, unknown> | null>(null);
  const [auditLog, setAuditLog] = useState<AuditLogResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState('');
  const [slackMsg, setSlackMsg] = useState('');
  const [snowMsg, setSnowMsg] = useState('');
  const [dxMsg, setDxMsg] = useState('');
  const [snowTab, setSnowTab] = useState<'incidents' | 'cmdb'>('incidents');
  const [showSlackJSON, setShowSlackJSON] = useState(false);
  const [showPresetJSON, setShowPresetJSON] = useState(false);
  const [mcpPreview, setMcpPreview] = useState('');
  const [mcpMode, setMcpMode] = useState<'claude' | 'copilot' | 'stdio'>('claude');
  const [copiedKey, setCopiedKey] = useState('');

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setLoadError('');
    Promise.all([
      api.getSlackDigest(),
      api.getServiceNowPreview(),
      api.getOrgRenovatePreset().catch(() => null),
      canReadAudit ? api.getAuditLog(12).catch(() => null) : Promise.resolve(null),
    ])
      .then(([sl, sn, pr, au]) => {
        if (cancelled) return;
        setSlack(sl);
        setSnow(sn);
        setOrgPreset(pr);
        setAuditLog(au);
      })
      .catch((e) => {
        if (!cancelled) setLoadError(String(e));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [canReadAudit]);

  const copy = (key: string, text: string) => {
    navigator.clipboard?.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(''), 1800);
  };

  const refreshAuditIfAllowed = () => {
    if (canReadAudit) {
      api.getAuditLog(12).then(setAuditLog).catch(() => null);
    }
  };

  const handleSendSlack = async () => {
    setSlackMsg('Delivering digest...');
    try {
      const res = await api.sendSlackDigest();
      setSlack(res);
      setSlackMsg(res.delivery_note || (res.sent ? 'Delivered to Slack!' : 'Dry-run preview ready.'));
      refreshAuditIfAllowed();
    } catch (e) {
      setSlackMsg(String(e));
    }
  };

  const handleSyncServiceNow = async () => {
    setSnowMsg('Evaluating ServiceNow sync...');
    try {
      const res = await api.syncServiceNow();
      setSnow(res);
      setSnowMsg(res.sync_note || 'Preview ready.');
      refreshAuditIfAllowed();
    } catch (e) {
      setSnowMsg(String(e));
    }
  };

  const handleSyncDX = async () => {
    setDxMsg('Syncing service catalog to DX...');
    try {
      const res = await api.syncDX();
      setDxMsg(res.sync_note || `Synced ${res.synced_count}/${res.total_entities} entities.`);
      refreshAuditIfAllowed();
    } catch (e) {
      setDxMsg(String(e));
    }
  };

  const handleTestMCP = async () => {
    setMcpPreview('Querying POST /api/v1/mcp (tools/list)...');
    try {
      const res = await api.callMCP('tools/list');
      setMcpPreview(JSON.stringify(res, null, 2));
      refreshAuditIfAllowed();
    } catch (e) {
      setMcpPreview(`MCP test error: ${String(e)}`);
    }
  };

  const ciGateSnippet = `# Pre-Deploy CI Container Image Gate (blocks AGPL/BSL licenses, KEVs, EOL runtimes before deploy)
karon-agent --scan-image="ghcr.io/your-org/order-api:\${GITHUB_SHA}" \\
  --server="https://karon.internal:8080" \\
  --app="order-api" --env="prod" \\
  --policy-fail-on=high`;

  const orgPresetSnippet = `{
  "$schema": "https://docs.renovatebot.com/renovate-schema.json",
  "extends": [
    "https://karon.internal:8080/api/v1/renovate-preset.json"
  ]
}`;

  const mcpSnippets: Record<'claude' | 'copilot' | 'stdio', string> = {
    claude: `# Register Karon's read-only live runtime MCP server in Claude Code:
claude mcp add --transport http karon https://karon.internal:8080/api/v1/mcp \\
  --header "Authorization: Bearer \${KARON_READ_API_KEY}"

# Ask Claude Code directly:
# "Use karon_search_blast_radius to check CVE-2021-44228 and call karon_get_fix_kit for warehouse-erp-legacy::prod"`,
    copilot: `// .vscode/mcp.json (GitHub Copilot Agent Mode & VS Code MCP)
{
  "servers": {
    "karon-runtime-atlas": {
      "type": "http",
      "url": "https://karon.internal:8080/api/v1/mcp",
      "headers": {
        "Authorization": "Bearer \${input:karon_read_token}"
      }
    }
  }
}`,
    stdio: `// Air-gapped / local stdio MCP server (reads directly from SQLite or PostgreSQL, zero open port):
{
  "mcpServers": {
    "karon": {
      "command": "/usr/local/bin/karon-server",
      "args": ["--mcp-stdio", "--db=/var/lib/karon/karon.db"]
    }
  }
}`,
  };

  if (loading) {
    return <div className="py-12 text-center text-sm text-slate-400">Loading Slack, ServiceNow, Renovate, MCP &amp; SIEM integrations...</div>;
  }

  const slackJSON = JSON.stringify(slack?.slack_payload || {}, null, 2);
  const snowJSON = JSON.stringify(
    snowTab === 'incidents' ? snow?.incidents || [] : snow?.cmdb_records || [],
    null,
    2
  );
  const presetJSON = JSON.stringify(orgPreset || {}, null, 2);

  return (
    <div className="space-y-6">
      {loadError && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-950/30 p-4 text-xs text-rose-200">
          Failed to load integration previews: {loadError}
        </div>
      )}
      {/* Executive Boardroom Briefing Banner */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-indigo-500/40 bg-gradient-to-r from-indigo-950/40 via-slate-900 to-cyan-950/30 p-5">
        <div className="flex items-start gap-3">
          <FileText className="mt-0.5 h-6 w-6 shrink-0 text-indigo-400" />
          <div>
            <h3 className="text-sm font-bold text-white">One-Click Executive CTO / CISO Boardroom Briefing</h3>
            <p className="mt-1 text-xs text-slate-300">
              Clean, self-contained white-background print-to-PDF deck combining Org Hygiene Grade, Attack Paths,
              DORA/PCI readiness, High-Risk Licenses, and Team League Table.
            </p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <a
            href={api.getBriefingHtmlUrl(false)}
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-2 text-xs font-semibold text-white transition hover:bg-indigo-500"
          >
            <ExternalLink className="h-3.5 w-3.5" /> Open Print / PDF Briefing
          </a>
          <a
            href={api.getBriefingHtmlUrl(true)}
            download="karon-executive-briefing.html"
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            <Download className="h-3.5 w-3.5" /> Download HTML
          </a>
        </div>
      </div>

      {/* Read-Only MCP Server for Claude Code & GitHub Copilot */}
      <div className="rounded-xl border border-fuchsia-500/35 bg-slate-900/60 p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex items-start gap-3">
            <Bot className="mt-0.5 h-5 w-5 shrink-0 text-fuchsia-400" />
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="text-sm font-bold text-white">
                  Read-Only MCP Server for Claude Code &amp; GitHub Copilot
                </h3>
                <span className="rounded border border-emerald-500/40 bg-emerald-500/15 px-2 py-0.5 font-mono text-[10px] uppercase text-emerald-300">
                  7 Live Tools · HTTP + Stdio
                </span>
              </div>
              <p className="mt-1 text-xs text-slate-400">
                Connect Claude Code, GitHub Copilot (VS Code), or Cursor directly to{' '}
                <code className="text-slate-300">POST /api/v1/mcp</code> (or air-gapped{' '}
                <code className="text-slate-300">karon-server --mcp-stdio</code>) so AI coding agents can query live
                CVE blast radius, EOL runtimes, attack paths, policy violations, and Mend Renovate fix kits — strictly
                read-only, RBAC-scoped, with zero host IPs or secrets exposed.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={() => copy('mcp', mcpSnippets[mcpMode])}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
            >
              {copiedKey === 'mcp' ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
              {copiedKey === 'mcp' ? 'Copied' : 'Copy Config'}
            </button>
            <button
              onClick={handleTestMCP}
              className="inline-flex items-center gap-1.5 rounded-lg bg-fuchsia-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-fuchsia-500"
            >
              <Send className="h-3.5 w-3.5" /> Test Live tools/list
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {([
            ['claude', 'Claude Code CLI'],
            ['copilot', 'GitHub Copilot (.vscode/mcp.json)'],
            ['stdio', 'Local / Air-Gapped (--mcp-stdio)'],
          ] as const).map(([id, label]) => (
            <button
              key={id}
              onClick={() => setMcpMode(id)}
              className={`rounded-lg px-3 py-1.5 text-xs font-semibold ${
                mcpMode === id ? 'bg-fuchsia-600 text-white' : 'bg-slate-950 text-slate-400 hover:text-slate-200'
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-3.5 font-mono text-[11px] text-fuchsia-200">
          {mcpSnippets[mcpMode]}
        </pre>

        {mcpPreview && (
          <pre className="max-h-64 overflow-auto rounded-lg border border-fuchsia-500/30 bg-slate-950 p-3.5 font-mono text-[11px] text-emerald-300">
            {mcpPreview}
          </pre>
        )}
      </div>

      {/* Org-Wide Shared Mend Renovate Preset */}
      <div className="rounded-xl border border-indigo-500/35 bg-slate-900/60 p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex items-start gap-3">
            <GitPullRequest className="mt-0.5 h-5 w-5 shrink-0 text-indigo-400" />
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="text-sm font-bold text-white">
                  Org-Wide Shared Mend Renovate Preset (<code className="text-indigo-300">/api/v1/renovate-preset.json</code>)
                </h3>
                <span className="rounded border border-indigo-500/40 bg-indigo-500/15 px-2 py-0.5 font-mono text-[10px] uppercase text-indigo-200">
                  Zero Per-Repo Maintenance
                </span>
              </div>
              <p className="mt-1 text-xs text-slate-400">
                Point every repository&apos;s <code className="text-slate-300">renovate.json</code> at Karon&apos;s live
                org preset so Renovate automatically inherits fleet-wide P0 CISA KEV pins (<code className="text-slate-300">prPriority: 100</code>),
                blocks silent AGPL/BSL license bumps (<code className="text-slate-300">enabled: false</code>), skips OpenVEX waivers,
                and batches routine updates weekly. (Per-app presets + AI prompts remain available on every Application detail page.)
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={() => setShowPresetJSON((v) => !v)}
              className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
            >
              {showPresetJSON ? 'Hide Live Preset' : 'Preview Live Preset JSON'}
            </button>
            <button
              onClick={() => copy('org-renovate', orgPresetSnippet)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
            >
              {copiedKey === 'org-renovate' ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
              {copiedKey === 'org-renovate' ? 'Copied' : 'Copy extends Snippet'}
            </button>
            <a
              href={api.getOrgRenovatePresetUrl(true)}
              download="renovate-preset.json"
              className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-indigo-500"
            >
              <Download className="h-3.5 w-3.5" /> Download Preset
            </a>
          </div>
        </div>

        <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-3.5 font-mono text-[11px] text-indigo-200">
          {orgPresetSnippet}
        </pre>

        {showPresetJSON && (
          <pre className="max-h-72 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-3.5 font-mono text-[11px] text-emerald-300">
            {presetJSON}
          </pre>
        )}
      </div>

      {/* Slack Weekly Executive Digest */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex items-start gap-3">
            <MessageSquare className="mt-0.5 h-5 w-5 shrink-0 text-emerald-400" />
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="text-sm font-bold text-white">Slack Real-Time Alerts &amp; Weekly Executive Digest</h3>
                <span
                  className={`rounded border px-2 py-0.5 font-mono text-[10px] uppercase ${
                    slack?.webhook_configured
                      ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                      : 'border-amber-500/40 bg-amber-500/10 text-amber-300'
                  }`}
                >
                  {slack?.webhook_configured ? 'Webhook Active' : 'Preview Mode (Set KARON_WEBHOOK_URL)'}
                </span>
              </div>
              <p className="mt-1 text-xs text-slate-400">
                Set <code className="text-slate-300">KARON_WEBHOOK_URL</code> +{' '}
                <code className="text-slate-300">KARON_DIGEST_INTERVAL=168h</code> on{' '}
                <code className="text-slate-300">karon-server</code> to deliver weekly Block Kit scorecards automatically.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={() => setShowSlackJSON((v) => !v)}
              className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
            >
              {showSlackJSON ? 'Hide Block Kit JSON' : 'Preview Block Kit JSON'}
            </button>
            <button
              onClick={() => copy('slack', slackJSON)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
            >
              {copiedKey === 'slack' ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
              {copiedKey === 'slack' ? 'Copied' : 'Copy JSON'}
            </button>
            <button
              onClick={handleSendSlack}
              disabled={!canAdmin}
              title={!canAdmin ? 'Admin RBAC role required to trigger Slack delivery' : undefined}
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-40"
            >
              <Send className="h-3.5 w-3.5" /> {canAdmin ? 'Test / Send Digest' : 'Admin Only'}
            </button>
          </div>
        </div>

        <div className="rounded-lg border border-slate-800 bg-slate-950/80 p-3.5 text-xs text-slate-200">
          {slack?.summary_text}
        </div>
        {slackMsg && <div className="text-xs text-cyan-300">{slackMsg}</div>}
        {showSlackJSON && (
          <pre className="max-h-72 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-3.5 font-mono text-[11px] text-emerald-300">
            {slackJSON}
          </pre>
        )}
      </div>

      {/* ServiceNow CMDB & Security Incident Integration */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex items-start gap-3">
            <ServerCog className="mt-0.5 h-5 w-5 shrink-0 text-cyan-400" />
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="text-sm font-bold text-white">ServiceNow CMDB &amp; Security Incident Sync</h3>
                <span
                  className={`rounded border px-2 py-0.5 font-mono text-[10px] uppercase ${
                    snow?.live_connected
                      ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                      : 'border-cyan-500/35 bg-cyan-500/10 text-cyan-300'
                  }`}
                >
                  {snow?.live_connected ? 'Live Instance Connected' : 'Offline Preview · Zero Creds Needed'}
                </span>
              </div>
              <p className="mt-1 text-xs text-slate-400">
                Models <strong className="text-slate-200">{snow?.cmdb_records?.length || 0}</strong>{' '}
                <code className="text-slate-300">cmdb_ci_appl</code> CIs (with live runtime &amp; Git repo) and{' '}
                <strong className="text-rose-300">{snow?.incidents?.length || 0}</strong> P0 Security{' '}
                <code className="text-slate-300">incident</code> tickets (KEVs, expired TLS, critical posture). Enable
                live Table API push with <code className="text-slate-300">KARON_SERVICENOW_INSTANCE</code>,{' '}
                <code className="text-slate-300">KARON_SERVICENOW_USER</code>, and{' '}
                <code className="text-slate-300">KARON_SERVICENOW_PASSWORD</code>.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={() => copy('snow', snowJSON)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
            >
              {copiedKey === 'snow' ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
              {copiedKey === 'snow' ? 'Copied' : 'Copy Payload'}
            </button>
            <button
              onClick={handleSyncServiceNow}
              disabled={!canAdmin}
              title={!canAdmin ? 'Admin RBAC role required to push ServiceNow sync' : undefined}
              className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-600/20 px-3 py-1.5 text-xs font-semibold text-cyan-200 hover:bg-cyan-600/30 disabled:cursor-not-allowed disabled:opacity-40"
            >
              <Send className="h-3.5 w-3.5" /> {canAdmin ? 'Test ServiceNow Sync' : 'Admin Only'}
            </button>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={() => setSnowTab('incidents')}
            className={`rounded-lg px-3 py-1.5 text-xs font-semibold ${
              snowTab === 'incidents' ? 'bg-indigo-600 text-white' : 'bg-slate-950 text-slate-400 hover:text-slate-200'
            }`}
          >
            Security Incidents ({snow?.incidents?.length || 0})
          </button>
          <button
            onClick={() => setSnowTab('cmdb')}
            className={`rounded-lg px-3 py-1.5 text-xs font-semibold ${
              snowTab === 'cmdb' ? 'bg-indigo-600 text-white' : 'bg-slate-950 text-slate-400 hover:text-slate-200'
            }`}
          >
            CMDB CIs (`cmdb_ci_appl`: {snow?.cmdb_records?.length || 0})
          </button>
        </div>

        {snowMsg && <div className="text-xs text-cyan-300">{snowMsg}</div>}
        <pre className="max-h-72 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-3.5 font-mono text-[11px] text-cyan-200">
          {snowJSON}
        </pre>
      </div>

      {/* DX (getdx.com) Native Catalog Sync */}
      <div className="rounded-xl border border-indigo-500/30 bg-slate-900/60 p-5 space-y-3">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h3 className="text-sm font-bold text-white">DX (getdx.com) Engineering Catalog Sync</h3>
            <p className="mt-1 text-xs text-slate-400">
              Push Karon&apos;s live runtime hygiene scorecards and ownership entities directly to DX via{' '}
              <code className="text-slate-300">POST /api/v1/integrations/dx/sync</code> (configure{' '}
              <code className="text-slate-300">KARON_DX_API_TOKEN</code>).
            </p>
          </div>
          <button
            onClick={handleSyncDX}
            disabled={!canAdmin}
            title={!canAdmin ? 'Admin RBAC role required to push DX catalog sync' : undefined}
            className="inline-flex items-center gap-1.5 rounded-lg border border-indigo-500/40 bg-indigo-600/20 px-3 py-1.5 text-xs font-semibold text-indigo-200 hover:bg-indigo-600/30 disabled:cursor-not-allowed disabled:opacity-40"
          >
            <Send className="h-3.5 w-3.5" /> {canAdmin ? 'Sync Catalog to DX' : 'Admin Only'}
          </button>
        </div>
        {dxMsg && <div className="text-xs text-indigo-300">{dxMsg}</div>}
      </div>

      {/* Immutable SHA-256 SIEM Audit Stream & mTLS Agent Auth */}
      <div className="rounded-xl border border-emerald-500/30 bg-slate-900/60 p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex items-start gap-3">
            <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-emerald-400" />
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="text-sm font-bold text-white">
                  Tamper-Evident SIEM Audit Stream (JSONL) &amp; mTLS Agent Auth
                </h3>
                <span
                  className={`rounded border px-2 py-0.5 font-mono text-[10px] uppercase ${
                    !canReadAudit
                      ? 'border-amber-500/40 bg-amber-500/15 text-amber-300'
                      : auditLog?.chain_verified === true
                        ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                        : auditLog?.chain_verified === false
                          ? 'border-rose-500/50 bg-rose-500/20 font-bold text-rose-200'
                          : 'border-slate-600/50 bg-slate-800/70 text-slate-300'
                  }`}
                >
                  {!canReadAudit
                    ? 'RBAC Restricted (Admin / Auditor Only)'
                    : auditLog?.chain_verified === true
                      ? 'SHA-256 Chain Verified'
                      : auditLog?.chain_verified === false
                        ? 'TAMPER ALERT · Chain Broken'
                        : 'Audit Unavailable'}
                </span>
              </div>
              <p className="mt-1 text-xs text-slate-400">
                Every snapshot ingest (including verified <code className="text-slate-300">mTLS CN</code>), VEX triage
                change, MCP tool call, CI policy evaluation, and RBAC denial is hash-chained into an append-only JSONL
                stream (<code className="text-slate-300">--audit-log=/var/log/karon/audit.jsonl</code> or{' '}
                <code className="text-slate-300">GET /api/v1/audit?format=jsonl</code>) ready for Splunk, Datadog,
                Microsoft Sentinel, or Elastic.
              </p>
            </div>
          </div>

          {canReadAudit && (
            <div className="flex flex-wrap items-center gap-2">
              <button
                onClick={() =>
                  copy(
                    'siem-curl',
                    `# Stream hash-chained JSONL audit events into Splunk / Datadog / Elastic:\ncurl -fsS -H "Authorization: Bearer $KARON_READ_API_KEY" \\\n  "$KARON_SERVER_URL/api/v1/audit?format=jsonl&limit=200"`
                  )
                }
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
              >
                {copiedKey === 'siem-curl' ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                {copiedKey === 'siem-curl' ? 'Copied' : 'Copy SIEM Curl'}
              </button>
              <a
                href={api.getAuditJsonlUrl(true)}
                download="karon-audit.jsonl"
                className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500"
              >
                <Download className="h-3.5 w-3.5" /> Download JSONL
              </a>
            </div>
          )}
        </div>

        {!canReadAudit ? (
          <div className="rounded-lg border border-amber-500/35 bg-amber-950/20 p-3.5 text-xs text-amber-200">
            Access restricted: SIEM audit logs (<code className="text-amber-100">GET /api/v1/audit</code>) are only visible
            to <strong>Admin</strong> and <strong>Security Auditor</strong> RBAC roles (enforced server-side with HTTP 403).
          </div>
        ) : auditLog && (auditLog.events || []).length > 0 ? (
          <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950/90">
            <table className="w-full text-left font-mono text-[11px]">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="px-3 py-2">#</th>
                  <th className="px-3 py-2">Action</th>
                  <th className="px-3 py-2">Actor</th>
                  <th className="px-3 py-2">Target</th>
                  <th className="px-3 py-2">Status</th>
                  <th className="px-3 py-2">SHA-256 Hash</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 text-slate-300">
                {(auditLog.events || []).slice(0, 8).map((ev) => (
                  <tr key={ev.seq}>
                    <td className="px-3 py-2 text-slate-500">{ev.seq}</td>
                    <td className="px-3 py-2 text-cyan-300">{ev.action}</td>
                    <td className="px-3 py-2">{ev.actor}</td>
                    <td className="px-3 py-2 text-slate-400">{ev.target || '-'}</td>
                    <td className="px-3 py-2">
                      <span
                        className={`rounded px-1.5 py-0.5 text-[10px] uppercase ${
                          ev.status === 'ok'
                            ? 'bg-emerald-500/15 text-emerald-300'
                            : 'bg-rose-500/15 text-rose-300'
                        }`}
                      >
                        {ev.status}
                      </span>
                    </td>
                    <td className="px-3 py-2 text-slate-500">{(ev.entry_hash || '').slice(0, 14)}…</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="rounded-lg border border-slate-800 bg-slate-950/80 p-3 text-xs text-slate-400">
            Click <strong>Test Live tools/list</strong>, <strong>Test / Send Digest</strong>, or save a VEX decision to see live SHA-256 hash-chained SIEM events appear here immediately.
          </div>
        )}
      </div>

      {/* Pre-Deploy CI Container Image Policy Gate */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Terminal className="h-4 w-4 text-amber-400" />
            <h3 className="text-sm font-bold text-white">Pre-Deploy CI Image Policy Gate (`karon-agent --scan-image`)</h3>
          </div>
          <button
            onClick={() => copy('ci', ciGateSnippet)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            {copiedKey === 'ci' ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
            {copiedKey === 'ci' ? 'Copied' : 'Copy CI Gate'}
          </button>
        </div>
        <p className="text-xs text-slate-400">
          Run in GitHub Actions / GitLab CI to evaluate a candidate Docker image or build directory against Karon&apos;s live
          Runtime Policies (<code className="text-slate-300">POST /api/v1/policies/evaluate-snapshot</code>) before it reaches
          production — exits code <code className="text-rose-300">2</code> on policy violation without polluting prod inventory.
        </p>
        <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-3.5 font-mono text-[11px] text-emerald-300">
          {ciGateSnippet}
        </pre>
      </div>
    </div>
  );
}
