import { useEffect, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  ExternalLink,
  FileText,
  MessageSquare,
  Send,
  ServerCog,
  Terminal,
} from 'lucide-react';
import { api } from '../api';
import type { ServiceNowPreviewResponse, SlackDigestResponse } from '../types';

export function IntegrationsPage() {
  const [slack, setSlack] = useState<SlackDigestResponse | null>(null);
  const [snow, setSnow] = useState<ServiceNowPreviewResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [slackMsg, setSlackMsg] = useState('');
  const [snowMsg, setSnowMsg] = useState('');
  const [snowTab, setSnowTab] = useState<'incidents' | 'cmdb'>('incidents');
  const [showSlackJSON, setShowSlackJSON] = useState(false);
  const [copiedKey, setCopiedKey] = useState('');

  useEffect(() => {
    setLoading(true);
    Promise.all([api.getSlackDigest(), api.getServiceNowPreview()])
      .then(([sl, sn]) => {
        setSlack(sl);
        setSnow(sn);
      })
      .finally(() => setLoading(false));
  }, []);

  const copy = (key: string, text: string) => {
    navigator.clipboard?.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(''), 1800);
  };

  const handleSendSlack = async () => {
    setSlackMsg('Delivering digest...');
    try {
      const res = await api.sendSlackDigest();
      setSlack(res);
      setSlackMsg(res.delivery_note || (res.sent ? 'Delivered to Slack!' : 'Dry-run preview ready.'));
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
    } catch (e) {
      setSnowMsg(String(e));
    }
  };

  const ciGateSnippet = `# Pre-Deploy CI Container Image Gate (blocks AGPL/BSL licenses, KEVs, EOL runtimes before deploy)
karon-agent --scan-image="ghcr.io/your-org/order-api:\${GITHUB_SHA}" \\
  --server="https://karon.internal:8080" \\
  --app="order-api" --env="prod" \\
  --policy-fail-on=high`;

  if (loading) {
    return <div className="py-12 text-center text-sm text-slate-400">Loading Slack, ServiceNow &amp; CI integrations...</div>;
  }

  const slackJSON = JSON.stringify(slack?.slack_payload || {}, null, 2);
  const snowJSON = JSON.stringify(
    snowTab === 'incidents' ? snow?.incidents || [] : snow?.cmdb_records || [],
    null,
    2
  );

  return (
    <div className="space-y-6">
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
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-500"
            >
              <Send className="h-3.5 w-3.5" /> Test / Send Digest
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
              className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-600/20 px-3 py-1.5 text-xs font-semibold text-cyan-200 hover:bg-cyan-600/30"
            >
              <Send className="h-3.5 w-3.5" /> Test ServiceNow Sync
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

      {/* Mend Renovate, Claude Code & GitHub Copilot Automation */}
      <div className="rounded-xl border border-fuchsia-500/35 bg-slate-900/60 p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Terminal className="h-4 w-4 text-fuchsia-400" />
            <h3 className="text-sm font-bold text-white">
              Mend Renovate (`renovate.json`) + Claude Code &amp; GitHub Copilot Fix Prompts
            </h3>
          </div>
          <button
            onClick={() =>
              copy(
                'renovate-api',
                `# Pull a live production-grounded renovate.json straight into any service repo:\ncurl -fsS "$KARON_SERVER_URL/api/v1/apps/warehouse-erp-legacy::prod/renovate" -o renovate.json\n\n# Or pipe Karon's Claude Code fix prompt directly to Claude CLI:\ncurl -fsS "$KARON_SERVER_URL/api/v1/apps/warehouse-erp-legacy::prod/ai-prompts" | jq -r '.claude_code_prompt'`
              )
            }
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            {copiedKey === 'renovate-api' ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
            {copiedKey === 'renovate-api' ? 'Copied' : 'Copy CLI Commands'}
          </button>
        </div>
        <p className="text-xs text-slate-400">
          Open any application in <strong className="text-slate-200">Applications → Renovate &amp; AI Fix Kit</strong> to
          export a tailored <code className="text-slate-300">renovate.json</code> (pinning P0 CISA KEVs at{' '}
          <code className="text-slate-300">prPriority: 100</code>, blocking silent AGPL/BSL bumps, and excluding OpenVEX{' '}
          <code className="text-slate-300">not_affected</code> CVEs) plus copy-ready prompts for{' '}
          <strong className="text-fuchsia-300">Claude Code</strong> and <strong className="text-cyan-300">GitHub Copilot</strong>.
        </p>
        <pre className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-3.5 font-mono text-[11px] text-fuchsia-200">{`# Pull a live production-grounded renovate.json straight into any service repo:
curl -fsS "$KARON_SERVER_URL/api/v1/apps/warehouse-erp-legacy::prod/renovate" -o renovate.json

# Or pipe Karon's Claude Code fix prompt directly into Claude Code CLI:
curl -fsS "$KARON_SERVER_URL/api/v1/apps/warehouse-erp-legacy::prod/ai-prompts" | jq -r '.claude_code_prompt'`}</pre>
      </div>
    </div>
  );
}
