import { useEffect, useState } from 'react';
import { AlertTriangle, Bug, KeyRound, ShieldAlert, ShieldCheck } from 'lucide-react';
import { api } from '../api';
import type { PostureSummaryResponse } from '../types';
import { EnvBadge, PlatformBadge, SeverityBadge } from './Badges';

interface Props {
  onSelectApp: (appId: string) => void;
}

const CHECK_LABELS: Record<string, string> = {
  'debug-port-exposed': 'Remote Debugger Exposed',
  'unencrypted-datastore': 'Unencrypted Datastore',
  'privileged-container': 'Privileged Container',
  'root-process': 'Running as Root / SYSTEM',
  'secret-in-cmdline': 'Plaintext Secret in CLI Args',
  'plaintext-http': 'Plaintext HTTP (:80)',
  'mutable-image-tag': 'Mutable :latest Container Image',
  'unpinned-image-digest': 'Unpinned Container Digest',
  'unsigned-container-image': 'Unsigned Container Image',
  'kafka-plaintext': 'Kafka Plaintext Listener (:9092)',
  'search-unauthenticated': 'Unauthenticated Search Cluster',
  'infra-control-exposed': 'Exposed Infra Control Plane',
  'shadow-ai-exposed': 'Shadow AI / Unauth LLM Endpoint',
  'unsafe-ml-pickle': 'Unsafe Pickle ML Weights',
};

export function PosturePage({ onSelectApp }: Props) {
  const [sevFilter, setSevFilter] = useState('ALL');
  const [data, setData] = useState<PostureSummaryResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    setLoading(true);
    api
      .getPosture({ severity: sevFilter === 'ALL' ? '' : sevFilter })
      .then((res) => {
        setData(res);
        setError('');
      })
      .catch((e) => setError(String(e)))
      .finally(() => setLoading(false));
  }, [sevFilter]);

  if (loading && !data) {
    return <div className="py-12 text-center text-sm text-slate-400">Auditing live runtime hardening posture...</div>;
  }
  if (error || !data) {
    return (
      <div className="rounded-xl border border-rose-500/40 bg-rose-950/30 p-4 text-xs text-rose-200">
        Failed to load runtime hardening audit: {error || 'Unknown error'}
      </div>
    );
  }

  const crit = data.severity_counts?.CRITICAL || 0;
  const high = data.severity_counts?.HIGH || 0;
  const med = data.severity_counts?.MEDIUM || 0;
  const cliSecrets = data.check_counts?.['secret-in-cmdline'] || 0;

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <button
          onClick={() => setSevFilter('CRITICAL')}
          className="rounded-xl border border-rose-500/40 bg-rose-950/20 p-4 text-left transition hover:border-rose-400/70"
        >
          <div className="flex items-center justify-between text-xs uppercase tracking-wider text-rose-300">
            <span>Critical Misconfigs</span>
            <Bug className="h-4 w-4 text-rose-400" />
          </div>
          <div className="mt-2 text-3xl font-bold text-white">{crit}</div>
          <div className="mt-1 text-xs text-rose-200/80">Exposed debuggers, privileged pods, open DBs</div>
        </button>

        <button
          onClick={() => setSevFilter('HIGH')}
          className="rounded-xl border border-orange-500/35 bg-orange-950/15 p-4 text-left transition hover:border-orange-400/60"
        >
          <div className="flex items-center justify-between text-xs uppercase tracking-wider text-orange-300">
            <span>High Risk Hardening</span>
            <ShieldAlert className="h-4 w-4 text-orange-400" />
          </div>
          <div className="mt-2 text-3xl font-bold text-white">{high}</div>
          <div className="mt-1 text-xs text-slate-400">Root processes &amp; CLI credential leaks</div>
        </button>

        <button
          onClick={() => setSevFilter('MEDIUM')}
          className="rounded-xl border border-amber-500/30 bg-amber-950/15 p-4 text-left transition hover:border-amber-400/60"
        >
          <div className="flex items-center justify-between text-xs uppercase tracking-wider text-amber-300">
            <span>Medium Exposure</span>
            <AlertTriangle className="h-4 w-4 text-amber-400" />
          </div>
          <div className="mt-2 text-3xl font-bold text-white">{med}</div>
          <div className="mt-1 text-xs text-slate-400">Plaintext HTTP listeners without TLS</div>
        </button>

        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="flex items-center justify-between text-xs uppercase tracking-wider text-slate-400">
            <span>CLI Secret Alerts</span>
            <KeyRound className="h-4 w-4 text-fuchsia-400" />
          </div>
          <div className="mt-2 text-3xl font-bold text-white">{cliSecrets}</div>
          <div className="mt-1 text-xs text-slate-400">Scrubbed on-host before leaving node</div>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        {['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((sev) => (
          <button
            key={sev}
            onClick={() => setSevFilter(sev)}
            className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
              sevFilter === sev
                ? 'bg-indigo-600 text-white'
                : 'border border-slate-800 bg-slate-900 text-slate-300 hover:bg-slate-800'
            }`}
          >
            {sev}
          </button>
        ))}
      </div>

      <div className="space-y-3">
        {(data.findings || []).map((f) => (
          <div
            key={f.id}
            className={`rounded-xl border bg-slate-900/60 p-5 ${
              f.severity === 'CRITICAL' ? 'border-rose-500/45' : 'border-slate-800'
            }`}
          >
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={f.severity} />
                  <span className="rounded border border-slate-700 bg-slate-950 px-2 py-0.5 font-mono text-[11px] text-amber-300">
                    {CHECK_LABELS[f.check_id] || f.check_id}
                  </span>
                  <button
                    onClick={() => onSelectApp(f.app_id)}
                    className="font-semibold text-sm text-indigo-300 hover:underline"
                  >
                    {f.app_name}
                  </button>
                  <EnvBadge env={f.environment} />
                  <PlatformBadge platform={f.platform} />
                </div>
                <h4 className="text-sm font-semibold text-white">{f.title}</h4>
                <p className="text-xs leading-relaxed text-slate-300">{f.detail}</p>
              </div>
              <div className="text-right font-mono text-[11px] text-slate-400">
                <div>{f.hostname}</div>
                <div>
                  PID {f.pid} · {f.process_name}
                </div>
              </div>
            </div>
            <div className="mt-3 rounded-lg border border-emerald-500/25 bg-emerald-950/20 px-3.5 py-2 text-xs text-emerald-200">
              <strong className="text-emerald-300">Remediation:</strong> {f.remediation}
            </div>
          </div>
        ))}

        {(!data.findings || data.findings.length === 0) && (
          <div className="rounded-xl border border-emerald-500/30 bg-emerald-950/15 p-10 text-center text-sm text-emerald-300">
            <ShieldCheck className="mx-auto mb-2 h-6 w-6 text-emerald-400" />
            Zero runtime hardening misconfigurations found for this filter.
          </div>
        )}
      </div>
    </div>
  );
}
