import { useEffect, useState } from 'react';
import { Activity, AlertTriangle, CheckCircle2, Lock, Radio, Server, ShieldAlert } from 'lucide-react';
import { api } from '../api';
import type { AgentFleetSummary, HostSummary } from '../types';
import { EOLBadge, PlatformBadge, RuntimeBadge } from './Badges';

interface Props {
  hosts: HostSummary[];
}

export function HostsPage({ hosts }: Props) {
  const [subTab, setSubTab] = useState<'hosts' | 'agents'>('hosts');
  const [platform, setPlatform] = useState('all');
  const [fleet, setFleet] = useState<AgentFleetSummary | null>(null);
  const [fleetLoading, setFleetLoading] = useState(true);
  const [fleetError, setFleetError] = useState('');

  useEffect(() => {
    let cancelled = false;
    setFleetLoading(true);
    setFleetError('');
    api
      .getAgentFleet()
      .then((res) => {
        if (!cancelled) setFleet(res);
      })
      .catch((e) => {
        if (!cancelled) {
          setFleet(null);
          setFleetError(String(e));
        }
      })
      .finally(() => {
        if (!cancelled) setFleetLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [hosts.length]);

  const platforms = Array.from(new Set(hosts.map((h) => h.platform).filter(Boolean))).sort();
  const filtered = platform === 'all' ? hosts : hosts.filter((h) => h.platform === platform);
  const expiringMTLS = (fleet?.mtls_expiring_soon || 0) + (fleet?.mtls_expired || 0);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex rounded-xl border border-slate-800 bg-slate-900/80 p-1">
          <button
            onClick={() => setSubTab('hosts')}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
              subTab === 'hosts' ? 'bg-indigo-600 text-white' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <Server className="h-3.5 w-3.5" /> Infrastructure Hosts ({hosts.length})
          </button>
          <button
            onClick={() => setSubTab('agents')}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
              subTab === 'agents' ? 'bg-indigo-600 text-white' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <Radio className="h-3.5 w-3.5" /> Connected Agents &amp; mTLS ({fleet?.total_agents ?? 0})
            {expiringMTLS > 0 && (
              <span className="rounded-full bg-amber-500/20 px-1.5 py-0.5 font-mono text-[10px] text-amber-300">
                {expiringMTLS} cert alert
              </span>
            )}
          </button>
        </div>
      </div>

      {subTab === 'agents' ? (
        <div className="space-y-4">
          {fleetError && (
            <div className="rounded-xl border border-rose-500/40 bg-rose-950/30 p-4 text-xs text-rose-200">
              Failed to load connected agent fleet: {fleetError}
            </div>
          )}
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
              <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">Online Agents</div>
              <div className="mt-1 flex items-baseline gap-2">
                <span className="font-mono text-2xl font-bold text-emerald-400">{fleet?.online_agents ?? 0}</span>
                <span className="text-xs text-slate-500">/ {fleet?.total_agents ?? 0}</span>
              </div>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
              <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">Stale / Offline</div>
              <div className="mt-1 font-mono text-2xl font-bold text-amber-300">
                {(fleet?.stale_agents ?? 0) + (fleet?.offline_agents ?? 0)}
              </div>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
              <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">mTLS Verified</div>
              <div className="mt-1 font-mono text-2xl font-bold text-indigo-300">{fleet?.mtls_authenticated ?? 0}</div>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
              <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">
                mTLS Certs ≤30d / Expired
              </div>
              <div
                className={`mt-1 font-mono text-2xl font-bold ${
                  expiringMTLS > 0 ? 'text-rose-400' : 'text-emerald-400'
                }`}
              >
                {expiringMTLS}
              </div>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
              <div className="text-[11px] font-medium uppercase tracking-wider text-slate-400">Version Drift</div>
              <div
                className={`mt-1 font-mono text-2xl font-bold ${
                  (fleet?.version_drift_agents ?? 0) > 0 ? 'text-amber-300' : 'text-slate-200'
                }`}
              >
                {fleet?.version_drift_agents ?? 0}
              </div>
            </div>
          </div>

          <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/60">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 bg-slate-950/70 text-[11px] uppercase tracking-wider text-slate-400">
                <tr>
                  <th className="px-4 py-3">Agent &amp; Host</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Version</th>
                  <th className="px-4 py-3">mTLS Client Identity &amp; Expiry</th>
                  <th className="px-4 py-3">Scanner</th>
                  <th className="px-4 py-3 text-right">Sweeps</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {(fleet?.agents || []).map((a) => (
                  <tr key={a.agent_id} className="hover:bg-slate-800/30">
                    <td className="px-4 py-3">
                      <div className="font-mono font-semibold text-white">{a.agent_id}</div>
                      <div className="mt-0.5 flex items-center gap-2 text-[11px] text-slate-400">
                        <span>{a.hostname}</span>
                        <PlatformBadge platform={a.platform} />
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      {a.status === 'online' ? (
                        <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] font-medium text-emerald-300">
                          <CheckCircle2 className="h-3 w-3" /> Online
                        </span>
                      ) : a.status === 'stale' ? (
                        <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[11px] font-medium text-amber-300">
                          <AlertTriangle className="h-3 w-3" /> Stale
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 rounded-full border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 text-[11px] font-medium text-rose-300">
                          <ShieldAlert className="h-3 w-3" /> Offline
                        </span>
                      )}
                    </td>
                    <td className="px-4 py-3 font-mono">
                      <span className={a.version_drift ? 'text-amber-300' : 'text-slate-200'}>
                        v{a.agent_version || '—'}
                      </span>
                      {a.version_drift && (
                        <span className="ml-1.5 rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] text-amber-300">
                          drift
                        </span>
                      )}
                    </td>
                    <td className="px-4 py-3">
                      {a.mtls_cn ? (
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="inline-flex items-center gap-1 font-mono text-indigo-300">
                            <Lock className="h-3 w-3" /> {a.mtls_cn}
                          </span>
                          {a.mtls_status === 'expired' && (
                            <span className="rounded border border-rose-500/40 bg-rose-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-rose-300">
                              EXPIRED
                            </span>
                          )}
                          {a.mtls_status === 'expiring_soon' && (
                            <span className="rounded border border-amber-500/40 bg-amber-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-amber-300">
                              Expires in {a.mtls_days_remaining}d
                            </span>
                          )}
                          {a.mtls_status === 'valid' && a.mtls_days_remaining !== undefined && (
                            <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] text-emerald-300">
                              {a.mtls_days_remaining}d left
                            </span>
                          )}
                        </div>
                      ) : (
                        <span className="text-slate-500">Bearer / open</span>
                      )}
                    </td>
                    <td className="px-4 py-3 text-slate-300">
                      <div className="flex items-center gap-1.5">
                        <Activity className="h-3 w-3 text-slate-500" />
                        <span>{a.syft_available ? `Syft ${a.syft_version || ''}`.trim() : 'Native'}</span>
                        <span className="font-mono text-[11px] text-slate-500">({a.last_duration_ms}ms)</span>
                      </div>
                    </td>
                    <td className="px-4 py-3 text-right font-mono text-slate-300">{a.snapshot_count}</td>
                  </tr>
                ))}
                {fleetLoading && !fleet ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-8 text-center text-slate-500">
                      Loading connected agent heartbeats...
                    </td>
                  </tr>
                ) : (!fleet || (fleet.agents || []).length === 0) ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-8 text-center text-slate-500">
                      No agent heartbeats recorded yet. Connect a host or daemon to see live agent health and mTLS
                      expiry status.
                    </td>
                  </tr>
                ) : null}
              </tbody>
            </table>
          </div>
        </div>
      ) : (
        <>
          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={() => setPlatform('all')}
              className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                platform === 'all'
                  ? 'bg-indigo-600 text-white'
                  : 'border border-slate-800 bg-slate-900 text-slate-300 hover:bg-slate-800'
              }`}
            >
              All Platforms ({hosts.length})
            </button>
            {platforms.map((pl) => (
              <button
                key={pl}
                onClick={() => setPlatform(pl)}
                className={`rounded-lg px-3 py-1.5 font-mono text-xs font-medium transition ${
                  platform === pl
                    ? 'bg-indigo-600 text-white'
                    : 'border border-slate-800 bg-slate-900 text-slate-300 hover:bg-slate-800'
                }`}
              >
                {pl}
              </button>
            ))}
          </div>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            {filtered.map((h) => (
              <div key={h.id} className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="flex items-center gap-2">
                      <h3 className="font-mono text-sm font-bold text-white">{h.hostname}</h3>
                      <PlatformBadge platform={h.platform} />
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-slate-300">
                      <span>
                        {h.os_name} {h.os_version}
                      </span>
                      <EOLBadge status={h.os_eol_status} date={h.os_eol_date} />
                    </div>
                  </div>
                  {h.vuln_count > 0 ? (
                    <span className="rounded-md border border-rose-500/40 bg-rose-500/15 px-2 py-0.5 font-mono text-xs font-semibold text-rose-300">
                      {h.vuln_count} CVEs
                    </span>
                  ) : (
                    <span className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-xs text-emerald-300">
                      Clean
                    </span>
                  )}
                </div>

                <div className="mt-3 grid grid-cols-2 gap-2 rounded-lg bg-slate-950/70 p-3 text-xs">
                  <div>
                    <span className="text-slate-500">Kernel:</span>{' '}
                    <span className="font-mono text-slate-300">{h.kernel_version || '—'}</span>
                  </div>
                  <div>
                    <span className="text-slate-500">Arch:</span>{' '}
                    <span className="font-mono text-slate-300">{h.arch}</span>
                  </div>
                  <div>
                    <span className="text-slate-500">Specs:</span>{' '}
                    <span className="text-slate-300">
                      {(h.cpus ?? 0) > 0 || (h.memory_mb ?? 0) > 0
                        ? `${h.cpus ?? 0} vCPU · ${((h.memory_mb ?? 0) / 1024).toFixed(1)} GB`
                        : 'Serverless (managed)'}
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-500">IPs:</span>{' '}
                    <span className="font-mono text-slate-300">{(h.ip_addresses || []).join(', ') || '—'}</span>
                  </div>
                  {h.k8s_namespace && (
                    <div className="col-span-2">
                      <span className="text-slate-500">K8s Pod:</span>{' '}
                      <span className="font-mono text-sky-300">
                        {h.k8s_namespace}/{h.k8s_pod}
                      </span>
                      {h.k8s_node && <span className="ml-2 text-slate-500">({h.k8s_node})</span>}
                    </div>
                  )}
                </div>

                <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap gap-1.5">
                    {(h.runtimes || []).map((r) => (
                      <RuntimeBadge key={r} label={r} />
                    ))}
                    {(!h.runtimes || h.runtimes.length === 0) && (
                      <span className="text-xs text-slate-500">No active runtimes</span>
                    )}
                  </div>
                  <span className="text-[11px] text-slate-500">
                    {h.app_count} app · {h.process_count} proc
                  </span>
                </div>
              </div>
            ))}
          </div>
          {filtered.length === 0 && (
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-10 text-center text-sm text-slate-500">
              No hosts matched this platform filter in your current scope.
            </div>
          )}
        </>
      )}
    </div>
  );
}
