import { Boxes, Cpu, Server, ShieldAlert, AlertTriangle, Layers, Clock } from 'lucide-react';
import type { CountItem, OverviewResponse } from '../types';
import { AgeBadge, EnvBadge, PlatformBadge, RuntimeBadge, ShadowBadge, VulnCountPills } from './Badges';

interface Props {
  data: OverviewResponse;
  onSelectApp: (appId: string) => void;
  onNavigate: (tab: string) => void;
}

function BarList({
  title,
  items,
  barColor,
  emptyText,
}: {
  title: string;
  items: CountItem[];
  barColor: string;
  emptyText: string;
}) {
  const max = Math.max(1, ...(items || []).map((i) => i.count));
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
      <h3 className="mb-4 text-sm font-semibold text-slate-200">{title}</h3>
      {!items || items.length === 0 ? (
        <p className="text-xs text-slate-500">{emptyText}</p>
      ) : (
        <div className="space-y-3">
          {items.map((item) => (
            <div key={item.label} className="space-y-1">
              <div className="flex items-center justify-between text-xs">
                <span className="truncate font-mono text-slate-300" title={item.label}>
                  {item.label}
                </span>
                <span className="ml-2 font-mono font-semibold text-slate-400">{item.count}</span>
              </div>
              <div className="h-2 w-full overflow-hidden rounded-full bg-slate-800">
                <div
                  className={`h-full rounded-full ${barColor}`}
                  style={{ width: `${Math.max(6, Math.round((item.count / max) * 100))}%` }}
                />
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export function OverviewPage({ data, onSelectApp, onNavigate }: Props) {
  const crit = data.severity_counts?.CRITICAL || 0;
  const high = data.severity_counts?.HIGH || 0;
  const med = data.severity_counts?.MEDIUM || 0;
  const low = data.severity_counts?.LOW || 0;

  return (
    <div className="space-y-6">
      {/* KPI Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-5">
        <button
          onClick={() => onNavigate('apps')}
          className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-left transition hover:border-indigo-500/40"
        >
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-xs font-medium uppercase tracking-wider">Applications</span>
            <Boxes className="h-4 w-4 text-indigo-400" />
          </div>
          <div className="mt-2 text-3xl font-bold text-white">{data.total_apps}</div>
          <div className="mt-1 text-xs text-slate-400">
            {(data.env_breakdown || []).map((e) => `${e.count} ${e.label}`).join(' · ') || 'No apps yet'}
          </div>
        </button>

        <button
          onClick={() => onNavigate('hosts')}
          className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-left transition hover:border-sky-500/40"
        >
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-xs font-medium uppercase tracking-wider">Hosts & Nodes</span>
            <Server className="h-4 w-4 text-sky-400" />
          </div>
          <div className="mt-2 text-3xl font-bold text-white">{data.total_hosts}</div>
          <div className="mt-1 text-xs text-slate-400">
            {(data.platform_breakdown || []).map((p) => `${p.count} ${p.label}`).join(' · ') || 'No hosts yet'}
          </div>
        </button>

        <button
          onClick={() => onNavigate('runtimes')}
          className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-left transition hover:border-emerald-500/40"
        >
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-xs font-medium uppercase tracking-wider">Live Processes</span>
            <Cpu className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-2 text-3xl font-bold text-white">{data.total_processes}</div>
          <div className="mt-1 text-xs text-slate-400">
            {(data.runtime_breakdown || []).length} runtime versions
          </div>
        </button>

        <button
          onClick={() => onNavigate('components')}
          className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-left transition hover:border-cyan-500/40"
        >
          <div className="flex items-center justify-between text-slate-400">
            <span className="text-xs font-medium uppercase tracking-wider">SBOM Libraries</span>
            <Layers className="h-4 w-4 text-cyan-400" />
          </div>
          <div className="mt-2 text-3xl font-bold text-white">{data.total_components}</div>
          <div className="mt-1 text-xs text-slate-400">OS, runtime & app deps</div>
        </button>

        <button
          onClick={() => onNavigate('vulnerabilities')}
          className="rounded-xl border border-rose-500/30 bg-rose-950/20 p-4 text-left transition hover:border-rose-500/60"
        >
          <div className="flex items-center justify-between text-rose-300">
            <span className="text-xs font-medium uppercase tracking-wider">Active CVEs</span>
            <ShieldAlert className="h-4 w-4 text-rose-400" />
          </div>
          <div className="mt-2 flex items-baseline gap-2">
            <span className="text-3xl font-bold text-white">{data.unique_cves}</span>
            {(data.kev_count || 0) > 0 && (
              <span className="rounded border border-rose-400/70 bg-rose-600/25 px-1.5 py-0.5 font-mono text-[10px] font-bold uppercase text-rose-200">
                {data.kev_count} KEV
              </span>
            )}
          </div>
          <div className="mt-1 flex items-center gap-2 font-mono text-xs">
            <span className="text-rose-400">{crit}C</span>
            <span className="text-orange-400">{high}H</span>
            <span className="text-amber-400">{med}M</span>
            <span className="text-sky-400">{low}L</span>
          </div>
        </button>
      </div>

      {/* Legacy, EOL, TLS, License & Shadow Software Alert Banner */}
      {((data.eol_processes || 0) > 0 ||
        (data.eol_hosts || 0) > 0 ||
        (data.shadow_processes || 0) > 0 ||
        (data.legacy_processes || 0) > 0 ||
        (data.expired_certs || 0) + (data.expiring_certs || 0) > 0 ||
        (data.high_risk_licenses || 0) > 0) && (
        <div className="flex w-full flex-wrap items-center justify-between gap-4 rounded-xl border border-amber-500/35 bg-gradient-to-r from-amber-950/35 via-rose-950/20 to-fuchsia-950/25 px-5 py-3.5 text-left">
          <div className="flex items-center gap-3">
            <Clock className="h-5 w-5 shrink-0 text-amber-400" />
            <div>
              <div className="text-xs font-bold uppercase tracking-wider text-amber-200">
                Legacy, End-of-Life &amp; Risk Radar
              </div>
              <div className="mt-0.5 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-300">
                <span>
                  <strong className="font-mono text-rose-300">{data.eol_processes || 0}</strong> EOL runtimes
                </span>
                <span>
                  <strong className="font-mono text-rose-300">{data.eol_hosts || 0}</strong> EOL hosts
                </span>
                <span>
                  <strong className="font-mono text-amber-300">{data.legacy_processes || 0}</strong> deployed &gt;1 yr ago
                </span>
                <span>
                  <strong className="font-mono text-fuchsia-300">{data.shadow_processes || 0}</strong> shadow / unmapped
                </span>
                {((data.expired_certs || 0) > 0 || (data.expiring_certs || 0) > 0) && (
                  <button
                    onClick={() => onNavigate('compliance')}
                    className="underline decoration-rose-400/50 underline-offset-2 hover:text-rose-200"
                  >
                    <strong className="font-mono text-rose-300">
                      {(data.expired_certs || 0) + (data.expiring_certs || 0)}
                    </strong>{' '}
                    TLS certs expired / expiring
                  </button>
                )}
                {(data.high_risk_licenses || 0) > 0 && (
                  <button
                    onClick={() => onNavigate('licenses')}
                    className="underline decoration-rose-400/50 underline-offset-2 hover:text-rose-200"
                  >
                    <strong className="font-mono text-rose-300">{data.high_risk_licenses}</strong> high-risk OSS
                    licenses
                  </button>
                )}
              </div>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {((data.expired_certs || 0) > 0 || (data.expiring_certs || 0) > 0) && (
              <button
                onClick={() => onNavigate('compliance')}
                className="rounded-lg border border-rose-500/35 bg-rose-950/30 px-2.5 py-1 text-xs font-semibold text-rose-200 hover:bg-rose-950/60"
              >
                TLS &amp; Compliance →
              </button>
            )}
            {(data.high_risk_licenses || 0) > 0 && (
              <button
                onClick={() => onNavigate('licenses')}
                className="rounded-lg border border-amber-500/35 bg-amber-950/30 px-2.5 py-1 text-xs font-semibold text-amber-200 hover:bg-amber-950/60"
              >
                License Risk →
              </button>
            )}
            <button
              onClick={() => onNavigate('legacy')}
              className="rounded-lg border border-amber-400/40 bg-amber-500/15 px-2.5 py-1 text-xs font-semibold text-amber-200 hover:bg-amber-500/25"
            >
              Open Legacy Radar →
            </button>
          </div>
        </div>
      )}

      {/* Landscape Breakdown Charts */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <BarList
          title="Live Runtime Versions"
          items={data.runtime_breakdown || []}
          barColor="bg-gradient-to-r from-indigo-500 to-cyan-400"
          emptyText="Run karon-agent to discover live runtimes."
        />
        <BarList
          title="Operating Systems"
          items={data.os_breakdown || []}
          barColor="bg-gradient-to-r from-emerald-500 to-teal-400"
          emptyText="No OS inventory reported yet."
        />
        <BarList
          title="Infrastructure Platforms"
          items={data.platform_breakdown || []}
          barColor="bg-gradient-to-r from-amber-500 to-orange-400"
          emptyText="No hosting platforms reported yet."
        />
      </div>

      {/* Top Risk Applications */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/60">
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 text-rose-400" />
            <h3 className="text-sm font-semibold text-slate-100">Highest-Risk Applications</h3>
          </div>
          <button
            onClick={() => onNavigate('apps')}
            className="text-xs font-medium text-indigo-400 hover:text-indigo-300"
          >
            View all applications →
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-800 text-xs uppercase text-slate-400">
              <tr>
                <th className="px-5 py-3">Application</th>
                <th className="px-5 py-3">Team / Owner</th>
                <th className="px-5 py-3">Runtimes</th>
                <th className="px-5 py-3">Platforms</th>
                <th className="px-5 py-3">CVEs</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {(data.top_vulnerable_apps || []).map((app) => (
                <tr
                  key={app.id}
                  onClick={() => onSelectApp(app.id)}
                  className="cursor-pointer transition hover:bg-slate-800/40"
                >
                  <td className="px-5 py-3.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-slate-100">{app.name}</span>
                      <EnvBadge env={app.environment} />
                      {app.has_eol && (
                        <span className="rounded border border-rose-500/40 bg-rose-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-rose-300">
                          EOL
                        </span>
                      )}
                      {app.has_shadow && <ShadowBadge />}
                      {(app.oldest_artifact_days || 0) >= 365 && <AgeBadge days={app.oldest_artifact_days} />}
                    </div>
                    {app.business_unit && (
                      <div className="mt-0.5 text-xs text-slate-500">{app.business_unit}</div>
                    )}
                  </td>
                  <td className="px-5 py-3.5 text-xs text-slate-300">
                    <div>{app.team || '—'}</div>
                    <div className="text-slate-500">{app.owner}</div>
                  </td>
                  <td className="px-5 py-3.5">
                    <div className="flex flex-wrap gap-1.5">
                      {(app.runtimes || []).map((rt) => (
                        <RuntimeBadge key={rt} label={rt} />
                      ))}
                    </div>
                  </td>
                  <td className="px-5 py-3.5">
                    <div className="flex flex-wrap gap-1.5">
                      {(app.platforms || []).map((pl) => (
                        <PlatformBadge key={pl} platform={pl} />
                      ))}
                    </div>
                  </td>
                  <td className="px-5 py-3.5">
                    <VulnCountPills counts={app.vuln_counts} />
                  </td>
                </tr>
              ))}
              {(!data.top_vulnerable_apps || data.top_vulnerable_apps.length === 0) && (
                <tr>
                  <td colSpan={5} className="px-5 py-8 text-center text-xs text-slate-500">
                    No applications registered yet. Start karon-agent or run karon-server with --seed-demo.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
