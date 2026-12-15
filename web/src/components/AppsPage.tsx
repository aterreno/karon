import { useState } from 'react';
import { Search, ChevronRight } from 'lucide-react';
import type { AppSummary } from '../types';
import { AgeBadge, EnvBadge, PlatformBadge, RuntimeBadge, ShadowBadge, VulnCountPills } from './Badges';

interface Props {
  apps: AppSummary[];
  onSelectApp: (id: string) => void;
}

export function AppsPage({ apps, onSelectApp }: Props) {
  const [search, setSearch] = useState('');
  const [envFilter, setEnvFilter] = useState('all');

  const envs = Array.from(new Set(apps.map((a) => a.environment))).sort();

  const filtered = apps.filter((a) => {
    if (envFilter !== 'all' && a.environment !== envFilter) return false;
    if (search.trim()) {
      const q = search.toLowerCase();
      return (
        (a.name || '').toLowerCase().includes(q) ||
        (a.team || '').toLowerCase().includes(q) ||
        (a.business_unit || '').toLowerCase().includes(q) ||
        (a.runtimes || []).some((r) => (r || '').toLowerCase().includes(q))
      );
    }
    return true;
  });

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[240px]">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter by app name, team, business unit, or runtime..."
            className="w-full rounded-lg border border-slate-800 bg-slate-900 py-2 pl-9 pr-3 text-sm text-slate-100 placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
          />
        </div>
        <div className="flex items-center gap-1.5">
          <button
            onClick={() => setEnvFilter('all')}
            className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
              envFilter === 'all'
                ? 'bg-indigo-600 text-white'
                : 'border border-slate-800 bg-slate-900 text-slate-300 hover:bg-slate-800'
            }`}
          >
            All ({apps.length})
          </button>
          {envs.map((env) => (
            <button
              key={env}
              onClick={() => setEnvFilter(env)}
              className={`rounded-lg px-3 py-1.5 text-xs font-medium uppercase transition ${
                envFilter === env
                  ? 'bg-indigo-600 text-white'
                  : 'border border-slate-800 bg-slate-900 text-slate-300 hover:bg-slate-800'
              }`}
            >
              {env}
            </button>
          ))}
        </div>
      </div>

      <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/60">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-800 text-xs uppercase text-slate-400">
              <tr>
                <th className="px-5 py-3">Application</th>
                <th className="px-5 py-3">Ownership</th>
                <th className="px-5 py-3">Runtimes</th>
                <th className="px-5 py-3">Footprint</th>
                <th className="px-5 py-3">Vulnerabilities</th>
                <th className="px-4 py-3"></th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {filtered.map((app) => (
                <tr
                  key={app.id}
                  onClick={() => onSelectApp(app.id)}
                  className="cursor-pointer transition hover:bg-slate-800/40"
                >
                  <td className="px-5 py-4">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-white">{app.name}</span>
                      <EnvBadge env={app.environment} />
                      {app.criticality && (
                        <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] uppercase text-slate-400">
                          {app.criticality}
                        </span>
                      )}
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
                  <td className="px-5 py-4 text-xs">
                    <div className="font-medium text-slate-200">{app.team || '—'}</div>
                    <div className="text-slate-500">{app.owner || 'unassigned'}</div>
                  </td>
                  <td className="px-5 py-4">
                    <div className="flex flex-wrap gap-1.5">
                      {(app.runtimes || []).length > 0 ? (
                        app.runtimes.map((r) => <RuntimeBadge key={r} label={r} />)
                      ) : (
                        <span className="text-xs text-slate-500">none detected</span>
                      )}
                    </div>
                  </td>
                  <td className="px-5 py-4 text-xs text-slate-300">
                    <div className="flex flex-wrap items-center gap-1.5">
                      {(app.platforms || []).map((pl) => (
                        <PlatformBadge key={pl} platform={pl} />
                      ))}
                    </div>
                    <div className="mt-1 text-slate-500">
                      {app.host_count} host{app.host_count === 1 ? '' : 's'} · {app.process_count} proc · {app.component_count} libs
                    </div>
                  </td>
                  <td className="px-5 py-4">
                    <VulnCountPills counts={app.vuln_counts} />
                  </td>
                  <td className="px-4 py-4 text-right text-slate-500">
                    <ChevronRight className="h-4 w-4 inline" />
                  </td>
                </tr>
              ))}
              {filtered.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-5 py-10 text-center text-sm text-slate-500">
                    No matching applications found.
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
