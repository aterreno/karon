import { useState } from 'react';
import { ChevronDown, ChevronRight, FolderOpen } from 'lucide-react';
import type { RuntimeMatrixRow } from '../types';
import { AgeBadge, EnvBadge, EOLBadge, PlatformBadge, RuntimeBadge, ShadowBadge } from './Badges';

interface Props {
  rows: RuntimeMatrixRow[];
  onSelectApp: (appId: string) => void;
}

export function RuntimesPage({ rows, onSelectApp }: Props) {
  const [filter, setFilter] = useState('all');
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});

  const runtimes = Array.from(new Set(rows.map((r) => r.runtime))).sort();
  const filtered = filter === 'all' ? rows : rows.filter((r) => r.runtime === filter);

  const toggle = (key: string) => setExpanded((prev) => ({ ...prev, [key]: !prev[key] }));

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <button
          onClick={() => setFilter('all')}
          className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
            filter === 'all'
              ? 'bg-indigo-600 text-white'
              : 'border border-slate-800 bg-slate-900 text-slate-300 hover:bg-slate-800'
          }`}
        >
          All Runtimes ({rows.length} versions)
        </button>
        {runtimes.map((rt) => (
          <button
            key={rt}
            onClick={() => setFilter(rt)}
            className={`rounded-lg px-3 py-1.5 font-mono text-xs font-medium transition ${
              filter === rt
                ? 'bg-indigo-600 text-white'
                : 'border border-slate-800 bg-slate-900 text-slate-300 hover:bg-slate-800'
            }`}
          >
            {rt}
          </button>
        ))}
      </div>

      <div className="space-y-2.5">
        {filtered.map((row) => {
          const key = `${row.runtime}@${row.runtime_version}`;
          const isOpen = !!expanded[key];
          return (
            <div key={key} className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/60">
              <button
                onClick={() => toggle(key)}
                className="flex w-full flex-wrap items-center justify-between gap-3 px-5 py-4 text-left transition hover:bg-slate-800/40"
              >
                <div className="flex items-center gap-3">
                  {isOpen ? (
                    <ChevronDown className="h-4 w-4 text-slate-400" />
                  ) : (
                    <ChevronRight className="h-4 w-4 text-slate-400" />
                  )}
                  <RuntimeBadge label={`${row.runtime} ${row.runtime_version || 'unknown'}`} />
                  <EOLBadge status={row.eol_status} date={row.eol_date} />
                  <span className="text-xs text-slate-400">
                    {row.instance_count} live process{row.instance_count === 1 ? '' : 'es'} across{' '}
                    <strong className="text-slate-200">{row.app_count}</strong> app{row.app_count === 1 ? '' : 's'} /{' '}
                    <strong className="text-slate-200">{row.host_count}</strong> host{row.host_count === 1 ? '' : 's'}
                  </span>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {(row.apps || []).slice(0, 4).map((a) => (
                    <span key={a} className="rounded bg-slate-800 px-2 py-0.5 text-[11px] text-slate-300">
                      {a}
                    </span>
                  ))}
                  {(row.apps || []).length > 4 && (
                    <span className="text-xs text-slate-500">+{row.apps.length - 4} more</span>
                  )}
                </div>
              </button>

              {isOpen && (
                <div className="border-t border-slate-800 bg-slate-950/60 p-4">
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <thead className="border-b border-slate-800 uppercase text-slate-500">
                        <tr>
                          <th className="pb-2 pr-4">Application</th>
                          <th className="pb-2 pr-4">Host / Platform</th>
                          <th className="pb-2 pr-4">PID / Framework</th>
                          <th className="pb-2 pr-4">Served Folder</th>
                          <th className="pb-2">Entrypoint / Detail</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800/60">
                        {(row.processes || []).map((p) => (
                          <tr key={p.id} className="hover:bg-slate-900/50">
                            <td className="py-2.5 pr-4">
                              <button
                                onClick={() => onSelectApp(p.app_id)}
                                className="font-semibold text-indigo-300 hover:text-indigo-200 hover:underline"
                              >
                                {p.app_name}
                              </button>
                              <div className="mt-0.5 flex flex-wrap items-center gap-1">
                                <EnvBadge env={p.environment} />
                                {p.is_unmapped && <ShadowBadge />}
                                <AgeBadge days={p.artifact_age_days} />
                              </div>
                            </td>
                            <td className="py-2.5 pr-4">
                              <div className="font-mono text-slate-200">{p.hostname}</div>
                              <div className="mt-1 flex items-center gap-1.5">
                                <PlatformBadge platform={p.platform} />
                                <span className="text-[11px] text-slate-500">{p.os_name}</span>
                              </div>
                            </td>
                            <td className="py-2.5 pr-4 font-mono">
                              <div className="text-slate-300">PID {p.pid}</div>
                              {p.framework && <div className="text-indigo-300">{p.framework}</div>}
                            </td>
                            <td className="py-2.5 pr-4">
                              <div className="flex items-center gap-1.5 font-mono text-amber-300">
                                <FolderOpen className="h-3.5 w-3.5 shrink-0" />
                                <span className="break-all">{p.served_dir || p.cwd || '—'}</span>
                              </div>
                            </td>
                            <td className="py-2.5 font-mono text-slate-400">
                              <div>{p.entrypoint || p.name}</div>
                              {p.runtime_detail && (
                                <div className="text-[11px] text-slate-500">{p.runtime_detail}</div>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>
          );
        })}
        {filtered.length === 0 && (
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-10 text-center text-sm text-slate-500">
            No live runtimes discovered yet.
          </div>
        )}
      </div>
    </div>
  );
}
