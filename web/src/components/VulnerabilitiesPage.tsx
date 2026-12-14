import { useState } from 'react';
import { ChevronDown, ChevronRight, ExternalLink, FolderOpen, Search } from 'lucide-react';
import type { VulnerabilitySummary } from '../types';
import { EnvBadge, EPSSBadge, KEVBadge, PlatformBadge, ReachabilityBadge, SeverityBadge } from './Badges';

interface Props {
  vulns: VulnerabilitySummary[];
  onSelectApp: (appId: string) => void;
}

export function VulnerabilitiesPage({ vulns, onSelectApp }: Props) {
  const [search, setSearch] = useState('');
  const [sevFilter, setSevFilter] = useState('ALL');
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});

  const kevCount = vulns.filter((v) => v.is_kev).length;
  const exploitableCount = vulns.filter((v) => v.is_kev || (v.epss_score || 0) >= 0.1).length;

  const filtered = vulns.filter((v) => {
    if (sevFilter === 'KEV') {
      if (!v.is_kev) return false;
    } else if (sevFilter === 'EXPLOITABLE') {
      if (!v.is_kev && (v.epss_score || 0) < 0.1) return false;
    } else if (sevFilter !== 'ALL' && v.severity.toUpperCase() !== sevFilter) {
      return false;
    }
    if (search.trim()) {
      const q = search.toLowerCase();
      return (
        v.id.toLowerCase().includes(q) ||
        v.summary.toLowerCase().includes(q) ||
        (v.aliases || []).some((a) => a.toLowerCase().includes(q)) ||
        (v.blast_radius || []).some(
          (b) =>
            b.package_name.toLowerCase().includes(q) ||
            b.app_name.toLowerCase().includes(q) ||
            b.hostname.toLowerCase().includes(q)
        )
      );
    }
    return true;
  });

  const toggle = (id: string) => setExpanded((p) => ({ ...p, [id]: !p[id] }));

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[240px]">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search CVE ID, package (e.g. log4j, axios), or affected app..."
            className="w-full rounded-lg border border-slate-800 bg-slate-900 py-2 pl-9 pr-3 text-sm text-slate-100 placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
          />
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          {['ALL', 'EXPLOITABLE', 'KEV', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((sev) => (
            <button
              key={sev}
              onClick={() => setSevFilter(sev)}
              className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                sevFilter === sev
                  ? sev === 'KEV' || sev === 'EXPLOITABLE'
                    ? 'bg-rose-600 text-white'
                    : 'bg-indigo-600 text-white'
                  : sev === 'KEV' || sev === 'EXPLOITABLE'
                  ? 'border border-rose-500/40 bg-rose-950/30 text-rose-300 hover:bg-rose-900/40'
                  : 'border border-slate-800 bg-slate-900 text-slate-300 hover:bg-slate-800'
              }`}
            >
              {sev === 'KEV'
                ? `CISA KEV (${kevCount})`
                : sev === 'EXPLOITABLE'
                ? `Exploitable (${exploitableCount})`
                : sev}
            </button>
          ))}
        </div>
      </div>

      <div className="space-y-2.5">
        {filtered.map((v) => {
          const isOpen = !!expanded[v.id];
          return (
            <div
              key={v.id}
              className={`overflow-hidden rounded-xl border bg-slate-900/60 ${
                v.is_kev ? 'border-rose-500/40' : 'border-slate-800'
              }`}
            >
              <button
                onClick={() => toggle(v.id)}
                className="flex w-full items-start justify-between gap-4 px-5 py-4 text-left transition hover:bg-slate-800/40"
              >
                <div className="flex items-start gap-3">
                  <div className="mt-0.5">
                    {isOpen ? (
                      <ChevronDown className="h-4 w-4 text-slate-400" />
                    ) : (
                      <ChevronRight className="h-4 w-4 text-slate-400" />
                    )}
                  </div>
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={v.severity} score={v.cvss_score} />
                      {v.is_kev && <KEVBadge />}
                      <EPSSBadge score={v.epss_score} />
                      <ReachabilityBadge reachability={v.reachability} />
                      <span className="font-mono text-sm font-bold text-white">{v.id}</span>
                      {(v.aliases || []).map((a) => (
                        <span key={a} className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[11px] text-slate-400">
                          {a}
                        </span>
                      ))}
                    </div>
                    <p className="mt-1.5 text-sm text-slate-300">{v.summary}</p>
                  </div>
                </div>

                <div className="shrink-0 text-right text-xs">
                  <div className="font-semibold text-rose-300">
                    {v.affected_apps} app{v.affected_apps === 1 ? '' : 's'}
                  </div>
                  <div className="text-slate-500">
                    {v.affected_hosts} host{v.affected_hosts === 1 ? '' : 's'}
                  </div>
                </div>
              </button>

              {isOpen && (
                <div className="border-t border-slate-800 bg-slate-950/70 p-5 space-y-4">
                  {v.details && <p className="text-xs leading-relaxed text-slate-400">{v.details}</p>}

                  <div>
                    <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                      Org Blast Radius ({(v.blast_radius || []).length} affected deployments)
                    </h4>
                    <div className="overflow-x-auto rounded-lg border border-slate-800">
                      <table className="w-full text-left text-xs">
                        <thead className="border-b border-slate-800 bg-slate-900/80 uppercase text-slate-400">
                          <tr>
                            <th className="px-3 py-2">Application</th>
                            <th className="px-3 py-2">Host / Platform</th>
                            <th className="px-3 py-2">Affected Package</th>
                            <th className="px-3 py-2">Fix Version</th>
                            <th className="px-3 py-2">Served Folder</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/60">
                          {(v.blast_radius || []).map((b, idx) => (
                            <tr key={idx} className="hover:bg-slate-900/40">
                              <td className="px-3 py-2.5">
                                <button
                                  onClick={() => onSelectApp(b.app_id)}
                                  className="font-semibold text-indigo-300 hover:underline"
                                >
                                  {b.app_name}
                                </button>
                                <div className="mt-0.5 flex items-center gap-1.5">
                                  <EnvBadge env={b.environment} />
                                  <span className="text-[11px] text-slate-500">{b.team}</span>
                                </div>
                              </td>
                              <td className="px-3 py-2.5">
                                <div className="font-mono text-slate-200">{b.hostname}</div>
                                <div className="mt-0.5">
                                  <PlatformBadge platform={b.platform} />
                                </div>
                              </td>
                              <td className="px-3 py-2.5 font-mono">
                                <span className="text-rose-300">{b.package_name}</span>
                                <span className="text-slate-400">@{b.installed_version}</span>
                                <div className="text-[10px] text-slate-500">{b.ecosystem}</div>
                              </td>
                              <td className="px-3 py-2.5 font-mono text-emerald-400">
                                {b.fixed_version || '—'}
                              </td>
                              <td className="px-3 py-2.5 font-mono text-amber-300/90">
                                {b.source_dir ? (
                                  <span className="inline-flex items-center gap-1">
                                    <FolderOpen className="h-3 w-3 shrink-0" />
                                    {b.source_dir}
                                  </span>
                                ) : (
                                  <span className="text-slate-500">OS package</span>
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>

                  {v.references && v.references.length > 0 && (
                    <div className="flex flex-wrap items-center gap-3 pt-1 text-xs">
                      <span className="text-slate-500">References:</span>
                      {v.references.map((ref) => (
                        <a
                          key={ref}
                          href={ref}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-1 text-indigo-400 hover:text-indigo-300 hover:underline"
                        >
                          {ref.replace(/^https?:\/\//, '').slice(0, 48)}
                          <ExternalLink className="h-3 w-3" />
                        </a>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          );
        })}

        {filtered.length === 0 && (
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-10 text-center text-sm text-slate-500">
            No matching vulnerabilities found. Click "Sync CVEs" to query OSV.dev against your current SBOM inventory.
          </div>
        )}
      </div>
    </div>
  );
}
