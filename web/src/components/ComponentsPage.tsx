import { useEffect, useState } from 'react';
import { ChevronLeft, ChevronRight, Search } from 'lucide-react';
import { api } from '../api';
import type { ComponentView } from '../types';
import { EnvBadge, LicenseRiskBadge, SeverityBadge } from './Badges';

interface Props {
  onSelectApp: (appId: string) => void;
}

const PAGE_SIZE = 200;

export function ComponentsPage({ onSelectApp }: Props) {
  const [search, setSearch] = useState('');
  const [ecosystem, setEcosystem] = useState('');
  const [offset, setOffset] = useState(0);
  const [items, setItems] = useState<ComponentView[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    let cancelled = false;
    const t = setTimeout(() => {
      setLoading(true);
      api
        .listComponents({ q: search.trim(), ecosystem, limit: PAGE_SIZE, offset })
        .then((res) => {
          if (cancelled) return;
          setItems(Array.isArray(res) ? res : []);
          setError('');
        })
        .catch((e) => {
          if (cancelled) return;
          setError(String(e));
          setItems([]);
        })
        .finally(() => {
          if (!cancelled) setLoading(false);
        });
    }, 180);
    return () => {
      cancelled = true;
      clearTimeout(t);
    };
  }, [search, ecosystem, offset]);

  const ecosystems = [
    '',
    'Maven',
    'npm',
    'NuGet',
    'PyPI',
    'Go',
    'crates.io',
    'Packagist',
    'RubyGems',
    'Conan',
    'vcpkg',
    'Hex',
    'SwiftURL',
    'Red Hat',
    'Ubuntu',
    'Debian',
    'Alpine',
    'IBM-AIX-LPP',
    'IBM-SMP/E',
    'VMware-vSphere',
    'AWS-Lambda',
    'AWS-Lambda-Layer',
    'GCP-Cloud-Functions',
    'GCP-Cloud-Run',
    'Azure-Functions',
  ];

  const handleSearchChange = (val: string) => {
    setSearch(val);
    setOffset(0);
  };

  const handleEcosystemChange = (val: string) => {
    setEcosystem(val);
    setOffset(0);
  };

  const pageNum = Math.floor(offset / PAGE_SIZE) + 1;
  const hasNext = items.length === PAGE_SIZE;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[260px]">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
          <input
            type="text"
            value={search}
            onChange={(e) => handleSearchChange(e.target.value)}
            placeholder="Search any library, SPDX license, PURL, or served folder (e.g. log4j, openssl, AGPL-3.0-only)..."
            className="w-full rounded-lg border border-slate-800 bg-slate-900 py-2 pl-9 pr-3 text-sm text-slate-100 placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
          />
        </div>
        <select
          value={ecosystem}
          onChange={(e) => handleEcosystemChange(e.target.value)}
          className="rounded-lg border border-slate-800 bg-slate-900 px-3 py-2 text-xs text-slate-200 focus:border-indigo-500 focus:outline-none"
        >
          {ecosystems.map((e) => (
            <option key={e || 'all'} value={e}>
              {e ? `Ecosystem: ${e}` : 'All Ecosystems'}
            </option>
          ))}
        </select>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-950/30 p-4 text-xs text-rose-200">
          Failed to search SBOM components: {error}
        </div>
      )}

      <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/60">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 uppercase text-slate-400">
              <tr>
                <th className="px-4 py-3">Component</th>
                <th className="px-4 py-3">Version</th>
                <th className="px-4 py-3">Ecosystem</th>
                <th className="px-4 py-3">License</th>
                <th className="px-4 py-3">Application</th>
                <th className="px-4 py-3">Host / Folder</th>
                <th className="px-4 py-3">Risk</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {loading ? (
                <tr>
                  <td colSpan={7} className="px-4 py-8 text-center text-slate-500">
                    Searching SBOM inventory...
                  </td>
                </tr>
              ) : items.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-8 text-center text-slate-500">
                    No matching components found.
                  </td>
                </tr>
              ) : (
                items.map((c) => (
                  <tr key={c.id} className="hover:bg-slate-800/40">
                    <td className="px-4 py-2.5">
                      <div className="font-mono font-medium text-slate-100">{c.name}</div>
                      {c.purl && <div className="truncate max-w-xs font-mono text-[10px] text-slate-500">{c.purl}</div>}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-300">{c.version}</td>
                    <td className="px-4 py-2.5">
                      <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[11px] text-slate-300">
                        {c.ecosystem || c.type}
                      </span>
                    </td>
                    <td className="px-4 py-2.5">
                      <LicenseRiskBadge license={c.license} risk={c.license_risk} />
                    </td>
                    <td className="px-4 py-2.5">
                      <button
                        onClick={() => onSelectApp(c.app_id)}
                        className="font-semibold text-indigo-300 hover:underline"
                      >
                        {c.app_name}
                      </button>
                      <div className="mt-0.5">
                        <EnvBadge env={c.environment} />
                      </div>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-400">
                      <div className="text-slate-200">{c.hostname}</div>
                      <div className="text-[11px] text-slate-500">{c.source_dir || 'host OS'}</div>
                    </td>
                    <td className="px-4 py-2.5">
                      {c.vuln_count > 0 ? (
                        <div className="flex items-center gap-1.5">
                          <SeverityBadge severity={c.max_severity} />
                          <span className="font-mono text-slate-400">({c.vuln_count})</span>
                        </div>
                      ) : (
                        <span className="text-emerald-400/80">Clean</span>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
        {!loading && (offset > 0 || hasNext) && (
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-800 bg-slate-950/60 px-4 py-3 text-xs text-slate-400">
            <span>
              Page <strong className="font-mono text-slate-200">{pageNum}</strong> · showing{' '}
              <strong className="font-mono text-slate-200">
                {offset + 1}–{offset + items.length}
              </strong>
              {hasNext ? ' (more results available — refine search or advance page)' : ''}
            </span>
            <div className="flex items-center gap-2">
              <button
                onClick={() => setOffset((o) => Math.max(0, o - PAGE_SIZE))}
                disabled={offset === 0}
                className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 font-medium text-slate-200 hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-40"
              >
                <ChevronLeft className="h-3.5 w-3.5" /> Previous
              </button>
              <button
                onClick={() => setOffset((o) => o + PAGE_SIZE)}
                disabled={!hasNext}
                className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 font-medium text-slate-200 hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-40"
              >
                Next <ChevronRight className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
