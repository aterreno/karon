import { useEffect, useState } from 'react';
import { AlertTriangle, CheckCircle2, Scale, ShieldAlert } from 'lucide-react';
import { api } from '../api';
import type { LicenseSummaryResponse } from '../types';
import { EnvBadge, LicenseRiskBadge } from './Badges';

interface Props {
  onSelectApp: (appId: string) => void;
}

const RISK_FILTERS = [
  { id: '', label: 'All Licensed' },
  { id: 'high', label: 'High Risk (AGPL / GPL / BSL / SSPL)' },
  { id: 'medium', label: 'Medium Risk (LGPL / MPL / EPL)' },
  { id: 'low', label: 'Low Risk (MIT / Apache / BSD)' },
];

export function LicensesPage({ onSelectApp }: Props) {
  const [riskFilter, setRiskFilter] = useState('');
  const [data, setData] = useState<LicenseSummaryResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    setLoading(true);
    api
      .getLicenses(riskFilter)
      .then((res) => {
        setData(res);
        setError('');
      })
      .catch((e) => setError(String(e)))
      .finally(() => setLoading(false));
  }, [riskFilter]);

  if (loading && !data) {
    return <div className="py-12 text-center text-sm text-slate-400">Scanning SBOM SPDX license inventory...</div>;
  }
  if (error || !data) {
    return (
      <div className="rounded-xl border border-rose-500/40 bg-rose-950/30 p-4 text-xs text-rose-200">
        Failed to load license governance data: {error || 'Unknown error'}
      </div>
    );
  }

  const highCount = data.risk_counts?.high || 0;
  const medCount = data.risk_counts?.medium || 0;
  const lowCount = data.risk_counts?.low || 0;
  const coverage =
    data.total_components > 0 ? Math.round((data.licensed_components / data.total_components) * 100) : 0;
  const maxTop = Math.max(1, ...(data.top_licenses || []).map((l) => l.count));

  return (
    <div className="space-y-6">
      {/* KPI Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <button
          onClick={() => setRiskFilter('high')}
          className="rounded-xl border border-rose-500/40 bg-rose-950/20 p-4 text-left transition hover:border-rose-400/70"
        >
          <div className="flex items-center justify-between text-xs uppercase tracking-wider text-rose-300">
            <span>High Risk Licenses</span>
            <ShieldAlert className="h-4 w-4 text-rose-400" />
          </div>
          <div className="mt-2 text-3xl font-bold text-white">{highCount}</div>
          <div className="mt-1 text-xs text-rose-200/80">AGPL, GPL, SSPL, BSL (legal review)</div>
        </button>

        <button
          onClick={() => setRiskFilter('medium')}
          className="rounded-xl border border-amber-500/35 bg-amber-950/15 p-4 text-left transition hover:border-amber-400/60"
        >
          <div className="flex items-center justify-between text-xs uppercase tracking-wider text-amber-300">
            <span>Weak Copyleft</span>
            <AlertTriangle className="h-4 w-4 text-amber-400" />
          </div>
          <div className="mt-2 text-3xl font-bold text-white">{medCount}</div>
          <div className="mt-1 text-xs text-slate-400">LGPL, MPL, EPL (check static bundling)</div>
        </button>

        <button
          onClick={() => setRiskFilter('low')}
          className="rounded-xl border border-emerald-500/30 bg-emerald-950/15 p-4 text-left transition hover:border-emerald-400/60"
        >
          <div className="flex items-center justify-between text-xs uppercase tracking-wider text-emerald-300">
            <span>Permissive OSS</span>
            <CheckCircle2 className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-2 text-3xl font-bold text-white">{lowCount}</div>
          <div className="mt-1 text-xs text-slate-400">MIT, Apache-2.0, BSD, ISC</div>
        </button>

        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="flex items-center justify-between text-xs uppercase tracking-wider text-slate-400">
            <span>SPDX Coverage</span>
            <Scale className="h-4 w-4 text-indigo-400" />
          </div>
          <div className="mt-2 text-3xl font-bold text-white">{coverage}%</div>
          <div className="mt-1 text-xs text-slate-400">
            {data.licensed_components} of {data.total_components} app libraries classified
          </div>
        </div>
      </div>

      {/* Top Licenses Breakdown */}
      {(data.top_licenses || []).length > 0 && (
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
          <h3 className="mb-4 text-sm font-semibold text-white">Top SPDX Licenses Across Live Production SBOMs</h3>
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
            {(data.top_licenses || []).map((item) => (
              <div key={item.label} className="space-y-1">
                <div className="flex items-center justify-between text-xs">
                  <span className="truncate font-mono text-slate-200">{item.label}</span>
                  <span className="font-mono font-semibold text-slate-400">{item.count}</span>
                </div>
                <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                  <div
                    className="h-full rounded-full bg-gradient-to-r from-indigo-500 to-cyan-400"
                    style={{ width: `${Math.max(8, Math.round((item.count / maxTop) * 100))}%` }}
                  />
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Filter Bar & Findings Table */}
      <div className="flex flex-wrap items-center gap-2">
        {RISK_FILTERS.map((f) => (
          <button
            key={f.id || 'all'}
            onClick={() => setRiskFilter(f.id)}
            className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
              riskFilter === f.id
                ? 'bg-indigo-600 text-white'
                : 'border border-slate-800 bg-slate-900 text-slate-300 hover:bg-slate-800'
            }`}
          >
            {f.label}
          </button>
        ))}
      </div>

      <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/60">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 uppercase text-slate-400">
              <tr>
                <th className="px-4 py-3">License &amp; Risk</th>
                <th className="px-4 py-3">Package</th>
                <th className="px-4 py-3">Application</th>
                <th className="px-4 py-3">Team</th>
                <th className="px-4 py-3">Legal / Supply-Chain Note</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {(data.findings || []).map((f, idx) => (
                <tr key={`${f.app_id}-${f.package_name}-${idx}`} className="hover:bg-slate-800/35">
                  <td className="px-4 py-3">
                    <LicenseRiskBadge license={f.license} risk={f.risk} />
                  </td>
                  <td className="px-4 py-3">
                    <div className="font-mono font-medium text-slate-100">
                      {f.package_name}@{f.version}
                    </div>
                    <div className="font-mono text-[10px] text-slate-500">
                      {f.ecosystem} {f.source_dir ? `· ${f.source_dir}` : ''}
                    </div>
                  </td>
                  <td className="px-4 py-3">
                    <button
                      onClick={() => onSelectApp(f.app_id)}
                      className="font-semibold text-indigo-300 hover:underline"
                    >
                      {f.app_name}
                    </button>
                    <div className="mt-0.5">
                      <EnvBadge env={f.environment} />
                    </div>
                  </td>
                  <td className="px-4 py-3 text-slate-300">{f.team || '—'}</td>
                  <td className="px-4 py-3 text-slate-300">{f.reason}</td>
                </tr>
              ))}
              {(!data.findings || data.findings.length === 0) && (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-center text-slate-500">
                    No libraries matched this license risk filter.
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
