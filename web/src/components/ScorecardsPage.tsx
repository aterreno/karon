import { useEffect, useState } from 'react';
import { Award, Check, Code2, Copy, Download, GitBranch, TrendingDown, Users } from 'lucide-react';
import { api } from '../api';
import type { DailyMetricPoint, ScorecardsResponse } from '../types';
import { GradeBadge } from './Badges';

function TrendChart({ points }: { points: DailyMetricPoint[] }) {
  if (!points || points.length < 2) {
    return (
      <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-6 text-center text-xs text-slate-500">
        Trend chart populates automatically after 2+ daily snapshots are recorded.
      </div>
    );
  }

  const width = 760;
  const height = 190;
  const padL = 36;
  const padR = 20;
  const padT = 16;
  const padB = 28;
  const innerW = width - padL - padR;
  const innerH = height - padT - padB;

  const maxRisk = Math.max(
    5,
    ...points.map((p) => Math.max(p.unique_cves, p.eol_processes + p.eol_hosts, p.kev_count))
  );

  const xAt = (idx: number) => padL + (idx / Math.max(1, points.length - 1)) * innerW;
  const yScore = (score: number) => padT + innerH - (Math.min(100, Math.max(0, score)) / 100) * innerH;
  const yRisk = (val: number) => padT + innerH - (val / maxRisk) * innerH;

  const polyline = (coords: [number, number][]) =>
    coords.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(' ');

  const scoreLine = polyline(points.map((p, i) => [xAt(i), yScore(p.avg_hygiene_score)]));
  const cveLine = polyline(points.map((p, i) => [xAt(i), yRisk(p.unique_cves)]));
  const eolLine = polyline(points.map((p, i) => [xAt(i), yRisk(p.eol_processes + p.eol_hosts)]));

  const first = points[0];
  const last = points[points.length - 1];
  const scoreDelta = last.avg_hygiene_score - first.avg_hygiene_score;
  const cveDelta = last.unique_cves - first.unique_cves;
  const eolDelta = (last.eol_processes + last.eol_hosts) - (first.eol_processes + first.eol_hosts);

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex flex-wrap items-center gap-4">
          <span className="inline-flex items-center gap-1.5 text-emerald-300">
            <span className="h-2 w-2 rounded-full bg-emerald-400" />
            Hygiene Score ({last.avg_hygiene_score}/100{' '}
            <span className="font-mono text-[11px] opacity-80">
              {scoreDelta >= 0 ? `+${scoreDelta}` : scoreDelta}
            </span>
            )
          </span>
          <span className="inline-flex items-center gap-1.5 text-rose-300">
            <span className="h-2 w-2 rounded-full bg-rose-400" />
            Unique CVEs ({last.unique_cves}{' '}
            <span className="font-mono text-[11px] opacity-80">
              {cveDelta <= 0 ? cveDelta : `+${cveDelta}`}
            </span>
            )
          </span>
          <span className="inline-flex items-center gap-1.5 text-amber-300">
            <span className="h-2 w-2 rounded-full bg-amber-400" />
            EOL Runtimes + OS ({last.eol_processes + last.eol_hosts}{' '}
            <span className="font-mono text-[11px] opacity-80">
              {eolDelta <= 0 ? eolDelta : `+${eolDelta}`}
            </span>
            )
          </span>
        </div>
        <span className="font-mono text-[11px] text-slate-500">
          {first.date} → {last.date} ({points.length}d)
        </span>
      </div>

      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="h-48 w-full rounded-lg border border-slate-800/90 bg-slate-950/70"
        role="img"
        aria-label="Runtime Hygiene and Risk Burn-Down Trend Chart"
      >
        {[0, 25, 50, 75, 100].map((tick) => {
          const y = yScore(tick);
          return (
            <g key={tick}>
              <line x1={padL} x2={width - padR} y1={y} y2={y} stroke="#1e293b" strokeDasharray="3 3" />
              <text x={padL - 6} y={y + 3} textAnchor="end" fill="#64748b" fontSize="10" fontFamily="monospace">
                {tick}
              </text>
            </g>
          );
        })}

        <polyline fill="none" stroke="#f59e0b" strokeWidth="2" strokeDasharray="5 3" points={eolLine} />
        <polyline fill="none" stroke="#fb7185" strokeWidth="2" points={cveLine} />
        <polyline fill="none" stroke="#34d399" strokeWidth="2.5" points={scoreLine} />

        {points.map((p, i) => (
          <circle key={p.date} cx={xAt(i)} cy={yScore(p.avg_hygiene_score)} r="2.5" fill="#34d399" />
        ))}

        <text x={padL} y={height - 8} fill="#64748b" fontSize="10" fontFamily="monospace">
          {first.date}
        </text>
        <text x={width / 2} y={height - 8} textAnchor="middle" fill="#64748b" fontSize="10" fontFamily="monospace">
          {points[Math.floor(points.length / 2)].date}
        </text>
        <text x={width - padR} y={height - 8} textAnchor="end" fill="#64748b" fontSize="10" fontFamily="monospace">
          {last.date}
        </text>
      </svg>
    </div>
  );
}

export function ScorecardsPage() {
  const [data, setData] = useState<ScorecardsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [showDX, setShowDX] = useState(false);
  const [copiedDX, setCopiedDX] = useState(false);

  useEffect(() => {
    setLoading(true);
    api
      .getScorecards()
      .then((res) => {
        setData(res);
        setError('');
      })
      .catch((e) => setError(String(e)))
      .finally(() => setLoading(false));
  }, []);

  if (loading) {
    return <div className="py-12 text-center text-sm text-slate-400">Computing engineering team scorecards...</div>;
  }
  if (error || !data) {
    return (
      <div className="rounded-xl border border-rose-500/40 bg-rose-950/30 p-4 text-xs text-rose-200">
        Failed to load scorecards: {error || 'Unknown error'}
      </div>
    );
  }

  const teams = data.teams || [];
  const dxEntities = data.dx_catalog_preview || [];
  const avgProv =
    teams.length > 0
      ? Math.round(teams.reduce((sum, t) => sum + t.provenance_coverage_pct, 0) / teams.length)
      : 0;
  const dxJSON = JSON.stringify(
    {
      schema: 'dx.catalog.v1',
      source: 'karon-runtime-discovery',
      generated_at: data.generated_at,
      entities: dxEntities,
    },
    null,
    2
  );

  const copyDX = () => {
    navigator.clipboard?.writeText(dxJSON);
    setCopiedDX(true);
    setTimeout(() => setCopiedDX(false), 1800);
  };

  const downloadDX = () => {
    const blob = new Blob([dxJSON], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'karon-dx-catalog.json';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      {/* Executive KPI Header */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-xl border border-indigo-500/35 bg-gradient-to-br from-indigo-950/40 to-slate-900/70 p-4">
          <div className="flex items-center justify-between text-xs uppercase tracking-wider text-indigo-300">
            <span>Org Hygiene Grade</span>
            <Award className="h-4 w-4 text-indigo-400" />
          </div>
          <div className="mt-2 flex items-baseline gap-3">
            <span className="text-3xl font-bold text-white">{data.org_score}/100</span>
            <GradeBadge grade={data.org_grade} />
          </div>
          <div className="mt-1 text-xs text-slate-400">Weighted across KEV, EOL, TLS, shadow &amp; licenses</div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="flex items-center justify-between text-xs uppercase tracking-wider text-slate-400">
            <span>Engineering Teams</span>
            <Users className="h-4 w-4 text-cyan-400" />
          </div>
          <div className="mt-2 text-3xl font-bold text-white">{teams.length}</div>
          <div className="mt-1 text-xs text-slate-400">Ranked lowest score first for leadership triage</div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="flex items-center justify-between text-xs uppercase tracking-wider text-slate-400">
            <span>Git Provenance Coverage</span>
            <GitBranch className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-2 text-3xl font-bold text-white">{avgProv}%</div>
          <div className="mt-1 text-xs text-slate-400">Live prod workloads mapped to Git repo / SHA</div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="flex items-center justify-between text-xs uppercase tracking-wider text-slate-400">
            <span>DX / Backstage Ready</span>
            <Code2 className="h-4 w-4 text-amber-400" />
          </div>
          <div className="mt-2 text-3xl font-bold text-white">{dxEntities.length}</div>
          <div className="mt-1 text-xs text-slate-400">Services modeled for getdx.com &amp; Backstage</div>
        </div>
      </div>

      {/* 30-Day Burn-Down Trend */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
        <div className="mb-4 flex items-center gap-2">
          <TrendingDown className="h-4 w-4 text-emerald-400" />
          <h3 className="text-sm font-semibold text-white">30-Day Risk Burn-Down &amp; Hygiene Trend</h3>
        </div>
        <TrendChart points={data.trends || []} />
      </div>

      {/* Team Scorecards Table */}
      <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/60">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-5 py-4">
          <h3 className="text-sm font-semibold text-white">Per-Team Runtime Hygiene Scorecards</h3>
          <span className="text-xs text-slate-400">
            Click any application in Applications to export its Backstage{' '}
            <code className="text-slate-300">catalog-info.yaml</code>
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 uppercase text-slate-400">
              <tr>
                <th className="px-4 py-3">Team</th>
                <th className="px-4 py-3">Grade / Score</th>
                <th className="px-4 py-3">Apps</th>
                <th className="px-4 py-3">CISA KEV</th>
                <th className="px-4 py-3">EOL</th>
                <th className="px-4 py-3">TLS Alerts</th>
                <th className="px-4 py-3">Shadow</th>
                <th className="px-4 py-3">High-Risk Lic</th>
                <th className="px-4 py-3">Git Provenance</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {teams.map((t) => (
                <tr key={t.team} className="hover:bg-slate-800/35">
                  <td className="px-4 py-3">
                    <div className="font-semibold text-white">{t.team}</div>
                    {t.business_unit && <div className="text-[11px] text-slate-500">{t.business_unit}</div>}
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-2">
                      <GradeBadge grade={t.grade} score={t.score} />
                      <div className="hidden h-1.5 w-20 overflow-hidden rounded-full bg-slate-800 sm:block">
                        <div
                          className={`h-full rounded-full ${
                            t.score >= 80 ? 'bg-emerald-400' : t.score >= 60 ? 'bg-amber-400' : 'bg-rose-400'
                          }`}
                          style={{ width: `${t.score}%` }}
                        />
                      </div>
                    </div>
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-200">{t.app_count}</td>
                  <td className="px-4 py-3 font-mono">
                    <span className={t.kev_count > 0 ? 'font-bold text-rose-300' : 'text-slate-500'}>
                      {t.kev_count}
                    </span>
                  </td>
                  <td className="px-4 py-3 font-mono">
                    <span className={t.eol_count > 0 ? 'text-amber-300' : 'text-slate-500'}>{t.eol_count}</span>
                  </td>
                  <td className="px-4 py-3 font-mono">
                    <span className={t.expiring_certs > 0 ? 'text-rose-300' : 'text-slate-500'}>
                      {t.expiring_certs}
                    </span>
                  </td>
                  <td className="px-4 py-3 font-mono">
                    <span className={t.shadow_count > 0 ? 'text-fuchsia-300' : 'text-slate-500'}>
                      {t.shadow_count}
                    </span>
                  </td>
                  <td className="px-4 py-3 font-mono">
                    <span className={t.high_risk_licenses > 0 ? 'font-semibold text-rose-300' : 'text-slate-500'}>
                      {t.high_risk_licenses}
                    </span>
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-300">{t.provenance_coverage_pct}%</td>
                </tr>
              ))}
              {teams.length === 0 && (
                <tr>
                  <td colSpan={9} className="px-4 py-8 text-center text-slate-500">
                    No engineering teams found in your current RBAC scope yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* DX (getdx.com) Ready-to-Enable Catalog Payload Preview */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <h3 className="text-sm font-semibold text-white">DX (getdx.com) Catalog &amp; Scorecard Export</h3>
              <span className="rounded border border-cyan-500/35 bg-cyan-500/10 px-2 py-0.5 font-mono text-[10px] uppercase text-cyan-300">
                Live Push Ready (POST /api/v1/integrations/dx/sync)
              </span>
            </div>
            <p className="mt-1 text-xs text-slate-400">
              Preview or download DX service catalog &amp; runtime hygiene entities offline, or trigger live server-side
              push from the <strong>Slack &amp; ServiceNow</strong> integrations tab with{' '}
              <code className="text-slate-300">KARON_DX_API_TOKEN</code>.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={() => setShowDX((v) => !v)}
              className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
            >
              {showDX ? 'Hide JSON Preview' : 'Preview DX Payload'}
            </button>
            <button
              onClick={copyDX}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
            >
              {copiedDX ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
              {copiedDX ? 'Copied JSON' : 'Copy DX JSON'}
            </button>
            <button
              onClick={downloadDX}
              className="inline-flex items-center gap-1.5 rounded-lg border border-indigo-500/40 bg-indigo-600/20 px-3 py-1.5 text-xs font-semibold text-indigo-200 hover:bg-indigo-600/30"
            >
              <Download className="h-3.5 w-3.5" /> Download JSON
            </button>
          </div>
        </div>

        {showDX && (
          <pre className="mt-4 max-h-80 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-3.5 font-mono text-[11px] leading-relaxed text-emerald-300">
            {dxJSON}
          </pre>
        )}
      </div>
    </div>
  );
}
