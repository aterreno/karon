import { useState } from 'react';
import { Clock, FolderOpen, Ghost, AlertOctagon, ArrowUpRight } from 'lucide-react';
import type { ProcessView } from '../types';
import { AgeBadge, EnvBadge, EOLBadge, PlatformBadge, RuntimeBadge, ShadowBadge } from './Badges';

interface Props {
  items: ProcessView[];
  onSelectApp: (appId: string) => void;
}

export function LegacyRadarPage({ items, onSelectApp }: Props) {
  const [mode, setMode] = useState<'all' | 'eol' | 'stale' | 'shadow'>('all');

  const eolCount = items.filter((p) => p.eol_status === 'eol' || p.os_eol_status === 'eol').length;
  const staleCount = items.filter((p) => (p.artifact_age_days || 0) >= 365).length;
  const shadowCount = items.filter((p) => p.is_unmapped).length;

  const filtered = items.filter((p) => {
    if (mode === 'eol') return p.eol_status === 'eol' || p.os_eol_status === 'eol';
    if (mode === 'stale') return (p.artifact_age_days || 0) >= 365;
    if (mode === 'shadow') return !!p.is_unmapped;
    return true;
  });

  return (
    <div className="space-y-5">
      {/* Summary Callout */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <button
          onClick={() => setMode(mode === 'eol' ? 'all' : 'eol')}
          className={`rounded-xl border p-4 text-left transition ${
            mode === 'eol'
              ? 'border-rose-500/60 bg-rose-950/30'
              : 'border-slate-800 bg-slate-900/60 hover:border-rose-500/40'
          }`}
        >
          <div className="flex items-center justify-between text-xs text-rose-300">
            <span className="font-semibold uppercase tracking-wider">End-of-Life Workloads</span>
            <AlertOctagon className="h-4 w-4 text-rose-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-white">{eolCount}</div>
          <div className="mt-1 text-xs text-slate-400">Running unsupported runtimes or OSes</div>
        </button>

        <button
          onClick={() => setMode(mode === 'stale' ? 'all' : 'stale')}
          className={`rounded-xl border p-4 text-left transition ${
            mode === 'stale'
              ? 'border-amber-500/60 bg-amber-950/30'
              : 'border-slate-800 bg-slate-900/60 hover:border-amber-500/40'
          }`}
        >
          <div className="flex items-center justify-between text-xs text-amber-300">
            <span className="font-semibold uppercase tracking-wider">Deployed &gt;1 Year Ago</span>
            <Clock className="h-4 w-4 text-amber-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-white">{staleCount}</div>
          <div className="mt-1 text-xs text-slate-400">Untouched legacy artifacts still serving</div>
        </button>

        <button
          onClick={() => setMode(mode === 'shadow' ? 'all' : 'shadow')}
          className={`rounded-xl border p-4 text-left transition ${
            mode === 'shadow'
              ? 'border-fuchsia-500/60 bg-fuchsia-950/30'
              : 'border-slate-800 bg-slate-900/60 hover:border-fuchsia-500/40'
          }`}
        >
          <div className="flex items-center justify-between text-xs text-fuchsia-300">
            <span className="font-semibold uppercase tracking-wider">Shadow / Unmapped</span>
            <Ghost className="h-4 w-4 text-fuchsia-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-white">{shadowCount}</div>
          <div className="mt-1 text-xs text-slate-400">Live processes outside configured app rules</div>
        </button>
      </div>

      {/* Filter Bar */}
      <div className="flex flex-wrap items-center gap-2">
        {[
          { id: 'all', label: `All Flagged (${items.length})` },
          { id: 'eol', label: `End-of-Life (${eolCount})` },
          { id: 'stale', label: `Legacy >1yr (${staleCount})` },
          { id: 'shadow', label: `Shadow / Unmapped (${shadowCount})` },
        ].map((f) => (
          <button
            key={f.id}
            onClick={() => setMode(f.id as typeof mode)}
            className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
              mode === f.id
                ? 'bg-indigo-600 text-white'
                : 'border border-slate-800 bg-slate-900 text-slate-300 hover:bg-slate-800'
            }`}
          >
            {f.label}
          </button>
        ))}
      </div>

      {/* Flagged Workloads List */}
      <div className="space-y-3">
        {filtered.map((p) => (
          <div
            key={p.id}
            className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 transition hover:border-slate-700"
          >
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="space-y-1.5">
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    onClick={() => onSelectApp(p.app_id)}
                    className="inline-flex items-center gap-1 text-sm font-bold text-white hover:text-indigo-300"
                  >
                    {p.app_name} <ArrowUpRight className="h-3.5 w-3.5 text-slate-500" />
                  </button>
                  <EnvBadge env={p.environment} />
                  {p.is_unmapped && <ShadowBadge />}
                  <AgeBadge days={p.artifact_age_days} />
                </div>
                <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
                  <span>{p.business_unit || 'Unassigned domain'}</span>
                  <span>·</span>
                  <span>Team: <strong className="text-slate-300">{p.team || 'unassigned'}</strong></span>
                  <span>·</span>
                  <span className="font-mono text-slate-300">{p.hostname}</span>
                  <PlatformBadge platform={p.platform} />
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <RuntimeBadge label={`${p.runtime} ${p.runtime_version}`.trim()} />
                <EOLBadge status={p.eol_status} date={p.eol_date} />
              </div>
            </div>

            <div className="mt-3 grid grid-cols-1 gap-3 rounded-lg bg-slate-950/75 p-3 text-xs md:grid-cols-3">
              <div>
                <div className="flex items-center gap-1 text-[10px] font-semibold uppercase tracking-wider text-amber-400">
                  <FolderOpen className="h-3 w-3" /> Served Folder
                </div>
                <div className="mt-1 break-all font-mono text-slate-100">{p.served_dir || p.cwd || '—'}</div>
              </div>

              <div>
                <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                  Runtime Lifecycle
                </div>
                <div className="mt-1 text-slate-200">
                  {p.eol_status === 'eol' ? (
                    <span>
                      EOL since <strong className="font-mono text-rose-300">{p.eol_date}</strong>
                      {p.latest_cycle && (
                        <span className="ml-1.5 text-emerald-400">→ upgrade to {p.latest_cycle}</span>
                      )}
                    </span>
                  ) : p.eol_status === 'approaching' ? (
                    <span className="text-amber-300">
                      Reaches EOL {p.eol_date} {p.latest_cycle ? `→ ${p.latest_cycle}` : ''}
                    </span>
                  ) : p.eol_status === 'supported' ? (
                    <span className="text-emerald-400">Runtime supported ({p.eol_date || 'active'})</span>
                  ) : (
                    <span className="text-slate-400">Lifecycle unknown</span>
                  )}
                </div>
              </div>

              <div>
                <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                  Host Operating System
                </div>
                <div className="mt-1 flex flex-wrap items-center gap-1.5 text-slate-200">
                  <span>{p.os_name || '—'}</span>
                  <EOLBadge status={p.os_eol_status} date={p.os_eol_date} />
                  {p.os_eol_status === 'eol' && p.os_latest_cycle && (
                    <span className="text-emerald-400">→ {p.os_latest_cycle}</span>
                  )}
                </div>
              </div>
            </div>
          </div>
        ))}

        {filtered.length === 0 && (
          <div className="rounded-xl border border-emerald-500/30 bg-emerald-950/15 p-10 text-center text-sm text-emerald-300">
            No workloads match this legacy / EOL filter.
          </div>
        )}
      </div>
    </div>
  );
}
