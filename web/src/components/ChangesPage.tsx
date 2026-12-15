import { useState } from 'react';
import { ArrowUpRight, GitCommitHorizontal, ShieldAlert } from 'lucide-react';
import type { ChangeEvent } from '../types';

interface Props {
  events: ChangeEvent[];
  onSelectApp: (appId: string) => void;
}

const EVENT_TYPES = [
  { id: 'all', label: 'All Changes' },
  { id: 'shadow_detected', label: 'Shadow IT' },
  { id: 'runtime_changed', label: 'Runtime Drift' },
  { id: 'sbom_changed', label: 'SBOM Diff' },
  { id: 'cert_expiring', label: 'TLS Certs' },
  { id: 'process_added', label: 'Process Started' },
  { id: 'process_removed', label: 'Process Stopped' },
];

export function ChangesPage({ events, onSelectApp }: Props) {
  const [filter, setFilter] = useState('all');

  const filtered = filter === 'all' ? events : events.filter((e) => e.event_type === filter);

  const sevStyle = (sev: string) => {
    switch (sev.toLowerCase()) {
      case 'critical':
        return 'border-rose-500/45 bg-rose-950/20 text-rose-300';
      case 'warning':
        return 'border-amber-500/40 bg-amber-950/15 text-amber-300';
      default:
        return 'border-slate-800 bg-slate-900/60 text-sky-300';
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/50 px-4 py-3 text-xs text-slate-400">
        <span>
          Automatic snapshot-to-snapshot drift detection capturing runtime upgrades/downgrades, newly spawned shadow
          processes, expiring TLS certificates, and SBOM dependency diffs.
        </span>
        <span className="font-mono text-slate-300">{events.length} recorded events</span>
      </div>

      <div className="flex flex-wrap items-center gap-1.5">
        {EVENT_TYPES.map((t) => (
          <button
            key={t.id}
            onClick={() => setFilter(t.id)}
            className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
              filter === t.id
                ? 'bg-indigo-600 text-white'
                : 'border border-slate-800 bg-slate-900 text-slate-300 hover:bg-slate-800'
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      <div className="space-y-2.5">
        {filtered.map((ev) => (
          <div key={ev.id} className={`rounded-xl border p-4 ${sevStyle(ev.severity)}`}>
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  {(ev.severity || '').toLowerCase() === 'critical' ? (
                    <ShieldAlert className="h-4 w-4 text-rose-400 shrink-0" />
                  ) : (
                    <GitCommitHorizontal className="h-4 w-4 text-indigo-400 shrink-0" />
                  )}
                  <span className="rounded bg-slate-950/70 px-1.5 py-0.5 font-mono text-[10px] uppercase tracking-wider">
                    {(ev.event_type || '').replaceAll('_', ' ')}
                  </span>
                  <span className="text-sm font-semibold text-white">{ev.summary}</span>
                </div>
                {ev.details && <p className="pl-6 font-mono text-xs text-slate-300/90">{ev.details}</p>}
              </div>

              <div className="shrink-0 text-right text-xs">
                <div className="font-mono text-[11px] text-slate-400">
                  {ev.occurred_at.replace('T', ' ').replace('Z', ' UTC')}
                </div>
                {ev.app_id && (
                  <button
                    onClick={() => onSelectApp(ev.app_id)}
                    className="mt-1 inline-flex items-center gap-1 font-medium text-indigo-300 hover:text-indigo-200 hover:underline"
                  >
                    {ev.app_name || ev.app_id} <ArrowUpRight className="h-3 w-3" />
                  </button>
                )}
              </div>
            </div>
          </div>
        ))}

        {filtered.length === 0 && (
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-10 text-center text-sm text-slate-500">
            No drift events recorded for this filter yet. Events appear automatically whenever subsequent sweeps change
            runtimes, processes, or SBOM components.
          </div>
        )}
      </div>
    </div>
  );
}
