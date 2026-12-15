import { useEffect, useRef, useState } from 'react';
import {
  Boxes,
  Check,
  Copy,
  Cpu,
  FileWarning,
  Layers,
  Lock,
  Search,
  ShieldAlert,
  Sparkles,
  X,
} from 'lucide-react';
import { api } from '../api';
import type { GlobalSearchHit, GlobalSearchResponse } from '../types';
import { ReachabilityBadge, SeverityBadge } from './Badges';

interface Props {
  open: boolean;
  onClose: () => void;
  onSelectApp: (appId: string) => void;
  onNavigate: (tab: string) => void;
}

const EXAMPLE_QUERIES = [
  'CVE-2021-44228',
  'log4j',
  'AGPL-3.0-only',
  'java 1.8',
  'partners.example.org',
  'acme-enterprise/checkout-gateway',
];

export function CommandPalette({ open, onClose, onSelectApp, onNavigate }: Props) {
  const [query, setQuery] = useState('');
  const [result, setResult] = useState<GlobalSearchResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [copiedBrief, setCopiedBrief] = useState(false);
  const [showBrief, setShowBrief] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!open) return;
    setTimeout(() => inputRef.current?.focus(), 20);
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  useEffect(() => {
    if (!open) return;
    const trimmed = query.trim();
    if (!trimmed) {
      setResult(null);
      setError('');
      setLoading(false);
      return;
    }
    let cancelled = false;
    const timer = setTimeout(() => {
      setLoading(true);
      api
        .globalSearch(trimmed)
        .then((res) => {
          if (cancelled) return;
          setResult(res);
          setError('');
        })
        .catch((e) => {
          if (!cancelled) setError(String(e));
        })
        .finally(() => {
          if (!cancelled) setLoading(false);
        });
    }, 160);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [query, open]);

  if (!open) return null;

  const copyBrief = () => {
    if (!result?.incident_brief_markdown) return;
    navigator.clipboard?.writeText(result.incident_brief_markdown);
    setCopiedBrief(true);
    setTimeout(() => setCopiedBrief(false), 1800);
  };

  const handleHitClick = (hit: GlobalSearchHit) => {
    if (hit.app_id) {
      onSelectApp(hit.app_id);
      onClose();
      return;
    }
    if (hit.category === 'vulnerability') {
      onNavigate('vulnerabilities');
    } else if (hit.category === 'library') {
      onNavigate('components');
    } else if (hit.category === 'certificate') {
      onNavigate('compliance');
    } else if (hit.category === 'host') {
      onNavigate('hosts');
    } else {
      onNavigate('runtimes');
    }
    onClose();
  };

  const categoryIcon = (cat: string) => {
    switch (cat) {
      case 'vulnerability':
        return <ShieldAlert className="h-4 w-4 text-rose-400" />;
      case 'library':
        return <Layers className="h-4 w-4 text-cyan-400" />;
      case 'application':
        return <Boxes className="h-4 w-4 text-indigo-400" />;
      case 'certificate':
        return <Lock className="h-4 w-4 text-amber-400" />;
      default:
        return <Cpu className="h-4 w-4 text-emerald-400" />;
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-slate-950/80 px-4 pt-[8vh] backdrop-blur-sm"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="Global Zero-Day Search"
    >
      <div
        className="w-full max-w-3xl overflow-hidden rounded-2xl border border-slate-700/80 bg-slate-900 shadow-2xl shadow-black/70"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Search Input Header */}
        <div className="flex items-center gap-3 border-b border-slate-800 px-4 py-3.5">
          <Search className="h-4.5 w-4.5 shrink-0 text-indigo-400" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Zero-Day Search: CVE ID, library, license (AGPL), runtime, served folder, TLS cert, or Git repo..."
            className="w-full bg-transparent text-sm text-white placeholder-slate-500 focus:outline-none"
          />
          {query && (
            <button
              onClick={() => setQuery('')}
              className="rounded px-1.5 py-0.5 text-xs text-slate-400 hover:bg-slate-800 hover:text-slate-200"
            >
              Clear
            </button>
          )}
          <button
            onClick={onClose}
            aria-label="Close global search"
            className="rounded-lg p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Body */}
        <div className="max-h-[70vh] overflow-y-auto p-4">
          {!query.trim() && (
            <div className="space-y-4 py-3">
              <div className="text-xs text-slate-400">
                Instantly query every live process, SBOM library, SPDX license, CVE, TLS certificate, and Git repository
                across Kubernetes, VMs, Windows IIS, AIX, Mainframe, and Cloud Serverless — and generate a Slack/Teams
                Zero-Day Incident Brief in one click.
              </div>
              <div>
                <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                  Quick Zero-Day Drills
                </div>
                <div className="flex flex-wrap gap-2">
                  {EXAMPLE_QUERIES.map((ex) => (
                    <button
                      key={ex}
                      onClick={() => setQuery(ex)}
                      className="rounded-lg border border-slate-700/80 bg-slate-950/70 px-2.5 py-1.5 font-mono text-xs text-indigo-300 transition hover:border-indigo-500/60 hover:bg-indigo-950/30"
                    >
                      {ex}
                    </button>
                  ))}
                </div>
              </div>
            </div>
          )}

          {loading && (
            <div className="py-8 text-center text-xs text-slate-400">
              Scanning live estate for &ldquo;{query.trim()}&rdquo;...
            </div>
          )}

          {error && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-950/30 p-3 text-xs text-rose-200">
              Search error: {error}
            </div>
          )}

          {result && !loading && (
            <div className="space-y-4">
              {/* Blast Radius & Incident Brief Action Bar */}
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-indigo-500/35 bg-indigo-950/25 px-4 py-3">
                <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs">
                  <span className="font-semibold text-white">
                    {result.total_hits} match{result.total_hits === 1 ? '' : 'es'}
                  </span>
                  <span className="text-slate-300">
                    Blast Radius:{' '}
                    <strong className="font-mono text-amber-300">{result.affected_apps_count} app(s)</strong>
                  </span>
                  <span className="text-slate-300">
                    Network/Internet Exposed:{' '}
                    <strong
                      className={`font-mono ${
                        result.exposed_apps_count > 0 ? 'text-rose-300' : 'text-emerald-300'
                      }`}
                    >
                      {result.exposed_apps_count}
                    </strong>
                  </span>
                </div>

                <div className="flex items-center gap-2">
                  <button
                    onClick={() => setShowBrief((v) => !v)}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
                  >
                    <Sparkles className="h-3.5 w-3.5 text-indigo-400" />
                    {showBrief ? 'Hide Brief' : 'Preview Brief'}
                  </button>
                  <button
                    onClick={copyBrief}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-indigo-500"
                  >
                    {copiedBrief ? (
                      <Check className="h-3.5 w-3.5 text-emerald-300" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                    {copiedBrief ? 'Copied Incident Brief' : 'Copy Zero-Day Incident Brief (.md)'}
                  </button>
                </div>
              </div>

              {showBrief && result.incident_brief_markdown && (
                <pre className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-950 p-3.5 font-mono text-[11px] leading-relaxed text-slate-300 whitespace-pre-wrap">
                  {result.incident_brief_markdown}
                </pre>
              )}

              {/* Categorized Results */}
              {(result.hits || []).length === 0 ? (
                <div className="rounded-xl border border-emerald-500/30 bg-emerald-950/15 p-6 text-center text-xs text-emerald-300">
                  <FileWarning className="mx-auto mb-2 h-5 w-5 text-emerald-400" />
                  Zero active production workloads matched &ldquo;{result.query}&rdquo;.
                </div>
              ) : (
                <div className="divide-y divide-slate-800/70 rounded-xl border border-slate-800 bg-slate-950/50">
                  {(result.hits || []).map((hit) => (
                    <button
                      key={`${hit.category}-${hit.id}`}
                      onClick={() => handleHitClick(hit)}
                      className="flex w-full items-center justify-between gap-3 px-4 py-3 text-left transition hover:bg-slate-800/60"
                    >
                      <div className="flex min-w-0 items-start gap-3">
                        <div className="mt-0.5 shrink-0">{categoryIcon(hit.category)}</div>
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="truncate font-mono text-xs font-semibold text-white">
                              {hit.title}
                            </span>
                            <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] uppercase tracking-wider text-slate-400">
                              {hit.category}
                            </span>
                            {hit.badge && (
                              <span className="rounded border border-indigo-500/30 bg-indigo-500/10 px-1.5 py-0.5 font-mono text-[10px] text-indigo-200">
                                {hit.badge}
                              </span>
                            )}
                          </div>
                          <div className="mt-0.5 truncate text-xs text-slate-400">{hit.subtitle}</div>
                        </div>
                      </div>
                      <div className="flex shrink-0 items-center gap-1.5">
                        {hit.exposure && <ReachabilityBadge reachability={hit.exposure} />}
                        {hit.severity &&
                          ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(hit.severity.toUpperCase()) && (
                            <SeverityBadge severity={hit.severity} />
                          )}
                      </div>
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>

        <div className="flex items-center justify-between border-t border-slate-800 bg-slate-950/70 px-4 py-2 text-[11px] text-slate-500">
          <span>Click any match to inspect workload · Esc to close</span>
          <span className="font-mono">⌘K / Ctrl+K</span>
        </div>
      </div>
    </div>
  );
}
