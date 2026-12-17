import { useEffect, useState } from 'react';
import { Check, ChevronDown, ChevronRight, Copy, Download, ExternalLink, FolderOpen, Search, ShieldCheck, Sparkles, Trash2, X } from 'lucide-react';
import { api } from '../api';
import type { RemediationImpactResponse, VEXStatement, VulnerabilitySummary } from '../types';
import { EnvBadge, EPSSBadge, KEVBadge, PlatformBadge, ReachabilityBadge, SeverityBadge } from './Badges';

interface Props {
  vulns: VulnerabilitySummary[];
  onSelectApp: (appId: string) => void;
  canWriteVEX?: boolean;
  onVEXUpdated?: () => void;
}

const VEX_JUSTIFICATIONS = [
  'vulnerable_code_not_in_execute_path',
  'inline_mitigations_already_exist',
  'component_not_present',
  'vulnerable_code_cannot_be_controlled_by_adversary',
];

function VEXBadge({ status, expiresAt }: { status?: string; expiresAt?: string }) {
  if (!status) return null;
  const map: Record<string, { label: string; cls: string }> = {
    not_affected: {
      label: 'VEX: NOT AFFECTED',
      cls: 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300',
    },
    risk_accepted: {
      label: `VEX: RISK ACCEPTED${expiresAt ? ` (until ${expiresAt.slice(0, 10)})` : ''}`,
      cls: 'border-cyan-500/40 bg-cyan-500/15 text-cyan-200',
    },
    in_triage: {
      label: 'VEX: IN TRIAGE',
      cls: 'border-amber-500/40 bg-amber-500/15 text-amber-200',
    },
    fixed_pending_deploy: {
      label: 'VEX: FIX PENDING DEPLOY',
      cls: 'border-indigo-500/40 bg-indigo-500/15 text-indigo-200',
    },
  };
  const info = map[status] || { label: `VEX: ${status}`, cls: 'border-slate-700 bg-slate-800 text-slate-300' };
  return (
    <span className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${info.cls}`}>
      {info.label}
    </span>
  );
}

export function VulnerabilitiesPage({ vulns, onSelectApp, canWriteVEX = true, onVEXUpdated }: Props) {
  const [search, setSearch] = useState('');
  const [sevFilter, setSevFilter] = useState('ALL');
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [vexStatements, setVexStatements] = useState<VEXStatement[]>([]);
  const [vexTarget, setVexTarget] = useState<{ cveId: string; appId: string; appName: string; existingId?: number } | null>(null);
  const [vexStatus, setVexStatus] = useState('risk_accepted');
  const [vexJustification, setVexJustification] = useState(VEX_JUSTIFICATIONS[1]);
  const [vexImpact, setVexImpact] = useState('');
  const defaultExpiry = () => new Date(Date.now() + 30 * 86400 * 1000).toISOString().slice(0, 10);
  const [vexExpires, setVexExpires] = useState(defaultExpiry);
  const [vexError, setVexError] = useState('');
  const [vexSaving, setVexSaving] = useState(false);
  const [revokingId, setRevokingId] = useState<number | null>(null);
  const [impact, setImpact] = useState<RemediationImpactResponse | null>(null);
  const [copiedCmd, setCopiedCmd] = useState('');

  useEffect(() => {
    let cancelled = false;
    api
      .getRemediationImpact(3)
      .then((res) => {
        if (!cancelled && res && Array.isArray(res.top_fixes)) {
          setImpact(res);
        }
      })
      .catch(() => {
        if (!cancelled) setImpact(null);
      });
    return () => {
      cancelled = true;
    };
  }, [vulns]);

  useEffect(() => {
    let cancelled = false;
    api
      .listVEX()
      .then((list) => {
        if (!cancelled) setVexStatements(Array.isArray(list) ? list : []);
      })
      .catch(() => {
        if (!cancelled) setVexStatements([]);
      });
    return () => {
      cancelled = true;
    };
  }, [vulns]);

  const vexByKey = new Map<string, VEXStatement>();
  for (const st of vexStatements) {
    vexByKey.set(`${st.cve_id}::${st.app_id}`, st);
  }

  const openVEXModal = (cveId: string, appId: string, appName: string) => {
    const existing = vexByKey.get(`${cveId}::${appId}`);
    setVexError('');
    setVexStatus(existing?.status || 'risk_accepted');
    setVexJustification(existing?.justification || VEX_JUSTIFICATIONS[1]);
    setVexImpact(existing?.impact_statement || '');
    setVexExpires(existing?.expires_at ? existing.expires_at.slice(0, 10) : defaultExpiry());
    setVexTarget({ cveId, appId, appName, existingId: existing?.id });
  };

  const handleRevokeVEX = async (id: number) => {
    setRevokingId(id);
    setVexError('');
    try {
      await api.deleteVEX(id);
      setVexStatements((prev) => prev.filter((st) => st.id !== id));
      if (vexTarget?.existingId === id) {
        setVexTarget(null);
      }
      onVEXUpdated?.();
    } catch (e) {
      setVexError(String(e));
    } finally {
      setRevokingId(null);
    }
  };

  const kevCount = vulns.filter((v) => v.is_kev).length;
  const exploitableCount = vulns.filter((v) => v.is_kev || (v.epss_score || 0) >= 0.1).length;
  const loadedCount = vulns.filter((v) => v.confirmed_loaded).length;

  const filtered = vulns.filter((v) => {
    if (sevFilter === 'KEV') {
      if (!v.is_kev) return false;
    } else if (sevFilter === 'EXPLOITABLE') {
      if (!v.is_kev && (v.epss_score || 0) < 0.1) return false;
    } else if (sevFilter === 'LOADED') {
      if (!v.confirmed_loaded) return false;
    } else if (sevFilter !== 'ALL' && (v.severity || '').toUpperCase() !== sevFilter) {
      return false;
    }
    if (search.trim()) {
      const q = search.toLowerCase();
      return (
        (v.id || '').toLowerCase().includes(q) ||
        (v.summary || '').toLowerCase().includes(q) ||
        (v.aliases || []).some((a) => (a || '').toLowerCase().includes(q)) ||
        (v.blast_radius || []).some(
          (b) =>
            (b.package_name || '').toLowerCase().includes(q) ||
            (b.app_name || '').toLowerCase().includes(q) ||
            (b.hostname || '').toLowerCase().includes(q)
        )
      );
    }
    return true;
  });

  const toggle = (id: string) => setExpanded((p) => ({ ...p, [id]: !p[id] }));

  const handleSaveVEX = async () => {
    if (!vexTarget) return;
    setVexSaving(true);
    setVexError('');
    try {
      await api.saveVEX({
        cve_id: vexTarget.cveId,
        app_id: vexTarget.appId,
        status: vexStatus,
        justification: vexJustification,
        impact_statement: vexImpact,
        expires_at: vexStatus === 'risk_accepted' ? vexExpires : '',
      });
      setVexTarget(null);
      setVexImpact('');
      onVEXUpdated?.();
    } catch (e) {
      setVexError(String(e));
    } finally {
      setVexSaving(false);
    }
  };

  return (
    <div className="space-y-4">
      {impact && impact.top_fixes.length > 0 && (
        <div className="rounded-xl border border-indigo-500/35 bg-gradient-to-br from-indigo-950/35 via-slate-900/80 to-slate-900/70 p-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-indigo-300">
                <Sparkles className="h-4 w-4 text-indigo-400" />
                Top-3 Fixes Blast-Radius Impact Simulator
              </div>
              <p className="mt-1 text-sm font-medium text-white">{impact.summary.headline}</p>
            </div>
            <div className="flex flex-wrap items-center gap-2 text-xs">
              {impact.summary.total_kevs > 0 && (
                <span className="rounded-md border border-rose-500/40 bg-rose-500/15 px-2.5 py-1 font-semibold text-rose-200">
                  -{impact.summary.top_n_kev_pct}% CISA KEVs
                </span>
              )}
              <span className="rounded-md border border-indigo-500/40 bg-indigo-500/15 px-2.5 py-1 font-semibold text-indigo-200">
                -{impact.summary.top_n_cve_pct}% Open CVEs
              </span>
              {impact.summary.top_n_attack_paths_broken > 0 && (
                <span className="rounded-md border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-1 font-semibold text-emerald-200">
                  {impact.summary.top_n_attack_paths_broken} Attack Path{impact.summary.top_n_attack_paths_broken === 1 ? '' : 's'} Broken
                </span>
              )}
            </div>
          </div>

          <div className="mt-3 grid grid-cols-1 gap-2.5 lg:grid-cols-3">
            {impact.top_fixes.map((fix) => (
              <div key={`${fix.ecosystem}:${fix.package_name}`} className="flex flex-col justify-between rounded-lg border border-slate-800 bg-slate-950/75 p-3 text-xs">
                <div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-bold text-white">
                      #{fix.rank} {fix.package_name}
                    </span>
                    <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                      {fix.ecosystem || 'pkg'}
                    </span>
                  </div>
                  <div className="mt-1 font-mono text-[11px] text-slate-400">
                    {fix.current_versions.join(', ')} →{' '}
                    <span className="font-semibold text-emerald-300">{fix.recommended_version || 'latest'}</span>
                  </div>
                  <div className="mt-2 flex flex-wrap gap-1">
                    {fix.kev_eliminated > 0 && (
                      <span className="rounded border border-rose-500/40 bg-rose-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-rose-300">
                        -{fix.kev_eliminated} KEV
                      </span>
                    )}
                    <span className="rounded border border-orange-500/35 bg-orange-500/10 px-1.5 py-0.5 text-[10px] font-semibold text-orange-300">
                      -{fix.cves_eliminated} CVE{fix.cves_eliminated === 1 ? '' : 's'}
                    </span>
                    {fix.confirmed_loaded_eliminated > 0 && (
                      <span className="rounded border border-emerald-500/40 bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-emerald-300">
                        IN MEMORY
                      </span>
                    )}
                    {fix.attack_paths_broken > 0 && (
                      <span className="rounded border border-cyan-500/40 bg-cyan-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-cyan-200">
                        Breaks {fix.attack_paths_broken} path{fix.attack_paths_broken === 1 ? '' : 's'}
                      </span>
                    )}
                  </div>
                  <div className="mt-2 flex flex-wrap gap-1">
                    {fix.affected_apps.slice(0, 3).map((a) => (
                      <button
                        key={a.app_id}
                        onClick={() => onSelectApp(a.app_id)}
                        className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 text-[10px] text-indigo-300 hover:border-indigo-500/50 hover:text-indigo-200"
                      >
                        {a.app_name}
                      </button>
                    ))}
                    {fix.affected_apps_count > 3 && (
                      <span className="text-[10px] text-slate-500">+{fix.affected_apps_count - 3} more</span>
                    )}
                  </div>
                </div>
                <div className="mt-2.5 flex items-center justify-between gap-2 rounded border border-slate-800 bg-slate-900/90 px-2 py-1.5 font-mono text-[10px] text-slate-300">
                  <span className="truncate">{fix.upgrade_command}</span>
                  <button
                    onClick={() => {
                      navigator.clipboard?.writeText(fix.upgrade_command);
                      setCopiedCmd(fix.package_name);
                      setTimeout(() => setCopiedCmd(''), 1500);
                    }}
                    className="shrink-0 text-indigo-300 hover:text-indigo-200"
                    title="Copy upgrade command"
                  >
                    {copiedCmd === fix.package_name ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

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
          {['ALL', 'EXPLOITABLE', 'KEV', 'LOADED', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((sev) => (
            <button
              key={sev}
              onClick={() => setSevFilter(sev)}
              className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                sevFilter === sev
                  ? sev === 'KEV' || sev === 'EXPLOITABLE'
                    ? 'bg-rose-600 text-white'
                    : sev === 'LOADED'
                    ? 'bg-emerald-600 text-white'
                    : 'bg-indigo-600 text-white'
                  : sev === 'KEV' || sev === 'EXPLOITABLE'
                  ? 'border border-rose-500/40 bg-rose-950/30 text-rose-300 hover:bg-rose-900/40'
                  : sev === 'LOADED'
                  ? 'border border-emerald-500/40 bg-emerald-950/30 text-emerald-300 hover:bg-emerald-900/40'
                  : 'border border-slate-800 bg-slate-900 text-slate-300 hover:bg-slate-800'
              }`}
            >
              {sev === 'KEV'
                ? `CISA KEV (${kevCount})`
                : sev === 'EXPLOITABLE'
                ? `Exploitable (${exploitableCount})`
                : sev === 'LOADED'
                ? `Loaded in Memory (${loadedCount})`
                : sev}
            </button>
          ))}
          <a
            href={api.getOpenVEXUrl()}
            download="karon-openvex.json"
            className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-950/25 px-3 py-1.5 text-xs font-semibold text-cyan-200 hover:bg-cyan-950/50"
          >
            <Download className="h-3.5 w-3.5" /> Export OpenVEX
          </a>
        </div>
      </div>

      <div className="space-y-2.5">
        {filtered.map((v) => {
          const isOpen = !!expanded[v.id];
          return (
            <div
              key={v.id}
              className={`overflow-hidden rounded-xl border bg-slate-900/60 ${
                v.is_suppressed
                  ? 'border-emerald-500/30 opacity-85'
                  : v.is_kev
                  ? 'border-rose-500/40'
                  : 'border-slate-800'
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
                      {v.confirmed_loaded && (
                        <span className="inline-flex items-center rounded border border-emerald-500/40 bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-emerald-300">
                          CONFIRMED LOADED
                        </span>
                      )}
                      <VEXBadge status={v.vex_status} expiresAt={v.vex_expires_at} />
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
                            <th className="px-3 py-2">OpenVEX Triage</th>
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
                                <div className="mt-0.5 flex items-center gap-1.5">
                                  <span className="text-[10px] text-slate-500">{b.ecosystem}</span>
                                  {b.loaded_in_memory && (
                                    <span className="rounded border border-emerald-500/40 bg-emerald-500/15 px-1 py-0.5 text-[9px] font-semibold text-emerald-300">
                                      IN MEMORY
                                    </span>
                                  )}
                                </div>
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
                              <td className="px-3 py-2.5">
                                {(() => {
                                  const existingVex = vexByKey.get(`${v.id}::${b.app_id}`);
                                  return (
                                    <div className="flex flex-col items-start gap-1">
                                      {(b.vex_status || existingVex?.status) && (
                                        <VEXBadge status={b.vex_status || existingVex?.status} expiresAt={existingVex?.expires_at} />
                                      )}
                                      {canWriteVEX ? (
                                        <div className="flex flex-wrap items-center gap-1">
                                          <button
                                            onClick={() => openVEXModal(v.id, b.app_id, b.app_name)}
                                            className="inline-flex items-center gap-1 rounded border border-indigo-500/40 bg-indigo-600/15 px-2 py-0.5 text-[11px] font-medium text-indigo-200 hover:bg-indigo-600/30"
                                          >
                                            <ShieldCheck className="h-3 w-3" /> {existingVex ? 'Edit VEX' : 'Triage / VEX'}
                                          </button>
                                          {existingVex?.id !== undefined && (
                                            <button
                                              onClick={() => handleRevokeVEX(existingVex.id!)}
                                              disabled={revokingId === existingVex.id}
                                              title="Revoke OpenVEX statement"
                                              className="inline-flex items-center gap-1 rounded border border-rose-500/40 bg-rose-600/15 px-2 py-0.5 text-[11px] font-medium text-rose-200 hover:bg-rose-600/30 disabled:opacity-50"
                                            >
                                              <Trash2 className="h-3 w-3" /> {revokingId === existingVex.id ? 'Revoking...' : 'Revoke'}
                                            </button>
                                          )}
                                        </div>
                                      ) : (
                                        <span className="text-[10px] text-slate-500">Read-only role</span>
                                      )}
                                    </div>
                                  );
                                })()}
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

      {/* OpenVEX Triage & Risk Acceptance Modal */}
      {vexTarget && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 px-4 backdrop-blur-sm"
          onClick={() => setVexTarget(null)}
          role="dialog"
          aria-modal="true"
          aria-label="Record OpenVEX Triage Decision"
        >
          <div
            className="w-full max-w-lg rounded-2xl border border-slate-700 bg-slate-900 p-6 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start justify-between gap-2">
              <div>
                <h3 className="text-base font-bold text-white">OpenVEX Triage &amp; Risk Acceptance</h3>
                <p className="mt-0.5 font-mono text-xs text-indigo-300">
                  {vexTarget.cveId} · {vexTarget.appName}
                </p>
              </div>
              <button
                onClick={() => setVexTarget(null)}
                aria-label="Close VEX modal"
                className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="mt-4 space-y-3 text-xs">
              <div>
                <label className="block font-semibold text-slate-300">VEX Status</label>
                <select
                  value={vexStatus}
                  onChange={(e) => setVexStatus(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
                >
                  <option value="risk_accepted">risk_accepted (requires expiry date)</option>
                  <option value="not_affected">not_affected (code path unreachable / mitigated)</option>
                  <option value="in_triage">in_triage (under investigation)</option>
                  <option value="fixed_pending_deploy">fixed_pending_deploy</option>
                </select>
              </div>

              <div>
                <label className="block font-semibold text-slate-300">OpenVEX Justification</label>
                <select
                  value={vexJustification}
                  onChange={(e) => setVexJustification(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
                >
                  {VEX_JUSTIFICATIONS.map((j) => (
                    <option key={j} value={j}>
                      {j}
                    </option>
                  ))}
                </select>
              </div>

              {vexStatus === 'risk_accepted' && (
                <div>
                  <label className="block font-semibold text-slate-300">
                    Mandatory Expiry Date (auto-reopens after date)
                  </label>
                  <input
                    type="date"
                    value={vexExpires}
                    onChange={(e) => setVexExpires(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100"
                  />
                </div>
              )}

              <div>
                <label className="block font-semibold text-slate-300">Impact / Mitigation Statement</label>
                <textarea
                  rows={3}
                  value={vexImpact}
                  onChange={(e) => setVexImpact(e.target.value)}
                  placeholder="e.g. WAF blocks JNDI payloads; upgrade scheduled in Sprint 42..."
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100 placeholder-slate-500"
                />
              </div>

              {vexError && (
                <div className="rounded-lg border border-rose-500/40 bg-rose-950/30 p-2.5 text-rose-200">{vexError}</div>
              )}
            </div>

            <div className="mt-5 flex items-center justify-between gap-2">
              <div>
                {vexTarget.existingId !== undefined && (
                  <button
                    onClick={() => handleRevokeVEX(vexTarget.existingId!)}
                    disabled={revokingId === vexTarget.existingId || vexSaving}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/45 bg-rose-600/15 px-3 py-2 text-xs font-semibold text-rose-200 hover:bg-rose-600/30 disabled:opacity-50"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    {revokingId === vexTarget.existingId ? 'Revoking...' : 'Revoke VEX'}
                  </button>
                )}
              </div>
              <div className="flex justify-end gap-2">
                <button
                  onClick={() => setVexTarget(null)}
                  className="rounded-lg border border-slate-700 bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800"
                >
                  Cancel
                </button>
                <button
                  onClick={handleSaveVEX}
                  disabled={vexSaving}
                  className="rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
                >
                  {vexSaving ? 'Saving...' : 'Save VEX Decision'}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
