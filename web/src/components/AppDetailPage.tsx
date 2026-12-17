import { useEffect, useState } from 'react';
import { ArrowLeft, Bot, Check, Copy, Download, ExternalLink, FileCode2, FolderOpen, GitBranch, GitCompare, Package, Server, Sparkles, Terminal, ShieldAlert, Layers } from 'lucide-react';
import { api } from '../api';
import type { AIFixKit, AppDetailResponse, RemediationBrief, SBOMDiffResponse } from '../types';
import {
  CertStatusBadge,
  EnvBadge,
  KEVBadge,
  LicenseRiskBadge,
  PlatformBadge,
  ReachabilityBadge,
  RuntimeBadge,
  SeverityBadge,
  VulnCountPills,
} from './Badges';

interface Props {
  appId: string;
  onBack: () => void;
}

export function AppDetailPage({ appId, onBack }: Props) {
  const [detail, setDetail] = useState<AppDetailResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [subTab, setSubTab] = useState<'processes' | 'vulnerabilities' | 'components' | 'sbom-diff' | 'hosts' | 'remediation' | 'autofix'>('processes');
  const [sbomDiff, setSbomDiff] = useState<SBOMDiffResponse | null>(null);
  const [sbomDiffLoading, setSbomDiffLoading] = useState(false);
  const [sbomDiffError, setSbomDiffError] = useState('');
  const [brief, setBrief] = useState<RemediationBrief | null>(null);
  const [briefLoading, setBriefLoading] = useState(false);
  const [briefError, setBriefError] = useState('');
  const [briefRetry, setBriefRetry] = useState(0);
  const [fixKit, setFixKit] = useState<AIFixKit | null>(null);
  const [fixKitLoading, setFixKitLoading] = useState(false);
  const [fixKitError, setFixKitError] = useState('');
  const [fixKitRetry, setFixKitRetry] = useState(0);
  const [fixMode, setFixMode] = useState<'renovate' | 'claude' | 'copilot'>('renovate');
  const [copiedKey, setCopiedKey] = useState('');

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setBrief(null);
    setBriefError('');
    setFixKit(null);
    setFixKitError('');
    setSbomDiff(null);
    setSbomDiffError('');
    setSubTab('processes');
    api
      .getAppDetail(appId)
      .then((d) => {
        if (cancelled) return;
        setDetail(d);
        setError('');
      })
      .catch((e) => {
        if (!cancelled) setError(String(e));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [appId]);

  useEffect(() => {
    if (subTab !== 'remediation' || brief) return;
    let cancelled = false;
    setBriefLoading(true);
    setBriefError('');
    api
      .getAppRemediation(appId)
      .then((b) => {
        if (cancelled) return;
        setBrief(b);
        setBriefError('');
      })
      .catch((e) => {
        if (!cancelled) setBriefError(String(e));
      })
      .finally(() => {
        if (!cancelled) setBriefLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [subTab, appId, briefRetry]);

  useEffect(() => {
    if (subTab !== 'autofix' || fixKit) return;
    let cancelled = false;
    setFixKitLoading(true);
    setFixKitError('');
    api
      .getAppAIPrompts(appId)
      .then((k) => {
        if (cancelled) return;
        setFixKit(k);
        setFixKitError('');
      })
      .catch((e) => {
        if (!cancelled) setFixKitError(String(e));
      })
      .finally(() => {
        if (!cancelled) setFixKitLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [subTab, appId, fixKitRetry]);

  useEffect(() => {
    if (subTab !== 'sbom-diff' || sbomDiff) return;
    let cancelled = false;
    setSbomDiffLoading(true);
    setSbomDiffError('');
    api
      .getAppSBOMDiff(appId)
      .then((d) => {
        if (!cancelled) {
          setSbomDiff(d);
          setSbomDiffError('');
        }
      })
      .catch((e) => {
        if (!cancelled) setSbomDiffError(String(e));
      })
      .finally(() => {
        if (!cancelled) setSbomDiffLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [subTab, appId, sbomDiff]);

  const copyText = (key: string, text: string) => {
    navigator.clipboard?.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(''), 1800);
  };

  const downloadMarkdown = (b: RemediationBrief) => {
    const blob = new Blob([b.markdown_report], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `karon-remediation-${b.app_name}-${b.environment}.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  if (loading) {
    return <div className="py-12 text-center text-sm text-slate-400">Loading application inventory...</div>;
  }
  if (error || !detail) {
    return (
      <div className="space-y-3">
        <button onClick={onBack} className="inline-flex items-center gap-1.5 text-sm text-indigo-400 hover:text-indigo-300">
          <ArrowLeft className="h-4 w-4" /> Back to Applications
        </button>
        <div className="rounded-lg border border-rose-500/40 bg-rose-950/30 p-4 text-sm text-rose-200">
          {error || 'Application not found.'}
        </div>
      </div>
    );
  }

  const { app } = detail;
  const hosts = detail.hosts ?? [];
  const processes = detail.processes ?? [];
  const components = detail.components ?? [];
  const vulnerabilities = detail.vulnerabilities ?? [];
  const tlsCerts = detail.tls_certs ?? [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <button
            onClick={onBack}
            className="mb-2 inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 hover:text-slate-200"
          >
            <ArrowLeft className="h-3.5 w-3.5" /> Back to Applications
          </button>
          <div className="flex flex-wrap items-center gap-2.5">
            <h2 className="text-2xl font-bold text-white">{app.name}</h2>
            <EnvBadge env={app.environment} />
            <VulnCountPills counts={app.vuln_counts} />
          </div>
          <div className="mt-1.5 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-400">
            <span>Team: <strong className="text-slate-200">{app.team || '—'}</strong></span>
            <span>Owner: <strong className="text-slate-200">{app.owner || '—'}</strong></span>
            {app.business_unit && <span>BU: <strong className="text-slate-200">{app.business_unit}</strong></span>}
            <span>Criticality: <strong className="uppercase text-slate-200">{app.criticality}</strong></span>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => setSubTab('autofix')}
            className="inline-flex items-center gap-2 rounded-lg border border-fuchsia-500/40 bg-fuchsia-600/20 px-3.5 py-2 text-xs font-semibold text-fuchsia-200 transition hover:bg-fuchsia-600/30"
          >
            <Bot className="h-3.5 w-3.5" /> Renovate &amp; AI Fix Kit
          </button>
          <button
            onClick={() => setSubTab('remediation')}
            className="inline-flex items-center gap-2 rounded-lg border border-emerald-500/40 bg-emerald-600/20 px-3.5 py-2 text-xs font-semibold text-emerald-200 transition hover:bg-emerald-600/30"
          >
            <Sparkles className="h-3.5 w-3.5" /> Modernization Brief
          </button>
          <a
            href={api.getBackstageUrl(app.id)}
            download="catalog-info.yaml"
            className="inline-flex items-center gap-2 rounded-lg border border-cyan-500/40 bg-cyan-600/15 px-3.5 py-2 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-600/25"
          >
            <FileCode2 className="h-3.5 w-3.5" /> Backstage YAML
          </a>
          <a
            href={api.getAppSBOMUrl(app.id)}
            download
            className="inline-flex items-center gap-2 rounded-lg border border-indigo-500/40 bg-indigo-600/20 px-3.5 py-2 text-xs font-semibold text-indigo-200 transition hover:bg-indigo-600/30"
          >
            <Download className="h-3.5 w-3.5" /> Export CycloneDX 1.5 SBOM
          </a>
        </div>
      </div>

      {/* Sub-navigation */}
      <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-3">
        {[
          { id: 'processes', label: `Live Processes & Folders (${processes.length})`, icon: Terminal },
          { id: 'vulnerabilities', label: `Vulnerabilities (${vulnerabilities.length})`, icon: ShieldAlert },
          { id: 'components', label: `SBOM Components (${components.length})`, icon: Layers },
          { id: 'sbom-diff', label: 'SBOM Drift Diff', icon: GitCompare },
          { id: 'hosts', label: `Hosts & OS (${hosts.length})`, icon: Server },
          { id: 'remediation', label: 'Modernization & Remediation', icon: Sparkles },
          { id: 'autofix', label: 'Renovate & AI Prompts', icon: Bot },
        ].map((t) => {
          const Icon = t.icon;
          const active = subTab === t.id;
          return (
            <button
              key={t.id}
              onClick={() => setSubTab(t.id as typeof subTab)}
              className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-medium transition ${
                active
                  ? 'bg-indigo-600 text-white'
                  : 'bg-slate-900 text-slate-300 hover:bg-slate-800'
              }`}
            >
              <Icon className="h-3.5 w-3.5" />
              {t.label}
            </button>
          );
        })}
      </div>

      {/* Live Processes & Served Folders */}
      {subTab === 'processes' && (
        <div className="space-y-3">
          {processes.map((p) => (
            <div key={p.id} className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <RuntimeBadge label={`${p.runtime} ${p.runtime_version}`.trim()} />
                  {p.framework && (
                    <span className="rounded border border-indigo-500/30 bg-indigo-500/10 px-2 py-0.5 text-xs text-indigo-200">
                      {p.framework}
                    </span>
                  )}
                  <span className="font-mono text-xs text-slate-400">PID {p.pid}</span>
                  <span className="text-xs text-slate-500">on</span>
                  <span className="font-mono text-xs text-slate-200">{p.hostname}</span>
                  <PlatformBadge platform={p.platform} />
                  {p.exposure && <ReachabilityBadge reachability={p.exposure} />}
                </div>
                <div className="flex items-center gap-3 text-xs text-slate-400">
                  {p.listening_ports && p.listening_ports.length > 0 && (
                    <span className="font-mono text-emerald-300">
                      Ports: {p.listening_ports.join(', ')}
                    </span>
                  )}
                  <span>{(p.memory_rss_mb ?? 0).toFixed(0)} MB RSS</span>
                </div>
              </div>

              <div className="mt-3 grid grid-cols-1 gap-2 rounded-lg bg-slate-950/70 p-3 text-xs md:grid-cols-2">
                <div>
                  <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wide text-amber-400">
                    <FolderOpen className="h-3.5 w-3.5" /> Served Folder
                  </div>
                  <div className="mt-1 break-all font-mono text-slate-100">{p.served_dir || p.cwd || '—'}</div>
                </div>
                <div>
                  <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-400">
                    Entrypoint / Runtime Detail
                  </div>
                  <div className="mt-1 break-all font-mono text-slate-200">
                    {p.entrypoint || p.name}
                    {p.runtime_detail ? ` · ${p.runtime_detail}` : ''}
                  </div>
                </div>
                <div className="md:col-span-2">
                  <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-400">
                    Command Line
                  </div>
                  <div className="mt-1 break-all font-mono text-[11px] text-slate-400">{p.cmdline}</div>
                </div>
                {(p.git_repo || p.git_commit || p.image_ref) && (
                  <div className="md:col-span-2 border-t border-slate-800/80 pt-2.5">
                    <div className="mb-1.5 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wide text-emerald-400">
                      <GitBranch className="h-3.5 w-3.5" /> Code-to-Prod Provenance
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      {p.git_repo && (
                        <a
                          href={p.git_repo.startsWith('http') ? p.git_repo : undefined}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-1 rounded border border-emerald-500/35 bg-emerald-500/10 px-2 py-0.5 font-mono text-[11px] text-emerald-200 hover:bg-emerald-500/20"
                        >
                          {p.git_repo}
                          {p.git_repo.startsWith('http') && <ExternalLink className="h-3 w-3" />}
                        </a>
                      )}
                      {p.git_commit && (
                        <span className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-cyan-300">
                          commit {p.git_commit.slice(0, 12)}
                        </span>
                      )}
                      {p.image_ref && (
                        <span className="inline-flex items-center gap-1 rounded border border-indigo-500/30 bg-indigo-500/10 px-2 py-0.5 font-mono text-[11px] text-indigo-200">
                          <Package className="h-3 w-3" /> {p.image_ref}
                        </span>
                      )}
                    </div>
                  </div>
                )}
              </div>
            </div>
          ))}
          {processes.length === 0 && (
            <p className="py-8 text-center text-sm text-slate-500">No active processes reported for this app.</p>
          )}
        </div>
      )}

      {/* Vulnerabilities */}
      {subTab === 'vulnerabilities' && (
        <div className="space-y-3">
          {vulnerabilities.map((v) => (
            <div key={v.id} className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2.5">
                  <SeverityBadge severity={v.severity} score={v.cvss_score} />
                  {v.is_kev && <KEVBadge />}
                  <span className="font-mono text-sm font-bold text-white">{v.id}</span>
                  {v.aliases && v.aliases.length > 0 && (
                    <span className="font-mono text-xs text-slate-500">({v.aliases.join(', ')})</span>
                  )}
                </div>
                <span className="text-xs text-slate-500">Source: {v.source}</span>
              </div>
              <p className="mt-2 text-sm text-slate-300">{v.summary}</p>
              <div className="mt-3 space-y-1.5">
                {(v.blast_radius || []).map((t, idx) => (
                  <div
                    key={idx}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-slate-950/70 px-3 py-2 font-mono text-xs"
                  >
                    <div>
                      <span className="text-rose-300">{t.package_name}</span>
                      <span className="text-slate-400">@{t.installed_version}</span>
                      {t.fixed_version && (
                        <span className="ml-2 text-emerald-400">→ fix: {t.fixed_version}</span>
                      )}
                    </div>
                    <div className="text-slate-400">
                      {t.hostname} {t.source_dir ? `· ${t.source_dir}` : ''}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          ))}
          {vulnerabilities.length === 0 && (
            <div className="rounded-xl border border-emerald-500/30 bg-emerald-950/15 p-8 text-center text-sm text-emerald-300">
              No known CVEs matched for this application's current SBOM.
            </div>
          )}
        </div>
      )}

      {/* SBOM Components */}
      {subTab === 'components' && (
        <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/60">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 uppercase text-slate-400">
                <tr>
                  <th className="px-4 py-3">Component</th>
                  <th className="px-4 py-3">Version</th>
                  <th className="px-4 py-3">Ecosystem</th>
                  <th className="px-4 py-3">License</th>
                  <th className="px-4 py-3">Source Folder</th>
                  <th className="px-4 py-3">Scanner</th>
                  <th className="px-4 py-3">CVEs</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {components.map((c) => (
                  <tr key={c.id} className="hover:bg-slate-800/30">
                    <td className="px-4 py-2.5 font-mono text-slate-100">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span>{c.name}</span>
                        {c.loaded_in_memory && (
                          <span className="rounded border border-emerald-500/40 bg-emerald-500/15 px-1.5 py-0.5 text-[9px] font-semibold text-emerald-300">
                            LOADED
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-300">{c.version}</td>
                    <td className="px-4 py-2.5 text-slate-400">{c.ecosystem || c.type}</td>
                    <td className="px-4 py-2.5">
                      <LicenseRiskBadge license={c.license} risk={c.license_risk} />
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-400">{c.source_dir || '—'}</td>
                    <td className="px-4 py-2.5 font-mono text-slate-500">{c.scanner || '—'}</td>
                    <td className="px-4 py-2.5">
                      {c.vuln_count > 0 ? (
                        <SeverityBadge severity={c.max_severity} />
                      ) : (
                        <span className="text-emerald-400/80">0</span>
                      )}
                    </td>
                  </tr>
                ))}
                {components.length === 0 && (
                  <tr>
                    <td colSpan={7} className="px-4 py-8 text-center text-slate-500">
                      No SBOM components reported for this application yet.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* SBOM Drift Diff */}
      {subTab === 'sbom-diff' && (
        <div className="space-y-4">
          {sbomDiffLoading && (
            <div className="py-10 text-center text-sm text-slate-400">Comparing latest SBOM snapshots...</div>
          )}
          {sbomDiffError && (
            <div className="rounded-xl border border-rose-500/40 bg-rose-950/25 p-4 text-xs text-rose-200">
              Failed to load SBOM drift diff: {sbomDiffError}
            </div>
          )}
          {sbomDiff && !sbomDiffLoading && (
            <>
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                <div className="rounded-xl border border-emerald-500/30 bg-emerald-950/15 p-3.5">
                  <div className="text-[11px] uppercase tracking-wider text-emerald-300">Added</div>
                  <div className="mt-1 text-2xl font-bold text-white">+{sbomDiff.added_count}</div>
                </div>
                <div className="rounded-xl border border-amber-500/30 bg-amber-950/15 p-3.5">
                  <div className="text-[11px] uppercase tracking-wider text-amber-300">Version Bumps</div>
                  <div className="mt-1 text-2xl font-bold text-white">{sbomDiff.upgraded_count}</div>
                </div>
                <div className="rounded-xl border border-rose-500/30 bg-rose-950/15 p-3.5">
                  <div className="text-[11px] uppercase tracking-wider text-rose-300">Removed</div>
                  <div className="mt-1 text-2xl font-bold text-white">-{sbomDiff.removed_count}</div>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-3.5">
                  <div className="text-[11px] uppercase tracking-wider text-slate-400">Unchanged</div>
                  <div className="mt-1 text-2xl font-bold text-white">{sbomDiff.unchanged_count}</div>
                </div>
              </div>

              {!sbomDiff.has_previous ? (
                <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-6 text-center text-xs text-slate-400">
                  Only one distinct SBOM sweep has been recorded so far ({sbomDiff.unchanged_count} components).
                  Once a deployment changes any dependency, side-by-side SBOM drift will appear here automatically.
                </div>
              ) : (
                <div className="space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-4 py-2 text-xs text-slate-400">
                    <span>
                      Comparing Sweep <strong className="font-mono text-slate-200">#{sbomDiff.from_snapshot_id}</strong> ({sbomDiff.from_collected_at?.slice(0, 19).replace('T', ' ')})
                      {' → '}
                      <strong className="font-mono text-slate-200">#{sbomDiff.to_snapshot_id}</strong> ({sbomDiff.to_collected_at?.slice(0, 19).replace('T', ' ')})
                    </span>
                  </div>

                  {(sbomDiff.upgraded || []).length > 0 && (
                    <div className="rounded-xl border border-amber-500/30 bg-slate-900/60 p-4">
                      <h4 className="mb-2.5 text-xs font-semibold uppercase tracking-wider text-amber-300">
                        Version Changes ({sbomDiff.upgraded.length})
                      </h4>
                      <div className="space-y-1.5 font-mono text-xs">
                        {sbomDiff.upgraded.map((u, idx) => (
                          <div key={idx} className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-slate-950/70 px-3 py-2">
                            <span className="text-slate-100">{u.name} <span className="text-slate-500">({u.ecosystem})</span></span>
                            <span>
                              <span className="text-rose-300 line-through">{u.old_version}</span>
                              <span className="mx-2 text-slate-500">→</span>
                              <span className="text-emerald-300 font-semibold">{u.new_version}</span>
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {(sbomDiff.added || []).length > 0 && (
                    <div className="rounded-xl border border-emerald-500/30 bg-slate-900/60 p-4">
                      <h4 className="mb-2.5 text-xs font-semibold uppercase tracking-wider text-emerald-300">
                        Added Dependencies ({sbomDiff.added.length})
                      </h4>
                      <div className="space-y-1.5 font-mono text-xs">
                        {sbomDiff.added.map((a, idx) => (
                          <div key={idx} className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-emerald-950/20 px-3 py-2">
                            <span className="text-emerald-200">+ {a.name}@{a.version}</span>
                            <span className="text-slate-400">{a.ecosystem}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {(sbomDiff.removed || []).length > 0 && (
                    <div className="rounded-xl border border-rose-500/30 bg-slate-900/60 p-4">
                      <h4 className="mb-2.5 text-xs font-semibold uppercase tracking-wider text-rose-300">
                        Removed Dependencies ({sbomDiff.removed.length})
                      </h4>
                      <div className="space-y-1.5 font-mono text-xs">
                        {sbomDiff.removed.map((r, idx) => (
                          <div key={idx} className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-rose-950/20 px-3 py-2">
                            <span className="text-rose-200">- {r.name}@{r.version}</span>
                            <span className="text-slate-400">{r.ecosystem}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </>
          )}
        </div>
      )}

      {/* Hosts & TLS Certificates */}
      {subTab === 'hosts' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            {hosts.map((h) => (
              <div key={h.id} className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-sm font-semibold text-white">{h.hostname}</span>
                  <PlatformBadge platform={h.platform} />
                </div>
                <div className="mt-2 space-y-1 text-slate-400">
                  <div>OS: <span className="text-slate-200">{h.os_name} {h.os_version}</span></div>
                  <div>Kernel: <span className="font-mono text-slate-300">{h.kernel_version || '—'}</span> ({h.arch})</div>
                  <div>
                    Hardware:{' '}
                    <span className="text-slate-300">
                      {(h.cpus ?? 0) > 0 || (h.memory_mb ?? 0) > 0
                        ? `${h.cpus ?? 0} vCPU · ${((h.memory_mb ?? 0) / 1024).toFixed(1)} GB RAM`
                        : 'Serverless (managed)'}
                    </span>
                  </div>
                  {h.k8s_namespace && (
                    <div>Kubernetes: <span className="font-mono text-sky-300">{h.k8s_namespace}/{h.k8s_pod}</span></div>
                  )}
                </div>
              </div>
            ))}
          </div>

          {tlsCerts.length > 0 && (
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
              <h4 className="mb-3 text-xs font-semibold uppercase tracking-wider text-slate-400">
                Discovered TLS Certificates ({tlsCerts.length})
              </h4>
              <div className="space-y-2">
                {tlsCerts.map((cert) => (
                  <div
                    key={cert.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-slate-950/70 px-3 py-2 text-xs"
                  >
                    <div>
                      <span className="font-mono font-semibold text-white">{cert.subject_cn}</span>
                      <span className="ml-2 font-mono text-slate-400">
                        {cert.hostname}
                        {cert.port > 0 ? `:${cert.port}` : ''} ({cert.source})
                      </span>
                      <div className="text-[11px] text-slate-500">
                        Issuer: {cert.issuer} · {cert.signature_algo}
                        {cert.weak_algo ? ' (WEAK)' : ''} · Expires {cert.not_after ? cert.not_after.slice(0, 10) : '—'}
                      </div>
                    </div>
                    <CertStatusBadge status={cert.status} days={cert.days_until_expiry} />
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
      {/* Modernization & Remediation Assistant */}
      {subTab === 'remediation' && (
        <div className="space-y-4">
          {briefLoading && (
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-8 text-center text-sm text-slate-400">
              Synthesizing modernization &amp; CVE remediation brief from live SBOM + EOL telemetry...
            </div>
          )}
          {briefError && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rose-500/40 bg-rose-950/30 p-4 text-xs text-rose-200">
              <span>Failed to generate remediation brief: {briefError}</span>
              <button
                onClick={() => setBriefRetry((n) => n + 1)}
                className="rounded-md border border-rose-400/40 bg-rose-500/20 px-2.5 py-1 text-[11px] font-semibold text-rose-100 hover:bg-rose-500/35"
              >
                Retry
              </button>
            </div>
          )}
          {brief && (
            <>
              <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div className="space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2.5">
                      <SeverityBadge severity={brief.risk_rating} />
                      <span className="font-mono text-xs font-semibold text-slate-300">
                        Risk Score: {brief.risk_score}/100
                      </span>
                      <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-[11px] text-emerald-300">
                        Engine: {brief.generated_by}
                      </span>
                    </div>
                    <p className="text-sm leading-relaxed text-slate-200">{brief.executive_summary}</p>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      onClick={() => copyText('md', brief.markdown_report)}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-slate-800"
                    >
                      {copiedKey === 'md' ? (
                        <Check className="h-3.5 w-3.5 text-emerald-400" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
                      )}
                      {copiedKey === 'md' ? 'Copied' : 'Copy Markdown'}
                    </button>
                    <button
                      onClick={() => downloadMarkdown(brief)}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-indigo-500/40 bg-indigo-600/20 px-3 py-1.5 text-xs font-semibold text-indigo-200 transition hover:bg-indigo-600/30"
                    >
                      <Download className="h-3.5 w-3.5" /> Download .md
                    </button>
                  </div>
                </div>

                {brief.ai_narrative ? (
                  <div className="mt-4 rounded-lg border border-indigo-500/30 bg-indigo-950/25 p-4">
                    <div className="mb-1.5 flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-indigo-300">
                      <Sparkles className="h-3.5 w-3.5" /> AI Migration Strategy
                    </div>
                    <div className="whitespace-pre-line text-xs leading-relaxed text-slate-200">
                      {brief.ai_narrative}
                    </div>
                  </div>
                ) : (
                  <div className="mt-3 text-[11px] text-slate-500">
                    Grounded deterministic playbook (zero external data sent). Set{' '}
                    <code className="text-slate-400">KARON_LLM_API_KEY</code> or local Ollama{' '}
                    <code className="text-slate-400">KARON_LLM_ENDPOINT</code> on karon-server to enable optional AI narrative synthesis.
                  </div>
                )}
              </div>

              <div className="space-y-3">
                {(brief.steps || []).map((step, idx) => {
                  const pStyle =
                    step.priority === 'P0'
                      ? 'border-rose-500/50 bg-rose-500/20 text-rose-200'
                      : step.priority === 'P1'
                      ? 'border-amber-500/40 bg-amber-500/15 text-amber-200'
                      : 'border-sky-500/40 bg-sky-500/15 text-sky-200';
                  return (
                    <div
                      key={idx}
                      className={`rounded-xl border bg-slate-900/60 p-4 ${
                        step.is_kev ? 'border-rose-500/45' : 'border-slate-800'
                      }`}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className={`rounded border px-2 py-0.5 font-mono text-[11px] font-bold ${pStyle}`}>
                            {step.priority}
                          </span>
                          {step.is_kev && <KEVBadge />}
                          <h4 className="text-sm font-semibold text-white">{step.title}</h4>
                        </div>
                        <span className="font-mono text-[11px] text-slate-400">{step.target}</span>
                      </div>
                      <p className="mt-2 text-xs text-amber-200/90">{step.impact}</p>
                      <p className="mt-1 text-xs leading-relaxed text-slate-300">{step.action}</p>
                      {step.command && (
                        <div className="mt-3 flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950 px-3 py-2">
                          <code className="break-all font-mono text-[11px] text-emerald-300">{step.command}</code>
                          <button
                            onClick={() => copyText(`cmd-${idx}`, step.command || '')}
                            className="shrink-0 rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[10px] text-slate-300 hover:bg-slate-800"
                          >
                            {copiedKey === `cmd-${idx}` ? 'Copied' : 'Copy'}
                          </button>
                        </div>
                      )}
                    </div>
                  );
                })}
                {(brief.steps || []).length === 0 && (
                  <div className="rounded-xl border border-emerald-500/30 bg-emerald-950/15 p-8 text-center text-sm text-emerald-300">
                    No urgent remediation actions required — workload is currently clean and on supported cycles.
                  </div>
                )}
              </div>
            </>
          )}
        </div>
      )}

      {/* Mend Renovate & AI Coding Agent Fix Kit (Claude Code / GitHub Copilot) */}
      {subTab === 'autofix' && (
        <div className="space-y-4">
          {fixKitLoading && (
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-8 text-center text-sm text-slate-400">
              Generating production-grounded Mend Renovate config &amp; Claude / Copilot fix prompts...
            </div>
          )}
          {fixKitError && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rose-500/40 bg-rose-950/30 p-4 text-xs text-rose-200">
              <span>Failed to generate Renovate &amp; AI Fix Kit: {fixKitError}</span>
              <button
                onClick={() => setFixKitRetry((n) => n + 1)}
                className="rounded-md border border-rose-400/40 bg-rose-500/20 px-2.5 py-1 text-[11px] font-semibold text-rose-100 hover:bg-rose-500/35"
              >
                Retry
              </button>
            </div>
          )}
          {fixKit && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-fuchsia-500/35 bg-gradient-to-r from-fuchsia-950/30 via-slate-900 to-indigo-950/30 p-5">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <h3 className="text-sm font-bold text-white">
                      Production-Grounded Mend Renovate &amp; AI Coding Agent Fix Kit
                    </h3>
                    <span className="rounded border border-emerald-500/35 bg-emerald-500/15 px-2 py-0.5 font-mono text-[10px] text-emerald-300">
                      Zero Secrets · Zero IPs · OpenVEX Aware
                    </span>
                  </div>
                  <p className="text-xs text-slate-300">
                    Synthesized from live production telemetry: <strong className="text-white">{fixKit.action_count}</strong>{' '}
                    prioritized fix(es)
                    {fixKit.vex_skipped_count > 0
                      ? ` · ${fixKit.vex_skipped_count} OpenVEX-suppressed CVE(s) automatically excluded`
                      : ''}
                    {fixKit.high_risk_license_count > 0
                      ? ` · ${fixKit.high_risk_license_count} high-risk license guardrail(s)`
                      : ''}
                    {fixKit.posture_issue_count > 0
                      ? ` · ${fixKit.posture_issue_count} runtime hardening fix(es)`
                      : ''}
                  </p>
                </div>
                <a
                  href={api.getAppRenovateUrl(app.id, true)}
                  download="renovate.json"
                  className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-indigo-500"
                >
                  <Download className="h-3.5 w-3.5" /> Download renovate.json
                </a>
              </div>

              {/* Mode switcher */}
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap gap-2">
                  {[
                    { id: 'renovate', label: 'Mend Renovate (renovate.json)' },
                    { id: 'claude', label: 'Claude Code Prompt' },
                    { id: 'copilot', label: 'GitHub Copilot Prompt' },
                  ].map((m) => (
                    <button
                      key={m.id}
                      onClick={() => setFixMode(m.id as typeof fixMode)}
                      className={`rounded-lg px-3.5 py-2 text-xs font-semibold transition ${
                        fixMode === m.id
                          ? 'bg-indigo-600 text-white'
                          : 'border border-slate-800 bg-slate-900 text-slate-300 hover:bg-slate-800'
                      }`}
                    >
                      {m.label}
                    </button>
                  ))}
                </div>
                <button
                  onClick={() =>
                    copyText(
                      `fix-${fixMode}`,
                      fixMode === 'renovate'
                        ? fixKit.renovate_json
                        : fixMode === 'claude'
                        ? fixKit.claude_code_prompt
                        : fixKit.copilot_prompt
                    )
                  }
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-semibold text-slate-200 hover:bg-slate-800"
                >
                  {copiedKey === `fix-${fixMode}` ? (
                    <Check className="h-3.5 w-3.5 text-emerald-400" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                  {copiedKey === `fix-${fixMode}`
                    ? 'Copied!'
                    : fixMode === 'renovate'
                    ? 'Copy renovate.json'
                    : fixMode === 'claude'
                    ? 'Copy for Claude Code'
                    : 'Copy for GitHub Copilot'}
                </button>
              </div>

              <pre className="max-h-[460px] overflow-auto rounded-xl border border-slate-800 bg-slate-950 p-4 font-mono text-xs leading-relaxed text-emerald-300 whitespace-pre-wrap">
                {fixMode === 'renovate'
                  ? fixKit.renovate_json
                  : fixMode === 'claude'
                  ? fixKit.claude_code_prompt
                  : fixKit.copilot_prompt}
              </pre>

              <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
                <div className="mb-1.5 flex items-center justify-between text-xs">
                  <span className="font-semibold text-slate-200">
                    Local / CI Verification Gate (Run After Renovate / Claude / Copilot Applies Fixes)
                  </span>
                  <button
                    onClick={() => copyText('verify-script', fixKit.verification_script)}
                    className="rounded border border-slate-700 bg-slate-950 px-2 py-0.5 text-[11px] text-slate-300 hover:bg-slate-800"
                  >
                    {copiedKey === 'verify-script' ? 'Copied' : 'Copy'}
                  </button>
                </div>
                <pre className="overflow-x-auto font-mono text-[11px] text-cyan-300">{fixKit.verification_script}</pre>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
