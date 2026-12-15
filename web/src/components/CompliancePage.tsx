import { useEffect, useState } from 'react';
import { CheckCircle2, AlertTriangle, XCircle, Download, FileCheck2, Lock } from 'lucide-react';
import { api } from '../api';
import type { ComplianceReport, TLSCertView } from '../types';
import { CertStatusBadge } from './Badges';

const FRAMEWORKS = [
  { id: 'dora', label: 'EU DORA' },
  { id: 'pci-dss', label: 'PCI-DSS 4.0' },
  { id: 'iso27001', label: 'ISO 27001:2022' },
  { id: 'nis2', label: 'EU NIS2' },
];

export function CompliancePage() {
  const [framework, setFramework] = useState('dora');
  const [report, setReport] = useState<ComplianceReport | null>(null);
  const [certs, setCerts] = useState<TLSCertView[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError('');
    Promise.all([api.getCompliance(framework), api.listCertificates()])
      .then(([rep, certList]) => {
        if (cancelled) return;
        setReport(rep);
        setCerts(Array.isArray(certList) ? certList : []);
        setError('');
      })
      .catch((e) => {
        if (cancelled) return;
        setReport(null);
        setError(String(e));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [framework]);

  const downloadFile = (filename: string, content: string, mime: string) => {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      {/* Framework Switcher + Export */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1.5">
          {FRAMEWORKS.map((fw) => (
            <button
              key={fw.id}
              onClick={() => setFramework(fw.id)}
              className={`rounded-lg px-3.5 py-2 text-xs font-semibold transition ${
                framework === fw.id
                  ? 'bg-indigo-600 text-white'
                  : 'border border-slate-800 bg-slate-900 text-slate-300 hover:bg-slate-800'
              }`}
            >
              {fw.label}
            </button>
          ))}
        </div>

        {report && (
          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={() =>
                downloadFile(
                  `karon-audit-${report.framework}.md`,
                  report.markdown_report,
                  'text/markdown;charset=utf-8'
                )
              }
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-slate-800"
            >
              <Download className="h-3.5 w-3.5" /> Audit Brief (.md)
            </button>
            <button
              onClick={() =>
                downloadFile(
                  `karon-audit-${report.framework}.json`,
                  JSON.stringify(report, null, 2),
                  'application/json;charset=utf-8'
                )
              }
              className="inline-flex items-center gap-1.5 rounded-lg border border-indigo-500/40 bg-indigo-600/20 px-3 py-1.5 text-xs font-semibold text-indigo-200 transition hover:bg-indigo-600/30"
            >
              <FileCheck2 className="h-3.5 w-3.5" /> Signed Evidence (.json)
            </button>
          </div>
        )}
      </div>

      {loading && (
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-10 text-center text-sm text-slate-400">
          Evaluating live technical compliance controls...
        </div>
      )}
      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-950/30 p-4 text-xs text-rose-200">{error}</div>
      )}

      {!loading && report && (
        <>
          {/* Executive Summary Card */}
          <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div>
                <h2 className="text-base font-bold text-white">{report.title}</h2>
                <div className="mt-1 flex flex-wrap items-center gap-3 font-mono text-[11px] text-slate-400">
                  <span>Generated: {report.generated_at}</span>
                  <span>·</span>
                  <span title="Tamper-evident SHA-256 digest over canonical control evidence">
                    SHA-256: <strong className="text-emerald-300">{report.sha256_digest ? `${report.sha256_digest.slice(0, 16)}…` : '—'}</strong>
                  </span>
                </div>
              </div>
              <div className="flex items-center gap-4">
                <div className="text-right">
                  <div className="text-3xl font-extrabold text-white">{report.score_percent}%</div>
                  <div className="font-mono text-[11px] text-slate-400">
                    <span className="text-emerald-400">{report.passed_controls} PASS</span> ·{' '}
                    <span className="text-amber-400">{report.warn_controls} WARN</span> ·{' '}
                    <span className="text-rose-400">{report.failed_controls} FAIL</span>
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* Controls List */}
          <div className="space-y-2.5">
            {(report.controls || []).map((c) => {
              const Icon =
                c.status === 'PASS' ? CheckCircle2 : c.status === 'WARN' ? AlertTriangle : XCircle;
              const color =
                c.status === 'PASS'
                  ? 'border-emerald-500/30 bg-emerald-950/10 text-emerald-300'
                  : c.status === 'WARN'
                  ? 'border-amber-500/40 bg-amber-950/15 text-amber-300'
                  : 'border-rose-500/45 bg-rose-950/20 text-rose-300';
              return (
                <div key={c.id} className={`rounded-xl border p-4 ${color}`}>
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="flex items-start gap-3">
                      <Icon className="mt-0.5 h-4 w-4 shrink-0" />
                      <div>
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="rounded bg-slate-950/80 px-1.5 py-0.5 font-mono text-[10px] font-bold">
                            {c.id}
                          </span>
                          <span className="font-mono text-[11px] text-slate-400">{c.article}</span>
                          <span className="text-sm font-semibold text-white">{c.title}</span>
                        </div>
                        <p className="mt-1 text-xs text-slate-300">{c.details}</p>
                        {c.affected_apps && c.affected_apps.length > 0 && (
                          <div className="mt-2 flex flex-wrap gap-1.5">
                            {c.affected_apps.map((app) => (
                              <span
                                key={app}
                                className="rounded border border-slate-700/80 bg-slate-950/80 px-2 py-0.5 font-mono text-[11px] text-slate-200"
                              >
                                {app}
                              </span>
                            ))}
                          </div>
                        )}
                      </div>
                    </div>
                    <div className="shrink-0 text-right">
                      <span className="rounded bg-slate-950/80 px-2 py-0.5 font-mono text-xs font-bold">
                        {c.status}
                      </span>
                      <div className="mt-1 font-mono text-[11px] text-slate-300">{c.metric}</div>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>

          {/* Passive TLS Certificate Inventory */}
          <div className="rounded-xl border border-slate-800 bg-slate-900/60">
            <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3.5">
              <div className="flex items-center gap-2">
                <Lock className="h-4 w-4 text-cyan-400" />
                <h3 className="text-sm font-semibold text-white">
                  Discovered TLS / X.509 Certificates ({certs.length})
                </h3>
              </div>
              <span className="text-xs text-slate-400">Passive config/PEM + loopback TLS inspection</span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 uppercase text-slate-400">
                  <tr>
                    <th className="px-4 py-2.5">Subject CN</th>
                    <th className="px-4 py-2.5">Host / Port</th>
                    <th className="px-4 py-2.5">Issuer &amp; Algorithm</th>
                    <th className="px-4 py-2.5">Expires</th>
                    <th className="px-4 py-2.5">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {certs.map((cert) => (
                    <tr key={cert.id} className="hover:bg-slate-800/30">
                      <td className="px-4 py-2.5 font-mono font-semibold text-slate-100">
                        {cert.subject_cn}
                        <div className="text-[10px] font-normal text-slate-500">{cert.app_name}</div>
                      </td>
                      <td className="px-4 py-2.5 font-mono text-slate-300">
                        {cert.hostname}
                        {cert.port > 0 ? `:${cert.port}` : ''}
                        <div className="text-[10px] text-slate-500">{cert.source}</div>
                      </td>
                      <td className="px-4 py-2.5 text-slate-300">
                        <div>{cert.issuer}</div>
                        <div className={`font-mono text-[10px] ${cert.weak_algo ? 'text-rose-400' : 'text-slate-500'}`}>
                          {cert.signature_algo}
                          {cert.weak_algo ? ' (WEAK)' : ''}
                          {cert.is_self_signed ? ' · self-signed' : ''}
                        </div>
                      </td>
                      <td className="px-4 py-2.5 font-mono text-slate-300">{cert.not_after ? cert.not_after.slice(0, 10) : '—'}</td>
                      <td className="px-4 py-2.5">
                        <CertStatusBadge status={cert.status} days={cert.days_until_expiry} />
                      </td>
                    </tr>
                  ))}
                  {certs.length === 0 && (
                    <tr>
                      <td colSpan={5} className="px-4 py-6 text-center text-slate-500">
                        No TLS certificates reported yet.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
