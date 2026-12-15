import { useEffect, useState } from 'react';
import {
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  ShieldCheck,
  Terminal,
  XCircle,
} from 'lucide-react';
import { api } from '../api';
import type { PolicyEvaluationReport } from '../types';
import { EnvBadge, SeverityBadge } from './Badges';

interface Props {
  onSelectApp: (appId: string) => void;
}

const THRESHOLDS = ['critical', 'high', 'medium', 'low'] as const;

export function PoliciesPage({ onSelectApp }: Props) {
  const [failOn, setFailOn] = useState<string>('high');
  const [report, setReport] = useState<PolicyEvaluationReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [copiedCmd, setCopiedCmd] = useState(false);

  useEffect(() => {
    setLoading(true);
    api
      .evaluatePolicies({ fail_on: failOn })
      .then((res) => {
        setReport(res);
        setError('');
        // Auto-expand failing rules for immediate visibility
        const initExp: Record<string, boolean> = {};
        for (const r of res.results || []) {
          if (r.status === 'FAIL') initExp[r.rule.id] = true;
        }
        setExpanded(initExp);
      })
      .catch((e) => setError(String(e)))
      .finally(() => setLoading(false));
  }, [failOn]);

  const gateCmd = `curl -sf "$KARON_SERVER_URL/api/v1/policies/evaluate?fail_on=${failOn}" | jq -e '.overall_status == "PASS"'`;

  const copyGateCmd = () => {
    navigator.clipboard?.writeText(gateCmd);
    setCopiedCmd(true);
    setTimeout(() => setCopiedCmd(false), 1800);
  };

  if (loading) {
    return <div className="py-12 text-center text-sm text-slate-400">Evaluating runtime governance policies...</div>;
  }
  if (error || !report) {
    return (
      <div className="rounded-xl border border-rose-500/40 bg-rose-950/30 p-4 text-xs text-rose-200">
        Failed to evaluate policies: {error || 'Unknown error'}
      </div>
    );
  }

  const passed = report.overall_status === 'PASS';

  return (
    <div className="space-y-6">
      {/* Gate Status Header */}
      <div
        className={`rounded-xl border p-5 ${
          passed
            ? 'border-emerald-500/40 bg-emerald-950/20'
            : 'border-rose-500/45 bg-rose-950/25'
        }`}
      >
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            {passed ? (
              <ShieldCheck className="mt-0.5 h-7 w-7 shrink-0 text-emerald-400" />
            ) : (
              <XCircle className="mt-0.5 h-7 w-7 shrink-0 text-rose-400" />
            )}
            <div>
              <div className="flex flex-wrap items-center gap-2.5">
                <span
                  className={`rounded-md border px-2.5 py-0.5 font-mono text-xs font-bold uppercase ${
                    passed
                      ? 'border-emerald-400/50 bg-emerald-500/20 text-emerald-200'
                      : 'border-rose-400/50 bg-rose-500/20 text-rose-200'
                  }`}
                >
                  POLICY GATE: {report.overall_status}
                </span>
                <span className="font-mono text-xs text-slate-300">
                  {report.passed_rules}/{report.total_rules} rules passing · {report.total_violations} violation(s)
                </span>
              </div>
              <p className="mt-1.5 text-xs text-slate-300">
                Source: <code className="text-indigo-300">{report.policy_source}</code> · Set{' '}
                <code className="text-slate-200">KARON_POLICY_FILE=/etc/karon/policy.yaml</code> on{' '}
                <code className="text-slate-200">karon-server</code> to customize rules.
              </p>
            </div>
          </div>

          <div className="flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-950/70 p-1">
            <span className="px-2 text-[11px] font-medium text-slate-400">Fail on:</span>
            {THRESHOLDS.map((t) => (
              <button
                key={t}
                onClick={() => setFailOn(t)}
                className={`rounded-md px-2.5 py-1 text-[11px] font-semibold uppercase transition ${
                  failOn === t
                    ? 'bg-indigo-600 text-white'
                    : 'text-slate-400 hover:bg-slate-800 hover:text-slate-200'
                }`}
              >
                {t}
              </button>
            ))}
          </div>
        </div>

        {/* Copyable CI/CD Gate Snippet */}
        <div className="mt-4 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/80 px-3.5 py-2.5">
          <div className="flex min-w-0 items-center gap-2">
            <Terminal className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
            <code className="truncate font-mono text-[11px] text-emerald-300">{gateCmd}</code>
          </div>
          <button
            onClick={copyGateCmd}
            className="inline-flex shrink-0 items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-200 hover:bg-slate-800"
          >
            {copiedCmd ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
            {copiedCmd ? 'Copied CI Gate' : 'Copy CI Gate'}
          </button>
        </div>
      </div>

      {/* Evaluated Rule Cards */}
      <div className="space-y-3">
        {(report.results || []).map((res) => {
          const isOpen = !!expanded[res.rule.id];
          const isPass = res.status === 'PASS';
          return (
            <div
              key={res.rule.id}
              className={`overflow-hidden rounded-xl border bg-slate-900/60 ${
                isPass ? 'border-slate-800' : 'border-rose-500/35'
              }`}
            >
              <button
                onClick={() => setExpanded((prev) => ({ ...prev, [res.rule.id]: !prev[res.rule.id] }))}
                className="flex w-full items-center justify-between gap-3 px-5 py-4 text-left transition hover:bg-slate-800/35"
              >
                <div className="flex min-w-0 items-start gap-3">
                  {isOpen ? (
                    <ChevronDown className="mt-0.5 h-4 w-4 shrink-0 text-slate-400" />
                  ) : (
                    <ChevronRight className="mt-0.5 h-4 w-4 shrink-0 text-slate-400" />
                  )}
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-sm text-white">{res.rule.name}</span>
                      <SeverityBadge severity={res.rule.severity} />
                      <code className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                        {res.rule.id}
                      </code>
                    </div>
                    <p className="mt-1 text-xs text-slate-400">{res.rule.description}</p>
                  </div>
                </div>

                <div className="flex shrink-0 items-center gap-2">
                  {isPass ? (
                    <span className="inline-flex items-center gap-1 rounded-md border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-1 font-mono text-xs font-semibold text-emerald-300">
                      <CheckCircle2 className="h-3.5 w-3.5" /> PASS
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 rounded-md border border-rose-500/40 bg-rose-500/15 px-2.5 py-1 font-mono text-xs font-semibold text-rose-200">
                      <XCircle className="h-3.5 w-3.5" /> FAIL ({res.violation_count})
                    </span>
                  )}
                </div>
              </button>

              {isOpen && (
                <div className="border-t border-slate-800/80 bg-slate-950/50 px-5 py-3">
                  {(res.violations || []).length === 0 ? (
                    <div className="py-2 text-xs text-emerald-300">
                      All monitored workloads satisfy this policy rule.
                    </div>
                  ) : (
                    <div className="divide-y divide-slate-800/70">
                      {(res.violations || []).map((v, idx) => (
                        <div key={idx} className="flex flex-wrap items-start justify-between gap-3 py-3 text-xs">
                          <div className="space-y-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <button
                                onClick={() => onSelectApp(v.app_id)}
                                className="font-semibold text-indigo-300 hover:underline"
                              >
                                {v.app_name}
                              </button>
                              <EnvBadge env={v.environment} />
                              {v.team && <span className="text-slate-500">team: {v.team}</span>}
                            </div>
                            <div className="text-slate-200">{v.message}</div>
                            <div className="font-mono text-[11px] text-slate-400">Target: {v.target}</div>
                          </div>
                          <div className="rounded-lg border border-emerald-500/25 bg-emerald-950/20 px-3 py-1.5 text-[11px] text-emerald-200">
                            Fix: {v.remediation}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
