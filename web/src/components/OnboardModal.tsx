import { useEffect, useState } from 'react';
import { Check, Copy, PlusCircle, Terminal, X } from 'lucide-react';

interface Props {
  open: boolean;
  onClose: () => void;
}

const TARGETS = [
  { id: 'linux', label: 'Linux VM / Bare Metal' },
  { id: 'windows', label: 'Windows Server / IIS' },
  { id: 'k8s', label: 'Kubernetes (Helm / DaemonSet)' },
  { id: 'docker', label: 'Docker' },
  { id: 'aws', label: 'AWS Lambda & PaaS' },
  { id: 'gcp', label: 'GCP Serverless & PaaS' },
  { id: 'azure', label: 'Azure Functions & PaaS' },
  { id: 'vcenter', label: 'VMware vCenter / ESXi' },
  { id: 'aix', label: 'IBM AIX 7.2 / 7.3' },
  { id: 'mainframe', label: 'IBM Z / z/OS & COBOL' },
  { id: 'enroll', label: '1-Click mTLS Enroll' },
];

export function OnboardModal({ open, onClose }: Props) {
  const [target, setTarget] = useState('linux');
  const [appName, setAppName] = useState('my-service');
  const [env, setEnv] = useState('prod');
  const [team, setTeam] = useState('platform-eng');
  const [serverUrl, setServerUrl] = useState(() =>
    typeof window !== 'undefined' ? window.location.origin : 'https://karon.internal:8080'
  );
  const [dryRun, setDryRun] = useState(true);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;

  const cleanApp = appName.trim() || 'my-service';
  const cleanEnv = env.trim() || 'prod';
  const cleanTeam = team.trim() || 'platform-eng';
  const cleanServer = serverUrl.trim() || 'https://karon.internal:8080';
  const dryFlag = dryRun ? ' --dry-run' : '';

  const buildCommand = (): string => {
    switch (target) {
      case 'linux':
        return dryRun
          ? `# Safe zero-send dry-run on Linux (amd64 / arm64 — RHEL / Ubuntu / SLES / Oracle Linux):\nARCH="$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')"\ncurl -fsSL -o /tmp/karon-agent "https://github.com/karon-sh/karon/releases/latest/download/karon-agent-linux-\${ARCH}"\nchmod +x /tmp/karon-agent\n/tmp/karon-agent --once --dry-run --app="${cleanApp}" --env="${cleanEnv}" --team="${cleanTeam}"`
          : `# 1-line hardened systemd/cron installer on Linux (amd64/arm64/s390x/ppc64le):\ncurl -fsSL https://karon.sh/install.sh | \\\n  sudo KARON_SERVER_URL="${cleanServer}" KARON_APP_NAME="${cleanApp}" KARON_ENV="${cleanEnv}" KARON_TEAM="${cleanTeam}" sh`;
      case 'windows':
        return dryRun
          ? `# PowerShell dry-run (inspects IIS applicationHost.config, .NET Framework & NuGet locally):\nInvoke-WebRequest -Uri "https://github.com/karon-sh/karon/releases/latest/download/karon-agent-windows-amd64.exe" -OutFile ".\\karon-agent.exe"\n.\\karon-agent.exe --once --dry-run --app="${cleanApp}" --env="${cleanEnv}" --team="${cleanTeam}"`
          : `# PowerShell Administrator installer (registers 15m read-only Scheduled Task):\n$env:KARON_SERVER_URL="${cleanServer}"\n$env:KARON_APP_NAME="${cleanApp}"\n$env:KARON_ENV="${cleanEnv}"\n$env:KARON_TEAM="${cleanTeam}"\nirm https://karon.sh/install.ps1 | iex`;
      case 'k8s':
        return `# Deploy via Cosign-signed OCI Helm chart (zero git clone required):\nhelm upgrade --install karon oci://ghcr.io/karon-sh/charts/karon -n karon-system --create-namespace \\\n  --set agent.serverUrl="${cleanServer}" \\\n  --set agent.appName="${cleanApp}" \\\n  --set agent.env="${cleanEnv}" \\\n  --set agent.team="${cleanTeam}"`;
      case 'docker':
        return `docker run --rm --pid=host \\\n  -e KARON_SERVER_URL="${cleanServer}" \\\n  -e KARON_APP_NAME="${cleanApp}" \\\n  -e KARON_ENV="${cleanEnv}" \\\n  -e KARON_TEAM="${cleanTeam}" \\\n  ghcr.io/karon-sh/karon-agent:latest --once${dryFlag}`;
      case 'aws':
        return `# AWS Lambda + Managed PaaS (RDS/Aurora, MSK Kafka, ElastiCache & EKS EOL):\ndocker run --rm -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY \\\n  -e KARON_SERVER_URL="${cleanServer}" \\\n  -e KARON_AWS_LAMBDA_REGIONS="eu-west-2,us-east-1" \\\n  -e KARON_AWS_PAAS_REGIONS="eu-west-2" \\\n  -e KARON_AWS_LAMBDA_ONLY="true" \\\n  -e KARON_APP_NAME="${cleanApp}" -e KARON_ENV="${cleanEnv}" -e KARON_TEAM="${cleanTeam}" \\\n  ghcr.io/karon-sh/karon-agent:latest --once${dryFlag}`;
      case 'gcp':
        return `# GCP Cloud Functions, Cloud Run + Cloud SQL, Memorystore & GKE EOL:\nkaron-agent --gcp-only --gcp-project="my-gcp-project" --gcp-region="europe-west2" --gcp-paas="my-gcp-project" \\\n  --server="${cleanServer}" --app="${cleanApp}" --env="${cleanEnv}" --team="${cleanTeam}" --once${dryFlag}`;
      case 'azure':
        return `# Azure Functions, App Service + Managed PostgreSQL, Redis & AKS EOL:\nkaron-agent --azure-only --azure-subscription="00001111-2222-3333-4444-555566667777" \\\n  --azure-paas="00001111-2222-3333-4444-555566667777" \\\n  --server="${cleanServer}" --app="${cleanApp}" --env="${cleanEnv}" --team="${cleanTeam}" --once${dryFlag}`;
      case 'enroll':
        return `# 1-Click Bootstrap mTLS Enrollment (mint token in Integrations -> 1-Click Agent mTLS Enrollment):\nkaron-agent --server="${cleanServer}" \\\n  --enroll-token="krn_enroll_REPLACE_ME" \\\n  --enroll-dir="/var/lib/karon/pki" \\\n  --app="${cleanApp}" --env="${cleanEnv}" --team="${cleanTeam}"`;
      case 'vcenter':
        return `karon-agent --vcenter-only --vcenter-url="https://vcenter.corp.internal" \\\n  --vcenter-user="karon-ro@vsphere.local" --vcenter-password="..." --vcenter-insecure \\\n  --server="${cleanServer}" --app="${cleanApp}" --env="${cleanEnv}" --team="${cleanTeam}" --once${dryFlag}`;
      case 'aix':
        return `curl -fsSL -o /usr/local/bin/karon-agent https://github.com/karon-sh/karon/releases/latest/download/karon-agent-aix-ppc64\nchmod +x /usr/local/bin/karon-agent\n/usr/local/bin/karon-agent --once${dryFlag} --server="${cleanServer}" --app="${cleanApp}" --env="${cleanEnv}" --team="${cleanTeam}"`;
      default:
        return `# Agentless IBM z/OS (CICS, COBOL, Db2, MQ) via z/OSMF / Zowe:\nkaron-agent --zosmf-only --zosmf-url="https://zosmf.corp.internal:10443" \\\n  --server="${cleanServer}" --app="${cleanApp}" --env="${cleanEnv}" --team="${cleanTeam}" --once${dryFlag}`;
    }
  };

  const cmd = buildCommand();
  const handleCopy = () => {
    navigator.clipboard?.writeText(cmd);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-sm"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label="Connect a Host, Cluster, or Cloud Account"
    >
      <div
        className="w-full max-w-3xl overflow-hidden rounded-2xl border border-slate-700 bg-slate-900 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
          <div className="flex items-center gap-2">
            <PlusCircle className="h-5 w-5 text-indigo-400" />
            <h2 className="text-base font-bold text-white">Connect a Host, Cluster, or Cloud Account</h2>
          </div>
          <button
            onClick={onClose}
            aria-label="Close onboarding wizard"
            className="rounded-lg p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="space-y-4 p-5">
          {/* Platform selector */}
          <div className="flex flex-wrap gap-1.5">
            {TARGETS.map((t) => (
              <button
                key={t.id}
                onClick={() => setTarget(t.id)}
                className={`rounded-lg px-2.5 py-1.5 text-xs font-medium transition ${
                  target === t.id
                    ? 'bg-indigo-600 text-white'
                    : 'border border-slate-800 bg-slate-950 text-slate-300 hover:bg-slate-800'
                }`}
              >
                {t.label}
              </button>
            ))}
          </div>

          {/* Metadata inputs */}
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <label className="text-xs text-slate-400">
              Application Name
              <input
                value={appName}
                onChange={(e) => setAppName(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-white focus:border-indigo-500 focus:outline-none"
              />
            </label>
            <label className="text-xs text-slate-400">
              Environment
              <input
                value={env}
                onChange={(e) => setEnv(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-white focus:border-indigo-500 focus:outline-none"
              />
            </label>
            <label className="text-xs text-slate-400">
              Owning Team
              <input
                value={team}
                onChange={(e) => setTeam(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-white focus:border-indigo-500 focus:outline-none"
              />
            </label>
            <label className="text-xs text-slate-400">
              Karon Server URL
              <input
                value={serverUrl}
                onChange={(e) => setServerUrl(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-white focus:border-indigo-500 focus:outline-none"
              />
            </label>
          </div>

          {target !== 'k8s' && (
            <div className="flex items-center justify-between">
              <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-slate-300">
                <input
                  type="checkbox"
                  checked={dryRun}
                  onChange={(e) => setDryRun(e.target.checked)}
                  className="rounded border-slate-600 bg-slate-950 text-indigo-600"
                />
                <span>
                  Safe <code className="text-emerald-300">--dry-run</code> first (prints redacted JSON locally, sends
                  nothing)
                </span>
              </label>
            </div>
          )}

          {/* Generated snippet */}
          <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-950">
            <div className="flex items-center justify-between border-b border-slate-800 px-3.5 py-2 text-xs text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-mono">
                <Terminal className="h-3.5 w-3.5 text-emerald-400" /> Ready-to-paste command (100% read-only &amp;
                secret-redacted)
              </span>
              <button
                onClick={handleCopy}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs font-medium text-slate-200 hover:bg-slate-800"
              >
                {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                {copied ? 'Copied' : 'Copy'}
              </button>
            </div>
            <pre className="overflow-x-auto p-4 font-mono text-xs leading-relaxed text-emerald-300">{cmd}</pre>
          </div>
        </div>
      </div>
    </div>
  );
}
