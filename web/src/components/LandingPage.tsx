import { useState } from 'react';
import {
  ArrowRight,
  BookOpen,
  Check,
  Copy,
  Cpu,
  Github,
  Server,
} from 'lucide-react';
import type { OverviewResponse } from '../types';
import { DOC_GUIDES } from '../data/docsGuides';
import { IS_STATIC_SITE, withBase } from '../routes';

interface Props {
  overview: OverviewResponse | null;
  onLaunchDemo: (initialTab?: string) => void;
  onOpenDocs?: (slug?: string) => void;
}

const GITHUB_URL = 'https://github.com/karon-sh/karon';

const HERO_INSTALL_CMD = `# 1. Zero-risk Linux/macOS install or dry-run
curl -fsSL https://karon.sh/install.sh | sudo sh

# 2. Zero-clone Kubernetes OCI Helm chart
helm install karon oci://ghcr.io/karon-sh/charts/karon`;

const QUICKSTART_TABS = [
  {
    id: 'local',
    label: 'Local Dev Lab',
    cmd: `git clone ${GITHUB_URL}.git
cd karon
brew bundle          # optional on macOS: installs Go, Node, Syft, Grype, kind, Lima
make dev-lab         # karon-server + live Node, Python & Go services + karon-agent
# Open http://127.0.0.1:8080`,
  },
  {
    id: 'docker',
    label: 'Docker (Public GHCR)',
    cmd: `# Pull & run the public multi-arch karon-server image (Web UI + SQLite + Grype):
docker run -d --name karon-server -p 8080:8080 \\
  -e KARON_SEED_DEMO=true -e KARON_ENABLE_GRYPE=true \\
  ghcr.io/karon-sh/karon-server:latest

# Or run the full local Syft + Grype lab from source:
git clone ${GITHUB_URL}.git && cd karon
docker compose -f deploy/docker-compose.test.yml up --build`,
  },
  {
    id: 'k8s',
    label: 'Kubernetes (EKS/GKE/AKS)',
    cmd: `# Option 1 — Cosign-Signed OCI Helm Chart (zero git clone required):
helm upgrade --install karon oci://ghcr.io/karon-sh/charts/karon \\
  -n karon-system --create-namespace

# Option 2 — Raw manifests (karon-server + read-only hostPID DaemonSet):
kubectl apply -f https://raw.githubusercontent.com/karon-sh/karon/main/deploy/k8s/server.yaml
kubectl apply -f https://raw.githubusercontent.com/karon-sh/karon/main/deploy/k8s/daemonset.yaml

# Port-forward & open the console (works on EKS, GKE, AKS, OpenShift):
kubectl -n karon-system port-forward svc/karon-server 8080:8080`,
  },
  {
    id: 'cloud',
    label: 'AWS / GCP / Azure Serverless',
    cmd: `# 1. AWS Lambda + Managed PaaS (RDS/Aurora, MSK Kafka, ElastiCache & EKS EOL):
docker run --rm -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY \\
  -e KARON_SERVER_URL="https://karon.internal:8080" -e KARON_AWS_LAMBDA_REGIONS="eu-west-2,us-east-1" \\
  -e KARON_AWS_LAMBDA_ONLY="true" ghcr.io/karon-sh/karon-agent:latest --once
karon-agent --cloud-paas-only --aws-paas=eu-west-2 --server=https://karon.internal:8080 --once

# 2. Google Cloud Functions, Cloud Run + Cloud SQL / Memorystore / GKE EOL:
karon-agent --gcp-only --gcp-project=my-gcp-prod --gcp-region=europe-west2 --gcp-paas=my-gcp-prod \\
  --server=https://karon.internal:8080 --once

# 3. Microsoft Azure Functions, App Service + Azure Postgres / Redis / AKS EOL:
karon-agent --azure-only --azure-subscription=00001111-2222-3333-4444-555566667777 \\
  --azure-paas=00001111-2222-3333-4444-555566667777 --server=https://karon.internal:8080 --once

# Full AWS / GCP / Azure guides & sidecar samples: ${GITHUB_URL}/blob/main/docs/CLOUD_DEPLOYMENT.md`,
  },
  {
    id: 'legacy',
    label: 'Bare Metal / VMware (Legacy)',
    cmd: `# One-line install on RHEL 7/8/9, Oracle Linux 7/8/9, SLES 12/15, Ubuntu 18.04+ (amd64/arm64/s390x/ppc64le):
curl -fsSL https://karon.sh/install.sh | \\
  sudo KARON_SERVER_URL="https://karon.internal:8080" \\
       KARON_APP_NAME="warehouse-erp" \\
       KARON_ENV="prod" \\
       sh

# Air-gapped / zero-daemon cron mode — download the ~8MB static zero-glibc binary directly:
curl -fsSL -o /usr/local/bin/karon-agent \\
  ${GITHUB_URL}/releases/latest/download/karon-agent-linux-amd64
chmod +x /usr/local/bin/karon-agent
/usr/local/bin/karon-agent --once --server=https://karon.internal:8080 --app=warehouse-erp --env=prod`,
  },
  {
    id: 'mainframe',
    label: 'IBM Z / Mainframe & COBOL',
    cmd: `# 1. Linux on IBM Z / LinuxONE / z/VM (s390x static binary — auto-detects compiled COBOL via ELF/libcob):
curl -fsSL -o /usr/local/bin/karon-agent \\
  ${GITHUB_URL}/releases/latest/download/karon-agent-linux-s390x
chmod +x /usr/local/bin/karon-agent
/usr/local/bin/karon-agent --once --server=https://karon.internal:8080 --app=zlinux-ledger-cobol --env=prod

# 2. Classic IBM z/OS (CICS, COBOL, Db2, MQ, USS Liberty) — agentless via z/OSMF / Zowe REST API:
karon-agent --zosmf-only --zosmf-url=https://zosmf.corp.internal:10443 \\
  --server=https://karon.internal:8080 --app=core-ledger-cics --env=prod

# 3. Try it locally on macOS (Docker QEMU s390x compiled COBOL daemon + z/OSMF emulator):
make mainframe-lab`,
  },
  {
    id: 'enterprise',
    label: 'vCenter / AIX / Kernel 2.6',
    cmd: `# 1. VMware ESXi (6.0–8.0) & vCenter — agentless read-only poll (zero software on ESXi hypervisors):
karon-agent --vcenter-only --vcenter-url=https://vcenter-dc1.corp.internal \\
  --vcenter-user="karon-ro@vsphere.local" --vcenter-password="..." --vcenter-insecure \\
  --server=https://karon.internal:8080

# 2. IBM AIX 7.2 / 7.3 (ppc64 native binary — oslevel + lslpp SBOM):
curl -fsSL -o /usr/local/bin/karon-agent \\
  ${GITHUB_URL}/releases/latest/download/karon-agent-aix-ppc64
chmod +x /usr/local/bin/karon-agent
/usr/local/bin/karon-agent --once --server=https://karon.internal:8080 --app=erp-order-aix --env=prod

# 3. Ultra-legacy Linux (Kernel 2.6: SLES 10, openSUSE 11.1, RHEL 5/6) & AIX 7.1 — agentless SSH POSIX probe:
ssh readonly@sles10-host 'KARON_APP_NAME=legacy-erp KARON_ENV=prod sh -s -- --dry-run' \\
  < scripts/karon-legacy-probe.sh \\
  | curl -fsSL -X POST -H "Content-Type: application/json" --data-binary @- \\
    https://karon.internal:8080/api/v1/snapshots`,
  },
  {
    id: 'ai-mcp',
    label: 'AI / MCP & Renovate',
    cmd: `# 1. Connect Claude Code directly to Karon's read-only live production MCP server (7 tools, RBAC-scoped):
claude mcp add --transport http karon https://karon.internal:8080/api/v1/mcp \\
  --header "Authorization: Bearer \${KARON_READ_API_KEY}"

# 2. Extend Karon's Org-Wide Mend Renovate preset from ANY repo's renovate.json:
#    { "$schema": "https://docs.renovatebot.com/renovate-schema.json",
#      "extends": ["https://karon.internal:8080/api/v1/renovate-preset.json"] }
curl -fsS https://karon.internal:8080/api/v1/renovate-preset.json | jq '.packageRules | length'

# 3. Block vulnerable / AGPL / EOL / :latest builds in GitHub Actions before deploy (5 lines):
#    - uses: karon-sh/karon/.github/actions/policy-gate@v2.0.0
#      with: { target: "dir:.", server-url: "https://karon.internal:8080", app-name: "order-api", fail-on: "high" }
karon-agent --scan-image="dir:." --server=https://karon.internal:8080 --app=order-api --policy-fail-on=high`,
  },
];

export function LandingPage({ overview, onLaunchDemo, onOpenDocs }: Props) {
  const [qsTab, setQsTab] = useState('local');
  const [copied, setCopied] = useState(false);
  const [heroCopied, setHeroCopied] = useState(false);

  const openDocs = (slug?: string) => onOpenDocs?.(slug || 'getting-started');
  const logoSrc = withBase('/karon-icon-512.png');

  const qsGuideMap: Record<string, string> = {
    local: 'getting-started',
    docker: 'getting-started',
    k8s: 'kubernetes',
    cloud: 'cloud-serverless',
    legacy: 'linux-legacy',
    mainframe: 'enterprise-mainframe',
    enterprise: 'enterprise-mainframe',
    'ai-mcp': 'integrations-renovate-ai-mcp',
  };

  const activeSnippet = QUICKSTART_TABS.find((t) => t.id === qsTab) || QUICKSTART_TABS[0];
  const appVersion = (
    overview?.server_version ||
    (typeof __KARON_VERSION__ !== 'undefined' ? __KARON_VERSION__ : '') ||
    '2.0.0'
  ).replace(/^v/, '');

  const handleCopy = () => {
    navigator.clipboard?.writeText(activeSnippet.cmd).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    });
  };

  const handleHeroCopy = () => {
    navigator.clipboard?.writeText(HERO_INSTALL_CMD).then(() => {
      setHeroCopied(true);
      setTimeout(() => setHeroCopied(false), 1800);
    });
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      {/* Subtle hero radial glow matching the brand palette */}
      <div className="pointer-events-none fixed inset-x-0 top-0 -z-0 h-[560px] bg-[radial-gradient(ellipse_at_top_right,_rgba(99,102,241,0.22),_rgba(14,165,233,0.06)_40%,_rgba(2,6,23,0)_72%)]" />

      {/* Navbar */}
      <header className="sticky top-0 z-20 border-b border-slate-800/80 bg-slate-950/85 backdrop-blur">
        <div className="mx-auto flex max-w-6xl items-center justify-between px-6 py-3.5">
          <div className="flex items-center gap-2.5">
            <img
              src={logoSrc}
              alt="karon.sh logo"
              className="h-8 w-8 rounded-lg shadow-lg shadow-sky-500/15 ring-1 ring-indigo-400/35"
            />
            <div className="flex items-center gap-2">
              <span className="text-sm font-bold tracking-tight text-white">karon.sh</span>
              <span className="hidden rounded border border-slate-700/80 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-400 sm:inline">
                v{appVersion} · Apache-2.0
              </span>
            </div>
          </div>

          <nav className="hidden items-center gap-6 text-xs font-medium text-slate-400 md:flex">
            <a href="#capabilities" className="transition hover:text-white">
              Capabilities
            </a>
            <a href="#quickstart" className="transition hover:text-white">
              Quick Start
            </a>
            <button
              onClick={() => openDocs('getting-started')}
              className="inline-flex items-center gap-1.5 text-cyan-300 transition hover:text-cyan-200"
            >
              <BookOpen className="h-3.5 w-3.5" /> Engineering Docs
            </button>
            <a href="#editions" className="transition hover:text-white">
              Editions
            </a>
            <a
              href={GITHUB_URL}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1.5 transition hover:text-white"
            >
              <Github className="h-3.5 w-3.5" /> GitHub
            </a>
          </nav>

          <button
            onClick={() => onLaunchDemo('overview')}
            className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-2 text-xs font-semibold text-white shadow-lg shadow-indigo-600/25 transition hover:bg-indigo-500"
          >
            Launch Live Demo <ArrowRight className="h-3.5 w-3.5" />
          </button>
        </div>
      </header>

      <main className="relative z-10">
        {/* Clean Split Hero — modeled on the brand showcase frame */}
        <section className="mx-auto max-w-6xl px-6 pb-20 pt-14 lg:pt-20">
          <div className="grid grid-cols-1 items-center gap-12 lg:grid-cols-12">
            {/* Left Column */}
            <div className="lg:col-span-7">
              <div className="inline-flex items-center gap-2 rounded-full border border-emerald-500/35 bg-emerald-500/10 px-3.5 py-1 font-mono text-[11px] font-semibold tracking-wide text-emerald-300">
                <span className="h-2 w-2 animate-pulse rounded-full bg-emerald-400" />
                {overview ? (
                  <span>
                    Live Demo Active · {overview.total_apps} Apps · {overview.total_processes} Live Runtimes ·{' '}
                    {overview.unique_cves} CVEs
                  </span>
                ) : (
                  <span>OPEN SOURCE · APACHE 2.0 · ZERO TELEMETRY</span>
                )}
              </div>

              <h1 className="mt-6 text-4xl font-extrabold tracking-tight text-white sm:text-5xl lg:text-[2.95rem] lg:leading-[1.1]">
                See what&apos;s{' '}
                <span className="bg-gradient-to-r from-sky-400 via-cyan-300 to-indigo-400 bg-clip-text text-transparent">
                  actually running
                </span>
                <br />
                in production.
              </h1>

              <p className="mt-5 max-w-xl text-base leading-relaxed text-slate-400">
                Strictly read-only runtime discovery, CycloneDX 1.5 SBOMs &amp; ML-BOMs, passive in-memory loaded
                reachability, CISA KEV attack paths, and full EOL radar — from Kubernetes, backend brokers (Kafka,
                RabbitMQ, Elasticsearch), AI/LLM servers, and managed cloud PaaS down to forgotten VMs, Windows IIS,
                IBM AIX, and IBM Z COBOL.
              </p>

              {/* Direct 2-Command Quick Install Card */}
              <div className="mt-7 overflow-hidden rounded-2xl border border-indigo-500/35 bg-slate-900/90 shadow-xl shadow-black/40">
                <div className="flex items-center justify-between border-b border-slate-800/80 bg-slate-950/70 px-4 py-2">
                  <span className="font-mono text-[11px] text-slate-400">Try in 60 seconds</span>
                  <button
                    onClick={handleHeroCopy}
                    className="inline-flex items-center gap-1.5 rounded-md border border-slate-700/80 bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-slate-300 transition hover:bg-slate-800 hover:text-white"
                  >
                    {heroCopied ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
                    {heroCopied ? 'Copied' : 'Copy'}
                  </button>
                </div>
                <div className="overflow-x-auto px-4 py-3.5 font-mono text-xs leading-relaxed">
                  <div className="text-slate-500"># 1. Zero-risk Linux/macOS install or dry-run</div>
                  <div className="text-emerald-300">curl -fsSL https://karon.sh/install.sh | sudo sh</div>
                  <div className="mt-2.5 text-slate-500"># 2. Zero-clone Kubernetes OCI Helm chart</div>
                  <div className="text-emerald-300">helm install karon oci://ghcr.io/karon-sh/charts/karon</div>
                </div>
              </div>

              {/* Primary CTAs */}
              <div className="mt-7 flex flex-wrap items-center gap-2.5">
                <button
                  onClick={() => onLaunchDemo('overview')}
                  className="inline-flex items-center gap-2 rounded-xl bg-indigo-600 px-4 py-2.5 text-sm font-semibold text-white shadow-lg shadow-indigo-600/30 transition hover:bg-indigo-500"
                >
                  Launch Interactive Demo <ArrowRight className="h-4 w-4" />
                </button>
                <button
                  onClick={() => openDocs('getting-started')}
                  className="inline-flex items-center gap-2 rounded-xl border border-cyan-500/40 bg-cyan-950/30 px-4 py-2.5 text-sm font-semibold text-cyan-200 transition hover:bg-cyan-950/55"
                >
                  <BookOpen className="h-4 w-4 text-cyan-400" /> Engineering How-Tos
                </button>
                <button
                  onClick={() => onLaunchDemo('legacy')}
                  className="inline-flex items-center gap-1.5 rounded-xl border border-slate-800 bg-slate-900/70 px-3.5 py-2.5 text-sm font-medium text-slate-300 transition hover:border-amber-500/40 hover:text-amber-200"
                >
                  Legacy &amp; EOL Radar
                </button>
              </div>

              {IS_STATIC_SITE && (
                <p className="mt-3 text-xs text-slate-500">
                  Docs &amp; homepage load instantaneously from GitHub Pages. Interactive live console runs on Render
                  (free tier may take ~20s on first cold boot).
                </p>
              )}

              <div className="mt-7 flex flex-wrap items-center gap-x-5 gap-y-2 text-xs text-slate-500">
                <span className="inline-flex items-center gap-1.5">
                  <Check className="h-3.5 w-3.5 text-emerald-400" /> Single static zero-CGO binary
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <Check className="h-3.5 w-3.5 text-emerald-400" /> Secret-redacted on-host
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <Check className="h-3.5 w-3.5 text-emerald-400" /> Renovate · MCP Server · Slack · Teams · Jira · PagerDuty · ServiceNow · DX
                </span>
              </div>
            </div>

            {/* Right Column — Clean Neon Brand Emblem Card */}
            <div className="lg:col-span-5">
              <div className="relative overflow-hidden rounded-3xl border border-slate-800/90 bg-slate-900/75 p-8 text-center shadow-2xl shadow-black/50 backdrop-blur">
                <div className="pointer-events-none absolute inset-0 bg-[radial-gradient(circle_at_50%_38%,_rgba(56,189,248,0.14),_rgba(99,102,241,0.08)_42%,_transparent_72%)]" />
                <div className="relative z-10">
                  <img
                    src={logoSrc}
                    alt="karon.sh emblem"
                    className="mx-auto h-56 w-56 rounded-[40px] shadow-[0_24px_60px_rgba(56,189,248,0.22)] ring-1 ring-indigo-400/35 sm:h-60 sm:w-60"
                  />
                  <div className="mt-6 text-3xl font-extrabold tracking-tight text-white">karon.sh</div>
                  <div className="mt-1.5 font-mono text-xs text-sky-400">
                    v{appVersion} · Runtime Landscape &amp; CVE Atlas
                  </div>

                  <div className="mt-7 grid grid-cols-3 gap-2.5 border-t border-slate-800/80 pt-5 text-center">
                    <div className="rounded-xl border border-slate-800/80 bg-slate-950/70 px-2 py-2.5">
                      <div className="font-mono text-xs font-bold text-emerald-300">&lt;10 MiB</div>
                      <div className="mt-0.5 text-[10px] text-slate-400">Agent RAM</div>
                    </div>
                    <div className="rounded-xl border border-slate-800/80 bg-slate-950/70 px-2 py-2.5">
                      <div className="font-mono text-xs font-bold text-sky-300">Read-Only</div>
                      <div className="mt-0.5 text-[10px] text-slate-400">Zero Writes</div>
                    </div>
                    <div className="rounded-xl border border-slate-800/80 bg-slate-950/70 px-2 py-2.5">
                      <div className="font-mono text-xs font-bold text-indigo-300">K8s → z/OS</div>
                      <div className="mt-0.5 text-[10px] text-slate-400">Full Estate</div>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* Band 1 — 4-Pillar Platform Capabilities & Production Guarantees */}
        <section id="capabilities" className="border-t border-slate-800/70 bg-slate-900/30 py-18">
          <div className="mx-auto max-w-6xl px-6">
            <div className="max-w-2xl">
              <h2 className="text-2xl font-bold text-white sm:text-3xl">
                From live processes to automated remediation
              </h2>
              <p className="mt-2 text-sm text-slate-400">
                Inspects what is actually executing on disk and in memory — replacing stale CMDB spreadsheets with
                verifiable SBOMs, attack paths, and one-click fixes.
              </p>
            </div>

            <div className="mt-8 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
              {[
                {
                  badge: '01 · DISCOVER',
                  color: 'text-amber-300',
                  title: 'Full-Stack & AI Archaeology',
                  items: [
                    'Top 10 languages + COBOL, CICS, IIS & SPA bundles',
                    'Kafka, RabbitMQ, ES/OpenSearch, Vault & 30+ backend EOLs',
                    'AI/LLM Shadow AI & ML-BOM (Ollama, vLLM, Triton, Qdrant)',
                    'K8s /version, Cloud Serverless & PaaS (RDS, MSK, GKE/AKS)',
                  ],
                  tab: 'legacy',
                },
                {
                  badge: '02 · PRIORITIZE',
                  color: 'text-rose-300',
                  title: 'In-Memory Reachability & Graph',
                  items: [
                    'OSV.dev + Grype + CISA KEV + EPSS + CONFIRMED LOADED',
                    'Live Topology Graph (protocol filters, Blast-Radius, SVG/PNG)',
                    '14 hardening checks (:latest tags, Kafka, Shadow AI, pickle)',
                    'SBOM Drift Diff Viewer, TLS expiry, SPDX & OpenVEX',
                  ],
                  tab: 'map',
                },
                {
                  badge: '03 · FIX FAST',
                  color: 'text-fuchsia-300',
                  title: 'Impact Simulator, Renovate & MCP',
                  items: [
                    'Top-3 Fixes Blast-Radius Impact Simulator (-% KEVs & paths)',
                    'Org-wide & per-app Mend Renovate presets',
                    'Read-only MCP server (HTTP + stdio) & Claude/Copilot kits',
                    'Pre-deploy CI image gate (karon-agent --scan-image)',
                  ],
                  tab: 'vulnerabilities',
                },
                {
                  badge: '04 · GOVERN',
                  color: 'text-emerald-300',
                  title: 'Enterprise Stack & Scale Ready',
                  items: [
                    'Slack, MS Teams Adaptive Cards, Jira Epics & PagerDuty',
                    'Bidirectional ServiceNow CMDB + HA-locked DX syncs',
                    '1-Click Agent mTLS Enrollment, Federation & SCIM 2.0',
                    'OIDC SSO + Postgres 16 RLS + SHA-256 SIEM audit log',
                  ],
                  tab: 'integrations',
                },
              ].map((pillar) => (
                <div
                  key={pillar.badge}
                  className="flex flex-col justify-between rounded-2xl border border-slate-800/90 bg-slate-950/75 p-5"
                >
                  <div>
                    <div className={`font-mono text-[11px] font-bold tracking-wider ${pillar.color}`}>{pillar.badge}</div>
                    <h3 className="mt-2 text-sm font-bold text-white">{pillar.title}</h3>
                    <ul className="mt-3 space-y-1.5 text-xs text-slate-400">
                      {pillar.items.map((it) => (
                        <li key={it} className="flex items-start gap-1.5">
                          <Check className="mt-0.5 h-3 w-3 shrink-0 text-emerald-400" />
                          <span>{it}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                  <button
                    onClick={() => onLaunchDemo(pillar.tab)}
                    className="mt-4 inline-flex items-center gap-1 text-xs font-semibold text-indigo-400 transition hover:text-indigo-300"
                  >
                    Explore in Live Console <ArrowRight className="h-3 w-3" />
                  </button>
                </div>
              ))}
            </div>

            {/* Compact Safety & Scale Guarantees */}
            <div className="mt-6 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
              {[
                {
                  metric: '<10 MiB RAM',
                  label: 'Bounded Agent Footprint',
                  detail: 'GOMAXPROCS(1), nice 19, CPUQuota=10% & MemoryMax=128M.',
                },
                {
                  metric: '1,000+ snaps/sec',
                  label: 'Verified Fleet Capacity',
                  detail: 'Benchmarked for 30k+ hosts with PostgreSQL 16 HA.',
                },
                {
                  metric: 'mTLS + SIEM Audit',
                  label: 'Zero-Trust & Tamper-Evident',
                  detail: 'X.509 agent auth, OIDC RBAC & SHA-256 hash-chained audit log.',
                },
                {
                  metric: '100% Read-Only',
                  label: 'Secret-Redacted & MCP-Safe',
                  detail: 'Never mutates workloads; scrubs secrets on-host before export.',
                },
              ].map((g) => (
                <div key={g.label} className="rounded-xl border border-slate-800/80 bg-slate-950/50 px-4 py-3.5">
                  <div className="flex items-baseline justify-between gap-2">
                    <span className="font-mono text-xs font-bold text-emerald-300">{g.metric}</span>
                    <span className="text-[11px] font-semibold text-slate-200">{g.label}</span>
                  </div>
                  <p className="mt-1 text-[11px] leading-relaxed text-slate-400">{g.detail}</p>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* Band 2 — Multi-Platform Quick Start + Supported Stack */}
        <section id="quickstart" className="mx-auto max-w-6xl px-6 py-18">
          <div className="mx-auto max-w-4xl">
            <div className="text-center">
              <h2 className="text-2xl font-bold text-white sm:text-3xl">Deploy Anywhere in 60 Seconds</h2>
              <p className="mt-2 text-sm text-slate-400">
                Copy-paste rollouts for local labs, Kubernetes, cloud serverless, legacy VMs, IBM AIX, IBM Z COBOL, and
                IDE MCP servers.
              </p>
            </div>

            <div className="mt-8 overflow-hidden rounded-2xl border border-slate-800 bg-slate-950">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 bg-slate-900/80 px-4 py-2.5">
                <div className="flex flex-wrap gap-1.5">
                  {QUICKSTART_TABS.map((t) => (
                    <button
                      key={t.id}
                      onClick={() => setQsTab(t.id)}
                      className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                        qsTab === t.id
                          ? 'bg-indigo-600 text-white'
                          : 'text-slate-400 hover:bg-slate-800 hover:text-slate-200'
                      }`}
                    >
                      {t.label}
                    </button>
                  ))}
                </div>
                <button
                  onClick={handleCopy}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs text-slate-300 transition hover:bg-slate-800"
                >
                  {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                  {copied ? 'Copied' : 'Copy'}
                </button>
              </div>
              <pre className="overflow-x-auto p-5 font-mono text-xs leading-relaxed text-emerald-300">
                {activeSnippet.cmd}
              </pre>
              <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-800/80 bg-slate-900/50 px-4 py-2.5 text-xs">
                <span className="text-slate-400">
                  Need IAM policies, Helm values, Ansible inventory, or troubleshooting steps?
                </span>
                <button
                  onClick={() => openDocs(qsGuideMap[qsTab] || 'getting-started')}
                  className="inline-flex items-center gap-1 font-semibold text-cyan-300 hover:text-cyan-200"
                >
                  Open full {activeSnippet.label} guide <ArrowRight className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          </div>

          {/* Compact Supported Stack Strip */}
          <div className="mt-10 grid grid-cols-1 gap-4 rounded-2xl border border-slate-800/90 bg-slate-900/40 p-5 md:grid-cols-2">
            <div>
              <div className="flex items-center gap-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                <Cpu className="h-3.5 w-3.5 text-indigo-400" /> Detected Runtimes &amp; SBOMs
              </div>
              <div className="mt-2.5 flex flex-wrap gap-1.5 font-mono text-[11px]">
                {[
                  'Java / Kotlin / Scala',
                  'Node / Bun / Deno / TS',
                  'Python (uv/Poetry/pip)',
                  '.NET / IIS w3wp',
                  'Go & Rust',
                  'C / C++ ELF',
                  'PHP & Ruby',
                  'Swift & Elixir',
                  'React / Angular / Vue SPA',
                  'COBOL / CICS / Db2 / MQ',
                  'Kafka / RabbitMQ / ES / OpenSearch / Vault / NATS',
                  'Ollama / vLLM / Triton / TGI / Qdrant (ML-BOM)',
                  'Nginx / Envoy / Traefik / Kong / Postgres / Valkey',
                ].map((tag) => (
                  <span key={tag} className="rounded-md border border-slate-800 bg-slate-950 px-2 py-0.5 text-slate-300">
                    {tag}
                  </span>
                ))}
              </div>
            </div>
            <div>
              <div className="flex items-center gap-2 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                <Server className="h-3.5 w-3.5 text-emerald-400" /> Target Environments &amp; OS
              </div>
              <div className="mt-2.5 flex flex-wrap gap-1.5 font-mono text-[11px]">
                {[
                  'Kubernetes (EKS / GKE / AKS + /version EOL)',
                  'Docker (GHCR)',
                  'AWS Lambda · RDS · MSK · ElastiCache',
                  'GCP Run · Cloud SQL · Memorystore',
                  'Azure Functions · Postgres · Redis · AKS',
                  'VMware ESXi / vCenter',
                  'RHEL / OL / SLES / Ubuntu / Alpine',
                  'Windows Server & IIS',
                  'IBM AIX 7.1–7.3 (ppc64)',
                  'IBM Z (s390x) & z/OSMF',
                  'Kernel 2.6 Legacy SSH Probe',
                ].map((tag) => (
                  <span key={tag} className="rounded-md border border-slate-800 bg-slate-950 px-2 py-0.5 text-slate-300">
                    {tag}
                  </span>
                ))}
              </div>
            </div>
          </div>
        </section>

        {/* Band 3 — Engineering How-To Guides Hub */}
        <section id="guides" className="border-t border-slate-800/70 bg-slate-900/25 py-18">
          <div className="mx-auto max-w-6xl px-6">
            <div className="flex flex-wrap items-end justify-between gap-4">
              <div className="max-w-2xl">
                <div className="inline-flex items-center gap-1.5 font-mono text-xs font-semibold uppercase tracking-wider text-cyan-400">
                  <BookOpen className="h-3.5 w-3.5" /> Engineering How-Tos &amp; Runbooks
                </div>
                <h2 className="mt-2 text-2xl font-bold text-white sm:text-3xl">
                  Copy-paste playbooks for every environment
                </h2>
              </div>
              <button
                onClick={() => openDocs('getting-started')}
                className="inline-flex items-center gap-1.5 rounded-xl border border-cyan-500/40 bg-cyan-950/30 px-4 py-2 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-950/55"
              >
                Browse All {DOC_GUIDES.length} Guides <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>

            <div className="mt-7 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
              {DOC_GUIDES.map((g) => (
                <button
                  key={g.slug}
                  onClick={() => openDocs(g.slug)}
                  className="group flex flex-col justify-between rounded-2xl border border-slate-800 bg-slate-950/75 p-5 text-left transition hover:border-cyan-500/45 hover:bg-slate-900/90"
                >
                  <div>
                    <div className="flex items-center justify-between gap-2 text-[11px]">
                      <span className="rounded bg-slate-900 px-2 py-0.5 font-mono text-indigo-300">{g.category}</span>
                      <span className="font-mono text-slate-500">{g.readTime}</span>
                    </div>
                    <h3 className="mt-3 text-sm font-bold text-white group-hover:text-cyan-200">{g.shortTitle}</h3>
                    <p className="mt-1.5 line-clamp-2 text-xs leading-relaxed text-slate-400">{g.subtitle}</p>
                  </div>
                  <span className="mt-4 inline-flex items-center gap-1 text-xs font-semibold text-cyan-400 group-hover:text-cyan-300">
                    Read Guide <ArrowRight className="h-3 w-3 transition group-hover:translate-x-0.5" />
                  </span>
                </button>
              ))}
            </div>
          </div>
        </section>

        {/* Band 4 — Open Source vs. Cloud & Enterprise Editions */}
        <section id="editions" className="border-t border-slate-800/70 bg-slate-950 py-18">
          <div className="mx-auto max-w-6xl px-6">
            <div className="mx-auto max-w-2xl text-center">
              <span className="font-mono text-xs font-semibold uppercase tracking-wider text-emerald-400">
                Apache-2.0 Open Core · Zero Vendor Lock-In
              </span>
              <h2 className="mt-2 text-2xl font-bold text-white sm:text-3xl">
                Open Source Forever. Ready for Enterprise Scale.
              </h2>
            </div>

            <div className="mt-9 grid grid-cols-1 gap-5 lg:grid-cols-3">
              {[
                {
                  badge: 'OPEN SOURCE · FREE FOREVER',
                  badgeCls: 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300',
                  borderCls: 'border-slate-800 bg-slate-900/60',
                  title: 'Karon Community (Apache-2.0)',
                  subtitle: 'Full self-hosted runtime discovery, SBOM, CVE/KEV/EPSS, Renovate & MCP stack.',
                  features: [
                    'Unlimited hosts, K8s clusters, VMs, IIS, AIX, IBM Z & cloud serverless',
                    'SQLite or multi-replica PostgreSQL HA + strict agent mTLS',
                    'OSV.dev + Anchore Grype + CISA KEV + EPSS + OpenVEX',
                    'Org-wide Mend Renovate preset + Read-Only MCP Server (HTTP & stdio)',
                    'EU DORA, PCI-DSS 4.0, ISO 27001, NIS2 & Boardroom Briefings',
                  ],
                  cta: 'Self-Host in 60 Seconds',
                  onClick: () => openDocs('getting-started'),
                  btnCls: 'border border-emerald-500/45 bg-emerald-600/20 text-emerald-200 hover:bg-emerald-600/30',
                },
                {
                  badge: 'MANAGED SAAS · EARLY ACCESS',
                  badgeCls: 'border-indigo-400/50 bg-indigo-500/20 text-indigo-200',
                  borderCls: 'border-indigo-500/45 bg-gradient-to-b from-indigo-950/35 to-slate-900/75',
                  title: 'Karon Cloud',
                  subtitle: 'Zero-ops multi-tenant control plane for fast-moving platform & AppSec teams.',
                  features: [
                    'One-click agent enrollment tokens & automated mTLS PKI rotation',
                    'Managed multi-tenant PostgreSQL + continuous Grype/KEV enrichment',
                    '365-day historical drift timeline & CVE burn-down archive',
                    'One-click Slack, ServiceNow, DX & GitHub App OAuth integrations',
                    'Zero server infrastructure to patch or maintain',
                  ],
                  cta: 'Join Karon Cloud Early Access',
                  href: 'https://github.com/karon-sh/karon/discussions',
                  btnCls: 'bg-indigo-600 text-white hover:bg-indigo-500 shadow-lg shadow-indigo-600/25',
                },
                {
                  badge: 'REGULATED & AIR-GAPPED',
                  badgeCls: 'border-cyan-500/40 bg-cyan-500/15 text-cyan-200',
                  borderCls: 'border-slate-800 bg-slate-900/60',
                  title: 'Karon Enterprise (Self-Hosted)',
                  subtitle: 'Designed for regulated enterprises and strict PCI / DORA enclaves.',
                  features: [
                    'Hub-and-spoke multi-enclave federation (PCI CDE, mainframe DMZ, cloud)',
                    'Automated Entra ID / Okta SCIM group-to-RBAC team synchronization',
                    'Bidirectional ServiceNow CMDB ownership pull & auto-closing incidents',
                    'Multi-year immutable auditor evidence vaults & custom compliance packs',
                    'Signed FIPS builds, dedicated onboarding & enterprise SLA support',
                  ],
                  cta: 'Request Enterprise Pilot',
                  href: 'https://github.com/karon-sh/karon/blob/main/docs/EXECUTIVE_BRIEF.md',
                  btnCls: 'border border-cyan-500/40 bg-cyan-950/35 text-cyan-200 hover:bg-cyan-950/60',
                },
              ].map((tier) => (
                <div
                  key={tier.title}
                  className={`flex flex-col justify-between rounded-2xl border p-6 ${tier.borderCls}`}
                >
                  <div>
                    <span
                      className={`inline-block rounded-md border px-2 py-0.5 font-mono text-[10px] font-bold tracking-wider ${tier.badgeCls}`}
                    >
                      {tier.badge}
                    </span>
                    <h3 className="mt-3 text-lg font-bold text-white">{tier.title}</h3>
                    <p className="mt-1.5 text-xs leading-relaxed text-slate-400">{tier.subtitle}</p>
                    <ul className="mt-5 space-y-2 text-xs text-slate-300">
                      {tier.features.map((f) => (
                        <li key={f} className="flex items-start gap-2">
                          <Check className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
                          <span>{f}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                  {'onClick' in tier && tier.onClick ? (
                    <button
                      onClick={tier.onClick}
                      className={`mt-6 inline-flex w-full items-center justify-center gap-1.5 rounded-xl px-4 py-2.5 text-xs font-semibold transition ${tier.btnCls}`}
                    >
                      {tier.cta} <ArrowRight className="h-3.5 w-3.5" />
                    </button>
                  ) : (
                    <a
                      href={tier.href}
                      target="_blank"
                      rel="noreferrer"
                      className={`mt-6 inline-flex w-full items-center justify-center gap-1.5 rounded-xl px-4 py-2.5 text-xs font-semibold transition ${tier.btnCls}`}
                    >
                      {tier.cta} <ArrowRight className="h-3.5 w-3.5" />
                    </a>
                  )}
                </div>
              ))}
            </div>
          </div>
        </section>
      </main>

      <footer className="border-t border-slate-800/80 py-8 text-center text-xs text-slate-500">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-6">
          <div className="flex items-center gap-2">
            <img src={logoSrc} alt="karon.sh logo" className="h-5 w-5 rounded ring-1 ring-indigo-400/30" />
            <span className="font-semibold text-slate-300">karon.sh</span>
            <span>· Apache-2.0 · © 2026 Antonio Terreno</span>
          </div>
          <div className="flex items-center gap-5">
            <button onClick={() => openDocs('getting-started')} className="hover:text-slate-300">
              Engineering Docs
            </button>
            <button onClick={() => onLaunchDemo('overview')} className="hover:text-slate-300">
              Live Demo
            </button>
            <a href={GITHUB_URL} target="_blank" rel="noreferrer" className="hover:text-slate-300">
              GitHub
            </a>
            <span>Powered by Syft · Grype · OSV.dev · CycloneDX</span>
          </div>
        </div>
      </footer>
    </div>
  );
}
