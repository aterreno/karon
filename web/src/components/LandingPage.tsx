import { useState } from 'react';
import {
  ArrowRight,
  BookOpen,
  Boxes,
  Check,
  Copy,
  Cpu,
  FolderOpen,
  Github,
  Layers,
  Radar,
  Server,
  ShieldAlert,
  Terminal,
} from 'lucide-react';
import type { OverviewResponse } from '../types';
import { DOC_GUIDES } from '../data/docsGuides';
import { IS_STATIC_SITE } from '../routes';

interface Props {
  overview: OverviewResponse | null;
  onLaunchDemo: (initialTab?: string) => void;
  onOpenDocs?: (slug?: string) => void;
}

const GITHUB_URL = 'https://github.com/karon-sh/karon';

const BUDDHA_ASCII = `                      .
                    .:|:.
                   .'ooo'.
                 .:ooooooo:.
                .ooooooooooo.
               .o''       ''o.
               |   .-   -.   |
              (|     ._.     |)
               |    \\___/    |
                \\           /
              ___'-._____.-'___
           .-'    /  ///  \\    '-.
          /      /  ////   \\      \\
         |   .  /  ////   @ |  .   |
         |   | |  ////      |  |   |
         |   | \\////________/  |   |
         |   /  \\_____________/ \\  |
        /   /   /             \\  \\  \\
       |   |___/_______________\\__|  |
    .__|_____________________________|__.
  ./  \\/\\/\\/\\/\\/\\/\\/\\/\\/\\/\\/\\/\\/\\/\\/\\/\\/  \\.
 /==========================================\\`;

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
    cmd: `# 1. AWS Lambda (agentless SigV4 across regions — catches EOL Node 18 / Python 3.8 + LastModified):
docker run --rm -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY \\
  -e KARON_SERVER_URL="https://karon.internal:8080" -e KARON_AWS_LAMBDA_REGIONS="eu-west-2,us-east-1" \\
  -e KARON_AWS_LAMBDA_ONLY="true" ghcr.io/karon-sh/karon-agent:latest --once

# 2. Google Cloud Functions & Cloud Run (Workload Identity or GCP_ACCESS_TOKEN):
karon-agent --gcp-only --gcp-project=my-gcp-prod --gcp-region=europe-west2 \\
  --server=https://karon.internal:8080 --once

# 3. Microsoft Azure Functions & App Service (Managed Identity IMDS or AZURE_ACCESS_TOKEN):
karon-agent --azure-only --azure-subscription=00001111-2222-3333-4444-555566667777 \\
  --server=https://karon.internal:8080 --once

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

# 3. Block vulnerable / AGPL / EOL builds in GitHub Actions before deploy (5 lines):
#    - uses: karon-sh/karon/.github/actions/policy-gate@v1.2.0
#      with: { target: "dir:.", server-url: "https://karon.internal:8080", app-name: "order-api", fail-on: "high" }
karon-agent --scan-image="dir:." --server=https://karon.internal:8080 --app=order-api --policy-fail-on=high`,
  },
];

export function LandingPage({ overview, onLaunchDemo, onOpenDocs }: Props) {
  const [qsTab, setQsTab] = useState('local');
  const [copied, setCopied] = useState(false);

  const openDocs = (slug?: string) => onOpenDocs?.(slug || 'getting-started');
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
    '1.2.0'
  ).replace(/^v/, '');

  const handleCopy = () => {
    navigator.clipboard?.writeText(activeSnippet.cmd).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    });
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      {/* Subtle hero glow */}
      <div className="pointer-events-none fixed inset-x-0 top-0 -z-0 h-[520px] bg-[radial-gradient(ellipse_at_top,_rgba(99,102,241,0.18),_rgba(15,23,42,0)_70%)]" />

      {/* Navbar */}
      <header className="sticky top-0 z-20 border-b border-slate-800/80 bg-slate-950/85 backdrop-blur">
        <div className="mx-auto flex max-w-6xl items-center justify-between px-6 py-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-indigo-600 text-white shadow-lg shadow-indigo-600/25">
              <Radar className="h-4.5 w-4.5" />
            </div>
            <div className="flex items-center gap-2">
              <span className="text-sm font-bold tracking-tight text-white">KARON</span>
              <span className="hidden rounded border border-slate-700/80 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-400 sm:inline">
                v{appVersion} · Apache-2.0
              </span>
            </div>
          </div>

          <nav className="hidden items-center gap-6 text-xs font-medium text-slate-400 md:flex">
            <a href="#why" className="transition hover:text-white">
              Why Karon
            </a>
            <a href="#how-it-works" className="transition hover:text-white">
              How It Works
            </a>
            <button
              onClick={() => openDocs('getting-started')}
              className="inline-flex items-center gap-1.5 text-cyan-300 transition hover:text-cyan-200"
            >
              <BookOpen className="h-3.5 w-3.5" /> Engineering Docs
            </button>
            <button
              onClick={() => openDocs('integrations-renovate-ai-mcp')}
              className="transition hover:text-white"
            >
              Integrations &amp; MCP
            </button>
            <a href="#quickstart" className="transition hover:text-white">
              Quick Start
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
        {/* Hero */}
        <section className="mx-auto max-w-6xl px-6 pb-20 pt-16 lg:pt-20">
          <div className="grid grid-cols-1 items-center gap-12 lg:grid-cols-12">
            <div className="lg:col-span-7">
              <div className="inline-flex items-center gap-2 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-xs text-emerald-300">
                <span className="h-2 w-2 rounded-full bg-emerald-400 animate-pulse" />
                {overview ? (
                  <span>
                    Live Demo Active · {overview.total_apps} Apps · {overview.total_processes} Live Runtimes ·{' '}
                    {overview.unique_cves} CVEs
                  </span>
                ) : IS_STATIC_SITE ? (
                  <span>Instant Global Docs · Interactive Live Sandbox on Render</span>
                ) : (
                  <span>Open-Source Runtime Landscape &amp; CVE Intelligence</span>
                )}
              </div>

              <h1 className="mt-6 text-4xl font-extrabold tracking-tight text-white sm:text-5xl lg:leading-[1.12]">
                Uncover what is{' '}
                <span className="bg-gradient-to-r from-indigo-400 via-cyan-300 to-emerald-300 bg-clip-text text-transparent">
                  actually running
                </span>{' '}
                — even software deployed years ago.
              </h1>

              <p className="mt-5 max-w-2xl text-base leading-relaxed text-slate-400">
                Every growing organization has forgotten VMs, legacy monoliths, mainframes, end-of-life runtimes, and
                unowned services that static repo scanners never see. <strong className="text-slate-200">Karon</strong>{' '}
                runs as a lightweight read-only daemon across Kubernetes, Docker, VMware, bare metal, and{' '}
                <strong className="text-indigo-300">IBM Z (s390x &amp; z/OSMF)</strong> — mapping live processes, exact
                runtime versions, <strong className="text-amber-300">served folders</strong>, deployment age, EOL
                status, and CycloneDX 1.5 SBOMs, joined automatically with{' '}
                <strong className="text-slate-200">OSV.dev</strong> &amp;{' '}
                <strong className="text-slate-200">Anchore Grype</strong>.
              </p>

              <div className="mt-8 flex flex-wrap items-center gap-3">
                <button
                  onClick={() => onLaunchDemo('overview')}
                  className="inline-flex items-center gap-2 rounded-xl bg-indigo-600 px-5 py-3 text-sm font-semibold text-white shadow-lg shadow-indigo-600/30 transition hover:bg-indigo-500"
                >
                  Launch Interactive Demo <ArrowRight className="h-4 w-4" />
                </button>
                <button
                  onClick={() => openDocs('getting-started')}
                  className="inline-flex items-center gap-2 rounded-xl border border-cyan-500/40 bg-cyan-950/30 px-4 py-3 text-sm font-semibold text-cyan-200 transition hover:bg-cyan-950/55"
                >
                  <BookOpen className="h-4 w-4 text-cyan-400" /> Engineering How-Tos
                </button>
                <button
                  onClick={() => onLaunchDemo('legacy')}
                  className="inline-flex items-center gap-2 rounded-xl border border-amber-500/40 bg-amber-950/30 px-4 py-3 text-sm font-semibold text-amber-200 transition hover:bg-amber-950/50"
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

              <div className="mt-8 flex flex-wrap items-center gap-x-6 gap-y-2 text-xs text-slate-500">
                <span className="inline-flex items-center gap-1.5">
                  <Check className="h-3.5 w-3.5 text-emerald-400" /> Single static zero-CGO binary
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <Check className="h-3.5 w-3.5 text-emerald-400" /> CycloneDX 1.5 · OpenVEX · MCP Server
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <Check className="h-3.5 w-3.5 text-emerald-400" /> Renovate · Claude · Copilot · Slack · ServiceNow · DX
                </span>
              </div>
            </div>

            {/* Right Hero Terminal Card with Karon Buddha ASCII */}
            <div className="lg:col-span-5">
              <div className="overflow-hidden rounded-2xl border border-slate-800 bg-slate-900/80 shadow-2xl shadow-indigo-950/40">
                <div className="flex items-center justify-between border-b border-slate-800 bg-slate-950/90 px-4 py-2.5">
                  <div className="flex items-center gap-1.5">
                    <span className="h-2.5 w-2.5 rounded-full bg-rose-500/70" />
                    <span className="h-2.5 w-2.5 rounded-full bg-amber-500/70" />
                    <span className="h-2.5 w-2.5 rounded-full bg-emerald-500/70" />
                  </div>
                  <span className="font-mono text-[11px] text-slate-400">karon-agent --once</span>
                </div>
                <div className="p-4">
                  <pre className="overflow-x-auto text-center font-mono text-[9.5px] leading-[1.15] text-indigo-300/90 select-none">
                    {BUDDHA_ASCII}
                  </pre>
                  <div className="mt-4 space-y-1.5 rounded-lg border border-slate-800/80 bg-slate-950/90 p-3 font-mono text-[11px]">
                    <div className="text-slate-400">
                      <span className="text-emerald-400">✔</span> host=<span className="text-slate-200">dc2-vmw-erp01</span>{' '}
                      os=<span className="text-rose-300">RHEL 7.9 [EOL]</span> platform=<span className="text-amber-300">vmware</span>
                    </div>
                    <div className="text-slate-400">
                      <span className="text-emerald-400">✔</span> pid=4122{' '}
                      <span className="text-red-300">java 1.8.0 [EOL]</span> dir=
                      <span className="text-amber-300">/opt/tomcat-erp/webapps</span>{' '}
                      <span className="text-slate-500">(4.3 yrs old)</span>
                    </div>
                    <div className="text-slate-400">
                      <span className="text-fuchsia-400">⚑</span> shadow pid=1904{' '}
                      <span className="text-fuchsia-300">php 7.4 [EOL]</span> dir=
                      <span className="text-amber-300">/var/www/promo-2020</span>
                    </div>
                    <div className="text-slate-400">
                      <span className="text-indigo-400">✔</span> arch=<span className="text-indigo-300">s390x</span>{' '}
                      <span className="text-indigo-200">cobol 3.1.2 (GnuCOBOL)</span> +{' '}
                      <span className="text-indigo-300">z/OS 2.4 CICS 5.5 [EOL]</span>
                    </div>
                    <div className="text-slate-400">
                      <span className="text-rose-400">⚠</span> matched{' '}
                      <span className="font-semibold text-rose-300">CVE-2021-44228 (10.0 CRITICAL · CISA KEV)</span> →{' '}
                      <span className="text-slate-200">warehouse-erp-legacy</span>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* Why Karon */}
        <section id="why" className="border-t border-slate-800/70 bg-slate-900/30 py-20">
          <div className="mx-auto max-w-6xl px-6">
            <div className="max-w-2xl">
              <h2 className="text-2xl font-bold text-white sm:text-3xl">
                Software archaeology meets live cyber visibility
              </h2>
              <p className="mt-2 text-sm text-slate-400">
                Built for any organization with years of accumulated infrastructure — from cloud-native Kubernetes
                microservices down to the VMware boxes, compiled COBOL services, and IBM Z mainframes nobody has
                touched since 2019.
              </p>
            </div>

            <div className="mt-10 grid grid-cols-1 gap-6 md:grid-cols-3">
              <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-6">
                <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-amber-500/15 text-amber-300">
                  <FolderOpen className="h-5 w-5" />
                </div>
                <h3 className="mt-4 text-base font-semibold text-white">Find Forgotten &amp; EOL Workloads</h3>
                <p className="mt-2 text-sm leading-relaxed text-slate-400">
                  Goes beyond <code className="text-slate-300">ps aux</code>. Resolves exact served folders, JARs, and
                  artifact deployment age, flags <strong className="text-slate-200">End-of-Life</strong> runtimes &amp;
                  OSes, and exposes <strong className="text-fuchsia-300">shadow / unmapped</strong> processes.
                </p>
              </div>

              <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-6">
                <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-indigo-500/15 text-indigo-300">
                  <Layers className="h-5 w-5" />
                </div>
                <h3 className="mt-4 text-base font-semibold text-white">Standard CycloneDX 1.5 SBOMs</h3>
                <p className="mt-2 text-sm leading-relaxed text-slate-400">
                  Automatically leverages <strong className="text-slate-200">Anchore Syft</strong> on every served folder
                  and falls back seamlessly to native Go parsers for npm, Yarn, pnpm, static frontend bundles, Maven/JAR,
                  PyPI, Go, dpkg, apk, rpm, and AIX <code className="text-slate-300">lslpp</code>.
                </p>
              </div>

              <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-6">
                <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-rose-500/15 text-rose-300">
                  <ShieldAlert className="h-5 w-5" />
                </div>
                <h3 className="mt-4 text-base font-semibold text-white">CISA KEV, Attack Paths &amp; Automated AI Fixes</h3>
                <p className="mt-2 text-sm leading-relaxed text-slate-400">
                  Joins live PURLs with <strong className="text-slate-200">OSV.dev</strong>,{' '}
                  <strong className="text-slate-200">Grype</strong>, <strong className="text-rose-300">CISA KEV</strong>,{' '}
                  <strong className="text-slate-200">OpenVEX</strong> &amp; <strong className="text-emerald-300">SPDX License Risk</strong>{' '}
                  — then closes the loop via <strong className="text-fuchsia-300">Org-Wide Mend Renovate Presets</strong>,{' '}
                  <strong className="text-cyan-300">Built-In MCP Server (Claude Code &amp; Copilot)</strong>, Slack, ServiceNow, DX, and{' '}
                  <strong className="text-slate-200">DORA / PCI-DSS 4.0</strong> boardroom packs.
                </p>
              </div>
            </div>

            {/* 4-Pillar End-to-End Platform Capabilities */}
            <div className="mt-10 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
              {[
                {
                  badge: '01 · DISCOVER',
                  color: 'text-amber-300',
                  title: 'Live Runtime Archaeology',
                  items: [
                    'Top 10 languages + COBOL, CICS, IIS & SPA bundles',
                    'Exact served folders, artifact age & Shadow IT',
                    'K8s, Cloud Serverless, VMware, AIX & IBM Z',
                    'Git commit provenance & listening-port exposure',
                  ],
                  tab: 'legacy',
                },
                {
                  badge: '02 · PRIORITIZE',
                  color: 'text-rose-300',
                  title: 'Risk & Attack-Path Graph',
                  items: [
                    'OSV.dev + Anchore Grype + CISA KEV + EPSS',
                    'Live Service Topology & Tier-1 attack paths',
                    'Passive hardening audit (root, JDWP, secrets)',
                    'TLS cert expiry radar, SPDX licenses & OpenVEX',
                  ],
                  tab: 'map',
                },
                {
                  badge: '03 · FIX FAST',
                  color: 'text-fuchsia-300',
                  title: 'Renovate, AI & MCP Server',
                  items: [
                    'Org-wide & per-app Mend Renovate presets',
                    'Read-only MCP server (HTTP + stdio) for IDEs',
                    'Sanitized Claude Code & GitHub Copilot prompts',
                    'Pre-deploy CI image gate (karon-agent --scan-image)',
                  ],
                  tab: 'integrations',
                },
                {
                  badge: '04 · GOVERN',
                  color: 'text-emerald-300',
                  title: 'Enterprise Stack Ready',
                  items: [
                    'Slack real-time KEV alerts & weekly digests',
                    'ServiceNow CMDB (cmdb_ci_appl) & P0 incidents',
                    'DX (getdx.com) scorecards & Backstage YAML',
                    'Google SSO + RBAC, mTLS & SHA-256 SIEM audit',
                  ],
                  tab: 'scorecards',
                },
              ].map((pillar) => (
                <div
                  key={pillar.badge}
                  className="flex flex-col justify-between rounded-2xl border border-slate-800/90 bg-slate-950/70 p-5"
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
          </div>
        </section>

        {/* How It Works */}
        <section id="how-it-works" className="mx-auto max-w-6xl px-6 py-20">
          <div className="text-center">
            <h2 className="text-2xl font-bold text-white sm:text-3xl">How Karon Works</h2>
            <p className="mt-2 text-sm text-slate-400">
              Three lightweight stages from host discovery to organization-wide visibility.
            </p>
          </div>

          <div className="mt-12 grid grid-cols-1 gap-6 md:grid-cols-3">
            {[
              {
                step: '01',
                icon: Terminal,
                title: 'Run karon-agent Anywhere',
                desc: 'Deploy as a Kubernetes DaemonSet (hostPID), Docker sidecar, hardened <10 MiB systemd/cron binary on VMware, bare metal & IBM Z (s390x), or agentless against IBM z/OS via z/OSMF & Zowe.',
                action: 'View Hosts & OS',
                tab: 'hosts',
              },
              {
                step: '02',
                icon: Cpu,
                title: 'Crawl Processes & Build SBOMs',
                desc: 'Inspects running PIDs, listening ports, OS distro/kernel, runtime versions, and served directories — generating a gzipped CycloneDX 1.5 snapshot.',
                action: 'View Runtimes Matrix',
                tab: 'runtimes',
              },
              {
                step: '03',
                icon: Boxes,
                title: 'Join CVEs & AI Remediation',
                desc: 'karon-server persists snapshots in SQLite or PostgreSQL, joins PURLs with OSV.dev, Grype & CISA KEV, and synthesizes P0/P1/P2 modernization & upgrade briefs.',
                action: 'Browse Applications',
                tab: 'apps',
              },
            ].map((item) => {
              const Icon = item.icon;
              return (
                <div
                  key={item.step}
                  className="flex flex-col justify-between rounded-2xl border border-slate-800 bg-slate-900/50 p-6"
                >
                  <div>
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-xs font-bold text-indigo-400">STEP {item.step}</span>
                      <Icon className="h-4.5 w-4.5 text-slate-400" />
                    </div>
                    <h3 className="mt-3 text-base font-semibold text-white">{item.title}</h3>
                    <p className="mt-2 text-sm leading-relaxed text-slate-400">{item.desc}</p>
                  </div>
                  <button
                    onClick={() => onLaunchDemo(item.tab)}
                    className="mt-5 inline-flex items-center gap-1.5 text-xs font-semibold text-indigo-400 transition hover:text-indigo-300"
                  >
                    {item.action} <ArrowRight className="h-3.5 w-3.5" />
                  </button>
                </div>
              );
            })}
          </div>

          {/* Supported Runtimes & Platforms */}
          <div className="mt-12 grid grid-cols-1 gap-4 rounded-2xl border border-slate-800 bg-slate-900/40 p-6 md:grid-cols-2">
            <div>
              <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                <Cpu className="h-3.5 w-3.5 text-indigo-400" /> Detected Runtimes &amp; Frameworks
              </div>
              <div className="mt-3 flex flex-wrap gap-2 font-mono text-xs">
                {[
                  'Python (Poetry / uv / Pipfile / pip)',
                  'JavaScript & TypeScript (Node / Bun / Deno / tsx)',
                  'Java / Kotlin / Scala (JVM, Maven & Gradle)',
                  'C# / .NET & .NET Framework (IIS w3wp + NuGet)',
                  'C / C++ (GCC / Clang ELF, Conan & vcpkg)',
                  'Go (debug/buildinfo & go.mod)',
                  'Rust (rustc, cargo-auditable & Cargo.lock)',
                  'PHP (Laravel / Symfony / WordPress & Composer)',
                  'Ruby (Rails / Sidekiq / Puma & Bundler)',
                  'Swift (Vapor & Package.resolved)',
                  'Elixir / Erlang BEAM (Phoenix & Hex)',
                  'React / Angular / Vue / jQuery (SPA & CDN)',
                  'Nginx / Apache / Envoy / HAProxy',
                  'Oracle / MSSQL / Postgres / Redis',
                  'RabbitMQ / Kafka / ActiveMQ',
                  'COBOL (GnuCOBOL / Micro Focus / IBM)',
                  'CICS / Db2 / IBM MQ / WebSphere Liberty',
                ].map((tag) => (
                  <span key={tag} className="rounded-md border border-slate-800 bg-slate-950 px-2.5 py-1 text-slate-300">
                    {tag}
                  </span>
                ))}
              </div>
            </div>
            <div>
              <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                <Server className="h-3.5 w-3.5 text-emerald-400" /> Target Environments &amp; OS
              </div>
              <div className="mt-3 flex flex-wrap gap-2 font-mono text-xs">
                {[
                  'Kubernetes (EKS / GKE / AKS / OpenShift)',
                  'Docker (Public GHCR Images)',
                  'AWS Lambda · GCP Functions/Run · Azure Functions',
                  'AWS / GCP / Azure VMs & Sidecars',
                  'VMware ESXi / vCenter (agentless)',
                  'RHEL / Oracle Linux / SLES (rpm)',
                  'Debian / Ubuntu (dpkg) · Alpine (apk)',
                  'IBM AIX 7.1 / 7.2 / 7.3 (ppc64)',
                  'IBM Z / LinuxONE (s390x)',
                  'IBM z/OS (z/OSMF / Zowe)',
                  'Windows Server 2012–2025 & IIS (amd64)',
                  'Kernel 2.6 Legacy SSH Probe',
                  'macOS (local dev)',
                ].map((tag) => (
                  <span key={tag} className="rounded-md border border-slate-800 bg-slate-950 px-2.5 py-1 text-slate-300">
                    {tag}
                  </span>
                ))}
              </div>
            </div>
          </div>
          {/* Production Architecture & Safety Guarantees */}
          <div className="mt-10 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {[
              {
                metric: '<10 MiB RAM',
                label: 'Bounded Agent Footprint',
                detail: '0.00% idle CPU, GOMAXPROCS(1), nice 19, bounded caches, and hardened systemd CPUQuota=10% / MemoryMax=128M.',
              },
              {
                metric: '1,000+ snaps/sec',
                label: 'Verified Fleet Capacity',
                detail: 'Benchmarked at ~1,004 parallel snaps/sec on single SQLite node (30k+ hosts @ 5m cadence), PostgreSQL HA & 5 Go fuzz targets.',
              },
              {
                metric: 'mTLS + SIEM Audit',
                label: 'Zero-Trust & Tamper-Evident',
                detail: 'X.509 client-cert agent auth, Google SSO + YAML RBAC, CSP/HSTS headers, and SHA-256 hash-chained JSONL SIEM audit stream.',
              },
              {
                metric: '100% Read-Only',
                label: 'Secret-Redacted & MCP-Safe',
                detail: 'Never mutates files or signals workloads. Scrubs passwords/tokens on-host and strips IPs/cmdlines before MCP or AI prompts.',
              },
            ].map((g) => (
              <div key={g.label} className="rounded-xl border border-slate-800/90 bg-slate-900/50 p-4">
                <div className="font-mono text-sm font-bold text-emerald-300">{g.metric}</div>
                <div className="mt-1 text-xs font-semibold text-white">{g.label}</div>
                <p className="mt-1.5 text-xs leading-relaxed text-slate-400">{g.detail}</p>
              </div>
            ))}
          </div>
        </section>

        {/* Engineering How-To Guides Hub Preview */}
        <section id="guides" className="border-t border-slate-800/70 bg-slate-950 py-20">
          <div className="mx-auto max-w-6xl px-6">
            <div className="flex flex-wrap items-end justify-between gap-4">
              <div className="max-w-2xl">
                <div className="inline-flex items-center gap-1.5 font-mono text-xs font-semibold uppercase tracking-wider text-cyan-400">
                  <BookOpen className="h-3.5 w-3.5" /> Engineering How-Tos &amp; Runbooks
                </div>
                <h2 className="mt-2 text-2xl font-bold text-white sm:text-3xl">
                  Built for real engineers — copy-paste guides for every platform
                </h2>
                <p className="mt-2 text-sm text-slate-400">
                  Keep the executive summary on the home page and dive into deep, step-by-step rollouts with exact
                  YAML, Helm, PowerShell, Ansible, Cosign verification, and compliance curl recipes.
                </p>
              </div>
              <button
                onClick={() => openDocs('getting-started')}
                className="inline-flex items-center gap-1.5 rounded-xl border border-cyan-500/40 bg-cyan-950/30 px-4 py-2.5 text-xs font-semibold text-cyan-200 transition hover:bg-cyan-950/55"
              >
                Browse All {DOC_GUIDES.length} Guides <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>

            <div className="mt-8 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
              {DOC_GUIDES.map((g) => (
                <button
                  key={g.slug}
                  onClick={() => openDocs(g.slug)}
                  className="group flex flex-col justify-between rounded-2xl border border-slate-800 bg-slate-900/50 p-5 text-left transition hover:border-cyan-500/45 hover:bg-slate-900/90"
                >
                  <div>
                    <div className="flex items-center justify-between gap-2 text-[11px]">
                      <span className="rounded bg-slate-950 px-2 py-0.5 font-mono text-indigo-300">{g.category}</span>
                      <span className="font-mono text-slate-500">{g.readTime}</span>
                    </div>
                    <h3 className="mt-3 text-sm font-bold text-white group-hover:text-cyan-200">{g.shortTitle}</h3>
                    <p className="mt-1.5 line-clamp-3 text-xs leading-relaxed text-slate-400">{g.subtitle}</p>
                  </div>
                  <span className="mt-4 inline-flex items-center gap-1 text-xs font-semibold text-cyan-400 group-hover:text-cyan-300">
                    Read Engineering Guide <ArrowRight className="h-3 w-3 transition group-hover:translate-x-0.5" />
                  </span>
                </button>
              ))}
            </div>
          </div>
        </section>

        {/* Open Source vs. Cloud & Enterprise Editions */}
        <section id="editions" className="border-t border-slate-800/70 bg-slate-950/90 py-20">
          <div className="mx-auto max-w-6xl px-6">
            <div className="mx-auto max-w-2xl text-center">
              <span className="font-mono text-xs font-semibold uppercase tracking-wider text-emerald-400">
                Apache-2.0 Open Core · Zero Vendor Lock-In
              </span>
              <h2 className="mt-2 text-2xl font-bold text-white sm:text-3xl">
                Open Source Forever. Ready for Enterprise Scale.
              </h2>
              <p className="mt-2 text-sm text-slate-400">
                Start self-hosting in 60 seconds with the full Apache-2.0 platform — or register for managed Karon Cloud
                and self-hosted Enterprise federation when rolling out across regulated fleets.
              </p>
            </div>

            <div className="mt-10 grid grid-cols-1 gap-5 lg:grid-cols-3">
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
                  subtitle: 'Designed for banks, retail enterprises, and strict PCI / DORA enclaves.',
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

        {/* Quick Start */}
        <section id="quickstart" className="border-t border-slate-800/70 bg-slate-900/30 py-20">
          <div className="mx-auto max-w-4xl px-6">
            <div className="text-center">
              <h2 className="text-2xl font-bold text-white sm:text-3xl">Run It Locally in 30 Seconds</h2>
              <p className="mt-2 text-sm text-slate-400">
                Includes reproducible local labs for multi-runtime apps (Node, Python, Go), Docker Compose (Syft +
                Grype), Kubernetes (kind), Ubuntu VM (Lima), and IBM Z s390x COBOL + z/OSMF emulation.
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

            {/* Final CTA */}
            <div className="mt-14 rounded-2xl border border-indigo-500/30 bg-gradient-to-r from-indigo-950/60 via-slate-900 to-cyan-950/40 p-8 text-center">
              <h3 className="text-xl font-bold text-white">Explore the Live Karon Console</h3>
              <p className="mt-2 text-sm text-slate-300">
                Inspect sample Kubernetes, VMware, Docker, bare-metal, Windows IIS, and IBM Z mainframe workloads,
                search libraries across the org, export CycloneDX SBOMs, and generate DORA / PCI-DSS audit packs.
              </p>
              <div className="mt-6 flex flex-wrap items-center justify-center gap-3">
                <button
                  onClick={() => onLaunchDemo('overview')}
                  className="inline-flex items-center gap-2 rounded-xl bg-indigo-600 px-6 py-3 text-sm font-semibold text-white shadow-lg shadow-indigo-600/30 transition hover:bg-indigo-500"
                >
                  Open Live Landscape Dashboard <ArrowRight className="h-4 w-4" />
                </button>
                <button
                  onClick={() => openDocs('production-ops')}
                  className="inline-flex items-center gap-2 rounded-xl border border-slate-700 bg-slate-900/80 px-5 py-3 text-sm font-semibold text-slate-200 transition hover:bg-slate-800"
                >
                  <BookOpen className="h-4 w-4 text-cyan-400" /> Production Hardening Guide
                </button>
              </div>
            </div>
          </div>
        </section>
      </main>

      <footer className="border-t border-slate-800/80 py-8 text-center text-xs text-slate-500">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-6">
          <div className="flex items-center gap-2">
            <Radar className="h-4 w-4 text-indigo-400" />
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
