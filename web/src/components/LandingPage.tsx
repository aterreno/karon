import { useState } from 'react';
import { ArrowRight, ArrowUpRight, Check, Copy, Play } from 'lucide-react';
import type { OverviewResponse } from '../types';
import { INSIGHT_ARTICLES } from '../data/insights';
import { IS_STATIC_SITE, withBase } from '../routes';
import { SiteHeader } from './SiteHeader';
import { SiteFooter } from './SiteFooter';

interface Props {
  overview: OverviewResponse | null;
  onLaunchDemo: (initialTab?: string) => void;
  onOpenPlatform?: () => void;
  onOpenInsights?: (slug?: string) => void;
  onOpenDocs?: (slug?: string) => void;
  onGoHome?: () => void;
}

const SHOWCASE_VIEWS = [
  {
    id: 'overview',
    label: 'Landscape',
    image: '/showcase/landscape-overview.webp',
    alt: 'Karon landscape overview across 15 live hosts on AWS, GCP, Azure, and IBM Z',
    caption: 'Live capture with zero mock data: 15 hosts, 48 apps, and 21 runtimes across AWS, GKE, Azure, and IBM Z.',
    demoTab: 'overview',
  },
  {
    id: 'attack-paths',
    label: 'Attack Paths',
    image: '/showcase/attack-paths.webp',
    alt: 'Live service-to-datastore TCP attack path graph',
    caption: 'Passive TCP socket correlation traces internet-exposed workloads directly to datastores and queues.',
    demoTab: 'map',
  },
  {
    id: 'mainframe',
    label: 'Mainframe & EOL',
    image: '/showcase/mainframe-eol.webp',
    alt: 'Legacy and EOL radar showing IBM z/OS 2.4, CICS, COBOL, and Db2',
    caption: 'IBM z/OS 2.4, compiled s390x COBOL, Windows IIS, and legacy VMs tracked alongside Kubernetes.',
    demoTab: 'legacy',
  },
  {
    id: 'kev',
    label: 'KEV Blast Radius',
    image: '/showcase/kev-blast-radius.webp',
    alt: 'CISA KEV vulnerability blast radius view',
    caption: 'Pinpoints exact hosts, served folders, and in-memory loaded libraries during zero-day triage.',
    demoTab: 'vulnerabilities',
  },
];

const WORKFLOW_TABS = [
  {
    id: 'discover',
    step: '01',
    label: 'Discover',
    heading: 'Inspect what executes, not what sits in Git.',
    body: [
      'A single zero-CGO binary reads /proc, listening sockets, served directories, and TLS certificates without writing to target hosts or signaling workloads.',
      'Agentless collectors extend the same inventory to AWS, GCP, and Azure managed services, VMware vCenter, and IBM z/OSMF.',
    ],
    insightSlug: 'three-cloud-mainframe-verification',
    insightLabel: 'Read the 3-cloud & IBM Z field report',
    snippetTitle: 'karon-agent --once --dry-run',
    snippet: `host:   prod-payments-01 (rhel 9.8 · selinux enforcing)
proc:   java 17.0.9  pid=1842  port=8443  dir=/opt/payments
sbom:   142 CycloneDX 1.5 components (native + ELF)
loaded: log4j-core-2.14.1.jar confirmed in /proc/1842/maps
tls:    checkout.corp.internal expires in 9 days`,
  },
  {
    id: 'prioritize',
    step: '02',
    label: 'Prioritize',
    heading: 'Cut 500 alerts down to the three that matter.',
    body: [
      'Disk scanners flag unused build artifacts and dead JARs. Karon checks /proc/<pid>/maps to mark packages as CONFIRMED LOADED before ranking blast radius.',
      'Combining memory reachability with CISA KEV, EPSS, and live TCP edges isolates internet-reachable attack paths automatically.',
    ],
    insightSlug: 'in-memory-reachability',
    insightLabel: 'How passive /proc/<pid>/maps reachability works',
    snippetTitle: 'GET /api/v1/remediation/impact?limit=3',
    snippet: `#1  log4j-core 2.14.1 -> 2.17.1
    Eliminates 2 CISA KEVs · 3 attack paths broken
    Status: CONFIRMED LOADED on 2 internet-exposed hosts

#2  spring-beans 5.3.17 -> 5.3.18
    Eliminates 1 CISA KEV · 1 attack path broken`,
  },
  {
    id: 'prove',
    step: '03',
    label: 'Remediate & Prove',
    heading: 'Hand engineers fixes and auditors signed evidence.',
    body: [
      'Export an org-wide Mend Renovate preset, expose live production context to Claude Code or Copilot via a read-only MCP server, and gate CI builds before deploy.',
      'Continuous EU DORA and PCI-DSS 4.0 control packs replace manual CMDB spreadsheets with SHA-256 hash-chained evidence.',
    ],
    insightSlug: 'dora-pci-runtime-evidence',
    insightLabel: 'Field guide to EU DORA & PCI-DSS 4.0 evidence',
    snippetTitle: 'karon-server · automation endpoints',
    snippet: `Renovate preset:   GET  /api/v1/renovate-preset.json
Read-only MCP:     POST /api/v1/mcp (RBAC-scoped, 7 tools)
SBOM drift diff:   GET  /api/v1/apps/{id}/sbom-diff
DORA audit pack:   GET  /api/v1/compliance?framework=dora`,
  },
];

const INSTALL_TABS = [
  {
    id: 'linux',
    label: 'Linux / macOS',
    docSlug: 'getting-started',
    cmd: `curl -fsSL https://karon.sh/install.sh | sudo sh
karon-agent --once --dry-run`,
  },
  {
    id: 'k8s',
    label: 'Kubernetes (Helm)',
    docSlug: 'kubernetes',
    cmd: `helm upgrade --install karon oci://ghcr.io/karon-sh/charts/karon \\
  -n karon-system --create-namespace`,
  },
  {
    id: 'docker',
    label: 'Docker',
    docSlug: 'getting-started',
    cmd: `docker run -d --name karon-server -p 8080:8080 \\
  -e KARON_SEED_DEMO=true ghcr.io/karon-sh/karon-server:latest`,
  },
];

export function LandingPage({
  overview,
  onLaunchDemo,
  onOpenPlatform,
  onOpenInsights,
  onOpenDocs,
  onGoHome,
}: Props) {
  const [showcaseId, setShowcaseId] = useState(SHOWCASE_VIEWS[0].id);
  const [workflowId, setWorkflowId] = useState(WORKFLOW_TABS[0].id);
  const [installId, setInstallId] = useState(INSTALL_TABS[0].id);
  const [copied, setCopied] = useState(false);

  const openPlatform = () => onOpenPlatform?.();
  const openInsights = (slug?: string) => onOpenInsights?.(slug);
  const openDocs = (slug?: string) => onOpenDocs?.(slug || 'getting-started');
  const goHome = () => onGoHome?.();

  const activeShowcase = SHOWCASE_VIEWS.find((s) => s.id === showcaseId) || SHOWCASE_VIEWS[0];
  const activeWorkflow = WORKFLOW_TABS.find((w) => w.id === workflowId) || WORKFLOW_TABS[0];
  const activeInstall = INSTALL_TABS.find((t) => t.id === installId) || INSTALL_TABS[0];

  const appVersion = (
    overview?.server_version ||
    (typeof __KARON_VERSION__ !== 'undefined' ? __KARON_VERSION__ : '') ||
    '2.0.0'
  ).replace(/^v/, '');

  const featuredInsights = INSIGHT_ARTICLES.slice(0, 3);

  const handleCopy = () => {
    navigator.clipboard?.writeText(activeInstall.cmd).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    });
  };

  return (
    <div className="min-h-screen bg-[#09090b] text-zinc-100">
      <SiteHeader
        active="home"
        onGoHome={goHome}
        onOpenPlatform={openPlatform}
        onOpenInsights={openInsights}
        onOpenDocs={openDocs}
        onLaunchDemo={onLaunchDemo}
      />

      <main>
        {/* Hero */}
        <section className="mx-auto max-w-6xl px-6 pb-16 pt-16 sm:pt-24">
          <div className="max-w-3xl">
            <div className="font-mono text-xs text-zinc-400">
              {overview ? (
                <span>
                  Live Demo Active · {overview.total_apps} apps · {overview.total_processes} runtimes ·{' '}
                  {overview.unique_cves} CVEs
                </span>
              ) : (
                <span>Karon v{appVersion} · Apache-2.0 Open Source</span>
              )}
            </div>

            <h1 className="mt-4 text-4xl font-semibold tracking-[-0.03em] text-white sm:text-5xl lg:text-[3.5rem] lg:leading-[1.08]">
              See what is actually running in production.
            </h1>

            <p className="mt-5 max-w-2xl text-base leading-relaxed text-zinc-400 sm:text-lg">
              Read-only runtime discovery, CycloneDX SBOMs, and reachable CVE paths across Kubernetes, Linux, Windows,
              cloud PaaS, and IBM Z.
            </p>

            <div className="mt-8 flex flex-wrap items-center gap-3">
              <button
                onClick={() => onLaunchDemo('overview')}
                className="inline-flex items-center gap-2 rounded-md bg-white px-4 py-2.5 text-sm font-medium text-zinc-950 transition hover:bg-zinc-200"
              >
                Launch Interactive Demo <ArrowRight className="h-4 w-4" />
              </button>
              <a
                href="https://youtu.be/ekjd72LrMoQ"
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-2 rounded-md border border-white/15 bg-white/[0.03] px-4 py-2.5 text-sm font-medium text-zinc-200 transition hover:border-white/25 hover:bg-white/[0.06]"
              >
                <Play className="h-3.5 w-3.5 fill-current" /> Watch 2-min live proof
              </a>
              <button
                onClick={openPlatform}
                className="inline-flex items-center gap-1.5 px-2.5 py-2 text-sm font-medium text-zinc-400 transition hover:text-white"
              >
                Architecture <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>

            {IS_STATIC_SITE && (
              <p className="mt-4 text-xs text-zinc-500">
                Live demo runs on Render free tier (cold boot ~20s). Self-host locally in one command below.
              </p>
            )}
          </div>

          {/* Live Production Showcase */}
          <div className="mt-14">
            <div className="flex flex-wrap items-center justify-between gap-4 border-b border-white/[0.08]">
              <div className="flex flex-wrap gap-6">
                {SHOWCASE_VIEWS.map((view) => {
                  const active = view.id === activeShowcase.id;
                  return (
                    <button
                      key={view.id}
                      onClick={() => setShowcaseId(view.id)}
                      className={`border-b-2 pb-3 text-[13px] font-medium transition ${
                        active
                          ? 'border-white text-white'
                          : 'border-transparent text-zinc-500 hover:text-zinc-300'
                      }`}
                    >
                      {view.label}
                    </button>
                  );
                })}
              </div>
              <button
                onClick={() => onLaunchDemo(activeShowcase.demoTab)}
                className="hidden items-center gap-1 pb-3 text-xs font-medium text-zinc-400 transition hover:text-white sm:inline-flex"
              >
                Open live view <ArrowUpRight className="h-3.5 w-3.5" />
              </button>
            </div>

            <div className="mt-5 overflow-hidden rounded-xl border border-white/[0.1] bg-[#0d0f14] shadow-2xl shadow-black/60">
              <div className="aspect-[16/10] w-full overflow-hidden bg-[#0a0c10]">
                <img
                  src={withBase(activeShowcase.image)}
                  alt={activeShowcase.alt}
                  className="h-full w-full object-cover object-top"
                />
              </div>
              <div className="flex flex-wrap items-center justify-between gap-3 border-t border-white/[0.08] px-5 py-3 text-xs text-zinc-400">
                <span>{activeShowcase.caption}</span>
                <button
                  onClick={() => openInsights('three-cloud-mainframe-verification')}
                  className="shrink-0 font-medium text-zinc-200 transition hover:text-white"
                >
                  Read field report →
                </button>
              </div>
            </div>
          </div>
        </section>

        {/* Quiet Hairline Fact Strip */}
        <section className="border-y border-white/[0.08] bg-white/[0.015]">
          <div className="mx-auto grid max-w-6xl grid-cols-2 divide-y divide-white/[0.08] px-6 sm:grid-cols-4 sm:divide-x sm:divide-y-0">
            {[
              { value: '< 10 MiB', label: 'Static zero-CGO agent binary' },
              { value: 'Read-only', label: 'Never writes or signals workloads' },
              { value: '21+ runtimes', label: 'K8s, VMs, IIS, AIX, and IBM Z' },
              { value: 'Zero telemetry', label: 'Self-hosted SQLite or Postgres' },
            ].map((stat, idx) => (
              <div
                key={stat.value}
                className={`py-7 ${idx > 0 ? 'sm:pl-8' : ''} sm:pr-6`}
              >
                <div className="font-mono text-xl font-semibold tracking-tight text-white">{stat.value}</div>
                <div className="mt-1 text-xs text-zinc-500">{stat.label}</div>
              </div>
            ))}
          </div>
        </section>

        {/* HashiCorp-Style 3-Tab Lifecycle Band */}
        <section className="mx-auto max-w-6xl px-6 py-24">
          <div className="flex flex-wrap items-end justify-between gap-4">
            <div className="max-w-xl">
              <div className="font-mono text-xs uppercase tracking-widest text-zinc-500">Workflow</div>
              <h2 className="mt-2 text-2xl font-semibold tracking-tight text-white sm:text-3xl">
                From live process to verified fix.
              </h2>
            </div>
            <button
              onClick={openPlatform}
              className="inline-flex items-center gap-1.5 text-sm font-medium text-zinc-300 transition hover:text-white"
            >
              Full platform specifications <ArrowRight className="h-4 w-4" />
            </button>
          </div>

          <div className="mt-10 grid grid-cols-1 gap-3 sm:grid-cols-3">
            {WORKFLOW_TABS.map((item) => {
              const active = item.id === activeWorkflow.id;
              return (
                <button
                  key={item.id}
                  onClick={() => setWorkflowId(item.id)}
                  className={`rounded-lg border px-4 py-3.5 text-left transition ${
                    active
                      ? 'border-white/25 bg-white/[0.06] text-white'
                      : 'border-white/[0.08] bg-transparent text-zinc-400 hover:border-white/15 hover:text-zinc-200'
                  }`}
                >
                  <span className="font-mono text-[11px] text-zinc-500">{item.step}</span>
                  <div className="mt-1 text-sm font-medium">{item.label}</div>
                </button>
              );
            })}
          </div>

          <div className="mt-8 grid grid-cols-1 items-start gap-10 rounded-xl border border-white/[0.08] bg-white/[0.02] p-7 lg:grid-cols-12 lg:p-10">
            <div className="lg:col-span-6">
              <h3 className="text-xl font-semibold tracking-tight text-white">{activeWorkflow.heading}</h3>
              <div className="mt-4 space-y-3 text-sm leading-relaxed text-zinc-400">
                {activeWorkflow.body.map((p) => (
                  <p key={p}>{p}</p>
                ))}
              </div>
              <button
                onClick={() => openInsights(activeWorkflow.insightSlug)}
                className="mt-6 inline-flex items-center gap-1.5 text-sm font-medium text-white transition hover:text-zinc-300"
              >
                {activeWorkflow.insightLabel} <ArrowRight className="h-4 w-4" />
              </button>
            </div>

            <div className="lg:col-span-6">
              <div className="overflow-hidden rounded-lg border border-white/[0.08] bg-[#0b0d12]">
                <div className="border-b border-white/[0.06] px-4 py-2 font-mono text-[11px] text-zinc-500">
                  {activeWorkflow.snippetTitle}
                </div>
                <pre className="overflow-x-auto p-4 font-mono text-xs leading-relaxed text-zinc-300">
                  {activeWorkflow.snippet}
                </pre>
              </div>
            </div>
          </div>
        </section>

        {/* Engineering Insights Band */}
        <section className="border-t border-white/[0.08] bg-white/[0.015] py-24">
          <div className="mx-auto max-w-6xl px-6">
            <div className="flex flex-wrap items-end justify-between gap-4">
              <div>
                <div className="font-mono text-xs uppercase tracking-widest text-zinc-500">Insights</div>
                <h2 className="mt-2 text-2xl font-semibold tracking-tight text-white sm:text-3xl">
                  Engineering notes and field reports.
                </h2>
              </div>
              <button
                onClick={() => openInsights()}
                className="inline-flex items-center gap-1.5 text-sm font-medium text-zinc-300 transition hover:text-white"
              >
                All {INSIGHT_ARTICLES.length} articles <ArrowRight className="h-4 w-4" />
              </button>
            </div>

            <div className="mt-10 grid grid-cols-1 gap-6 lg:grid-cols-3">
              {featuredInsights.map((article) => (
                <button
                  key={article.slug}
                  onClick={() => openInsights(article.slug)}
                  className="group flex flex-col justify-between rounded-xl border border-white/[0.08] bg-[#09090b] p-6 text-left transition hover:border-white/20"
                >
                  <div>
                    <div className="flex items-center justify-between font-mono text-[11px] text-zinc-500">
                      <span>{article.category}</span>
                      <span>{article.readTime}</span>
                    </div>
                    <h3 className="mt-3 text-base font-semibold leading-snug text-white transition group-hover:text-zinc-200">
                      {article.title}
                    </h3>
                    <p className="mt-2.5 text-sm leading-relaxed text-zinc-400 line-clamp-3">{article.summary}</p>
                  </div>
                  <span className="mt-6 inline-flex items-center gap-1 text-xs font-medium text-zinc-300 group-hover:text-white">
                    Read article <ArrowRight className="h-3.5 w-3.5 transition group-hover:translate-x-0.5" />
                  </span>
                </button>
              ))}
            </div>
          </div>
        </section>

        {/* Minimal Quick Start + Compact Editions */}
        <section className="border-t border-white/[0.08] py-24">
          <div className="mx-auto max-w-6xl px-6">
            <div className="grid grid-cols-1 gap-14 lg:grid-cols-12">
              {/* Quick Start */}
              <div className="lg:col-span-6">
                <div className="font-mono text-xs uppercase tracking-widest text-zinc-500">Quick Start</div>
                <h2 className="mt-2 text-2xl font-semibold tracking-tight text-white">
                  Run read-only in 60 seconds.
                </h2>
                <p className="mt-2 text-sm text-zinc-400">
                  Test locally with zero writes and zero network egress, or roll out across a cluster with Helm.
                </p>

                <div className="mt-6 overflow-hidden rounded-lg border border-white/[0.1] bg-[#0b0d12]">
                  <div className="flex items-center justify-between border-b border-white/[0.08] px-3 py-2">
                    <div className="flex gap-1">
                      {INSTALL_TABS.map((t) => (
                        <button
                          key={t.id}
                          onClick={() => setInstallId(t.id)}
                          className={`rounded px-2.5 py-1 text-xs font-medium transition ${
                            installId === t.id
                              ? 'bg-white/10 text-white'
                              : 'text-zinc-500 hover:text-zinc-300'
                          }`}
                        >
                          {t.label}
                        </button>
                      ))}
                    </div>
                    <button
                      onClick={handleCopy}
                      className="inline-flex items-center gap-1 rounded px-2 py-1 text-xs text-zinc-400 transition hover:bg-white/5 hover:text-white"
                    >
                      {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                      {copied ? 'Copied' : 'Copy'}
                    </button>
                  </div>
                  <pre className="overflow-x-auto p-4 font-mono text-xs leading-relaxed text-zinc-200">
                    {activeInstall.cmd}
                  </pre>
                </div>

                <div className="mt-4 flex flex-wrap items-center gap-5 text-xs">
                  <button
                    onClick={() => openDocs(activeInstall.docSlug)}
                    className="inline-flex items-center gap-1 font-medium text-zinc-300 transition hover:text-white"
                  >
                    Browse all 11 deployment guides <ArrowRight className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>

              {/* Compact Editions */}
              <div id="editions" className="lg:col-span-6">
                <div className="font-mono text-xs uppercase tracking-widest text-zinc-500">Editions</div>
                <h2 className="mt-2 text-2xl font-semibold tracking-tight text-white">
                  Apache-2.0 core. Enterprise options.
                </h2>
                <p className="mt-2 text-sm text-zinc-400">
                  Self-host the complete discovery and SBOM engine forever, or offload control-plane operations.
                </p>

                <div className="mt-6 divide-y divide-white/[0.08] rounded-lg border border-white/[0.08]">
                  {[
                    {
                      name: 'Community',
                      tag: 'Apache-2.0 · Free',
                      desc: 'Full self-hosted agent, SQLite or Postgres HA, OSV + Grype, Renovate, and MCP server.',
                      actionLabel: 'Install docs',
                      onClick: () => openDocs('getting-started'),
                    },
                    {
                      name: 'Karon Cloud',
                      tag: 'Managed SaaS · Early Access',
                      desc: 'Multi-tenant control plane, automated mTLS rotation, and 365-day drift history.',
                      actionLabel: 'Join waitlist',
                      href: 'https://github.com/karon-sh/karon/discussions',
                    },
                    {
                      name: 'Enterprise',
                      tag: 'Self-Hosted · Air-Gapped',
                      desc: 'Multi-enclave federation, Entra/Okta SCIM sync, FIPS builds, and dedicated support.',
                      actionLabel: 'Executive brief',
                      href: 'https://github.com/karon-sh/karon/blob/main/docs/EXECUTIVE_BRIEF.md',
                    },
                  ].map((tier) => (
                    <div key={tier.name} className="flex items-start justify-between gap-4 p-4">
                      <div>
                        <div className="flex items-center gap-2.5">
                          <span className="text-sm font-semibold text-white">{tier.name}</span>
                          <span className="font-mono text-[11px] text-zinc-500">{tier.tag}</span>
                        </div>
                        <p className="mt-1 text-xs leading-relaxed text-zinc-400">{tier.desc}</p>
                      </div>
                      {'onClick' in tier && tier.onClick ? (
                        <button
                          onClick={tier.onClick}
                          className="shrink-0 text-xs font-medium text-zinc-300 transition hover:text-white"
                        >
                          {tier.actionLabel} →
                        </button>
                      ) : (
                        <a
                          href={tier.href}
                          target="_blank"
                          rel="noreferrer"
                          className="shrink-0 text-xs font-medium text-zinc-300 transition hover:text-white"
                        >
                          {tier.actionLabel} →
                        </a>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </section>
      </main>

      <SiteFooter
        onGoHome={goHome}
        onOpenPlatform={openPlatform}
        onOpenInsights={openInsights}
        onOpenDocs={openDocs}
        onLaunchDemo={onLaunchDemo}
      />
    </div>
  );
}
