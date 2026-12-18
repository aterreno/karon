import { ArrowRight, Check } from 'lucide-react';
import { SiteHeader } from './SiteHeader';
import { SiteFooter } from './SiteFooter';

interface Props {
  version: string;
  onGoHome: () => void;
  onOpenPlatform: () => void;
  onOpenInsights: (slug?: string) => void;
  onOpenDocs: (slug?: string) => void;
  onLaunchDemo: (tab?: string) => void;
}

const RUNTIME_GROUPS = [
  {
    group: 'Application Runtimes',
    items: 'Java, Kotlin, Scala, Node.js, Bun, Deno, TypeScript, Python (pip/uv/Poetry), Go, Rust, .NET / IIS (w3wp), PHP, Ruby, Elixir, Swift, C/C++ ELF',
  },
  {
    group: 'Frontend & Static Bundles',
    items: 'Nginx and Apache served directories, React, Angular, Vue, and CDN scripts (jQuery, Axios, Lodash) parsed directly from served HTML/JS',
  },
  {
    group: 'Data, Brokers & Infra',
    items: 'Kafka, ZooKeeper, RabbitMQ, ActiveMQ, Redpanda, NATS, Pulsar, Elasticsearch, OpenSearch, Postgres, Redis, Valkey, Memcached, ClickHouse, Cassandra, Vault, Consul, etcd, Envoy, Traefik, Kong, HAProxy',
  },
  {
    group: 'AI & ML Infrastructure',
    items: 'Ollama, vLLM, Triton, TGI, llama.cpp, LiteLLM, Qdrant, Milvus, Weaviate, ChromaDB (CycloneDX 1.5 ML-BOM and unsafe .pkl detection)',
  },
  {
    group: 'Mainframe & Legacy',
    items: 'Compiled COBOL on LinuxONE (s390x ELF/libcob), IBM z/OS (agentless z/OSMF), CICS, Db2, IBM MQ, WebSphere Liberty, IBM AIX 7.1–7.3 (oslevel/lslpp)',
  },
];

const PLATFORM_TARGETS = [
  { target: 'Kubernetes', mechanism: 'Read-only hostPID DaemonSet (Cosign-signed OCI Helm chart)', extras: 'EKS, GKE, AKS, OpenShift, /version EOL, Service/Ingress topology' },
  { target: 'Linux & Bare Metal', mechanism: 'Static zero-CGO binary (amd64, arm64, s390x, ppc64le)', extras: 'RHEL, SLES, Ubuntu, Debian, Alpine, SELinux enforcing, Kernel 2.6 SSH probe' },
  { target: 'Windows Server & IIS', mechanism: 'Native Windows Service binary (windows/amd64)', extras: 'IIS w3wp app pools, .NET packages.lock.json, BIOS cloud DMI detection' },
  { target: 'Cloud Serverless & PaaS', mechanism: 'Agentless read-only cloud API collector', extras: 'AWS Lambda/RDS/MSK/ElastiCache, GCP Cloud Run/SQL, Azure Functions/Postgres' },
  { target: 'VMware & Mainframe', mechanism: 'Agentless vCenter & z/OSMF REST collectors', extras: 'ESXi 6.0–8.0 EOL, z/OS 2.4 EOL, CICS, Db2, MQ without installing host agents' },
];

const SECURITY_GUARANTEES = [
  { metric: '< 10 MiB RAM', label: 'Agent Memory Budget', detail: 'GOMAXPROCS(1), nice 19, CPUQuota=10%, 0.00 MB retained heap delta on 500-process CI benchmark.' },
  { metric: 'Zero Writes', label: 'Strictly Read-Only', detail: 'Inspects /proc, configs, and served directories read-only; never mutates application files or signals workloads.' },
  { metric: 'On-Host Redaction', label: 'Secret Scrubbing', detail: 'Tokens, passwords, and private keys in process command lines are redacted before JSON leaves the host.' },
  { metric: 'mTLS + SHA-256', label: 'Zero-Trust & Audit', detail: 'X.509 client certificates, OIDC SSO + 3-tier RBAC, Postgres 16 RLS, and hash-chained SIEM audit logs.' },
];

export function PlatformPage({
  version,
  onGoHome,
  onOpenPlatform,
  onOpenInsights,
  onOpenDocs,
  onLaunchDemo,
}: Props) {
  return (
    <div className="min-h-screen bg-[#09090b] text-zinc-100">
      <SiteHeader
        active="platform"
        onGoHome={onGoHome}
        onOpenPlatform={onOpenPlatform}
        onOpenInsights={onOpenInsights}
        onOpenDocs={onOpenDocs}
        onLaunchDemo={onLaunchDemo}
      />

      <main className="mx-auto max-w-6xl px-6 py-16 sm:py-20">
        {/* Header */}
        <div className="max-w-3xl">
          <div className="font-mono text-xs uppercase tracking-widest text-zinc-500">
            Platform · Karon v{version}
          </div>
          <h1 className="mt-3 text-3xl font-semibold tracking-[-0.03em] text-white sm:text-5xl">
            Architecture and technical specifications.
          </h1>
          <p className="mt-4 text-base leading-relaxed text-zinc-400">
            Karon separates passive host observation from central vulnerability enrichment so production nodes stay
            lightweight, air-gap safe, and easy to audit.
          </p>
        </div>

        {/* 3-Stage Architecture */}
        <section className="mt-14 border-t border-white/[0.08] pt-12">
          <h2 className="text-lg font-semibold text-white">Three-stage data flow</h2>
          <div className="mt-6 grid grid-cols-1 gap-5 md:grid-cols-3">
            {[
              {
                step: '01 · Collect',
                title: 'karon-agent (Zero-CGO Go)',
                desc: 'Crawls running processes, served folders, TLS certs, /proc/<pid>/maps reachability, and TCP sockets. Extracts CycloneDX 1.5 SBOMs and ML-BOMs natively or via Syft, redacts CLI secrets, and ships gzipped JSON over mTLS.',
              },
              {
                step: '02 · Correlate',
                title: 'karon-server (SQLite or Postgres 16)',
                desc: 'Ingests snapshots at 1,000+ snaps/sec, enriches PURLs against OSV.dev, Anchore Grype, CISA KEV, FIRST EPSS, and live endoflife.date cycles, and computes service-to-datastore attack paths and SBOM drift diffs.',
              },
              {
                step: '03 · Act & Prove',
                title: 'Console, API, Renovate & MCP',
                desc: 'Serves the RBAC-scoped web console, Top-3 Fixes impact simulator, org-wide Mend Renovate presets, read-only MCP server, Slack/Teams/Jira/PagerDuty/ServiceNow connectors, and EU DORA / PCI-DSS 4.0 reports.',
              },
            ].map((stage) => (
              <div key={stage.step} className="rounded-xl border border-white/[0.08] bg-white/[0.02] p-6">
                <div className="font-mono text-xs text-zinc-500">{stage.step}</div>
                <h3 className="mt-2 text-base font-semibold text-white">{stage.title}</h3>
                <p className="mt-2.5 text-sm leading-relaxed text-zinc-400">{stage.desc}</p>
              </div>
            ))}
          </div>
        </section>

        {/* Security & Performance Guarantees */}
        <section className="mt-16 border-t border-white/[0.08] pt-12">
          <h2 className="text-lg font-semibold text-white">Production safety and scale guarantees</h2>
          <div className="mt-6 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {SECURITY_GUARANTEES.map((g) => (
              <div key={g.label} className="rounded-lg border border-white/[0.08] p-5">
                <div className="font-mono text-base font-semibold text-white">{g.metric}</div>
                <div className="mt-1 text-xs font-medium text-zinc-300">{g.label}</div>
                <p className="mt-2 text-xs leading-relaxed text-zinc-500">{g.detail}</p>
              </div>
            ))}
          </div>
        </section>

        {/* Supported Runtimes Matrix */}
        <section className="mt-16 border-t border-white/[0.08] pt-12">
          <h2 className="text-lg font-semibold text-white">Detected runtimes, brokers, and SBOM sources</h2>
          <div className="mt-6 divide-y divide-white/[0.08] rounded-xl border border-white/[0.08]">
            {RUNTIME_GROUPS.map((row) => (
              <div key={row.group} className="grid grid-cols-1 gap-2 p-5 sm:grid-cols-12 sm:gap-6">
                <div className="text-sm font-medium text-white sm:col-span-3">{row.group}</div>
                <div className="text-sm leading-relaxed text-zinc-400 sm:col-span-9">{row.items}</div>
              </div>
            ))}
          </div>
        </section>

        {/* Target Environments Table */}
        <section className="mt-16 border-t border-white/[0.08] pt-12">
          <h2 className="text-lg font-semibold text-white">Supported environments and collectors</h2>
          <div className="mt-6 overflow-x-auto rounded-xl border border-white/[0.08]">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-white/[0.08] bg-white/[0.02] text-xs text-zinc-400">
                <tr>
                  <th className="px-5 py-3 font-medium">Environment</th>
                  <th className="px-5 py-3 font-medium">Collection Mode</th>
                  <th className="px-5 py-3 font-medium">Coverage</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.08]">
                {PLATFORM_TARGETS.map((row) => (
                  <tr key={row.target}>
                    <td className="px-5 py-4 font-medium text-white">{row.target}</td>
                    <td className="px-5 py-4 text-zinc-300">{row.mechanism}</td>
                    <td className="px-5 py-4 text-zinc-400">{row.extras}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {/* Full Editions Comparison */}
        <section className="mt-16 border-t border-white/[0.08] pt-12">
          <h2 className="text-lg font-semibold text-white">Editions</h2>
          <div className="mt-6 grid grid-cols-1 gap-5 lg:grid-cols-3">
            {[
              {
                name: 'Community',
                tag: 'Apache-2.0 · Free Forever',
                features: [
                  'Unlimited hosts across K8s, VMs, IIS, AIX, and IBM Z',
                  'SQLite or multi-replica PostgreSQL 16 HA',
                  'OSV.dev, Anchore Grype, CISA KEV, EPSS, and OpenVEX',
                  'Renovate presets, read-only MCP server, and CI policy gate',
                  'EU DORA, PCI-DSS 4.0, ISO 27001, and NIS2 evidence exports',
                ],
                cta: 'Self-host guide',
                onClick: () => onOpenDocs('getting-started'),
              },
              {
                name: 'Karon Cloud',
                tag: 'Managed SaaS · Early Access',
                features: [
                  'Managed multi-tenant control plane with zero server ops',
                  'One-click agent enrollment tokens and automatic mTLS rotation',
                  'Continuous Grype, KEV, EPSS, and EOL feed updates',
                  '365-day historical SBOM drift and CVE burn-down archive',
                  'Managed Slack, Teams, Jira, ServiceNow, and DX syncs',
                ],
                cta: 'Join early access',
                href: 'https://github.com/karon-sh/karon/discussions',
              },
              {
                name: 'Enterprise',
                tag: 'Self-Hosted · Regulated & Air-Gapped',
                features: [
                  'Hub-and-spoke multi-enclave federation (PCI CDE, mainframe DMZ)',
                  'Automated Entra ID / Okta SCIM 2.0 RBAC team sync',
                  'Bidirectional ServiceNow CMDB ownership and auto-closing incidents',
                  'Multi-year immutable auditor evidence vaults',
                  'Signed FIPS builds, onboarding, and enterprise SLA',
                ],
                cta: 'Read executive brief',
                href: 'https://github.com/karon-sh/karon/blob/main/docs/EXECUTIVE_BRIEF.md',
              },
            ].map((tier) => (
              <div
                key={tier.name}
                className="flex flex-col justify-between rounded-xl border border-white/[0.08] bg-white/[0.02] p-6"
              >
                <div>
                  <div className="font-mono text-xs text-zinc-500">{tier.tag}</div>
                  <h3 className="mt-2 text-lg font-semibold text-white">{tier.name}</h3>
                  <ul className="mt-5 space-y-2.5 text-xs text-zinc-300">
                    {tier.features.map((f) => (
                      <li key={f} className="flex items-start gap-2">
                        <Check className="mt-0.5 h-3.5 w-3.5 shrink-0 text-zinc-400" />
                        <span>{f}</span>
                      </li>
                    ))}
                  </ul>
                </div>
                {'onClick' in tier && tier.onClick ? (
                  <button
                    onClick={tier.onClick}
                    className="mt-6 inline-flex items-center gap-1.5 text-sm font-medium text-white transition hover:text-zinc-300"
                  >
                    {tier.cta} <ArrowRight className="h-4 w-4" />
                  </button>
                ) : (
                  <a
                    href={tier.href}
                    target="_blank"
                    rel="noreferrer"
                    className="mt-6 inline-flex items-center gap-1.5 text-sm font-medium text-white transition hover:text-zinc-300"
                  >
                    {tier.cta} <ArrowRight className="h-4 w-4" />
                  </a>
                )}
              </div>
            ))}
          </div>
        </section>

        {/* Bottom CTA */}
        <section className="mt-16 flex flex-wrap items-center justify-between gap-4 rounded-xl border border-white/[0.08] bg-white/[0.02] p-7">
          <div>
            <h2 className="text-base font-semibold text-white">Explore live telemetry right now</h2>
            <p className="mt-1 text-sm text-zinc-400">
              No signup required. Inspect SBOM diffs, Top-3 Fixes, and RBAC scoping in the live console.
            </p>
          </div>
          <div className="flex flex-wrap gap-3">
            <button
              onClick={() => onLaunchDemo('overview')}
              className="inline-flex items-center gap-2 rounded-md bg-white px-4 py-2 text-sm font-medium text-zinc-950 transition hover:bg-zinc-200"
            >
              Launch Interactive Demo <ArrowRight className="h-4 w-4" />
            </button>
            <button
              onClick={() => onOpenDocs('getting-started')}
              className="inline-flex items-center gap-2 rounded-md border border-white/15 px-4 py-2 text-sm font-medium text-zinc-200 transition hover:bg-white/5"
            >
              Read Docs
            </button>
          </div>
        </section>
      </main>

      <SiteFooter
        onGoHome={onGoHome}
        onOpenPlatform={onOpenPlatform}
        onOpenInsights={onOpenInsights}
        onOpenDocs={onOpenDocs}
        onLaunchDemo={onLaunchDemo}
      />
    </div>
  );
}
