import { useState } from 'react';
import {
  ArrowRight,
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

interface Props {
  overview: OverviewResponse | null;
  onLaunchDemo: (initialTab?: string) => void;
}

const GITHUB_URL = 'https://github.com/aterreno/karon';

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
make dev-lab
# Spins up karon-server + live Node, Python & Go services + karon-agent
# Open http://127.0.0.1:8080`,
  },
  {
    id: 'docker',
    label: 'Docker Compose (Syft + Grype)',
    cmd: `git clone ${GITHUB_URL}.git
cd karon
docker compose -f deploy/docker-compose.test.yml up --build
# Runs real Alpine containers + Anchore Syft agent + Anchore Grype server`,
  },
  {
    id: 'k8s',
    label: 'Kubernetes DaemonSet',
    cmd: `kubectl create namespace karon-system
kubectl apply -f deploy/k8s/daemonset.yaml
# Runs read-only hostPID discovery across every cluster node`,
  },
];

export function LandingPage({ overview, onLaunchDemo }: Props) {
  const [qsTab, setQsTab] = useState('local');
  const [copied, setCopied] = useState(false);

  const activeSnippet = QUICKSTART_TABS.find((t) => t.id === qsTab) || QUICKSTART_TABS[0];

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
            <div>
              <span className="text-sm font-bold tracking-tight text-white">KARON</span>
              <span className="ml-2 hidden rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-400 sm:inline">
                OSS v0.1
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
                ) : (
                  <span>Open-Source Runtime Landscape &amp; CVE Intelligence</span>
                )}
              </div>

              <h1 className="mt-6 text-4xl font-extrabold tracking-tight text-white sm:text-5xl lg:leading-[1.12]">
                See what is{' '}
                <span className="bg-gradient-to-r from-indigo-400 via-cyan-300 to-emerald-300 bg-clip-text text-transparent">
                  actually running
                </span>{' '}
                in production — and what&apos;s vulnerable.
              </h1>

              <p className="mt-5 max-w-2xl text-base leading-relaxed text-slate-400">
                Static repository scans miss drifted VMs, legacy Tomcat boxes, and shadow deployments.{' '}
                <strong className="text-slate-200">Karon</strong> runs as a lightweight read-only daemon across
                Kubernetes, Docker, VMware, and bare metal — crawling live processes, exact runtime versions,{' '}
                <strong className="text-amber-300">served folders</strong>, OS packages, and CycloneDX 1.5 SBOMs, then
                joining them automatically with <strong className="text-slate-200">OSV.dev</strong> &amp;{' '}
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
                  onClick={() => onLaunchDemo('vulnerabilities')}
                  className="inline-flex items-center gap-2 rounded-xl border border-rose-500/40 bg-rose-950/30 px-4 py-3 text-sm font-semibold text-rose-200 transition hover:bg-rose-950/50"
                >
                  <ShieldAlert className="h-4 w-4 text-rose-400" /> Explore CVE Blast Radius
                </button>
                <a
                  href={GITHUB_URL}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-2 rounded-xl border border-slate-800 bg-slate-900 px-4 py-3 text-sm font-medium text-slate-200 transition hover:border-slate-700 hover:bg-slate-800"
                >
                  <Github className="h-4 w-4" /> GitHub
                </a>
              </div>

              <div className="mt-8 flex flex-wrap items-center gap-x-6 gap-y-2 text-xs text-slate-500">
                <span className="inline-flex items-center gap-1.5">
                  <Check className="h-3.5 w-3.5 text-emerald-400" /> Single static Go binary
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <Check className="h-3.5 w-3.5 text-emerald-400" /> CycloneDX 1.5 SBOMs
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <Check className="h-3.5 w-3.5 text-emerald-400" /> Syft · Grype · OSV.dev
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
                      <span className="text-emerald-400">✔</span> host=<span className="text-slate-200">ldn-vmw-fx01</span>{' '}
                      os=<span className="text-sky-300">RHEL 8.9</span> platform=<span className="text-amber-300">vmware</span>
                    </div>
                    <div className="text-slate-400">
                      <span className="text-emerald-400">✔</span> pid=4122{' '}
                      <span className="text-red-300">java 1.8.0_372</span> dir=
                      <span className="text-amber-300">/opt/tomcat-fx/webapps</span>
                    </div>
                    <div className="text-slate-400">
                      <span className="text-emerald-400">✔</span> pid=18{' '}
                      <span className="text-purple-300">kotlin 1.9.22 / jvm 17</span> dir=
                      <span className="text-amber-300">/srv/payments</span>
                    </div>
                    <div className="text-slate-400">
                      <span className="text-rose-400">⚠</span> matched{' '}
                      <span className="font-semibold text-rose-300">CVE-2021-44228 (10.0 CRITICAL)</span> →{' '}
                      <span className="text-slate-200">fx-settlement-engine</span>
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
                Built for real enterprise tech landscapes
              </h2>
              <p className="mt-2 text-sm text-slate-400">
                Inspired by real production runtime discovery tools built for global banking infrastructure — open-sourced
                and modernized with CycloneDX, Syft, Grype, and OSV.dev.
              </p>
            </div>

            <div className="mt-10 grid grid-cols-1 gap-6 md:grid-cols-3">
              <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-6">
                <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-amber-500/15 text-amber-300">
                  <FolderOpen className="h-5 w-5" />
                </div>
                <h3 className="mt-4 text-base font-semibold text-white">Exact Runtime &amp; Served Folder</h3>
                <p className="mt-2 text-sm leading-relaxed text-slate-400">
                  Goes beyond <code className="text-slate-300">ps aux</code>. Resolves exact JVM/Kotlin JARs, Tomcat
                  webapps, Node <code className="text-slate-300">package.json</code> roots, Python virtualenvs, and
                  compiled Go <code className="text-slate-300">debug/buildinfo</code> modules.
                </p>
              </div>

              <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-6">
                <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-indigo-500/15 text-indigo-300">
                  <Layers className="h-5 w-5" />
                </div>
                <h3 className="mt-4 text-base font-semibold text-white">Standard CycloneDX 1.5 SBOMs</h3>
                <p className="mt-2 text-sm leading-relaxed text-slate-400">
                  Automatically leverages <strong className="text-slate-200">Anchore Syft</strong> on every served folder
                  and falls back seamlessly to native Go parsers for npm, Maven/JAR, PyPI, Go, dpkg, apk, and rpm.
                </p>
              </div>

              <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-6">
                <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-rose-500/15 text-rose-300">
                  <ShieldAlert className="h-5 w-5" />
                </div>
                <h3 className="mt-4 text-base font-semibold text-white">Instant CVE Blast Radius</h3>
                <p className="mt-2 text-sm leading-relaxed text-slate-400">
                  Joins every live component PURL with <strong className="text-slate-200">OSV.dev</strong> &amp;{' '}
                  <strong className="text-slate-200">Grype</strong> so security &amp; platform teams see affected apps,
                  owners, hosts, served paths, and fix versions immediately.
                </p>
              </div>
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
                desc: 'Deploy as a Kubernetes DaemonSet (hostPID), Docker sidecar, or systemd service on VMware VMs & bare metal. Configure app names and folder-to-app mappings in YAML.',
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
                title: 'Join CVEs & Browse Landscape',
                desc: 'karon-server persists snapshots in zero-CGO SQLite, enriches PURLs via OSV.dev & Grype, and serves the interactive org landscape & SBOM export API.',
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
                  'Java / JVM',
                  'Kotlin',
                  'Spring Boot',
                  'Tomcat',
                  'Node.js / Bun / Deno',
                  'Next.js / Express / NestJS',
                  'Python / FastAPI / Django',
                  'Go (buildinfo)',
                  '.NET',
                  'Ruby',
                  'PHP',
                  'Nginx / Envoy',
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
                  'Kubernetes DaemonSet',
                  'Docker Containers',
                  'VMware ESXi / vSphere',
                  'AWS / GCP / Azure VMs',
                  'Bare Metal Linux',
                  'macOS (local dev)',
                  'Debian / Ubuntu (dpkg)',
                  'Alpine (apk)',
                  'RHEL / Rocky (rpm)',
                ].map((tag) => (
                  <span key={tag} className="rounded-md border border-slate-800 bg-slate-950 px-2.5 py-1 text-slate-300">
                    {tag}
                  </span>
                ))}
              </div>
            </div>
          </div>
        </section>

        {/* Quick Start */}
        <section id="quickstart" className="border-t border-slate-800/70 bg-slate-900/30 py-20">
          <div className="mx-auto max-w-4xl px-6">
            <div className="text-center">
              <h2 className="text-2xl font-bold text-white sm:text-3xl">Run It Locally in 30 Seconds</h2>
              <p className="mt-2 text-sm text-slate-400">
                Includes a reproducible local multi-runtime lab (Node.js, Python, Go) and Docker Compose setup.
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
            </div>

            {/* Final CTA */}
            <div className="mt-14 rounded-2xl border border-indigo-500/30 bg-gradient-to-r from-indigo-950/60 via-slate-900 to-cyan-950/40 p-8 text-center">
              <h3 className="text-xl font-bold text-white">Explore the Live Karon Console</h3>
              <p className="mt-2 text-sm text-slate-300">
                Inspect sample Kubernetes, VMware, Docker, and bare-metal workloads, search libraries across the org,
                export CycloneDX SBOMs, and sync live OSV.dev CVEs.
              </p>
              <button
                onClick={() => onLaunchDemo('overview')}
                className="mt-6 inline-flex items-center gap-2 rounded-xl bg-indigo-600 px-6 py-3 text-sm font-semibold text-white shadow-lg shadow-indigo-600/30 transition hover:bg-indigo-500"
              >
                Open Live Landscape Dashboard <ArrowRight className="h-4 w-4" />
              </button>
            </div>
          </div>
        </section>
      </main>

      <footer className="border-t border-slate-800/80 py-8 text-center text-xs text-slate-500">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-6">
          <div className="flex items-center gap-2">
            <Radar className="h-4 w-4 text-indigo-400" />
            <span className="font-semibold text-slate-300">Karon</span>
            <span>· Apache-2.0 · © 2026 Antonio Terreno</span>
          </div>
          <div className="flex items-center gap-5">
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
