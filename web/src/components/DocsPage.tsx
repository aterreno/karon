import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  BookOpen,
  Check,
  CheckCircle2,
  Copy,
  Github,
  Info,
  Search,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { DOC_GUIDES, findDocGuide, type DocGuide } from '../data/docsGuides';
import { IS_STATIC_SITE, withBase } from '../routes';

interface Props {
  slug: string;
  version: string;
  onSelectGuide: (slug: string) => void;
  onGoHome: () => void;
  onLaunchDemo: (tab?: string) => void;
}

const GITHUB_URL = 'https://github.com/karon-sh/karon';
const CATEGORIES: DocGuide['category'][] = [
  'Start Here',
  'Deployment Playbooks',
  'Enterprise & Legacy',
  'Integrations & Automation',
  'Operations & Security',
];

function CodeCard({ label, language, code }: { label: string; language: string; code: string }) {
  const [copied, setCopied] = useState(false);

  const handleCopy = () => {
    navigator.clipboard?.writeText(code);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-950/90 shadow-lg shadow-black/20">
      <div className="flex items-center justify-between gap-3 border-b border-slate-800/90 bg-slate-900/70 px-4 py-2 text-xs">
        <span className="inline-flex items-center gap-2 font-mono text-slate-300">
          <Terminal className="h-3.5 w-3.5 text-emerald-400 shrink-0" />
          <span className="truncate">{label}</span>
        </span>
        <div className="flex items-center gap-2 shrink-0">
          <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] uppercase text-slate-400">
            {language}
          </span>
          <button
            onClick={handleCopy}
            className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] font-medium text-slate-200 transition hover:bg-slate-800"
          >
            {copied ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
            {copied ? 'Copied' : 'Copy'}
          </button>
        </div>
      </div>
      <pre className="overflow-x-auto p-4 font-mono text-xs leading-relaxed text-emerald-300/95">{code}</pre>
    </div>
  );
}

export function DocsPage({ slug, version, onSelectGuide, onGoHome, onLaunchDemo }: Props) {
  const [search, setSearch] = useState('');
  const guide = findDocGuide(slug);
  const currentIdx = DOC_GUIDES.findIndex((g) => g.slug === guide.slug);
  const prevGuide = currentIdx > 0 ? DOC_GUIDES[currentIdx - 1] : null;
  const nextGuide = currentIdx >= 0 && currentIdx < DOC_GUIDES.length - 1 ? DOC_GUIDES[currentIdx + 1] : null;

  const filteredGuides = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return DOC_GUIDES;
    return DOC_GUIDES.filter(
      (g) =>
        g.title.toLowerCase().includes(q) ||
        g.shortTitle.toLowerCase().includes(q) ||
        g.subtitle.toLowerCase().includes(q) ||
        g.sections.some((s) => s.title.toLowerCase().includes(q) || s.summary.toLowerCase().includes(q))
    );
  }, [search]);

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      {/* Sticky Engineering Docs Header */}
      <header className="sticky top-0 z-20 border-b border-slate-800/80 bg-slate-950/90 backdrop-blur">
        <div className="mx-auto flex max-w-7xl items-center justify-between gap-4 px-6 py-3.5">
          <div className="flex items-center gap-3 min-w-0">
            <button
              onClick={onGoHome}
              className="flex items-center gap-2 rounded-lg text-left transition hover:opacity-90"
            >
              <img
                src={withBase('/karon-icon-512.png')}
                alt="karon.sh logo"
                className="h-8 w-8 rounded-lg shadow-lg shadow-sky-500/15 ring-1 ring-indigo-400/35"
              />
              <span className="text-sm font-bold tracking-tight text-white">karon.sh</span>
            </button>
            <span className="text-slate-600">/</span>
            <span className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 font-mono text-xs font-semibold text-cyan-300">
              <BookOpen className="h-3 w-3" /> Engineering Docs
            </span>
            <span className="hidden rounded border border-slate-800 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-400 sm:inline">
              v{version}
            </span>
          </div>

          <div className="flex items-center gap-2.5">
            <button
              onClick={onGoHome}
              className="hidden items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:bg-slate-800 sm:inline-flex"
            >
              <ArrowLeft className="h-3.5 w-3.5" /> Home
            </button>
            <a
              href={GITHUB_URL}
              target="_blank"
              rel="noreferrer"
              className="hidden items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:bg-slate-800 md:inline-flex"
            >
              <Github className="h-3.5 w-3.5" /> GitHub
            </a>
            <button
              onClick={() => onLaunchDemo(guide.demoTab || 'overview')}
              className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-1.5 text-xs font-semibold text-white shadow-lg shadow-indigo-600/25 transition hover:bg-indigo-500"
            >
              Launch Live Demo <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </header>

      <div className="mx-auto grid max-w-7xl grid-cols-1 gap-8 px-6 py-8 lg:grid-cols-12">
        {/* Left Navigation Sidebar */}
        <aside className="lg:col-span-3">
          <div className="sticky top-20 space-y-5">
            <div className="relative">
              <Search className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-slate-500" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter guides (Helm, DX, Slack, MCP, mTLS...)"
                className="w-full rounded-lg border border-slate-800 bg-slate-900/90 py-2 pl-8 pr-3 text-xs text-slate-100 placeholder-slate-500 focus:border-indigo-500 focus:outline-none"
              />
            </div>

            <nav className="space-y-5">
              {CATEGORIES.map((cat) => {
                const items = filteredGuides.filter((g) => g.category === cat);
                if (items.length === 0) return null;
                return (
                  <div key={cat}>
                    <div className="mb-1.5 px-2 text-[10px] font-bold uppercase tracking-widest text-slate-500">
                      {cat}
                    </div>
                    <div className="space-y-1">
                      {items.map((item) => {
                        const active = item.slug === guide.slug;
                        return (
                          <button
                            key={item.slug}
                            onClick={() => onSelectGuide(item.slug)}
                            className={`flex w-full items-center justify-between rounded-lg px-2.5 py-2 text-left text-xs font-medium transition ${
                              active
                                ? 'bg-indigo-600/20 text-indigo-200 ring-1 ring-inset ring-indigo-500/40'
                                : 'text-slate-400 hover:bg-slate-900 hover:text-slate-200'
                            }`}
                          >
                            <span className="truncate">{item.shortTitle}</span>
                            <span className="ml-2 font-mono text-[10px] text-slate-500">{item.readTime}</span>
                          </button>
                        );
                      })}
                    </div>
                  </div>
                );
              })}
            </nav>

            {/* Quick Section Jump (On This Page) */}
            <div className="hidden rounded-xl border border-slate-800/80 bg-slate-900/40 p-3.5 lg:block">
              <div className="text-[10px] font-bold uppercase tracking-widest text-slate-500">On This Page</div>
              <ul className="mt-2 space-y-1.5 text-xs">
                {guide.sections.map((sec) => (
                  <li key={sec.id}>
                    <a
                      href={`#${sec.id}`}
                      className="block truncate text-slate-400 transition hover:text-indigo-300"
                    >
                      {sec.title}
                    </a>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </aside>

        {/* Main Engineering Content */}
        <main className="min-w-0 space-y-8 lg:col-span-9">
          {/* Guide Header */}
          <div className="rounded-2xl border border-slate-800 bg-gradient-to-br from-slate-900/90 via-slate-900/60 to-indigo-950/25 p-6">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className="rounded-md border border-indigo-500/35 bg-indigo-500/15 px-2 py-0.5 font-mono text-[11px] font-semibold text-indigo-300">
                {guide.category}
              </span>
              <span className="font-mono text-slate-500">· {guide.readTime} read</span>
              {guide.audiences.map((aud) => (
                <span
                  key={aud}
                  className="rounded border border-slate-800 bg-slate-950/70 px-2 py-0.5 text-[11px] text-slate-400"
                >
                  {aud}
                </span>
              ))}
            </div>
            <h1 className="mt-3 text-2xl font-extrabold tracking-tight text-white sm:text-3xl">{guide.title}</h1>
            <p className="mt-2.5 text-sm leading-relaxed text-slate-300">{guide.subtitle}</p>
          </div>

          {/* Decision / Reference Table */}
          {guide.table && (
            <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/50">
              <div className="border-b border-slate-800 px-5 py-3 text-xs font-semibold uppercase tracking-wider text-slate-300">
                {guide.table.title}
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 bg-slate-950/50 text-slate-400">
                    <tr>
                      {guide.table.headers.map((h) => (
                        <th key={h} className="px-4 py-2.5 font-semibold">
                          {h}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {guide.table.rows.map((row, idx) => (
                      <tr key={idx} className="hover:bg-slate-800/30">
                        {row.map((cell, ci) => (
                          <td
                            key={ci}
                            className={`px-4 py-3 align-top ${
                              ci === 0 ? 'font-mono font-semibold text-indigo-200' : 'text-slate-300'
                            }`}
                          >
                            {cell}
                          </td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Step-by-Step Sections */}
          <div className="space-y-8">
            {guide.sections.map((sec) => (
              <section key={sec.id} id={sec.id} className="scroll-mt-24 space-y-4">
                <div>
                  <h2 className="text-lg font-bold text-white">{sec.title}</h2>
                  <p className="mt-1.5 text-sm leading-relaxed text-slate-300">{sec.summary}</p>
                </div>

                {sec.callout && (
                  <div
                    className={`flex items-start gap-3 rounded-xl border p-4 text-xs leading-relaxed ${
                      sec.callout.tone === 'security'
                        ? 'border-emerald-500/35 bg-emerald-950/20 text-emerald-100'
                        : sec.callout.tone === 'warning'
                        ? 'border-amber-500/40 bg-amber-950/20 text-amber-100'
                        : 'border-sky-500/35 bg-sky-950/20 text-sky-100'
                    }`}
                  >
                    {sec.callout.tone === 'security' ? (
                      <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                    ) : sec.callout.tone === 'warning' ? (
                      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
                    ) : (
                      <Info className="mt-0.5 h-4 w-4 shrink-0 text-sky-400" />
                    )}
                    <div>
                      <div className="font-semibold text-white">{sec.callout.title}</div>
                      <p className="mt-1 opacity-90">{sec.callout.body}</p>
                    </div>
                  </div>
                )}

                {sec.bullets && (
                  <ul className="space-y-1.5 pl-4 text-sm text-slate-300 list-disc">
                    {sec.bullets.map((b) => (
                      <li key={b}>{b}</li>
                    ))}
                  </ul>
                )}

                {sec.codeBlocks && (
                  <div className="space-y-3">
                    {sec.codeBlocks.map((cb) => (
                      <CodeCard key={cb.label} label={cb.label} language={cb.language} code={cb.code} />
                    ))}
                  </div>
                )}
              </section>
            ))}
          </div>

          {/* Verification Checklist */}
          <div className="rounded-2xl border border-emerald-500/30 bg-emerald-950/15 p-5">
            <div className="flex items-center gap-2 text-sm font-bold text-emerald-200">
              <CheckCircle2 className="h-4 w-4 text-emerald-400" /> Verify Your Rollout
            </div>
            <ul className="mt-3 space-y-2 text-xs text-slate-200">
              {guide.verifyChecklist.map((item) => (
                <li key={item} className="flex items-start gap-2">
                  <Check className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
                  <span>{item}</span>
                </li>
              ))}
            </ul>
            <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-emerald-500/20 pt-4">
              <span className="text-xs text-slate-400">
                {IS_STATIC_SITE
                  ? 'Want to explore this live? The interactive demo runs on Render (free tier may take ~20s on cold boot).'
                  : 'Explore live data right now in the interactive Karon console.'}
              </span>
              <button
                onClick={() => onLaunchDemo(guide.demoTab || 'overview')}
                className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3.5 py-2 text-xs font-semibold text-white transition hover:bg-indigo-500"
              >
                Open Live Console <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>

          {/* Prev / Next Navigation */}
          <div className="grid grid-cols-1 gap-3 border-t border-slate-800/80 pt-6 sm:grid-cols-2">
            {prevGuide ? (
              <button
                onClick={() => onSelectGuide(prevGuide.slug)}
                className="flex flex-col items-start rounded-xl border border-slate-800 bg-slate-900/50 p-4 text-left transition hover:border-indigo-500/40 hover:bg-slate-900"
              >
                <span className="inline-flex items-center gap-1 text-[11px] text-slate-500">
                  <ArrowLeft className="h-3 w-3" /> Previous Guide
                </span>
                <span className="mt-1 text-sm font-semibold text-white">{prevGuide.shortTitle}</span>
              </button>
            ) : (
              <div />
            )}

            {nextGuide && (
              <button
                onClick={() => onSelectGuide(nextGuide.slug)}
                className="flex flex-col items-end rounded-xl border border-slate-800 bg-slate-900/50 p-4 text-right transition hover:border-indigo-500/40 hover:bg-slate-900"
              >
                <span className="inline-flex items-center gap-1 text-[11px] text-slate-500">
                  Next Guide <ArrowRight className="h-3 w-3" />
                </span>
                <span className="mt-1 text-sm font-semibold text-white">{nextGuide.shortTitle}</span>
              </button>
            )}
          </div>
        </main>
      </div>
    </div>
  );
}
