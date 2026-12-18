import { useState } from 'react';
import { ArrowLeft, ArrowRight, ArrowUpRight, Play } from 'lucide-react';
import { INSIGHT_ARTICLES, findInsightArticle, type InsightArticle } from '../data/insights';
import { withBase } from '../routes';
import { SiteHeader } from './SiteHeader';
import { SiteFooter } from './SiteFooter';

interface Props {
  slug?: string;
  onGoHome: () => void;
  onOpenPlatform: () => void;
  onOpenInsights: (slug?: string) => void;
  onOpenDocs: (slug?: string) => void;
  onLaunchDemo: (tab?: string) => void;
}

const CATEGORIES: Array<'All' | InsightArticle['category']> = [
  'All',
  'Field Report',
  'Security Engineering',
  'Mainframe & Legacy',
  'AI Infrastructure',
  'Compliance',
];

export function InsightsPage({
  slug,
  onGoHome,
  onOpenPlatform,
  onOpenInsights,
  onOpenDocs,
  onLaunchDemo,
}: Props) {
  const [category, setCategory] = useState<'All' | InsightArticle['category']>('All');
  const article = findInsightArticle(slug);

  if (article) {
    const idx = INSIGHT_ARTICLES.findIndex((a) => a.slug === article.slug);
    const prev = idx > 0 ? INSIGHT_ARTICLES[idx - 1] : null;
    const next = idx >= 0 && idx < INSIGHT_ARTICLES.length - 1 ? INSIGHT_ARTICLES[idx + 1] : null;

    return (
      <div className="min-h-screen bg-[#09090b] text-zinc-100">
        <SiteHeader
          active="insights"
          onGoHome={onGoHome}
          onOpenPlatform={onOpenPlatform}
          onOpenInsights={onOpenInsights}
          onOpenDocs={onOpenDocs}
          onLaunchDemo={onLaunchDemo}
        />

        <main className="mx-auto max-w-3xl px-6 py-14 sm:py-20">
          <button
            onClick={() => onOpenInsights()}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-zinc-400 transition hover:text-white"
          >
            <ArrowLeft className="h-3.5 w-3.5" /> All engineering insights
          </button>

          <header className="mt-8">
            <div className="flex flex-wrap items-center gap-3 font-mono text-xs text-zinc-500">
              <span className="text-zinc-300">{article.category}</span>
              <span>·</span>
              <span>{article.date}</span>
              <span>·</span>
              <span>{article.readTime}</span>
            </div>

            <h1 className="mt-4 text-3xl font-semibold tracking-[-0.03em] text-white sm:text-4xl sm:leading-[1.15]">
              {article.title}
            </h1>
            <p className="mt-4 text-base leading-relaxed text-zinc-400">{article.summary}</p>

            {article.videoUrl && (
              <div className="mt-6">
                <a
                  href={article.videoUrl}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-2 rounded-md border border-white/15 bg-white/[0.03] px-3.5 py-2 text-xs font-medium text-zinc-200 transition hover:border-white/25 hover:bg-white/[0.06]"
                >
                  <Play className="h-3.5 w-3.5 fill-current" /> Watch 2-minute narrated walkthrough{' '}
                  <ArrowUpRight className="h-3.5 w-3.5 text-zinc-500" />
                </a>
              </div>
            )}
          </header>

          {/* Key Facts Bar */}
          <div className="mt-8 grid grid-cols-2 gap-4 rounded-xl border border-white/[0.08] bg-white/[0.02] p-5 sm:grid-cols-4">
            {article.keyFacts.map((fact) => (
              <div key={fact.label}>
                <div className="font-mono text-[11px] text-zinc-500">{fact.label}</div>
                <div className="mt-1 text-xs font-semibold text-white">{fact.value}</div>
              </div>
            ))}
          </div>

          {article.heroImage && (
            <figure className="mt-10 overflow-hidden rounded-xl border border-white/[0.1] bg-[#0d0f14]">
              <img
                src={withBase(article.heroImage)}
                alt={article.title}
                className="w-full object-cover"
              />
              {article.heroCaption && (
                <figcaption className="border-t border-white/[0.08] px-4 py-2.5 text-xs text-zinc-500">
                  {article.heroCaption}
                </figcaption>
              )}
            </figure>
          )}

          {/* Editorial Sections */}
          <article className="mt-12 space-y-12">
            {article.sections.map((sec) => (
              <section key={sec.id} id={sec.id}>
                <h2 className="text-xl font-semibold tracking-tight text-white">{sec.heading}</h2>
                <div className="mt-4 space-y-4 text-[15px] leading-7 text-zinc-300">
                  {sec.paragraphs.map((p) => (
                    <p key={p}>{p}</p>
                  ))}
                </div>

                {sec.bullets && (
                  <ul className="mt-5 space-y-3 border-l border-white/15 pl-5 text-sm leading-relaxed text-zinc-300">
                    {sec.bullets.map((b) => (
                      <li key={b}>{b}</li>
                    ))}
                  </ul>
                )}

                {sec.code && (
                  <div className="mt-6 overflow-hidden rounded-lg border border-white/[0.08] bg-[#0b0d12]">
                    <div className="border-b border-white/[0.06] px-4 py-2 font-mono text-[11px] text-zinc-500">
                      {sec.code.label}
                    </div>
                    <pre className="overflow-x-auto p-4 font-mono text-xs leading-relaxed text-zinc-200">
                      {sec.code.content}
                    </pre>
                  </div>
                )}

                {sec.note && (
                  <div className="mt-6 rounded-lg border border-white/[0.08] bg-white/[0.02] p-4 text-xs leading-relaxed text-zinc-400">
                    {sec.note}
                  </div>
                )}
              </section>
            ))}
          </article>

          {/* Related Next Steps */}
          <div className="mt-14 flex flex-wrap items-center justify-between gap-4 rounded-xl border border-white/[0.08] bg-white/[0.02] p-6">
            <div>
              <div className="text-sm font-semibold text-white">Try this in the live console or deploy locally</div>
              <div className="mt-1 text-xs text-zinc-400">
                Inspect live data or follow the matching operational runbook.
              </div>
            </div>
            <div className="flex flex-wrap gap-2.5">
              <button
                onClick={() => onLaunchDemo(article.relatedDemoTab)}
                className="inline-flex items-center gap-1.5 rounded-md bg-white px-3.5 py-2 text-xs font-medium text-zinc-950 transition hover:bg-zinc-200"
              >
                Open Live Console <ArrowRight className="h-3.5 w-3.5" />
              </button>
              <button
                onClick={() => onOpenDocs(article.relatedDocSlug)}
                className="inline-flex items-center gap-1.5 rounded-md border border-white/15 px-3.5 py-2 text-xs font-medium text-zinc-200 transition hover:bg-white/5"
              >
                Read Playbook
              </button>
            </div>
          </div>

          {/* Prev / Next */}
          <div className="mt-10 grid grid-cols-1 gap-4 border-t border-white/[0.08] pt-8 sm:grid-cols-2">
            {prev ? (
              <button
                onClick={() => onOpenInsights(prev.slug)}
                className="rounded-lg border border-white/[0.08] p-4 text-left transition hover:border-white/20"
              >
                <div className="text-[11px] text-zinc-500">← Previous</div>
                <div className="mt-1 text-sm font-medium text-white">{prev.title}</div>
              </button>
            ) : (
              <div />
            )}
            {next && (
              <button
                onClick={() => onOpenInsights(next.slug)}
                className="rounded-lg border border-white/[0.08] p-4 text-right transition hover:border-white/20"
              >
                <div className="text-[11px] text-zinc-500">Next →</div>
                <div className="mt-1 text-sm font-medium text-white">{next.title}</div>
              </button>
            )}
          </div>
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

  const filtered =
    category === 'All' ? INSIGHT_ARTICLES : INSIGHT_ARTICLES.filter((a) => a.category === category);
  const [lead, ...rest] = filtered;

  return (
    <div className="min-h-screen bg-[#09090b] text-zinc-100">
      <SiteHeader
        active="insights"
        onGoHome={onGoHome}
        onOpenPlatform={onOpenPlatform}
        onOpenInsights={onOpenInsights}
        onOpenDocs={onOpenDocs}
        onLaunchDemo={onLaunchDemo}
      />

      <main className="mx-auto max-w-6xl px-6 py-16 sm:py-20">
        <div className="max-w-2xl">
          <div className="font-mono text-xs uppercase tracking-widest text-zinc-500">Engineering Insights</div>
          <h1 className="mt-3 text-3xl font-semibold tracking-[-0.03em] text-white sm:text-5xl">
            Deep dives, field reports, and architecture notes.
          </h1>
          <p className="mt-4 text-base leading-relaxed text-zinc-400">
            How passive runtime discovery, memory reachability, IBM Z COBOL detection, ML-BOMs, and compliance
            evidence actually work under the hood.
          </p>
        </div>

        {/* Category Filter */}
        <div className="mt-10 flex flex-wrap gap-2 border-b border-white/[0.08] pb-5">
          {CATEGORIES.map((cat) => (
            <button
              key={cat}
              onClick={() => setCategory(cat)}
              className={`rounded-md px-3 py-1.5 text-xs font-medium transition ${
                category === cat
                  ? 'bg-white text-zinc-950'
                  : 'border border-white/[0.08] text-zinc-400 hover:border-white/20 hover:text-white'
              }`}
            >
              {cat}
            </button>
          ))}
        </div>

        {/* Lead Featured Article */}
        {lead && (
          <button
            onClick={() => onOpenInsights(lead.slug)}
            className="group mt-10 grid w-full grid-cols-1 items-center gap-8 overflow-hidden rounded-xl border border-white/[0.08] bg-white/[0.02] p-6 text-left transition hover:border-white/20 lg:grid-cols-12 lg:p-8"
          >
            <div className="lg:col-span-6">
              <div className="flex items-center gap-3 font-mono text-xs text-zinc-500">
                <span className="text-zinc-300">{lead.category}</span>
                <span>·</span>
                <span>{lead.readTime}</span>
              </div>
              <h2 className="mt-3 text-2xl font-semibold tracking-tight text-white group-hover:text-zinc-200">
                {lead.title}
              </h2>
              <p className="mt-3 text-sm leading-relaxed text-zinc-400">{lead.summary}</p>
              <span className="mt-6 inline-flex items-center gap-1.5 text-sm font-medium text-white">
                Read full report <ArrowRight className="h-4 w-4 transition group-hover:translate-x-0.5" />
              </span>
            </div>
            {lead.heroImage && (
              <div className="overflow-hidden rounded-lg border border-white/[0.08] lg:col-span-6">
                <img
                  src={withBase(lead.heroImage)}
                  alt={lead.title}
                  className="aspect-[16/10] w-full object-cover object-top"
                />
              </div>
            )}
          </button>
        )}

        {/* Remaining Articles Grid */}
        {rest.length > 0 && (
          <div className="mt-8 grid grid-cols-1 gap-6 md:grid-cols-2">
            {rest.map((item) => (
              <button
                key={item.slug}
                onClick={() => onOpenInsights(item.slug)}
                className="group flex flex-col justify-between rounded-xl border border-white/[0.08] bg-[#09090b] p-6 text-left transition hover:border-white/20"
              >
                <div>
                  <div className="flex items-center justify-between font-mono text-[11px] text-zinc-500">
                    <span>{item.category}</span>
                    <span>{item.readTime}</span>
                  </div>
                  <h3 className="mt-3 text-lg font-semibold leading-snug text-white group-hover:text-zinc-200">
                    {item.title}
                  </h3>
                  <p className="mt-2.5 text-sm leading-relaxed text-zinc-400">{item.summary}</p>
                </div>
                <span className="mt-6 inline-flex items-center gap-1 text-xs font-medium text-zinc-300 group-hover:text-white">
                  Read article <ArrowRight className="h-3.5 w-3.5 transition group-hover:translate-x-0.5" />
                </span>
              </button>
            ))}
          </div>
        )}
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
