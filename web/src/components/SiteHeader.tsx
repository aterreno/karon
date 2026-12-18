import { useState } from 'react';
import { ArrowUpRight, Menu, X } from 'lucide-react';
import { withBase } from '../routes';

export type SiteNavSection = 'home' | 'platform' | 'insights' | 'docs';

interface Props {
  active: SiteNavSection;
  onGoHome: () => void;
  onOpenPlatform: () => void;
  onOpenInsights: (slug?: string) => void;
  onOpenDocs: (slug?: string) => void;
  onLaunchDemo: (tab?: string) => void;
}

const GITHUB_URL = 'https://github.com/karon-sh/karon';

export function SiteHeader({
  active,
  onGoHome,
  onOpenPlatform,
  onOpenInsights,
  onOpenDocs,
  onLaunchDemo,
}: Props) {
  const [mobileOpen, setMobileOpen] = useState(false);
  const logoSrc = withBase('/karon-icon-512.png');

  const navLinkCls = (isActive: boolean) =>
    `text-[13px] font-medium transition ${
      isActive ? 'text-white' : 'text-zinc-400 hover:text-white'
    }`;

  return (
    <header className="sticky top-0 z-30 border-b border-white/[0.08] bg-[#09090b]/85 backdrop-blur-md">
      <div className="mx-auto flex max-w-6xl items-center justify-between px-6 py-3.5">
        <button
          onClick={onGoHome}
          className="flex items-center gap-2.5 text-left transition hover:opacity-90"
        >
          <img
            src={logoSrc}
            alt="karon.sh"
            className="h-7 w-7 rounded-md ring-1 ring-white/15"
          />
          <span className="text-sm font-semibold tracking-tight text-white">karon.sh</span>
        </button>

        <nav className="hidden items-center gap-7 md:flex">
          <button onClick={onOpenPlatform} className={navLinkCls(active === 'platform')}>
            Platform
          </button>
          <button onClick={() => onOpenInsights()} className={navLinkCls(active === 'insights')}>
            Insights
          </button>
          <button onClick={() => onOpenDocs('getting-started')} className={navLinkCls(active === 'docs')}>
            Docs
          </button>
          <a
            href={GITHUB_URL}
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1 text-[13px] font-medium text-zinc-400 transition hover:text-white"
          >
            GitHub <ArrowUpRight className="h-3.5 w-3.5 text-zinc-500" />
          </a>
        </nav>

        <div className="flex items-center gap-2.5">
          <button
            onClick={() => onLaunchDemo('overview')}
            className="rounded-md bg-white px-3.5 py-1.5 text-[13px] font-medium text-zinc-950 transition hover:bg-zinc-200"
          >
            Live Demo
          </button>
          <button
            onClick={() => setMobileOpen((v) => !v)}
            aria-label="Toggle navigation"
            className="inline-flex items-center justify-center rounded-md border border-white/10 p-1.5 text-zinc-300 transition hover:bg-white/5 md:hidden"
          >
            {mobileOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
          </button>
        </div>
      </div>

      {mobileOpen && (
        <div className="border-t border-white/[0.08] bg-[#09090b] px-6 py-4 md:hidden">
          <div className="flex flex-col gap-3">
            <button
              onClick={() => {
                setMobileOpen(false);
                onOpenPlatform();
              }}
              className={`text-left ${navLinkCls(active === 'platform')}`}
            >
              Platform
            </button>
            <button
              onClick={() => {
                setMobileOpen(false);
                onOpenInsights();
              }}
              className={`text-left ${navLinkCls(active === 'insights')}`}
            >
              Insights
            </button>
            <button
              onClick={() => {
                setMobileOpen(false);
                onOpenDocs('getting-started');
              }}
              className={`text-left ${navLinkCls(active === 'docs')}`}
            >
              Docs
            </button>
            <a
              href={GITHUB_URL}
              target="_blank"
              rel="noreferrer"
              className="text-[13px] font-medium text-zinc-400 hover:text-white"
            >
              GitHub
            </a>
          </div>
        </div>
      )}
    </header>
  );
}
