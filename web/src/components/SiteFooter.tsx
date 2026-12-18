import { withBase } from '../routes';

interface Props {
  onGoHome: () => void;
  onOpenPlatform: () => void;
  onOpenInsights: (slug?: string) => void;
  onOpenDocs: (slug?: string) => void;
  onLaunchDemo: (tab?: string) => void;
}

const GITHUB_URL = 'https://github.com/karon-sh/karon';

export function SiteFooter({
  onGoHome,
  onOpenPlatform,
  onOpenInsights,
  onOpenDocs,
  onLaunchDemo,
}: Props) {
  const logoSrc = withBase('/karon-icon-512.png');

  return (
    <footer className="border-t border-white/[0.08] bg-[#09090b] text-zinc-400">
      <div className="mx-auto max-w-6xl px-6 py-14">
        <div className="grid grid-cols-2 gap-8 sm:grid-cols-4">
          <div className="col-span-2 sm:col-span-1">
            <button onClick={onGoHome} className="flex items-center gap-2 text-left">
              <img src={logoSrc} alt="karon.sh" className="h-6 w-6 rounded ring-1 ring-white/15" />
              <span className="text-sm font-semibold text-white">karon.sh</span>
            </button>
            <p className="mt-3 max-w-[220px] text-xs leading-relaxed text-zinc-500">
              Open-source runtime discovery, live SBOMs, and reachable CVE paths.
            </p>
          </div>

          <div>
            <div className="text-xs font-medium text-zinc-200">Product</div>
            <ul className="mt-3 space-y-2 text-xs">
              <li>
                <button onClick={onOpenPlatform} className="transition hover:text-white">
                  Platform &amp; Architecture
                </button>
              </li>
              <li>
                <button onClick={() => onLaunchDemo('overview')} className="transition hover:text-white">
                  Interactive Demo
                </button>
              </li>
              <li>
                <a
                  href="https://youtu.be/ekjd72LrMoQ"
                  target="_blank"
                  rel="noreferrer"
                  className="transition hover:text-white"
                >
                  Live 3-Cloud Proof Video
                </a>
              </li>
              <li>
                <a
                  href="https://github.com/karon-sh/karon/discussions"
                  target="_blank"
                  rel="noreferrer"
                  className="transition hover:text-white"
                >
                  Karon Cloud Early Access
                </a>
              </li>
            </ul>
          </div>

          <div>
            <div className="text-xs font-medium text-zinc-200">Resources</div>
            <ul className="mt-3 space-y-2 text-xs">
              <li>
                <button onClick={() => onOpenInsights()} className="transition hover:text-white">
                  Engineering Insights
                </button>
              </li>
              <li>
                <button onClick={() => onOpenDocs('getting-started')} className="transition hover:text-white">
                  Documentation (11 Guides)
                </button>
              </li>
              <li>
                <a
                  href="https://github.com/karon-sh/karon-cloud-lab"
                  target="_blank"
                  rel="noreferrer"
                  className="transition hover:text-white"
                >
                  OpenTofu 3-Cloud Lab
                </a>
              </li>
              <li>
                <a
                  href={`${GITHUB_URL}/blob/main/docs/EXECUTIVE_BRIEF.md`}
                  target="_blank"
                  rel="noreferrer"
                  className="transition hover:text-white"
                >
                  Executive Brief
                </a>
              </li>
              <li>
                <a href={withBase('/llms.txt')} className="font-mono transition hover:text-white">
                  llms.txt (AI Index)
                </a>
              </li>
            </ul>
          </div>

          <div>
            <div className="text-xs font-medium text-zinc-200">Project</div>
            <ul className="mt-3 space-y-2 text-xs">
              <li>
                <a href={GITHUB_URL} target="_blank" rel="noreferrer" className="transition hover:text-white">
                  GitHub (Apache-2.0)
                </a>
              </li>
              <li>
                <a
                  href="https://www.youtube.com/@karon-sh"
                  target="_blank"
                  rel="noreferrer"
                  className="transition hover:text-white"
                >
                  YouTube (@karon-sh)
                </a>
              </li>
              <li>
                <a
                  href="https://www.linkedin.com/company/karon-sh/"
                  target="_blank"
                  rel="noreferrer"
                  className="transition hover:text-white"
                >
                  LinkedIn
                </a>
              </li>
              <li>
                <a
                  href="https://x.com/get_karon_sh"
                  target="_blank"
                  rel="noreferrer"
                  className="transition hover:text-white"
                >
                  X (@get_karon_sh)
                </a>
              </li>
            </ul>
          </div>
        </div>

        <div className="mt-12 flex flex-wrap items-center justify-between gap-4 border-t border-white/[0.08] pt-6 text-xs text-zinc-500">
          <span>© 2026 Karon · Apache-2.0 License</span>
          <span className="font-mono text-[11px] text-zinc-600">
            CycloneDX 1.5 · OpenVEX · OSV.dev · Anchore Grype
          </span>
        </div>
      </div>
    </footer>
  );
}
