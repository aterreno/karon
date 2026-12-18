import { Suspense, lazy, useCallback, useEffect, useState } from 'react';
import {
  Activity,
  ArrowLeft,
  Award,
  BookOpen,
  Boxes,
  Clock,
  Cpu,
  Download,
  FileCheck2,
  FileText,
  GitCommitHorizontal,
  Home,
  Layers,
  Lock,
  LogOut,
  Network,
  Plug,
  PlusCircle,
  RefreshCw,
  Scale,
  Search,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  UserCheck,
} from 'lucide-react';
import { api, getDemoRoleHeader, setDemoRoleHeader } from './api';
import type {
  AppSummary,
  AuthStatus,
  ChangeEvent,
  HostSummary,
  OverviewResponse,
  ProcessView,
  RuntimeMatrixRow,
  SyncStatus,
  VulnerabilitySummary,
} from './types';
import { OverviewPage } from './components/OverviewPage';
import { CommandPalette } from './components/CommandPalette';
import { OnboardModal } from './components/OnboardModal';
import { ErrorBoundary } from './components/ErrorBoundary';

// Route-level & tab-level code splitting keeps initial JS chunk lean (<250 KB gzipped)
const LandingPage = lazy(() => import('./components/LandingPage').then((m) => ({ default: m.LandingPage })));
const PlatformPage = lazy(() => import('./components/PlatformPage').then((m) => ({ default: m.PlatformPage })));
const InsightsPage = lazy(() => import('./components/InsightsPage').then((m) => ({ default: m.InsightsPage })));
const DocsPage = lazy(() => import('./components/DocsPage').then((m) => ({ default: m.DocsPage })));
const AppsPage = lazy(() => import('./components/AppsPage').then((m) => ({ default: m.AppsPage })));
const AppDetailPage = lazy(() => import('./components/AppDetailPage').then((m) => ({ default: m.AppDetailPage })));
const RuntimesPage = lazy(() => import('./components/RuntimesPage').then((m) => ({ default: m.RuntimesPage })));
const LegacyRadarPage = lazy(() => import('./components/LegacyRadarPage').then((m) => ({ default: m.LegacyRadarPage })));
const LandscapeMapPage = lazy(() => import('./components/LandscapeMapPage').then((m) => ({ default: m.LandscapeMapPage })));
const VulnerabilitiesPage = lazy(() => import('./components/VulnerabilitiesPage').then((m) => ({ default: m.VulnerabilitiesPage })));
const ComponentsPage = lazy(() => import('./components/ComponentsPage').then((m) => ({ default: m.ComponentsPage })));
const HostsPage = lazy(() => import('./components/HostsPage').then((m) => ({ default: m.HostsPage })));
const ChangesPage = lazy(() => import('./components/ChangesPage').then((m) => ({ default: m.ChangesPage })));
const CompliancePage = lazy(() => import('./components/CompliancePage').then((m) => ({ default: m.CompliancePage })));
const ScorecardsPage = lazy(() => import('./components/ScorecardsPage').then((m) => ({ default: m.ScorecardsPage })));
const PoliciesPage = lazy(() => import('./components/PoliciesPage').then((m) => ({ default: m.PoliciesPage })));
const LicensesPage = lazy(() => import('./components/LicensesPage').then((m) => ({ default: m.LicensesPage })));
const PosturePage = lazy(() => import('./components/PosturePage').then((m) => ({ default: m.PosturePage })));
const IntegrationsPage = lazy(() => import('./components/IntegrationsPage').then((m) => ({ default: m.IntegrationsPage })));
import {
  buildExternalDemoUrl,
  HOME_URL,
  IS_STATIC_SITE,
  isDemoHost,
  parseRoute,
  stripBase,
  withBase,
  type AppView,
} from './routes';

type Tab =
  | 'overview'
  | 'scorecards'
  | 'policies'
  | 'posture'
  | 'licenses'
  | 'integrations'
  | 'map'
  | 'legacy'
  | 'changes'
  | 'compliance'
  | 'apps'
  | 'runtimes'
  | 'vulnerabilities'
  | 'components'
  | 'hosts';

const VALID_TABS = new Set<string>([
  'overview',
  'scorecards',
  'policies',
  'posture',
  'licenses',
  'integrations',
  'map',
  'legacy',
  'changes',
  'compliance',
  'apps',
  'runtimes',
  'vulnerabilities',
  'components',
  'hosts',
]);

function readInitialAppId(): string | null {
  try {
    const a = new URLSearchParams(window.location.search).get('app');
    return a && a.trim() ? a.trim() : null;
  } catch {
    return null;
  }
}

function readInitialTab(): Tab {
  try {
    const params = new URLSearchParams(window.location.search);
    const t = params.get('tab');
    if (t && VALID_TABS.has(t)) return t as Tab;
    if (params.get('app')?.trim()) return 'apps';
  } catch {
    // ignore
  }
  return 'overview';
}

export default function App() {
  const [view, setView] = useState<AppView>(() => parseRoute(window.location.pathname));
  const [tab, setTab] = useState<Tab>(() => readInitialTab());
  const [selectedAppId, setSelectedAppId] = useState<string | null>(() => readInitialAppId());
  const [onboardOpen, setOnboardOpen] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);
  const [demoRole, setDemoRole] = useState<string>(() => getDemoRoleHeader());

  const [authStatus, setAuthStatus] = useState<AuthStatus | null>(null);
  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [apps, setApps] = useState<AppSummary[]>([]);
  const [runtimes, setRuntimes] = useState<RuntimeMatrixRow[]>([]);
  const [legacyItems, setLegacyItems] = useState<ProcessView[]>([]);
  const [changes, setChanges] = useState<ChangeEvent[]>([]);
  const [hosts, setHosts] = useState<HostSummary[]>([]);
  const [vulns, setVulns] = useState<VulnerabilitySummary[]>([]);
  const [syncStatus, setSyncStatus] = useState<SyncStatus | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [syncMsg, setSyncMsg] = useState('');
  const [error, setError] = useState('');
  const [refreshTick, setRefreshTick] = useState(0);

  const loadAll = useCallback(async (bumpChildren = false) => {
    if (IS_STATIC_SITE) {
      return;
    }
    try {
      const auth = await api
        .getAuthMe()
        .catch((): AuthStatus => ({ sso_enabled: false, demo_mode: false, authenticated: true }));
      setAuthStatus(auth);

      if (auth.sso_enabled && !auth.authenticated) {
        setOverview(null);
        setApps([]);
        setRuntimes([]);
        setLegacyItems([]);
        setHosts([]);
        setVulns([]);
        setChanges([]);
        setError('');
        return;
      }

      const [ov, ap, rt, lg, hs, vu, st, ch] = await Promise.all([
        api.getOverview(),
        api.listApps(),
        api.listRuntimes(),
        api.listLegacyRadar(),
        api.listHosts(),
        api.listVulnerabilities(),
        api.getSyncStatus(),
        api.listChanges().catch((): ChangeEvent[] => []),
      ]);
      setOverview(ov);
      setApps(ap || []);
      setRuntimes(rt || []);
      setLegacyItems(lg || []);
      setHosts(hs || []);
      setVulns(vu || []);
      setSyncStatus(st);
      setChanges(ch || []);
      setError('');
      if (bumpChildren) {
        setRefreshTick((n) => n + 1);
      }
    } catch (e) {
      setError(String(e));
    }
  }, []);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const pushConsoleUrl = useCallback((nextTab: Tab, nextAppId: string | null) => {
    const currentRel = stripBase(window.location.pathname);
    const basePath =
      isDemoHost() && (currentRel === '/' || currentRel === '')
        ? withBase('/')
        : currentRel === '/app' || currentRel.startsWith('/app/')
          ? window.location.pathname
          : withBase('/app');
    const params = new URLSearchParams();
    if (nextTab !== 'overview' || nextAppId) {
      params.set('tab', nextTab);
    }
    if (nextAppId) {
      params.set('app', nextAppId);
    }
    const qs = params.toString();
    const targetUrl = qs ? `${basePath}?${qs}` : basePath;
    const currentUrl = `${window.location.pathname}${window.location.search}`;
    if (currentUrl !== targetUrl) {
      window.history.pushState({}, '', targetUrl);
    }
  }, []);

  const navigateTab = useCallback(
    (nextTab: Tab) => {
      setTab(nextTab);
      setSelectedAppId(null);
      pushConsoleUrl(nextTab, null);
    },
    [pushConsoleUrl]
  );

  useEffect(() => {
    const onPopState = () => {
      setView(parseRoute(window.location.pathname));
      setTab(readInitialTab());
      setSelectedAppId(readInitialAppId());
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  useEffect(() => {
    if (view.kind !== 'app') return;
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setSearchOpen((prev) => !prev);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [view.kind]);

  useEffect(() => {
    if (IS_STATIC_SITE && view.kind === 'app') {
      window.location.assign(buildExternalDemoUrl(tab));
    }
  }, [view.kind, tab]);

  const launchDemo = (initialTab?: string) => {
    if (IS_STATIC_SITE) {
      window.location.assign(buildExternalDemoUrl(initialTab));
      return;
    }
    const nextTab: Tab = initialTab && VALID_TABS.has(initialTab) ? (initialTab as Tab) : tab;
    if (initialTab && VALID_TABS.has(initialTab)) {
      setTab(nextTab);
      setSelectedAppId(null);
    }
    setView({ kind: 'app' });
    const appPath = withBase('/app');
    const qs = nextTab !== 'overview' ? `?tab=${encodeURIComponent(nextTab)}` : '';
    const targetUrl = `${appPath}${qs}`;
    if (`${window.location.pathname}${window.location.search}` !== targetUrl) {
      window.history.pushState({}, '', targetUrl);
    }
    window.scrollTo({ top: 0, behavior: 'instant' as ScrollBehavior });
  };

  const openPlatform = () => {
    setView({ kind: 'platform' });
    const p = withBase('/platform');
    if (`${window.location.pathname}${window.location.search}` !== p) {
      window.history.pushState({}, '', p);
    }
    window.scrollTo({ top: 0, behavior: 'instant' as ScrollBehavior });
  };

  const openInsights = (slug?: string) => {
    const cleanSlug = slug?.trim() || undefined;
    setView({ kind: 'insights', slug: cleanSlug });
    const p = cleanSlug ? withBase(`/insights/${cleanSlug}`) : withBase('/insights');
    if (`${window.location.pathname}${window.location.search}` !== p) {
      window.history.pushState({}, '', p);
    }
    window.scrollTo({ top: 0, behavior: 'instant' as ScrollBehavior });
  };

  const openDocs = (slug = 'getting-started') => {
    const cleanSlug = slug.trim() || 'getting-started';
    setView({ kind: 'docs', slug: cleanSlug });
    const docsPath = withBase(`/docs/${cleanSlug}`);
    if (`${window.location.pathname}${window.location.search}` !== docsPath) {
      window.history.pushState({}, '', docsPath);
    }
    window.scrollTo({ top: 0, behavior: 'instant' as ScrollBehavior });
  };

  const goHome = () => {
    if (isDemoHost()) {
      window.location.assign(`${HOME_URL}/`);
      return;
    }
    setView({ kind: 'home' });
    const homePath = withBase('/');
    if (`${window.location.pathname}${window.location.search}` !== homePath) {
      window.history.pushState({}, '', homePath);
    }
    window.scrollTo({ top: 0, behavior: 'instant' as ScrollBehavior });
  };

  const appVersion = (
    overview?.server_version ||
    (typeof __KARON_VERSION__ !== 'undefined' ? __KARON_VERSION__ : '2.0.0')
  ).replace(/^v/, '');

  const pageFallback = (
    <div className="flex min-h-[240px] items-center justify-center gap-2 text-xs text-slate-400">
      <RefreshCw className="h-4 w-4 animate-spin text-indigo-400" />
      <span>Loading view...</span>
    </div>
  );

  if (view.kind === 'home') {
    return (
      <Suspense fallback={pageFallback}>
        <LandingPage
          overview={overview}
          onLaunchDemo={launchDemo}
          onOpenPlatform={openPlatform}
          onOpenInsights={openInsights}
          onOpenDocs={openDocs}
          onGoHome={goHome}
        />
      </Suspense>
    );
  }

  if (view.kind === 'platform') {
    return (
      <Suspense fallback={pageFallback}>
        <PlatformPage
          version={appVersion}
          onGoHome={goHome}
          onOpenPlatform={openPlatform}
          onOpenInsights={openInsights}
          onOpenDocs={openDocs}
          onLaunchDemo={launchDemo}
        />
      </Suspense>
    );
  }

  if (view.kind === 'insights') {
    return (
      <Suspense fallback={pageFallback}>
        <InsightsPage
          slug={view.slug}
          onGoHome={goHome}
          onOpenPlatform={openPlatform}
          onOpenInsights={openInsights}
          onOpenDocs={openDocs}
          onLaunchDemo={launchDemo}
        />
      </Suspense>
    );
  }

  if (view.kind === 'docs') {
    return (
      <Suspense fallback={pageFallback}>
        <DocsPage
          slug={view.slug}
          version={appVersion}
          onSelectGuide={openDocs}
          onGoHome={goHome}
          onOpenPlatform={openPlatform}
          onOpenInsights={openInsights}
          onLaunchDemo={launchDemo}
        />
      </Suspense>
    );
  }

  if (authStatus?.sso_enabled && !authStatus.authenticated) {
    const providerLabels: Record<string, string> = {
      google: 'Google Workspace',
      entra: 'Microsoft Entra ID',
      okta: 'Okta',
      keycloak: 'Keycloak',
      auth0: 'Auth0',
    };
    const providerButtonLabels: Record<string, string> = {
      google: 'Google',
      entra: 'Microsoft Entra ID',
      okta: 'Okta',
      keycloak: 'Keycloak',
      auth0: 'Auth0',
    };
    const providerKey = authStatus.provider || 'google';
    const providerName = providerLabels[providerKey] || 'Enterprise OIDC';
    const buttonName = providerButtonLabels[providerKey] || providerName;
    return (
      <div className="flex min-h-screen flex-col items-center justify-center bg-slate-950 px-6 text-slate-100">
        <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-slate-900/80 p-8 shadow-2xl">
          <div className="flex items-center gap-3">
            <img
              src={withBase('/karon-icon-512.png')}
              alt="karon.sh logo"
              className="h-10 w-10 rounded-xl shadow-lg shadow-sky-500/20 ring-1 ring-indigo-400/35"
            />
            <div>
              <h1 className="text-lg font-bold tracking-tight text-white">Karon Console</h1>
              <p className="text-xs text-slate-400">Enterprise Runtime &amp; CVE Landscape</p>
            </div>
          </div>

          <div className="mt-6 rounded-xl border border-indigo-500/30 bg-indigo-950/20 p-4 text-xs text-slate-300">
            <div className="flex items-center gap-2 font-semibold text-indigo-200">
              <Lock className="h-3.5 w-3.5 text-indigo-400" /> {providerName} SSO Required
            </div>
            <p className="mt-1.5 leading-relaxed text-slate-400">
              Sign in with your authorized {providerName} identity to inspect production runtimes, SBOMs, drift history,
              and compliance audit packs.
            </p>
          </div>

          <a
            href={authStatus.login_url || '/auth/oidc/login'}
            className="mt-6 flex w-full items-center justify-center gap-2 rounded-xl bg-indigo-600 px-4 py-3 text-sm font-semibold text-white transition hover:bg-indigo-500"
          >
            Sign in with {buttonName}
          </a>

          <button
            onClick={goHome}
            className="mt-3 flex w-full items-center justify-center gap-1.5 rounded-xl border border-slate-800 bg-slate-950 px-4 py-2.5 text-xs font-medium text-slate-400 transition hover:bg-slate-800 hover:text-slate-200"
          >
            <Home className="h-3.5 w-3.5" /> Back to Landing Page
          </button>
        </div>
      </div>
    );
  }

  const handleLogout = async () => {
    await api.logout().catch(() => {});
    setOverview(null);
    setApps([]);
    setRuntimes([]);
    setLegacyItems([]);
    setChanges([]);
    setHosts([]);
    setVulns([]);
    setSelectedAppId(null);
    setSyncMsg('');
    await loadAll(true);
  };

  const handleSyncCVEs = async () => {
    setSyncing(true);
    setSyncMsg('');
    try {
      const res = await api.triggerCVESync();
      setSyncMsg(
        res.warning
          ? `Sync finished with note: ${res.warning}`
          : `Synced OSV.dev CVEs (${res.matched} matches)`
      );
      await loadAll(true);
    } catch (e) {
      setSyncMsg(`Sync error: ${String(e)}`);
    } finally {
      setSyncing(false);
    }
  };

  const openApp = (id: string) => {
    setSelectedAppId(id);
    setTab('apps');
    pushConsoleUrl('apps', id);
  };

  const closeApp = () => {
    setSelectedAppId(null);
    pushConsoleUrl('apps', null);
  };

  const handleRoleChange = (nextRole: string) => {
    setDemoRole(nextRole);
    setDemoRoleHeader(nextRole);
    if (selectedAppId) {
      setSelectedAppId(null);
      pushConsoleUrl(tab, null);
    }
    setSyncMsg('');
    loadAll();
  };

  const effectiveRole = authStatus?.sso_enabled
    ? authStatus.role || 'anonymous'
    : demoRole === 'security_auditor'
      ? 'security_auditor'
      : demoRole.startsWith('team:')
        ? 'team_member'
        : authStatus?.role || 'admin';
  const canAdmin = authStatus?.sso_enabled
    ? (authStatus.can_admin ?? effectiveRole === 'admin')
    : effectiveRole === 'admin';
  const canWriteVEX = authStatus?.sso_enabled
    ? (authStatus.can_write_vex ?? effectiveRole !== 'security_auditor')
    : effectiveRole !== 'security_auditor';
  const allowedTeams = authStatus?.sso_enabled
    ? authStatus.allowed_teams || []
    : demoRole.startsWith('team:')
      ? [demoRole.slice(5)]
      : [];
  const previewTeams = (() => {
    if (authStatus?.available_teams && authStatus.available_teams.length > 0) {
      return authStatus.available_teams;
    }
    const fromApps = Array.from(new Set(apps.map((a) => a.team).filter((t) => t && t !== 'unassigned'))).sort();
    if (fromApps.length > 0) return fromApps;
    return ['fulfilment-eng', 'supply-chain', 'digital-experience', 'store-systems'];
  })();
  const roleRenderKey = authStatus?.sso_enabled
    ? `${authStatus.role || 'anon'}::${(authStatus.allowed_teams || []).join(',')}`
    : demoRole || 'admin';
  const contentKey = `${roleRenderKey}::${refreshTick}`;

  const navItems: { id: Tab; label: string; icon: typeof Activity; badge?: number }[] = [
    { id: 'overview', label: 'Landscape Overview', icon: Activity },
    { id: 'scorecards', label: 'Scorecards & Trends', icon: Award },
    { id: 'policies', label: 'Runtime Policies', icon: ShieldCheck },
    { id: 'posture', label: 'Runtime Hardening', icon: Shield, badge: overview?.posture_findings },
    { id: 'licenses', label: 'License Risk', icon: Scale, badge: overview?.high_risk_licenses },
    { id: 'map', label: 'Org Topology Map', icon: Network },
    { id: 'legacy', label: 'Legacy & EOL Radar', icon: Clock, badge: legacyItems.length },
    { id: 'changes', label: 'Change Timeline', icon: GitCommitHorizontal, badge: changes.length },
    { id: 'compliance', label: 'Compliance & Audit', icon: FileCheck2 },
    { id: 'integrations', label: 'Slack & ServiceNow', icon: Plug },
    { id: 'apps', label: 'Applications', icon: Boxes, badge: overview ? overview.total_apps : apps.length },
    { id: 'runtimes', label: 'Runtimes & Folders', icon: Cpu, badge: overview?.total_processes },
    { id: 'vulnerabilities', label: 'Vulnerabilities (CVEs)', icon: ShieldAlert, badge: overview ? overview.unique_cves : vulns.length },
    { id: 'components', label: 'Libraries (SBOM)', icon: Layers },
    { id: 'hosts', label: 'Hosts & OS', icon: Server, badge: overview ? overview.total_hosts : hosts.length },
  ];

  return (
    <div className="flex min-h-screen bg-slate-950 text-slate-100">
      {/* Sidebar */}
      <aside className="hidden w-64 shrink-0 flex-col border-r border-slate-800/80 bg-slate-950/90 md:flex">
        <button
          onClick={goHome}
          title="Back to Karon Landing Page"
          className="flex items-center gap-2.5 border-b border-slate-800/80 px-5 py-4 text-left transition hover:bg-slate-900/60"
        >
          <img
            src={withBase('/karon-icon-512.png')}
            alt="karon.sh logo"
            className="h-8 w-8 rounded-lg shadow-lg shadow-sky-500/15 ring-1 ring-indigo-400/35"
          />
          <div className="flex-1">
            <div className="text-sm font-bold tracking-tight text-white">karon.sh</div>
            <div className="text-[10px] font-medium uppercase tracking-widest text-slate-400">
              Runtime &amp; CVE Atlas
            </div>
          </div>
          <Home className="h-3.5 w-3.5 text-slate-500" />
        </button>

        <nav className="flex-1 space-y-1 p-3">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => navigateTab(item.id)}
                className={`flex w-full items-center justify-between rounded-lg px-3 py-2.5 text-left text-xs font-medium transition ${
                  active
                    ? 'bg-indigo-600/20 text-indigo-200 ring-1 ring-inset ring-indigo-500/40'
                    : 'text-slate-400 hover:bg-slate-900 hover:text-slate-200'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <Icon className={`h-4 w-4 ${active ? 'text-indigo-400' : 'text-slate-500'}`} />
                  {item.label}
                </span>
                {item.badge !== undefined && (
                  <span className="rounded-md bg-slate-900 px-1.5 py-0.5 font-mono text-[11px] text-slate-400">
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="border-t border-slate-800/80 p-4 text-[11px] text-slate-500">
          {authStatus?.user && (
            <div className="mb-3 flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-900/70 px-2.5 py-2">
              <div className="min-w-0">
                <div className="truncate font-semibold text-slate-200">{authStatus.user.name || 'Signed in'}</div>
                <div className="truncate font-mono text-[10px] text-slate-400">{authStatus.user.email}</div>
              </div>
              <button
                onClick={handleLogout}
                title="Sign out"
                className="rounded p-1 text-slate-400 transition hover:bg-slate-800 hover:text-white"
              >
                <LogOut className="h-3.5 w-3.5" />
              </button>
            </div>
          )}
          {!authStatus?.user && !authStatus?.sso_enabled && (
            <div className="mb-2.5 space-y-2">
              {authStatus?.demo_mode && (
                <div className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-1 text-center font-mono text-[10px] font-semibold text-emerald-300">
                  DEMO MODE · NO LOGIN REQUIRED
                </div>
              )}
              <div>
                <label
                  htmlFor="rbac-demo-select"
                  className="mb-1 flex items-center gap-1 text-[10px] font-semibold uppercase tracking-wider text-slate-400"
                >
                  <UserCheck className="h-3 w-3 text-indigo-400" /> RBAC Role Preview
                </label>
                <select
                  id="rbac-demo-select"
                  aria-label="RBAC Role Preview"
                  value={demoRole}
                  onChange={(e) => handleRoleChange(e.target.value)}
                  className="w-full rounded-md border border-slate-800 bg-slate-900 px-2 py-1 text-[11px] text-slate-200 focus:border-indigo-500 focus:outline-none"
                >
                  <option value="">Admin (Full Estate)</option>
                  <option value="security_auditor">Security Auditor (Read-Only)</option>
                  {previewTeams.map((teamName) => (
                    <option key={teamName} value={`team:${teamName}`}>
                      Team: {teamName}
                    </option>
                  ))}
                </select>
              </div>
            </div>
          )}
          <div className="flex items-center justify-between">
            <span>CVE Engine</span>
            <span className="font-mono text-emerald-400">
              {syncStatus?.grype_available ? 'Grype + OSV + KEV + EPSS' : 'OSV + KEV + EPSS'}
            </span>
          </div>
          <div className="mt-1 flex items-center justify-between">
            <span>SBOM Format</span>
            <span className="font-mono text-slate-300">CycloneDX 1.5</span>
          </div>
          <div className="mt-1 flex items-center justify-between">
            <span>Version</span>
            <span className="font-mono text-slate-300">
              v{appVersion}
            </span>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex flex-1 flex-col min-w-0">
        <header className="sticky top-0 z-10 flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 bg-slate-950/90 px-6 py-3.5 backdrop-blur">
          <div className="flex items-center gap-3">
            {isDemoHost() && (
              <a
                href={`${HOME_URL}/`}
                title="Back to karon.sh"
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700/80 bg-slate-900/90 px-2.5 py-1.5 text-xs font-medium text-slate-200 transition hover:border-indigo-500/50 hover:bg-slate-800 hover:text-white"
              >
                <ArrowLeft className="h-3.5 w-3.5 text-indigo-400" />
                <span>karon.sh</span>
              </a>
            )}
            <div>
              <h1 className="text-base font-semibold text-white">
                {selectedAppId
                  ? 'Application Deep Dive'
                  : navItems.find((n) => n.id === tab)?.label}
              </h1>
              {syncMsg && <p className="mt-0.5 text-xs text-indigo-300">{syncMsg}</p>}
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              onClick={() => setSearchOpen(true)}
              className="inline-flex items-center gap-2 rounded-lg border border-indigo-500/40 bg-indigo-950/35 px-3 py-1.5 text-xs font-medium text-indigo-200 transition hover:bg-indigo-950/60"
            >
              <Search className="h-3.5 w-3.5 text-indigo-400" />
              <span>Zero-Day Search</span>
              <kbd className="rounded border border-indigo-500/35 bg-slate-950/70 px-1.5 py-0.5 font-mono text-[10px] text-indigo-300">
                ⌘K
              </kbd>
            </button>
            <button
              onClick={() => openDocs('getting-started')}
              className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/35 bg-cyan-950/25 px-3 py-1.5 text-xs font-medium text-cyan-200 transition hover:bg-cyan-950/50"
            >
              <BookOpen className="h-3.5 w-3.5 text-cyan-400" /> Docs
            </button>
            <a
              href={api.getBriefingHtmlUrl(false)}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-slate-800"
            >
              <FileText className="h-3.5 w-3.5 text-indigo-400" /> Boardroom Brief
            </a>
            <button
              onClick={() => setOnboardOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-600/15 px-3 py-1.5 text-xs font-semibold text-emerald-200 transition hover:bg-emerald-600/25"
            >
              <PlusCircle className="h-3.5 w-3.5 text-emerald-400" /> Connect Host
            </button>
            <a
              href={api.getExportCSVUrl()}
              download="karon-inventory.csv"
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:bg-slate-800"
            >
              <Download className="h-3.5 w-3.5" /> Export CSV
            </a>
            <button
              onClick={() => loadAll(true)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:bg-slate-800"
            >
              <RefreshCw className="h-3.5 w-3.5" /> Refresh
            </button>
            <button
              onClick={handleSyncCVEs}
              disabled={syncing || !canAdmin}
              title={!canAdmin ? 'Admin RBAC role required to trigger global CVE sync' : undefined}
              className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-indigo-500 disabled:cursor-not-allowed disabled:opacity-45"
            >
              <ShieldAlert className={`h-3.5 w-3.5 ${syncing ? 'animate-pulse' : ''}`} />
              {syncing ? 'Syncing OSV.dev...' : !canAdmin ? 'Sync CVEs (Admin)' : 'Sync CVEs'}
            </button>
          </div>
        </header>

        {effectiveRole !== 'admin' && (
          <div
            data-testid="rbac-scope-banner"
            className="flex flex-wrap items-center justify-between gap-2 border-b border-indigo-500/35 bg-indigo-950/45 px-6 py-2 text-xs text-indigo-100"
          >
            <div className="flex flex-wrap items-center gap-2">
              <UserCheck className="h-3.5 w-3.5 text-indigo-300" />
              <span className="font-semibold uppercase tracking-wide text-indigo-200">
                RBAC Scope Active: {effectiveRole === 'security_auditor' ? 'Security Auditor (Read-Only)' : `Team Member (${allowedTeams.join(', ')})`}
              </span>
              <span className="text-indigo-200/80">
                {effectiveRole === 'security_auditor'
                  ? '· Full-estate visibility · VEX triage, CVE sync & 3rd-party push actions locked (HTTP 403).'
                  : `· Strictly scoped to ${allowedTeams.join(', ')} across all tabs & exports · VEX write enabled for own apps · Audit log & global syncs locked.`}
              </span>
            </div>
            {(authStatus?.is_demo_override || demoRole !== '') && (
              <button
                onClick={() => handleRoleChange('')}
                className="rounded-md border border-indigo-400/40 bg-indigo-500/20 px-2.5 py-1 text-[11px] font-semibold text-indigo-100 transition hover:bg-indigo-500/35"
              >
                Reset to Admin
              </button>
            )}
          </div>
        )}

        {/* Mobile Nav & RBAC/Account Controls */}
        <div className="border-b border-slate-800 md:hidden">
          <div className="flex items-center justify-between gap-2 border-b border-slate-800/70 px-4 py-2">
            {authStatus?.user ? (
              <div className="flex w-full items-center justify-between gap-2 text-xs">
                <span className="truncate font-mono text-slate-300">{authStatus.user.email}</span>
                <button
                  onClick={handleLogout}
                  className="inline-flex shrink-0 items-center gap-1 rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-slate-200 hover:bg-slate-800"
                >
                  <LogOut className="h-3 w-3" /> Sign out
                </button>
              </div>
            ) : !authStatus?.sso_enabled ? (
              <div className="flex w-full items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                  <UserCheck className="h-3 w-3 text-indigo-400" /> RBAC
                </span>
                <select
                  aria-label="Mobile RBAC Role Preview"
                  value={demoRole}
                  onChange={(e) => handleRoleChange(e.target.value)}
                  className="flex-1 rounded-md border border-slate-800 bg-slate-900 px-2 py-1 text-[11px] text-slate-200 focus:border-indigo-500 focus:outline-none"
                >
                  <option value="">Admin (Full Estate)</option>
                  <option value="security_auditor">Security Auditor (Read-Only)</option>
                  {previewTeams.map((teamName) => (
                    <option key={teamName} value={`team:${teamName}`}>
                      Team: {teamName}
                    </option>
                  ))}
                </select>
              </div>
            ) : null}
          </div>
          <div className="flex gap-1.5 overflow-x-auto px-4 py-2">
            {navItems.map((item) => (
              <button
                key={item.id}
                onClick={() => navigateTab(item.id)}
                className={`shrink-0 rounded-md px-2.5 py-1.5 text-xs font-medium ${
                  tab === item.id ? 'bg-indigo-600 text-white' : 'bg-slate-900 text-slate-400'
                }`}
              >
                {item.label}
              </button>
            ))}
          </div>
        </div>

        <main className="flex-1 p-6">
          <ErrorBoundary onReset={() => navigateTab('overview')}>
            {error && (
              <div className="mb-4 rounded-xl border border-rose-500/40 bg-rose-950/30 px-4 py-3 text-xs text-rose-200">
                Could not reach karon-server API: {error}
              </div>
            )}

            {tab === 'overview' && !overview && !error && (
              <div className="flex flex-col items-center justify-center gap-3 py-20 text-sm text-slate-400">
                <RefreshCw className="h-5 w-5 animate-spin text-indigo-400" />
                <span>Loading Karon landscape inventory...</span>
              </div>
            )}

            {tab === 'overview' && overview && (
              <OverviewPage
                data={overview}
                onSelectApp={openApp}
                onNavigate={(t) => {
                  if (VALID_TABS.has(t)) navigateTab(t as Tab);
                }}
              />
            )}

            <Suspense fallback={pageFallback}>
              {tab === 'scorecards' && <ScorecardsPage key={`scorecards-${contentKey}`} />}

              {tab === 'policies' && <PoliciesPage key={`policies-${contentKey}`} onSelectApp={openApp} />}

              {tab === 'posture' && <PosturePage key={`posture-${contentKey}`} onSelectApp={openApp} />}

              {tab === 'licenses' && <LicensesPage key={`licenses-${contentKey}`} onSelectApp={openApp} />}

              {tab === 'integrations' && (
                <IntegrationsPage key={`integrations-${contentKey}`} canAdmin={canAdmin} role={effectiveRole} />
              )}

              {tab === 'map' && (
                <LandscapeMapPage key={`map-${contentKey}`} apps={apps} onSelectApp={openApp} />
              )}

              {tab === 'legacy' && (
                <LegacyRadarPage key={`legacy-${roleRenderKey}`} items={legacyItems} onSelectApp={openApp} />
              )}

              {tab === 'changes' && (
                <ChangesPage key={`changes-${roleRenderKey}`} events={changes} onSelectApp={openApp} />
              )}

              {tab === 'compliance' && <CompliancePage key={`compliance-${contentKey}`} />}

              {tab === 'apps' &&
                (selectedAppId ? (
                  <AppDetailPage
                    key={`appdetail-${selectedAppId}-${contentKey}`}
                    appId={selectedAppId}
                    onBack={closeApp}
                  />
                ) : (
                  <AppsPage key={`apps-${roleRenderKey}`} apps={apps} onSelectApp={openApp} />
                ))}

              {tab === 'runtimes' && (
                <RuntimesPage key={`runtimes-${roleRenderKey}`} rows={runtimes} onSelectApp={openApp} />
              )}

              {tab === 'vulnerabilities' && (
                <VulnerabilitiesPage
                  key={`vulns-${contentKey}`}
                  vulns={vulns}
                  onSelectApp={openApp}
                  canWriteVEX={canWriteVEX}
                  onVEXUpdated={() => loadAll(true)}
                />
              )}

              {tab === 'components' && <ComponentsPage key={`components-${contentKey}`} onSelectApp={openApp} />}

              {tab === 'hosts' && <HostsPage key={`hosts-${contentKey}`} hosts={hosts} />}
            </Suspense>
          </ErrorBoundary>
        </main>
      </div>

      <OnboardModal open={onboardOpen} onClose={() => setOnboardOpen(false)} />
      <CommandPalette
        key={`cmd-${roleRenderKey}`}
        open={searchOpen}
        onClose={() => setSearchOpen(false)}
        onSelectApp={openApp}
        onNavigate={(t) => {
          if (VALID_TABS.has(t)) {
            navigateTab(t as Tab);
          }
        }}
      />
    </div>
  );
}
