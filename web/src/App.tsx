import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Boxes,
  Clock,
  Cpu,
  Download,
  Home,
  Layers,
  Network,
  Radar,
  RefreshCw,
  Server,
  ShieldAlert,
} from 'lucide-react';
import { api } from './api';
import type {
  AppSummary,
  HostSummary,
  OverviewResponse,
  ProcessView,
  RuntimeMatrixRow,
  SyncStatus,
  VulnerabilitySummary,
} from './types';
import { LandingPage } from './components/LandingPage';
import { OverviewPage } from './components/OverviewPage';
import { AppsPage } from './components/AppsPage';
import { AppDetailPage } from './components/AppDetailPage';
import { RuntimesPage } from './components/RuntimesPage';
import { LegacyRadarPage } from './components/LegacyRadarPage';
import { LandscapeMapPage } from './components/LandscapeMapPage';
import { VulnerabilitiesPage } from './components/VulnerabilitiesPage';
import { ComponentsPage } from './components/ComponentsPage';
import { HostsPage } from './components/HostsPage';
import { ErrorBoundary } from './components/ErrorBoundary';

type Tab = 'overview' | 'map' | 'legacy' | 'apps' | 'runtimes' | 'vulnerabilities' | 'components' | 'hosts';

function isAppRoute(pathname: string): boolean {
  return pathname === '/app' || pathname.startsWith('/app/');
}

export default function App() {
  const [inApp, setInApp] = useState<boolean>(() => isAppRoute(window.location.pathname));
  const [tab, setTab] = useState<Tab>('overview');
  const [selectedAppId, setSelectedAppId] = useState<string | null>(null);

  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [apps, setApps] = useState<AppSummary[]>([]);
  const [runtimes, setRuntimes] = useState<RuntimeMatrixRow[]>([]);
  const [legacyItems, setLegacyItems] = useState<ProcessView[]>([]);
  const [hosts, setHosts] = useState<HostSummary[]>([]);
  const [vulns, setVulns] = useState<VulnerabilitySummary[]>([]);
  const [syncStatus, setSyncStatus] = useState<SyncStatus | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [syncMsg, setSyncMsg] = useState('');
  const [error, setError] = useState('');

  const loadAll = useCallback(async () => {
    try {
      const [ov, ap, rt, lg, hs, vu, st] = await Promise.all([
        api.getOverview(),
        api.listApps(),
        api.listRuntimes(),
        api.listLegacyRadar(),
        api.listHosts(),
        api.listVulnerabilities(),
        api.getSyncStatus(),
      ]);
      setOverview(ov);
      setApps(ap || []);
      setRuntimes(rt || []);
      setLegacyItems(lg || []);
      setHosts(hs || []);
      setVulns(vu || []);
      setSyncStatus(st);
      setError('');
    } catch (e) {
      setError(String(e));
    }
  }, []);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  useEffect(() => {
    const onPopState = () => setInApp(isAppRoute(window.location.pathname));
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  const launchDemo = (initialTab?: string) => {
    if (initialTab) {
      setTab(initialTab as Tab);
      setSelectedAppId(null);
    }
    setInApp(true);
    if (!isAppRoute(window.location.pathname)) {
      window.history.pushState({}, '', '/app');
    }
    window.scrollTo({ top: 0, behavior: 'instant' as ScrollBehavior });
  };

  const goHome = () => {
    setInApp(false);
    if (window.location.pathname !== '/') {
      window.history.pushState({}, '', '/');
    }
    window.scrollTo({ top: 0, behavior: 'instant' as ScrollBehavior });
  };

  if (!inApp) {
    return <LandingPage overview={overview} onLaunchDemo={launchDemo} />;
  }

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
      await loadAll();
    } catch (e) {
      setSyncMsg(`Sync error: ${String(e)}`);
    } finally {
      setSyncing(false);
    }
  };

  const openApp = (id: string) => {
    setSelectedAppId(id);
    setTab('apps');
  };

  const navItems: { id: Tab; label: string; icon: typeof Activity; badge?: number }[] = [
    { id: 'overview', label: 'Landscape Overview', icon: Activity },
    { id: 'map', label: 'Org Topology Map', icon: Network },
    { id: 'legacy', label: 'Legacy & EOL Radar', icon: Clock, badge: legacyItems.length },
    { id: 'apps', label: 'Applications', icon: Boxes, badge: overview?.total_apps },
    { id: 'runtimes', label: 'Runtimes & Folders', icon: Cpu, badge: overview?.total_processes },
    { id: 'vulnerabilities', label: 'Vulnerabilities (CVEs)', icon: ShieldAlert, badge: overview?.unique_cves },
    { id: 'components', label: 'Libraries (SBOM)', icon: Layers },
    { id: 'hosts', label: 'Hosts & OS', icon: Server, badge: overview?.total_hosts },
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
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-indigo-600 text-white shadow-lg shadow-indigo-600/20">
            <Radar className="h-4.5 w-4.5" />
          </div>
          <div className="flex-1">
            <div className="text-sm font-bold tracking-tight text-white">KARON</div>
            <div className="text-[10px] font-medium uppercase tracking-widest text-slate-400">
              Runtime & CVE Atlas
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
                onClick={() => {
                  setTab(item.id);
                  setSelectedAppId(null);
                }}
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
          <div className="flex items-center justify-between">
            <span>CVE Engine</span>
            <span className="font-mono text-emerald-400">
              {syncStatus?.grype_available ? 'Grype + OSV + KEV' : 'OSV.dev + CISA KEV'}
            </span>
          </div>
          <div className="mt-1 flex items-center justify-between">
            <span>SBOM Format</span>
            <span className="font-mono text-slate-300">CycloneDX 1.5</span>
          </div>
          <div className="mt-1 flex items-center justify-between">
            <span>Version</span>
            <span className="font-mono text-slate-300">
              v{(overview?.server_version || (typeof __KARON_VERSION__ !== 'undefined' ? __KARON_VERSION__ : '0.4.0')).replace(/^v/, '')}
            </span>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex flex-1 flex-col min-w-0">
        <header className="sticky top-0 z-10 flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 bg-slate-950/90 px-6 py-3.5 backdrop-blur">
          <div>
            <h1 className="text-base font-semibold text-white">
              {selectedAppId
                ? 'Application Deep Dive'
                : navItems.find((n) => n.id === tab)?.label}
            </h1>
            {syncMsg && <p className="mt-0.5 text-xs text-indigo-300">{syncMsg}</p>}
          </div>

          <div className="flex items-center gap-2">
            <a
              href={api.getExportCSVUrl()}
              download="karon-inventory.csv"
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:bg-slate-800"
            >
              <Download className="h-3.5 w-3.5" /> Export CSV
            </a>
            <button
              onClick={loadAll}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:bg-slate-800"
            >
              <RefreshCw className="h-3.5 w-3.5" /> Refresh
            </button>
            <button
              onClick={handleSyncCVEs}
              disabled={syncing}
              className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3 py-1.5 text-xs font-semibold text-white transition hover:bg-indigo-500 disabled:opacity-50"
            >
              <ShieldAlert className={`h-3.5 w-3.5 ${syncing ? 'animate-pulse' : ''}`} />
              {syncing ? 'Syncing OSV.dev...' : 'Sync CVEs'}
            </button>
          </div>
        </header>

        {/* Mobile Nav */}
        <div className="flex gap-1.5 overflow-x-auto border-b border-slate-800 px-4 py-2 md:hidden">
          {navItems.map((item) => (
            <button
              key={item.id}
              onClick={() => {
                setTab(item.id);
                setSelectedAppId(null);
              }}
              className={`shrink-0 rounded-md px-2.5 py-1.5 text-xs font-medium ${
                tab === item.id ? 'bg-indigo-600 text-white' : 'bg-slate-900 text-slate-400'
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>

        <main className="flex-1 p-6">
          <ErrorBoundary
            onReset={() => {
              setSelectedAppId(null);
              setTab('overview');
            }}
          >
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
                  setTab(t as Tab);
                  setSelectedAppId(null);
                }}
              />
            )}

            {tab === 'map' && <LandscapeMapPage apps={apps} onSelectApp={openApp} />}

            {tab === 'legacy' && <LegacyRadarPage items={legacyItems} onSelectApp={openApp} />}

            {tab === 'apps' &&
              (selectedAppId ? (
                <AppDetailPage appId={selectedAppId} onBack={() => setSelectedAppId(null)} />
              ) : (
                <AppsPage apps={apps} onSelectApp={openApp} />
              ))}

            {tab === 'runtimes' && <RuntimesPage rows={runtimes} onSelectApp={openApp} />}

            {tab === 'vulnerabilities' && (
              <VulnerabilitiesPage vulns={vulns} onSelectApp={openApp} />
            )}

            {tab === 'components' && <ComponentsPage onSelectApp={openApp} />}

            {tab === 'hosts' && <HostsPage hosts={hosts} />}
          </ErrorBoundary>
        </main>
      </div>
    </div>
  );
}
