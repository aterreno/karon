export type AppView =
  | { kind: 'home' }
  | { kind: 'platform' }
  | { kind: 'insights'; slug?: string }
  | { kind: 'docs'; slug: string }
  | { kind: 'app' };

export const BASE_PATH = (() => {
  const raw = (import.meta.env?.BASE_URL || '/').trim();
  if (!raw || raw === '/') return '/';
  const withLead = raw.startsWith('/') ? raw : `/${raw}`;
  return withLead.endsWith('/') ? withLead : `${withLead}/`;
})();

export const DEMO_URL =
  typeof __KARON_DEMO_URL__ !== 'undefined' && __KARON_DEMO_URL__ ? __KARON_DEMO_URL__ : '';

export const IS_STATIC_SITE = DEMO_URL.length > 0;

export function stripBase(pathname: string): string {
  if (BASE_PATH !== '/') {
    const prefix = BASE_PATH.slice(0, -1); // e.g. "/karon"
    if (pathname === prefix || pathname === BASE_PATH) return '/';
    if (pathname.startsWith(BASE_PATH)) {
      return '/' + pathname.slice(BASE_PATH.length);
    }
  }
  return pathname || '/';
}

export function withBase(relPath: string): string {
  const clean = relPath.startsWith('/') ? relPath.slice(1) : relPath;
  if (BASE_PATH === '/') return '/' + clean;
  return clean ? `${BASE_PATH}${clean}` : BASE_PATH;
}

export const HOME_URL = 'https://karon.sh';

export function isDemoHost(hostname?: string): boolean {
  const h = (
    hostname !== undefined
      ? hostname
      : typeof window !== 'undefined'
        ? window.location.hostname || ''
        : ''
  ).toLowerCase();
  return h === 'demo.karon.sh' || h === 'karon-demo.onrender.com';
}

export function parseRoute(pathname: string, hostname?: string): AppView {
  const rel = stripBase(pathname);
  if (rel === '/app' || rel.startsWith('/app/')) {
    return { kind: 'app' };
  }
  if (rel === '/platform' || rel === '/platform/') {
    return { kind: 'platform' };
  }
  if (rel === '/insights' || rel === '/insights/') {
    return { kind: 'insights' };
  }
  if (rel.startsWith('/insights/')) {
    const slug = rel.slice('/insights/'.length).replace(/\/+$/, '');
    return slug ? { kind: 'insights', slug } : { kind: 'insights' };
  }
  if (rel === '/docs' || rel === '/docs/') {
    return { kind: 'docs', slug: 'getting-started' };
  }
  if (rel.startsWith('/docs/')) {
    const slug = rel.slice('/docs/'.length).replace(/\/+$/, '') || 'getting-started';
    return { kind: 'docs', slug };
  }
  if (isDemoHost(hostname)) {
    return { kind: 'app' };
  }
  return { kind: 'home' };
}

export function buildExternalDemoUrl(tab?: string): string {
  if (!DEMO_URL) return withBase('/app');
  if (tab && tab !== 'overview') {
    return `${DEMO_URL}/?tab=${encodeURIComponent(tab)}`;
  }
  return `${DEMO_URL}/`;
}
