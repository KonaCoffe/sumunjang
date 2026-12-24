// 작은 history 라우터. 경로별 화면은 지연 로딩한다(첫 로딩을 줄이려고).
// 서버(mesh-console)는 /api/·/assets/ 밖의 모든 경로에 index.html을 돌려준다(SPA 폴백).
import type { Component } from 'svelte';
import type { IconName } from '@sumunjang/ui-shared';

export interface RouteDef {
  /** "/devices/:id" 형식 */
  path: string;
  /** 사이드바 항목(같은 nav를 공유하는 하위 경로는 같은 값) */
  nav: NavId;
  /** 묶음 메뉴(네트워크·설정) 안의 탭. 제목은 `nav.<sub>`. */
  sub?: SubId;
  // 화면마다 받는 props가 달라(params를 안 쓰는 화면도 있다) 넓게 둔다.
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  load: () => Promise<{ default: Component<any> }>;
}

export type NavId = 'dashboard' | 'users' | 'devices' | 'network' | 'audit' | 'settings' | 'download';
export type SubId = 'deviceList' | 'updates' | 'groups' | 'sites' | 'egress' | 'services' | 'desk' | 'general' | 'ssoApps' | 'security' | 'ssoTools';

export const NAV: { id: NavId; href: string; icon: IconName }[] = [
  { id: 'dashboard', href: '/', icon: 'dashboard' },
  { id: 'users', href: '/users', icon: 'user' },
  { id: 'devices', href: '/devices', icon: 'device' },
  { id: 'network', href: '/groups', icon: 'route' },
  { id: 'audit', href: '/audit', icon: 'log' },
  { id: 'settings', href: '/settings', icon: 'settings' },
  { id: 'download', href: '/download', icon: 'arrow-down' },
];

/** 묶음 메뉴의 탭(화면 위 탭 줄). 순서대로 보인다. */
export const SUBNAV: Partial<Record<NavId, { id: SubId; href: string }[]>> = {
  devices: [
    { id: 'deviceList', href: '/devices' },
    { id: 'updates', href: '/updates' },
  ],
  network: [
    { id: 'groups', href: '/groups' },
    { id: 'sites', href: '/sites' },
    { id: 'egress', href: '/egress' },
    { id: 'services', href: '/services' },
    { id: 'desk', href: '/desk' },
  ],
  settings: [
    { id: 'general', href: '/settings' },
    { id: 'ssoApps', href: '/sso-apps' },
    { id: 'security', href: '/security' },
    { id: 'ssoTools', href: '/sso-tools' },
  ],
};

export const ROUTES: RouteDef[] = [
  { path: '/', nav: 'dashboard', load: () => import('../routes/Dashboard.svelte') },
  { path: '/users', nav: 'users', load: () => import('../routes/Users.svelte') },
  { path: '/users/:id', nav: 'users', load: () => import('../routes/Users.svelte') },
  { path: '/devices', nav: 'devices', sub: 'deviceList', load: () => import('../routes/Devices.svelte') },
  { path: '/devices/:id', nav: 'devices', sub: 'deviceList', load: () => import('../routes/Devices.svelte') },
  { path: '/updates', nav: 'devices', sub: 'updates', load: () => import('../routes/Updates.svelte') },
  { path: '/groups', nav: 'network', sub: 'groups', load: () => import('../routes/Groups.svelte') },
  { path: '/groups/:id', nav: 'network', sub: 'groups', load: () => import('../routes/GroupEdit.svelte') },
  { path: '/sites', nav: 'network', sub: 'sites', load: () => import('../routes/Sites.svelte') },
  { path: '/egress', nav: 'network', sub: 'egress', load: () => import('../routes/Egress.svelte') },
  { path: '/egress/:tab', nav: 'network', sub: 'egress', load: () => import('../routes/Egress.svelte') },
  { path: '/services', nav: 'network', sub: 'services', load: () => import('../routes/Services.svelte') },
  { path: '/desk', nav: 'network', sub: 'desk', load: () => import('../routes/Desk.svelte') },
  { path: '/audit', nav: 'audit', load: () => import('../routes/Audit.svelte') },
  { path: '/audit/:tab', nav: 'audit', load: () => import('../routes/Audit.svelte') },
  { path: '/settings', nav: 'settings', sub: 'general', load: () => import('../routes/Settings.svelte') },
  { path: '/sso-apps', nav: 'settings', sub: 'ssoApps', load: () => import('../routes/SsoApps.svelte') },
  { path: '/security', nav: 'settings', sub: 'security', load: () => import('../routes/Security.svelte') },
  { path: '/security/:tab', nav: 'settings', sub: 'security', load: () => import('../routes/Security.svelte') },
  { path: '/sso-tools', nav: 'settings', sub: 'ssoTools', load: () => import('../routes/SsoTools.svelte') },
  { path: '/sso-tools/:tab', nav: 'settings', sub: 'ssoTools', load: () => import('../routes/SsoTools.svelte') },
  { path: '/download', nav: 'download', load: () => import('../routes/Download.svelte') },
];

export interface Match { route: RouteDef | null; params: Record<string, string> }

export function match(pathname: string, routes: RouteDef[] = ROUTES): Match {
  const parts = pathname.replace(/\/+$/, '').split('/').filter(Boolean);
  for (const r of routes) {
    const rp = r.path.split('/').filter(Boolean);
    if (rp.length !== parts.length) continue;
    const params: Record<string, string> = {};
    let ok = true;
    for (let i = 0; i < rp.length; i++) {
      if (rp[i].startsWith(':')) params[rp[i].slice(1)] = decodeURIComponent(parts[i]);
      else if (rp[i] !== parts[i]) { ok = false; break; }
    }
    if (ok) return { route: r, params };
  }
  return { route: null, params: {} };
}

export const loc = $state({ path: typeof location !== 'undefined' ? location.pathname : '/', search: typeof location !== 'undefined' ? location.search : '' });

export function navigate(href: string, opts: { replace?: boolean } = {}): void {
  const u = new URL(href, location.href);
  if (u.origin !== location.origin) { location.assign(href); return; }
  if (u.pathname + u.search === loc.path + loc.search && !u.hash) return;
  history[opts.replace ? 'replaceState' : 'pushState'](null, '', u.pathname + u.search + u.hash);
  loc.path = u.pathname;
  loc.search = u.search;
  if (!opts.replace) window.scrollTo(0, 0);
}

/** 같은 출처의 <a> 클릭을 가로채 페이지를 다시 불러오지 않게 한다. */
export function installLinkInterceptor(root: HTMLElement): () => void {
  const onClick = (e: MouseEvent) => {
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
    const a = (e.target as Element).closest('a');
    if (!a || a.target || a.hasAttribute('download') || a.dataset.external !== undefined) return;
    const href = a.getAttribute('href');
    if (!href || href.startsWith('#') || /^[a-z]+:/i.test(href) || href.startsWith('/api/')) return;
    e.preventDefault();
    navigate(href);
  };
  const onPop = () => { loc.path = location.pathname; loc.search = location.search; };
  root.addEventListener('click', onClick);
  window.addEventListener('popstate', onPop);
  return () => { root.removeEventListener('click', onClick); window.removeEventListener('popstate', onPop); };
}

export function query(name: string): string | null {
  return new URLSearchParams(loc.search).get(name);
}
