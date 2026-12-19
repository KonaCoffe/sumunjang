import { describe, expect, it } from 'vitest';
import { match, NAV, ROUTES, SUBNAV } from './router.svelte';

describe('match', () => {
  it('정적·매개변수 경로', () => {
    expect(match('/').route?.nav).toBe('dashboard');
    expect(match('/devices/').route?.path).toBe('/devices');
    const m = match('/groups/site-home-members');
    expect(m.route?.path).toBe('/groups/:id');
    expect(m.params).toEqual({ id: 'site-home-members' });
    expect(match('/egress/simulator').params.tab).toBe('simulator');
    expect(match('/nope/x/y').route).toBeNull();
  });
  it('모든 메뉴에 경로가 있다', () => {
    const navs = new Set(ROUTES.map((r) => r.nav));
    expect(navs.size).toBe(NAV.length);
  });
  it('묶음 메뉴: 네트워크·설정 탭은 각 경로의 sub와 맞고, 관리자 화면은 없다', () => {
    expect(NAV.map((n) => n.id)).toEqual(['dashboard', 'users', 'devices', 'network', 'audit', 'settings', 'download']);
    for (const [nav, tabs] of Object.entries(SUBNAV)) {
      for (const tab of tabs!) {
        const r = match(tab.href).route;
        expect(r?.nav).toBe(nav);
        expect(r?.sub).toBe(tab.id);
      }
    }
    expect(match('/groups/x').route?.nav).toBe('network');
    expect(match('/admins').route).toBeNull();
  });
});
