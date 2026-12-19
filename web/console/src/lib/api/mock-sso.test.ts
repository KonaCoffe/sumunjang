import { describe, expect, it } from 'vitest';
import { MockApi } from './mock';

async function signedIn(name = 'admin') {
  const api = new MockApi();
  await api.signIn({ username: name, password: 'pw' });
  await api.consoleSession();
  return api;
}

describe('MockApi SSO 관리', () => {
  it('앱을 만들면 비밀값이 생기고, 편집은 비밀값을 지킨다', async () => {
    const api = await signedIn();
    const a = await api.createApp({ app_name: '새 앱', app_type: 'web', redirect_uris: ['https://x.example.com/cb'] });
    expect(a.client_id).toMatch(/^sumunjang-web-/);
    expect(a.client_secret).toMatch(/^ksec_mock_/);
    const b = await api.updateApp(a.client_id, { ...a, app_name: '이름 바꿈' });
    expect(b.client_secret).toBe(a.client_secret);
    const c = await api.rotateAppSecret(a.client_id);
    expect(c.client_secret).not.toBe(a.client_secret);
    await api.deleteApp(a.client_id);
    expect((await api.apps()).some((x) => x.client_id === a.client_id)).toBe(false);
  });

  it('ADMIN 역할은 SUPER_ADMIN 전용 쓰기가 403', async () => {
    const api = await signedIn('ops');
    await expect(api.setRole('alice', 'ADMIN')).rejects.toMatchObject({ status: 403 });
    await expect(api.rotateSigningKey()).rejects.toMatchObject({ status: 403 });
    await expect(api.saveSsoConfig({})).rejects.toMatchObject({ status: 403 });
    // 일반 관리자도 되는 것
    expect((await api.apps()).length).toBeGreaterThan(0);
  });

  it('마지막 SUPER_ADMIN은 강등할 수 없다', async () => {
    const api = await signedIn();
    await expect(api.setRole('admin', 'ADMIN')).rejects.toMatchObject({ code: 'last_super_admin' });
  });

  it('하나의 로그인: 관리자는 콘솔, 일반 사용자는 403 not_admin', async () => {
    const api = new MockApi();
    await api.signIn({ username: 'gildong', password: 'pw' });
    await expect(api.consoleSession()).rejects.toMatchObject({ status: 403, code: 'not_admin' });
    await api.signIn({ username: 'init', password: 'pw' }).then(
      () => { throw new Error('비밀번호 만료여야 한다'); },
      (e) => expect(e).toMatchObject({ code: 'password_expired' }),
    );
    const admin = await signedIn();
    await admin.setRole('gildong', 'ADMIN');
    expect((await admin.accounts()).users.find((u) => u.username === 'gildong')?.admin_role).toBe('ADMIN');
    await admin.signIn({ username: 'gildong', password: 'pw' });
    await expect(admin.consoleSession()).resolves.toBeTruthy();
  });

  it('감사 로그 서버 쪽 필터·페이지', async () => {
    const api = await signedIn();
    const all = await api.ssoAudit({ limit: 50 });
    expect(all.items).toHaveLength(50);
    expect(all.total).toBeGreaterThan(50);
    const fails = await api.ssoAudit({ event_type: 'LOGIN_FAIL', limit: 500 });
    expect(fails.items.every((e) => e.event_type === 'LOGIN_FAIL')).toBe(true);
  });

  it('세션 만료와 키 교체', async () => {
    const api = await signedIn();
    const r = await api.revokeSessions({ user_sub: 'alice', client_id: 'sumunjang-app' });
    expect(r.revoked_sessions).toBe(1);
    expect((await api.activeSessions()).filter((s) => s.user_sub === 'alice')).toHaveLength(1);
    const k = await api.rotateSigningKey();
    const keys = await api.signingKeys();
    expect(keys.active.kid).toBe(k.active_kid);
    expect(keys.retired.map((x) => x.kid)).toContain(k.retired_kid);
  });

  it('SCIM 토큰은 이름이 겹치면 409', async () => {
    const api = await signedIn();
    const t1 = await api.createScimToken('erp');
    expect(t1.token).toMatch(/^kscim_/);
    await expect(api.createScimToken('ERP')).rejects.toMatchObject({ status: 409 });
  });
});
