// @vitest-environment node
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiFailure } from './api';
import { HttpApi, failureFrom } from './http';

describe('failureFrom', () => {
  it('콘솔·기준정보 형식 {code, message, details}', () => {
    const f = failureFrom(409, 'Conflict', { code: 'generation_mismatch', message: '세대가 바뀌었습니다', details: { expected: 1, actual: 2 } });
    expect(f).toBeInstanceOf(ApiFailure);
    expect([f.status, f.code, f.message]).toEqual([409, 'generation_mismatch', '세대가 바뀌었습니다']);
    expect(f.details).toEqual({ expected: 1, actual: 2 });
  });
  it('mesh-identity OAuth 형식 {error, error_description}', () => {
    const f = failureFrom(400, 'Bad Request', { error: 'last_super_admin', error_description: '마지막 SUPER_ADMIN 계정은 삭제할 수 없습니다.' });
    expect([f.code, f.message]).toEqual(['last_super_admin', '마지막 SUPER_ADMIN 계정은 삭제할 수 없습니다.']);
  });
  it('본문이 없으면 상태 글', () => {
    expect([failureFrom(502, 'Bad Gateway', null).code, failureFrom(502, 'Bad Gateway', null).message]).toEqual(['http_error', 'Bad Gateway']);
    expect(failureFrom(500, '', 'x').message).toBe('HTTP 500');
  });
});

describe('HttpApi SSO 관리', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('관리 API 403 OAuth 오류를 ApiFailure로, 401은 세션 상실로', async () => {
    const calls: { url: string; init: RequestInit }[] = [];
    let status = 403;
    vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
      calls.push({ url, init });
      if (url === '/api/admin/session') return new Response(JSON.stringify({ token: 'tok', expires_in: 600, admin: { admin_id: 'a', name: 'a', email: '', role: 'ADMIN', enabled: true, require_password_change: false }, mfa_required: false, mfa_setup_required: false }), { status: 200 });
      return new Response(JSON.stringify({ error: 'forbidden', error_description: 'SUPER_ADMIN 권한이 필요합니다.' }), { status, statusText: 'x' });
    });
    const api = new HttpApi();
    const lost: string[] = [];
    api.onSessionLost((w) => lost.push(w));
    await api.consoleSession();
    await expect(api.setRole('b', 'ADMIN')).rejects.toMatchObject({ status: 403, code: 'forbidden', message: 'SUPER_ADMIN 권한이 필요합니다.' });
    expect(calls.at(-1)!.url).toBe('/api/admin/users/b/role');
    expect(calls.at(-1)!.init.method).toBe('PUT');
    expect((calls.at(-1)!.init.headers as Record<string, string>).Authorization).toBe('Bearer tok');
    expect(lost).toEqual([]);
    status = 401;
    await expect(api.apps()).rejects.toMatchObject({ status: 401 });
    expect(lost).toEqual(['unauthorized']);
    api.logout();
  });

  it('감사 로그 질의와 활성 세션(overview에서 뽑기)', async () => {
    const urls: string[] = [];
    vi.stubGlobal('fetch', async (url: string) => {
      urls.push(url);
      if (url.startsWith('/api/admin/overview')) return new Response(JSON.stringify({ active_sessions: [{ user_sub: 'u', username: 'u', name: 'U', client_id: 'c', elapsed_secs: 1 }], users: [] }));
      return new Response(JSON.stringify({ total: 0, offset: 0, limit: 100, items: [] }));
    });
    const api = new HttpApi();
    await api.ssoAudit({ username: 'bob', q: '', offset: 100, limit: 100 });
    expect(urls[0]).toBe('/api/admin/audit?username=bob&offset=100&limit=100');
    expect(await api.activeSessions()).toHaveLength(1);
  });
});
