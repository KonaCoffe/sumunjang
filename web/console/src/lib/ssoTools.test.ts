import { describe, expect, it } from 'vitest';
import { DIAGS, columnsOf, diagBody, diagOk, diagSteps, mergeSamlSp, parseSync, sqlPreviewLines } from './ssoTools';
import { MockApi } from './api/mock';

const def = (k: string) => DIAGS.find((d) => d.kind === k)!;

describe('diagBody', () => {
  it('필수 항목이 비면 그 key를 돌려준다', () => {
    expect(diagBody(def('auth'), { username: 'a' })).toEqual({ ok: false, missing: 'password' });
  });
  it('빈 선택 항목은 빼고, list는 배열로, select는 첫 값이 기본', () => {
    const r = diagBody(def('access'), { ip: ' 10.0.0.1 ', roles: 'A, B,,', app: '' });
    expect(r).toEqual({ ok: true, body: { ip: '10.0.0.1', roles: ['A', 'B'] } });
    expect(diagBody(def('db-connection'), {})).toEqual({ ok: true, body: { target: 'user_db' } });
  });
  it('비밀번호는 다듬지 않는다', () => {
    expect(diagBody(def('auth'), { username: 'u', password: ' p ' })).toEqual({ ok: true, body: { username: 'u', password: ' p ' } });
  });
  it('DB 연결 시험은 연결 문자열을 보내지 않는다(서버가 저장된 값으로 채운다)', () => {
    expect(def('db-connection').fields.some((f) => f.key === 'connection_string')).toBe(false);
    expect(def('db-connection').superOnly && def('smtp').superOnly).toBe(true);
  });
});

describe('진단 결과', () => {
  it('단계와 성공 여부', () => {
    const r = { steps: [{ step: 'a', ok: true, detail: 'x' }, { step: 'b', ok: false }] };
    expect(diagSteps(r)).toEqual([{ step: 'a', ok: true, detail: 'x' }, { step: 'b', ok: false, detail: '' }]);
    expect(diagOk(r)).toBe(false);
    expect(diagOk({ success: true, steps: [] })).toBe(true);
    expect(diagOk({ x: 1 })).toBeNull();
  });
  it('열은 처음 나온 순서', () => {
    expect(columnsOf([{ a: 1 }, { b: 2, a: 3 }])).toEqual(['a', 'b']);
  });
});

describe('parseSync', () => {
  it('모양을 검사한다', () => {
    expect(parseSync('{').ok).toBe(false);
    expect(parseSync('[]')).toEqual({ ok: false, error: 'object' });
    expect(parseSync('{"sync_mode":"drop","users":[]}')).toEqual({ ok: false, error: 'sync_mode' });
    expect(parseSync('{"users":[1]}')).toEqual({ ok: false, error: 'users' });
    expect(parseSync('{"users":[],"table_name":"x; DROP"}')).toEqual({ ok: false, error: 'table_name' });
    expect(parseSync('{"users":[{"A":1}]}')).toEqual({ ok: true, value: { sync_mode: 'upsert', table_name: undefined, users: [{ A: 1 }] } });
  });
});

describe('mergeSamlSp', () => {
  it('같은 entity_id는 바꾸고(기존 값 유지), 없으면 더한다. 원래 설정은 그대로', () => {
    const cfg = { saml_sps: [{ entity_id: 'a', acs_urls: ['x'], signing_cert: '********' }] };
    const r = mergeSamlSp(cfg, { entity_id: 'a', acs_urls: ['y'] });
    expect(r.replaced).toBe(true);
    expect(r.config.saml_sps).toEqual([{ entity_id: 'a', acs_urls: ['y'], signing_cert: '********' }]);
    expect(cfg.saml_sps[0].acs_urls).toEqual(['x']);
    const r2 = mergeSamlSp({}, { entity_id: 'b', acs_urls: [] });
    expect(r2).toEqual({ config: { saml_sps: [{ entity_id: 'b', acs_urls: [] }] }, replaced: false });
  });
});

describe('SQL 미리보기 → 확인(mock)', () => {
  async function login(user: string) {
    const api = new MockApi();
    await api.signIn({ username: user, password: 'pw' });
    await api.consoleSession();
    return api;
  }
  it('쓰기 SQL은 digest 없이 실행되지 않는다', async () => {
    const api = await login('admin');
    const p = await api.previewSql('UPDATE TB_EMP_MASTER SET KOR_NM = 1');
    expect(p.readonly).toBe(false);
    await expect(api.runSql('UPDATE TB_EMP_MASTER SET KOR_NM = 1')).rejects.toMatchObject({ status: 428 });
    await expect(api.runSql('UPDATE TB_EMP_MASTER SET KOR_NM = 1', p.digest)).resolves.toMatchObject({ status: 'ok' });
    const lines = sqlPreviewLines(p, (k, v) => `${k}${v ? JSON.stringify(v) : ''}`);
    expect(lines.at(-1)).toContain('tools.sql.txNote');
  });
  it('조회는 바로 실행된다', async () => {
    const api = await login('admin');
    const r = await api.runSql('SELECT * FROM TB_EMP_MASTER');
    expect(r.sync_result.rows?.length).toBeGreaterThan(0);
  });
  it('SUPER_ADMIN이 아니면 SQL·동기화·DB 시험이 막힌다', async () => {
    const api = await login('ops');
    await expect(api.previewSql('SELECT 1')).rejects.toMatchObject({ status: 403 });
    await expect(api.syncUsers({ sync_mode: 'upsert', users: [] })).rejects.toMatchObject({ status: 403 });
    await expect(api.diagnose('db-connection', {})).rejects.toMatchObject({ status: 403 });
    await expect(api.diagnose('auth', { username: 'gildong', password: 'x' })).resolves.toMatchObject({ success: true });
  });
});
