import { describe, expect, it } from 'vitest';
import { blankApp, checkOrigin, checkRedirectUri, configDiff, durationParts, firstError, isSuper, lineDiff, maskSecret, parseConfig, splitLines } from './sso';

describe('isSuper', () => {
  it('SUPER_ADMIN만(대소문자·공백 무시)', () => {
    expect(isSuper({ role: 'SUPER_ADMIN' })).toBe(true);
    expect(isSuper({ role: ' super_admin ' })).toBe(true);
    expect(isSuper({ role: 'ADMIN' })).toBe(false);
    expect(isSuper(null)).toBe(false);
  });
});

describe('checkRedirectUri', () => {
  it('절대 URI만 받는다', () => {
    expect(checkRedirectUri('https://app.example.com/cb')).toEqual({ error: null, warn: null });
    expect(checkRedirectUri('http://127.0.0.1:5080/cb')).toEqual({ error: null, warn: null });
    expect(checkRedirectUri('http://localhost/cb').error).toBeNull();
    expect(checkRedirectUri('sumunjang:/oauth/callback').error).toBeNull();
    expect(checkRedirectUri('/sso/callback').error).toBe('sso.uri.notAbsolute');
    expect(checkRedirectUri('app.example.com/cb').error).toBe('sso.uri.notAbsolute');
    expect(checkRedirectUri('').error).toBe('sso.uri.invalid');
    expect(checkRedirectUri('https://a b/cb').error).toBe('sso.uri.invalid');
  });
  it('위험한 스킴과 #조각을 막는다', () => {
    expect(checkRedirectUri('javascript:alert(1)').error).toBe('sso.uri.badScheme');
    expect(checkRedirectUri('data:text/html,x').error).toBe('sso.uri.badScheme');
    expect(checkRedirectUri('https://app.example.com/cb#x').error).toBe('sso.uri.fragment');
  });
  it('루프백이 아닌 http는 경고', () => {
    expect(checkRedirectUri('http://app.example.com/cb')).toEqual({ error: null, warn: 'sso.uri.httpWarn' });
  });
});

describe('checkOrigin', () => {
  it('scheme://host[:port]만', () => {
    expect(checkOrigin('https://app.example.com')).toBeNull();
    expect(checkOrigin('https://app.example.com/')).toBeNull();
    expect(checkOrigin('http://127.0.0.1:5080')).toBeNull();
    expect(checkOrigin('https://app.example.com/path')).toBe('sso.origin.notOrigin');
    expect(checkOrigin('ftp://x')).toBe('sso.origin.invalid');
    expect(checkOrigin('nope')).toBe('sso.origin.invalid');
  });
});

describe('목록 도우미', () => {
  it('splitLines는 공백·빈 줄·중복을 없앤다', () => {
    expect(splitLines(' a \n\nb\r\na\n')).toEqual(['a', 'b']);
  });
  it('firstError는 첫 오류 값을 돌려준다', () => {
    expect(firstError(['https://a', '/rel', 'x'], (v) => checkRedirectUri(v).error)).toEqual({ key: 'sso.uri.notAbsolute', value: '/rel' });
    expect(firstError(['https://a'], (v) => checkRedirectUri(v).error)).toBeNull();
  });
  it('새 앱은 PKCE(S256)를 켜고 client_id·비밀값을 비운다', () => {
    const a = blankApp();
    expect(a.require_pkce).toBe(true);
    expect(a.allowed_pkce_methods).toEqual(['S256']);
    expect(a.client_id).toBe('');
    expect(a.client_secret).toBe('');
  });
  it('maskSecret은 앞 4글자만 남긴다', () => {
    expect(maskSecret('ksec_abcdef')).toBe('ksec••••••••');
    expect(maskSecret('ab')).toBe('••••');
  });
  it('durationParts', () => {
    expect(durationParts(30)).toEqual({ n: 30, unit: 's' });
    expect(durationParts(540)).toEqual({ n: 9, unit: 'm' });
    expect(durationParts(7200)).toEqual({ n: 2, unit: 'h' });
    expect(durationParts(86400 * 30)).toEqual({ n: 30, unit: 'd' });
  });
});

describe('설정 차이', () => {
  it('parseConfig는 객체만 받는다', () => {
    expect(parseConfig('{"a":1}')).toEqual({ ok: true, value: { a: 1 } });
    expect(parseConfig('[1]').ok).toBe(false);
    expect(parseConfig('{').ok).toBe(false);
  });
  it('같으면 빈 차이', () => {
    expect(configDiff({ a: 1, b: { c: 2 } }, { a: 1, b: { c: 2 } })).toEqual([]);
  });
  it('바뀐 줄을 -/+로, 먼 같은 줄은 …로 줄인다', () => {
    const before = { a: 1, b: 2, c: 3, d: 4, e: 5, f: 6, g: 7, mfa: { enabled: false } };
    const after = { ...before, mfa: { enabled: true } };
    const d = configDiff(before, after);
    expect(d.filter((l) => l.op === '-').map((l) => l.text.trim())).toEqual(['"enabled": false']);
    expect(d.filter((l) => l.op === '+').map((l) => l.text.trim())).toEqual(['"enabled": true']);
    expect(d[0]).toEqual({ op: ' ', text: '…' });
    // 들여쓰기를 지킨다
    expect(d.find((l) => l.op === '+')!.text).toBe('    "enabled": true');
  });
  it('lineDiff: 추가·삭제', () => {
    expect(lineDiff(['a', 'b', 'c'], ['a', 'c', 'd'], 5)).toEqual([
      { op: ' ', text: 'a' }, { op: '-', text: 'b' }, { op: ' ', text: 'c' }, { op: '+', text: 'd' },
    ]);
  });
});
