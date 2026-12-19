import { describe, expect, it } from 'vitest';
import { evaluate, parseExpr } from './expr';

const run = (src: string, attrs: Record<string, any>) => {
  const r = parseExpr(src);
  if (!r.ok) throw new Error(JSON.stringify(r.error));
  return evaluate(r.ast, attrs, '2026-12-05');
};

describe('parseExpr', () => {
  it('설계 예시를 모두 읽는다', () => {
    for (const s of ['role == "admin"', 'dept == "dev" and status == "active"', '"home" in sites', 'not (role == "guest") or guest_until >= today']) {
      expect(parseExpr(s).ok, s).toBe(true);
    }
  });
  it('오류 위치를 돌려준다', () => {
    const r = parseExpr('dept == "dev" and');
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect(r.error.code).toBe('expected_value');
      expect(r.error.pos).toBe(17);
    }
    const u = parseExpr('dept == "dev', ['dept']);
    expect(!u.ok && u.error.code).toBe('unterminated');
    const k = parseExpr('team == "x"', ['dept']);
    expect(!k.ok && k.error).toMatchObject({ code: 'unknown_attr', pos: 0, end: 4 });
    const t = parseExpr('dept == "a" "b"');
    expect(!t.ok && t.error.code).toBe('trailing');
    const p = parseExpr('(dept == "a"');
    expect(!p.ok && p.error.code).toBe('expected_rparen');
  });
  it('쓰인 속성을 모은다', () => {
    const r = parseExpr('dept == "dev" and "home" in sites');
    expect(r.ok && r.attrs.sort()).toEqual(['dept', 'sites']);
  });
});

describe('evaluate', () => {
  const u = { dept: 'dev', role: 'member', sites: ['office'], status: 'active', guest_until: '2026-12-31' };
  it('연산자', () => {
    expect(run('dept == "dev" and status == "active"', u)).toBe(true);
    expect(run('"home" in sites', u)).toBe(false);
    expect(run('"office" in sites', u)).toBe(true);
    expect(run('role == "admin" or dept == "dev"', u)).toBe(true);
    expect(run('not dept == "dev"', u)).toBe(false);
    expect(run('guest_until >= today', u)).toBe(true);
    expect(run('guest_until < "2026-12-01"', u)).toBe(false);
  });
  it('and가 or보다 먼저 묶인다', () => {
    expect(run('role == "admin" or dept == "dev" and status == "leave"', u)).toBe(false);
  });
  it('없는 속성과의 비교는 거짓(기본 거부)', () => {
    expect(run('missing == "x"', u)).toBe(false);
    expect(run('missing != "x"', u)).toBe(false);
  });
});
