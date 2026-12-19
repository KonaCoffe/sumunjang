import { describe, expect, it } from 'vitest';
import { containsIp, overlaps, parseCidr, within } from './cidr';

const ok = (s: string) => {
  const r = parseCidr(s);
  if (!r.ok) throw new Error(`${s}: ${r.error}`);
  return r.value;
};

describe('parseCidr', () => {
  it('IPv4 정상', () => {
    const c = ok('10.20.0.0/16');
    expect(c.normalized).toBe('10.20.0.0/16');
    expect(c.hostBitsSet).toBe(false);
  });
  it('호스트 비트가 남으면 정규화를 제안한다', () => {
    const c = ok('10.20.4.8/16');
    expect(c.hostBitsSet).toBe(true);
    expect(c.normalized).toBe('10.20.0.0/16');
  });
  it('접두사 없으면 단일 주소', () => {
    expect(ok('198.51.100.10').normalized).toBe('198.51.100.10/32');
  });
  it('오류 종류', () => {
    expect(parseCidr('')).toEqual({ ok: false, error: 'empty' });
    expect(parseCidr('10.0.0.256/8')).toEqual({ ok: false, error: 'octet' });
    expect(parseCidr('10.0.0.0/33')).toEqual({ ok: false, error: 'prefix' });
    expect(parseCidr('10.0.0/8')).toEqual({ ok: false, error: 'format' });
    expect(parseCidr('010.0.0.0/8')).toEqual({ ok: false, error: 'octet' });
    expect(parseCidr('fd7a::zz/48')).toEqual({ ok: false, error: 'ipv6' });
  });
  it('IPv6', () => {
    expect(ok('fd7a:115c:a1e0::1/48').normalized).toBe('fd7a:115c:a1e0::/48');
    expect(ok('::/0').normalized).toBe('::/0');
    expect(ok('2001:db8::ffff:1.2.3.4/128').normalized).toBe('2001:db8::ffff:102:304/128');
  });
});

describe('관계', () => {
  it('포함', () => {
    expect(containsIp(ok('203.0.113.0/24'), '203.0.113.25')).toBe(true);
    expect(containsIp(ok('203.0.113.0/24'), '203.0.114.1')).toBe(false);
    expect(containsIp(ok('0.0.0.0/0'), '8.8.8.8')).toBe(true);
  });
  it('겹침과 포함 관계', () => {
    expect(overlaps(ok('10.20.0.0/16'), ok('10.20.4.0/24'))).toBe(true);
    expect(overlaps(ok('10.20.0.0/16'), ok('10.21.0.0/16'))).toBe(false);
    expect(within(ok('10.20.4.0/24'), ok('10.20.0.0/16'))).toBe(true);
    expect(within(ok('10.20.0.0/16'), ok('10.20.4.0/24'))).toBe(false);
  });
});
