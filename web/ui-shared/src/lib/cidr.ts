// CIDR 파싱·검증·포함·겹침 계산(IPv4, IPv6). 서버(mesh-policy)가 최종 판단하고, 여기서는 즉시 피드백만 준다.

export type Family = 4 | 6;

export interface Cidr {
  family: Family;
  /** 주소를 정수로(IPv4도 bigint로 통일). */
  addr: bigint;
  bits: number;
  /** 호스트 비트를 지운 네트워크 주소. */
  network: bigint;
  /** 정규화한 표기(예: 10.20.0.0/16). */
  normalized: string;
  /** 입력에 호스트 비트가 남아 있었는지(예: 10.20.4.8/16). */
  hostBitsSet: boolean;
}

export type CidrError = 'empty' | 'format' | 'octet' | 'prefix' | 'ipv6';
export type CidrResult = { ok: true; value: Cidr } | { ok: false; error: CidrError };

const width = (f: Family) => (f === 4 ? 32 : 128);

export function parseIp(s: string): { family: Family; addr: bigint } | null {
  s = s.trim();
  if (s.includes(':')) {
    const v = parseIpv6(s);
    return v === null ? null : { family: 6, addr: v };
  }
  const v = parseIpv4(s);
  return v === null ? null : { family: 4, addr: v };
}

function parseIpv4(s: string): bigint | null {
  const parts = s.split('.');
  if (parts.length !== 4) return null;
  let n = 0n;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    // 앞자리 0은 8진수로 읽는 구현이 있어 혼동을 막으려고 거부한다.
    if (p.length > 1 && p.startsWith('0')) return null;
    const x = Number(p);
    if (x > 255) return null;
    n = (n << 8n) | BigInt(x);
  }
  return n;
}

function parseIpv6(s: string): bigint | null {
  if (s.includes('%')) return null;
  const dbl = s.split('::');
  if (dbl.length > 2) return null;
  const side = (x: string): string[] | null => (x === '' ? [] : x.split(':'));
  const head = side(dbl[0]);
  const tail = dbl.length === 2 ? side(dbl[1]) : [];
  if (head === null || tail === null) return null;
  // 끝이 IPv4 표기(::ffff:1.2.3.4)면 두 묶음으로 바꾼다.
  const last = (dbl.length === 2 ? tail : head);
  if (last.length && last[last.length - 1].includes('.')) {
    const v4 = parseIpv4(last.pop()!);
    if (v4 === null) return null;
    last.push(((v4 >> 16n) & 0xffffn).toString(16), (v4 & 0xffffn).toString(16));
  }
  const groups = head.length + tail.length;
  if (dbl.length === 1 && groups !== 8) return null;
  if (dbl.length === 2 && groups > 7) return null;
  const all = [...head, ...Array(8 - groups).fill('0'), ...tail];
  let n = 0n;
  for (const g of all) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
    n = (n << 16n) | BigInt(parseInt(g, 16));
  }
  return n;
}

export function formatIp(family: Family, addr: bigint): string {
  if (family === 4) {
    return [24n, 16n, 8n, 0n].map((s) => ((addr >> s) & 0xffn).toString()).join('.');
  }
  const g: number[] = [];
  for (let i = 7; i >= 0; i--) g.push(Number((addr >> BigInt(i * 16)) & 0xffffn));
  // 가장 긴 0 묶음(길이 2 이상)을 ::로 줄인다(RFC 5952).
  let best = -1, bestLen = 0;
  for (let i = 0; i < 8; ) {
    if (g[i] !== 0) { i++; continue; }
    let j = i;
    while (j < 8 && g[j] === 0) j++;
    if (j - i > bestLen && j - i >= 2) { best = i; bestLen = j - i; }
    i = j;
  }
  const hex = g.map((x) => x.toString(16));
  if (best < 0) return hex.join(':');
  return hex.slice(0, best).join(':') + '::' + hex.slice(best + bestLen).join(':');
}

function mask(family: Family, bits: number): bigint {
  const w = BigInt(width(family));
  const all = (1n << w) - 1n;
  return bits === 0 ? 0n : (all << (w - BigInt(bits))) & all;
}

export function parseCidr(input: string): CidrResult {
  const s = input.trim();
  if (!s) return { ok: false, error: 'empty' };
  const slash = s.indexOf('/');
  const ipPart = slash < 0 ? s : s.slice(0, slash);
  const ip = parseIp(ipPart);
  if (!ip) {
    if (!ipPart.includes(':') && /^[\d.]+$/.test(ipPart) && ipPart.split('.').length === 4) {
      return { ok: false, error: 'octet' };
    }
    return { ok: false, error: ipPart.includes(':') ? 'ipv6' : 'format' };
  }
  let bits = width(ip.family);
  if (slash >= 0) {
    const b = s.slice(slash + 1);
    if (!/^\d{1,3}$/.test(b)) return { ok: false, error: 'prefix' };
    bits = Number(b);
    if (bits > width(ip.family)) return { ok: false, error: 'prefix' };
  }
  const network = ip.addr & mask(ip.family, bits);
  return {
    ok: true,
    value: {
      family: ip.family,
      addr: ip.addr,
      bits,
      network,
      normalized: `${formatIp(ip.family, network)}/${bits}`,
      hostBitsSet: network !== ip.addr,
    },
  };
}

export function containsIp(c: Cidr, ip: string): boolean {
  const p = parseIp(ip);
  if (!p || p.family !== c.family) return false;
  return (p.addr & mask(c.family, c.bits)) === c.network;
}

/** 두 대역이 겹치는지. 겹치면 둘 중 하나가 다른 하나를 포함한다. */
export function overlaps(a: Cidr, b: Cidr): boolean {
  if (a.family !== b.family) return false;
  const bits = Math.min(a.bits, b.bits);
  const m = mask(a.family, bits);
  return (a.network & m) === (b.network & m);
}

/** a가 b 안에 들어가는지(a ⊆ b). */
export function within(a: Cidr, b: Cidr): boolean {
  return a.family === b.family && a.bits >= b.bits && (a.network & mask(b.family, b.bits)) === b.network;
}
