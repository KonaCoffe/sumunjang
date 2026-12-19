// SSO 관리 화면(앱·관리자·보안·설정)이 함께 쓰는 순수 함수. 화면 검사는 서버 검사를 대신하지 않는다(덧붙일 뿐).
import type { DiffLine } from '@sumunjang/ui-shared';
import { ROLE_SUPER_ADMIN, type AdminAccount, type SsoApp } from './api/types';

/** 서버의 require_super_admin_mw와 같은 판정(대소문자 무시). */
export const isSuper = (a: Pick<AdminAccount, 'role'> | null | undefined): boolean =>
  !!a && a.role.trim().toUpperCase() === ROLE_SUPER_ADMIN;

const LOOPBACK = new Set(['127.0.0.1', '[::1]', 'localhost']);

/** 줄마다 하나씩 쓴 목록을 배열로(앞뒤 공백·빈 줄·중복 제거, 순서 유지). */
export function splitLines(text: string): string[] {
  const out: string[] = [];
  for (const l of text.split(/\r?\n/)) {
    const v = l.trim();
    if (v && !out.includes(v)) out.push(v);
  }
  return out;
}

export type UriCheck = { error: string | null; warn: string | null };

/**
 * redirect_uri·post_logout_redirect_uri 하나를 검사한다. 결과는 i18n 키.
 * - 절대 URI만(스킴 필수). 상대 경로, 공백, `#조각`, javascript:/data:/file:는 거부한다.
 * - http는 루프백(127.0.0.1, ::1, localhost)만 문제없고, 그 밖은 경고한다(네이티브 앱의 사설 스킴은 허용).
 */
export function checkRedirectUri(raw: string): UriCheck {
  const s = raw.trim();
  if (!s || /\s/.test(s)) return { error: 'sso.uri.invalid', warn: null };
  if (!/^[a-z][a-z0-9+.-]*:/i.test(s)) return { error: 'sso.uri.notAbsolute', warn: null };
  let u: URL;
  try { u = new URL(s); } catch { return { error: 'sso.uri.invalid', warn: null }; }
  const scheme = u.protocol.slice(0, -1).toLowerCase();
  if (['javascript', 'data', 'file', 'blob', 'vbscript'].includes(scheme)) return { error: 'sso.uri.badScheme', warn: null };
  if (s.includes('#')) return { error: 'sso.uri.fragment', warn: null };
  if ((scheme === 'http' || scheme === 'https') && !u.hostname) return { error: 'sso.uri.invalid', warn: null };
  if (scheme === 'http' && !LOOPBACK.has(u.hostname.toLowerCase())) return { error: null, warn: 'sso.uri.httpWarn' };
  return { error: null, warn: null };
}

/** allowed_origins 하나: `https://host[:port]` 꼴(경로·질의·조각 없음). */
export function checkOrigin(raw: string): string | null {
  const s = raw.trim().replace(/\/$/, '');
  let u: URL;
  try { u = new URL(s); } catch { return 'sso.origin.invalid'; }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return 'sso.origin.invalid';
  if (u.origin.toLowerCase() !== s.toLowerCase()) return 'sso.origin.notOrigin';
  return null;
}

/** 목록 전체를 검사해 첫 오류(키, 값)를 돌려준다. */
export function firstError(values: string[], check: (v: string) => string | null): { key: string; value: string } | null {
  for (const v of values) {
    const key = check(v);
    if (key) return { key, value: v };
  }
  return null;
}

/** 새 앱의 기본값. serde 기본과 같되 require_pkce는 켜 둔다(새 앱은 PKCE가 안전한 기본). client_id·secret은 비워 서버가 만든다. */
export function blankApp(): SsoApp {
  return {
    client_id: '', client_secret: '', app_name: '', app_type: 'web', enabled: true,
    allowed_origins: [], redirect_uris: [], launch_url_or_path: null,
    require_pkce: true, allowed_pkce_methods: ['S256'], require_client_secret: false,
    jwt_mode: 'default', signing_algorithm: null, access_token_ttl_secs: null, sso_code_ttl_secs: null,
    allowed_scopes: ['openid', 'profile', 'email'], description: '', created_at: '',
    allow_client_credentials: false, service_roles: ['SERVICE'], backchannel_logout_uri: null,
    post_logout_redirect_uris: [], require_consent: false, consent_ttl_days: 365, allow_device_grant: false, require_par: false,
  };
}

/** 비밀값을 화면에 그릴 때: 앞 4글자만 남긴다. */
export const maskSecret = (s: string): string => (s.length <= 4 ? '••••' : `${s.slice(0, 4)}${'•'.repeat(8)}`);

// ── 설정 JSON 차이 ────────────────────────────────────────────────────────────

/** 편집한 설정 글을 읽는다. 최상위가 객체가 아니면 오류. */
export function parseConfig(text: string): { ok: true; value: Record<string, unknown> } | { ok: false; error: string } {
  let v: unknown;
  try { v = JSON.parse(text); } catch (e) { return { ok: false, error: e instanceof Error ? e.message : String(e) }; }
  if (!v || typeof v !== 'object' || Array.isArray(v)) return { ok: false, error: 'not an object' };
  return { ok: true, value: v as Record<string, unknown> };
}

export const prettyJson = (v: unknown): string => JSON.stringify(v, null, 2);

/**
 * 줄 단위 차이(LCS). 바뀐 줄 앞뒤 `context`줄만 남기고 나머지 같은 줄은 "…"로 줄인다.
 * 설정 파일은 수백 줄이라 O(n·m)로 충분하다.
 */
export function lineDiff(a: string[], b: string[], context = 2): DiffLine[] {
  const n = a.length, m = b.length;
  const lcs: Uint32Array[] = Array.from({ length: n + 1 }, () => new Uint32Array(m + 1));
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) lcs[i][j] = a[i] === b[j] ? lcs[i + 1][j + 1] + 1 : Math.max(lcs[i + 1][j], lcs[i][j + 1]);
  const all: DiffLine[] = [];
  let i = 0, j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) { all.push({ op: ' ', text: a[i] }); i++; j++; }
    else if (lcs[i + 1][j] >= lcs[i][j + 1]) all.push({ op: '-', text: a[i++] });
    else all.push({ op: '+', text: b[j++] });
  }
  while (i < n) all.push({ op: '-', text: a[i++] });
  while (j < m) all.push({ op: '+', text: b[j++] });

  const keep = all.map(() => false);
  all.forEach((l, k) => { if (l.op !== ' ') for (let x = Math.max(0, k - context); x <= Math.min(all.length - 1, k + context); x++) keep[x] = true; });
  const out: DiffLine[] = [];
  let skipped = false;
  all.forEach((l, k) => {
    if (keep[k]) { out.push(l); skipped = false; }
    else if (!skipped) { out.push({ op: ' ', text: '…' }); skipped = true; }
  });
  return out;
}

/** 두 설정 값의 차이. 같으면 빈 배열. */
export function configDiff(before: unknown, after: unknown): DiffLine[] {
  const a = prettyJson(before).split('\n'), b = prettyJson(after).split('\n');
  if (a.join('\n') === b.join('\n')) return [];
  return lineDiff(a, b);
}

/** 초 → "3분", "2시간" 같은 짧은 글(값 + 단위 키). */
export function durationParts(secs: number): { n: number; unit: 's' | 'm' | 'h' | 'd' } {
  if (secs < 60) return { n: secs, unit: 's' };
  if (secs < 3600) return { n: Math.floor(secs / 60), unit: 'm' };
  if (secs < 86400) return { n: Math.floor(secs / 3600), unit: 'h' };
  return { n: Math.floor(secs / 86400), unit: 'd' };
}
