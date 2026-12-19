// SSO 도구 화면(진단·SQL·동기화·SAML·터널)이 쓰는 순수 함수. 서버 검사를 대신하지 않는다.
import type { DiagKind, DiagResult, SamlSp, SqlPreview, SsoConfig, UserSyncRequest } from './api/types';

export type DiagField = { key: string; kind: 'text' | 'password' | 'list' | 'select'; required?: boolean; options?: string[] };
export type DiagDef = { kind: DiagKind; fields: DiagField[]; superOnly?: boolean };

/** 진단 목록. 필드 key는 서버 요청 본문의 이름이다. 'list'는 쉼표로 나눈 배열로 보낸다. */
export const DIAGS: DiagDef[] = [
  { kind: 'auth', fields: [{ key: 'username', kind: 'text', required: true }, { key: 'password', kind: 'password', required: true }, { key: 'auth_source_override', kind: 'text' }] },
  { kind: 'ldap', fields: [{ key: 'username', kind: 'text' }, { key: 'password', kind: 'password' }] },
  { kind: 'idp', fields: [{ key: 'id', kind: 'text', required: true }] },
  { kind: 'access', fields: [{ key: 'username', kind: 'text' }, { key: 'roles', kind: 'list' }, { key: 'app', kind: 'text' }, { key: 'ip', kind: 'text', required: true }, { key: 'at', kind: 'text' }] },
  { kind: 'risk', fields: [{ key: 'username', kind: 'text', required: true }, { key: 'ip', kind: 'text', required: true }, { key: 'device_id', kind: 'text' }, { key: 'country', kind: 'text' }] },
  { kind: 'sso-flow', fields: [{ key: 'client_id', kind: 'text', required: true }, { key: 'username', kind: 'text' }, { key: 'origin', kind: 'text' }, { key: 'pkce_method', kind: 'select', options: ['S256'] }] },
  { kind: 'db-connection', superOnly: true, fields: [{ key: 'target', kind: 'select', options: ['user_db', 'admin_db'] }, { key: 'test_query', kind: 'text' }] },
  { kind: 'smtp', superOnly: true, fields: [{ key: 'to', kind: 'text', required: true }] },
  { kind: 'hash', fields: [{ key: 'input', kind: 'password', required: true }, { key: 'salt', kind: 'password' }, { key: 'salt_position', kind: 'select', options: ['none', 'prefix', 'suffix'] }] },
];

/** 입력값을 요청 본문으로. 빈 선택 항목은 보내지 않는다. 필수 항목이 비면 그 key를 돌려준다. */
export function diagBody(def: DiagDef, values: Record<string, string>): { ok: true; body: Record<string, unknown> } | { ok: false; missing: string } {
  const body: Record<string, unknown> = {};
  for (const f of def.fields) {
    const raw = values[f.key] ?? (f.kind === 'select' ? f.options?.[0] ?? '' : '');
    const v = f.kind === 'password' ? raw : raw.trim();
    if (!v) {
      if (f.required) return { ok: false, missing: f.key };
      continue;
    }
    body[f.key] = f.kind === 'list' ? v.split(',').map((x) => x.trim()).filter(Boolean) : v;
  }
  return { ok: true, body };
}

export type DiagStep = { step: string; ok: boolean; detail: string };

/** 단계별 결과({steps:[{step, ok, detail}]})가 있으면 꺼낸다. */
export function diagSteps(r: DiagResult): DiagStep[] | null {
  const s = r.steps;
  if (!Array.isArray(s)) return null;
  return s.filter((x): x is DiagStep => !!x && typeof x === 'object' && 'step' in x).map((x) => ({ step: String(x.step), ok: !!x.ok, detail: String(x.detail ?? '') }));
}

/** 전체 성공 여부: success/ok/allowed 필드나 모든 단계의 ok. 알 수 없으면 null. */
export function diagOk(r: DiagResult): boolean | null {
  for (const k of ['success', 'ok', 'allowed']) if (typeof r[k] === 'boolean') return r[k] as boolean;
  const steps = diagSteps(r);
  return steps && steps.length ? steps.every((s) => s.ok) : null;
}

/** 표에 그릴 열: 행들의 key를 처음 나온 순서로 모은다. */
export function columnsOf(rows: Record<string, unknown>[]): string[] {
  const cols: string[] = [];
  for (const r of rows) for (const k of Object.keys(r)) if (!cols.includes(k)) cols.push(k);
  return cols;
}

export function cell(v: unknown): string {
  if (v === null || v === undefined) return '';
  return typeof v === 'object' ? JSON.stringify(v) : String(v);
}

/** 쓰기 SQL 미리보기를 확인 창의 줄로. */
export function sqlPreviewLines(p: SqlPreview, t: (k: string, v?: Record<string, string | number>) => string): string[] {
  const lines = p.statements.map((s) => `${s.changes ? '±' : ' '} ${s.kind} — ${t('tools.sql.rows', { count: s.changes })}: ${s.sql}`);
  lines.push(`  ${t('tools.sql.total', { count: p.total_changes })}`);
  if (p.touches_admin_accounts) lines.push(`  ${t('tools.sql.adminNote')}`);
  lines.push(`  ${t('tools.sql.txNote')}`);
  return lines;
}

/** 사용자 동기화 JSON 검사: {sync_mode, table_name?, users:[{…}]} */
export function parseSync(text: string): { ok: true; value: UserSyncRequest } | { ok: false; error: string } {
  let v: unknown;
  try { v = JSON.parse(text); } catch (e) { return { ok: false, error: e instanceof Error ? e.message : String(e) }; }
  if (!v || typeof v !== 'object' || Array.isArray(v)) return { ok: false, error: 'object' };
  const o = v as Record<string, unknown>;
  const mode = o.sync_mode ?? 'upsert';
  if (mode !== 'upsert' && mode !== 'full_replace') return { ok: false, error: 'sync_mode' };
  if (!Array.isArray(o.users) || o.users.some((u) => !u || typeof u !== 'object' || Array.isArray(u))) return { ok: false, error: 'users' };
  if (o.table_name !== undefined && (typeof o.table_name !== 'string' || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(o.table_name))) return { ok: false, error: 'table_name' };
  return { ok: true, value: { sync_mode: mode, table_name: o.table_name as string | undefined, users: o.users as Record<string, unknown>[] } };
}

/** 가져온 SAML SP를 설정의 saml_sps에 넣는다. 같은 entity_id가 있으면 바꾼다. 원래 설정은 건드리지 않는다. */
export function mergeSamlSp(cfg: SsoConfig, sp: SamlSp): { config: SsoConfig; replaced: boolean } {
  const list = Array.isArray(cfg.saml_sps) ? (cfg.saml_sps as SamlSp[]) : [];
  const i = list.findIndex((x) => x && x.entity_id === sp.entity_id);
  const next = list.slice();
  if (i >= 0) next[i] = { ...list[i], ...sp }; else next.push(sp);
  return { config: { ...cfg, saml_sps: next }, replaced: i >= 0 };
}
