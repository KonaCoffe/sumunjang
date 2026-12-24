// 개발용 mock: HttpApi와 같은 인터페이스. `vite --mode mock`(npm run dev)에서만 번들에 들어간다.
// 서버 계산(mesh-policy)을 흉내만 낸다. 정확한 값은 실제 서버에서 확인한다.
//
// URL 옵션: ?devices=10000(기기 수) · ?sse=flaky(30초마다 6초씩 실시간 연결 끊김) · ?slow=1(지연 1초)
//           ?session=30(로그인 세션 30초 뒤 만료)
// 로그인: 아무 이름·비밀번호나 된다. admin·ops·younghee는 관리자(콘솔), 그 밖의 이름은 일반 사용자(앱 내려받기 화면).
//         init이면 비밀번호 변경을 거친다(이후 관리자). mfa면 OTP(아무 6자리)를 거친다.
//         ops는 ADMIN(SUPER_ADMIN 아님) 역할이라 SUPER_ADMIN 전용 쓰기가 403으로 막힌다.
//         ?client_id=…&redirect_uri=…가 붙으면 앱 SSO처럼 redirect_uri로 돌려보낸다.
import { containsIp, evaluate, parseCidr, parseExpr, within } from '@sumunjang/ui-shared';
import type { ConsoleApi, SessionLost } from './api';
import { ApiFailure } from './api';
import { seedAccess, seedApps, seedSsoAudit, seedSsoConfig, seedAudit, seedDevices, seedGroups, seedNodes, seedRules, seedServices, seedSites, seedSubnets, seedUsers } from './mock-data';
import type {
  Applied, AuditEntry, AuditQuery, Change, ConsoleDevice, DeviceDiff, DirApplyResult, EgressNode, EgressRule, GroupPreview,
  GroupPreviewRequest, GroupRule, Kind, ListQuery, LiveEvent, LiveState, LoginResponse, Page, Preview, RouteTrace, Seg, Segs,
  Selector, SimulateRequest, Summary, User, ValidationError, Warning,
  ActiveSession, AdminRole, IssueKeyRequest, LoginLock, RevokeSessions, SignInRequest, SsoApp, SsoAuditQuery, SsoConfig,
  DiagKind, NotificationPrefs, SqlPreview, SsoHubEvent, SsoUser, UserSyncRequest,
  NewSsoUser,
  DeviceUpdateView, NewRollout, RemoteAuditEntry, Rollout, UpdatesOverview,
} from './types';
import { KIND_OF } from './types';

type Model = { [S in Seg]: Segs[S][] };

// 서버와 같다: 역할 열에는 콘솔 전용 이름을 적고, 사내 앱의 흔한 ADMIN 역할은 관리자로 보지 않는다(dynamic_db/accounts.rs).
const STORED = { SUPER_ADMIN: 'SUMUNJANG_SUPER_ADMIN', ADMIN: 'SUMUNJANG_ADMIN' } as const;
const adminRoleOf = (roles: string[]): AdminRole | null =>
  roles.includes(STORED.SUPER_ADMIN) ? 'SUPER_ADMIN' : roles.includes(STORED.ADMIN) ? 'ADMIN' : null;

const params = typeof location !== 'undefined' ? new URLSearchParams(location.search) : new URLSearchParams();
const delay = (ms: number) => new Promise((r) => setTimeout(r, params.get('slow') ? 1000 : ms));
const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x)) as T;
const SEG_OF = Object.fromEntries(Object.entries(KIND_OF).map(([s, k]) => [k, s])) as Record<Kind, Seg>;
const idOf = (seg: Seg, x: object): string => (seg === 'users' ? (x as User).sub : (x as { id: string }).id);
const today = () => new Date().toISOString().slice(0, 10);

function page<T>(all: T[], q: ListQuery = {}, max = 500): Page<T> {
  const needle = (q.q ?? '').trim().toLowerCase();
  const rows = needle ? all.filter((x) => JSON.stringify(x).toLowerCase().includes(needle)) : all;
  const offset = q.offset ?? 0;
  const limit = Math.min(q.limit ?? 50, max);
  return { items: clone(rows.slice(offset, offset + limit)), total: rows.length, offset, limit };
}

function userAttrs(u: User): Record<string, never> {
  return { ...(u.attributes ?? {}), sub: u.sub, email: u.email ?? '', roles: u.roles ?? [], groups: u.groups ?? [], active: u.active !== false } as never;
}

function members(m: Model, g: Pick<GroupRule, 'match' | 'expires_field'>): string[] {
  const p = parseExpr(g.match);
  if (!p.ok) return [];
  return m.users
    .filter((u) => u.active !== false && evaluate(p.ast, userAttrs(u), today()))
    .filter((u) => !g.expires_field || String(u.attributes?.[g.expires_field] ?? '') >= today())
    .map((u) => u.sub);
}

function selects(m: Model, s: Selector, d: ConsoleDevice): boolean {
  switch (s.kind) {
    case 'all': return d.user_active;
    case 'group': { const g = m.groups.find((x) => x.id === s.id); return !!g && !!d.user_sub && members(m, g).includes(d.user_sub); }
    case 'tag': return d.tags.includes(s.tag);
    case 'device': return d.device_id === s.id;
    case 'user': return d.user_sub === s.sub;
  }
}

const cidrOk = (p: string) => parseCidr(p).ok;
const inside = (p: string, outer: string) => { const a = parseCidr(p), b = parseCidr(outer); return a.ok && b.ok && within(a.value, b.value); };

function validate(m: Model): ValidationError[] {
  const errs: ValidationError[] = [];
  for (const g of m.groups) {
    const p = parseExpr(g.match);
    if (!p.ok) errs.push({ kind: 'group', id: g.id, field: 'match', message: `조건식 오류(${p.error.code})`, expr_error: { message: p.error.code, start: p.error.pos, end: p.error.end } });
  }
  for (const r of m['egress-rules']) {
    for (const v of r.via) {
      const n = m['egress-nodes'].find((x) => x.id === v);
      if (!n) { errs.push({ kind: 'egress_rule', id: r.id, field: 'via', message: `없는 출구 노드: ${v}` }); continue; }
      for (const p of r.match) {
        if (!cidrOk(p)) errs.push({ kind: 'egress_rule', id: r.id, field: 'match', message: `CIDR 형식 오류: ${p}` });
        else if (!n.allowed_prefixes.some((a) => inside(p, a))) errs.push({ kind: 'egress_rule', id: r.id, field: 'match', message: `${p}는 출구 노드 ${v}의 허용 범위 밖입니다.` });
      }
    }
    for (const s of r.apply_to) if (s.kind === 'group' && !m.groups.some((g) => g.id === s.id)) errs.push({ kind: 'egress_rule', id: r.id, field: 'apply_to', message: `없는 그룹: ${s.id}` });
  }
  for (const a of m.access) for (const s of a.from) if (s.kind === 'group' && !m.groups.some((g) => g.id === s.id)) errs.push({ kind: 'access', id: a.id, field: 'from', message: `없는 그룹: ${s.id}` });
  return errs;
}

function warnings(m: Model): Warning[] {
  const out: Warning[] = [];
  const on = m['egress-rules'].filter((r) => r.enabled !== false);
  for (let i = 0; i < on.length; i++) for (let j = i + 1; j < on.length; j++) {
    const a = on[i], b = on[j];
    if (a.priority !== b.priority) continue;
    for (const pa of a.match) for (const pb of b.match) {
      if (inside(pa, pb) || inside(pb, pa)) out.push({ code: 'egress_overlap', kind: 'egress_rule', ids: [a.id, b.id], message: `규칙 ${a.id}와 ${b.id}의 목적지(${pa}, ${pb})가 같은 우선순위에서 겹칩니다.` });
    }
  }
  return out;
}

/** 기기마다 받는 출구 경로 한 줄들(mesh-policy 흉내). */
function routes(m: Model, d: ConsoleDevice): Map<string, string> {
  const out = new Map<string, string>();
  const rules = m['egress-rules'].filter((r) => r.enabled !== false && r.apply_to.some((s) => selects(m, s, d))).sort((a, b) => a.priority - b.priority);
  for (const r of rules) for (const p of r.match) {
    const via = r.via.map((v) => m['egress-nodes'].find((n) => n.id === v)?.device ?? v);
    out.set(`${r.id}|${p}`, `${p} → ${via.join(', ')} 로 나감 (규칙 ${r.id}, 장애 시 ${r.on_failure ?? 'block'})`);
  }
  return out;
}

function policyDiff(before: Model, after: Model, devices: ConsoleDevice[]): Preview['policy'] {
  const devs: DeviceDiff[] = [];
  const bucket = new Map<string, { device_ids: string[]; lines: string[] }>();
  for (const d of devices) {
    const a = routes(before, d), b = routes(after, d);
    const added = [...b].filter(([k]) => !a.has(k)).map(([, v]) => `+ ${v}`);
    const removed = [...a].filter(([k]) => !b.has(k)).map(([k]) => `− ${k.split('|')[1]} 출구 경로 해제 (규칙 ${k.split('|')[0]})`);
    if (!added.length && !removed.length) continue;
    devs.push({
      device_id: d.device_id, name: d.name, user_sub: d.user_sub,
      added: added.map((l) => ({ kind: 'route', rule_id: '', priority: 0, prefix: l, via: [], on_failure: 'block' })),
      removed: removed.map((l) => ({ kind: 'route', rule_id: '', priority: 0, prefix: l, via: [], on_failure: 'block' })),
    });
    const lines = [...added, ...removed];
    const key = lines.join('\n');
    const g = bucket.get(key) ?? { device_ids: [], lines };
    g.device_ids.push(d.device_id);
    bucket.set(key, g);
  }
  return { affected: devs.length, devices: devs, groups: [...bucket.values()].sort((x, y) => y.device_ids.length - x.device_ids.length) };
}

export class MockApi implements ConsoleApi {
  private m: Model = {
    users: seedUsers(), groups: seedGroups(), sites: seedSites(), subnets: seedSubnets(), services: seedServices(),
    access: seedAccess(), 'egress-nodes': seedNodes(), 'egress-rules': seedRules(),
  };
  private devs: ConsoleDevice[] = seedDevices(this.m.users, Number(params.get('devices')) || 57);
  private auditLog: AuditEntry[] = seedAudit();
  private generation = 147;
  private listeners = new Set<(e: LiveEvent) => void>();
  private stage: 'none' | 'restricted' | 'full' = 'none';
  private lost: ((why: SessionLost) => void) | null = null;
  private timer: ReturnType<typeof setTimeout> | undefined;

  // ── 로그인 ──
  onSessionLost(fn: (why: SessionLost) => void) { this.lost = fn; }
  private resp(name: string, o: Partial<LoginResponse> = {}): LoginResponse {
    const full = !o.mfa_required && !o.mfa_setup_required && !o.admin?.require_password_change;
    this.stage = full ? 'full' : 'restricted';
    if (full) {
      clearTimeout(this.timer);
      const secs = Number(params.get('session')) || 3600;
      this.timer = setTimeout(() => { this.stage = 'none'; this.lost?.('expired'); }, secs * 1000);
    }
    return {
      token: 'mock', expires_in: 3600, mfa_required: false, mfa_setup_required: false, ...o,
      ...o,
      admin: { admin_id: name, name, email: '', role: name === 'ops' ? 'ADMIN' : 'SUPER_ADMIN', enabled: true, require_password_change: false, ...o.admin },
    };
  }
  private user = 'admin';
  /** 로그인 세션(쿠키 흉내) */
  private signedIn: string | null = null;
  private roleOf(name: string): AdminRole | null {
    const u = this.ssoUsers.find((x) => x.username === name);
    if (u) return adminRoleOf(u.roles);
    if (name === 'ops') return 'ADMIN';
    return name === 'admin' || name === 'init' || name === 'mfa' ? 'SUPER_ADMIN' : null;
  }
  async signIn(r: SignInRequest) {
    await delay(200);
    this.logout();
    if (!r.username.trim() || !r.password) throw new ApiFailure(401, 'invalid_credentials', '아이디 또는 비밀번호가 일치하지 않습니다.');
    const name = r.username.trim();
    if (name === 'init' && !this.changed.has(name)) throw new ApiFailure(401, 'password_expired', '비밀번호가 만료되었습니다. 비밀번호를 변경한 뒤 다시 로그인하세요.');
    if (name === 'mfa' && !/^\d{6}$/.test(r.mfa_code ?? '')) {
      throw new ApiFailure(401, r.mfa_code ? 'invalid_mfa_code' : 'mfa_required', '인증 앱의 6자리 코드를 입력하세요.');
    }
    this.signedIn = name;
    const redirect = r.client_id && r.redirect_uri ? `${r.redirect_uri}?code=mock-code${r.state ? `&state=${encodeURIComponent(r.state)}` : ''}` : undefined;
    return { redirect, name, username: name };
  }
  private changed = new Set<string>();
  async changeUserPassword(username: string, _c: string, next: string) {
    await delay(200);
    if (next.length < 8) throw new ApiFailure(400, 'weak_password', '새 비밀번호는 8자 이상이어야 합니다.');
    this.changed.add(username);
  }
  async consoleSession() {
    await delay(100);
    if (!this.signedIn) throw new ApiFailure(401, 'session_required', '로그인이 필요합니다.');
    const role = this.roleOf(this.signedIn);
    if (!role) throw new ApiFailure(403, 'not_admin', '관리자 권한이 없는 계정입니다.');
    this.user = this.signedIn;
    return this.resp(this.user, { admin: { role } as never });
  }
  async signOut() { this.logout(); this.signedIn = null; }
  async downloads() {
    await delay(80);
    const now = Math.floor(Date.now() / 1000);
    return [
      { name: 'sumunjang-0.1.0.pkg', os: 'macos' as const, size: 48_234_112, modified: now - 86400, url: '/api/v1/downloads/sumunjang-0.1.0.pkg' },
      { name: 'sumunjang-setup-0.1.0.exe', os: 'windows' as const, size: 41_900_544, modified: now - 86400, url: '/api/v1/downloads/sumunjang-setup-0.1.0.exe' },
    ];
  }
  logout() { this.stage = 'none'; clearTimeout(this.timer); }
  private need() { if (this.stage !== 'full') throw new ApiFailure(401, 'unauthorized', '관리자 로그인이 필요합니다.'); }

  async serverInfo() { return { product: 'sumunjang-server', version: '0.1.0-mock', protocol_version: 1 }; }

  // ── 콘솔 전용 ──
  private withRoles(d: ConsoleDevice): ConsoleDevice {
    return {
      ...d,
      egress_nodes: this.m['egress-nodes'].filter((n) => n.device === d.device_id).map((n) => n.id),
      router_of: this.m.sites.filter((s) => s.router === d.device_id).map((s) => s.id),
    };
  }
  async summary(): Promise<Summary> {
    await delay(120); this.need();
    const byId = new Map(this.devs.map((d) => [d.device_id, d]));
    return {
      version: '0.1.0-mock',
      generation: this.generation,
      devices: { total: this.devs.length, online: this.devs.filter((d) => d.online).length },
      users: { total: this.m.users.length, active: this.m.users.filter((u) => u.active !== false).length },
      counts: { groups: this.m.groups.length, sites: this.m.sites.length, subnets: this.m.subnets.length, services: this.m.services.length, access: this.m.access.length, egress_rules: this.m['egress-rules'].length },
      egress_nodes: this.m['egress-nodes'].map((n) => {
        const d = byId.get(n.device);
        return { id: n.id, device: n.device, device_name: d?.name ?? null, registered: !!d, online: !!d?.online, allowed_prefixes: n.allowed_prefixes, rules: this.m['egress-rules'].filter((r) => r.via.includes(n.id)).length, description: n.description ?? '' };
      }),
      warnings: warnings(this.m),
      recent: clone(this.auditLog.slice(0, 8)),
    };
  }
  async devices(q?: ListQuery) { await delay(80); this.need(); return page(this.devs.map((d) => this.withRoles(d)), q, 5000); }
  async device(id: string) {
    await delay(60); this.need();
    const d = this.devs.find((x) => x.device_id === id);
    if (!d) throw new ApiFailure(404, 'not_found', '기기를 찾을 수 없습니다.');
    return clone(this.withRoles(d));
  }
  async deleteDevice(id: string) {
    await delay(150); this.need();
    const before = this.devs.length;
    this.devs = this.devs.filter((d) => d.device_id !== id);
    if (this.devs.length === before) throw new ApiFailure(404, 'not_found', '기기를 찾을 수 없습니다.');
    this.emitDevices([], [id]);
  }
  async remoteAudit(q?: ListQuery): Promise<Page<RemoteAuditEntry>> {
    await delay(80); this.need();
    const [a, b] = this.devs;
    const at = Math.floor(Date.now() / 1000);
    const row = (id: number, event: RemoteAuditEntry['event'], reason = ''): RemoteAuditEntry => ({
      id, at: at - (4 - id) * 60, event, reason, user_sub: 'kim', user_name: '김하나', from_device: a.device_id, from_name: a.name, to_device: b.device_id, to_name: b.name,
    });
    return { items: [row(3, 'refused', 'not_allowed'), row(2, 'redeemed'), row(1, 'issued')], total: 3, offset: q?.offset ?? 0, limit: q?.limit ?? 100 };
  }
  private available = [
    { os: 'macos' as const, channel: 'stable', version: '0.2.0', published_at: Math.floor(Date.now() / 1000) - 7200, expired: false, notes: '원격 접속 안정성 개선' },
    { os: 'windows' as const, channel: 'stable', version: '0.2.0', published_at: Math.floor(Date.now() / 1000) - 7200, expired: false, notes: '' },
  ];
  private rollouts: Rollout[] = [];
  async updates(): Promise<UpdatesOverview> {
    await delay(80); this.need();
    const devices = this.devs.map((d, i): DeviceUpdateView => {
      const old = i % 11 === 5; // 중앙 배포를 모르는 옛 agent
      const r = old ? undefined : this.rollouts.find((x) => !x.stopped_at && x.os === d.os && (!x.device_ids.length || x.device_ids.includes(d.device_id)));
      const step = r ? (d.online ? (['done', 'in_progress', 'done', 'failed'] as const)[i % 4] : 'pending') : null;
      const version = step === 'done' && r ? r.version : '0.1.0';
      const state = step === 'done' ? 'installed' : step === 'in_progress' ? 'downloading' : step === 'failed' ? 'failed' : 'idle';
      return {
        device_id: d.device_id, name: d.name, os: d.os, online: d.online, version,
        update: old ? null : { agent_version: version, channel: 'stable', state, rollout_id: r?.id ?? null, detail: step === 'failed' ? '이 빌드에는 릴리스 공개키가 없어 업데이트를 확인할 수 없습니다' : '', updated_at: Math.floor(Date.now() / 1000) },
        rollout_id: r?.id ?? null, progress: step,
      };
    });
    const rollouts = this.rollouts.map((r) => {
      const of = devices.filter((d) => d.rollout_id === r.id);
      const n = (p: DeviceUpdateView['progress']) => of.filter((d) => d.progress === p).length;
      return { ...r, counts: r.stopped_at ? null : { total: of.length, pending: n('pending'), in_progress: n('in_progress'), done: n('done'), failed: n('failed') } };
    });
    return clone({ available: this.available, rollouts, devices });
  }
  async startRollout(r: NewRollout) {
    await delay(150); this.need();
    const a = this.available.find((x) => x.os === r.os && x.channel === r.channel);
    if (a?.version !== r.version) throw new ApiFailure(409, 'version_changed', '올려 둔 업데이트가 다릅니다. 새로 고친 뒤 다시 시작하세요.');
    const now = Math.floor(Date.now() / 1000);
    for (const x of this.rollouts) if (!x.stopped_at && x.os === r.os && x.channel === r.channel) { x.stopped_at = now; x.stopped_by = this.user; }
    const made: Rollout = { ...r, id: this.rollouts.length + 1, created_by: this.user, created_at: now, stopped_by: null, stopped_at: null };
    this.rollouts.unshift(made);
    return clone(made);
  }
  async stopRollout(id: number) {
    await delay(150); this.need();
    const r = this.rollouts.find((x) => x.id === id && !x.stopped_at);
    if (!r) throw new ApiFailure(404, 'not_found', '진행 중인 배포가 아닙니다.');
    r.stopped_at = Math.floor(Date.now() / 1000); r.stopped_by = this.user;
  }
  async expireUser(sub: string) {
    await delay(150); this.need();
    const gone = this.devs.filter((d) => d.user_sub === sub).map((d) => d.device_id);
    this.devs = this.devs.filter((d) => d.user_sub !== sub);
    if (gone.length) this.emitDevices([], gone);
    return { expired: gone.length };
  }

  // ── 기준정보 ──
  async list<S extends Seg>(seg: S, q?: ListQuery): Promise<Page<Segs[S]>> { await delay(80); this.need(); return page(this.m[seg] as Segs[S][], q); }
  async get<S extends Seg>(seg: S, id: string): Promise<Segs[S]> {
    await delay(60); this.need();
    const x = (this.m[seg] as Segs[S][]).find((e) => idOf(seg, e as object) === id);
    if (!x) throw new ApiFailure(404, 'not_found', `${KIND_OF[seg]} ${id}이(가) 없습니다.`);
    return clone(x);
  }
  async groupPreview(r: GroupPreviewRequest): Promise<GroupPreview> {
    await delay(120); this.need();
    const p = parseExpr(r.match);
    const attrs = [...new Set(this.m.users.flatMap((u) => Object.keys(u.attributes ?? {})))].sort();
    if (!p.ok) {
      return { valid: false, error: { message: `조건식 오류(${p.error.code}${p.error.detail ? `: ${p.error.detail}` : ''})`, start: p.error.pos, end: p.error.end }, identifiers: [], available_attributes: attrs, member_count: 0, members: [], added: [], removed: [], eval_errors: [] };
    }
    const now = members(this.m, { match: r.match, expires_field: r.expires_field ?? null });
    const old = r.id ? this.m.groups.find((g) => g.id === r.id) : undefined;
    const before = old ? members(this.m, old) : [];
    return {
      valid: true, error: null, identifiers: p.attrs, available_attributes: attrs, member_count: now.length, members: now.slice(0, 500),
      added: old ? now.filter((s) => !before.includes(s)) : [], removed: old ? before.filter((s) => !now.includes(s)) : [], eval_errors: [],
    };
  }
  async groupMembers(id: string, q?: ListQuery) {
    const g = await this.get('groups', id);
    const subs = members(this.m, g);
    return page(this.m.users.filter((u) => subs.includes(u.sub)), q);
  }

  private applyTo(m: Model, changes: Change[]): Applied[] {
    const out: Applied[] = [];
    for (const c of changes) {
      const seg = SEG_OF[c.kind];
      const table = m[seg] as object[];
      if (c.op === 'delete') {
        const i = table.findIndex((x) => idOf(seg, x) === c.id);
        if (i < 0) throw new ApiFailure(404, 'not_found', `${c.kind} ${c.id}이(가) 없습니다.`);
        out.push({ kind: c.kind, id: c.id, action: 'delete', before: table[i], after: null });
        table.splice(i, 1);
        continue;
      }
      const id = idOf(seg, c.data);
      if (!id) throw new ApiFailure(400, 'bad_request', 'ID가 없습니다.');
      const i = table.findIndex((x) => idOf(seg, x) === id);
      if (c.op === 'create' && i >= 0) throw new ApiFailure(409, 'already_exists', `${c.kind} ${id}이(가) 이미 있습니다.`);
      if (c.op === 'update' && i < 0) throw new ApiFailure(404, 'not_found', `${c.kind} ${id}이(가) 없습니다.`);
      const data = clone(c.data);
      if (i >= 0) {
        if (JSON.stringify(table[i]) === JSON.stringify(data)) continue;
        out.push({ kind: c.kind, id, action: 'update', before: table[i], after: data });
        table[i] = data;
      } else {
        out.push({ kind: c.kind, id, action: 'create', before: null, after: data });
        table.push(data);
      }
    }
    return out;
  }

  async previewChanges(changes: Change[]): Promise<Preview> {
    await delay(250); this.need();
    const after = clone(this.m);
    const changed = this.applyTo(after, clone(changes));
    const errors = validate(after);
    const membership = after.groups.concat(this.m.groups.filter((g) => !after.groups.some((x) => x.id === g.id))).map((g) => {
      const a = after.groups.find((x) => x.id === g.id), b = this.m.groups.find((x) => x.id === g.id);
      const now = a ? members(after, a) : [], was = b ? members(this.m, b) : [];
      return { group: g.id, added: now.filter((s) => !was.includes(s)), removed: was.filter((s) => !now.includes(s)) };
    }).filter((x) => x.added.length || x.removed.length);
    return {
      valid: errors.length === 0, base_generation: this.generation, errors, warnings: warnings(after), changed, membership,
      policy: errors.length ? { affected: 0, devices: [], groups: [] } : policyDiff(this.m, after, this.devs),
    };
  }

  async applyChanges(changes: Change[], expected?: number): Promise<DirApplyResult> {
    await delay(300); this.need();
    if (expected !== undefined && expected !== this.generation) {
      throw new ApiFailure(409, 'generation_mismatch', '그 사이 다른 변경이 저장되었습니다. 다시 미리보기 하세요.', { expected, actual: this.generation });
    }
    const after = clone(this.m);
    const changed = this.applyTo(after, clone(changes));
    const errors = validate(after);
    if (errors.length) throw new ApiFailure(422, 'validation_failed', `검증 오류 ${errors.length}건`, { errors });
    if (!changed.length) return { generation: this.generation, changed, warnings: warnings(after) };
    this.m = after;
    this.generation++;
    const at = Math.floor(Date.now() / 1000);
    for (const c of changed) this.auditLog.unshift({ seq: (this.auditLog[0]?.seq ?? 0) + 1, at, actor: this.user, generation: this.generation, kind: c.kind, entity_id: c.id, action: c.action, before: c.before, after: c.after });
    this.emit({ type: 'generation', generation: this.generation });
    return { generation: this.generation, changed, warnings: warnings(after) };
  }

  async check() { await delay(80); this.need(); return { generation: this.generation, warnings: warnings(this.m) }; }

  async simulate(r: SimulateRequest): Promise<RouteTrace> {
    await delay(120); this.need();
    const d = this.devs.find((x) => x.device_id === r.device_id);
    if (!d) throw new ApiFailure(404, 'not_found', '기기를 찾을 수 없습니다.');
    if (!/^[0-9a-f.:]+$/i.test(r.dst.trim())) throw new ApiFailure(400, 'bad_request', `주소 형식 오류: ${r.dst}`);
    const node = (id: string): EgressNode | undefined => this.m['egress-nodes'].find((n) => n.id === id);
    const online = (dev: string) => !!this.devs.find((x) => x.device_id === dev)?.online;
    const hits = this.m['egress-rules']
      .flatMap((rule) => rule.match.filter((p) => { const c = parseCidr(p); return c.ok && containsIp(c.value, r.dst.trim()); }).map((p) => ({ rule, p, bits: Number(p.split('/')[1]) })))
      .sort((a, b) => a.rule.priority - b.rule.priority || b.bits - a.bits);
    const trace: RouteTrace = { device_id: d.device_id, dst: r.dst.trim(), generation: this.generation, rules: [], decision: { kind: 'direct', reason: '맞는 출구 규칙이 없어 기기에서 바로 나갑니다.' }, fallback: [] };
    let chosen: { rule: EgressRule } | null = null;
    for (const h of hits) {
      const base = { rule_id: h.rule.id, priority: h.rule.priority, matched_prefix: h.p };
      if (chosen) { trace.rules.push({ ...base, outcome: 'lost', reason: `우선순위가 더 높은 규칙 ${chosen.rule.id}가 이깁니다.` }); continue; }
      if (h.rule.enabled === false) { trace.rules.push({ ...base, outcome: 'disabled', reason: '꺼진 규칙입니다.' }); continue; }
      if (!h.rule.apply_to.some((s) => selects(this.m, s, d))) { trace.rules.push({ ...base, outcome: 'not_applied', reason: '이 기기는 규칙 대상이 아닙니다.' }); continue; }
      trace.rules.push({ ...base, outcome: 'selected', reason: '이 규칙을 씁니다.' });
      chosen = h;
    }
    if (chosen) {
      const rule = chosen.rule;
      trace.fallback = rule.via.map((v, i) => {
        const n = node(v);
        const last = i === rule.via.length - 1;
        return { node_id: v, device_id: n?.device ?? null, online: !!n && online(n.device), on_down: rule.on_failure === 'next' && !last ? `다음 노드 ${rule.via[i + 1]}(으)로 넘김` : rule.on_failure === 'direct' ? '기기에서 바로 나감' : '차단' };
      });
      const up = trace.fallback.find((f, i) => f.online && (i === 0 || rule.on_failure === 'next'));
      if (up) {
        const n = node(up.node_id)!;
        trace.decision = { kind: 'via', rule_id: rule.id, node_id: n.id, device_id: n.device, snat: n.nat !== false, reason: up === trace.fallback[0] ? `${n.id}(으)로 나갑니다.` : `앞 노드가 꺼져 ${n.id}(으)로 넘깁니다.` };
      } else if (rule.on_failure === 'direct') {
        trace.decision = { kind: 'direct', reason: '출구 노드가 모두 꺼져 기기에서 바로 나갑니다(장애 시 직접).' };
      } else {
        trace.decision = { kind: 'blocked', rule_id: rule.id, reason: '출구 노드가 꺼져 있어 차단합니다.' };
      }
    }
    return trace;
  }

  async audit(q?: AuditQuery) {
    await delay(100); this.need();
    const rows = this.auditLog.filter((a) => (!q?.kind || a.kind === q.kind) && (!q?.entity_id || a.entity_id === q.entity_id));
    return page(rows, q);
  }

  // ── SSO 관리 ──
  private sso = {
    apps: seedApps(), audit: seedSsoAudit(), config: seedSsoConfig(),
    keys: { active: { kid: 'k-0002', created_at: Math.floor(Date.now() / 1000) - 86400 * 20 }, retired: [{ kid: 'k-0001', retired_at: Math.floor(Date.now() / 1000) - 86400 * 20 }] },
    locks: [
      { scope: 'ip', key: '203.0.113.9', failures: 12, locked: true, retry_after_secs: 540 },
      { scope: 'account', key: 'user:bob', failures: 3, locked: false, retry_after_secs: 0 },
    ] as LoginLock[],
    sessions: [
      { user_sub: 'alice', username: 'alice', name: 'Alice Kim', client_id: 'sumunjang-app', elapsed_secs: 3600 * 5 },
      { user_sub: 'bob', username: 'bob', name: 'Bob Lee', client_id: 'sumunjang-app', elapsed_secs: 600 },
      { user_sub: 'alice', username: 'alice', name: 'Alice Kim', client_id: 'sumunjang-web-wiki', elapsed_secs: 7200 },
    ] as ActiveSession[],
    scim: ['hr-sync'],
    mfaEnrolled: new Set(['admin']),
  };
  private superOnly() {
    this.need();
    if (this.user === 'ops') throw new ApiFailure(403, 'forbidden', 'SUPER_ADMIN 권한이 필요합니다.');
  }
  private log(event_type: string, username: string, detail: string) {
    const id = (this.sso.audit[0]?.id ?? 0) + 1;
    this.sso.audit.unshift({ id, created_at: new Date().toISOString().slice(0, 19).replace('T', ' '), event_type, username, sub_id: username, detail });
  }
  private secret = () => `ksec_mock_${Math.random().toString(36).slice(2, 14)}`;

  async apps() { this.need(); await delay(150); return clone(this.sso.apps); }
  async createApp(app: Partial<SsoApp>) {
    this.need(); await delay(150);
    const id = app.client_id?.trim() || `sumunjang-${app.app_type ?? 'web'}-${Math.random().toString(36).slice(2, 8)}`;
    const saved = { ...(seedApps()[0]), ...app, client_id: id, client_secret: app.client_secret?.trim() || this.secret(), created_at: new Date().toISOString() } as SsoApp;
    const i = this.sso.apps.findIndex((a) => a.client_id === id);
    if (i >= 0) this.sso.apps[i] = saved; else this.sso.apps.push(saved);
    this.log('SSO_APP_UPSERT', 'ADMIN', `name=${saved.app_name}`);
    return clone(saved);
  }
  async updateApp(id: string, app: SsoApp) {
    this.need(); await delay(150);
    const i = this.sso.apps.findIndex((a) => a.client_id === id);
    if (i < 0) throw new ApiFailure(400, 'app_error', `등록되지 않은 앱: ${id}`);
    if ((app.backchannel_logout_uri ?? '') !== (this.sso.apps[i].backchannel_logout_uri ?? '') && this.user === 'ops') throw new ApiFailure(403, 'forbidden', 'backchannel_logout_uri는 SUPER_ADMIN만 변경할 수 있습니다.');
    this.sso.apps[i] = { ...app, client_secret: app.client_secret.trim() || this.secret() };
    this.log('SSO_APP_UPSERT', 'ADMIN', `name=${app.app_name}`);
    return clone(this.sso.apps[i]);
  }
  async deleteApp(id: string) { this.need(); await delay(100); this.sso.apps = this.sso.apps.filter((a) => a.client_id !== id); this.log('SSO_APP_DELETE', 'ADMIN', id); }
  async rotateAppSecret(id: string) {
    this.need(); await delay(100);
    const a = this.sso.apps.find((x) => x.client_id === id);
    if (!a) throw new ApiFailure(400, 'app_error', `등록되지 않은 앱: ${id}`);
    a.client_secret = this.secret();
    this.log('SSO_APP_SECRET_ROTATED', 'ADMIN', id);
    return clone(a);
  }
  async issueAppKey(r: IssueKeyRequest) {
    this.need(); await delay(80);
    return { client_id: `${r.client_id_prefix || `sumunjang-${r.app_type ?? 'web'}`}-${Math.random().toString(36).slice(2, 8)}`, client_secret: this.secret(), key_format: r.key_format ?? 'ksec', issued_at: new Date().toISOString() };
  }

  async accounts() {
    this.need(); await delay(120);
    return {
      external_db: false,
      users: this.ssoUsers.map((u) => ({
        sub: u.sub, username: u.username, name: u.name, email: u.email, department: u.department, roles: u.roles,
        admin_role: adminRoleOf(u.roles),
        require_password_change: false,
      })),
    };
  }
  async admins() {
    const { users } = await this.accounts();
    return users.filter((u) => u.admin_role).map((u) => ({ admin_id: u.username, name: u.name, email: u.email, role: u.admin_role!, enabled: true, require_password_change: false }));
  }
  async setRole(username: string, role: AdminRole | 'USER') {
    this.superOnly(); await delay(100);
    const u = this.ssoUsers.find((x) => x.username === username);
    if (!u) throw new ApiFailure(404, 'user_not_found', '그 아이디의 사용자가 없습니다.');
    const supers = this.ssoUsers.filter((x) => adminRoleOf(x.roles) === 'SUPER_ADMIN' && x.username !== username).length;
    if (adminRoleOf(u.roles) === 'SUPER_ADMIN' && role !== 'SUPER_ADMIN' && supers === 0) throw new ApiFailure(400, 'last_super_admin', '마지막 SUPER_ADMIN 계정은 강등할 수 없습니다.');
    u.roles = [...(role === 'USER' ? [] : [STORED[role]]), ...u.roles.filter((r) => r !== STORED.ADMIN && r !== STORED.SUPER_ADMIN)];
    this.log('USER_ROLE_CHANGED', this.user, username);
  }

  async ssoAudit(q: SsoAuditQuery = {}) {
    this.need(); await delay(150);
    const lc = (v?: string) => v?.trim().toLowerCase() || '';
    const rows = this.sso.audit.filter((e) =>
      (!q.event_type || e.event_type === q.event_type) &&
      (!lc(q.username) || e.username.toLowerCase() === lc(q.username) || e.sub_id.toLowerCase() === lc(q.username)) &&
      (!q.from || e.created_at >= q.from) && (!q.to || e.created_at <= (q.to.length === 10 ? `${q.to} 23:59:59` : q.to)) &&
      (!lc(q.q) || [e.event_type, e.username, e.sub_id, e.detail].some((f) => f.toLowerCase().includes(lc(q.q)))));
    const offset = q.offset ?? 0, limit = Math.min(Math.max(q.limit ?? 100, 1), 500);
    return { items: clone(rows.slice(offset, offset + limit)), total: rows.length, offset, limit };
  }

  async ssoConfig() { this.need(); await delay(150); return clone(this.sso.config); }
  async saveSsoConfig(cfg: SsoConfig) { this.superOnly(); await delay(200); this.sso.config = clone(cfg); this.log('CONFIG_UPDATED', this.user, 'console'); }

  async signingKeys() {
    this.need(); await delay(100);
    const ret = 86400 * 30;
    return { active: { ...this.sso.keys.active }, retired: this.sso.keys.retired.map((r) => ({ ...r, expires_at: r.retired_at + ret })), retired_key_retention_secs: ret, persistent: true };
  }
  async rotateSigningKey() {
    this.superOnly(); await delay(150);
    const old = this.sso.keys.active.kid;
    const kid = `k-${String(Number(old.slice(2)) + 1).padStart(4, '0')}`;
    this.sso.keys.retired.push({ kid: old, retired_at: Math.floor(Date.now() / 1000) });
    this.sso.keys.active = { kid, created_at: Math.floor(Date.now() / 1000) };
    this.log('KEY_ROTATED', 'ADMIN', `previous=${old}`);
    return { active_kid: kid, retired_kid: old };
  }
  async purgeSigningKey(kid: string) {
    this.superOnly(); await delay(100);
    if (!this.sso.keys.retired.some((r) => r.kid === kid)) throw new ApiFailure(404, 'not_found', '폐기 대기 중인 해당 kid가 없습니다(활성 키는 폐기할 수 없습니다).');
    this.sso.keys.retired = this.sso.keys.retired.filter((r) => r.kid !== kid);
  }

  async loginLocks() { this.need(); await delay(100); return clone(this.sso.locks); }
  async unlock(scope: string, key: string) {
    this.need(); await delay(80);
    const n = this.sso.locks.length;
    this.sso.locks = this.sso.locks.filter((l) => !(l.scope === scope && l.key === key));
    if (n === this.sso.locks.length) throw new ApiFailure(404, 'not_found', '해당 잠금 항목이 없습니다.');
  }
  async activeSessions() { this.need(); await delay(100); return clone(this.sso.sessions); }
  async revokeSessions(r: RevokeSessions) {
    this.need(); await delay(120);
    const hit = (s: ActiveSession) => r.revoke_all || ((!r.user_sub || s.user_sub === r.user_sub) && (!r.client_id || s.client_id === r.client_id) && (!!r.user_sub || !!r.client_id));
    const n = this.sso.sessions.filter(hit).length;
    this.sso.sessions = this.sso.sessions.filter((s) => !hit(s));
    return { revoked_sessions: n };
  }
  async resetUserMfa(username: string) { this.superOnly(); await delay(80); this.log('USER_MFA_RESET', 'ADMIN', username); }
  async expireUserPassword(username: string) { this.superOnly(); await delay(80); this.log('PASSWORD_EXPIRED_BY_ADMIN', 'ADMIN', username); }

  async scimTokens() { this.need(); await delay(80); return { enabled: true, tokens: this.sso.scim.map((name) => ({ name })), base_url: `${typeof location !== "undefined" ? location.origin : ""}/scim/v2` }; }
  async createScimToken(name: string) {
    this.superOnly(); await delay(100);
    const n = name.trim();
    if (!n || n.length > 64) throw new ApiFailure(400, 'invalid_name', '토큰 이름이 올바르지 않습니다.');
    if (this.sso.scim.some((x) => x.toLowerCase() === n.toLowerCase())) throw new ApiFailure(409, 'exists', '같은 이름의 토큰이 이미 있습니다.');
    this.sso.scim.push(n);
    return { name: n, token: `kscim_${Math.random().toString(36).slice(2)}` };
  }
  async deleteScimToken(name: string) { this.superOnly(); await delay(80); this.sso.scim = this.sso.scim.filter((x) => x !== name); }

  // ── SSO 도구 ──
  private ssoUsers: SsoUser[] = [
    { sub: 'E0001', username: 'admin', name: '시스템 관리자', email: 'admin@example.com', department: '정보보안팀', roles: [STORED.SUPER_ADMIN], attributes: {} },
    { sub: 'E0002', username: 'ops', name: '운영 담당', email: 'ops@example.com', department: '운영팀', roles: [STORED.ADMIN, 'USER'], attributes: {} },
    { sub: 'E1001', username: 'gildong', name: '홍길동', email: 'gildong@example.com', department: '개발팀', roles: ['USER'], attributes: { title: '책임' } },
    { sub: 'E1002', username: 'younghee', name: '김영희', email: 'younghee@example.com', department: '운영팀', roles: ['USER', STORED.ADMIN], attributes: { title: '선임' } },
  ];
  private prefs: NotificationPrefs = {
    toast_enabled: true, feed_enabled: true,
    levels: { error: true, warning: true, success: true, info: true },
    categories: { lifecycle: true, security: true, tunnel: true, session: true, audit: true, apps: true, config: true, admins: true, users: true },
    category_levels: {},
  };
  private snapVersion = 3;
  async diagnose(kind: DiagKind, body: Record<string, unknown>) {
    if (kind === 'db-connection' || kind === 'smtp') this.superOnly(); else this.need();
    await delay(200);
    if (kind === 'hash') return { sha256_hex: 'mock', input_len: String(body.input ?? '').length };
    if (kind === 'auth') {
      const u = this.ssoUsers.find((x) => x.username === body.username);
      return u ? { success: true, elapsed_ms: 3, user: u } : { success: false, elapsed_ms: 2, error: '아이디 또는 비밀번호가 올바르지 않습니다.' };
    }
    return { kind, steps: [{ step: 'config', ok: true, detail: 'mock 설정을 읽었습니다.' }, { step: 'connect', ok: kind !== 'ldap', detail: kind === 'ldap' ? 'mock: LDAP 서버가 없습니다.' : '연결 성공' }] };
  }
  async ssoOverview() {
    this.need(); await delay(120);
    return {
      server_info: { issuer: 'https://mesh.example/', snapshot_version: this.snapVersion, total_active_users: this.ssoUsers.length, db_driver: 'sqlite' },
      users: clone(this.ssoUsers),
      active_tunnels: [{ tunnel_id: 't-1', user_sub: 'E1001', username: 'gildong', name: '홍길동', department: '개발팀', client_ip: '10.0.0.21' }],
    };
  }
  async syncStatus() { this.need(); await delay(60); return { snapshot_version: this.snapVersion, loaded_at_iso: new Date().toISOString(), total_active_users: this.ssoUsers.length }; }
  async createSsoUser(u: NewSsoUser) {
    this.superOnly(); await delay(150);
    if (!/^[A-Za-z0-9._@-]{1,64}$/.test(u.username.trim())) throw new ApiFailure(400, 'invalid_request', '아이디는 영문·숫자와 . _ - @만 쓸 수 있습니다.');
    if (u.password.length < 8) throw new ApiFailure(400, 'weak_password', '비밀번호는 8자 이상이어야 합니다.');
    if (this.ssoUsers.some((x) => x.username.toLowerCase() === u.username.trim().toLowerCase())) throw new ApiFailure(409, 'user_exists', '같은 아이디의 사용자가 이미 있습니다(사용 중지된 사용자 포함).');
    const sub = `U-${Math.random().toString(16).slice(2, 14).toUpperCase()}`;
    this.ssoUsers.push({ sub, username: u.username.trim(), name: u.name.trim(), email: u.email ?? '', department: u.department ?? '', roles: u.roles, attributes: {} });
    this.snapVersion++;
    return { sub, username: u.username.trim() };
  }  async deleteSsoUser(username: string) {
    this.superOnly(); await delay(150);
    const i = this.ssoUsers.findIndex((x) => x.username.toLowerCase() === username.trim().toLowerCase());
    if (i < 0) throw new ApiFailure(404, 'user_not_found', '그 아이디의 사용자가 없습니다.');
    const [u] = this.ssoUsers.splice(i, 1);
    this.snapVersion++;
    return { sub: u.sub, username: u.username, sessions_ended: 0 };
  }

  async syncUsers(r: UserSyncRequest) {
    this.superOnly(); await delay(200);
    if (!Array.isArray(r.users)) throw new ApiFailure(400, 'sync_error', 'users가 배열이 아닙니다.');
    this.snapVersion++;
    return { status: 'ok', sync_mode: r.sync_mode, snapshot_version: this.snapVersion, total_active_users: this.ssoUsers.length, elapsed_ms: 5, message: `mock 동기화(${r.users.length}건)` };
  }
  private sqlKind(sql: string) { return sql.trim().split(/\s+/)[0]?.toUpperCase() ?? ''; }
  async previewSql(sql: string): Promise<SqlPreview> {
    this.superOnly(); await delay(150);
    const parts = sql.split(';').map((x) => x.trim()).filter(Boolean);
    if (!parts.length) throw new ApiFailure(400, 'sql_error', 'SQL이 비어 있습니다.');
    if (parts.some((p) => ['BEGIN', 'COMMIT', 'ROLLBACK', 'ATTACH'].includes(this.sqlKind(p)))) throw new ApiFailure(400, 'sql_error', '트랜잭션 제어문·ATTACH는 쓸 수 없습니다.');
    const readonly = parts.every((p) => ['SELECT', 'PRAGMA', 'WITH'].includes(this.sqlKind(p)));
    if (readonly && parts.length > 1) throw new ApiFailure(400, 'sql_error', '조회는 한 번에 한 문장만 실행할 수 있습니다.');
    const statements = readonly ? [] : parts.map((p) => ({ kind: this.sqlKind(p), sql: p.slice(0, 200), changes: this.sqlKind(p) === 'CREATE' ? 0 : 2 }));
    return { readonly, statements, total_changes: statements.reduce((a, b) => a + b.changes, 0), touches_admin_accounts: /SSO_ADMIN_ACCOUNTS/i.test(sql), digest: `mock:${sql.trim()}` };
  }
  async runSql(sql: string, confirm?: string) {
    const p = await this.previewSql(sql);
    if (!p.readonly && confirm !== p.digest) throw new ApiFailure(428, 'preview_required', '쓰기 SQL은 미리보기 뒤에 실행합니다.');
    const rows = p.readonly ? clone(this.ssoUsers).map((u) => ({ EMP_NO: u.sub, LOGIN_ID: u.username, KOR_NM: u.name })) : undefined;
    if (!p.readonly) { this.snapVersion++; this.log('ADMIN_SQL', this.user, sql.slice(0, 500)); }
    const message = p.readonly ? `SQL 조회 완료 (${rows?.length ?? 0}건 반환)` : `SQL 적용 (스냅샷 v${this.snapVersion})`;
    return { status: 'ok', message, sync_result: { status: 'ok', sync_mode: p.readonly ? 'select_query' : 'custom_sql', snapshot_version: this.snapVersion, total_active_users: this.ssoUsers.length, elapsed_ms: 4, message, rows } };
  }
  async importSamlMetadata(xml: string) {
    this.need(); await delay(120);
    const m = /entityID="([^"]+)"/.exec(xml);
    if (!m) throw new ApiFailure(400, 'invalid_metadata', 'EntityDescriptor의 entityID가 없습니다.');
    const acs = [...xml.matchAll(/AssertionConsumerService[^>]*Location="([^"]+)"/g)].map((x) => x[1]);
    return { entity_id: m[1], display_name: '', enabled: true, acs_urls: acs, nameid_format: 'emailAddress', nameid_source: 'email', attribute_mappings: {}, sign_response: false };
  }
  async forceLogout(username: string | null) { this.need(); await delay(100); this.log('FORCE_LOGOUT', username ?? 'ALL_USERS', 'mock'); return { pushed_tunnels: username && username !== 'gildong' ? 0 : 1, ended_sessions: 1 }; }
  async notificationPrefs() { this.need(); await delay(60); return clone(this.prefs); }
  async saveNotificationPrefs(p: NotificationPrefs) { this.need(); await delay(80); this.prefs = clone(p); return clone(this.prefs); }
  subscribeSso(onEvent: (e: SsoHubEvent) => void, onState: (s: LiveState) => void): () => void {
    onState('connecting');
    const open = setTimeout(() => onState('open'), 300);
    let n = 0;
    const kinds: [string, string, string][] = [['session', 'info', 'SSO_LOGIN'], ['security', 'warning', 'LOGIN_FAIL'], ['tunnel', 'success', 'TUNNEL_CONNECTED']];
    const iv = setInterval(() => {
      const [category, severity, event_name] = kinds[n++ % kinds.length];
      if (!this.prefs.categories[category] || !this.prefs.levels[severity]) return;
      onEvent({ event_id: `mock-${n}`, timestamp: new Date().toISOString().slice(0, 19).replace('T', ' '), category, severity, event_name, summary: `mock ${event_name} #${n}` });
    }, 4000);
    return () => { clearTimeout(open); clearInterval(iv); };
  }

  // ── 실시간 ──
  private emit(e: LiveEvent) { for (const l of this.listeners) l(e); }
  private emitDevices(changed: ConsoleDevice[], removed: string[]) {
    this.emit({ type: 'devices', total: this.devs.length, online: this.devs.filter((d) => d.online).length, changed: changed.map((d) => ({ device_id: d.device_id, name: d.name, online: d.online })), removed });
  }

  subscribe(onEvent: (e: LiveEvent) => void, onState: (s: LiveState) => void): () => void {
    const flaky = params.get('sse') === 'flaky';
    let up = true, tick = 0;
    this.listeners.add(onEvent);
    onState('connecting');
    const open = setTimeout(() => {
      onState('open');
      onEvent({ type: 'ready', generation: this.generation, devices: { total: this.devs.length, online: this.devs.filter((d) => d.online).length } });
    }, 300);
    const iv = setInterval(() => {
      tick++;
      if (flaky && tick % 10 === 0) { up = false; onState('down'); setTimeout(() => { up = true; onState('open'); }, 6000); }
      if (!up || !this.devs.length) return;
      const d = this.devs[Math.floor(Math.random() * Math.min(this.devs.length, 40))];
      if (d.tags.includes('server')) return;
      d.online = !d.online;
      this.emitDevices([d], []);
    }, 3000);
    return () => { clearTimeout(open); clearInterval(iv); this.listeners.delete(onEvent); };
  }
}

