// 실제 서버용 구현.
// - 로그인은 사용자 로그인(/oauth2/v1/session/login, HttpOnly 세션 쿠키) 하나다. 관리자면 그 세션을 콘솔 토큰
//   (/api/admin/session)으로 바꾼다. 콘솔 토큰은 이 객체의 필드(메모리)에만 둔다. 저장소에 쓰지 않는다.
// - 토큰이 만료 시각에 이르거나 API가 401을 돌려주면 토큰을 버리고 onSessionLost를 부른다(로그인 화면으로).
import type { ConsoleApi, SessionLost } from './api';
import { ApiFailure } from './api';
import { connectSse } from './sse';
import type {
  AuditEntry, AuditQuery, Change, ConsoleDevice, DirApplyResult, GroupPreview, GroupPreviewRequest, ListQuery,
  LiveEvent, LiveState, LoginResponse, Page, Preview, RouteTrace, Seg, Segs, ServerInfo, SimulateRequest,
  Summary, User, Warning,
  ActiveSession, AdminAccountRecord, AdminRole, IssueKeyRequest, IssuedKey, LoginLock, RevokeSessions, ScimTokenCreated,
  ScimTokens, SigningKeys, SsoApp, SsoAuditEntry, SsoAuditQuery, SsoConfig,
  AccountList, DownloadItem, SignInRequest, SignInResult,
  DiagKind, DiagResult, NotificationPrefs, SamlSp, SqlPreview, SqlRunResult, SsoHubEvent, SsoOverview, SyncStatus,
  UserSyncRequest, UserSyncResult,
  NewSsoUser, SsoUserCreated, SsoUserDeleted,
  NewRollout, RemoteAuditEntry, Rollout, UpdatesOverview,
} from './types';

const DIR = '/api/v1/directory';
const CON = '/api/v1/console';

function qs(q: object = {}): string {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(q)) if (v !== undefined && v !== null && v !== '') p.set(k, String(v));
  const s = p.toString();
  return s ? `?${s}` : '';
}

const enc = encodeURIComponent;
const ADM = '/api/admin';

/**
 * 오류 본문을 ApiFailure로 바꾼다. 기준정보·콘솔 API는 {code, message, details},
 * mesh-identity(/api/admin/*, 로그인)는 OAuth 형식 {error, error_description}이다. 둘 다 받는다.
 */
export function failureFrom(status: number, statusText: string, body: unknown): ApiFailure {
  const b = (body && typeof body === 'object' ? body : {}) as Record<string, unknown>;
  const str = (v: unknown) => (typeof v === 'string' && v ? v : undefined);
  const code = str(b.code) ?? str(b.error) ?? 'http_error';
  const message = str(b.message) ?? str(b.error_description) ?? (statusText || `HTTP ${status}`);
  return new ApiFailure(status, code, message, b.details);
}

/** 만료 직전(초)에 미리 세션을 끝낸다. 요청 도중 만료되는 것을 줄인다. */
const EXPIRY_MARGIN = 5;

export class HttpApi implements ConsoleApi {
  private token: string | null = null;
  private timer: ReturnType<typeof setTimeout> | undefined;
  private lost: ((why: SessionLost) => void) | null = null;

  onSessionLost(fn: (why: SessionLost) => void): void { this.lost = fn; }

  private setToken(r: LoginResponse): LoginResponse {
    this.token = r.token;
    clearTimeout(this.timer);
    const ms = Math.max(0, (r.expires_in - EXPIRY_MARGIN) * 1000);
    this.timer = setTimeout(() => this.drop('expired'), ms);
    return r;
  }

  private drop(why: SessionLost): void {
    const had = this.token !== null;
    this.token = null;
    clearTimeout(this.timer);
    if (had) this.lost?.(why);
  }

  logout(): void {
    this.token = null;
    clearTimeout(this.timer);
  }

  private async send(method: string, path: string, body?: unknown, auth = true): Promise<Response> {
    const headers: Record<string, string> = { Accept: 'application/json' };
    if (auth && this.token) headers.Authorization = `Bearer ${this.token}`;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    return fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), credentials: 'same-origin', cache: 'no-store' });
  }

  private async req<T>(method: string, path: string, body?: unknown): Promise<T> {
    const res = await this.send(method, path, body);
    if (res.status === 401) {
      this.drop('unauthorized');
      throw new ApiFailure(401, 'unauthorized', '관리자 로그인이 필요합니다.');
    }
    if (!res.ok) {
      let body: unknown = null;
      try { body = await res.json(); } catch { /* 본문 없음 */ }
      throw failureFrom(res.status, res.statusText, body);
    }
    if (res.status === 204) return undefined as T;
    return (await res.json()) as T;
  }

  /** 로그인 단계 요청: 오류는 OAuth 형식({error, error_description}), 401도 세션 상실이 아니다. */
  private async loginStep<T>(method: string, path: string, body?: unknown): Promise<T> {
    const res = await this.send(method, path, body);
    if (!res.ok) {
      let body: unknown = null;
      try { body = await res.json(); } catch { /* 본문 없음 */ }
      const f = failureFrom(res.status, res.statusText, body);
      throw new ApiFailure(f.status, f.code, f.message);
    }
    return (await res.json()) as T;
  }

  async signIn(r: SignInRequest): Promise<SignInResult> {
    this.logout();
    const body = Object.fromEntries(Object.entries(r).filter(([, v]) => v !== undefined && v !== ''));
    const res = await this.loginStep<{ redirect_uri?: string | null; consent_url?: string | null; user: { name: string; username: string } }>(
      'POST', '/oauth2/v1/session/login', body,
    );
    return { redirect: res.redirect_uri ?? res.consent_url ?? undefined, name: res.user?.name ?? r.username, username: res.user?.username ?? r.username };
  }
  async changeUserPassword(username: string, current: string, next: string) {
    await this.loginStep('POST', '/oauth2/v1/password/change', { username, current_password: current, new_password: next });
  }
  async consoleSession() {
    return this.setToken(await this.loginStep<LoginResponse>('POST', '/api/admin/session'));
  }
  async signOut() {
    this.logout();
    try { await this.send('POST', '/oauth2/v1/session/logout', undefined, false); } catch { /* 이미 끊겼으면 그만 */ }
  }
  async downloads() {
    const r = await this.loginStep<{ items: DownloadItem[] }>('GET', '/api/v1/downloads');
    return r.items;
  }

  serverInfo() { return this.req<ServerInfo>('GET', '/api/v1/server/info'); }

  summary() { return this.req<Summary>('GET', `${CON}/summary`); }
  devices(q?: ListQuery) { return this.req<Page<ConsoleDevice>>('GET', `${CON}/devices${qs(q)}`); }
  device(id: string) { return this.req<ConsoleDevice>('GET', `${CON}/devices/${enc(id)}`); }
  deleteDevice(id: string) { return this.req<void>('DELETE', `${CON}/devices/${enc(id)}`); }
  expireUser(sub: string) { return this.req<{ expired: number }>('POST', `${CON}/users/${enc(sub)}/expire`); }

  remoteAudit(q?: ListQuery) { return this.req<Page<RemoteAuditEntry>>('GET', `${CON}/remote-audit${qs(q)}`); }
  updates() { return this.req<UpdatesOverview>('GET', `${CON}/updates`); }
  startRollout(r: NewRollout) { return this.req<Rollout>('POST', `${CON}/updates/rollouts`, r); }
  stopRollout(id: number) { return this.req<void>('DELETE', `${CON}/updates/rollouts/${id}`); }

  list<S extends Seg>(seg: S, q?: ListQuery) { return this.req<Page<Segs[S]>>('GET', `${DIR}/${seg}${qs(q)}`); }
  get<S extends Seg>(seg: S, id: string) { return this.req<Segs[S]>('GET', `${DIR}/${seg}/${enc(id)}`); }
  groupPreview(r: GroupPreviewRequest) { return this.req<GroupPreview>('POST', `${DIR}/groups/preview`, r); }
  groupMembers(id: string, q?: ListQuery) { return this.req<Page<User>>('GET', `${DIR}/groups/${enc(id)}/members${qs(q)}`); }
  previewChanges(changes: Change[]) { return this.req<Preview>('POST', `${DIR}/changes/preview`, { changes }); }
  applyChanges(changes: Change[], expected_generation?: number) {
    return this.req<DirApplyResult>('POST', `${DIR}/changes/apply`, { changes, expected_generation });
  }
  check() { return this.req<{ generation: number; warnings: Warning[] }>('GET', `${DIR}/check`); }
  simulate(r: SimulateRequest) { return this.req<RouteTrace>('POST', `${DIR}/simulate`, r); }
  audit(q?: AuditQuery) { return this.req<Page<AuditEntry>>('GET', `${DIR}/audit${qs(q)}`); }

  // ── SSO 관리 ──
  apps() { return this.req<SsoApp[]>('GET', `${ADM}/apps`); }
  createApp(app: Partial<SsoApp>) { return this.req<SsoApp>('POST', `${ADM}/apps`, app); }
  updateApp(id: string, app: SsoApp) { return this.req<SsoApp>('PUT', `${ADM}/apps/${enc(id)}`, app); }
  async deleteApp(id: string) { await this.req('DELETE', `${ADM}/apps/${enc(id)}`); }
  rotateAppSecret(id: string) { return this.req<SsoApp>('POST', `${ADM}/apps/${enc(id)}/rotate-secret`, {}); }
  issueAppKey(r: IssueKeyRequest) { return this.req<IssuedKey>('POST', `${ADM}/apps/issue-key`, r); }

  admins() { return this.req<AdminAccountRecord[]>('GET', `${ADM}/accounts`); }
  accounts() { return this.req<AccountList>('GET', `${ADM}/users`); }
  async setRole(username: string, role: AdminRole | 'USER') { await this.req('PUT', `${ADM}/users/${enc(username)}/role`, { role }); }

  ssoAudit(q?: SsoAuditQuery) { return this.req<Page<SsoAuditEntry>>('GET', `${ADM}/audit${qs(q)}`); }

  ssoConfig() { return this.req<SsoConfig>('GET', `${ADM}/config`); }
  async saveSsoConfig(cfg: SsoConfig) { await this.req('PUT', `${ADM}/config`, cfg); }

  signingKeys() { return this.req<SigningKeys>('GET', `${ADM}/keys`); }
  rotateSigningKey() { return this.req<{ active_kid: string; retired_kid: string }>('POST', `${ADM}/keys/rotate`); }
  async purgeSigningKey(kid: string) { await this.req('DELETE', `${ADM}/keys/${enc(kid)}`); }

  loginLocks() { return this.req<LoginLock[]>('GET', `${ADM}/security/locks`); }
  async unlock(scope: string, key: string) { await this.req('POST', `${ADM}/security/unlock`, { scope, key }); }
  async activeSessions() {
    const o = await this.req<{ active_sessions?: ActiveSession[] }>('GET', `${ADM}/overview`);
    return o.active_sessions ?? [];
  }
  revokeSessions(r: RevokeSessions) { return this.req<{ revoked_sessions: number }>('POST', `${ADM}/sessions/revoke`, r); }
  async resetUserMfa(username: string) { await this.req('POST', `${ADM}/user-mfa/reset`, { username }); }
  async expireUserPassword(username: string) { await this.req('POST', `${ADM}/users/password-expire`, { username }); }

  scimTokens() { return this.req<ScimTokens>('GET', `${ADM}/scim/tokens`); }
  createScimToken(name: string) { return this.req<ScimTokenCreated>('POST', `${ADM}/scim/tokens`, { name }); }
  async deleteScimToken(name: string) { await this.req('DELETE', `${ADM}/scim/tokens/${enc(name)}`); }

  // ── SSO 도구 ──
  diagnose(kind: DiagKind, body: Record<string, unknown>) {
    return this.req<DiagResult>('POST', kind === 'hash' ? '/api/crypto/hash' : `${ADM}/test/${kind}`, body);
  }
  ssoOverview() { return this.req<SsoOverview>('GET', `${ADM}/overview`); }
  syncStatus() { return this.req<SyncStatus>('GET', '/api/sync/status'); }
  createSsoUser(u: NewSsoUser) { return this.req<SsoUserCreated>('POST', `${ADM}/users`, u); }
  deleteSsoUser(username: string) { return this.req<SsoUserDeleted>('DELETE', `${ADM}/users/${enc(username)}`); }
  syncUsers(r: UserSyncRequest) { return this.req<UserSyncResult>('POST', '/api/sync/users', r); }
  previewSql(sql: string) { return this.req<SqlPreview>('POST', `${ADM}/sql/preview`, { sql }); }
  runSql(sql: string, confirm?: string) { return this.req<SqlRunResult>('POST', `${ADM}/sql`, { sql, confirm }); }
  importSamlMetadata(xml: string) { return this.req<SamlSp>('POST', `${ADM}/saml/import-metadata`, { xml }); }
  forceLogout(username: string | null) {
    return this.req<{ pushed_tunnels: number; ended_sessions: number }>('POST', '/oauth2/v1/tunnel/force-logout', { username });
  }
  notificationPrefs() { return this.req<NotificationPrefs>('GET', `${ADM}/me/notification-prefs`); }
  saveNotificationPrefs(p: NotificationPrefs) { return this.req<NotificationPrefs>('PUT', `${ADM}/me/notification-prefs`, p); }
  subscribeSso(onEvent: (e: SsoHubEvent) => void, onState: (s: LiveState) => void): () => void {
    return connectSse({
      url: `${ADM}/hub/sse`,
      headers: async (): Promise<Record<string, string>> => (this.token ? { Authorization: `Bearer ${this.token}` } : {}),
      onUnauthorized: async () => { this.drop('unauthorized'); return false; },
      onState,
      onMessage: (m) => {
        if (m.event !== 'hub_event') return;
        try { const f = JSON.parse(m.data) as { event?: SsoHubEvent }; if (f.event) onEvent(f.event); } catch { /* 모르는 프레임은 버린다 */ }
      },
    });
  }

  subscribe(onEvent: (e: LiveEvent) => void, onState: (s: LiveState) => void): () => void {
    return connectSse({
      url: `${CON}/events`,
      headers: async (): Promise<Record<string, string>> => (this.token ? { Authorization: `Bearer ${this.token}` } : {}),
      onUnauthorized: async () => { this.drop('unauthorized'); return false; },
      onState,
      onMessage: (m) => {
        if (m.event === 'unauthorized') { this.drop('expired'); return; }
        try { onEvent({ type: m.event, ...JSON.parse(m.data) } as LiveEvent); } catch { /* 모르는 이벤트는 버린다 */ }
      },
    });
  }
}
