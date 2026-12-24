// 콘솔이 쓰는 API 하나의 인터페이스. 실제 구현(HttpApi)과 개발용 mock(MockApi)이 같은 모양을 따른다.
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

export type SessionLost = 'expired' | 'unauthorized';

export interface ConsoleApi {
  // ── 로그인(하나뿐인 로그인 화면). 사용자와 관리자는 같은 계정이고, 관리자 역할이 있으면 콘솔 토큰을 받는다. ──
  /** 사용자 로그인(/oauth2/v1/session/login). 로그인 세션 쿠키가 생긴다. 앱 SSO를 이어가면 redirect가 온다. */
  signIn(r: SignInRequest): Promise<SignInResult>;
  /** 비밀번호 바꾸기(/oauth2/v1/password/change). 만료·초기 비밀번호일 때 로그인 화면이 쓴다. */
  changeUserPassword(username: string, current: string, next: string): Promise<void>;
  /** 로그인 세션 → 콘솔 토큰(/api/admin/session). 관리자가 아니면 403 not_admin, 세션이 없으면 401. 토큰은 메모리에만 둔다. */
  consoleSession(): Promise<LoginResponse>;
  /** 로그인 세션을 끝내고 콘솔 토큰도 버린다. */
  signOut(): Promise<void>;
  logout(): void;
  /** 앱 설치 파일 목록(/api/v1/downloads). 로그인 없이도 된다. */
  downloads(): Promise<DownloadItem[]>;
  /** 토큰이 만료되거나 서버가 401로 거절하면 부른다(로그인 화면으로 돌아가게). */
  onSessionLost(fn: (why: SessionLost) => void): void;

  serverInfo(): Promise<ServerInfo>;

  // ── 콘솔 전용(/api/v1/console) ──
  summary(): Promise<Summary>;
  devices(q?: ListQuery): Promise<Page<ConsoleDevice>>;
  device(id: string): Promise<ConsoleDevice>;
  deleteDevice(id: string): Promise<void>;
  expireUser(sub: string): Promise<{ expired: number }>;
  remoteAudit(q?: ListQuery): Promise<Page<RemoteAuditEntry>>;
  updates(): Promise<UpdatesOverview>;
  startRollout(r: NewRollout): Promise<Rollout>;
  stopRollout(id: number): Promise<void>;

  // ── 기준정보(/api/v1/directory) ──
  list<S extends Seg>(seg: S, q?: ListQuery): Promise<Page<Segs[S]>>;
  get<S extends Seg>(seg: S, id: string): Promise<Segs[S]>;
  groupPreview(req: GroupPreviewRequest): Promise<GroupPreview>;
  groupMembers(id: string, q?: ListQuery): Promise<Page<User>>;
  previewChanges(changes: Change[]): Promise<Preview>;
  applyChanges(changes: Change[], expectedGeneration?: number): Promise<DirApplyResult>;
  check(): Promise<{ generation: number; warnings: Warning[] }>;
  simulate(req: SimulateRequest): Promise<RouteTrace>;
  audit(q?: AuditQuery): Promise<Page<AuditEntry>>;

  // ── SSO 관리(mesh-identity /api/admin/*) ──
  apps(): Promise<SsoApp[]>;
  /** 새 앱. client_id·client_secret을 비우면 서버가 만든다. 같은 client_id가 있으면 덮어쓰므로 화면이 먼저 막는다. */
  createApp(app: Partial<SsoApp>): Promise<SsoApp>;
  /** 기존 앱 고치기. client_secret은 받은 값을 그대로 돌려보내야 한다(비우면 서버가 새로 만든다). */
  updateApp(clientId: string, app: SsoApp): Promise<SsoApp>;
  deleteApp(clientId: string): Promise<void>;
  rotateAppSecret(clientId: string): Promise<SsoApp>;
  issueAppKey(req: IssueKeyRequest): Promise<IssuedKey>;

  /** 관리자 역할이 있는 사용자(GET /api/admin/accounts) */
  admins(): Promise<AdminAccountRecord[]>;
  /** 계정 테이블의 활성 사용자(GET /api/admin/users) */
  accounts(): Promise<AccountList>;
  /** 관리자 역할 바꾸기(SUPER_ADMIN). USER는 관리자 아님. */
  setRole(username: string, role: AdminRole | 'USER'): Promise<void>;

  ssoAudit(q?: SsoAuditQuery): Promise<Page<SsoAuditEntry>>;

  ssoConfig(): Promise<SsoConfig>;
  saveSsoConfig(cfg: SsoConfig): Promise<void>;

  signingKeys(): Promise<SigningKeys>;
  rotateSigningKey(): Promise<{ active_kid: string; retired_kid: string }>;
  purgeSigningKey(kid: string): Promise<void>;

  loginLocks(): Promise<LoginLock[]>;
  unlock(scope: string, key: string): Promise<void>;
  activeSessions(): Promise<ActiveSession[]>;
  revokeSessions(r: RevokeSessions): Promise<{ revoked_sessions: number }>;
  resetUserMfa(username: string): Promise<void>;
  expireUserPassword(username: string): Promise<void>;

  scimTokens(): Promise<ScimTokens>;
  createScimToken(name: string): Promise<ScimTokenCreated>;
  deleteScimToken(name: string): Promise<void>;

  // ── SSO 도구(React 관리 화면에서 옮긴 것) ──
  /** 진단 하나를 돌린다. 진단은 상태를 바꾸지 않는다(smtp는 시험 메일을 보낸다). */
  diagnose(kind: DiagKind, body: Record<string, unknown>): Promise<DiagResult>;
  ssoOverview(): Promise<SsoOverview>;
  syncStatus(): Promise<SyncStatus>;
  /** SUPER_ADMIN. 내장 사용자 DB에 SSO 사용자를 만든다(같은 아이디가 있으면 409 user_exists). */
  createSsoUser(u: NewSsoUser): Promise<SsoUserCreated>;
  deleteSsoUser(username: string): Promise<SsoUserDeleted>;
  /** SUPER_ADMIN. 화면은 확인(requestChange)을 거쳐 부른다. */
  syncUsers(req: UserSyncRequest): Promise<UserSyncResult>;
  /** SUPER_ADMIN. 쓰기 SQL은 서버가 트랜잭션에서 돌리고 되돌린다. */
  previewSql(sql: string): Promise<SqlPreview>;
  /** SUPER_ADMIN. 쓰기 SQL은 미리보기의 digest를 confirm으로 보내야 서버가 실행한다. */
  runSql(sql: string, confirm?: string): Promise<SqlRunResult>;
  importSamlMetadata(xml: string): Promise<SamlSp>;
  /** 트레이 터널에 강제 로그아웃을 보내고 웹 세션을 끝낸다. username이 null이면 모두. */
  forceLogout(username: string | null): Promise<{ pushed_tunnels: number; ended_sessions: number }>;
  notificationPrefs(): Promise<NotificationPrefs>;
  saveNotificationPrefs(p: NotificationPrefs): Promise<NotificationPrefs>;
  /** SSO 실시간 이벤트(GET /api/admin/hub/sse). 서버가 내 알림 설정으로 거른다. */
  subscribeSso(onEvent: (e: SsoHubEvent) => void, onState: (s: LiveState) => void): () => void;

  /** 실시간 이벤트(SSE 하나). 돌려준 함수를 부르면 끊는다. */
  subscribe(onEvent: (e: LiveEvent) => void, onState: (s: LiveState) => void): () => void;
}

/** API 오류. 본문은 {code, message, details?}. 로그인 API의 OAuth 오류도 이 모양으로 바꿔 던진다. */
export class ApiFailure extends Error {
  constructor(public status: number, public code: string, message: string, public details?: unknown) {
    super(message);
    this.name = 'ApiFailure';
  }
}

/** 페이지를 끝까지 읽으며 받은 만큼 바로 넘긴다(표가 먼저 그려지게). */
export async function pageAll<T>(
  fetchPage: (offset: number) => Promise<Page<T>>,
  onChunk?: (all: T[], total: number) => void,
  signal?: AbortSignal,
): Promise<T[]> {
  const all: T[] = [];
  let offset = 0;
  for (;;) {
    if (signal?.aborted) break;
    const p = await fetchPage(offset);
    all.push(...p.items);
    onChunk?.(all.slice(), p.total);
    offset += p.items.length;
    if (!p.items.length || offset >= p.total) break;
  }
  return all;
}

/** 기준정보 한 종류를 모두 읽는다(500개씩). */
export function listAll<S extends Seg>(api: ConsoleApi, seg: S, onChunk?: (all: Segs[S][], total: number) => void): Promise<Segs[S][]> {
  return pageAll((offset) => api.list(seg, { offset, limit: 500 }), onChunk);
}

/** 기기를 모두 읽는다(5000개씩). */
export function devicesAll(api: ConsoleApi, onChunk?: (all: ConsoleDevice[], total: number) => void): Promise<ConsoleDevice[]> {
  return pageAll((offset) => api.devices({ offset, limit: 5000 }), onChunk);
}
