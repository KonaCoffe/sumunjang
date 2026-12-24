// 콘솔 API 타입. 근거 문서와 한 줄씩 맞춘다(바꾸면 문서와 함께).
// - 기준정보: docs/api/directory.md  (/api/v1/directory/*, mesh-directory)
// - 콘솔 전용: docs/api/console.md   (/api/v1/console/*, apps/sumunjang-server/src/admin_api.rs)
// - 관리자 로그인: docs/api/console.md "로그인 흐름" (/api/admin/*, mesh-identity)
// JSON 필드 이름은 serde 기본(snake_case)을 그대로 따른다.

export type DeviceId = string;
/** "10.20.0.0/16" 같은 CIDR 문자열(IPv6 가능). */
export type Cidr = string;
/** Unix 초 */
export type UnixSec = number;

export type Os = 'windows' | 'macos' | 'linux' | 'other';
export type Proto = 'any' | 'tcp' | 'udp' | 'icmp';
export interface PortRange { first: number; last: number }
export type OnFailure = 'block' | 'next' | 'direct';

// ── 공통 ──────────────────────────────────────────────────────────────────────

/** 모든 오류 본문(기준정보·콘솔 API). 로그인 API만 OAuth 형식({error, error_description})이다. */
export interface ApiError {
  code: 'unauthorized' | 'forbidden' | 'not_found' | 'already_exists' | 'bad_request' | 'validation_failed' | 'generation_mismatch' | 'internal' | string;
  message: string;
  details?: { errors: ValidationError[] } | { expected: number; actual: number };
}

export interface Page<T> { items: T[]; total: number; offset: number; limit: number }
export interface ListQuery { offset?: number; limit?: number; q?: string }

export type Kind = 'user' | 'group' | 'site' | 'subnet' | 'service' | 'access' | 'egress_node' | 'egress_rule';

// ── 기준정보 엔티티 ──────────────────────────────────────────────────────────

export type AttrValue = string | number | boolean | string[] | null;

export interface User {
  sub: string;
  email?: string;
  display_name?: string;
  roles?: string[];
  /** SSO groups 클레임 */
  groups?: string[];
  attributes?: Record<string, AttrValue>;
  /** 기본 true. false면 모든 그룹에서 빠지고 기기는 정책을 받지 못한다 */
  active?: boolean;
}

export interface GroupRule {
  id: string;
  match: string;
  description?: string;
  expires_field?: string | null;
}

export interface Site { id: string; name?: string; router?: DeviceId | null; description?: string }
export interface Subnet { id: string; site_id: string; cidr: Cidr; description?: string }

export type ServiceKind = 'ssh' | 'sftp' | 'rdp' | 'vnc' | 'sumunjang-remote' | 'http' | 'https' | 'custom';
export type ServiceHost = { kind: 'device'; id: DeviceId } | { kind: 'address'; addr: string };

export interface Service {
  id: string;
  name?: string;
  kind: ServiceKind;
  host: ServiceHost;
  proto: Proto;
  port: number;
  description?: string;
}

/** 규칙의 "누가" */
export type Selector =
  | { kind: 'all' }
  | { kind: 'group'; id: string }
  | { kind: 'tag'; tag: string }
  | { kind: 'device'; id: DeviceId }
  | { kind: 'user'; sub: string };

/** 접근 규칙의 "어디로" */
export type AccessTarget =
  | { kind: 'group'; id: string }
  | { kind: 'tag'; tag: string }
  | { kind: 'device'; id: DeviceId }
  | { kind: 'user'; sub: string }
  | { kind: 'service'; id: string }
  | { kind: 'subnet'; id: string }
  | { kind: 'site'; id: string };

export interface Access {
  id: string;
  from: Selector[];
  to: AccessTarget[];
  proto?: Proto;
  ports?: PortRange[];
  enabled?: boolean;
  description?: string;
}

export interface EgressNode {
  id: string;
  device: DeviceId;
  nat?: boolean;
  allowed_prefixes: Cidr[];
  description?: string;
}

export interface EgressRule {
  id: string;
  /** 0..=1000000, 작을수록 먼저 */
  priority: number;
  match: Cidr[];
  /** EgressNode.id 순서(앞이 우선) */
  via: string[];
  apply_to: Selector[];
  on_failure?: OnFailure;
  enabled?: boolean;
  description?: string;
}

/** 경로 조각 → 엔티티 */
export interface Segs {
  users: User;
  groups: GroupRule;
  sites: Site;
  subnets: Subnet;
  services: Service;
  access: Access;
  'egress-nodes': EgressNode;
  'egress-rules': EgressRule;
}
export type Seg = keyof Segs;

export const KIND_OF: Record<Seg, Kind> = {
  users: 'user', groups: 'group', sites: 'site', subnets: 'subnet', services: 'service', access: 'access',
  'egress-nodes': 'egress_node', 'egress-rules': 'egress_rule',
};

// ── 검증·경고 ─────────────────────────────────────────────────────────────────

/** 조건식 오류. 위치는 유니코드 문자 단위 [start, end) */
export interface ExprError { message: string; start: number; end: number }

export interface ValidationError { kind: Kind; id: string; field: string; message: string; expr_error?: ExprError }

export interface Warning {
  code: 'egress_overlap' | 'egress_shadowed' | 'subnet_overlap' | 'broad_egress_node' | 'address_outside_subnets' | string;
  kind: Kind;
  ids: string[];
  message: string;
}

export interface Mutation<T> { item?: T; generation: number; warnings: Warning[] }

// ── 변경 묶음: 미리보기와 적용 ────────────────────────────────────────────────

export type Change =
  | { op: 'create'; kind: Kind; data: object }
  | { op: 'update'; kind: Kind; data: object }
  | { op: 'upsert'; kind: Kind; data: object }
  | { op: 'delete'; kind: Kind; id: string };

export interface Applied { kind: Kind; id: string; action: 'create' | 'update' | 'delete'; before: object | null; after: object | null }

export type DiffItem =
  | { kind: 'peer'; peer: DeviceId }
  | { kind: 'inbound'; src: Cidr; dst: Cidr[]; proto: Proto; ports: string[] }
  | { kind: 'route'; rule_id: string; priority: number; prefix: Cidr; via: DeviceId[]; on_failure: OnFailure }
  | { kind: 'grant'; rule_id: string; src: Cidr; dst: Cidr[]; snat: boolean };

export interface DeviceDiff { device_id: DeviceId; name: string; user_sub?: string | null; added: DiffItem[]; removed: DiffItem[] }

export interface PolicyDiff {
  /** 영향받는 기기 수 → "12대에 적용" */
  affected: number;
  devices: DeviceDiff[];
  /** 같은 변화를 겪는 기기 묶음. lines 첫 글자는 '+'(얻음) 또는 '−'(U+2212, 잃음) */
  groups: { device_ids: DeviceId[]; lines: string[] }[];
}

export interface Preview {
  valid: boolean;
  /** 적용할 때 expected_generation으로 넘긴다 */
  base_generation: number;
  errors: ValidationError[];
  warnings: Warning[];
  changed: Applied[];
  membership: { group: string; added: string[]; removed: string[] }[];
  policy: PolicyDiff;
}

export interface DirApplyResult { generation: number; changed: Applied[]; warnings: Warning[] }

// ── 그룹 조건식 ──────────────────────────────────────────────────────────────

export interface GroupPreviewRequest { match: string; expires_field?: string; id?: string }
export interface GroupPreview {
  valid: boolean;
  error?: ExprError | null;
  identifiers: string[];
  available_attributes: string[];
  member_count: number;
  /** sub, 최대 500 */
  members: string[];
  added: string[];
  removed: string[];
  eval_errors: { sub: string; error: ExprError }[];
}

// ── 감사·시뮬레이터 ──────────────────────────────────────────────────────────

export interface AuditEntry {
  seq: number;
  at: UnixSec;
  actor: string;
  generation: number;
  kind: Kind | string;
  entity_id: string;
  action: 'create' | 'update' | 'delete' | 'recompute' | string;
  before: object | null;
  after: object | null;
}
export interface AuditQuery extends ListQuery { kind?: string; entity_id?: string }

export interface SimulateRequest { device_id: DeviceId; dst: string }

export interface RouteTrace {
  device_id: DeviceId;
  dst: string;
  generation: number;
  rules: {
    rule_id: string;
    priority: number;
    matched_prefix: Cidr;
    outcome: 'selected' | 'disabled' | 'not_applied' | 'lost' | 'no_usable_node';
    reason: string;
  }[];
  decision:
    | { kind: 'direct'; reason: string }
    | { kind: 'via'; rule_id: string; node_id: string; device_id: DeviceId; snat: boolean; reason: string }
    | { kind: 'blocked'; rule_id: string; reason: string }
    | { kind: 'mesh'; reason: string };
  fallback: { node_id: string; device_id?: DeviceId | null; online: boolean; on_down: string }[];
  mesh?: { peer: DeviceId; allowed: boolean; reason: string } | null;
}

// ── 콘솔 전용(/api/v1/console) ───────────────────────────────────────────────

export interface ConsoleDevice {
  device_id: DeviceId;
  name: string;
  addresses: string[];
  os: Os;
  user_sub: string | null;
  user_name: string | null;
  /** 비활성이거나 기준정보에 없는 사용자의 기기면 false(정책 없음) */
  user_active: boolean;
  tags: string[];
  online: boolean;
  egress_nodes: string[];
  router_of: string[];
}

/** 서버에 올려 둔 서명된 업데이트. 서명은 기기가 확인한다. */
export interface AvailableUpdate { os: Os; channel: string; version: string; published_at: number; expired: boolean; notes: string }

export interface NewRollout {
  os: Os;
  channel: string;
  version: string;
  /** 비우면 그 OS·채널의 모든 기기 */
  device_ids: DeviceId[];
  spread_secs: number;
}

export interface Rollout extends NewRollout {
  id: number;
  created_by: string;
  created_at: number;
  stopped_by: string | null;
  stopped_at: number | null;
  /** 진행 중인 배포만 */
  counts?: { total: number; pending: number; in_progress: number; done: number; failed: number } | null;
}

export type UpdateState = 'idle' | 'waiting' | 'downloading' | 'installing' | 'installed' | 'failed' | 'disabled' | 'unknown';

export interface DeviceUpdateView {
  device_id: DeviceId;
  name: string;
  os: Os;
  online: boolean;
  version: string;
  /** 보고한 적이 없으면 null: 중앙 배포를 모르는 옛 agent */
  update: { agent_version: string; channel: string; state: UpdateState; rollout_id: number | null; detail: string; updated_at: number } | null;
  rollout_id: number | null;
  progress: 'pending' | 'in_progress' | 'done' | 'failed' | null;
}

/** 비밀번호 없는 원격 로그인 기록 한 줄: 허가 발급, 사용, 거절. */
export interface RemoteAuditEntry {
  id: number;
  at: number;
  event: 'issued' | 'redeemed' | 'refused';
  /** 거절 이유 코드(crates/server/mesh-desk/src/login.rs). 문구는 `remoteAudit.why.<코드>`. */
  reason: string;
  user_sub: string;
  user_name: string | null;
  from_device: DeviceId;
  from_name: string;
  to_device: DeviceId;
  to_name: string;
}

export interface UpdatesOverview { available: AvailableUpdate[]; rollouts: Rollout[]; devices: DeviceUpdateView[] }

export interface SummaryEgressNode {
  id: string;
  device: DeviceId;
  device_name: string | null;
  registered: boolean;
  online: boolean;
  allowed_prefixes: Cidr[];
  rules: number;
  description: string;
}

export interface Summary {
  version: string;
  generation: number;
  devices: { total: number; online: number };
  users: { total: number; active: number };
  counts: { groups: number; sites: number; subnets: number; services: number; access: number; egress_rules: number };
  egress_nodes: SummaryEgressNode[];
  warnings: Warning[];
  recent: AuditEntry[];
}

export type LiveEvent =
  | { type: 'ready'; generation: number; devices: { total: number; online: number } }
  | { type: 'devices'; total: number; online: number; changed: { device_id: DeviceId; name: string; online: boolean }[]; removed: DeviceId[] }
  | { type: 'generation'; generation: number }
  | { type: 'unauthorized' };

export type LiveState = 'connecting' | 'open' | 'down';

/** GET /api/v1/server/info */
export interface ServerInfo { product: string; version: string; protocol_version: number }

// ── 관리자 로그인(mesh-identity /api/admin/*) ─────────────────────────────────

export interface AdminAccount {
  admin_id: string;
  name: string;
  email: string;
  role: string;
  enabled: boolean;
  require_password_change: boolean;
  last_login_at?: string | null;
}

/** POST /api/admin/session(로그인 세션 → 콘솔 토큰) 응답 */
export interface LoginResponse {
  token: string;
  expires_in: number;
  admin: AdminAccount;
  mfa_required: boolean;
  mfa_setup_required: boolean;
  /** mfa/enable에서만, 한 번만 보인다 */
  recovery_codes?: string[];
}

// ── 하나뿐인 로그인 화면(사용자·관리자 같은 계정 테이블) ─────────────────────

/** POST /oauth2/v1/session/login 본문. 앱 SSO(PKCE)를 이어가면 client_id 등이 붙는다. */
export interface SignInRequest {
  username: string;
  password: string;
  mfa_code?: string;
  client_id?: string;
  redirect_uri?: string;
  state?: string;
  code_challenge?: string;
  code_challenge_method?: string;
  nonce?: string;
}

/** 로그인 결과. redirect가 있으면 앱으로 돌려보낸다(브라우저 이동). */
export interface SignInResult { redirect?: string; name: string; username: string }

/** GET /api/v1/downloads 항목 */
export interface DownloadItem { name: string; os: 'macos' | 'windows'; size: number; modified: number; url: string }

/** GET /api/admin/users 항목: 계정 테이블의 활성 사용자. 관리자는 admin_role이 있는 사용자다. */
export interface Account {
  sub: string;
  username: string;
  name: string;
  email: string;
  department: string;
  roles: string[];
  admin_role: AdminRole | null;
  require_password_change: boolean;
}
export interface AccountList { users: Account[]; external_db: boolean }

// ── SSO 관리(mesh-identity /api/admin/*) ──────────────────────────────────────
// 근거: crates/shared/mesh-common/src/config.rs(RegisteredSsoApp 등), crates/server/mesh-identity/src/*.rs.
// 이 API의 오류 본문은 OAuth 형식({error, error_description})이고, HttpApi가 {code, message}로 바꾼다.

export const ROLE_SUPER_ADMIN = 'SUPER_ADMIN';
export type AdminRole = 'SUPER_ADMIN' | 'ADMIN';

/** 등록 SSO 앱(Relying Party). 목록 응답에는 client_secret이 들어 있으므로 화면에 그대로 그리지 않는다. */
export interface SsoApp {
  client_id: string;
  client_secret: string;
  app_name: string;
  app_type: 'web' | 'native' | 'tray' | 'service' | string;
  enabled: boolean;
  allowed_origins: string[];
  redirect_uris: string[];
  launch_url_or_path?: string | null;
  require_pkce: boolean;
  allowed_pkce_methods: string[];
  require_client_secret: boolean;
  /** "default" | "self" | "relay" */
  jwt_mode: string;
  signing_algorithm?: string | null;
  access_token_ttl_secs?: number | null;
  sso_code_ttl_secs?: number | null;
  allowed_scopes: string[];
  description: string;
  created_at: string;
  allow_client_credentials: boolean;
  service_roles: string[];
  backchannel_logout_uri?: string | null;
  post_logout_redirect_uris: string[];
  require_consent: boolean;
  consent_ttl_days: number;
  allow_device_grant: boolean;
  require_par: boolean;
}

/** POST /api/admin/apps/issue-key 요청 */
export interface IssueKeyRequest { app_type?: string; client_id_prefix?: string; key_format?: string; key_prefix?: string }
/** POST /api/admin/apps/issue-key 응답(앱을 만들지는 않는다) */
export interface IssuedKey { client_id: string; client_secret: string; key_format: string; issued_at: string }

/** GET /api/admin/accounts 항목. password_hash는 서버가 보내도 화면은 쓰지 않는다. */
export interface AdminAccountRecord extends AdminAccount {
  created_at?: string;
  updated_at?: string;
}

/** POST /api/admin/accounts, PUT /api/admin/accounts/:id */
export interface UpsertAdmin {
  admin_id: string;
  /** 새 계정이나 비밀번호를 바꿀 때만 */
  password?: string;
  name: string;
  email: string;
  role: AdminRole;
  enabled: boolean;
}

/** GET /api/admin/mfa/status(호출한 관리자 자신) */
export interface MfaStatus { global_enabled: boolean; enrolled: boolean; recovery_codes_left: number }

/** GET /api/admin/audit 항목 */
export interface SsoAuditEntry { id: number; created_at: string; event_type: string; username: string; sub_id: string; detail: string }
export interface SsoAuditQuery { event_type?: string; username?: string; q?: string; from?: string; to?: string; limit?: number; offset?: number }

/** GET /api/admin/keys */
export interface SigningKeys {
  active: { kid: string; created_at: number };
  retired: { kid: string; retired_at: number; expires_at: number | null }[];
  retired_key_retention_secs: number;
  persistent: boolean;
}

/** GET /api/admin/security/locks */
export interface LoginLock { scope: string; key: string; failures: number; locked: boolean; retry_after_secs: number }

/** GET /api/admin/overview의 active_sessions(refresh 토큰 하나) */
export interface ActiveSession { user_sub: string; username: string; name: string; client_id: string; elapsed_secs: number }
/** POST /api/admin/sessions/revoke */
export interface RevokeSessions { user_sub?: string; client_id?: string; revoke_all?: boolean }

/** GET /api/admin/scim/tokens */
export interface ScimTokens { enabled: boolean; tokens: { name: string }[]; base_url: string }
/** POST /api/admin/scim/tokens 응답. token은 이때 한 번만 보인다 */
export interface ScimTokenCreated { name: string; token: string }

/** GET /api/admin/config: SSO 서버 설정 전체(시크릿은 "********"로 가려짐). 모양은 서버가 정한다. */
export type SsoConfig = Record<string, unknown>;

// ── SSO 도구(진단·SQL·동기화·SAML·터널·실시간 이벤트) ────────────────

/** 진단 종류와 요청 경로(POST): auth·ldap·idp·access·risk·sso-flow·db-connection·smtp는 /api/admin/test/*, hash는 /api/crypto/hash */
export type DiagKind = 'auth' | 'ldap' | 'idp' | 'access' | 'risk' | 'sso-flow' | 'db-connection' | 'smtp' | 'hash';
/** 진단 응답. 모양은 진단마다 다르다(많은 것이 steps: {step, ok, detail}[]를 준다) */
export type DiagResult = Record<string, unknown>;

/** GET /api/admin/overview의 users(동적 SQL 속성 매핑 결과 스냅샷) */
export interface SsoUser { sub: string; username: string; name: string; email: string; department: string; roles: string[]; attributes: Record<string, unknown> }
/** GET /api/admin/overview의 active_tunnels(트레이 SSE 터널) */
export interface SsoTunnel { tunnel_id: string; user_sub: string; username: string; name: string; department: string; client_ip: string }
export interface SsoOverview { server_info: Record<string, unknown>; users: SsoUser[]; active_tunnels: SsoTunnel[] }

/** POST /api/admin/users (SUPER_ADMIN): 내장 사용자 DB에 SSO 사용자 한 명. 비밀번호는 서버가 argon2id로 해시한다. */
export interface NewSsoUser { username: string; password: string; name: string; email?: string; department?: string; roles: string[] }
export interface SsoUserCreated { sub: string; username: string }
export interface SsoUserDeleted { sub: string; username: string; sessions_ended: number }

/** GET /api/sync/status */
export interface SyncStatus { snapshot_version: number; loaded_at_iso: string; total_active_users: number }
/** POST /api/sync/users (SUPER_ADMIN) */
export interface UserSyncRequest { sync_mode: 'upsert' | 'full_replace'; table_name?: string; users: Record<string, unknown>[] }
export interface UserSyncResult {
  status: string; sync_mode: string; snapshot_version: number; total_active_users: number; elapsed_ms: number; message: string;
  rows?: Record<string, unknown>[];
}

/** POST /api/admin/sql/preview (SUPER_ADMIN). 쓰기 SQL은 트랜잭션에서 돌린 뒤 되돌린 결과 */
export interface SqlPreview {
  readonly: boolean;
  statements: { kind: string; sql: string; changes: number }[];
  total_changes: number;
  touches_admin_accounts: boolean;
  /** 실행할 때 confirm으로 돌려보낸다 */
  digest: string;
}
/** POST /api/admin/sql (SUPER_ADMIN) */
export interface SqlRunResult { status: string; message: string; sync_result: UserSyncResult }

/** POST /api/admin/saml/import-metadata 응답: SAML SP 설정 한 항목(설정의 saml_sps에 넣는다) */
export type SamlSp = Record<string, unknown> & { entity_id: string; acs_urls: string[] };

/** GET/PUT /api/admin/me/notification-prefs: 실시간 SSO 이벤트 중 받을 것 */
export interface NotificationPrefs {
  toast_enabled: boolean;
  feed_enabled: boolean;
  levels: Record<string, boolean>;
  categories: Record<string, boolean>;
  category_levels: Record<string, Record<string, boolean>>;
}

/** GET /api/admin/hub/sse의 hub_event */
export interface SsoHubEvent {
  event_id: string; timestamp: string; category: string; event_name: string;
  severity: 'success' | 'info' | 'warning' | 'error' | string; summary: string; payload?: unknown;
}
