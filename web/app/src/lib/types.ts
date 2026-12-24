// sumunjang-app(Rust) 명령과 주고받는 형식. 이름과 뜻은 apps/sumunjang-app/src/commands.rs와 같다.

export type Theme = 'auto' | 'light' | 'dark';

export interface Settings {
  server_url: string;
  server_locked: boolean;
  /** 자체 업데이트 채널(agent.json의 값). */
  update_channel: string;
  client_id: string;
  redirect_port: number;
  device_name: string;
  onboarded: boolean;
  theme: Theme;
  locale: 'ko' | 'en';
  terminal_font_size: number;
  keep_in_tray: boolean;
}

export interface AppInfo {
  settings: Settings;
  signed_in: boolean;
  user: string;
  /** 앱에 로그인한 사용자의 SSO sub. */
  user_sub: string;
  os: 'macos' | 'windows' | 'other';
  device_name_suggestion: string;
  vault_error: string | null;
  fake_agent: boolean;
  /** 서비스(agent) 설치 정보. installable이면 앱이 관리자 승인 창을 띄워 설치·시작할 수 있다. */
  service: ServiceSetup;
  rdp_builtin: boolean;
  version: string;
}

/** mesh-agent `status` 응답(docs/client-agent.md 4장). */
export type Phase = 'logged_out' | 'disconnected' | 'connecting' | 'connected' | 'needs_login';

export interface EgressEntry {
  prefix: string;
  rule_id: string;
  priority: number;
  action: unknown;
  degraded: boolean;
}

export interface PeerStatus {
  device_id?: string;
  name?: string;
  addresses?: string[];
  online?: boolean;
  up?: boolean;
  /** direct / relay 등 지금 쓰는 경로. */
  path?: string;
  last_handshake_secs?: number | null;
  tx_bytes?: number;
  rx_bytes?: number;
  [k: string]: unknown;
}

/** 서비스(agent) 설치·제어 정보(agent_setup.rs ServiceSetup). */
export interface ServiceSetup {
  installable: boolean;
  installed: boolean;
  bundled_version: string;
  controllable?: boolean;
  autostart?: boolean | null;
  removable?: boolean;
}

/** 접속에 쓸 자격 증명. `useSaved`면 앱이 저장된 비밀번호를 꺼내 쓰고, `save`면 접속에 성공한 뒤 저장한다. */
export interface ConnCreds {
  password?: string;
  passphrase?: string;
  useSaved?: boolean;
  save?: boolean;
  /** 내 PC에 SSO로 접속한다. `password`는 이 장비로 처음 접속할 때만 넣고 저장하지 않는다. */
  own?: boolean;
}

export type ServiceAction = 'start' | 'stop' | 'restart' | 'enable' | 'disable' | 'uninstall';

/** 이 PC를 Sumunjang Remote로 원격 접속할 수 있게 했는가(agent `remote_host`). 서비스가 등록돼 있으면 켠 것이다. */
export interface RemoteHostStatus {
  state: 'unsupported' | 'not_installed' | 'stopped' | 'running';
  /** 켜져 있으면 쓰는 포트, 꺼져 있으면 권하는 빈 포트. */
  port: number;
  /** 로그인할 수 있는 Windows 계정(켜져 있을 때). 예전 agent는 없다. */
  owner?: string | null;
  /** 원격 접속 전용 비밀번호를 정해 두었다. */
  has_password?: boolean;
  /** 계정 칸의 기본값: 앱을 쓰는 Windows 사용자. */
  default_owner?: string | null;
  /** 내 장비의 비밀번호 없는 접속(켜져 있을 때). 예전 agent는 없다. */
  sso?: RemoteSso | null;
}

export interface RemoteSso {
  enabled: boolean;
  /** 비밀번호를 한 번 확인한 장비. */
  trusted: { node_key: string; name: string; added_at: number }[];
  active: RemoteSession[];
}

/** 비밀번호 없이 이 PC 화면에 접속 중인 장비. */
export interface RemoteSession {
  name: string;
  since: number;
}

export interface RemoteHostSet {
  port: number;
  owner: string;
  /** 전용 비밀번호. 없으면 정해 둔 것을 그대로 쓴다. */
  password?: string;
  /** 전용 비밀번호를 지우고 Windows 비밀번호로 로그인한다. */
  windowsPassword: boolean;
}

export interface AgentStatus {
  /** agent 판과 프로세스 ID(예전 agent는 없을 수 있다). */
  version?: string;
  pid?: number;
  phase: Phase;
  server_url: string;
  device_id: string;
  name: string;
  addresses: string[];
  last_error: string | null;
  /** last_error가 생긴 때(Unix 초). 이 필드가 없는 예전 agent도 있다. */
  last_error_at?: number | null;
  /** 이 기기를 등록한 사용자의 SSO sub. 맵을 받기 전이거나 예전 agent면 없다. */
  owner_sub?: string | null;
  remote_sessions?: RemoteSession[];
  engine: {
    egress?: { entries?: EgressEntry[] };
    peers?: PeerStatus[];
    relay?: string | null;
    relay_connected?: boolean;
    tun?: string;
    listen_port?: number;
    endpoints?: string[];
    netmap_version?: number;
    drops?: Record<string, number>;
  } | null;
}

/** agent-status 이벤트와 agent_status 명령의 응답. */
export interface StatusEvent {
  ok: boolean;
  data: AgentStatus | null;
  error: string | null;
}

/** term-cli 연결 트리(term-model Node). */
export type Protocol = 'ssh' | 'sftp' | 'rdp' | 'vnc' | 'ftp' | 'sumunjang';
export interface Conn {
  protocol: Protocol;
  host: string;
  port?: number;
  user?: string;
  keyFile?: string;
  options?: Record<string, unknown>;
}
export interface Node {
  id: string;
  name: string;
  kind: 'folder' | 'session';
  note?: string;
  color?: string;
  conn?: Conn;
  children?: Node[];
}

export interface TreeView {
  personal: Node;
  managed: Node | null;
  managed_note: string | null;
  /** 관리 연결 id → 서버가 알려 준 대상(apps/sumunjang-app/src/own_pc.rs `TargetView`). */
  targets?: Record<string, RemoteTarget>;
}

export interface RemoteTarget {
  /** 같은 계정으로 등록한 내 장비. */
  own: boolean;
  /** 비밀번호 없이 접속할 수 있다. */
  sso: boolean;
  online: boolean;
}

export interface OptionSpec {
  key: string;
  label: string;
  help?: string;
  group: string;
  type: 'bool' | 'int' | 'string' | 'text' | 'enum' | 'path';
  default?: unknown;
  choices?: string[];
  min?: number;
  max?: number;
}
export interface ProtocolInfo {
  id: Protocol;
  label: string;
  defaultPort: number;
  fields: string[];
  options: OptionSpec[];
}

export interface Opened {
  sid: number;
  kind: 'terminal' | 'external';
  title: string;
}

/** Sumunjang Remote 원격 모니터(apps/sumunjang-app/src/commands.rs `MonitorInfo`). 좌표는 원격 바탕화면 기준. */
export interface MonitorInfo {
  name: string;
  x: number;
  y: number;
  w: number;
  h: number;
  primary: boolean;
}

export type SessionEvent =
  | { type: 'closed'; reason: string | null }
  | { type: 'notice'; text: string }
  | { type: 'monitors'; list: MonitorInfo[]; current: string };

export type RdpInput =
  | { type: 'move'; x: number; y: number }
  | { type: 'button'; button: number; down: boolean }
  | { type: 'wheel'; vertical: boolean; units: number }
  | { type: 'key'; code: string; down: boolean }
  | { type: 'releaseall' }
  | { type: 'cad' };

/** 서버와 맞추는 개인 설정 종류(mesh_proto::prefs). */
export type PrefsKind = 'term_connections' | 'vpn_profiles' | 'routes';

/** 개인 설정 맞추기 결과(apps/sumunjang-app/src/prefs_sync.rs `SyncReport`). */
export interface SyncReport {
  errors: Record<string, string>;
  changed: PrefsKind[];
  /** 다른 기기에서 쓰는데 이 기기에는 없는 VPN 프로필(비밀번호를 넣어 가져온다). */
  pending_vpn: { key: string; engine: 'forti' | 'ac' | 'axgate' | 'wg' | 'ts'; name: string; settings: Record<string, unknown> }[];
}

/** SFTP 패널의 한 줄(apps/sumunjang-app/src/term.rs `FileEntry`). */
export interface FileEntry {
  name: string;
  size: number;
  /** 유닉스 초. 모르면 0. */
  modTime: number;
  isDir: boolean;
}

/** SFTP 전송 진행. */
export interface FsProgress {
  file: string;
  done: number;
  total: number;
}
