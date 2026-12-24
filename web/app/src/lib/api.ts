// sumunjang-app(Rust) 명령 호출. 이름과 인자는 apps/sumunjang-app/src/commands.rs와 같다(인자는 Tauri 규칙대로 camelCase).
// 개발 모드(`vite --mode mock`)이고 Tauri 밖(일반 브라우저)이면 가짜 백엔드(mock.ts)를 쓴다. 제품 빌드에는 mock이 들어가지 않는다.
import type { AppInfo, ConnCreds, FileEntry, FsProgress, Node, Opened, PrefsKind, ProtocolInfo, RdpInput, RemoteHostSet, RemoteHostStatus, ServiceAction, SessionEvent, Settings, StatusEvent, SyncReport, TreeView } from './types';
import type { ProbedCert } from './vpn';

/** Tauri Channel과 모의 channel이 함께 맞추는 모양. */
export interface Chan<T> {
  onmessage: (m: T) => void;
}

export interface Backend {
  invoke<T>(cmd: string, args?: Record<string, unknown>): Promise<T>;
  channel<T>(): Chan<T>;
  listen<T>(event: string, cb: (payload: T) => void): Promise<() => void>;
}

let backend: Backend | null = null;

export async function initApi(): Promise<void> {
  const inTauri = typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
  if (__MOCK__ && !inTauri) {
    backend = (await import('./mock')).mockBackend();
    return;
  }
  const [{ invoke, Channel }, { listen }] = await Promise.all([import('@tauri-apps/api/core'), import('@tauri-apps/api/event')]);
  backend = {
    invoke: (cmd, args) => invoke(cmd, args),
    channel: <T>() => new Channel<T>() as unknown as Chan<T>,
    listen: async <T>(ev: string, cb: (p: T) => void) => listen<T>(ev, (e) => cb(e.payload)),
  };
}

/** 시험용: 백엔드를 바꿔 끼운다. */
export function setBackend(b: Backend): void {
  backend = b;
}

function be(): Backend {
  if (!backend) throw new Error('initApi() 전에 호출했습니다');
  return backend;
}

/** Rust 명령 오류는 문자열로 온다. 화면에 보일 문구로 맞춘다. */
export function errText(e: unknown): string {
  if (typeof e === 'string') return e;
  if (e instanceof Error) return e.message;
  return String(e);
}

const call = <T>(cmd: string, args?: Record<string, unknown>) => be().invoke<T>(cmd, args);

export const api = {
  appInfo: () => call<AppInfo>('app_info'),
  savePrefs: (p: Pick<Settings, 'theme' | 'locale' | 'terminal_font_size' | 'keep_in_tray'>) =>
    call<Settings>('save_prefs', { theme: p.theme, locale: p.locale, terminalFontSize: p.terminal_font_size, keepInTray: p.keep_in_tray }),
  /** 서버 주소·업데이트 채널을 정한다(빌드에 주소가 없는 배포판의 첫 실행). 관리자 승인 창이 뜬다. */
  setServer: (serverUrl: string, updateChannel: string) => call<Settings>('set_server', { serverUrl, updateChannel }),
  /** 로그인할 때 앱 실행(Windows 시작 프로그램, macOS 로그인 항목). */
  autostartGet: () => call<boolean>('autostart_get'),
  autostartSet: (enabled: boolean) => call<boolean>('autostart_set', { enabled }),
  /** 이 PC를 Sumunjang Remote로 원격 접속할 수 있게 하기(Windows만). 켜고 끄는 것은 관리자 계정만. */
  remoteHostGet: () => call<RemoteHostStatus>('remote_host_get'),
  /** 켜져 있을 때 다시 켜면 설정을 바꾼다. 전용 비밀번호는 저장하지 않고 agent로만 넘긴다. */
  remoteHostSet: (enabled: boolean, set?: RemoteHostSet) => call<RemoteHostStatus>('remote_host_set', { enabled, ...set }),
  /** 내 다른 장비가 비밀번호 없이 이 PC에 접속하는 것을 허용할지. */
  remoteHostSso: (enabled: boolean) => call<RemoteHostStatus>('remote_host_sso', { enabled }),
  remoteHostForget: (nodeKey: string) => call<RemoteHostStatus>('remote_host_forget', { nodeKey }),
  ssoLogin: () => call<string>('sso_login'),
  ssoCancel: () => call<void>('sso_cancel'),
  registerDevice: (name: string) => call<unknown>('register_device', { name }),
  signOut: (forgetDevice: boolean) => call<void>('sign_out', { forgetDevice }),

  agentStatus: () => call<StatusEvent>('agent_status'),
  agentConnect: () => call<StatusEvent>('agent_connect'),
  agentDisconnect: () => call<StatusEvent>('agent_disconnect'),
  /** 서비스를 설치·시작한다(OS 관리자 승인 창). */
  agentInstall: () => call<StatusEvent>('agent_install'),
  /** 서비스 시작·중지·재시작·자동 시작·제거(OS 관리자 승인 창). */
  agentService: (action: ServiceAction) => call<StatusEvent>('agent_service', { action }),
  /** 서비스 로그의 끝부분. */
  agentLogs: (lines = 300) => call<string>('agent_logs', { lines }),
  onStatus: (cb: (ev: StatusEvent) => void) => be().listen<StatusEvent>('agent-status', cb),

  /** 네트워크 화면: VPN 프로필·규칙표 요청을 agent에 그대로 넘긴다(형식은 mesh_agent::ipc::Request). */
  vpnCall: <T = unknown>(request: Record<string, unknown>) => call<T>('vpn_call', { request }),
  /** 게이트웨이에 TLS로 붙어 서버 인증서를 읽는다(핸드셰이크만 하고 끊는다). */
  probeServerCert: (host: string, port: number) => call<ProbedCert>('probe_server_cert', { host, port }),
  /** Tailscale 로그인 링크를 브라우저로 연다. 링크는 앱이 agent에서 직접 읽는다. */
  tsOpenLogin: (name: string) => call<null>('ts_open_login', { name }),

  /** 개인 설정(원격접속 연결, VPN 프로필, 라우팅 규칙)을 서버와 맞춘다. 종류를 비우면 전부. */
  prefsSync: (kinds?: PrefsKind[]) => call<SyncReport>('prefs_sync', { kinds: kinds ?? null }),
  /** 다른 기기에서 쓰는 VPN 프로필을 이 기기 비밀번호로 가져온다. */
  vpnImportSynced: (key: string, secrets: { password?: string; vpn_key?: string }) => call<unknown>('vpn_import_synced', { key, secrets }),
  /** 이 기기에 있는 VPN 프로필(`엔진:이름`)의 비밀번호를 다시 넣는다(설정은 그대로). */
  vpnSetSecrets: (key: string, secrets: { password: string; vpn_key?: string }) => call<unknown>('vpn_set_secrets', { key, secrets }),
  /** 가져오지 않을 프로필을 서버 목록에서 뺀다. */
  vpnDismissSynced: (key: string) => call<SyncReport>('vpn_dismiss_synced', { key }),
  /** 뒤에서 맞춘 결과 이 기기가 바뀌었을 때. */
  onPrefsSynced: (cb: (r: SyncReport) => void) => be().listen<SyncReport>('prefs-synced', cb),
  /** 시작 때 읽지 못한 로그인 정보를 뒤늦게 읽어 계정(연결 목록)이 바뀌었을 때. */
  onAccountChanged: (cb: () => void) => be().listen<null>('account-changed', () => cb()),

  termTree: () => call<TreeView>('term_tree'),
  termSchema: () => call<ProtocolInfo[]>('term_schema'),
  termAdd: (parentId: string, node: Node) => call<Node>('term_add', { parentId, node }),
  termUpdate: (node: Node) => call<Node>('term_update', { node }),
  /** 개인 연결을 폴더 parentId 아래 index 자리로 옮긴다(원래 자리에서 빠진 뒤 기준, null이면 맨 끝). */
  termMove: (id: string, parentId: string, index: number | null) => call<void>('term_move', { id, parentId, index }),
  termRemove: (id: string) => call<void>('term_remove', { id }),
  termCopy: (id: string) => call<Node>('term_copy', { id }),
  /** 비밀번호가 저장된 연결 id(지금 계정). */
  termSaved: () => call<string[]>('term_saved'),
  termForget: (id: string) => call<void>('term_forget', { id }),
  refreshCatalog: () => call<TreeView>('refresh_catalog'),

  /** Sumunjang Remote 화면 옆 SSH 터미널: 같은 노드·자격 증명으로 SSH 세션을 하나 더 연다. 출력은 onData, 종료는 onEvent. */
  termOpenCompanion(nodeId: string, creds: ConnCreds, cols: number, rows: number, onData: (b: unknown) => void, onEvent: (e: SessionEvent) => void) {
    const data = be().channel<unknown>();
    const events = be().channel<SessionEvent>();
    data.onmessage = onData;
    events.onmessage = onEvent;
    return call<Opened>('term_open_companion', { nodeId, password: creds.password || null, passphrase: creds.passphrase || null, useSaved: !!creds.useSaved, cols, rows, onData: data, onEvent: events });
  },

  /** 터미널 세션. 출력은 onData(날 바이트), 종료는 onEvent. */
  termOpen(nodeId: string, creds: ConnCreds, cols: number, rows: number, onData: (b: unknown) => void, onEvent: (e: SessionEvent) => void) {
    const data = be().channel<unknown>();
    const events = be().channel<SessionEvent>();
    data.onmessage = onData;
    events.onmessage = onEvent;
    return call<Opened>('term_open', { nodeId, password: creds.password || null, passphrase: creds.passphrase || null, useSaved: !!creds.useSaved, save: !!creds.save, cols, rows, onData: data, onEvent: events });
  },
  termWrite: (sid: number, data: string) => call<void>('term_write', { sid, data }),
  termResize: (sid: number, cols: number, rows: number) => call<void>('term_resize', { sid, cols, rows }),
  termClose: (sid: number) => call<void>('term_close', { sid }),

  /** SSH 세션 옆 SFTP. 돌려주는 값: 원격 홈 폴더. */
  fsOpen: (sid: number) => call<string>('fs_open', { sid }),
  fsList: (sid: number, path: string) => call<FileEntry[]>('fs_list', { sid, path }),
  /** 다운로드 폴더로 받는다. 돌려주는 값: 받은 경로. */
  fsDownload(sid: number, remote: string, onProgress: (p: FsProgress) => void) {
    const ch = be().channel<FsProgress>();
    ch.onmessage = onProgress;
    return call<string>('fs_download', { sid, remote, onProgress: ch });
  },
  /** 원격 폴더 remoteDir 안에 올린다. 돌려주는 값: 올린 원격 경로. */
  fsUpload(sid: number, local: string, remoteDir: string, onProgress: (p: FsProgress) => void) {
    const ch = be().channel<FsProgress>();
    ch.onmessage = onProgress;
    return call<string>('fs_upload', { sid, local, remoteDir, onProgress: ch });
  },
  /** 끌어내기용: 임시 폴더에 받아 둔다. 돌려주는 값: 받은 경로. */
  fsStage(sid: number, remote: string, onProgress: (p: FsProgress) => void) {
    const ch = be().channel<FsProgress>();
    ch.onmessage = onProgress;
    return call<string>('fs_stage', { sid, remote, onProgress: ch });
  },
  /** 받아 둔 파일을 이 창 밖(탐색기 등)으로 끌어낸다. 끄는 동안 호출이 이어지고, 놓거나 취소하면 끝난다. */
  dragOut(paths: string[]) {
    return call<void>('drag_out', { paths });
  },
  fsClose: (sid: number) => call<void>('fs_close', { sid }),
  fsReveal: (path: string) => call<void>('fs_reveal', { path }),

  rdpOpen(nodeId: string, creds: ConnCreds, width: number, height: number, onFrame: (b: unknown) => void, onEvent: (e: SessionEvent) => void) {
    const frames = be().channel<unknown>();
    const events = be().channel<SessionEvent>();
    frames.onmessage = onFrame;
    events.onmessage = onEvent;
    return call<Opened>('rdp_open', { nodeId, password: creds.password || null, useSaved: !!creds.useSaved, save: !!creds.save, width, height, onFrame: frames, onEvent: events });
  },
  rdpInput: (sid: number, events: RdpInput[]) => call<void>('rdp_input', { sid, events }),
  /** Sumunjang Remote: SSH 위 sumunjang-remote. 크기는 장치 픽셀, 프레임·입력 형식은 RDP와 같다. */
  sumunjangOpen(nodeId: string, creds: ConnCreds, width: number, height: number, onFrame: (b: unknown) => void, onEvent: (e: SessionEvent) => void) {
    const frames = be().channel<unknown>();
    const events = be().channel<SessionEvent>();
    frames.onmessage = onFrame;
    events.onmessage = onEvent;
    if (creds.own) return call<Opened>('sumunjang_open_own', { nodeId, password: creds.password || null, width, height, onFrame: frames, onEvent: events });
    return call<Opened>('sumunjang_open', {
      nodeId, password: creds.password || null, passphrase: creds.passphrase || null, useSaved: !!creds.useSaved, save: !!creds.save,
      width, height, onFrame: frames, onEvent: events,
    });
  },
  sumunjangInput: (sid: number, events: RdpInput[]) => call<void>('sumunjang_input', { sid, events }),
  sumunjangResize: (sid: number, width: number, height: number) => call<void>('sumunjang_resize', { sid, width, height }),
  sumunjangClose: (sid: number) => call<void>('sumunjang_close', { sid }),
  /** 파일·폴더를 원격 클립보드로 보낸다(원격에서 붙여넣으면 나온다). */
  sumunjangSendFiles: (sid: number, paths: string[]) => call<void>('sumunjang_send_files', { sid, paths }),
  /** 이 이름의 원격 모니터를 보인다. 원격이 버전 6 전이면 아무 일도 없다. */
  sumunjangSelectMonitor: (sid: number, name: string) => call<void>('sumunjang_select_monitor', { sid, name }),
  /** 파일을 끌고 창 위를 지나갈 때(Tauri `tauri://drag-over`). 좌표는 창 기준 CSS px. */
  onFileDragOver: (cb: (x: number, y: number) => void) =>
    be().listen<{ position: { x: number; y: number } }>('tauri://drag-over', (p) =>
      cb((p.position?.x ?? 0) / (window.devicePixelRatio || 1), (p.position?.y ?? 0) / (window.devicePixelRatio || 1)),
    ),
  /** 끌던 파일이 창을 벗어났을 때. */
  onFileDragLeave: (cb: () => void) => be().listen<unknown>('tauri://drag-leave', () => cb()),
  /** 앱 창에 파일을 끌어다 놓았을 때(Tauri `tauri://drag-drop`). 좌표는 창 기준 CSS px. */
  onFileDrop: (cb: (paths: string[], x: number, y: number) => void) =>
    be().listen<{ paths: string[]; position: { x: number; y: number } }>('tauri://drag-drop', (p) =>
      cb(p.paths ?? [], (p.position?.x ?? 0) / (window.devicePixelRatio || 1), (p.position?.y ?? 0) / (window.devicePixelRatio || 1)),
    ),
  rdpResize: (sid: number, width: number, height: number) => call<void>('rdp_resize', { sid, width, height }),
  rdpClose: (sid: number) => call<void>('rdp_close', { sid }),
  /** 앱 창을 OS 전체화면으로 바꾼다(Tauri 창 API). */
  setFullscreen: (value: boolean) => call<void>('plugin:window|set_fullscreen', { label: 'main', value }),
  isFullscreen: () => call<boolean>('plugin:window|is_fullscreen', { label: 'main' }),
};
