// 화면 없이 시험할 수 있는 순수 함수. 상태 표시, 트리 변환, RDP 프레임·입력 변환.
import type { BadgeKind, TreeNode } from '@sumunjang/ui-shared';
import type { AgentStatus, MonitorInfo, Node, ProtocolInfo, RdpInput, StatusEvent, TreeView, AppInfo } from './types';

// ---------- 연결 상태 ----------

/** 오류 경고를 닫을 때 기억하는 열쇠: 같은 오류가 같은 때 난 것이어야 같다. */
export function errorKey(text: string, at: number): string {
  return `${at}|${text}`;
}

export interface PhaseView {
  kind: BadgeKind;
  /** i18n 키 */
  label: string;
  /** 연결·끊기 버튼을 쓸 수 있는지 */
  canToggle: boolean;
  connected: boolean;
}

/** agent 상태 → 배지·문구. agent에 닿지 못하면(ok=false) 경고. */
export function phaseView(ev: StatusEvent | null): PhaseView {
  if (!ev) return { kind: 'offline', label: 'phase.unknown', canToggle: false, connected: false };
  if (!ev.ok || !ev.data) return { kind: 'danger', label: 'phase.unavailable', canToggle: false, connected: false };
  switch (ev.data.phase) {
    case 'connected':
      return { kind: 'ok', label: 'phase.connected', canToggle: true, connected: true };
    case 'connecting':
      return { kind: 'relay', label: 'phase.connecting', canToggle: true, connected: true };
    case 'disconnected':
      return { kind: 'offline', label: 'phase.disconnected', canToggle: true, connected: false };
    case 'needs_login':
      return { kind: 'warn', label: 'phase.needs_login', canToggle: false, connected: false };
    case 'logged_out':
      return { kind: 'warn', label: 'phase.logged_out', canToggle: false, connected: false };
    default:
      return { kind: 'warn', label: 'phase.unknown', canToggle: false, connected: false };
  }
}

/**
 * 이 기기를 (다시) 등록해야 하는지: agent가 응답하는데 기기 키가 없거나(logged_out, 재설치로 키체인 항목을 잃은 때 등)
 * 서버가 기기 인증을 거부한(needs_login) 때. 이때 앱은 첫 실행 로그인 화면으로 돌아간다.
 * agent에 닿지 못하는 것(ok=false)은 등록 문제가 아니라 서비스 문제라 여기에 넣지 않는다.
 */
export function needsRegistration(ev: StatusEvent | null): boolean {
  return !!ev?.ok && (ev.data?.phase === 'logged_out' || ev.data?.phase === 'needs_login');
}

/** 앱에 로그인한 계정과 이 기기를 등록한 계정이 다른가. 한쪽이라도 모르면 다르다고 하지 않는다. */
export function ownerMismatch(info: Pick<AppInfo, 'signed_in' | 'user_sub'> | null, ev: StatusEvent | null): boolean {
  const owner = ev?.ok ? ev.data?.owner_sub : null;
  return !!info?.signed_in && !!info.user_sub && !!owner && owner !== info.user_sub;
}

/** 앱의 로그인 토큰을 갱신할 수 없을 때 Rust(commands.rs `access_token`)가 돌려주는 오류 문구. */
export const NEED_LOGIN_ERROR = '다시 로그인해야 합니다';

/** 등록 실패가 앱 로그인을 다시 해야 하는 경우인지(그러면 기기 이름이 아니라 로그인을 다시 묻는다). */
export function isNeedLogin(err: string): boolean {
  return err.includes(NEED_LOGIN_ERROR);
}

/** 내 PC에 처음 접속하거나 비밀번호가 틀렸을 때 Rust(own_pc.rs)가 돌려주는 문구. 이때만 대상 PC의 비밀번호를 묻는다. */
const PC_PASSWORD_ERRORS = ['대상 PC의 비밀번호가 한 번 필요합니다', '대상 PC의 비밀번호가 맞지 않습니다'];
export function asksPcPassword(err: string): boolean {
  return PC_PASSWORD_ERRORS.some((m) => err.includes(m));
}

/** 메시 IP(첫 주소에서 접두사 길이를 뗀다). */
export function meshIp(st: AgentStatus | null | undefined): string {
  const a = st?.addresses?.[0];
  return a ? a.split('/')[0] : '';
}

/** 출구 요약: 규칙 ID 수와 장애로 넘긴 규칙 수(트레이 메뉴와 같은 계산, apps/sumunjang-app/src/tray.rs). */
export function egressSummary(st: AgentStatus | null | undefined): { rules: number; failover: number } {
  const entries = st?.engine?.egress?.entries ?? [];
  const rules = new Set(entries.map((e) => e.rule_id).filter(Boolean));
  const failover = new Set(entries.filter((e) => e.degraded).map((e) => e.rule_id).filter(Boolean));
  return { rules: rules.size, failover: failover.size };
}

// ---------- 기기 이름(서버 쪽 검증의 미리 보기. 최종 판단은 Rust) ----------

export function deviceNameProblem(raw: string): string | null {
  const s = raw.trim().toLowerCase();
  if (!s) return 'onb.device.empty';
  if (s.length > 63 || !/^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(s)) return 'onb.device.invalid';
  return null;
}

/** 첫 실행에서 넣는 서버 주소 검사. 스킴이 없으면 https로 본다. 최종 검사는 agent(`mesh-agent configure`)가 한다. */
export function serverUrlProblem(raw: string): string | null {
  const s = raw.trim();
  if (!s) return 'onb.server.empty';
  const full = s.includes('://') ? s : `https://${s}`;
  if (!/^https?:\/\//.test(full)) return 'onb.server.https';
  try {
    const u = new URL(full);
    if (!u.hostname || u.username || u.password || u.search || u.hash || /[\s"'`\\]/.test(s)) return 'onb.server.invalid';
  } catch {
    return 'onb.server.invalid';
  }
  return null;
}

/** 업데이트 채널 이름 규칙(mesh_proto::update::is_channel_name과 같다). */
export function channelProblem(raw: string): string | null {
  return /^[a-z0-9-]{1,32}$/.test(raw.trim()) ? null : 'onb.server.channelInvalid';
}

// ---------- 연결 트리 ----------

export const MANAGED_PREFIX = 'm:';

export function isManaged(id: string): boolean {
  return id.startsWith(MANAGED_PREFIX);
}

/** term-model Node → ui-shared TreeNode. 오른쪽 회색 글자는 프로토콜과 호스트. */
export function toTreeNodes(nodes: Node[] | undefined): TreeNode[] {
  return (nodes ?? []).map((n) => ({
    id: n.id,
    label: n.name || n.conn?.host || n.id,
    meta: n.kind === 'session' && n.conn ? `${n.conn.protocol} · ${n.conn.host}` : undefined,
    children: n.kind === 'folder' ? toTreeNodes(n.children) : undefined,
  }));
}

/** 관리 연결을 내 장비와 회사 제공으로 나눈다. */
export function splitManaged(tree: TreeView): { own: Node[]; company: Node[] } {
  const all = tree.managed?.children ?? [];
  const own = (n: Node) => !!tree.targets?.[n.id]?.own;
  return { own: all.filter(own), company: all.filter((n) => !own(n)) };
}

/** 관리 연결에는 접속할 계정이 없다. 앱 안에서 여는 방식이면 개인 연결로 복사해 계정을 넣어야 한다. */
export function needsAccount(n: Node, mode: OpenMode): boolean {
  return isManaged(n.id) && !n.conn?.user && mode !== 'external' && mode !== 'unsupported';
}

export function findNode(root: Node | null | undefined, id: string): Node | null {
  if (!root) return null;
  if (root.id === id) return root;
  for (const c of root.children ?? []) {
    const f = findNode(c, id);
    if (f) return f;
  }
  return null;
}

/** 스키마 기본값으로 옵션을 채운다(이미 있는 값은 둔다). */
export function withDefaults(info: ProtocolInfo, options: Record<string, unknown> = {}): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const o of info.options) out[o.key] = o.key in options ? options[o.key] : o.default;
  return out;
}

/** 저장할 옵션: 기본값과 같은 것은 빼서 파일을 짧게 둔다. */
export function stripDefaults(info: ProtocolInfo, options: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const o of info.options) {
    const v = options[o.key];
    if (v !== undefined && v !== o.default && v !== '') out[o.key] = v;
  }
  return out;
}

export type OpenMode = 'terminal' | 'rdp' | 'sumunjang' | 'external' | 'unsupported';

/** 세션을 어디서 열지. RDP는 내장(IronRDP) 우선, `embedded: false`면 외부 뷰어. */
export function openMode(n: Node, rdpBuiltin: boolean): OpenMode {
  const p = n.conn?.protocol;
  if (!p || n.kind !== 'session') return 'unsupported';
  if (p === 'ssh') return 'terminal';
  if (p === 'rdp') return rdpBuiltin && n.conn?.options?.embedded !== false ? 'rdp' : 'external';
  if (p === 'vnc') return 'external';
  if (p === 'sumunjang') return 'sumunjang';
  return 'unsupported';
}

// ---------- RDP 화면 ----------

export interface RdpFrame {
  x: number;
  y: number;
  w: number;
  h: number;
  fullW: number;
  fullH: number;
  rgba: Uint8ClampedArray;
}

/** channel 메시지를 바이트로(Tauri는 ArrayBuffer, 시험·모의는 배열도 준다). */
export function toBytes(m: unknown): Uint8Array {
  if (m instanceof Uint8Array) return m;
  if (m instanceof ArrayBuffer) return new Uint8Array(m);
  if (Array.isArray(m)) return Uint8Array.from(m as number[]);
  return new Uint8Array();
}

/** `[x, y, w, h, 전체 폭, 전체 높이]`(u16 LE) + RGBA. 길이가 맞지 않으면 null. */
export function parseFrame(bytes: Uint8Array): RdpFrame | null {
  if (bytes.byteLength < 12) return null;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, 12);
  const [x, y, w, h, fullW, fullH] = [0, 2, 4, 6, 8, 10].map((o) => dv.getUint16(o, true));
  if (w === 0 || h === 0 || bytes.byteLength !== 12 + w * h * 4 || x + w > fullW || y + h > fullH) return null;
  return { x, y, w, h, fullW, fullH, rgba: new Uint8ClampedArray(bytes.buffer, bytes.byteOffset + 12, w * h * 4) };
}

/** 화면 좌표(CSS px) → 원격 픽셀. canvas는 비율을 지키며 늘어나므로(letterbox) 여백을 뺀다. */
export function remotePoint(
  clientX: number,
  clientY: number,
  rect: { left: number; top: number; width: number; height: number },
  fullW: number,
  fullH: number,
): { x: number; y: number } {
  const scale = Math.min(rect.width / fullW, rect.height / fullH) || 1;
  const ox = rect.left + (rect.width - fullW * scale) / 2;
  const oy = rect.top + (rect.height - fullH * scale) / 2;
  const clamp = (v: number, max: number) => Math.max(0, Math.min(max - 1, Math.round(v)));
  return { x: clamp((clientX - ox) / scale, fullW), y: clamp((clientY - oy) / scale, fullH) };
}

/** 휠: DOM deltaY > 0 이 아래, RDP는 양수가 위. 한 칸 = 120. */
export function wheelInput(deltaX: number, deltaY: number, deltaMode: number): RdpInput | null {
  const vertical = Math.abs(deltaY) >= Math.abs(deltaX);
  const d = vertical ? deltaY : deltaX;
  if (d === 0) return null;
  const px = deltaMode === 1 ? d * 40 : deltaMode === 2 ? d * 800 : d;
  const units = Math.max(-1200, Math.min(1200, Math.round((-px / 100) * 120))) || -Math.sign(px) * 120;
  return { type: 'wheel', vertical, units: vertical ? units : -units };
}

/** 키 이벤트 → 입력. 스캔 코드 변환은 Rust 쪽(rdp.rs `scancode`)에서 한다. */
export function keyInput(code: string, down: boolean, repeat = false): RdpInput | null {
  if (!code || code === 'Unidentified') return null;
  if (repeat && !down) return null;
  return { type: 'key', code, down };
}

/** 원격 경로의 상위 폴더. 맨 위면 그대로. */
export function parentPath(path: string): string {
  const trimmed = path.length > 1 ? path.replace(/\/+$/, '') : path;
  const i = trimmed.lastIndexOf('/');
  if (i <= 0) return '/';
  return trimmed.slice(0, i);
}

/** 원격 폴더 dir 아래 name. */
export function joinPath(dir: string, name: string): string {
  return dir.endsWith('/') ? dir + name : `${dir}/${name}`;
}

/** 1536 → "1.5 KB". */
export function fmtSize(n: number): string {
  if (n < 1024) return `${n} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let v = n / 1024;
  let u = 0;
  while (v >= 1024 && u < units.length - 1) {
    v /= 1024;
    u++;
  }
  return `${v < 10 ? v.toFixed(1) : Math.round(v)} ${units[u]}`;
}

// ---------- Sumunjang Remote 모니터 ----------

/** 원격 모니터를 왼쪽부터(같은 칸이면 위부터) 늘어놓는다. 버튼 번호는 이 차례다. */
export function orderMonitors(list: MonitorInfo[]): MonitorInfo[] {
  return [...list].sort((a, b) => a.x - b.x || a.y - b.y);
}

/** `current` 옆(`step` 1은 오른쪽, -1은 왼쪽) 모니터의 이름. 끝에서는 반대쪽 끝으로 돈다. 모니터가 하나뿐이면 `null`. */
export function nextMonitor(list: MonitorInfo[], current: string, step: 1 | -1): string | null {
  const order = orderMonitors(list);
  if (order.length < 2) return null;
  const at = order.findIndex((m) => m.name === current);
  const from = at < 0 ? order.findIndex((m) => m.primary) : at;
  return order[(Math.max(0, from) + step + order.length) % order.length].name;
}

/** 원격 접속 설정 칸의 문제. 없으면 빈 객체(적용할 수 있다). `current`는 지금 등록된 설정이다. */
export function remoteHostProblems(
  f: { port: string; owner: string; mode: 'windows' | 'own'; password: string },
  current: { owner?: string | null; has_password?: boolean },
): { port?: 'port'; owner?: 'owner'; password?: 'short' | 'required' | 'ownerChanged' } {
  const out: ReturnType<typeof remoteHostProblems> = {};
  if (!/^\d{1,5}$/.test(f.port.trim()) || Number(f.port) < 1 || Number(f.port) > 65535) out.port = 'port';
  if (!f.owner.trim()) out.owner = 'owner';
  if (f.mode === 'own') {
    // Windows처럼 대소문자를 가리지 않고, `.\name`은 `name`과 같다(agent `same_owner`).
    const bare = (s: string) => s.trim().replace(/^(\.\\)+/, '').toLowerCase();
    if (f.password) {
      if ([...f.password].length < 8) out.password = 'short';
    } else if (!current.has_password) out.password = 'required';
    else if (bare(f.owner) !== bare(current.owner ?? '')) out.password = 'ownerChanged';
  }
  return out;
}
