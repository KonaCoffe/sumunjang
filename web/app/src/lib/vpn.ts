// 네트워크 화면: agent의 VPN 엔진(FortiGate·AnyConnect·AXGate·WireGuard·Tailscale) 목록을 한 모양으로 합치고, 요청을 만든다.
// 요청 형식은 mesh_agent::ipc::Request(docs/client-agent.md 4장)와 같다. 앱은 `vpn_call`로 그대로 넘긴다.

export type VpnEngine = 'forti' | 'ac' | 'axgate' | 'wg' | 'ts';

export const ENGINE_LABEL: Record<VpnEngine, string> = {
  forti: 'FortiGate',
  ac: 'AnyConnect',
  axgate: 'AXGate',
  wg: 'WireGuard',
  ts: 'Tailscale',
};

/** 화면 상태. 엔진마다 이름이 다른 단계(phase/state)를 이 다섯으로 줄인다. `login`은 Tailscale 로그인 기다림. */
export type VpnState = 'off' | 'connecting' | 'login' | 'on' | 'failed';

export interface VpnItem {
  engine: VpnEngine;
  name: string;
  host: string;
  state: VpnState;
  /** 엔진의 원래 단계 이름(자세히 보기). */
  phase: string;
  /** 규칙표에 낸(연결 중) 또는 프로필에 적은 대역. */
  routes: string[];
  /** 게이트웨이가 주는 경로도 받는가(FortiGate). */
  gatewayRoutes: boolean;
  error: string | null;
  warnings: string[];
  priority: number;
  /** 서비스가 시작될 때 자동으로 연결한다(SSL VPN). */
  autoConnect: boolean;
  /** Tailscale 로그인 링크가 나와 있다(링크 자체는 앱이 agent에서 직접 읽어 연다). */
  loginReady: boolean;
  /** Tailscale tailnet 기기(이름·온라인). */
  peers: { name: string; online: boolean }[];
  /** agent가 돌려준 프로필 그대로(편집 때 건드리지 않은 설정을 지키려고 둔다). 비밀은 들어 있지 않다. */
  raw: Record<string, any>;
}

type Raw = Record<string, any>;

function stateOf(connected: boolean, phase: string): VpnState {
  if (phase === 'failed') return 'failed';
  if (phase === 'needs_login') return 'login';
  if (['connecting', 'reconnecting', 'signing_in', 'tunneling', 'dhcp', 'starting', 'restarting'].includes(phase)) return 'connecting';
  if (connected || phase === 'connected' || phase === 'running') return 'on';
  return 'off';
}

function strs(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
}

const parseUrl = (u: unknown): URL | null => {
  try {
    return typeof u === 'string' ? new URL(u) : null;
  } catch {
    return null;
  }
};
const hostOf = (u: string) => parseUrl(u)?.host ?? u;

/** 열어도 되는 로그인 링크: https이거나, 프로필에 정한 제어 서버(Headscale)와 같은 곳의 http(앱 `ts_login_url`과 같다). */
function loginUrlOk(url: unknown, control: unknown): boolean {
  const a = parseUrl(url);
  return a?.protocol === 'https:' || (a?.protocol === 'http:' && a.origin === parseUrl(control)?.origin);
}

/** 엔진의 `*_list` 응답(`{items:[{profile, connected, status}]}`)을 화면 항목으로 바꾼다. */
export function toItems(engine: VpnEngine, data: unknown): VpnItem[] {
  const items: Raw[] = Array.isArray((data as Raw)?.items) ? (data as Raw).items : [];
  return items.map((it) => {
    const p: Raw = it.profile ?? {};
    const s: Raw = it.status ?? {};
    const connected = !!it.connected;
    const phase = String(s.phase ?? s.state ?? (connected ? 'connected' : 'stopped'));
    const live = strs(s.routes ?? s.plan?.routes);
    let host = '';
    let routes: string[] = [];
    let gatewayRoutes = false;
    switch (engine) {
      case 'forti':
        host = p.port && p.port !== 443 ? `${p.host}:${p.port}` : String(p.host ?? '');
        routes = strs(p.options?.routes);
        gatewayRoutes = p.options?.use_gateway_routes !== false;
        break;
      case 'ac':
        host = String(p.server ?? '');
        routes = strs(p.routes);
        break;
      case 'axgate':
        host = p.port ? `${p.host}:${p.port}` : String(p.host ?? '');
        routes = strs(p.routes);
        gatewayRoutes = p.use_dhcp_routes !== false;
        break;
      case 'wg':
        host = strs((p.peers ?? []).map((x: Raw) => x?.endpoint)).join(', ');
        routes = strs(p.routes);
        break;
      case 'ts':
        host = [s.self_name || p.hostname, p.control_url && hostOf(p.control_url)].filter(Boolean).join(' · ');
        gatewayRoutes = p.accept_routes !== false;
        break;
    }
    return {
      engine,
      name: String(p.name ?? ''),
      host,
      state: stateOf(connected, phase),
      phase,
      routes: connected && live.length ? live : routes,
      gatewayRoutes,
      error: (s.last_error as string) || null,
      warnings: strs(s.warnings ?? s.plan?.warnings ?? p.warnings),
      priority: Number(p.priority ?? 0),
      autoConnect: !!p.auto_connect,
      loginReady: loginUrlOk(s.auth_url, p.control_url),
      peers: Array.isArray(s.peers) ? s.peers.map((x: Raw) => ({ name: String(x?.name ?? ''), online: !!x?.online })) : [],
      raw: p,
    };
  });
}

/** 여러 엔진의 항목을 규칙표 순서(priority)대로. 같으면 엔진·이름 순. */
export function sortItems(items: VpnItem[]): VpnItem[] {
  return [...items].sort((a, b) => a.priority - b.priority || a.engine.localeCompare(b.engine) || a.name.localeCompare(b.name));
}

export const listRequest: Record<VpnEngine, Raw> = {
  forti: { cmd: 'forti_list' },
  ac: { cmd: 'ac_list' },
  axgate: { cmd: 'axgate', op: 'list' },
  wg: { cmd: 'wg_list' },
  ts: { cmd: 'tailscale', op: 'list' },
};

export type VpnAction = 'connect' | 'disconnect' | 'remove';

/** 연결·끊기·지우기 요청. `otp`는 FortiGate·AnyConnect 연결에만 붙고 저장되지 않는다. */
export function actionRequest(engine: VpnEngine, name: string, action: VpnAction, otp?: string): Raw {
  if (engine === 'axgate') return { cmd: 'axgate', op: action, name };
  if (engine === 'ts') return { cmd: 'tailscale', op: action, name };
  const prefix = engine === 'ac' ? 'ac' : engine;
  const req: Raw = { cmd: `${prefix}_${action}`, name };
  if (action === 'connect' && otp && (engine === 'forti' || engine === 'ac')) req.otp = otp;
  return req;
}

/** 자동 연결을 켤 수 있는 엔진(Tailscale은 연결해 두면 늘 다시 붙는다). */
export const canAuto = (e: VpnEngine) => e === 'forti' || e === 'ac' || e === 'axgate';

/** 서비스가 시작될 때 자동으로 연결할지. */
export const autoRequest = (engine: VpnEngine, name: string, enabled: boolean): Raw =>
  engine === 'axgate' ? { cmd: 'axgate', op: 'set_auto', name, enabled } : { cmd: `${engine}_set_auto`, name, enabled };

/** Tailscale 연결. 사전 인증 키는 등록할 때 한 번만 쓰고 저장되지 않는다. */
export function tsConnectRequest(name: string, authKey?: string): Raw {
  const req = actionRequest('ts', name, 'connect');
  if (authKey?.trim()) req.auth_key = authKey.trim();
  return req;
}

/** 제어 서버 주소: 경로·계정 없이 http(s)만. 비우면 Tailscale. */
export const validControlUrl = (u: string) => u.trim() === '' || /^https?:\/\/[^\s/@?#]+\/?$/.test(u.trim());

/** Tailscale 프로필 만들기. 기기 이름을 비우면 agent가 이 기기 이름을, 제어 서버를 비우면 Tailscale을 쓴다. */
export function tsAddRequest(name: string, hostname?: string, controlUrl?: string): Raw {
  const req: Raw = { cmd: 'tailscale', op: 'add', name };
  if (hostname?.trim()) req.hostname = hostname.trim();
  if (controlUrl?.trim()) req.control_url = controlUrl.trim();
  return req;
}

/** 추가 대화창이 만들 수 있는 VPN 종류. */
export type AddEngine = 'ts' | 'forti' | 'ac' | 'axgate' | 'wg';
export const ADD_ENGINES: AddEngine[] = ['forti', 'ac', 'axgate', 'wg', 'ts'];

/** 추가 대화창 입력. 엔진마다 쓰는 칸만 쓰고 나머지는 무시한다. */
export interface AddVpnInput {
  engine: AddEngine;
  name: string;
  /** Tailscale: tailnet에 보일 기기 이름. */
  hostname: string;
  /** Tailscale: 자체 제어 서버(Headscale) 주소와 사전 인증 키. */
  controlUrl: string;
  authKey: string;
  /** FortiGate·AXGate: 게이트웨이 이름 또는 IP. */
  host: string;
  port: string;
  username: string;
  password: string;
  realm: string;
  /** AnyConnect: `https://host[:port][/path]`. */
  server: string;
  group: string;
  /** AXGate. */
  vpnKey: string;
  setupUrl: string;
  /** 사내 자체 서명 인증서일 때만: 서버 인증서 SHA-256 지문. */
  certSha256: string;
  /** 공백·쉼표·줄바꿈으로 나눈 대역. */
  routes: string;
  dnsDomains: string;
  /** WireGuard `.conf` 본문. */
  conf: string;
  allowDefaultRoute: boolean;
}

export const emptyAddInput = (engine: AddEngine = 'forti'): AddVpnInput => ({
  engine, name: '', hostname: '', controlUrl: '', authKey: '', host: '', port: '', username: '', password: '', realm: '', server: '', group: '', vpnKey: '',
  setupUrl: '', certSha256: '', routes: '', dnsDomains: '', conf: '', allowDefaultRoute: false,
});

/** 공백·쉼표·줄바꿈으로 나눈 목록. */
export const splitList = (s: string): string[] => s.split(/[\s,]+/).filter(Boolean);

/** 게이트웨이 주소: 스킴·경로 없이 이름 또는 IP(agent `forti_import`의 `host`). */
export const validHost = (h: string) => /^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$/.test(h.trim());

/** 포트(1~65535). */
const portOk = (p: string) => /^\d{1,5}$/.test(p.trim()) && Number(p) >= 1 && Number(p) <= 65535;
/** 포트: 비우면 기본값을 쓰는 엔진용. */
export const validOptPort = (p: string) => p.trim() === '' || portOk(p);

/** AnyConnect 서버 주소: https만. */
export const validHttpsUrl = (u: string) => /^https:\/\/[^\s/]+(\/\S*)?$/.test(u.trim());

/** 접두사 하나의 모양(IPv4·IPv6). 범위 검사는 agent가 한다. */
const cidrShape = (c: string) => /^[0-9A-Fa-f:.]+\/\d{1,3}$/.test(c);
export const validRouteList = (s: string) => splitList(s).every(cidrShape);

/** 게이트웨이가 내놓은 서버 인증서(`probe_server_cert`). 지문을 확인하고 프로필에 고정하려고 읽는다. */
export interface ProbedCert {
  fingerprint: string;
  subject: string;
  issuer: string;
  not_after: string;
  /** OS 신뢰 저장소가 이미 믿는 인증서(그러면 지문을 고정하지 않아도 된다). */
  trusted: boolean;
}

/** 인증서를 읽어 올 곳. 입력이 모자라거나 잘못이면 없음. FortiGate·AnyConnect는 접속 주소, AXGate는 로그인 주소(비우면 8882). */
export function probeTarget(i: AddVpnInput): { host: string; port: number } | null {
  const fromUrl = (u: string) => {
    if (!validHttpsUrl(u)) return null;
    try {
      const x = new URL(u.trim());
      return { host: x.hostname.replace(/^\[|\]$/g, ''), port: x.port ? Number(x.port) : 443 };
    } catch {
      return null;
    }
  };
  switch (i.engine) {
    case 'forti':
      return validHost(i.host) && validOptPort(i.port) ? { host: i.host.trim(), port: i.port.trim() ? Number(i.port) : 443 } : null;
    case 'ac':
      return fromUrl(i.server);
    case 'axgate':
      if (i.setupUrl.trim()) return fromUrl(i.setupUrl);
      return validHost(i.host) ? { host: i.host.trim(), port: 8882 } : null;
    default:
      return null;
  }
}

/** 화면에서 편집할 수 있는 종류. WireGuard는 비밀키가 든 .conf를 다시 받아야 하고 Tailscale은 바꿀 설정이 없어 지우고 다시 추가한다. */
export const canEdit = (e: VpnEngine) => e === 'forti' || e === 'ac' || e === 'axgate';

const joinList = (v: unknown) => strs(v).join(' ');

/** 기존 프로필을 편집 대화창 입력으로 바꾼다. 비밀(비밀번호, VPN Key)은 agent가 돌려주지 않아 비워 둔다. */
export function editInput(i: VpnItem): AddVpnInput {
  const p = i.raw;
  const base: AddVpnInput = { ...emptyAddInput(i.engine as AddEngine), name: i.name };
  switch (i.engine) {
    case 'forti':
      return {
        ...base, host: String(p.host ?? ''), port: p.port && p.port !== 443 ? String(p.port) : '', username: String(p.username ?? ''),
        realm: String(p.realm ?? ''), certSha256: String(p.server_cert_sha256 ?? ''), routes: joinList(p.options?.routes), dnsDomains: joinList(p.options?.dns_domains),
      };
    case 'ac':
      return {
        ...base, server: String(p.server ?? ''), group: String(p.group ?? ''), username: String(p.username ?? ''),
        certSha256: String(p.server_cert_sha256 ?? ''), routes: joinList(p.routes), dnsDomains: joinList(p.dns_domains),
      };
    case 'axgate':
      return {
        ...base, host: String(p.host ?? ''), port: p.port ? String(p.port) : '', username: String(p.username ?? ''), setupUrl: String(p.setup_url ?? ''),
        certSha256: String(p.server_cert_sha256 ?? ''), routes: joinList(p.routes), dnsDomains: joinList(p.dns_domains),
      };
    default:
      return base;
  }
}

/** 대화창 입력이 이 엔진의 필수 칸을 채웠는가. 편집이면 비밀은 비워도 된다(저장된 값을 그대로 쓴다). */
export function addVpnValid(i: AddVpnInput, editing = false): boolean {
  if (!validProfileName(i.name.trim())) return false;
  const common = validRouteList(i.routes) && !!i.name.trim();
  const secret = (v: string) => editing || !!v;
  switch (i.engine) {
    case 'ts':
      return validControlUrl(i.controlUrl);
    case 'forti':
      return common && validHost(i.host) && validOptPort(i.port) && !!i.username.trim() && secret(i.password);
    case 'ac':
      return common && validHttpsUrl(i.server) && !!i.username.trim() && secret(i.password);
    case 'axgate':
      return common && validHost(i.host) && portOk(i.port) && !!i.username.trim() && secret(i.password) && secret(i.vpnKey) && (!i.setupUrl.trim() || validHttpsUrl(i.setupUrl));
    case 'wg':
      return common && i.conf.trim().includes('[Interface]');
  }
}

const strip = (p: Raw | undefined, drop: string[]): Raw => {
  const o: Raw = { ...(p ?? {}) };
  for (const k of drop) delete o[k];
  return o;
};
const setOrDrop = (o: Raw, k: string, v: string) => {
  if (v) o[k] = v;
  else delete o[k];
};

/**
 * 추가 요청. 형식은 agent `Request`(docs/client-agent.md 4장)와 같다. 비밀은 agent가 OS 비밀 저장소에 둔다.
 * `base`는 편집할 프로필(`VpnItem.raw`): 대화창에 없는 설정(경로 옵션, 터널 옵션 등)을 그대로 지킨다.
 * 비운 비밀은 보내지 않아 저장된 값을 쓴다.
 */
export function addVpnRequest(i: AddVpnInput, base?: Raw): Raw {
  const name = i.name.trim();
  const routes = splitList(i.routes);
  const dns = splitList(i.dnsDomains);
  const pin = i.certSha256.trim();
  switch (i.engine) {
    case 'ts':
      return tsAddRequest(name, i.hostname, i.controlUrl);
    case 'forti': {
      const settings = strip(base, ['name', 'priority', 'has_password', 'auto_connect']);
      Object.assign(settings, { host: i.host.trim(), port: i.port.trim() ? Number(i.port) : 443, username: i.username.trim(), realm: i.realm.trim() });
      setOrDrop(settings, 'server_cert_sha256', pin);
      settings.options = { use_gateway_routes: true, dns_servers: [], ...(base?.options ?? {}), routes, dns_domains: dns };
      const req: Raw = { cmd: 'forti_import', name, settings };
      if (i.password) req.password = i.password;
      return req;
    }
    case 'ac': {
      const profile = strip(base, ['name', 'priority', 'has_password', 'auto_connect']);
      Object.assign(profile, { server: i.server.trim(), username: i.username.trim(), routes, dns_domains: dns });
      setOrDrop(profile, 'group', i.group.trim());
      setOrDrop(profile, 'server_cert_sha256', pin);
      if (i.password) profile.password = i.password;
      return { cmd: 'ac_import', name, profile };
    }
    case 'axgate': {
      const profile = strip(base, ['priority', 'has_password', 'auto_connect']);
      Object.assign(profile, { name, host: i.host.trim(), port: Number(i.port), username: i.username.trim(), tls_tunnel: base?.tls_tunnel ?? true, routes, dns_domains: dns });
      setOrDrop(profile, 'setup_url', i.setupUrl.trim());
      setOrDrop(profile, 'server_cert_sha256', pin);
      const secrets: Raw = {};
      if (i.password) secrets.password = i.password;
      if (i.vpnKey) secrets.vpn_key = i.vpnKey;
      return { cmd: 'axgate', op: 'import', name, profile, secrets };
    }
    case 'wg':
      return { cmd: 'wg_import', name, conf: i.conf, options: { allow_default_route: i.allowDefaultRoute, routes } };
  }
}

/** 프로필 이름 규칙(agent `check_name`과 같다). */
export const validProfileName = (n: string) => /^[a-z0-9][a-z0-9_-]{0,31}$/.test(n);

/** 2단계 인증 코드를 받을 수 있는 엔진. */
export const takesOtp = (e: VpnEngine) => e === 'forti' || e === 'ac';

/** 규칙표 한 줄(agent `routes` 응답의 `rules`). */
export interface RuleRow {
  prefix: string;
  engine: string;
  locked: boolean;
  direct: boolean;
  /** 사용자가 앱에서 정한 규칙에서 왔다. */
  custom: boolean;
  /** 쓰이는 줄인가. 끈 줄은 규칙표에는 들어가지 않고 켜 볼 수 있게 남아 있다. */
  enabled: boolean;
  /** VPN이 낸 대역을 끌 때 보내는 원래 대역(줄이 쪼개져 있어도 이 값으로 끈다). */
  claim?: string;
}

export function toRules(data: unknown): RuleRow[] {
  const rules: Raw[] = Array.isArray((data as Raw)?.rules) ? (data as Raw).rules : [];
  return rules.map((r) => ({ prefix: String(r.prefix ?? ''), engine: String(r.engine ?? ''), locked: !!r.locked, direct: !!r.direct, custom: !!r.custom, enabled: r.enabled !== false, ...(r.claim ? { claim: String(r.claim) } : {}) }));
}

// ---- 내 라우팅 규칙(agent `user_routes`) ----

/** 엔진에 넣지 않고 원래 인터넷으로 둔다. */
export const VIA_DIRECT = 'direct';

export interface UserRoute {
  prefix: string;
  /** `direct` 또는 엔진 id(`forti:office`, `ts:home` …). */
  via: string;
  /** 이 기기에서 쓰는 규칙인가(환경에 따라 끄고 켠다. 기기마다 다른 값이라 서버와 맞추지 않는다). */
  enabled: boolean;
  /** 지금 쓰이는가(켜져 있고 보내는 VPN이 연결돼 있음). */
  active: boolean;
}

export function toUserRoutes(data: unknown): UserRoute[] {
  const items: Raw[] = Array.isArray((data as Raw)?.items) ? (data as Raw).items : [];
  return items.map((r) => ({ prefix: String(r.prefix ?? ''), via: String(r.via ?? ''), enabled: r.enabled !== false, active: !!r.active }));
}

export const userRoutesList: Raw = { cmd: 'user_routes', op: 'list' };

/** 더하기·바꾸기. 접두사를 바꾸면 `oldPrefix`로 원래 규칙을 지운다. `enabled`를 주면 켜고 끈다(없으면 그대로, 새 규칙은 켬). */
export function userRoutePut(prefix: string, via: string, oldPrefix?: string, enabled?: boolean): Raw {
  const req: Raw = { cmd: 'user_routes', op: 'put', prefix, via };
  if (oldPrefix && oldPrefix !== prefix) req.old_prefix = oldPrefix;
  if (enabled !== undefined) req.enabled = enabled;
  return req;
}

/** VPN이 스스로 내는 대역을 이 기기에서 끄고 켠다. 잠긴(서버) 규칙은 끌 수 없다. */
export const userRouteClaim = (prefix: string, enabled: boolean): Raw => ({ cmd: 'user_routes', op: 'claim', prefix, enabled });

export const userRouteRemove = (prefix: string): Raw => ({ cmd: 'user_routes', op: 'remove', prefix });

/** 보낼 곳 목록: 직접 + 이 기기의 VPN 프로필. 규칙이 가리키는데 프로필이 없으면 그것도 넣는다(지운 프로필). */
export function viaOptions(items: VpnItem[], current?: string): { value: string; label: string }[] {
  const opts = items.map((i) => ({ value: `${i.engine}:${i.name}`, label: engineLabel(`${i.engine}:${i.name}`) }));
  if (current && current !== VIA_DIRECT && !opts.some((o) => o.value === current)) opts.push({ value: current, label: engineLabel(current) });
  return opts;
}

/** 내 규칙으로 받을 수 있는 대역인가: /0·/1은 사실상 전체라 받지 않는다. */
export function userPrefixOk(normalized: string): boolean {
  const bits = Number(normalized.split('/')[1] ?? (normalized.includes(':') ? 128 : 32));
  return Number.isFinite(bits) && bits >= 2;
}

// ---- 다른 기기에서 쓰는 VPN 프로필 ----

export interface PendingVpn {
  key: string;
  engine: VpnEngine;
  name: string;
  settings: Raw;
}

/** 저장된 비밀(비밀번호, AXGate VPN Key)이 없어 연결하지 못한 오류인가. 비밀을 다시 넣으면 된다. */
export function isMissingSecret(msg: string): boolean {
  return /저장된 (비밀번호|VPN Key)가 없습니다|비밀번호가 비밀 저장소에 없습니다/.test(msg);
}

/** 비밀번호를 넣는 엔진(Tailscale은 브라우저 로그인, WireGuard는 설정 파일의 키). */
export function takesSecret(engine: VpnEngine): boolean {
  return engine === 'forti' || engine === 'ac' || engine === 'axgate';
}

/** 가져올 때 넣어야 하는 비밀(엔진마다). */
export function secretFields(engine: VpnEngine): ('password' | 'vpn_key')[] {
  return engine === 'axgate' ? ['password', 'vpn_key'] : ['password'];
}

/** 가져올 프로필의 서버·주소 표시. */
export function pendingHost(p: PendingVpn): string {
  const s = p.settings ?? {};
  if (p.engine === 'ac') return String(s.server ?? '');
  return s.port && !(p.engine === 'forti' && s.port === 443) ? `${s.host}:${s.port}` : String(s.host ?? '');
}

/** 규칙표·whereis의 엔진 id(`mesh`, `forti:office` …)를 화면 이름으로. */
export function engineLabel(id: string): string {
  if (!id) return '';
  if (id === 'mesh') return 'sumunjang mesh';
  const [kind, name] = id.split(':');
  const label = ENGINE_LABEL[kind as VpnEngine] ?? kind;
  return name ? `${label} · ${name}` : label;
}

