// 개발용 가짜 백엔드(`npm run dev -w app`). 브라우저에서 화면 흐름을 볼 수 있게 Rust 명령을 흉내 낸다.
// 제품 빌드(`vite build`)에서는 __MOCK__이 false라 이 파일을 불러오지 않는다.
import type { Backend, Chan } from './api';
import type { AgentStatus, AppInfo, Node, ProtocolInfo, Settings, StatusEvent } from './types';

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export function mockBackend(): Backend {
  const settings: Settings = {
    // 빌드에 들어간 게이트웨이 주소 흉내. `?noserver`면 주소 없이 빌드한 공개 배포판(첫 실행에서 서버를 정한다).
    server_url: new URLSearchParams(location.search).has('noserver') ? '' : 'https://mesh.example.com',
    server_locked: !new URLSearchParams(location.search).has('noserver'),
    update_channel: 'stable',
    client_id: 'sumunjang-app',
    redirect_port: 19877,
    device_name: '',
    onboarded: new URLSearchParams(location.search).has('onboarded'),
    theme: 'auto',
    locale: 'ko',
    terminal_font_size: 13,
    keep_in_tray: true,
  };
  if (settings.onboarded) settings.device_name = 'han-mbp';
  let signedIn = settings.onboarded;
  let status: AgentStatus = {
    version: '0.1.0-mock',
    pid: 4242,
    phase: settings.onboarded ? 'connected' : 'logged_out',
    server_url: 'https://mesh.example.com',
    device_id: settings.onboarded ? 'dev_01' : '',
    name: settings.device_name,
    addresses: settings.onboarded ? ['100.64.0.12/32'] : [],
    last_error: null,
    // ?mismatch면 다른 계정으로 등록된 기기를 흉내 낸다.
    owner_sub: new URLSearchParams(location.search).has('mismatch') ? 'admin' : 'han',
    engine: {
      egress: {
        entries: [
          { prefix: '0.0.0.0/0', rule_id: 'default-office', priority: 10, action: null, degraded: false },
          { prefix: '10.20.0.0/16', rule_id: 'lab', priority: 5, action: null, degraded: true },
        ],
      },
      tun: 'utun9',
      listen_port: 41641,
      endpoints: ['192.168.0.52:41641'],
      relay: 'wss://mesh.example.com/api/v1/mesh/relay',
      relay_connected: true,
      netmap_version: 3,
      peers: [
        { device_id: 'dev_02', name: 'office-nas', addresses: ['100.64.0.20/32'], online: true, up: true, path: 'direct', last_handshake_secs: 12, tx_bytes: 18_432, rx_bytes: 96_120 },
        { device_id: 'dev_03', name: 'home-pc', addresses: ['100.64.0.31/32'], online: true, up: true, path: 'relay', last_handshake_secs: 48, tx_bytes: 2_048, rx_bytes: 4_096 },
        { device_id: 'dev_04', name: 'lab-server', addresses: ['100.64.0.40/32'], online: false, up: false, path: '', last_handshake_secs: null, tx_bytes: 0, rx_bytes: 0 },
      ],
      drops: { bad_source: 0, filtered: 2, forwarded: 0, malformed: 0, no_route: 1, not_for_me: 0, unknown_peer: 0 },
    },
  };
  const service = { installable: false, installed: true, bundled_version: '0.1.0-mock', controllable: true, autostart: true as boolean | null, removable: true };
  let agentUp = true;
  const savedCreds = new Set<string>();
  let nextId = 100;
  const personal: Node = {
    id: 'root',
    name: '내 연결',
    kind: 'folder',
    children: [
      {
        id: 'f-dev',
        name: '개발 서버',
        kind: 'folder',
        children: [
          { id: 's-web', name: 'web-01', kind: 'session', conn: { protocol: 'ssh', host: 'web-01.mesh', user: 'deploy' } },
          { id: 's-db', name: 'db-01', kind: 'session', conn: { protocol: 'ssh', host: 'db-01.mesh', user: 'ops' } },
        ],
      },
      { id: 's-pc', name: '사무실 PC', kind: 'session', conn: { protocol: 'rdp', host: 'office-pc.mesh', user: 'CORP\\han' } },
      { id: 's-lab', name: '실험실 PC(모니터 3개)', kind: 'session', conn: { protocol: 'sumunjang', host: 'lab-pc.mesh', user: 'han' } },
    ],
  };
  const managed: Node = {
    id: 'm:root',
    name: '회사 제공',
    kind: 'folder',
    children: [
      { id: 'm:device:home', name: 'home-pc', kind: 'session', conn: { protocol: 'sumunjang', host: '100.64.0.21', port: 2222 } },
      { id: 'm:device:old', name: 'office-pc', kind: 'session', conn: { protocol: 'sumunjang', host: '100.64.0.22', port: 22 } },
      { id: 'm:bastion', name: 'bastion', kind: 'session', conn: { protocol: 'ssh', host: 'bastion.mesh', user: 'me' } },
    ],
  };
  // home-pc는 비밀번호 없는 접속을 켰고, 처음에는 그 PC의 비밀번호(pc-password)를 한 번 묻는다.
  const targets = { 'm:device:home': { own: true, sso: true, online: true }, 'm:device:old': { own: true, sso: false, online: false } };
  let homeTrusted = false;
  const listeners = new Set<(p: StatusEvent) => void>();
  const ev = (): StatusEvent =>
    agentUp ? { ok: true, data: structuredClone(status), error: null } : { ok: false, data: null, error: 'agent에 연결할 수 없습니다(가짜: 서비스 중지됨)' };
  const emit = () => listeners.forEach((cb) => cb(ev()));
  const timers = new Map<number, ReturnType<typeof setInterval>>();
  const rdpResize = new Map<number, (w: number, h: number) => void>();
  const termEvents = new Map<number, Chan<unknown>>();
  let sid = 1;
  let loginAbort: (() => void) | null = null;

  const find = (n: Node, id: string): Node | null => (n.id === id ? n : (n.children ?? []).map((c) => find(c, id)).find(Boolean) ?? null);
  const parentOf = (n: Node, id: string): Node | null =>
    (n.children ?? []).some((c) => c.id === id) ? n : ((n.children ?? []).map((c) => parentOf(c, id)).find(Boolean) ?? null);

  const schema: ProtocolInfo[] = [
    {
      id: 'ssh',
      label: 'SSH',
      defaultPort: 22,
      fields: ['host', 'port', 'user', 'keyFile'],
      options: [
        { key: 'termType', label: '터미널 종류', group: '터미널', type: 'enum', default: 'xterm-256color', choices: ['xterm-256color', 'xterm', 'vt100'] },
        { key: 'keepAlive', label: 'Keep-alive(초)', group: '연결', type: 'int', default: 30, min: 0, max: 600 },
        { key: 'agentForwarding', label: '에이전트 전달', group: '연결', type: 'bool', default: false },
      ],
    },
    {
      id: 'rdp',
      label: 'RDP',
      defaultPort: 3389,
      fields: ['host', 'port', 'user'],
      options: [
        { key: 'domain', label: '도메인', group: '로그인', type: 'string', default: '' },
        { key: 'colorDepth', label: '색 깊이', group: '화면', type: 'enum', default: '32', choices: ['16', '24', '32'] },
        { key: 'nla', label: 'NLA', group: '보안', type: 'bool', default: true },
        { key: 'embedded', label: '탭 안에 표시', group: '화면', type: 'bool', default: true },
      ],
    },
    { id: 'vnc', label: 'VNC', defaultPort: 5900, fields: ['host', 'port'], options: [{ key: 'viewOnly', label: '보기만', group: '화면', type: 'bool', default: false }] },
  ];

  // 네트워크 화면: VPN 프로필(엔진별)과 규칙표. 실제 agent 응답 모양을 따른다(docs/client-agent.md 11~13장).
  type Vp = { engine: 'forti' | 'ac' | 'axgate' | 'wg' | 'ts'; profile: Record<string, any>; connected: boolean; phase: string; error: string | null };
  const vpns: Vp[] = [
    {
      engine: 'forti',
      profile: { name: 'office', priority: 1, host: 'vpn.example.com', port: 10443, username: 'han', options: { use_gateway_routes: true, routes: ['10.20.0.0/16'], dns_domains: ['corp.example'] } },
      connected: false, phase: 'stopped', error: null,
    },
    {
      // Tailscale: 연결하면 로그인 링크를 내고, "로그인 열기"를 누르면 잠시 뒤 연결된다.
      engine: 'ts',
      profile: { name: 'home', priority: 2, hostname: 'my-mac', accept_routes: true, routes: ['100.90.1.2/32', '172.16.141.0/24', '192.168.100.0/24'] },
      connected: false, phase: 'stopped', error: null,
    },
  ];
  const tsStatus = (v: Vp) => v.engine !== 'ts' || !v.connected ? {} : v.phase === 'needs_login'
    ? { auth_url: 'https://login.tailscale.com/a/mock', routes: [] }
    : { self_name: 'my-mac.tail1234.ts.net', peers: [{ name: 'jetson', online: true }, { name: 'dpams', online: true }] };
  const vpnList = (engine: Vp['engine']) => ({
    items: vpns.filter((v) => v.engine === engine).map((v) => ({ profile: v.profile, connected: v.connected, status: v.connected || v.error ? { phase: v.phase, last_error: v.error, routes: v.profile.options?.routes ?? v.profile.routes ?? [], ...tsStatus(v) } : null })),
  });
  const vpnFind = (engine: Vp['engine'], name: string) => {
    const v = vpns.find((x) => x.engine === engine && x.profile.name === name);
    if (!v) throw `${name} 프로필이 없습니다`;
    return v;
  };
  const vpnAct = async (engine: Vp['engine'], op: string, a: Record<string, any>) => {
    const v = vpnFind(engine, a.name);
    if (op === 'connect') {
      await sleep(800);
      if (v.profile.name === 'lab' && !a.otp) {
        v.connected = false; v.phase = 'failed'; v.error = '게이트웨이가 2단계 인증 코드를 요구합니다';
        throw v.error;
      }
      if (v.engine === 'ts') {
        if (a.auth_key) v.profile.logged_in = true;
        Object.assign(v, { connected: true, phase: v.profile.logged_in ? 'running' : 'needs_login', error: null });
        return { phase: v.phase };
      }
      Object.assign(v, { connected: true, phase: 'connected', error: null });
      return { phase: 'connected' };
    }
    if (op === 'disconnect') Object.assign(v, { connected: false, phase: 'stopped', error: null });
    if (op === 'set_auto') v.profile.auto_connect = !!a.enabled;
    if (op === 'remove') vpns.splice(vpns.indexOf(v), 1);
    return {};
  };
  let autostartOn = true;
  // 가짜 PC는 22번을 다른 프로그램이 쓰고 있다.
  let remoteHostCfg: { port: number; owner: string; has_password: boolean } | null = null;
  let remoteSso = { enabled: false, trusted: [] as { node_key: string; name: string; added_at: number }[], active: [] };
  const remoteHost = () => ({ state: remoteHostCfg ? 'running' : 'not_installed', port: 2222, owner: null, has_password: false, ...remoteHostCfg, sso: remoteHostCfg ? structuredClone(remoteSso) : null, default_owner: 'HAN-PC\\han' });
  // 내 라우팅 규칙과 다른 기기에서 쓰는 프로필(서버와 맞춘 결과의 흉내).
  let userRoutes: { prefix: string; via: string; enabled: boolean }[] = [{ prefix: '10.30.0.0/16', via: 'forti:office', enabled: true }];
  const isOn = (via: string) => via === 'direct' || vpns.some((v) => `${v.engine}:${v.profile.name}` === via && v.connected && v.phase !== 'needs_login');
  const userRouteView = () => ({ items: userRoutes.map((r) => ({ ...r, active: r.enabled && isOn(r.via) })) });
  let pendingVpn = [
    { key: 'ac:lab', engine: 'ac', name: 'lab', settings: { server: 'https://lab-vpn.example.com', username: 'han', routes: ['10.50.0.0/16'] } },
  ];
  let offClaims: string[] = [];
  const engineClaims = () => vpns.filter((v) => v.connected && v.phase !== 'needs_login').flatMap((v) => (v.profile.options?.routes ?? v.profile.routes ?? []).map((prefix: string) => ({ prefix, engine: `${v.engine}:${v.profile.name}`, locked: false, direct: false })));
  // 쓰이는 줄만(경로 확인에 쓴다).
  const vpnRules = () => [
    { prefix: '100.64.0.0/10', engine: 'mesh', locked: true, direct: false },
    ...userRoutes.filter((r) => r.enabled && isOn(r.via)).map((r) => ({ prefix: r.prefix, engine: r.via === 'direct' ? '' : r.via, locked: false, direct: r.via === 'direct', custom: true })),
    ...engineClaims().filter((c) => !offClaims.includes(c.prefix)),
  ];
  // 규칙표 화면에 보이는 줄: 쓰이는 줄 뒤에 끈 줄을 붙인다.
  const ruleRows = () => [
    ...vpnRules().map((r) => ({ ...r, enabled: true, ...(!r.locked && !(r as any).custom ? { claim: r.prefix } : {}) })),
    ...engineClaims().filter((c) => offClaims.includes(c.prefix)).map((c) => ({ ...c, custom: false, enabled: false, claim: c.prefix })),
    ...userRoutes.filter((r) => !r.enabled).map((r) => ({ prefix: r.prefix, engine: r.via === 'direct' ? '' : r.via, locked: false, direct: r.via === 'direct', custom: true, enabled: false })),
  ];
  const ipIn = (ip: string, cidr: string) => {
    const [base, bits] = cidr.split('/');
    const n = (x: string) => x.split('.').reduce((acc, o) => (acc << 8) + Number(o), 0) >>> 0;
    const mask = Number(bits) === 0 ? 0 : (~0 << (32 - Number(bits))) >>> 0;
    return (n(ip) & mask) === (n(base) & mask);
  };
  const vpnCall = async (r: Record<string, any>): Promise<unknown> => {
    await sleep(150);
    switch (r.cmd) {
      case 'routes': {
        if (status.phase !== 'connected') throw '연결되지 않았습니다';
        return { interface: 'utun9', routes: [], pending: [], rules: ruleRows() };
      }
      case 'whereis': {
        if (status.phase !== 'connected') throw '연결되지 않았습니다';
        if (!/^\d+\.\d+\.\d+\.\d+$/.test(r.ip)) throw '주소 형식이 올바르지 않습니다';
        const rule = vpnRules().find((x) => ipIn(r.ip, x.prefix));
        if (!rule) return { destination: { kind: 'direct' }, rule: null };
        return { destination: rule.engine === 'mesh' ? { kind: 'mesh' } : { kind: 'engine', engine: rule.engine }, rule };
      }
      case 'user_routes': {
        if (r.op === 'put') {
          if (!/^\d+\.\d+\.\d+\.\d+\/(\d|[12]\d|3[0-2])$/.test(r.prefix)) throw `접두사 형식이 아닙니다: ${r.prefix}`;
          const was = userRoutes.find((x) => x.prefix === (r.old_prefix ?? r.prefix) || x.prefix === r.prefix);
          userRoutes = userRoutes.filter((x) => x.prefix !== (r.old_prefix ?? r.prefix) && x.prefix !== r.prefix);
          userRoutes.push({ prefix: r.prefix, via: r.via, enabled: r.enabled ?? was?.enabled ?? true });
        } else if (r.op === 'remove') {
          userRoutes = userRoutes.filter((x) => x.prefix !== r.prefix);
        } else if (r.op === 'claim') {
          offClaims = offClaims.filter((p) => p !== r.prefix);
          if (!r.enabled) offClaims.push(r.prefix);
        }
        return userRouteView();
      }
      case 'forti_list': return vpnList('forti');
      case 'forti_import': {
        const old = vpns.find((v) => v.engine === 'forti' && v.profile.name === r.name);
        if (!old && !r.password) throw '비밀번호를 넣으세요';
        if (old) old.profile = { name: r.name, priority: old.profile.priority, auto_connect: old.profile.auto_connect, ...r.settings };
        else vpns.push({ engine: 'forti', profile: { name: r.name, priority: vpns.length + 1, ...r.settings }, connected: false, phase: 'stopped', error: null });
        return {};
      }
      case 'ac_list': return vpnList('ac');
      case 'wg_list': return vpnList('wg');
      case 'ac_import': {
        const old = vpns.find((v) => v.engine === 'ac' && v.profile.name === r.name);
        if (!old && !r.profile?.password) throw '비밀번호를 넣으세요';
        const { password: _pw, ...settings } = r.profile;
        if (old) old.profile = { name: r.name, priority: old.profile.priority, auto_connect: old.profile.auto_connect, ...settings };
        else vpns.push({ engine: 'ac', profile: { name: r.name, priority: vpns.length + 1, ...settings }, connected: false, phase: 'stopped', error: null });
        return {};
      }
      case 'wg_import': {
        if (vpns.some((v) => v.engine === 'wg' && v.profile.name === r.name)) throw `${r.name} 프로필이 이미 있습니다`;
        if (!/\[Interface\]/.test(r.conf ?? '')) throw '.conf 형식이 아닙니다';
        vpns.push({ engine: 'wg', profile: { name: r.name, priority: vpns.length + 1, routes: r.options?.routes ?? [] }, connected: false, phase: 'stopped', error: null });
        return {};
      }
      case 'axgate':
        if (r.op === 'list') return vpnList('axgate');
        if (r.op === 'import') {
          const old = vpns.find((v) => v.engine === 'axgate' && v.profile.name === r.name);
          if (!old && (!r.secrets?.password || !r.secrets?.vpn_key)) throw '비밀번호와 VPN Key가 필요합니다';
          if (old) old.profile = { priority: old.profile.priority, auto_connect: old.profile.auto_connect, ...r.profile };
          else vpns.push({ engine: 'axgate', profile: { priority: vpns.length + 1, ...r.profile }, connected: false, phase: 'stopped', error: null });
          return {};
        }
        return vpnAct('axgate', r.op, r);
      case 'tailscale':
        if (r.op === 'list') return vpnList('ts');
        if (r.op === 'add') {
          if (vpns.some((v) => v.engine === 'ts' && v.profile.name === r.name)) throw `${r.name} 프로필이 이미 있습니다`;
          vpns.push({ engine: 'ts', profile: { name: r.name, priority: vpns.length + 1, hostname: r.hostname ?? 'my-mac', control_url: r.control_url, accept_routes: true, routes: ['100.90.1.2/32'] }, connected: false, phase: 'stopped', error: null });
          return {};
        }
        return vpnAct('ts', r.op, r);
      default: {
        const m = /^(forti|ac|wg)_(connect|disconnect|remove|set_auto)$/.exec(String(r.cmd));
        if (m) return vpnAct(m[1] as Vp['engine'], m[2], r);
        throw `가짜 agent가 모르는 요청입니다: ${r.cmd}`;
      }
    }
  };

  const MOCK_MONITORS = [
    { name: '\\\\.\\DISPLAY2', x: -1920, y: 0, w: 1920, h: 1080, primary: false },
    { name: '\\\\.\\DISPLAY1', x: 0, y: 0, w: 2560, h: 1440, primary: true },
    { name: '\\\\.\\DISPLAY3', x: 2560, y: 200, w: 1920, h: 1080, primary: false },
  ];
  const sumunjangMonitors = new Map<number, { events: { onmessage: (e: unknown) => void }; current: string }>();
  const sendMonitors = (id: number) => {
    const m = sumunjangMonitors.get(id);
    m?.events.onmessage({ type: 'monitors', list: MOCK_MONITORS, current: m.current });
  };
  const handlers: Record<string, (a: Record<string, any>) => unknown> = {
    app_info: (): AppInfo => ({
      settings: structuredClone(settings),
      signed_in: signedIn,
      user: signedIn ? '한솔' : '',
      user_sub: signedIn ? 'han' : '',
      os: /Mac/.test(navigator.platform) ? 'macos' : 'windows',
      device_name_suggestion: 'han-mbp',
      vault_error: null,
      fake_agent: !new URLSearchParams(location.search).has('noserver'), // ?noserver면 진짜 agent처럼(첫 실행에서 서버를 정한다)
      service: { ...service },
      rdp_builtin: true,
      version: '0.1.0-mock',
    }),
    set_server: async (a) => {
      await sleep(600);
      const url = String(a.serverUrl).trim().replace(/\/+$/, '');
      const full = url.includes('://') ? url : `https://${url}`;
      if (!/^https?:\/\//.test(full)) throw new Error('서버 주소는 http:// 또는 https://여야 합니다');
      Object.assign(settings, { server_url: full, update_channel: String(a.updateChannel) });
      status.server_url = full;
      return structuredClone(settings);
    },
    save_prefs: (a) => {
      Object.assign(settings, { theme: a.theme, locale: a.locale, terminal_font_size: a.terminalFontSize, keep_in_tray: a.keepInTray });
      return structuredClone(settings);
    },
    sso_login: () =>
      new Promise((resolve, reject) => {
        const h = setTimeout(() => {
          signedIn = true;
          resolve('한솔');
        }, 2500);
        loginAbort = () => {
          clearTimeout(h);
          reject('로그인을 취소했습니다');
        };
      }),
    sso_cancel: () => loginAbort?.(),
    register_device: async (a) => {
      await sleep(600);
      settings.device_name = a.name;
      settings.onboarded = true;
      status = { ...status, phase: 'connected', name: a.name, owner_sub: 'han', device_id: 'dev_01', addresses: ['100.64.0.12/32'] };
      emit();
      return status;
    },
    sign_out: () => {
      signedIn = false;
      settings.onboarded = false;
    },
    agent_status: () => ev(),
    agent_connect: async () => {
      status = { ...status, phase: 'connecting' };
      emit();
      await sleep(700);
      status = { ...status, phase: 'connected', addresses: ['100.64.0.12/32'] };
      emit();
      return ev();
    },
    agent_disconnect: () => {
      status = { ...status, phase: 'disconnected' };
      emit();
      return ev();
    },
    agent_routes: () => ({ entries: [] }),
    vpn_call: (a) => vpnCall(a.request),
    probe_server_cert: async (a) => {
      await sleep(600);
      if (a.host === 'down.example.com') throw '게이트웨이에 연결하지 못했습니다: 연결이 거부되었습니다';
      return {
        fingerprint: ['B0', 'A3', 'C7', '05', 'B2', '40', 'CB', '0A', '30', 'CD', 'D0', 'A6', '01', 'D0', '9E', 'AF', 'B9', '49', 'A1', '54', 'E2', 'B9', '30', '9D', '6B', 'EF', 'B3', 'AA', 'A9', 'ED', '4C', '10'].join(':'),
        subject: 'CN=FGT60FTK00000000, O=Fortinet', issuer: 'CN=fortinet-subca2001, O=Fortinet', not_after: '2056-05-27 5:48:33.0 +00:00', trusted: a.host === 'trusted.example.com',
      };
    },
    autostart_get: () => autostartOn,
    autostart_set: (a) => (autostartOn = !!a.enabled),
    remote_host_get: remoteHost,
    remote_host_set: async (a) => {
      await sleep(800);
      if (!a.enabled) remoteHostCfg = null;
      else {
        if (a.port === 22) throw '포트 22은(는) 다른 프로그램이 쓰고 있습니다. 다른 포트를 고르세요(예: 2222)';
        remoteHostCfg = { port: a.port, owner: a.owner, has_password: !a.windowsPassword };
      }
      return remoteHost();
    },
    remote_host_sso: async (a) => {
      await sleep(300);
      remoteSso = { enabled: !!a.enabled, trusted: a.enabled ? [{ node_key: 'k1', name: 'han-mac', added_at: 1766500000 }] : [], active: [] };
      return remoteHost();
    },
    remote_host_forget: (a) => {
      remoteSso.trusted = remoteSso.trusted.filter((d) => d.node_key !== a.nodeKey);
      return remoteHost();
    },
    prefs_sync: async () => {
      await sleep(200);
      return { errors: {}, changed: [], pending_vpn: structuredClone(pendingVpn) };
    },
    vpn_set_secrets: async (a) => {
      await sleep(300);
      if (!a.secrets?.password) throw '비밀번호를 넣으세요';
      if (!vpns.some((v) => `${v.engine}:${v.profile.name}` === a.key)) throw '프로필을 찾지 못했습니다. 화면을 새로 고치세요';
      return {};
    },
    vpn_import_synced: async (a) => {
      await sleep(500);
      const p = pendingVpn.find((x) => x.key === a.key);
      if (!p) throw '가져올 프로필을 찾지 못했습니다. 화면을 새로 고치세요';
      if (!a.secrets?.password) throw '비밀번호가 필요합니다';
      pendingVpn = pendingVpn.filter((x) => x !== p);
      vpns.push({ engine: p.engine as Vp['engine'], profile: { name: p.name, priority: vpns.length + 1, ...p.settings }, connected: false, phase: 'stopped', error: null });
      return {};
    },
    vpn_dismiss_synced: async (a) => {
      pendingVpn = pendingVpn.filter((x) => x.key !== a.key);
      return { errors: {}, changed: [], pending_vpn: structuredClone(pendingVpn) };
    },
    ts_open_login: async (a) => {
      const v = vpnFind('ts', a.name);
      if (v.phase !== 'needs_login') throw '로그인 링크가 아직 없습니다. 잠시 뒤 다시 누르세요';
      setTimeout(() => Object.assign(v, { phase: 'running', profile: { ...v.profile, logged_in: true } }), 1500);
      return null;
    },
    agent_install: () => {
      throw '가짜 agent로 실행 중입니다';
    },
    agent_service: async (a) => {
      await sleep(600);
      const act = String(a.action);
      if (act === 'enable' || act === 'disable') service.autostart = act === 'enable';
      if (act === 'stop' || act === 'uninstall') agentUp = false;
      if (act === 'start' || act === 'restart') agentUp = true;
      if (act === 'uninstall') Object.assign(service, { installed: false, controllable: false, autostart: null, removable: false });
      emit();
      return ev();
    },
    agent_logs: (a) =>
      Array.from({ length: Math.min(Number(a.lines ?? 300), 40) }, (_, i) => `2026-12-06T02:${String(i).padStart(2, '0')}:00Z  INFO mesh_agent::agent: 가짜 로그 ${i + 1}`).join('\n'),
    open_window: () => undefined,
    term_tree: () => ({ personal: structuredClone(personal), managed: structuredClone(managed), managed_note: null, targets }),
    refresh_catalog: () => handlers.term_tree({}),
    term_schema: () => schema,
    term_add: (a) => {
      const parent = find(personal, a.parentId);
      if (!parent) throw '연결을 찾을 수 없습니다';
      const n: Node = { ...a.node, id: `n${nextId++}` };
      (parent.children ??= []).push(n);
      return n;
    },
    term_move: (a) => {
      const from = parentOf(personal, a.id);
      const to = find(personal, a.parentId);
      if (!from || !to || to.kind !== 'folder') throw '옮길 수 없습니다';
      const node = from.children!.find((c) => c.id === a.id)!;
      if (find(node, a.parentId)) throw '폴더를 자기 안으로 옮길 수 없습니다';
      from.children = from.children!.filter((c) => c.id !== a.id);
      const kids = (to.children ??= []);
      kids.splice(a.index ?? kids.length, 0, node);
    },
    term_update: (a) => {
      const p = parentOf(personal, a.node.id);
      if (!p) throw '연결을 찾을 수 없습니다';
      p.children = p.children!.map((c) => (c.id === a.node.id ? a.node : c));
      return a.node;
    },
    term_saved: () => [...savedCreds],
    term_forget: (a) => {
      savedCreds.delete(a.id);
    },
    term_remove: (a) => {
      const p = parentOf(personal, a.id);
      if (p) p.children = p.children!.filter((c) => c.id !== a.id);
    },
    term_copy: (a) => {
      const n = find(managed, a.id);
      if (!n) throw '연결을 찾을 수 없습니다';
      return handlers.term_add({ parentId: 'root', node: { ...n, name: `${n.name} (복사)` } });
    },
    term_open: (a) => {
      if (a.useSaved && !savedCreds.has(a.nodeId)) throw '저장된 비밀번호가 없습니다';
      if (!a.useSaved) {
        if (a.save) savedCreds.add(a.nodeId);
        else savedCreds.delete(a.nodeId);
      }
      const n = find(personal, a.nodeId) ?? find(managed, a.nodeId);
      const id = sid++;
      const enc = new TextEncoder();
      termEvents.set(id, a.onEvent);
      setTimeout(() => a.onData.onmessage(enc.encode(`\x1b[32m모의 SSH\x1b[0m ${n?.conn?.user ?? ''}@${n?.conn?.host ?? ''}\r\n$ `)), 50);
      (handlers as any)[`echo:${id}`] = (s: string) => a.onData.onmessage(enc.encode(s === '\r' ? '\r\n$ ' : s));
      return { sid: id, kind: 'terminal', title: n?.name ?? '' };
    },
    term_open_companion: (a) => handlers.term_open({ ...a, save: false }),
    term_write: (a) => (handlers as any)[`echo:${a.sid}`]?.(a.data),
    term_resize: () => undefined,
    rdp_resize: (a) => rdpResize.get(a.sid)?.(a.width, a.height),
    'plugin:window|set_fullscreen': () => undefined,
    'plugin:window|is_fullscreen': () => false,
    term_close: (a) => {
      termEvents.get(a.sid)?.onmessage({ type: 'closed', reason: null });
      termEvents.delete(a.sid);
    },
    fs_open: () => '/home/mock',
    fs_stage: (a) => {
      a.onProgress.onmessage({ file: a.remote, done: 1, total: 1 });
      return `/tmp/sumunjang-sftp-drag/1/${a.remote.split('/').pop()}`;
    },
    drag_out: () => undefined,
    fs_list: (a) =>
      a.path === '/home/mock'
        ? [
            { name: 'docs', size: 0, modTime: 1765000000, isDir: true },
            { name: '.bashrc', size: 3771, modTime: 1765000000, isDir: false },
            { name: 'notes.txt', size: 1536, modTime: 1765100000, isDir: false },
          ]
        : [{ name: 'readme.md', size: 12345678, modTime: 1765000000, isDir: false }],
    fs_download: (a) => {
      a.onProgress.onmessage({ file: a.remote, done: 1, total: 1 });
      return `/Users/mock/Downloads/${a.remote.split('/').pop()}`;
    },
    fs_upload: (a) => {
      a.onProgress.onmessage({ file: a.local, done: 1, total: 1 });
      return `${a.remoteDir}/${a.local.split('/').pop()}`;
    },
    fs_close: () => undefined,
    fs_reveal: () => undefined,
    rdp_open: (a) => {
      const id = sid++;
      let [w, h] = [Math.max(640, a.width & ~1), Math.max(480, a.height)];
      // 실제 서버처럼 rdp_resize를 받으면 해상도를 바꾼다(Display Control 흉내).
      rdpResize.set(id, (nw: number, nh: number) => {
        [w, h] = [Math.max(200, nw & ~1), Math.max(200, nh)];
      });
      let tick = 0;
      const draw = () => {
        const rh = 40;
        const y = (tick * rh) % h;
        const out = new Uint8Array(12 + w * Math.min(rh, h - y) * 4);
        const dv = new DataView(out.buffer);
        [0, y, w, Math.min(rh, h - y), w, h].forEach((v, i) => dv.setUint16(i * 2, v, true));
        for (let i = 12; i < out.length; i += 4) out.set([20 + ((tick * 30) % 200), 90, 160, 255], i);
        a.onFrame.onmessage(out);
        tick++;
      };
      timers.set(id, setInterval(draw, 100));
      termEvents.set(id, a.onEvent);
      return { sid: id, kind: 'terminal', title: '' };
    },
    rdp_input: () => undefined,
    sumunjang_open: (a) => {
      const opened = (handlers as any).rdp_open(a);
      // 모니터 셋(가운데가 주 모니터)인 원격처럼 목록을 알린다.
      sumunjangMonitors.set(opened.sid, { events: a.onEvent, current: '\\\\.\\DISPLAY1' });
      setTimeout(() => sendMonitors(opened.sid), 300);
      return opened;
    },
    sumunjang_open_own: async (a) => {
      await sleep(300);
      if (!homeTrusted && !a.password) throw '이 장비에서 처음 접속합니다. 대상 PC의 비밀번호가 한 번 필요합니다';
      if (!homeTrusted && a.password !== 'pc-password') throw '대상 PC의 비밀번호가 맞지 않습니다';
      homeTrusted = true;
      return (handlers as any).sumunjang_open(a);
    },
    sumunjang_select_monitor: (a) => {
      const m = sumunjangMonitors.get(a.sid);
      if (m && MOCK_MONITORS.some((x) => x.name === a.name)) {
        m.current = a.name;
        sendMonitors(a.sid);
      }
    },
    sumunjang_input: () => undefined,
    sumunjang_resize: (a) => rdpResize.get(a.sid)?.(a.width, a.height),
    sumunjang_close: (a) => (handlers as any).rdp_close(a),
    rdp_close: (a) => {
      clearInterval(timers.get(a.sid));
      timers.delete(a.sid);
      termEvents.get(a.sid)?.onmessage({ type: 'closed', reason: null });
    },
  };

  return {
    async invoke<T>(cmd: string, args: Record<string, unknown> = {}): Promise<T> {
      const h = handlers[cmd];
      if (!h) throw `알 수 없는 명령: ${cmd}`;
      return (await h(args)) as T;
    },
    channel: <T>() => ({ onmessage: (_: T) => {} }),
    async listen<T>(event: string, cb: (p: T) => void) {
      if (event !== 'agent-status') return () => {};
      const f = cb as unknown as (p: StatusEvent) => void;
      listeners.add(f);
      return () => listeners.delete(f);
    },
  };
}
