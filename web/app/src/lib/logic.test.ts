import { describe, expect, it } from 'vitest';
import {
  nextMonitor,
  orderMonitors,
  deviceNameProblem,
  serverUrlProblem,
  channelProblem,
  fmtSize,
  joinPath,
  parentPath,
  egressSummary,
  findNode,
  keyInput,
  meshIp,
  openMode,
  parseFrame,
  phaseView,
  needsRegistration,
  isNeedLogin,
  remoteHostProblems,
  asksPcPassword,
  needsAccount,
  ownerMismatch,
  splitManaged,
  remotePoint,
  stripDefaults,
  toBytes,
  toTreeNodes,
  wheelInput,
  withDefaults,
} from './logic';
import type { AgentStatus, Node, ProtocolInfo } from './types';
import ko from '../i18n/ko.json';
import en from '../i18n/en.json';

const status = (over: Partial<AgentStatus>): AgentStatus => ({
  phase: 'connected',
  server_url: 'https://mesh.example',
  device_id: 'd1',
  name: 'mbp',
  addresses: ['100.64.0.12/32'],
  last_error: null,
  engine: null,
  ...over,
});

describe('연결 상태', () => {
  it('phase를 배지로', () => {
    expect(phaseView(null).label).toBe('phase.unknown');
    expect(phaseView({ ok: false, data: null, error: 'x' })).toMatchObject({ kind: 'danger', canToggle: false });
    expect(phaseView({ ok: true, data: status({}), error: null })).toMatchObject({ kind: 'ok', connected: true, canToggle: true });
    expect(phaseView({ ok: true, data: status({ phase: 'disconnected' }), error: null })).toMatchObject({ kind: 'offline', connected: false, canToggle: true });
    expect(phaseView({ ok: true, data: status({ phase: 'needs_login' }), error: null }).canToggle).toBe(false);
  });

  it('기기 키를 잃거나 인증이 거부되면 다시 등록', () => {
    expect(needsRegistration(null)).toBe(false);
    expect(needsRegistration({ ok: false, data: null, error: 'x' })).toBe(false);
    expect(needsRegistration({ ok: true, data: status({}), error: null })).toBe(false);
    expect(needsRegistration({ ok: true, data: status({ phase: 'disconnected' }), error: null })).toBe(false);
    expect(needsRegistration({ ok: true, data: status({ phase: 'logged_out' }), error: null })).toBe(true);
    expect(needsRegistration({ ok: true, data: status({ phase: 'needs_login' }), error: null })).toBe(true);
    expect(isNeedLogin('다시 로그인해야 합니다')).toBe(true);
    expect(isNeedLogin('기기 이름이 이미 있습니다')).toBe(false);
  });

  it('메시 IP와 출구 요약', () => {
    expect(meshIp(status({}))).toBe('100.64.0.12');
    expect(meshIp(status({ addresses: [] }))).toBe('');
    const st = status({
      engine: {
        egress: {
          entries: [
            { prefix: '0.0.0.0/1', rule_id: 'r1', priority: 1, action: null, degraded: false },
            { prefix: '128.0.0.0/1', rule_id: 'r1', priority: 1, action: null, degraded: false },
            { prefix: '10.0.0.0/8', rule_id: 'r2', priority: 2, action: null, degraded: true },
          ],
        },
      },
    });
    expect(egressSummary(st)).toEqual({ rules: 2, failover: 1 });
    expect(egressSummary(null)).toEqual({ rules: 0, failover: 0 });
  });
});

describe('입력 검증', () => {
  it('기기 이름', () => {
    expect(serverUrlProblem('')).toBe('onb.server.empty');
    expect(serverUrlProblem('mesh.example.com')).toBeNull();
    expect(serverUrlProblem('https://mesh.example.com:8443/mesh/')).toBeNull();
    expect(serverUrlProblem('http://192.168.0.10:4000')).toBeNull();
    expect(serverUrlProblem('ftp://mesh.example.com')).toBe('onb.server.https');
    expect(serverUrlProblem('https://u:p@mesh.example.com')).toBe('onb.server.invalid');
    expect(serverUrlProblem('https://mesh.example.com/?a=1')).toBe('onb.server.invalid');
    expect(serverUrlProblem("https://a'b.example")).toBe('onb.server.invalid');
    expect(channelProblem('stable')).toBeNull();
    expect(channelProblem('Beta')).toBe('onb.server.channelInvalid');
    expect(deviceNameProblem('')).toBe('onb.device.empty');
    expect(deviceNameProblem('Han-MBP')).toBeNull();
    expect(deviceNameProblem('-bad')).toBe('onb.device.invalid');
    expect(deviceNameProblem('a b')).toBe('onb.device.invalid');
  });
});

describe('연결 트리', () => {
  const root: Node = {
    id: 'root',
    name: '내 연결',
    kind: 'folder',
    children: [
      { id: 'f1', name: '서버', kind: 'folder', children: [{ id: 's1', name: 'web', kind: 'session', conn: { protocol: 'ssh', host: 'web.mesh' } }] },
      { id: 's2', name: '', kind: 'session', conn: { protocol: 'rdp', host: 'pc.mesh', options: { embedded: false } } },
    ],
  };
  it('TreeNode로', () => {
    const t = toTreeNodes(root.children);
    expect(t[0]).toMatchObject({ id: 'f1', label: '서버', meta: undefined });
    expect(t[0].children?.[0]).toMatchObject({ id: 's1', meta: 'ssh · web.mesh', children: undefined });
    expect(t[1].label).toBe('pc.mesh');
    expect(findNode(root, 's1')?.name).toBe('web');
    expect(findNode(root, 'nope')).toBeNull();
  });
  it('여는 방식', () => {
    expect(openMode(findNode(root, 's1')!, true)).toBe('terminal');
    expect(openMode(findNode(root, 's2')!, true)).toBe('external');
    expect(openMode({ id: 'x', name: 'x', kind: 'session', conn: { protocol: 'rdp', host: 'h' } }, true)).toBe('rdp');
    expect(openMode({ id: 'x', name: 'x', kind: 'session', conn: { protocol: 'rdp', host: 'h' } }, false)).toBe('external');
    expect(openMode({ id: 'x', name: 'x', kind: 'session', conn: { protocol: 'sumunjang', host: 'h' } }, false)).toBe('sumunjang');
    expect(openMode(root, true)).toBe('unsupported');
  });
  it('스키마 기본값', () => {
    const info: ProtocolInfo = {
      id: 'ssh',
      label: 'SSH',
      defaultPort: 22,
      fields: ['host'],
      options: [
        { key: 'keepAlive', label: 'k', group: 'g', type: 'int', default: 30 },
        { key: 'termType', label: 't', group: 'g', type: 'enum', default: 'xterm-256color', choices: ['xterm-256color', 'vt100'] },
      ],
    };
    expect(withDefaults(info, { keepAlive: 10 })).toEqual({ keepAlive: 10, termType: 'xterm-256color' });
    expect(stripDefaults(info, { keepAlive: 30, termType: 'vt100' })).toEqual({ termType: 'vt100' });
  });
});

describe('RDP', () => {
  it('프레임 해석', () => {
    const b = new Uint8Array(12 + 2 * 1 * 4);
    new DataView(b.buffer).setUint16(0, 1, true); // x
    new DataView(b.buffer).setUint16(4, 2, true); // w
    new DataView(b.buffer).setUint16(6, 1, true); // h
    new DataView(b.buffer).setUint16(8, 3, true); // fullW
    new DataView(b.buffer).setUint16(10, 1, true); // fullH
    b.set([1, 2, 3, 255, 4, 5, 6, 255], 12);
    const f = parseFrame(b)!;
    expect([f.x, f.y, f.w, f.h, f.fullW, f.fullH]).toEqual([1, 0, 2, 1, 3, 1]);
    expect(Array.from(f.rgba)).toEqual([1, 2, 3, 255, 4, 5, 6, 255]);
    expect(parseFrame(b.slice(0, 15))).toBeNull();
    expect(parseFrame(new Uint8Array(4))).toBeNull();
    expect(toBytes(b.buffer).byteLength).toBe(b.byteLength);
    expect(Array.from(toBytes([1, 2]))).toEqual([1, 2]);
  });
  it('좌표 변환(레터박스)', () => {
    // 1000×500 칸에 1000×1000 화면: 가운데 500×500으로 그려진다.
    const rect = { left: 0, top: 0, width: 1000, height: 500 };
    expect(remotePoint(250, 0, rect, 1000, 1000)).toEqual({ x: 0, y: 0 });
    expect(remotePoint(500, 250, rect, 1000, 1000)).toEqual({ x: 500, y: 500 });
    expect(remotePoint(9999, 9999, rect, 1000, 1000)).toEqual({ x: 999, y: 999 });
  });
  it('휠과 키', () => {
    expect(wheelInput(0, 100, 0)).toEqual({ type: 'wheel', vertical: true, units: -120 });
    expect(wheelInput(0, -3, 1)).toEqual({ type: 'wheel', vertical: true, units: 144 });
    expect(wheelInput(0, 0, 0)).toBeNull();
    expect(wheelInput(50, 0, 0)).toMatchObject({ type: 'wheel', vertical: false });
    expect(keyInput('KeyA', true)).toEqual({ type: 'key', code: 'KeyA', down: true });
    expect(keyInput('Unidentified', true)).toBeNull();
  });
});

describe('i18n', () => {
  it('한국어와 영어 키가 같다', () => {
    expect(Object.keys(en).sort()).toEqual(Object.keys(ko).sort());
  });
});

describe('SFTP 경로', () => {
  it('상위 폴더', () => {
    expect(parentPath('/home/user')).toBe('/home');
    expect(parentPath('/home/user/')).toBe('/home');
    expect(parentPath('/home')).toBe('/');
    expect(parentPath('/')).toBe('/');
    expect(parentPath('/C:/Users/user')).toBe('/C:/Users');
  });
  it('이어 붙이기', () => {
    expect(joinPath('/', 'a')).toBe('/a');
    expect(joinPath('/home', 'a b')).toBe('/home/a b');
  });
  it('크기', () => {
    expect(fmtSize(0)).toBe('0 B');
    expect(fmtSize(1536)).toBe('1.5 KB');
    expect(fmtSize(12345678)).toBe('12 MB');
  });
});

describe('Sumunjang Remote 모니터', () => {
  const m = (name: string, x: number, y = 0, primary = false) => ({ name, x, y, w: 1920, h: 1080, primary });
  const list = [m('가운데', 0, 0, true), m('오른쪽', 1920, 100), m('왼쪽', -1920)];

  it('왼쪽부터, 같은 칸이면 위부터 늘어놓는다', () => {
    expect(orderMonitors(list).map((x) => x.name)).toEqual(['왼쪽', '가운데', '오른쪽']);
    expect(orderMonitors([m('아래', 0, 1080), m('위', 0, 0)]).map((x) => x.name)).toEqual(['위', '아래']);
  });

  it('옆 모니터로 넘기고 끝에서는 돈다', () => {
    expect(nextMonitor(list, '가운데', 1)).toBe('오른쪽');
    expect(nextMonitor(list, '가운데', -1)).toBe('왼쪽');
    expect(nextMonitor(list, '오른쪽', 1)).toBe('왼쪽');
    expect(nextMonitor(list, '왼쪽', -1)).toBe('오른쪽');
    expect(nextMonitor(list, '없는 이름', 1)).toBe('오른쪽'); // 모르면 주 모니터에서
    expect(nextMonitor([m('하나', 0, 0, true)], '하나', 1)).toBeNull();
  });
});

describe('원격 접속 설정', () => {
  it('포트·계정·전용 비밀번호', () => {
    const f = { port: '2222', owner: 'PC\\han', mode: 'windows' as const, password: '' };
    expect(remoteHostProblems(f, {})).toEqual({});
    expect(remoteHostProblems({ ...f, port: '0', owner: ' ' }, {})).toEqual({ port: 'port', owner: 'owner' });
    expect(remoteHostProblems({ ...f, port: '70000' }, {}).port).toBe('port');
    const own = { ...f, mode: 'own' as const };
    expect(remoteHostProblems(own, {}).password).toBe('required');
    expect(remoteHostProblems({ ...own, password: '1234567' }, {}).password).toBe('short');
    expect(remoteHostProblems({ ...own, password: '12345678' }, {})).toEqual({});
    expect(remoteHostProblems(own, { owner: 'pc\\HAN', has_password: true })).toEqual({});
    expect(remoteHostProblems(own, { owner: 'PC\\kim', has_password: true }).password).toBe('ownerChanged');
  });
});

describe('내 장비', () => {
  const pc = (id: string, user?: string) => ({ id, name: id, kind: 'session' as const, conn: { protocol: 'sumunjang' as const, host: 'h', user } });
  it('내 장비와 회사 제공을 나눈다', () => {
    const root = (children: ReturnType<typeof pc>[]) => ({ id: 'r', name: '', kind: 'folder' as const, children });
    const v = { personal: root([]), managed: root([pc('m:a'), pc('m:b'), pc('m:c')]), managed_note: null, targets: { 'm:a': { own: true, sso: true, online: true }, 'm:b': { own: false, sso: false, online: true } } };
    const { own, company } = splitManaged(v);
    expect(own.map((n) => n.id)).toEqual(['m:a']);
    expect(company.map((n) => n.id)).toEqual(['m:b', 'm:c']);
    expect(splitManaged({ ...v, managed: null }).own).toEqual([]);
  });
  it('비밀번호는 처음이거나 틀렸을 때만 묻는다', () => {
    expect(asksPcPassword('이 장비에서 처음 접속합니다. 대상 PC의 비밀번호가 한 번 필요합니다')).toBe(true);
    expect(asksPcPassword('대상 PC의 비밀번호가 맞지 않습니다')).toBe(true);
    expect(asksPcPassword('대상 PC가 접속을 거절했습니다')).toBe(false);
  });
  it('계정이 없는 관리 연결만 계정을 묻는다', () => {
    expect(needsAccount(pc('m:a'), 'sumunjang')).toBe(true);
    expect(needsAccount(pc('m:a', 'han'), 'sumunjang')).toBe(false);
    expect(needsAccount(pc('m:a'), 'external')).toBe(false);
    expect(needsAccount(pc('a'), 'sumunjang')).toBe(false);
  });
});

describe('기기를 등록한 계정', () => {
  const ev = (owner_sub?: string | null) => ({ ok: true, data: status({ owner_sub }), error: null });
  it('둘 다 알고 다를 때만 다르다고 한다', () => {
    const me = { signed_in: true, user_sub: 'thhan' };
    expect(ownerMismatch(me, ev('admin'))).toBe(true);
    expect(ownerMismatch(me, ev('thhan'))).toBe(false);
    expect(ownerMismatch(me, ev(null))).toBe(false);
    expect(ownerMismatch(me, ev())).toBe(false);
    expect(ownerMismatch({ signed_in: false, user_sub: '' }, ev('admin'))).toBe(false);
    expect(ownerMismatch(me, null)).toBe(false);
  });
});
