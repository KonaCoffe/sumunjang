import { describe, expect, it } from 'vitest';
import {
  actionRequest, engineLabel, addVpnRequest, addVpnValid, canEdit, editInput, emptyAddInput, probeTarget, pendingHost, secretFields, sortItems, toItems, toRules, toUserRoutes, tsAddRequest, userPrefixOk,
  userRouteClaim, userRoutePut, userRouteRemove, validProfileName, viaOptions,
  autoRequest, isMissingSecret, takesSecret, tsConnectRequest, validControlUrl,
} from './vpn';

describe('VPN 목록 합치기', () => {
  it('FortiGate: 포트·대역·게이트웨이 경로·단계', () => {
    const [i] = toItems('forti', {
      items: [{ profile: { name: 'office', priority: 2, host: 'vpn.example.com', port: 10443, options: { use_gateway_routes: true, routes: ['10.20.0.0/16'] } }, connected: false, status: null }],
    });
    expect(i).toMatchObject({ engine: 'forti', name: 'office', host: 'vpn.example.com:10443', state: 'off', routes: ['10.20.0.0/16'], gatewayRoutes: true, priority: 2 });
  });

  it('연결 중이면 엔진이 낸 대역을, 실패면 오류를 보인다', () => {
    const [on] = toItems('ac', { items: [{ profile: { name: 'a', server: 'https://vpn' , routes: [] }, connected: true, status: { state: 'connected', routes: ['10.1.0.0/16'] } }] });
    expect(on).toMatchObject({ state: 'on', routes: ['10.1.0.0/16'], host: 'https://vpn' });
    const [bad] = toItems('axgate', { items: [{ profile: { name: 'x', host: 'h', port: 7900 }, connected: false, status: { phase: 'failed', last_error: '거절' } }] });
    expect(bad).toMatchObject({ state: 'failed', error: '거절', host: 'h:7900' });
    const [mid] = toItems('axgate', { items: [{ profile: { name: 'y', host: 'h' }, connected: true, status: { phase: 'dhcp' } }] });
    expect(mid.state).toBe('connecting');
  });

  it('Tailscale: 로그인 기다림·연결됨·기기 이름', () => {
    const [w] = toItems('ts', { items: [{ profile: { name: 'home', hostname: 'my-mac', priority: 2, accept_routes: true }, connected: true, status: { phase: 'needs_login', auth_url: 'https://login.tailscale.com/a/x' } }] });
    expect(w).toMatchObject({ engine: 'ts', state: 'login', loginReady: true, host: 'my-mac', gatewayRoutes: true });
    const [nolink] = toItems('ts', { items: [{ profile: { name: 'home' }, connected: true, status: { phase: 'needs_login', auth_url: 'javascript:alert(1)' } }] });
    expect(nolink.loginReady).toBe(false);
    const [on] = toItems('ts', { items: [{ profile: { name: 'home', hostname: 'my-mac' }, connected: true, status: { phase: 'running', self_name: 'my-mac.tail1.ts.net', routes: ['192.168.100.0/24'], peers: [{ name: 'jetson', online: true }] } }] });
    expect(on).toMatchObject({ state: 'on', host: 'my-mac.tail1.ts.net', routes: ['192.168.100.0/24'], peers: [{ name: 'jetson', online: true }] });
    const [re] = toItems('ts', { items: [{ profile: { name: 'home' }, connected: true, status: { phase: 'restarting' } }] });
    expect(re.state).toBe('connecting');
  });

  it('응답이 비어 있거나 이상하면 빈 목록', () => {
    expect(toItems('wg', null)).toEqual([]);
    expect(toItems('wg', { items: 'x' })).toEqual([]);
  });

  it('규칙표 순서(priority)대로 정렬', () => {
    const items = [...toItems('wg', { items: [{ profile: { name: 'b', priority: 3 } }] }), ...toItems('forti', { items: [{ profile: { name: 'a', priority: 1, host: 'h' } }] })];
    expect(sortItems(items).map((i) => i.name)).toEqual(['a', 'b']);
  });
});

describe('요청 만들기', () => {
  it('엔진별 명령 이름과 인증 코드', () => {
    expect(actionRequest('forti', 'o', 'connect', '123456')).toEqual({ cmd: 'forti_connect', name: 'o', otp: '123456' });
    expect(actionRequest('ac', 'o', 'disconnect')).toEqual({ cmd: 'ac_disconnect', name: 'o' });
    expect(actionRequest('wg', 'o', 'connect', '1')).toEqual({ cmd: 'wg_connect', name: 'o' });
    expect(actionRequest('axgate', 'o', 'remove')).toEqual({ cmd: 'axgate', op: 'remove', name: 'o' });
    expect(actionRequest('ts', 'home', 'connect', '1')).toEqual({ cmd: 'tailscale', op: 'connect', name: 'home' });
    expect(tsAddRequest('home', ' ')).toEqual({ cmd: 'tailscale', op: 'add', name: 'home' });
    expect(tsAddRequest('home', 'ts-mac')).toEqual({ cmd: 'tailscale', op: 'add', name: 'home', hostname: 'ts-mac' });
    const base = { ...emptyAddInput(), name: ' office ' };
    expect(addVpnRequest({ ...base, engine: 'forti', host: ' vpn.example.com ', username: ' alice ', password: 'pw' })).toEqual({
      cmd: 'forti_import',
      name: 'office',
      settings: { host: 'vpn.example.com', port: 443, username: 'alice', realm: '', options: { use_gateway_routes: true, routes: [], dns_domains: [], dns_servers: [] } },
      password: 'pw',
    });
    expect(addVpnRequest({ ...base, engine: 'forti', host: '10.0.0.1', port: '10443', username: 'b', password: 'x', realm: 'r', certSha256: 'AB:CD', routes: '10.1.0.0/16, 10.2.0.0/16', dnsDomains: 'corp.example' }).settings).toMatchObject({
      port: 10443, realm: 'r', server_cert_sha256: 'AB:CD', options: { routes: ['10.1.0.0/16', '10.2.0.0/16'], dns_domains: ['corp.example'] },
    });
    expect(addVpnRequest({ ...base, engine: 'ac', server: 'https://vpn.example.com/x', username: 'u', password: 'p', group: 'g' })).toEqual({
      cmd: 'ac_import', name: 'office', profile: { server: 'https://vpn.example.com/x', username: 'u', password: 'p', routes: [], dns_domains: [], group: 'g' },
    });
    expect(addVpnRequest({ ...base, engine: 'axgate', host: 'h', port: '8443', username: 'u', password: 'p', vpnKey: 'k' })).toEqual({
      cmd: 'axgate', op: 'import', name: 'office',
      profile: { name: 'office', host: 'h', port: 8443, username: 'u', tls_tunnel: true, routes: [], dns_domains: [] },
      secrets: { password: 'p', vpn_key: 'k' },
    });
    expect(addVpnRequest({ ...base, engine: 'wg', conf: '[Interface]\n', routes: '10.9.0.0/24', allowDefaultRoute: true })).toEqual({
      cmd: 'wg_import', name: 'office', conf: '[Interface]\n', options: { allow_default_route: true, routes: ['10.9.0.0/24'] },
    });
    expect(addVpnRequest({ ...base, engine: 'ts', hostname: 'ts-mac' })).toEqual({ cmd: 'tailscale', op: 'add', name: 'office', hostname: 'ts-mac' });
  });

  it('추가 대화창 필수 칸', () => {
    const ok = { ...emptyAddInput('forti'), name: 'office', host: 'vpn.example.com', username: 'a', password: 'p' };
    expect(addVpnValid(ok)).toBe(true);
    expect(addVpnValid({ ...ok, host: 'https://vpn.example.com' })).toBe(false);
    expect(addVpnValid({ ...ok, port: '70000' })).toBe(false);
    expect(addVpnValid({ ...ok, password: '' })).toBe(false);
    expect(addVpnValid({ ...ok, routes: '10.0.0.0/8 nope' })).toBe(false);
    expect(addVpnValid({ ...ok, name: 'Bad Name' })).toBe(false);
    const ac = { ...emptyAddInput('ac'), name: 'x', server: 'https://a.example.com', username: 'u', password: 'p' };
    expect(addVpnValid(ac)).toBe(true);
    expect(addVpnValid({ ...ac, server: 'http://a.example.com' })).toBe(false);
    const ax = { ...emptyAddInput('axgate'), name: 'x', host: 'h', port: '8443', username: 'u', password: 'p', vpnKey: 'k' };
    expect(addVpnValid(ax)).toBe(true);
    expect(addVpnValid({ ...ax, port: '' })).toBe(false);
    expect(addVpnValid({ ...ax, vpnKey: '' })).toBe(false);
    expect(addVpnValid({ ...emptyAddInput('wg'), name: 'x', conf: 'junk' })).toBe(false);
    expect(addVpnValid({ ...emptyAddInput('wg'), name: 'x', conf: '[Interface]\nPrivateKey=a' })).toBe(true);
    expect(addVpnValid({ ...emptyAddInput('ts'), name: 'tailscale' })).toBe(true);
    expect(addVpnValid({ ...ok, password: '' }, true)).toBe(true);
    expect(addVpnValid({ ...ax, password: '', vpnKey: '' }, true)).toBe(true);
  });

  it('인증서를 읽어 올 곳', () => {
    expect(probeTarget({ ...emptyAddInput('forti'), host: 'vpn.example.com' })).toEqual({ host: 'vpn.example.com', port: 443 });
    expect(probeTarget({ ...emptyAddInput('forti'), host: '203.0.113.10', port: '10443' })).toEqual({ host: '203.0.113.10', port: 10443 });
    expect(probeTarget({ ...emptyAddInput('forti'), host: '', port: '10443' })).toBeNull();
    expect(probeTarget({ ...emptyAddInput('forti'), host: 'a', port: '99999' })).toBeNull();
    expect(probeTarget({ ...emptyAddInput('ac'), server: 'https://vpn.example.com:8443/x' })).toEqual({ host: 'vpn.example.com', port: 8443 });
    expect(probeTarget({ ...emptyAddInput('ac'), server: 'http://vpn.example.com' })).toBeNull();
    expect(probeTarget({ ...emptyAddInput('axgate'), host: 'gw.example.com' })).toEqual({ host: 'gw.example.com', port: 8882 });
    expect(probeTarget({ ...emptyAddInput('axgate'), host: 'gw.example.com', setupUrl: 'https://login.example.com:9000/' })).toEqual({ host: 'login.example.com', port: 9000 });
    expect(probeTarget(emptyAddInput('wg'))).toBeNull();
  });

  it('편집: 기존 설정을 지키고 비운 비밀은 보내지 않는다', () => {
    const [item] = toItems('forti', {
      items: [{ profile: { name: 'office', priority: 3, host: 'vpn.example.com', port: 10443, username: 'alice', realm: 'r', server_cert_sha256: 'AB:CD', keepalive_secs: 15,
        options: { use_gateway_routes: false, routes: ['10.1.0.0/16'], dns_domains: ['corp.example'], dns_servers: ['10.0.0.2'] } }, connected: false, status: null }],
    });
    expect(canEdit('forti')).toBe(true);
    expect(canEdit('wg')).toBe(false);
    expect(canEdit('ts')).toBe(false);
    const input = editInput(item);
    expect(input).toMatchObject({ engine: 'forti', name: 'office', host: 'vpn.example.com', port: '10443', username: 'alice', realm: 'r', certSha256: 'AB:CD', routes: '10.1.0.0/16', dnsDomains: 'corp.example', password: '' });
    const req = addVpnRequest({ ...input, username: 'bob', certSha256: '' }, item.raw);
    expect(req).toEqual({
      cmd: 'forti_import',
      name: 'office',
      settings: {
        host: 'vpn.example.com', port: 10443, username: 'bob', realm: 'r', keepalive_secs: 15,
        options: { use_gateway_routes: false, routes: ['10.1.0.0/16'], dns_domains: ['corp.example'], dns_servers: ['10.0.0.2'] },
      },
    });
    expect(addVpnRequest({ ...input, password: 'new' }, item.raw).password).toBe('new');
    const [ax] = toItems('axgate', { items: [{ profile: { name: 'g', priority: 1, host: 'h', port: 8443, username: 'u', tls_tunnel: false, tunnel_version: 5, routes: [] }, connected: false, status: null }] });
    const axReq = addVpnRequest(editInput(ax), ax.raw);
    expect(axReq.profile).toMatchObject({ name: 'g', tls_tunnel: false, tunnel_version: 5 });
    expect(axReq.secrets).toEqual({});
    expect(validProfileName('tailscale')).toBe(true);
    expect(validProfileName('Bad Name')).toBe(false);
  });

  it('규칙표와 엔진 이름', () => {
    expect(toRules({ rules: [{ prefix: '10.0.0.0/8', engine: 'forti:office', locked: false, direct: false }] })).toEqual([{ prefix: '10.0.0.0/8', engine: 'forti:office', locked: false, direct: false, custom: false, enabled: true }]);
    expect(toRules({})).toEqual([]);
    expect(engineLabel('mesh')).toBe('sumunjang mesh');
    expect(engineLabel('forti:office')).toBe('FortiGate · office');
    expect(engineLabel('axgate:cs')).toBe('AXGate · cs');
    expect(engineLabel('ts:home')).toBe('Tailscale · home');
    expect(engineLabel('wg:a')).toBe('WireGuard · a');
  });
});

describe('내 라우팅 규칙', () => {
  it('요청·목록·보낼 곳', () => {
    expect(userRoutePut('10.1.0.0/16', 'ts:home')).toEqual({ cmd: 'user_routes', op: 'put', prefix: '10.1.0.0/16', via: 'ts:home' });
    expect(userRoutePut('10.2.0.0/16', 'direct', '10.1.0.0/16')).toEqual({ cmd: 'user_routes', op: 'put', prefix: '10.2.0.0/16', via: 'direct', old_prefix: '10.1.0.0/16' });
    expect(userRoutePut('10.1.0.0/16', 'direct', '10.1.0.0/16')).not.toHaveProperty('old_prefix');
    expect(userRouteRemove('10.1.0.0/16')).toEqual({ cmd: 'user_routes', op: 'remove', prefix: '10.1.0.0/16' });
    expect(toUserRoutes({ items: [{ prefix: '10.1.0.0/16', via: 'ts:home', active: true }] })).toEqual([{ prefix: '10.1.0.0/16', via: 'ts:home', enabled: true, active: true }]);
    expect(toUserRoutes({ items: [{ prefix: '10.1.0.0/16', via: 'direct', enabled: false, active: false }] })[0]).toMatchObject({ enabled: false, active: false });
    expect(userRoutePut('10.1.0.0/16', 'direct', undefined, false)).toEqual({ cmd: 'user_routes', op: 'put', prefix: '10.1.0.0/16', via: 'direct', enabled: false });
    expect(userRoutePut('10.1.0.0/16', 'direct')).not.toHaveProperty('enabled');
    expect(userRouteClaim('172.16.0.0/24', false)).toEqual({ cmd: 'user_routes', op: 'claim', prefix: '172.16.0.0/24', enabled: false });
    expect(toRules({ rules: [{ prefix: '172.16.0.0/25', engine: 'ts:home', claim: '172.16.0.0/24' }, { prefix: '10.0.0.0/8', engine: 'mesh', locked: true, enabled: false }] })).toEqual([
      { prefix: '172.16.0.0/25', engine: 'ts:home', locked: false, direct: false, custom: false, enabled: true, claim: '172.16.0.0/24' },
      { prefix: '10.0.0.0/8', engine: 'mesh', locked: true, direct: false, custom: false, enabled: false },
    ]);
    expect(toUserRoutes(null)).toEqual([]);
    const [ts] = toItems('ts', { items: [{ profile: { name: 'home' }, connected: false }] });
    expect(viaOptions([ts])).toEqual([{ value: 'ts:home', label: 'Tailscale · home' }]);
    expect(viaOptions([ts], 'forti:gone').map((o) => o.value)).toEqual(['ts:home', 'forti:gone']);
    expect([userPrefixOk('10.0.0.0/8'), userPrefixOk('0.0.0.0/0'), userPrefixOk('128.0.0.0/1'), userPrefixOk('64.0.0.0/2')]).toEqual([true, false, false, true]);
  });

  it('다른 기기의 프로필 표시와 필요한 비밀', () => {
    expect(pendingHost({ key: 'forti:a', engine: 'forti', name: 'a', settings: { host: 'vpn.x', port: 443 } })).toBe('vpn.x');
    expect(pendingHost({ key: 'forti:a', engine: 'forti', name: 'a', settings: { host: 'vpn.x', port: 10443 } })).toBe('vpn.x:10443');
    expect(pendingHost({ key: 'ac:b', engine: 'ac', name: 'b', settings: { server: 'https://s' } })).toBe('https://s');
    expect(secretFields('axgate')).toEqual(['password', 'vpn_key']);
    expect(secretFields('forti')).toEqual(['password']);
  });
});

describe('비밀번호 다시 넣기', () => {
  it('저장된 비밀이 없는 오류만 알아본다', () => {
    expect(isMissingSecret('저장된 비밀번호가 없습니다: office. 비밀번호를 다시 넣으세요')).toBe(true);
    expect(isMissingSecret('저장된 VPN Key가 없습니다: hq')).toBe(true);
    expect(isMissingSecret('office의 비밀번호가 비밀 저장소에 없습니다. 다시 가져오세요')).toBe(true);
    expect(isMissingSecret('로그인 실패: 비밀번호가 틀렸습니다')).toBe(false);
  });
  it('비밀번호를 넣는 엔진', () => {
    expect(['forti', 'ac', 'axgate', 'wg', 'ts'].filter((e) => takesSecret(e as never))).toEqual(['forti', 'ac', 'axgate']);
  });
});

describe('자동 연결과 Headscale', () => {
  it('자동 연결 요청과 상태', () => {
    expect(autoRequest('forti', 'o', true)).toEqual({ cmd: 'forti_set_auto', name: 'o', enabled: true });
    expect(autoRequest('ac', 'o', false)).toEqual({ cmd: 'ac_set_auto', name: 'o', enabled: false });
    expect(autoRequest('axgate', 'o', true)).toEqual({ cmd: 'axgate', op: 'set_auto', name: 'o', enabled: true });
    const [i] = toItems('forti', { items: [{ profile: { name: 'o', host: 'h', username: 'u', auto_connect: true }, connected: false, status: { phase: 'connecting', last_error: '닿지 않습니다' } }] });
    expect(i).toMatchObject({ autoConnect: true, state: 'connecting', error: '닿지 않습니다' });
    expect(addVpnRequest(editInput(i), i.raw).settings).not.toHaveProperty('auto_connect');
  });

  it('제어 서버와 인증 키', () => {
    expect(tsAddRequest('hs', '', ' https://hs.example.com ')).toEqual({ cmd: 'tailscale', op: 'add', name: 'hs', control_url: 'https://hs.example.com' });
    expect(tsConnectRequest('hs', ' k ')).toEqual({ cmd: 'tailscale', op: 'connect', name: 'hs', auth_key: 'k' });
    expect(tsConnectRequest('hs', '')).toEqual({ cmd: 'tailscale', op: 'connect', name: 'hs' });
    expect(['', 'https://hs.example.com', 'http://10.0.0.5:8080/'].every(validControlUrl)).toBe(true);
    expect(['hs.example.com', 'https://a b', 'https://u:p@hs', 'ftp://hs', 'https://hs/x'].some(validControlUrl)).toBe(false);
  });

  it('로그인 링크는 https이거나 정한 제어 서버의 것만', () => {
    const item = (auth_url: string, control_url?: string) =>
      toItems('ts', { items: [{ profile: { name: 'hs', hostname: 'pc', control_url }, connected: true, status: { phase: 'needs_login', auth_url } }] })[0];
    expect(item('http://hs.lan:8080/register/x', 'http://hs.lan:8080')).toMatchObject({ loginReady: true, host: 'pc · hs.lan:8080' });
    expect(item('http://evil/a', 'http://hs.lan:8080').loginReady).toBe(false);
    expect(item('http://hs.lan:8080/register/x').loginReady).toBe(false);
  });
});
