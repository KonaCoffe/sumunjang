// mock 기준정보. 모양은 docs/api/directory.md, console.md와 같다. 값은 시안의 예시를 따른다.
import type { Access, AuditEntry, ConsoleDevice, EgressNode, EgressRule, GroupRule, Os, Service, Site, SsoApp, SsoAuditEntry, SsoConfig, Subnet, User } from './types';

const now = () => Math.floor(Date.now() / 1000);

export function seedUsers(): User[] {
  const base: [string, string, Record<string, string | string[]>, boolean?][] = [
    ['thhan', '한태호', { dept: 'dev', role: 'admin', sites: ['home', 'office'], status: 'active' }],
    ['alice', 'Alice Kim', { dept: 'dev', role: 'member', sites: ['office'], status: 'active' }],
    ['bob', 'Bob Lee', { dept: 'dev', role: 'member', sites: ['office'], status: 'active' }],
    ['carol', 'Carol Park', { dept: 'dev', role: 'member', sites: ['home'], status: 'active' }],
    ['dave', 'Dave Choi', { dept: 'ops', role: 'member', sites: ['office'], status: 'active' }],
    ['erin', 'Erin Jung', { dept: 'dev', role: 'member', sites: ['office'], status: 'leave' }, false],
    ['mom', '엄마', { dept: 'family', role: 'member', sites: ['home'], status: 'active' }],
    ['frank', 'Frank Yoon', { dept: 'sales', role: 'member', sites: ['office'], status: 'active' }],
    ['grace', 'Grace Shin', { dept: 'ops', role: 'admin', sites: ['office'], status: 'active' }],
    ['guest1', '외부 협력사', { dept: 'partner', role: 'guest', sites: [], status: 'active', guest_until: '2026-12-31' }],
    ['henry', 'Henry Oh', { dept: 'dev', role: 'member', sites: ['office'], status: 'active' }],
    ['ivy', 'Ivy Seo', { dept: 'sales', role: 'member', sites: ['office'], status: 'active' }],
  ];
  return base.map(([sub, name, attrs, active]) => ({
    sub,
    email: `${sub}@example.com`,
    display_name: name,
    roles: attrs.role === 'admin' ? ['admin'] : [],
    groups: [String(attrs.dept)],
    attributes: attrs,
    active: active ?? true,
  }));
}

export function seedGroups(): GroupRule[] {
  return [
    { id: 'admin', match: 'role == "admin"', description: '관리자' },
    { id: 'dev', match: 'dept == "dev" and status == "active"', description: '개발 부서' },
    { id: 'ops', match: 'dept == "ops"', description: '운영' },
    { id: 'home', match: '"home" in sites', description: '집 사이트 사용자' },
    { id: 'guest', match: 'role == "guest"', description: '외부 협력사(기한부)', expires_field: 'guest_until' },
  ];
}

export function seedSites(): Site[] {
  return [
    { id: 'office', name: '사무실', router: 'd-office-router', description: '본사 3층' },
    { id: 'home', name: '집', router: 'd-home-nas', description: '' },
  ];
}

export function seedSubnets(): Subnet[] {
  return [
    { id: 'office-lan', site_id: 'office', cidr: '10.20.0.0/16', description: '사무실 LAN' },
    { id: 'home-lan', site_id: 'home', cidr: '192.168.0.0/24', description: '' },
  ];
}

export function seedServices(): Service[] {
  return [
    { id: 'nas-smb', name: 'NAS 파일 공유', kind: 'custom', host: { kind: 'device', id: 'd-home-nas' }, proto: 'tcp', port: 445 },
    { id: 'dev-ssh', name: '개발 서버 SSH', kind: 'ssh', host: { kind: 'address', addr: '10.20.4.8' }, proto: 'tcp', port: 22 },
    { id: 'wiki', name: '사내 위키', kind: 'https', host: { kind: 'address', addr: '10.20.1.10' }, proto: 'tcp', port: 443 },
    { id: 'mom-rdp', name: '엄마 PC 원격', kind: 'rdp', host: { kind: 'device', id: 'd-mom-pc' }, proto: 'tcp', port: 3389 },
  ];
}

export function seedAccess(): Access[] {
  return [
    { id: 'dev-office', from: [{ kind: 'group', id: 'dev' }], to: [{ kind: 'site', id: 'office' }, { kind: 'service', id: 'dev-ssh' }], description: '개발자는 사무실 전체' },
    { id: 'home-nas', from: [{ kind: 'group', id: 'home' }], to: [{ kind: 'service', id: 'nas-smb' }], description: '' },
    { id: 'admin-all', from: [{ kind: 'group', id: 'admin' }], to: [{ kind: 'tag', tag: 'server' }, { kind: 'service', id: 'mom-rdp' }], proto: 'any', description: '관리자 서버 접근' },
  ];
}

export function seedNodes(): EgressNode[] {
  return [
    { id: 'exit-gw', device: 'd-exit-gw', nat: true, allowed_prefixes: ['203.0.113.0/24', '198.51.100.0/24'], description: '리전 A 고정 IP' },
    { id: 'office-router', device: 'd-office-router', nat: true, allowed_prefixes: ['10.20.0.0/16'], description: '' },
    { id: 'office-router2', device: 'd-office-router2', nat: true, allowed_prefixes: ['10.20.0.0/16'], description: '대기' },
    { id: 'home-nas', device: 'd-home-nas', nat: false, allowed_prefixes: ['198.51.100.0/24', '192.168.0.0/24'], description: '' },
  ];
}

export function seedRules(): EgressRule[] {
  return [
    { id: 'r10', priority: 10, match: ['203.0.113.0/24'], via: ['exit-gw'], apply_to: [{ kind: 'all' }], on_failure: 'block', enabled: true, description: '고객사 방화벽 허용 IP' },
    { id: 'r20', priority: 20, match: ['10.20.0.0/16'], via: ['office-router', 'office-router2'], apply_to: [{ kind: 'group', id: 'dev' }], on_failure: 'next', enabled: true, description: '' },
    { id: 'r30', priority: 30, match: ['198.51.100.10/32'], via: ['home-nas'], apply_to: [{ kind: 'group', id: 'admin' }], on_failure: 'block', enabled: true, description: '' },
  ];
}

const FIXED: [string, string | null, Os, string[], boolean][] = [
  ['alice-laptop', 'alice', 'macos', [], true],
  ['office-pc1', null, 'windows', ['shared'], true],
  ['office-router', null, 'linux', ['server'], false],
  ['office-router2', null, 'linux', ['server'], true],
  ['exit-gw', null, 'linux', ['server'], true],
  ['home-nas', null, 'linux', ['server'], true],
  ['erin-laptop', 'erin', 'windows', [], false],
  ['thhan-macbook', 'thhan', 'macos', [], true],
  ['bob-pc', 'bob', 'windows', [], true],
  ['carol-laptop', 'carol', 'windows', [], true],
  ['mom-pc', 'mom', 'windows', [], false],
  ['dave-laptop', 'dave', 'macos', [], true],
];

/** 기기 목록. count가 크면 사용자 기기를 더 만들어 표 성능을 본다. */
export function seedDevices(users: User[], count: number): ConsoleDevice[] {
  const name = (sub: string | null) => users.find((u) => u.sub === sub)?.display_name ?? null;
  const active = (sub: string | null) => (sub ? users.find((u) => u.sub === sub)?.active !== false : true);
  const out: ConsoleDevice[] = FIXED.map(([n, sub, os, tags, online], i) => ({
    device_id: `d-${n}`,
    name: n,
    addresses: [`100.64.0.${i + 2}/32`, `fd7a:115c:a1e0::${(i + 2).toString(16)}/128`],
    os,
    user_sub: sub,
    user_name: name(sub),
    user_active: active(sub),
    tags,
    online,
    egress_nodes: [],
    router_of: [],
  }));
  const subs = users.map((u) => u.sub);
  const kinds: [string, Os][] = [['laptop', 'macos'], ['pc', 'windows'], ['box', 'linux'], ['mac', 'macos']];
  for (let i = out.length; i < count; i++) {
    const sub = subs[i % subs.length];
    const [k, os] = kinds[i % kinds.length];
    out.push({
      device_id: `d-${sub}-${k}${i}`,
      name: `${sub}-${k}${i}`,
      addresses: [`100.64.${1 + Math.floor(i / 250)}.${(i % 250) + 1}/32`],
      os,
      user_sub: sub,
      user_name: name(sub),
      user_active: active(sub),
      tags: [],
      online: i % 7 !== 0,
      egress_nodes: [],
      router_of: [],
    });
  }
  return out;
}

export function seedAudit(): AuditEntry[] {
  const t = now();
  return [
    { seq: 3, at: t - 600, actor: 'thhan', generation: 147, kind: 'egress_rule', entity_id: 'r10', action: 'update', before: null, after: null },
    { seq: 2, at: t - 3 * 3600, actor: 'sso-sync', generation: 146, kind: 'user', entity_id: 'guest1', action: 'update', before: null, after: null },
    { seq: 1, at: t - 26 * 3600, actor: 'grace', generation: 145, kind: 'group', entity_id: 'ops', action: 'create', before: null, after: null },
  ];
}

// ── SSO 관리(mesh-identity /api/admin/*) mock ────────────────────────────────

const stamp = (minAgo: number) => new Date(Date.now() - minAgo * 60_000).toISOString().slice(0, 19).replace('T', ' ');

export function seedApps(): SsoApp[] {
  const base = {
    allowed_origins: [] as string[], launch_url_or_path: null, require_pkce: true, allowed_pkce_methods: ['S256'],
    require_client_secret: false, jwt_mode: 'default', signing_algorithm: null, access_token_ttl_secs: null, sso_code_ttl_secs: null,
    allowed_scopes: ['openid', 'profile', 'email'], description: '', allow_client_credentials: false, service_roles: ['SERVICE'],
    backchannel_logout_uri: null, post_logout_redirect_uris: [] as string[], require_consent: false, consent_ttl_days: 365,
    allow_device_grant: false, require_par: false, enabled: true,
  };
  return [
    { ...base, client_id: 'sumunjang-app', client_secret: 'ksec_mock_app_0001', app_name: 'sumunjang-app', app_type: 'native',
      redirect_uris: ['http://127.0.0.1/callback', 'sumunjang:/oauth/callback'], allow_device_grant: true, description: '통합 클라이언트', created_at: stamp(60 * 24 * 30) },
    { ...base, client_id: 'sumunjang-web-wiki', client_secret: 'ksec_mock_wiki_0002', app_name: '사내 위키', app_type: 'web',
      redirect_uris: ['https://wiki.example.com/sso/callback'], allowed_origins: ['https://wiki.example.com'], require_client_secret: true,
      post_logout_redirect_uris: ['https://wiki.example.com/'], created_at: stamp(60 * 24 * 12) },
    { ...base, client_id: 'sumunjang-svc-backup', client_secret: 'ksec_mock_svc_0003', app_name: '백업 작업', app_type: 'service',
      redirect_uris: [], require_pkce: false, require_client_secret: true, allow_client_credentials: true, allowed_scopes: ['openid'], created_at: stamp(60 * 24 * 3), enabled: false },
  ];
}

export function seedSsoAudit(): SsoAuditEntry[] {
  const kinds: [string, string, string][] = [
    ['ADMIN_LOGIN_SUCCESS', 'admin', 'console'], ['LOGIN_SUCCESS', 'alice', 'sumunjang-app'], ['LOGIN_FAIL', 'bob', 'bad password'],
    ['SSO_APP_UPSERT', 'ADMIN', 'name=사내 위키 type=web enabled=true'], ['KEY_ROTATED', 'ADMIN', 'previous=k-0001'],
    ['TOKEN_ISSUED', 'carol', 'sumunjang-web-wiki'], ['ADMIN_LOGIN_FAIL', 'unknown', 'admin_auth_failed'], ['USER_MFA_RESET', 'ADMIN', 'MFA enrolment cleared'],
  ];
  return Array.from({ length: 240 }, (_, i) => {
    const [ev, user, detail] = kinds[i % kinds.length];
    return { id: 240 - i, created_at: stamp(i * 17), event_type: ev, username: user, sub_id: user === 'ADMIN' ? 'admin' : user, detail };
  });
}

export function seedSsoConfig(): SsoConfig {
  return {
    issuer_name: 'sumunjang',
    mfa: { enabled: true },
    login_protection: { enabled: true, max_failures: 5, lock_secs: 900 },
    jwt_issuer: { mode: 'self', signing_algorithm: 'ES256', hmac_secret: '********', access_token_ttl_secs: 900, retired_key_retention_secs: 86400 },
    integration_spec: { enforce_registered_apps: true, allowed_grant_types: ['authorization_code', 'refresh_token'] },
    scim: { enabled: false },
    database: { driver: 'sqlite', connection_string: 'sqlite://data/identity/sso.db' },
  };
}
