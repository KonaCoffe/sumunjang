use super::*;
use axum::body::Body;
use axum::http::Request;
use mesh_policy::PolicyService;
use mesh_proto::control::Os;
use mesh_proto::directory::{AccessDef, AccessTarget, Selector, ServiceDef, SubnetDef, UserMembership};
use mesh_proto::keys::NodeKey;
use mesh_proto::policy::PortRange;
use tower::ServiceExt;

struct Fixed(Arc<DirectorySnapshot>);

impl SnapshotSource for Fixed {
    fn snapshot(&self) -> Arc<DirectorySnapshot> {
        self.0.clone()
    }
}

fn dev(id: &str, user: Option<&str>, ip: &str) -> DeviceInfo {
    DeviceInfo {
        device_id: id.into(),
        name: format!("{id}-pc"),
        node_key: NodeKey([id.as_bytes()[0]; 32]),
        addresses: vec![ip.parse().unwrap()],
        os: Os::Windows,
        user_sub: user.map(Into::into),
        user_groups: vec![],
        tags: vec![],
        online: true,
        remote_port: None,
        super_admin: false,
    }
}

fn svc(id: &str, kind: &str, host: ServiceHost, port: u16) -> ServiceDef {
    ServiceDef { id: id.into(), name: String::new(), kind: kind.into(), host, proto: Proto::Tcp, port, description: String::new() }
}

fn rule(id: &str, from: Selector, to: AccessTarget) -> AccessDef {
    AccessDef { id: id.into(), from: vec![from], to: vec![to], proto: Proto::Any, ports: vec![], enabled: true, description: String::new() }
}

/// it 그룹(alice)만 mom-pc의 RDP에 붙을 수 있다. bob(sales)은 아무 규칙도 없다.
fn fixture() -> (DirectorySnapshot, Vec<DeviceInfo>) {
    let mut snap = DirectorySnapshot { generation: 7, ..Default::default() };
    snap.users.insert("alice".into(), UserMembership { active: true, groups: vec!["it".into()] });
    snap.users.insert("bob".into(), UserMembership { active: true, groups: vec!["sales".into()] });
    snap.users.insert("mom".into(), UserMembership { active: true, groups: vec!["family".into()] });
    snap.services.push(svc("mom-rdp", "rdp", ServiceHost::Device { id: "mom".into() }, 3389));
    snap.services.push(svc("mom-ssh", "ssh", ServiceHost::Device { id: "mom".into() }, 22));
    snap.access.push(rule("it-rd", Selector::Group { id: "it".into() }, AccessTarget::Service { id: "mom-rdp".into() }));
    let devices = vec![
        dev("a", Some("alice"), "100.64.0.1/32"),
        dev("b", Some("bob"), "100.64.0.2/32"),
        dev("mom", Some("mom"), "100.64.0.3/32"),
    ];
    (snap, devices)
}

fn cat(snap: &DirectorySnapshot, devices: &[DeviceInfo], caller: &str) -> Option<DeskCatalog> {
    let policy = PolicyService::new(Fixed(Arc::new(snap.clone())));
    catalog(snap, devices, caller, &policy, &|_| None)
}

#[test]
fn allowed_group_sees_rdp_target() {
    let (snap, devices) = fixture();
    let c = cat(&snap, &devices, "a").unwrap();
    assert_eq!(c.generation, 7);
    assert_eq!(c.targets.len(), 1, "ssh 같은 원격 데스크톱이 아닌 서비스는 빠진다");
    let t = &c.targets[0];
    assert_eq!(t.method, DeskMethod::Rdp);
    assert_eq!(t.address, "100.64.0.3".parse::<IpAddr>().unwrap());
    assert_eq!(t.port, 3389);
    assert_eq!(t.device_id.as_deref(), Some("mom"));
    assert_eq!(t.name, "mom-pc");
}

#[test]
fn other_users_get_nothing() {
    let (snap, devices) = fixture();
    assert!(cat(&snap, &devices, "b").unwrap().targets.is_empty());
    // 대상 자신도 자기에게 붙지 않는다.
    assert!(cat(&snap, &devices, "mom").unwrap().targets.is_empty());
    // 목록에 없는 기기는 근거가 없다.
    assert!(cat(&snap, &devices, "zzz").is_none());
}

#[test]
fn inactive_or_unknown_user_is_denied() {
    let (mut snap, devices) = fixture();
    snap.users.get_mut("alice").unwrap().active = false;
    assert!(cat(&snap, &devices, "a").unwrap().targets.is_empty());
    snap.users.remove("alice");
    assert!(cat(&snap, &devices, "a").unwrap().targets.is_empty());
}

#[test]
fn port_must_match_policy() {
    let (mut snap, devices) = fixture();
    // 서비스 규칙 대신 다른 포트(VNC)만 연 규칙이면 3389는 열리지 않는다.
    snap.access.clear();
    let mut r = rule("rdp-only", Selector::Group { id: "it".into() }, AccessTarget::User { sub: "mom".into() });
    r.proto = Proto::Tcp;
    r.ports = vec![PortRange::single(5900)];
    snap.access.push(r);
    assert!(cat(&snap, &devices, "a").unwrap().targets.is_empty());
    // 모든 포트를 연 규칙이면 정책이 허용하므로 카탈로그에도 나온다.
    snap.access[0].proto = Proto::Any;
    snap.access[0].ports.clear();
    assert_eq!(cat(&snap, &devices, "a").unwrap().targets.len(), 1);
}

#[test]
fn site_address_through_router() {
    let (mut snap, mut devices) = fixture();
    devices.push(dev("r1", None, "100.64.0.9/32"));
    snap.subnets.push(SubnetDef { id: "lan".into(), site_id: "hq".into(), cidr: "10.1.0.0/24".parse().unwrap(), router: Some("r1".into()) });
    let mut s = svc("hq-vnc", "vnc", ServiceHost::Address { addr: "10.1.0.20".parse().unwrap() }, 5900);
    s.name = "본사 PC".into();
    snap.services.push(s);
    snap.access.push(rule("it-hq", Selector::Group { id: "it".into() }, AccessTarget::Service { id: "hq-vnc".into() }));
    let c = cat(&snap, &devices, "a").unwrap();
    let t = c.targets.iter().find(|t| t.service_id == "hq-vnc").unwrap();
    assert_eq!(t.method, DeskMethod::Vnc);
    assert_eq!(t.address, "10.1.0.20".parse::<IpAddr>().unwrap());
    assert_eq!(t.device_id, None);
    assert_eq!(t.device_name, "r1-pc");
    assert!(cat(&snap, &devices, "b").unwrap().targets.is_empty());
}

#[derive(Default)]
struct Tokens {
    devices: Vec<DeviceInfo>,
    hosts: std::collections::HashMap<String, RemoteHostReport>,
    log: std::sync::Mutex<Vec<String>>,
}

impl DeskBackend for Tokens {
    fn authenticate(&self, token: &str) -> Result<DeviceId, DeskAuthError> {
        token
            .strip_prefix("tok-")
            .map(str::to_string)
            .ok_or(DeskAuthError { status: 401, code: "unauthorized".into(), message: "x".into() })
    }
    fn devices(&self) -> Vec<DeviceInfo> {
        self.devices.clone()
    }
    fn authenticate_user(&self, token: &str) -> Result<String, DeskAuthError> {
        token
            .strip_prefix("sso-")
            .map(str::to_string)
            .ok_or(DeskAuthError { status: 401, code: "unauthorized".into(), message: "x".into() })
    }
    fn remote_host(&self, id: &str) -> Option<RemoteHostReport> {
        self.hosts.get(id).cloned()
    }
    fn audit(&self, event: &str, reason: &str, sub: &str, from: &str, to: &str) {
        self.log.lock().unwrap().push(format!("{event}:{reason}:{sub}:{from}>{to}"));
    }
}

#[tokio::test]
async fn http_requires_device_token() {
    let (snap, devices) = fixture();
    let snap = Arc::new(snap);
    let app = router(DeskState {
        backend: Arc::new(Tokens { devices, ..Default::default() }),
        grants: Default::default(),
        snapshot: Arc::new(Fixed(snap.clone())),
        policy: Arc::new(PolicyService::new(Fixed(snap))),
    });
    let get = |auth: Option<&str>| {
        let mut r = Request::get(mesh_proto::paths::ME_DESK);
        if let Some(a) = auth {
            r = r.header("authorization", a);
        }
        r.body(Body::empty()).unwrap()
    };
    assert_eq!(app.clone().oneshot(get(None)).await.unwrap().status(), 401);
    assert_eq!(app.clone().oneshot(get(Some("Bearer nope"))).await.unwrap().status(), 401);
    assert_eq!(app.clone().oneshot(get(Some("Bearer tok-zzz"))).await.unwrap().status(), 401);
    let res = app.oneshot(get(Some("Bearer tok-a"))).await.unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(res.headers()["cache-control"], "no-store");
    let body = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
    let c: DeskCatalog = serde_json::from_slice(&body).unwrap();
    assert_eq!(c.device_id, "a");
    assert_eq!(c.targets[0].method, DeskMethod::Rdp);
}

// ---- 내 장비와 비밀번호 없는 원격 로그인 ----

use mesh_proto::remote::{normalize_key, GrantRequest, RedeemRequest, GRANT_SECS};
use std::time::{Duration, Instant};

const HOST_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB";
const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIC";
const KEY2: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMD";

/// alice의 장비 둘(a → pc), bob의 장비 b, 태그 장비 srv. pc와 srv가 원격 호스트를 켰다. 접근 규칙은 없다.
struct World {
    snap: DirectorySnapshot,
    backend: Tokens,
}

fn world() -> World {
    let mut snap = DirectorySnapshot { generation: 1, ..Default::default() };
    for u in ["alice", "bob"] {
        snap.users.insert(u.into(), UserMembership { active: true, groups: vec![] });
    }
    let mut srv = dev("srv", None, "100.64.0.9/32");
    srv.tags = vec!["tag:server".into()];
    let mut devices = vec![
        dev("a", Some("alice"), "100.64.0.1/32"),
        dev("pc", Some("alice"), "100.64.0.2/32"),
        dev("b", Some("bob"), "100.64.0.3/32"),
        srv,
    ];
    let host = RemoteHostReport { enabled: true, port: 2222, host_key: HOST_KEY.into(), sso: true };
    let hosts = ["pc", "srv"].map(|id| (id.to_string(), host.clone())).into();
    for d in &mut devices {
        d.remote_port = ["pc", "srv"].contains(&d.device_id.as_str()).then_some(2222);
    }
    World { snap, backend: Tokens { devices, hosts, ..Default::default() } }
}

impl World {
    fn state(self) -> (DeskState, Arc<Tokens>) {
        let backend = Arc::new(self.backend);
        let snap = Arc::new(self.snap);
        let state = DeskState {
            backend: backend.clone(),
            snapshot: Arc::new(Fixed(snap.clone())),
            policy: Arc::new(PolicyService::new(Fixed(snap))),
            grants: Default::default(),
        };
        (state, backend)
    }

    fn device(&mut self, id: &str) -> &mut DeviceInfo {
        self.backend.devices.iter_mut().find(|d| d.device_id == id).unwrap()
    }
}

fn ask(from: &str, to: &str, key: &str) -> GrantRequest {
    GrantRequest { from_device: from.into(), to_device: to.into(), public_key: key.into() }
}

fn use_(from: &str, key: &str) -> RedeemRequest {
    RedeemRequest { from_device: from.into(), public_key: key.into() }
}

#[test]
fn own_devices_appear_without_services() {
    let w = world();
    let policy = PolicyService::new(Fixed(Arc::new(w.snap.clone())));
    let of = |caller: &str| catalog(&w.snap, &w.backend.devices, caller, &policy, &|id| w.backend.remote_host(id)).unwrap().targets;
    let t = of("a");
    assert_eq!(t.len(), 1, "{t:?}");
    assert_eq!((t[0].device_id.as_deref(), t[0].port, t[0].own, t[0].sso), (Some("pc"), 2222, true, true));
    assert_eq!(t[0].service_id, "");
    assert!(of("pc").is_empty(), "자기 자신과 원격 호스트를 켜지 않은 장비는 나오지 않는다");
    assert!(of("b").is_empty() && of("srv").is_empty(), "다른 사용자와 태그 장비에는 나오지 않는다");
}

#[test]
fn an_own_device_registered_as_a_service_is_listed_once() {
    let mut w = world();
    w.snap.services.push(svc("pc-remote", "sumunjang-remote", ServiceHost::Device { id: "pc".into() }, 2222));
    let policy = PolicyService::new(Fixed(Arc::new(w.snap.clone())));
    let t = catalog(&w.snap, &w.backend.devices, "a", &policy, &|id| w.backend.remote_host(id)).unwrap().targets;
    assert_eq!(t.len(), 1);
    assert!(t[0].service_id == "pc-remote" && t[0].own && t[0].sso);
}

#[test]
fn a_grant_works_once() {
    let (s, log) = world().state();
    let now = Instant::now();
    let g = s.issue("alice", &ask("a", "pc", KEY), now).unwrap();
    assert_eq!((g.address.to_string().as_str(), g.port, g.host_key.as_str()), ("100.64.0.2", 2222, HOST_KEY));
    assert!(s.issue("alice", &ask("a", "pc", KEY), now).is_err(), "같은 일회용 키로 다시 발급하지 않는다");
    // 설명이 붙어 와도 같은 키다.
    assert!(s.redeem("pc", &use_("a", &format!("{KEY} comment")), now).is_ok());
    assert_eq!(s.redeem("pc", &use_("a", KEY), now).unwrap_err().0, "no_grant", "두 번 쓸 수 없다");
    let log = log.log.lock().unwrap();
    assert_eq!(log[0], "issued::alice:a>pc");
    assert_eq!(log[2], "redeemed::alice:a>pc");
    assert_eq!(log[3], "refused:no_grant::a>pc");
    assert!(!log.iter().any(|l| l.contains("AAAA")), "감사 기록에 키를 남기지 않는다");
}

#[test]
fn grants_expire_and_are_bound_to_key_and_devices() {
    let (s, _) = world().state();
    let now = Instant::now();
    let issue = |key: &str| s.issue("alice", &ask("a", "pc", key), now).unwrap();
    issue(KEY);
    assert!(s.redeem("pc", &use_("a", KEY2), now).is_err(), "다른 공개키");
    let late = now + Duration::from_secs(GRANT_SECS);
    assert!(s.redeem("pc", &use_("a", KEY), late).is_err(), "만료");
    issue(KEY);
    assert_eq!(s.redeem("pc", &use_("b", KEY), now).unwrap_err().0, "mismatch", "다른 출발 장비");
    assert!(s.redeem("pc", &use_("a", KEY), now).is_err(), "틀리게 쓴 허가도 사라진다");
    issue(KEY);
    assert_eq!(s.redeem("b", &use_("a", KEY), now).unwrap_err().0, "mismatch", "다른 대상 장비");
}

#[test]
fn grants_are_refused_unless_everything_holds() {
    let refuse = |sub: &str, from: &str, to: &str, edit: &dyn Fn(&mut World)| {
        let mut w = world();
        edit(&mut w);
        let (s, log) = w.state();
        let why = s.issue(sub, &ask(from, to, KEY), Instant::now()).unwrap_err().1 .0;
        assert!(log.log.lock().unwrap()[0].starts_with(&format!("refused:{why}:")));
        why
    };
    let host = |w: &mut World, f: &dyn Fn(&mut RemoteHostReport)| f(w.backend.hosts.get_mut("pc").unwrap());
    assert_eq!(refuse("bob", "a", "pc", &|_| {}), "device", "다른 사용자");
    assert_eq!(refuse("bob", "b", "pc", &|_| {}), "device", "남의 PC");
    assert_eq!(refuse("alice", "b", "pc", &|_| {}), "device", "남의 장비에서");
    assert_eq!(refuse("alice", "a", "srv", &|_| {}), "device", "태그 장비");
    assert_eq!(refuse("alice", "a", "gone", &|_| {}), "device", "없는 장비");
    assert_eq!(refuse("alice", "pc", "pc", &|_| {}), "same_device", "자기 자신");
    assert_eq!(refuse("alice", "a", "pc", &|w| w.snap.users.get_mut("alice").unwrap().active = false), "user", "비활성 사용자");
    assert_eq!(refuse("nobody", "a", "pc", &|_| {}), "user", "기준정보에 없는 사용자");
    assert_eq!(refuse("alice", "a", "pc", &|w| host(w, &|h| h.sso = false)), "not_allowed", "스위치 꺼짐");
    assert_eq!(refuse("alice", "a", "pc", &|w| host(w, &|h| h.enabled = false)), "not_allowed", "원격 호스트 꺼짐");
    assert_eq!(refuse("alice", "a", "pc", &|w| host(w, &|h| h.host_key.clear())), "not_allowed", "호스트 키를 모름");
    assert_eq!(refuse("alice", "a", "pc", &|w| w.backend.hosts.clear()), "not_allowed", "보고한 적 없음");
    assert_eq!(refuse("alice", "a", "pc", &|w| w.device("pc").remote_port = None), "policy", "자동 허용을 끄면 규칙이 있어야 한다");
}

#[test]
fn a_change_after_issuing_is_seen_when_redeeming() {
    let (s, _) = world().state();
    s.issue("alice", &ask("a", "pc", KEY), Instant::now()).unwrap();
    // 같은 허가 목록을 스위치가 꺼진 세계에서 쓴다.
    let mut w = world();
    w.backend.hosts.get_mut("pc").unwrap().sso = false;
    let (mut off, _) = w.state();
    off.grants = s.grants.clone();
    assert_eq!(off.redeem("pc", &use_("a", KEY), Instant::now()).unwrap_err().0, "not_allowed");
}

#[test]
fn requests_are_rate_limited_per_user() {
    let (s, log) = world().state();
    let now = Instant::now();
    let refused = |sub: &str, at| s.issue(sub, &ask("a", "pc", "bad"), at).unwrap_err().0;
    for _ in 0..20 {
        assert_eq!(refused("alice", now), 403);
    }
    assert_eq!(refused("alice", now), 429);
    assert_eq!(log.log.lock().unwrap().len(), 20, "한도를 넘은 요청은 감사 기록을 늘리지 않는다");
    assert_eq!(refused("bob", now), 403, "다른 사용자는 막히지 않는다");
    assert_eq!(refused("alice", now + Duration::from_secs(60)), 403);
}

#[tokio::test]
async fn login_routes_need_the_right_token() {
    let app = router(world().state().0);
    let post = |path: &str, token: &str, body: String| {
        let r = Request::post(path).header("content-type", "application/json").header("authorization", format!("Bearer {token}"));
        app.clone().oneshot(r.body(Body::from(body)).unwrap())
    };
    let ask = serde_json::to_string(&ask("a", "pc", KEY)).unwrap();
    let using = serde_json::to_string(&use_("a", KEY)).unwrap();
    use mesh_proto::paths::{REMOTE_GRANTS, REMOTE_REDEEM};
    assert_eq!(post(REMOTE_GRANTS, "tok-a", ask.clone()).await.unwrap().status(), 401, "기기 토큰으로는 허가받지 못한다");
    assert_eq!(post(REMOTE_GRANTS, "sso-alice", "{}".into()).await.unwrap().status(), 400);
    assert_eq!(post(REMOTE_REDEEM, "tok-pc", using.clone()).await.unwrap().status(), 403, "발급 전");
    let res = post(REMOTE_GRANTS, "sso-alice", ask).await.unwrap();
    assert_eq!((res.status().as_u16(), &res.headers()["cache-control"]), (200, &"no-store".parse().unwrap()));
    assert_eq!(post(REMOTE_REDEEM, "sso-alice", using.clone()).await.unwrap().status(), 401, "SSO 토큰으로는 쓰지 못한다");
    assert_eq!(post(REMOTE_REDEEM, "tok-pc", using.clone()).await.unwrap().status(), 204);
    assert_eq!(post(REMOTE_REDEEM, "tok-pc", using).await.unwrap().status(), 403);
    assert_eq!(normalize_key(KEY).as_deref(), Some(KEY));
}

#[test]
fn super_admins_see_every_remote_host_but_never_without_a_password() {
    let (snap, mut devices) = fixture();
    let policy = PolicyService::new(Fixed(Arc::new(snap.clone())));
    let host = |id: &str| (id != "a").then(|| RemoteHostReport { enabled: true, port: 2222, host_key: "k".into(), sso: true });
    for d in &mut devices {
        d.remote_port = Some(2222);
    }
    let list = |devices: &[DeviceInfo]| catalog(&snap, devices, "a", &policy, &host).unwrap().targets.into_iter().filter(|t| t.method == DeskMethod::SumunjangRemote).collect::<Vec<_>>();
    assert!(list(&devices).is_empty());
    devices.iter_mut().find(|d| d.device_id == "a").unwrap().super_admin = true;
    let t = list(&devices);
    assert!(!t.is_empty() && t.iter().all(|t| !t.own && !t.sso), "{t:?}");
}
