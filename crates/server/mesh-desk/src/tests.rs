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
    catalog(snap, devices, caller, &policy)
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

struct Tokens(Vec<DeviceInfo>);

impl DeskBackend for Tokens {
    fn authenticate(&self, token: &str) -> Result<DeviceId, DeskAuthError> {
        token
            .strip_prefix("tok-")
            .map(str::to_string)
            .ok_or(DeskAuthError { status: 401, code: "unauthorized".into(), message: "x".into() })
    }
    fn devices(&self) -> Vec<DeviceInfo> {
        self.0.clone()
    }
}

#[tokio::test]
async fn http_requires_device_token() {
    let (snap, devices) = fixture();
    let snap = Arc::new(snap);
    let app = router(DeskState {
        backend: Arc::new(Tokens(devices)),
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
