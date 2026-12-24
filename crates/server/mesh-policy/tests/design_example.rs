//! 설계 문서 3.5의 규칙 예시표로 기대 경로표, 권한, 출구 허용, 시뮬레이터를 확인한다.

use ipnet::IpNet;
use mesh_policy::{Engine, PolicyService};
use mesh_proto::control::Os;
use mesh_proto::directory::*;
use mesh_proto::keys::NodeKey;
use mesh_proto::policy::*;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

fn net(s: &str) -> IpNet {
    s.parse().unwrap()
}
fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn dev(id: &str, user: Option<&str>, addr: &str, tags: &[&str]) -> DeviceInfo {
    DeviceInfo {
        device_id: id.into(),
        name: id.into(),
        node_key: NodeKey([id.len() as u8; 32]),
        addresses: vec![net(addr)],
        os: Os::Linux,
        user_sub: user.map(Into::into),
        user_groups: vec![],
        tags: tags.iter().map(|t| t.to_string()).collect(),
        online: true,
        remote_port: None,
        super_admin: false,
    }
}

fn group(id: &str) -> Selector {
    Selector::Group { id: id.into() }
}

fn node(id: &str, allowed: &[&str]) -> EgressNodeDef {
    EgressNodeDef {
        id: id.into(),
        device: id.into(),
        nat: true,
        allowed_prefixes: allowed.iter().map(|p| net(p)).collect(),
        description: String::new(),
    }
}

fn rule(id: &str, priority: i32, m: &[&str], via: &[&str], apply_to: Vec<Selector>, on_failure: OnFailure) -> EgressRuleDef {
    EgressRuleDef {
        id: id.into(),
        priority,
        matches: m.iter().map(|p| net(p)).collect(),
        via: via.iter().map(|v| v.to_string()).collect(),
        apply_to,
        on_failure,
        enabled: true,
        description: String::new(),
    }
}

fn users() -> BTreeMap<String, UserMembership> {
    let mut u = BTreeMap::new();
    u.insert("alice".into(), UserMembership { active: true, groups: vec!["dev".into()] });
    u.insert("bob".into(), UserMembership { active: true, groups: vec!["admin".into()] });
    u.insert("carol".into(), UserMembership { active: true, groups: vec![] });
    u.insert("mallory".into(), UserMembership { active: false, groups: vec!["dev".into(), "admin".into()] });
    u
}

/// 설계 3.5 예시표.
fn snapshot() -> DirectorySnapshot {
    DirectorySnapshot {
        generation: 7,
        users: users(),
        subnets: vec![SubnetDef { id: "office-lan".into(), site_id: "office".into(), cidr: net("10.20.0.0/16"), router: Some("office-router".into()) }],
        services: vec![ServiceDef {
            id: "gw-ssh".into(),
            name: "게이트웨이 SSH".into(),
            kind: "ssh".into(),
            host: ServiceHost::Device { id: "exit-gw".into() },
            proto: Proto::Tcp,
            port: 22,
            description: String::new(),
        }],
        access: vec![AccessDef {
            id: "dev-ssh".into(),
            from: vec![group("dev")],
            to: vec![AccessTarget::Service { id: "gw-ssh".into() }],
            proto: Proto::Any,
            ports: vec![],
            enabled: true,
            description: String::new(),
        }],
        egress_nodes: vec![
            node("exit-gw", &["203.0.113.0/24"]),
            node("office-router", &["10.20.0.0/16"]),
            node("office-router2", &["10.0.0.0/8"]),
            node("home-nas", &["198.51.100.0/24"]),
        ],
        egress_rules: vec![
            rule("r10", 10, &["203.0.113.0/24"], &["exit-gw"], vec![group("dev")], OnFailure::Block),
            rule("r20", 20, &["10.20.0.0/16"], &["office-router", "office-router2"], vec![Selector::All], OnFailure::Next),
            rule("r30", 30, &["198.51.100.10/32"], &["home-nas"], vec![group("admin")], OnFailure::Block),
        ],
    }
}

fn devices() -> Vec<DeviceInfo> {
    vec![
        dev("alice-laptop", Some("alice"), "100.64.0.10/32", &[]),
        dev("bob-laptop", Some("bob"), "100.64.0.11/32", &[]),
        dev("carol-pc", Some("carol"), "100.64.0.12/32", &[]),
        dev("mallory-pc", Some("mallory"), "100.64.0.13/32", &[]),
        dev("stranger-pc", Some("unknown-sub"), "100.64.0.14/32", &[]),
        dev("exit-gw", None, "100.64.0.1/32", &["tag:exit"]),
        dev("office-router", None, "100.64.0.2/32", &["tag:exit"]),
        dev("office-router2", None, "100.64.0.3/32", &["tag:exit"]),
        dev("home-nas", None, "100.64.0.4/32", &["tag:exit"]),
    ]
}

fn compile(snap: &DirectorySnapshot, devs: &[DeviceInfo], id: &str) -> CompiledPolicy {
    let all = Engine.compile_all(snap, devs);
    let i = devs.iter().position(|d| d.device_id == id).unwrap();
    all[i].clone()
}

fn route_table(p: &CompiledPolicy) -> Vec<(String, Vec<String>, Vec<String>, OnFailure)> {
    p.egress_routes
        .iter()
        .map(|r| (r.rule_id.clone(), r.prefixes.iter().map(|x| x.to_string()).collect(), r.via.clone(), r.on_failure))
        .collect()
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

#[test]
fn expected_route_tables() {
    let (snap, devs) = (snapshot(), devices());
    assert_eq!(
        route_table(&compile(&snap, &devs, "alice-laptop")),
        vec![
            ("r10".into(), s(&["203.0.113.0/24"]), s(&["exit-gw"]), OnFailure::Block),
            ("r20".into(), s(&["10.20.0.0/16"]), s(&["office-router", "office-router2"]), OnFailure::Next),
        ]
    );
    assert_eq!(
        route_table(&compile(&snap, &devs, "bob-laptop")),
        vec![
            ("r20".into(), s(&["10.20.0.0/16"]), s(&["office-router", "office-router2"]), OnFailure::Next),
            ("r30".into(), s(&["198.51.100.10/32"]), s(&["home-nas"]), OnFailure::Block),
        ]
    );
    assert_eq!(
        route_table(&compile(&snap, &devs, "carol-pc")),
        vec![("r20".into(), s(&["10.20.0.0/16"]), s(&["office-router", "office-router2"]), OnFailure::Next)]
    );
    // 모든 경로는 서버 잠금이고 0/0은 없다.
    for d in &devs {
        for r in compile(&snap, &devs, &d.device_id).egress_routes {
            assert!(r.locked);
            assert!(r.prefixes.iter().all(|p| p.prefix_len() > 0));
        }
    }
    // 출구 피어의 AllowedIPs에는 첫 노드에만 접두사가 붙는다.
    let alice = compile(&snap, &devs, "alice-laptop");
    assert_eq!(
        alice.extra_allowed_ips,
        vec![
            ("exit-gw".to_string(), vec![net("203.0.113.0/24")]),
            ("office-router".to_string(), vec![net("10.20.0.0/16")]),
        ]
    );
    assert_eq!(alice.visible_peers, s(&["exit-gw", "office-router", "office-router2"]));
}

#[test]
fn simulator_matches_design_table() {
    let (snap, devs) = (snapshot(), devices());
    let t = |dev: &str, dst: &str| Engine.trace_route(&snap, &devs, dev, ip(dst)).unwrap();

    let r = t("alice-laptop", "203.0.113.25");
    assert!(matches!(&r.decision, RouteDecision::Via { node_id, snat: true, .. } if node_id == "exit-gw"));
    assert_eq!(r.rules[0].outcome, TraceOutcome::Selected);
    assert_eq!(r.fallback.len(), 1);
    assert_eq!(r.fallback[0].on_down, "차단");

    let r = t("carol-pc", "10.20.3.4");
    assert!(matches!(&r.decision, RouteDecision::Via { node_id, .. } if node_id == "office-router"));
    assert_eq!(r.fallback.iter().map(|f| f.node_id.as_str()).collect::<Vec<_>>(), ["office-router", "office-router2"]);
    assert_eq!(r.fallback[0].on_down, "다음 노드 office-router2(으)로 넘김");
    assert_eq!(r.fallback[1].on_down, "남은 노드가 없어 차단");

    let r = t("bob-laptop", "198.51.100.10");
    assert!(matches!(&r.decision, RouteDecision::Via { node_id, .. } if node_id == "home-nas"));

    // 권한 없는 사용자는 규칙이 맞아도 적용되지 않는다.
    let r = t("alice-laptop", "198.51.100.10");
    assert!(matches!(r.decision, RouteDecision::Direct { .. }));
    assert_eq!(r.rules[0].outcome, TraceOutcome::NotApplied);
    let r = t("carol-pc", "203.0.113.25");
    assert!(matches!(r.decision, RouteDecision::Direct { .. }));

    // 그 외는 직접.
    let r = t("alice-laptop", "8.8.8.8");
    assert!(r.rules.is_empty());
    assert!(matches!(r.decision, RouteDecision::Direct { .. }));
}

#[test]
fn simulator_failover() {
    let snap = snapshot();
    let mut devs = devices();
    devs.iter_mut().find(|d| d.device_id == "office-router").unwrap().online = false;
    devs.iter_mut().find(|d| d.device_id == "exit-gw").unwrap().online = false;

    let r = Engine.trace_route(&snap, &devs, "carol-pc", ip("10.20.0.1")).unwrap();
    assert!(matches!(&r.decision, RouteDecision::Via { node_id, .. } if node_id == "office-router2"));
    assert!(!r.fallback[0].online && r.fallback[1].online);

    let r = Engine.trace_route(&snap, &devs, "alice-laptop", ip("203.0.113.9")).unwrap();
    assert!(matches!(&r.decision, RouteDecision::Blocked { rule_id, .. } if rule_id == "r10"));

    devs.iter_mut().find(|d| d.device_id == "office-router2").unwrap().online = false;
    let r = Engine.trace_route(&snap, &devs, "carol-pc", ip("10.20.0.1")).unwrap();
    assert!(matches!(r.decision, RouteDecision::Blocked { .. }));
}

#[test]
fn unauthorized_users_get_nothing() {
    let (snap, devs) = (snapshot(), devices());
    // 비활성 사용자(그룹이 dev, admin이어도)와 기준정보에 없는 사용자.
    for id in ["mallory-pc", "stranger-pc"] {
        assert_eq!(compile(&snap, &devs, id), CompiledPolicy::default(), "{id}");
        let r = Engine.trace_route(&snap, &devs, id, ip("203.0.113.1")).unwrap();
        assert!(matches!(r.decision, RouteDecision::Blocked { .. }));
    }
    // 남의 정책에도 나오지 않는다.
    let all = Engine.compile_all(&snap, &devs);
    for p in &all {
        assert!(!p.visible_peers.iter().any(|v| v == "mallory-pc" || v == "stranger-pc"));
        for g in &p.egress_grants {
            assert!(!g.src.contains(&net("100.64.0.13/32")));
            assert!(!g.src.contains(&net("100.64.0.14/32")));
        }
        for f in &p.packet_filter {
            assert!(!f.src.contains(&net("100.64.0.13/32")));
        }
    }
}

#[test]
fn egress_node_is_not_an_open_proxy() {
    let (snap, devs) = (snapshot(), devices());
    let gw = compile(&snap, &devs, "exit-gw");
    // dev 그룹(alice)의 주소에서 203.0.113.0/24로 가는 것만.
    assert_eq!(
        gw.egress_grants,
        vec![EgressGrant { rule_id: "r10".into(), src: vec![net("100.64.0.10/32")], dst: vec![net("203.0.113.0/24")], snat: true }]
    );
    // 출구 노드는 자기에게 경로를 두지 않는다.
    assert!(gw.egress_routes.iter().all(|r| r.rule_id != "r10"));

    // 대체 노드도 같은 조합만 받는다.
    let r2 = compile(&snap, &devs, "office-router2");
    assert_eq!(r2.egress_grants.len(), 1);
    let g = &r2.egress_grants[0];
    assert_eq!(g.dst, vec![net("10.20.0.0/16")]);
    for who in ["100.64.0.10/32", "100.64.0.11/32", "100.64.0.12/32"] {
        assert!(g.src.contains(&net(who)), "{who}");
    }
    assert!(!g.src.contains(&net("100.64.0.3/32")), "자기 주소는 출발지에 없다");

    // 규칙에 없는 노드는 아무 허용도 받지 않는다.
    let mut snap2 = snap.clone();
    snap2.egress_nodes.push(node("idle", &["0.0.0.0/1"]));
    let mut devs2 = devs.clone();
    devs2.push(dev("idle", None, "100.64.0.99/32", &[]));
    assert!(compile(&snap2, &devs2, "idle").egress_grants.is_empty());
}

#[test]
fn priority_beats_longest_prefix_and_ties_use_longest() {
    let mut snap = snapshot();
    snap.egress_rules = vec![
        rule("wide", 10, &["10.0.0.0/8"], &["office-router2"], vec![Selector::All], OnFailure::Block),
        rule("narrow", 20, &["10.20.0.0/16"], &["office-router"], vec![Selector::All], OnFailure::Block),
    ];
    let devs = devices();
    let p = compile(&snap, &devs, "carol-pc");
    // 우선순위가 낮은 더 긴 접두사는 덮여서 내려가지 않는다.
    assert_eq!(route_table(&p).iter().map(|r| r.0.as_str()).collect::<Vec<_>>(), ["wide"]);
    let r = Engine.trace_route(&snap, &devs, "carol-pc", ip("10.20.1.1")).unwrap();
    assert_eq!(r.rules.iter().map(|t| (t.rule_id.as_str(), t.outcome)).collect::<Vec<_>>(), [("wide", TraceOutcome::Selected), ("narrow", TraceOutcome::Lost)]);

    // 같은 우선순위면 긴 접두사가 이긴다.
    snap.egress_rules[1].priority = 10;
    let p = compile(&snap, &devs, "carol-pc");
    assert_eq!(p.egress_routes.len(), 2);
    let r = Engine.trace_route(&snap, &devs, "carol-pc", ip("10.20.1.1")).unwrap();
    assert!(matches!(&r.decision, RouteDecision::Via { rule_id, .. } if rule_id == "narrow"));
    let r = Engine.trace_route(&snap, &devs, "carol-pc", ip("10.30.1.1")).unwrap();
    assert!(matches!(&r.decision, RouteDecision::Via { rule_id, .. } if rule_id == "wide"));
}

#[test]
fn node_outside_allowed_prefixes_is_not_used() {
    let mut snap = snapshot();
    // 저장 검증을 우회해 들어온 규칙이라도 노드를 쓰지 않고 차단 경로로 내려간다.
    snap.egress_rules = vec![rule("bad", 10, &["192.0.2.0/24"], &["exit-gw"], vec![Selector::All], OnFailure::Block)];
    let devs = devices();
    let p = compile(&snap, &devs, "carol-pc");
    assert_eq!(p.egress_routes.len(), 1);
    assert!(p.egress_routes[0].via.is_empty());
    assert!(compile(&snap, &devs, "exit-gw").egress_grants.is_empty());
    let r = Engine.trace_route(&snap, &devs, "carol-pc", ip("192.0.2.1")).unwrap();
    assert!(matches!(r.decision, RouteDecision::Blocked { .. }));
}

#[test]
fn access_rules_build_filter_and_peers() {
    let (snap, devs) = (snapshot(), devices());
    let gw = compile(&snap, &devs, "exit-gw");
    assert_eq!(
        gw.packet_filter,
        vec![FilterRule { src: vec![net("100.64.0.10/32")], dst: vec![net("100.64.0.1/32")], proto: Proto::Tcp, ports: vec![PortRange::single(22)] }]
    );
    assert!(gw.visible_peers.contains(&"alice-laptop".to_string()));
    // carol은 SSH 권한이 없으므로 게이트웨이를 보지 못한다(출구 규칙 r10도 적용되지 않음).
    assert!(!compile(&snap, &devs, "carol-pc").visible_peers.contains(&"exit-gw".to_string()));

    let r = Engine.trace_route(&snap, &devs, "alice-laptop", ip("100.64.0.1")).unwrap();
    assert!(r.mesh.as_ref().unwrap().allowed);
    assert!(matches!(r.decision, RouteDecision::Mesh { .. }));
    let r = Engine.trace_route(&snap, &devs, "carol-pc", ip("100.64.0.1")).unwrap();
    assert!(!r.mesh.as_ref().unwrap().allowed);
}

#[test]
fn subnet_access_goes_through_router() {
    let mut snap = snapshot();
    snap.egress_rules.clear();
    snap.access.push(AccessDef {
        id: "admin-office".into(),
        from: vec![group("admin")],
        to: vec![AccessTarget::Site { id: "office".into() }],
        proto: Proto::Tcp,
        ports: vec![PortRange { first: 3389, last: 3389 }],
        enabled: true,
        description: String::new(),
    });
    let devs = devices();
    let bob = compile(&snap, &devs, "bob-laptop");
    assert_eq!(bob.extra_allowed_ips, vec![("office-router".to_string(), vec![net("10.20.0.0/16")])]);
    let router = compile(&snap, &devs, "office-router");
    assert_eq!(router.packet_filter[0].dst, vec![net("10.20.0.0/16")]);
    assert_eq!(router.packet_filter[0].src, vec![net("100.64.0.11/32")]);
    let r = Engine.trace_route(&snap, &devs, "bob-laptop", ip("10.20.5.5")).unwrap();
    assert!(matches!(r.decision, RouteDecision::Mesh { .. }));
}

#[derive(Clone)]
struct Src(Arc<Mutex<Arc<DirectorySnapshot>>>);
impl SnapshotSource for Src {
    fn snapshot(&self) -> Arc<DirectorySnapshot> {
        self.0.lock().unwrap().clone()
    }
}

#[test]
fn policy_provider_follows_generation() {
    let src = Src(Arc::new(Mutex::new(Arc::new(snapshot()))));
    let svc = PolicyService::new(src.clone());
    let devs = devices();
    assert_eq!(svc.generation(), 7);
    let alice = &devs[0];
    assert_eq!(svc.compile_for(alice, &devs).egress_routes.len(), 2);
    assert!(Arc::ptr_eq(&svc.index(&devs), &svc.index(&devs)), "같은 세대·기기 목록이면 색인 재사용");

    let mut next = snapshot();
    next.generation = 8;
    next.egress_rules.retain(|r| r.id != "r10");
    *src.0.lock().unwrap() = Arc::new(next);
    assert_eq!(svc.generation(), 8);
    assert_eq!(svc.compile_for(alice, &devs).egress_routes.len(), 1);

    // 목록에 없는 기기는 기본 거부.
    let ghost = dev("ghost", Some("alice"), "100.64.9.9/32", &[]);
    assert_eq!(svc.compile_for(&ghost, &devs), CompiledPolicy::default());
}

#[test]
fn json_shape_of_trace() {
    let (snap, devs) = (snapshot(), devices());
    let r = Engine.trace_route(&snap, &devs, "alice-laptop", ip("203.0.113.25")).unwrap();
    let v = serde_json::to_value(&r).unwrap();
    assert_eq!(v["decision"]["kind"], "via");
    assert_eq!(v["rules"][0]["outcome"], "selected");
}

fn set_online(devs: &mut [DeviceInfo], id: &str, online: bool) {
    devs.iter_mut().find(|d| d.device_id == id).unwrap().online = online;
}

#[test]
fn server_detected_failure_rewrites_route_tables() {
    let mut snap = snapshot();
    // direct 동작을 보려고 home-nas 규칙을 장애 시 직접으로 바꾼다.
    snap.egress_rules.iter_mut().find(|r| r.id == "r30").unwrap().on_failure = OnFailure::Direct;
    let mut devs = devices();

    // next: 첫 노드가 끊기면 다음 노드가 맨 앞으로 오고, 접두사도 그 피어의 AllowedIPs로 옮겨 간다.
    set_online(&mut devs, "office-router", false);
    let carol = compile(&snap, &devs, "carol-pc");
    assert_eq!(route_table(&carol), vec![("r20".into(), s(&["10.20.0.0/16"]), s(&["office-router2"]), OnFailure::Next)]);
    assert_eq!(carol.extra_allowed_ips, vec![("office-router2".to_string(), vec![net("10.20.0.0/16")])]);
    // 둘 다 끊기면 via가 비어 기기는 차단한다.
    set_online(&mut devs, "office-router2", false);
    let carol = compile(&snap, &devs, "carol-pc");
    assert_eq!(route_table(&carol), vec![("r20".into(), s(&["10.20.0.0/16"]), vec![], OnFailure::Next)]);
    assert!(carol.extra_allowed_ips.is_empty());

    // block: 끊기면 via가 비어 차단. 경로 자체는 남아 원래 인터넷으로 새지 않는다.
    set_online(&mut devs, "exit-gw", false);
    let alice = compile(&snap, &devs, "alice-laptop");
    assert_eq!(route_table(&alice)[0], ("r10".into(), s(&["203.0.113.0/24"]), vec![], OnFailure::Block));

    // direct: 끊기면 경로를 내려보내지 않는다.
    set_online(&mut devs, "home-nas", false);
    let bob = compile(&snap, &devs, "bob-laptop");
    assert!(route_table(&bob).iter().all(|r| r.0 != "r30"), "{:?}", route_table(&bob));

    // 출구 노드 쪽 허용은 장애와 무관하게 남아 있어 기기가 스스로 넘겨도 받아 준다.
    let or2 = compile(&snap, &devs, "office-router2");
    assert!(or2.egress_grants.iter().any(|g| g.rule_id == "r20" && g.src.contains(&net("100.64.0.12/32"))));

    // 다시 붙으면 원래대로.
    for id in ["office-router", "office-router2", "exit-gw", "home-nas"] {
        set_online(&mut devs, id, true);
    }
    assert_eq!(route_table(&compile(&snap, &devs, "carol-pc"))[0].2, s(&["office-router", "office-router2"]));
    assert_eq!(route_table(&compile(&snap, &devs, "bob-laptop")).len(), 2);
}

#[test]
fn policy_cache_notices_exit_node_going_offline() {
    let src = Src(Arc::new(Mutex::new(Arc::new(snapshot()))));
    let svc = PolicyService::new(src);
    let mut devs = devices();
    let alice = devs[0].clone();
    assert_eq!(svc.compile_for(&alice, &devs).egress_routes[0].via, s(&["exit-gw"]));
    // 출구 노드가 아닌 기기의 온라인 변화는 색인을 다시 만들지 않는다.
    let ix = svc.index(&devs);
    set_online(&mut devs, "carol-pc", false);
    assert!(Arc::ptr_eq(&ix, &svc.index(&devs)));
    // 출구 노드가 끊기면 다시 계산한다.
    set_online(&mut devs, "exit-gw", false);
    assert!(svc.compile_for(&alice, &devs).egress_routes[0].via.is_empty(), "block: 끊기면 차단");
}
