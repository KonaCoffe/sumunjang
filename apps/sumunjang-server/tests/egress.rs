//! phase 6 통합 시험: 설계 3.5 예시 표대로 목적지별 출구가 동작하는지 실제 HTTP 서버로 본다.
//!
//! | 우선순위 | 목적지 | 출구(넘김 순서) | 대상 | 장애 시 |
//! |---|---|---|---|---|
//! | 10 | 203.0.113.0/24 | exit-gw | dev | block |
//! | 20 | 10.20.0.0/16 | office-router → office-router2 | 전체 | next |
//! | 30 | 198.51.100.10/32 | home-nas | admin | block |
//! | 40 | 192.0.2.0/24 (direct 확인용으로 더함) | home-nas | admin | direct |
//!
//! 확인하는 것
//! - 그룹마다 다른 경로표가 내려간다(권한 없는 규칙은 빠진다). 0/0은 없다.
//! - 출구 노드는 허용된 (출발 기기, 목적지) 조합표만 받고, 그 밖의 전달은 거부한다.
//! - 출구 노드의 제어 연결이 끊기면(서버 감지) next는 다음 노드로, block은 차단, direct는 경로 제거.
//!   다시 붙으면 원래대로. 기기 쪽 경로표(`engine-mesh`)와 경로 시뮬레이터도 같은 결론을 낸다.

use engine_mesh::egress::{EgressAction, EgressPlan, ExitPeers};
use mesh_agent::control::{ControlApi, HttpControl};
use mesh_common::UserInfo;
use sumunjang_server::{config::ServerConfig, Server};
use mesh_directory::{Actor, Change, Kind};
use mesh_gateway::GatewayPlan;
use mesh_proto::control::{NetMap, Os, RegisterRequest, RegisterResponse};
use mesh_proto::directory::{PolicyEngine, RouteDecision, SnapshotSource};
use mesh_proto::keys::NodeKey;
use mesh_proto::policy::OnFailure;
use mesh_proto::PROTOCOL_VERSION;
use serde_json::json;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

fn user(sub: &str, groups: &[&str]) -> UserInfo {
    let mut attributes = std::collections::BTreeMap::new();
    attributes.insert("groups".to_string(), json!(groups));
    UserInfo {
        sub: sub.into(),
        username: sub.into(),
        name: sub.into(),
        email: String::new(),
        department: String::new(),
        roles: vec![],
        attributes,
    }
}

fn req(key: u8, host: &str, tags: &[&str]) -> RegisterRequest {
    RegisterRequest {
        protocol_version: PROTOCOL_VERSION,
        node_key: NodeKey([key; 32]),
        old_node_key: None,
        hostname: host.into(),
        os: if tags.is_empty() { Os::Macos } else { Os::Linux },
        os_version: String::new(),
        agent_version: "test".into(),
        requested_tags: tags.iter().map(|t| t.to_string()).collect(),
    }
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}
fn net(s: &str) -> ipnet::IpNet {
    s.parse().unwrap()
}

struct Mesh {
    server: Arc<Server>,
    ctl: HttpControl,
    dev: std::collections::HashMap<&'static str, RegisterResponse>,
}

impl Mesh {
    /// 맵을 바로 받는다(since=0). 받는 것 자체가 그 기기의 제어 연결이 살아 있다는 신호다.
    async fn map(&self, name: &str) -> NetMap {
        self.ctl.map(&self.dev[name].device_token, 0, 5).await.unwrap().expect("맵")
    }

    fn id(&self, name: &str) -> String {
        self.dev[name].device_id.clone()
    }

    fn v4(&self, name: &str) -> IpAddr {
        self.dev[name].addresses.iter().find(|a| a.addr().is_ipv4()).unwrap().addr()
    }

    /// (규칙, 접두사, 출구 기기 이름, 장애 시 동작)
    fn table(&self, m: &NetMap) -> Vec<(String, Vec<String>, Vec<String>, OnFailure)> {
        let name_of = |id: &String| self.dev.iter().find(|(_, r)| &r.device_id == id).map(|(n, _)| n.to_string()).unwrap();
        m.egress_routes
            .iter()
            .map(|r| (r.rule_id.clone(), r.prefixes.iter().map(|p| p.to_string()).collect(), r.via.iter().map(name_of).collect(), r.on_failure))
            .collect()
    }

    /// 기기 쪽 엔진이 지금 맵의 피어 온라인 정보로 만드는 경로표.
    fn client_plan(&self, m: &NetMap) -> EgressPlan {
        let exits: ExitPeers = m.peers.iter().map(|p| (p.node.device_id.clone(), p.online)).collect();
        EgressPlan::compute(&m.egress_routes, &exits)
    }

    fn trace(&self, name: &str, dst: &str) -> RouteDecision {
        let devices = self.server.control.devices();
        mesh_policy::Engine.trace_route(&self.server.directory.snapshot(), &devices, &self.id(name), ip(dst)).unwrap().decision
    }
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

fn action(plan: &EgressPlan, dst: &str) -> Option<EgressAction> {
    plan.lookup(ip(dst)).map(|e| e.action.clone())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn design_example_egress_table_and_failover() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = std::env::temp_dir().join(format!("kms-egress-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut cfg = ServerConfig { data_dir: dir.clone(), ..Default::default() };
    // 끊김 감지를 빨리 보려고 줄인다(기본 60초·10초).
    cfg.control.online_grace_secs = 2;
    cfg.control.sweep_interval_secs = 1;
    cfg.control.tag_owners.insert("exit".into(), vec!["ops".into()]);
    let server = Arc::new(Server::build(cfg).await.unwrap());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let app = server.router();
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
    });
    let ctl = HttpControl::new(&format!("http://127.0.0.1:{}", addr.port())).unwrap();

    let mut dev = std::collections::HashMap::new();
    let people = [("alice", &["dev"][..], "alice-laptop", 1u8), ("bob", &["admin"][..], "bob-laptop", 2), ("carol", &[][..], "carol-pc", 3)];
    for (sub, groups, host, key) in people {
        let (tok, _) = server.identity.issue_tokens_for_test(&user(sub, groups), "mesh-agent").await.unwrap();
        dev.insert(host, ctl.register(&tok, &req(key, host, &[])).await.unwrap());
    }
    let (ops, _) = server.identity.issue_tokens_for_test(&user("ops", &["ops"]), "mesh-agent").await.unwrap();
    for (host, key) in [("exit-gw", 11u8), ("office-router", 12), ("office-router2", 13), ("home-nas", 14)] {
        let r = ctl.register(&ops, &req(key, host, &["exit"])).await.unwrap();
        dev.insert(host, r);
    }
    let m = Mesh { server: server.clone(), ctl, dev };

    // 기준정보: 그룹, 출구 노드, 출구 규칙(3.5 예시 + direct 확인용 r40).
    let node = |id: &str, allowed: &[&str]| Change::Create {
        kind: Kind::EgressNode,
        data: json!({"id": id, "device": m.id(id), "allowed_prefixes": allowed}),
    };
    let rule = |id: &str, prio: i32, mt: &str, via: &[&str], to: serde_json::Value, f: &str| Change::Create {
        kind: Kind::EgressRule,
        data: json!({"id": id, "priority": prio, "match": [mt], "via": via, "apply_to": to, "on_failure": f}),
    };
    let admin = Actor::system("test");
    m.server
        .directory
        .apply(
            &admin,
            &[
                Change::Create { kind: Kind::Group, data: json!({"id": "dev", "match": "\"dev\" in groups"}) },
                Change::Create { kind: Kind::Group, data: json!({"id": "admin", "match": "\"admin\" in groups"}) },
                node("exit-gw", &["203.0.113.0/24"]),
                node("office-router", &["10.20.0.0/16"]),
                node("office-router2", &["10.0.0.0/8"]),
                node("home-nas", &["198.51.100.0/24", "192.0.2.0/24"]),
                rule("r10", 10, "203.0.113.0/24", &["exit-gw"], json!([{"kind": "group", "id": "dev"}]), "block"),
                rule("r20", 20, "10.20.0.0/16", &["office-router", "office-router2"], json!([{"kind": "all"}]), "next"),
                rule("r30", 30, "198.51.100.10/32", &["home-nas"], json!([{"kind": "group", "id": "admin"}]), "block"),
                rule("r40", 40, "192.0.2.0/24", &["home-nas"], json!([{"kind": "group", "id": "admin"}]), "direct"),
            ],
            None,
        )
        .unwrap();

    // 출구 노드의 allowed_prefixes 밖 규칙은 저장할 때 거부한다.
    let bad = m.server.directory.apply(&admin, &[rule("bad", 50, "8.8.8.0/24", &["exit-gw"], json!([{"kind": "all"}]), "block")], None);
    assert!(bad.is_err(), "허용 범위 밖 규칙은 거부");
    // 0/0 규칙도 거부한다.
    let all = m.server.directory.apply(&admin, &[rule("all", 50, "0.0.0.0/0", &["exit-gw"], json!([{"kind": "all"}]), "block")], None);
    assert!(all.is_err(), "0/0 규칙은 거부");

    // ── 1. 그룹별 경로표 ───────────────────────────────────────────────────
    let alice = m.map("alice-laptop").await;
    assert_eq!(
        m.table(&alice),
        vec![
            ("r10".into(), s(&["203.0.113.0/24"]), s(&["exit-gw"]), OnFailure::Block),
            ("r20".into(), s(&["10.20.0.0/16"]), s(&["office-router", "office-router2"]), OnFailure::Next),
        ]
    );
    let bob = m.map("bob-laptop").await;
    assert_eq!(
        m.table(&bob),
        vec![
            ("r20".into(), s(&["10.20.0.0/16"]), s(&["office-router", "office-router2"]), OnFailure::Next),
            ("r30".into(), s(&["198.51.100.10/32"]), s(&["home-nas"]), OnFailure::Block),
            ("r40".into(), s(&["192.0.2.0/24"]), s(&["home-nas"]), OnFailure::Direct),
        ]
    );
    let carol = m.map("carol-pc").await;
    assert_eq!(m.table(&carol), vec![("r20".into(), s(&["10.20.0.0/16"]), s(&["office-router", "office-router2"]), OnFailure::Next)]);
    for map in [&alice, &bob, &carol] {
        assert!(map.egress_routes.iter().all(|r| r.locked && r.prefixes.iter().all(|p| p.prefix_len() > 0)), "잠긴 규칙, 0/0 없음");
    }
    // 출구 접두사는 첫 출구 피어의 AllowedIPs로 간다.
    let gw = alice.peers.iter().find(|p| p.node.device_id == m.id("exit-gw")).expect("출구 피어가 보임");
    assert!(gw.allowed_ips.contains(&net("203.0.113.0/24")));
    let plan = m.client_plan(&alice);
    assert_eq!(action(&plan, "203.0.113.25"), Some(EgressAction::Via(m.id("exit-gw"))));
    assert_eq!(action(&plan, "10.20.4.8"), Some(EgressAction::Via(m.id("office-router"))));
    assert_eq!(action(&plan, "198.51.100.10"), None, "alice에게는 admin 규칙이 없다(직접)");
    assert_eq!(action(&plan, "8.8.8.8"), None, "그 외는 직접");

    // ── 2. 출구 노드의 조합표 ──────────────────────────────────────────────
    let gw_map = m.map("exit-gw").await;
    let gw_plan = GatewayPlan::from_grants(&gw_map.egress_grants);
    assert!(gw_plan.allows(m.v4("alice-laptop"), ip("203.0.113.25")) && gw_plan.snat(m.v4("alice-laptop"), ip("203.0.113.25")));
    assert!(!gw_plan.allows(m.v4("carol-pc"), ip("203.0.113.25")), "dev가 아닌 기기는 전달 거부");
    assert!(!gw_plan.allows(m.v4("bob-laptop"), ip("203.0.113.25")));
    assert!(!gw_plan.allows(m.v4("alice-laptop"), ip("8.8.8.8")), "조합 밖 목적지는 전달 거부");
    assert!(!gw_plan.allows(m.v4("alice-laptop"), ip("10.20.0.1")), "다른 노드의 규칙도 거부");
    let or2 = GatewayPlan::from_grants(&m.map("office-router2").await.egress_grants);
    for who in ["alice-laptop", "bob-laptop", "carol-pc"] {
        assert!(or2.allows(m.v4(who), ip("10.20.0.1")), "next 대비로 대체 노드도 미리 허용: {who}");
    }
    let nas = GatewayPlan::from_grants(&m.map("home-nas").await.egress_grants);
    assert!(nas.allows(m.v4("bob-laptop"), ip("198.51.100.10")) && !nas.allows(m.v4("bob-laptop"), ip("198.51.100.11")));
    assert!(!nas.allows(m.v4("alice-laptop"), ip("198.51.100.10")));

    // ── 3. 장애: office-router, exit-gw, home-nas의 제어 연결을 끊는다 ────
    // 그 셋은 맵을 받지 않고, 나머지는 받는다. 유예(2초)와 점검 주기(1초)를 넘겨 기다린다.
    tokio::time::sleep(Duration::from_millis(3500)).await;
    for alive in ["office-router2", "alice-laptop", "bob-laptop", "carol-pc"] {
        m.map(alive).await;
    }
    let devices = m.server.control.devices();
    let online = |n: &str| devices.iter().find(|d| d.device_id == m.id(n)).unwrap().online;
    assert!(!online("office-router") && !online("exit-gw") && !online("home-nas") && online("office-router2"));

    // next: 다음 노드로.
    let carol = m.map("carol-pc").await;
    assert_eq!(m.table(&carol), vec![("r20".into(), s(&["10.20.0.0/16"]), s(&["office-router2"]), OnFailure::Next)]);
    let or2_peer = carol.peers.iter().find(|p| p.node.device_id == m.id("office-router2")).unwrap();
    assert!(or2_peer.allowed_ips.contains(&net("10.20.0.0/16")), "접두사가 대체 노드의 AllowedIPs로 옮겨 감");
    assert_eq!(action(&m.client_plan(&carol), "10.20.4.8"), Some(EgressAction::Via(m.id("office-router2"))));
    assert!(matches!(m.trace("carol-pc", "10.20.4.8"), RouteDecision::Via { node_id, .. } if node_id == "office-router2"));

    // block: 막힌다(원래 인터넷으로 새지 않는다).
    let alice = m.map("alice-laptop").await;
    assert_eq!(m.table(&alice)[0], ("r10".into(), s(&["203.0.113.0/24"]), vec![], OnFailure::Block));
    assert_eq!(action(&m.client_plan(&alice), "203.0.113.25"), Some(EgressAction::Block));
    assert!(matches!(m.trace("alice-laptop", "203.0.113.25"), RouteDecision::Blocked { rule_id, .. } if rule_id == "r10"));

    // direct: 경로가 빠진다. 같은 노드의 block 규칙은 막힌다.
    let bob = m.map("bob-laptop").await;
    let t = m.table(&bob);
    assert!(t.iter().all(|r| r.0 != "r40"), "direct 규칙은 경로 제거: {t:?}");
    assert!(t.iter().any(|r| r.0 == "r30" && r.2.is_empty()), "block 규칙은 차단: {t:?}");
    let plan = m.client_plan(&bob);
    assert_eq!(action(&plan, "192.0.2.7"), None, "직접 나감");
    assert_eq!(action(&plan, "198.51.100.10"), Some(EgressAction::Block));
    assert!(matches!(m.trace("bob-laptop", "192.0.2.7"), RouteDecision::Direct { .. }));

    // 출구 노드 쪽 조합표는 장애와 무관하다(기기가 핸드셰이크 실패로 스스로 넘겨도 받아 준다).
    let or2 = GatewayPlan::from_grants(&m.map("office-router2").await.egress_grants);
    assert!(or2.allows(m.v4("carol-pc"), ip("10.20.0.1")));

    // ── 4. 복구: 다시 붙으면 원래 경로표 ────────────────────────────────────
    for back in ["office-router", "exit-gw", "home-nas"] {
        m.map(back).await;
    }
    assert_eq!(m.table(&m.map("carol-pc").await)[0].2, s(&["office-router", "office-router2"]));
    assert_eq!(m.table(&m.map("alice-laptop").await)[0].2, s(&["exit-gw"]));
    assert_eq!(m.table(&m.map("bob-laptop").await).len(), 3);

    m.server.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}
