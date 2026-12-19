//! 통합 연동 시험: 실제 HTTP 서버 + `mesh-agent`의 제어 클라이언트.
//!
//! SSO 토큰 → 등록(사용자가 기준정보에 자동 반영) → 그룹 규칙·접근 규칙으로 피어가 보임 →
//! 다른 기기 등록 시 long-poll이 깨어남 → 사용자를 비활성으로 바꾸면 맵에서 빠지고, 다시 로그인해도 살아나지 않음.

use mesh_agent::control::{ControlApi, HttpControl};
use mesh_common::UserInfo;
use sumunjang_server::{config::ServerConfig, Server};
use mesh_directory::model::User;
use mesh_directory::{Actor, Change, Kind};
use mesh_proto::control::{NetMap, Os, RegisterRequest, RegisterResponse};
use mesh_proto::keys::NodeKey;
use mesh_proto::PROTOCOL_VERSION;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

fn user(sub: &str, groups: &[&str]) -> UserInfo {
    let mut attributes = std::collections::BTreeMap::new();
    attributes.insert("groups".to_string(), serde_json::json!(groups));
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

fn req(key: u8, host: &str) -> RegisterRequest {
    RegisterRequest {
        protocol_version: PROTOCOL_VERSION,
        node_key: NodeKey([key; 32]),
        old_node_key: None,
        hostname: host.into(),
        os: Os::Macos,
        os_version: String::new(),
        agent_version: "test".into(),
        requested_tags: vec![],
    }
}

fn peer_names(m: &NetMap) -> Vec<String> {
    let mut v: Vec<String> = m.peers.iter().map(|p| p.node.name.clone()).collect();
    v.sort();
    v
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn register_policy_longpoll_and_deactivation() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = std::env::temp_dir().join(format!("kms-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let server = Arc::new(Server::build(ServerConfig { data_dir: dir.clone(), ..Default::default() }).await.unwrap());

    // 그룹 규칙 dev = SSO groups에 "dev"가 있는 사용자, 접근 규칙 dev → dev(모든 포트).
    let admin = Actor::system("test");
    server
        .directory
        .apply(
            &admin,
            &[
                Change::Create { kind: Kind::Group, data: serde_json::json!({"id": "dev", "match": "\"dev\" in groups"}) },
                Change::Create {
                    kind: Kind::Access,
                    data: serde_json::json!({"id": "dev-mesh", "from": [{"kind": "group", "id": "dev"}], "to": [{"kind": "group", "id": "dev"}]}),
                },
            ],
            None,
        )
        .unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let app = server.router();
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
    });
    let ctl = HttpControl::new(&format!("http://127.0.0.1:{}", addr.port())).unwrap();

    let (tok_a, id_a) = server.identity.issue_tokens_for_test(&user("alice", &["dev"]), "mesh-agent").await.unwrap();
    let (tok_b, _) = server.identity.issue_tokens_for_test(&user("bob", &[]), "mesh-agent").await.unwrap();

    // id token으로는 등록할 수 없다.
    assert!(ctl.register(&id_a, &req(9, "nope")).await.is_err());

    let a1: RegisterResponse = ctl.register(&tok_a, &req(1, "a1")).await.unwrap();
    let b1: RegisterResponse = ctl.register(&tok_b, &req(3, "b1")).await.unwrap();
    assert!(server.directory.get::<User>("alice").is_some(), "등록한 사용자가 기준정보에 들어감");

    let m = ctl.map(&a1.device_token, 0, 5).await.unwrap().expect("첫 맵");
    assert!(m.peers.is_empty(), "같은 그룹 기기가 아직 없음");
    let v1 = m.version;

    // a1이 기다리는 동안 a2를 등록하면 long-poll이 깨어나 a2가 보인다.
    let ctl2 = HttpControl::new(&format!("http://127.0.0.1:{}", addr.port())).unwrap();
    let tok1 = a1.device_token.clone();
    let waiter = tokio::spawn(async move { ctl2.map(&tok1, v1, 30).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let started = std::time::Instant::now();
    let a2 = ctl.register(&tok_a, &req(2, "a2")).await.unwrap();
    let m = waiter.await.unwrap().unwrap().expect("깨어난 맵");
    assert!(started.elapsed() < Duration::from_secs(10), "long-poll이 시간 초과 전에 깨어남");
    assert_eq!(peer_names(&m), vec!["a2"]);
    assert!(!m.packet_filter.is_empty(), "허용 규칙이 내려옴");

    // 다른 그룹 사용자는 서로 보이지 않는다.
    let mb = ctl.map(&b1.device_token, 0, 5).await.unwrap().expect("b1 맵");
    assert!(mb.peers.is_empty() && mb.packet_filter.is_empty(), "bob은 아무 권한 없음(기본 거부)");

    // 관리자가 alice를 비활성으로 바꾸면 a2의 맵에서 a1이 빠진다.
    let m2 = ctl.map(&a2.device_token, 0, 5).await.unwrap().unwrap();
    assert_eq!(peer_names(&m2), vec!["a1"]);
    let mut alice = server.directory.get::<User>("alice").unwrap();
    alice.active = false;
    server
        .directory
        .apply(&admin, &[Change::Update { kind: Kind::User, data: serde_json::to_value(&alice).unwrap() }], None)
        .unwrap();
    let m3 = ctl.map(&a2.device_token, m2.version, 30).await.unwrap().expect("정책 변경으로 깨어남");
    assert!(m3.peers.is_empty(), "비활성 사용자는 피어를 잃음");

    // 다시 로그인(등록)해도 비활성은 그대로다.
    ctl.register(&tok_a, &req(4, "a3")).await.unwrap();
    assert!(!server.directory.get::<User>("alice").unwrap().active);

    // 기준정보 관리 API는 관리자 토큰 없이는 401, 사용자 토큰으로도 401.
    let http = reqwest::Client::new();
    let url = format!("http://127.0.0.1:{}/api/v1/directory/users", addr.port());
    assert_eq!(http.get(&url).send().await.unwrap().status(), 401);
    assert_eq!(http.get(&url).bearer_auth(&tok_a).send().await.unwrap().status(), 401);

    server.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}
