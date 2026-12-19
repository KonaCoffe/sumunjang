//! phase 5 통합 시험: 원격 데스크톱(RDP 3389) 접근 정책과 카탈로그(`GET /api/v1/me/desk`).
//!
//! - it 그룹 사용자(alice): 대상 기기(mom-pc)의 맵 패킷 필터에 alice 기기 주소 → 3389가 열리고, `/me/desk`에 대상이 보인다.
//! - 허용되지 않은 사용자(bob): 대상의 패킷 필터에 bob 주소가 없고, bob의 맵 필터·피어와 카탈로그가 모두 비어 있다.
//! - 규칙을 끄면 둘 다 사라진다(기본 거부).
//!
//! 서버는 공개 리스너용 Router(`public_router`)로 띄워 `/api/v1/me/`가 공개 경로로 열리는지도 함께 본다.

use mesh_agent::control::{ControlApi, HttpControl};
use mesh_common::UserInfo;
use sumunjang_server::{config::ServerConfig, Server};
use mesh_directory::{Actor, Change, Kind};
use mesh_proto::control::{NetMap, Os, RegisterRequest, RegisterResponse};
use mesh_proto::desk::{DeskCatalog, DeskMethod};
use mesh_proto::keys::NodeKey;
use mesh_proto::policy::{FilterRule, Proto};
use mesh_proto::PROTOCOL_VERSION;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

const RDP: u16 = 3389;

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

fn req(key: u8, host: &str, os: Os) -> RegisterRequest {
    RegisterRequest {
        protocol_version: PROTOCOL_VERSION,
        node_key: NodeKey([key; 32]),
        old_node_key: None,
        hostname: host.into(),
        os,
        os_version: String::new(),
        agent_version: "test".into(),
        requested_tags: vec![],
    }
}

fn ip(r: &RegisterResponse) -> IpAddr {
    r.addresses[0].addr()
}

/// `filter`가 `src` → `dst`:`port`/tcp를 허용하는가.
fn opens(filter: &[FilterRule], src: IpAddr, dst: IpAddr, port: u16) -> bool {
    filter.iter().any(|r| {
        matches!(r.proto, Proto::Any | Proto::Tcp)
            && (r.ports.is_empty() || r.ports.iter().any(|p| p.contains(port)))
            && r.src.iter().any(|n| n.contains(&src))
            && r.dst.iter().any(|n| n.contains(&dst))
    })
}

async fn desk(http: &reqwest::Client, base: &str, token: &str) -> DeskCatalog {
    let res = http.get(format!("{base}{}", mesh_proto::paths::ME_DESK)).bearer_auth(token).send().await.unwrap();
    assert_eq!(res.status(), 200);
    res.json().await.unwrap()
}

async fn map(ctl: &HttpControl, token: &str) -> NetMap {
    ctl.map(token, 0, 5).await.unwrap().expect("맵")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rdp_policy_and_desk_catalog() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = std::env::temp_dir().join(format!("kms-desk-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let server = Arc::new(Server::build(ServerConfig { data_dir: dir.clone(), ..Default::default() }).await.unwrap());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let app = server.public_router();
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
    });
    let base = format!("http://127.0.0.1:{}", addr.port());
    let ctl = HttpControl::new(&base).unwrap();
    let http = reqwest::Client::new();

    let (tok_alice, _) = server.identity.issue_tokens_for_test(&user("alice", &["it"]), "mesh-agent").await.unwrap();
    let (tok_bob, _) = server.identity.issue_tokens_for_test(&user("bob", &["sales"]), "mesh-agent").await.unwrap();
    let (tok_mom, _) = server.identity.issue_tokens_for_test(&user("mom", &["family"]), "mesh-agent").await.unwrap();
    let a1 = ctl.register(&tok_alice, &req(1, "alice-mac", Os::Macos)).await.unwrap();
    let b1 = ctl.register(&tok_bob, &req(2, "bob-pc", Os::Windows)).await.unwrap();
    let mom = ctl.register(&tok_mom, &req(3, "mom-pc", Os::Windows)).await.unwrap();

    // 규칙이 없으면 아무도 아무것도 받지 못한다(기본 거부).
    assert!(desk(&http, &base, &a1.device_token).await.targets.is_empty());
    assert!(map(&ctl, &mom.device_token).await.packet_filter.is_empty());

    // 그룹 it, 서비스 mom-pc RDP(3389), 접근 규칙 it → 서비스.
    let admin = Actor::system("test");
    server
        .directory
        .apply(
            &admin,
            &[
                Change::Create { kind: Kind::Group, data: serde_json::json!({"id": "it", "match": "\"it\" in groups"}) },
                Change::Create {
                    kind: Kind::Service,
                    data: serde_json::json!({
                        "id": "mom-rdp", "name": "엄마 PC", "kind": "rdp",
                        "host": {"kind": "device", "id": mom.device_id}, "proto": "tcp", "port": RDP
                    }),
                },
                Change::Create {
                    kind: Kind::Access,
                    data: serde_json::json!({"id": "it-rdp", "from": [{"kind": "group", "id": "it"}], "to": [{"kind": "service", "id": "mom-rdp"}]}),
                },
            ],
            None,
        )
        .unwrap();

    // 대상(mom-pc)의 패킷 필터: alice 기기 → 3389만 열리고, bob은 없다.
    let mm = map(&ctl, &mom.device_token).await;
    assert!(opens(&mm.packet_filter, ip(&a1), ip(&mom), RDP), "alice → 3389 허용: {:?}", mm.packet_filter);
    assert!(!opens(&mm.packet_filter, ip(&a1), ip(&mom), 5900), "다른 포트는 열리지 않음");
    assert!(!opens(&mm.packet_filter, ip(&b1), ip(&mom), RDP), "bob은 허용되지 않음");

    // alice: 맵에 mom-pc가 보이고, 카탈로그에 RDP 대상이 나온다.
    let ma = map(&ctl, &a1.device_token).await;
    assert!(ma.peers.iter().any(|p| p.node.device_id == mom.device_id));
    let c = desk(&http, &base, &a1.device_token).await;
    assert_eq!(c.device_id, a1.device_id);
    assert_eq!(c.targets.len(), 1, "{c:?}");
    let t = &c.targets[0];
    assert_eq!(t.method, DeskMethod::Rdp);
    assert_eq!((t.address, t.port), (ip(&mom), RDP));
    assert_eq!(t.device_id.as_deref(), Some(mom.device_id.as_str()));
    assert_eq!(t.device_name, "mom-pc");
    assert_eq!(t.name, "엄마 PC");
    assert_eq!(t.os, Some(Os::Windows));

    // bob: 맵 필터·피어와 카탈로그 모두 비어 있다.
    let mb = map(&ctl, &b1.device_token).await;
    assert!(mb.packet_filter.is_empty() && mb.peers.is_empty(), "bob은 아무 권한 없음");
    assert!(desk(&http, &base, &b1.device_token).await.targets.is_empty());

    // 토큰이 없거나 SSO 토큰(기기 토큰 아님)이면 401.
    let url = format!("{base}{}", mesh_proto::paths::ME_DESK);
    assert_eq!(http.get(&url).send().await.unwrap().status(), 401);
    assert_eq!(http.get(&url).bearer_auth(&tok_alice).send().await.unwrap().status(), 401);

    // 규칙을 끄면 필터와 카탈로그에서 함께 사라진다.
    server
        .directory
        .apply(
            &admin,
            &[Change::Update {
                kind: Kind::Access,
                data: serde_json::json!({"id": "it-rdp", "from": [{"kind": "group", "id": "it"}], "to": [{"kind": "service", "id": "mom-rdp"}], "enabled": false}),
            }],
            None,
        )
        .unwrap();
    assert!(!opens(&map(&ctl, &mom.device_token).await.packet_filter, ip(&a1), ip(&mom), RDP));
    assert!(desk(&http, &base, &a1.device_token).await.targets.is_empty());

    server.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}
