//! 내 장비 자동 원격접속과 비밀번호 없는 원격 로그인의 서버 쪽(설계: docs/remote-sso-login.md).

use mesh_agent::control::{ControlApi, HttpControl};
use mesh_common::UserInfo;
use mesh_proto::control::{Os, RegisterRequest};
use mesh_proto::desk::DeskCatalog;
use mesh_proto::keys::NodeKey;
use mesh_proto::remote::{GrantRequest, RedeemRequest, RemoteHostReport};
use mesh_proto::{paths, PROTOCOL_VERSION};
use std::net::SocketAddr;
use std::sync::Arc;
use sumunjang_server::{config::ServerConfig, Server};

const HOST_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB";
const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIC";

fn user(sub: &str) -> UserInfo {
    UserInfo {
        sub: sub.into(),
        username: sub.into(),
        name: sub.into(),
        email: String::new(),
        department: String::new(),
        roles: vec![],
        attributes: Default::default(),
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

async fn start(name: &str, auto: bool) -> (Arc<Server>, String, std::path::PathBuf) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = std::env::temp_dir().join(format!("sumunjang-remote-login-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut cfg = ServerConfig { data_dir: dir.clone(), ..Default::default() };
    cfg.control.auto_remote = auto;
    let server = Arc::new(Server::build(cfg).await.unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = server.public_router();
    tokio::spawn(async move { axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap() });
    (server, base, dir)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn own_pc_opens_without_rules_and_only_for_the_app() {
    let (server, base, dir) = start("own", true).await;
    let ctl = HttpControl::new(&base).unwrap();
    let http = reqwest::Client::new();
    let token = |sub: &'static str, client: &'static str| {
        let id = server.identity.clone();
        async move { id.issue_tokens_for_test(&user(sub), client).await.unwrap() }
    };
    let (alice, alice_id) = token("alice", "sumunjang-app").await;
    let (alice_other, _) = token("alice", "some-other-app").await;
    let (bob, _) = token("bob", "sumunjang-app").await;
    let mac = ctl.register(&alice, &req(1, "alice-mac", Os::Macos)).await.unwrap();
    let pc = ctl.register(&alice, &req(2, "alice-pc", Os::Windows)).await.unwrap();
    let bobs = ctl.register(&bob, &req(3, "bob-pc", Os::Windows)).await.unwrap();

    let post = |path: &str, token: &str, body: serde_json::Value| http.post(format!("{base}{path}")).bearer_auth(token).json(&body).send();
    let report = RemoteHostReport { enabled: true, port: 2222, host_key: HOST_KEY.into(), sso: true };
    ctl.report_remote_host(&pc.device_token, &report).await.unwrap();
    let bad = RemoteHostReport { host_key: "ssh-rsa AAAA".into(), ..report.clone() };
    assert!(ctl.report_remote_host(&pc.device_token, &bad).await.is_err());

    // 관리자가 만든 규칙 없이 포트와 목록이 열린다.
    let m = ctl.map(&pc.device_token, 0, 5).await.unwrap().unwrap();
    assert_eq!(m.packet_filter.len(), 1);
    assert_eq!(m.packet_filter[0].src, [mac.addresses[0], mac.addresses[1]]);
    let desk = |token: String| {
        let r = http.get(format!("{base}{}", paths::ME_DESK)).bearer_auth(token);
        async move { r.send().await.unwrap().json::<DeskCatalog>().await.unwrap() }
    };
    let c = desk(mac.device_token.clone()).await;
    assert!(c.targets.len() == 1 && c.targets[0].own && c.targets[0].sso, "{c:?}");
    assert!(desk(bobs.device_token.clone()).await.targets.is_empty());

    let ask = serde_json::to_value(GrantRequest { from_device: mac.device_id.clone(), to_device: pc.device_id.clone(), public_key: KEY.into() }).unwrap();
    let using = serde_json::to_value(RedeemRequest { from_device: mac.device_id.clone(), public_key: KEY.into() }).unwrap();
    // 같은 사용자라도 다른 앱에 발급한 토큰, ID 토큰, 기기 토큰으로는 허가받지 못한다.
    assert_eq!(post(paths::REMOTE_GRANTS, &alice_other, ask.clone()).await.unwrap().status(), 403);
    assert_eq!(post(paths::REMOTE_GRANTS, &alice_id, ask.clone()).await.unwrap().status(), 401);
    assert_eq!(post(paths::REMOTE_GRANTS, &mac.device_token, ask.clone()).await.unwrap().status(), 401);
    assert_eq!(post(paths::REMOTE_GRANTS, &bob, ask.clone()).await.unwrap().status(), 403);
    assert_eq!(post(paths::REMOTE_GRANTS, &alice, ask).await.unwrap().status(), 200);
    assert_eq!(post(paths::REMOTE_REDEEM, &pc.device_token, using.clone()).await.unwrap().status(), 204);
    assert_eq!(post(paths::REMOTE_REDEEM, &pc.device_token, using).await.unwrap().status(), 403);

    let (items, total) = server.control.remote_audit(0, 10).unwrap();
    let seen: Vec<_> = items.iter().map(|a| (a.event.as_str(), a.reason.as_str(), a.from_name.as_str(), a.to_name.as_str())).collect();
    assert_eq!(total, 4, "{items:?}");
    assert_eq!(seen[1], ("redeemed", "", "alice-mac", "alice-pc"));
    assert_eq!(seen[2], ("issued", "", "alice-mac", "alice-pc"));
    assert_eq!(seen[3], ("refused", "device", "alice-mac", "alice-pc"));
    assert_eq!(http.get(format!("{base}/api/v1/console/remote-audit")).bearer_auth(&alice).send().await.unwrap().status(), 401, "관리자만 본다");

    // 원격 호스트를 끄면 바로 닫힌다.
    ctl.report_remote_host(&pc.device_token, &RemoteHostReport::default()).await.unwrap();
    assert!(ctl.map(&pc.device_token, 0, 5).await.unwrap().unwrap().packet_filter.is_empty());
    assert!(desk(mac.device_token.clone()).await.targets.is_empty());
    server.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_server_can_turn_the_automatic_rule_off() {
    let (server, base, dir) = start("off", false).await;
    let ctl = HttpControl::new(&base).unwrap();
    let (alice, _) = server.identity.issue_tokens_for_test(&user("alice"), "sumunjang-app").await.unwrap();
    ctl.register(&alice, &req(1, "alice-mac", Os::Macos)).await.unwrap();
    let pc = ctl.register(&alice, &req(2, "alice-pc", Os::Windows)).await.unwrap();
    ctl.report_remote_host(&pc.device_token, &RemoteHostReport { enabled: true, port: 22, ..Default::default() }).await.unwrap();
    assert!(ctl.map(&pc.device_token, 0, 5).await.unwrap().unwrap().packet_filter.is_empty());
    server.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_super_admin_reaches_other_peoples_remote_ports_but_not_without_a_password() {
    let (server, base, dir) = start("admin", true).await;
    let ctl = HttpControl::new(&base).unwrap();
    // 서버가 처음 켜질 때 만든 최고 관리자. 역할은 SSO 사용자 DB에서 읽힌다.
    let boss_sub = server.identity.super_admin_subs().unwrap().into_iter().next().unwrap();
    let (boss, _) = server.identity.issue_tokens_for_test(&user(&boss_sub), "sumunjang-app").await.unwrap();
    let (bob, _) = server.identity.issue_tokens_for_test(&user("bob"), "sumunjang-app").await.unwrap();
    let mac = ctl.register(&boss, &req(1, "boss-mac", Os::Macos)).await.unwrap();
    let pc = ctl.register(&bob, &req(2, "bob-pc", Os::Windows)).await.unwrap();
    ctl.report_remote_host(&pc.device_token, &RemoteHostReport { enabled: true, port: 2222, host_key: HOST_KEY.into(), sso: true }).await.unwrap();
    let filter = || async { ctl.map(&pc.device_token, 0, 5).await.unwrap().unwrap().packet_filter };
    let mut f = filter().await;
    for _ in 0..80 {
        if !f.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        f = filter().await;
    }
    assert_eq!((f.len(), f[0].src.clone(), f[0].ports.len()), (1, mac.addresses.clone(), 4));
    let ask = GrantRequest { from_device: mac.device_id.clone(), to_device: pc.device_id.clone(), public_key: KEY.into() };
    let r = reqwest::Client::new().post(format!("{base}{}", paths::REMOTE_GRANTS)).bearer_auth(&boss).json(&ask).send().await.unwrap();
    assert_eq!(r.status(), 403, "남의 PC에는 비밀번호 없이 들어가지 못한다");

    server.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}
