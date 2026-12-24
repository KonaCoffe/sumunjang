//! Tailscale 엔진을 IPC로 다룬다: 프로필 만들기 → 연결(가짜 보조 프로그램) → 로그인 링크 → 연결됨 →
//! 어댑터·규칙표 반영 → 패킷 왕복 → 끊기 → 서비스 재시작 때 자동 연결 → 지우기. 실제 tailnet은 쓰지 않는다.

use async_trait::async_trait;
use engine_mesh::packet::build as tp;
use engine_mesh::packet::PacketInfo;
use engine_tailscale::fake::FakeHelper;
use mesh_agent::agent::tailscale::TsOp;
use mesh_agent::agent::Agent;
use mesh_agent::config::AgentConfig;
use mesh_agent::control::{ControlApi, ControlError};
use mesh_agent::fortinet::Secret;
use mesh_agent::ipc::{Handler, Request};
use mesh_agent::secrets::MemorySecretStore;
use mesh_proto::control::{EndpointUpdate, NetMap, RegisterRequest, RegisterResponse};
use platform::fake::FakePlatform;
use platform::RouteKind;
use serde_json::json;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

struct NoControl;

#[async_trait]
impl ControlApi for NoControl {
    async fn register(&self, _sso: &str, _req: &RegisterRequest) -> Result<RegisterResponse, ControlError> {
        Err(ControlError::Config("시험에서 쓰지 않음".into()))
    }
    async fn map(&self, _token: &str, _since: u64, _timeout: u32) -> Result<Option<NetMap>, ControlError> {
        Ok(None)
    }
    async fn endpoints(&self, _token: &str, _u: &EndpointUpdate) -> Result<(), ControlError> {
        Ok(())
    }
    async fn logout(&self, _token: &str) -> Result<(), ControlError> {
        Ok(())
    }
}

fn net(s: &str) -> ipnet::IpNet {
    s.parse().unwrap()
}

fn ts(op: TsOp) -> Request {
    Request::Tailscale { op }
}

async fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..250 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("기다렸지만 오지 않았습니다: {what}");
}

fn new_agent(dir: &std::path::Path, platform: Arc<FakePlatform>, fake: &FakeHelper) -> Arc<Agent> {
    let cfg = AgentConfig { state_dir: dir.to_path_buf(), listen_port: 0, ..Default::default() };
    let agent = Agent::new(cfg, platform, Arc::new(NoControl), Arc::new(MemorySecretStore::default()));
    agent.set_tailscale_spawner(fake.spawner());
    agent
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tailscale_login_connect_route_restart_and_remove() {
    let tmp = tempfile::tempdir().unwrap();
    let platform = FakePlatform::new();
    let fake = FakeHelper::new();
    let agent = new_agent(tmp.path(), platform.clone(), &fake);
    let h: Arc<dyn Handler> = Arc::new(agent.clone());

    // 만들기: 이름만 주면 기본값(이 기기 이름, Tailscale, 서브넷 경로 받기).
    let r = h.handle(ts(TsOp::Add { name: "home".into(), hostname: Some("ts-mac".into()), control_url: None, accept_routes: None })).await;
    assert!(r.ok, "{r:?}");
    let r = h.handle(ts(TsOp::List)).await.data.unwrap();
    assert_eq!(r["items"][0]["profile"]["hostname"], "ts-mac");
    assert_eq!(r["items"][0]["connected"], false);

    // 연결: 보조 프로그램을 띄운다. 로그인 전에는 대역이 없다.
    let r = h.handle(ts(TsOp::Connect { name: "home".into(), auth_key: None })).await;
    assert!(r.ok, "{r:?}");
    assert_eq!(fake.spawns(), 1);
    fake.status(json!({"phase": "needs_login", "auth_url": "https://login.tailscale.com/a/xyz"}));
    let h2 = h.clone();
    let list = || {
        let h = h2.clone();
        async move { h.handle(ts(TsOp::List)).await.data.unwrap() }
    };
    for _ in 0..100 {
        if list().await["items"][0]["status"]["phase"] == "needs_login" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let r = list().await;
    assert_eq!(r["items"][0]["status"]["auth_url"], "https://login.tailscale.com/a/xyz", "앱이 보일 로그인 링크");
    assert!(platform.state().routes.is_empty());

    // 로그인하면(보조 프로그램이 running을 알림) 주소·대역이 OS와 규칙표에 들어간다.
    fake.status(json!({
        "phase": "running", "addresses": ["100.114.45.115/32"],
        "routes": ["100.90.1.2/32", "172.16.141.0/24", "192.168.100.0/24"],
    }));
    wait_until("경로 반영", || platform.state().routes.iter().any(|(_, r)| r.prefix == net("172.16.141.0/24"))).await;
    let s = platform.state();
    let ifname = s.tuns[0].clone();
    assert_eq!(s.addresses[&ifname], vec![net("100.114.45.115/32")]);
    let routes: Vec<_> = s.routes.iter().map(|(_, r)| (r.prefix, r.kind)).collect();
    assert!(routes.contains(&(net("192.168.100.0/24"), RouteKind::Tun)), "{routes:?}");
    assert!(routes.contains(&(net("100.90.1.2/32"), RouteKind::Tun)), "{routes:?}");
    let r = h.handle(Request::Whereis { ip: "192.168.100.20".parse().unwrap() }).await.data.unwrap();
    assert_eq!(r["destination"], json!({"kind": "engine", "engine": "ts:home"}));
    assert_eq!(r["rule"]["locked"], false);

    // 실제 분배기를 거쳐 패킷이 오간다.
    let os = platform.tun_handle(&ifname).unwrap();
    os.inject(tp::udp4("100.114.45.115", 5000, "192.168.100.20", 3389));
    let f2 = fake.clone();
    let sent = tokio::task::spawn_blocking(move || f2.take(Duration::from_secs(3))).await.unwrap().expect("보조 프로그램이 받아야 한다");
    assert_eq!(PacketInfo::parse(&sent).unwrap().dst, "192.168.100.20".parse::<IpAddr>().unwrap());
    fake.packet(&tp::udp4("192.168.100.20", 3389, "100.114.45.115", 5000));
    let os2 = os.clone();
    let got = tokio::task::spawn_blocking(move || os2.take(Duration::from_secs(3))).await.unwrap().expect("응답");
    assert_eq!(PacketInfo::parse(&got).unwrap().dst_port, Some(5000));

    // 다시 연결을 눌러도 보조 프로그램을 또 띄우지 않는다.
    assert!(h.handle(ts(TsOp::Connect { name: "home".into(), auth_key: None })).await.ok);
    assert_eq!(fake.spawns(), 1);

    // 서비스가 끝났다 다시 시작하면(연결해 둔 상태) 자동으로 다시 연결한다.
    agent.shutdown().await;
    assert!(platform.tun_handle(&ifname).unwrap().is_closed());
    let platform2 = FakePlatform::new();
    let agent2 = new_agent(tmp.path(), platform2.clone(), &fake);
    agent2.tailscale_autostart().await;
    assert_eq!(fake.spawns(), 2);
    let h: Arc<dyn Handler> = Arc::new(agent2.clone());

    // 사용자가 끊으면 다음 시작 때 다시 연결하지 않는다.
    assert!(h.handle(ts(TsOp::Disconnect { name: "home".into() })).await.ok);
    assert!(fake.stdin_closed());
    assert!(platform2.state().routes.is_empty());
    let agent3 = new_agent(tmp.path(), FakePlatform::new(), &fake);
    agent3.tailscale_autostart().await;
    assert_eq!(fake.spawns(), 2);

    // 지우기: 프로필과 노드 상태 폴더가 사라진다.
    assert!(tmp.path().join("tailscale/home.node").exists());
    assert!(h.handle(ts(TsOp::Remove { name: "home".into() })).await.ok);
    assert!(!tmp.path().join("tailscale/home.node").exists());
    assert!(!h.handle(ts(TsOp::Connect { name: "home".into(), auth_key: None })).await.ok);
    agent2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_helper_is_reported_and_leaves_no_adapter() {
    let tmp = tempfile::tempdir().unwrap();
    let platform = FakePlatform::new();
    let fake = FakeHelper::new();
    fake.fail_spawn(true);
    let agent = new_agent(tmp.path(), platform.clone(), &fake);
    let h: Arc<dyn Handler> = Arc::new(agent.clone());
    assert!(h.handle(ts(TsOp::Add { name: "home".into(), hostname: None, control_url: None, accept_routes: None })).await.ok);
    let r = h.handle(ts(TsOp::Connect { name: "home".into(), auth_key: None })).await;
    assert!(!r.ok, "{r:?}");
    let s = platform.state();
    assert!(s.routes.is_empty());
    assert!(s.tuns.iter().all(|t| platform.tun_handle(t).unwrap().is_closed()));
}

fn ur(v: serde_json::Value) -> Request {
    let mut v = v;
    v["cmd"] = json!("user_routes");
    serde_json::from_value(v).unwrap()
}

/// 사용자 라우팅 규칙: 엔진이 붙어 있을 때만 쓰이고, 엔진 규칙보다 앞서며(직접 보내기로 대역 일부를 뺄 수 있다),
/// 바꾸기·지우기가 바로 OS에 반영되고, 서비스를 다시 시작해도 남는다.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn user_routes_add_edit_remove_and_apply() {
    let tmp = tempfile::tempdir().unwrap();
    let platform = FakePlatform::new();
    let fake = FakeHelper::new();
    let agent = new_agent(tmp.path(), platform.clone(), &fake);
    let h: Arc<dyn Handler> = Arc::new(agent.clone());
    let has_route = |p: &FakePlatform, n: &str| p.state().routes.iter().any(|(_, r)| r.prefix == net(n));

    // 엔진이 없을 때 넣은 규칙은 저장되지만 쓰이지 않는다.
    let r = h.handle(ur(json!({"op": "put", "prefix": "10.50.1.9/16", "via": "ts:home"}))).await;
    assert!(r.ok, "{r:?}");
    assert_eq!(r.data.unwrap()["items"], json!([{"prefix": "10.50.0.0/16", "via": "ts:home", "enabled": true, "active": false}]));
    // 잘못된 규칙은 거부한다.
    for bad in [json!({"op": "put", "prefix": "0.0.0.0/0", "via": "ts:home"}), json!({"op": "put", "prefix": "10.0.0.0/8", "via": "mesh"})] {
        assert!(!h.handle(ur(bad)).await.ok);
    }

    // 연결하면 규칙이 쓰인다. 직접 보내기 규칙은 엔진 대역의 일부를 뺀다.
    assert!(h.handle(ts(TsOp::Add { name: "home".into(), hostname: None, control_url: None, accept_routes: None })).await.ok);
    assert!(h.handle(ts(TsOp::Connect { name: "home".into(), auth_key: None })).await.ok);
    fake.status(json!({"phase": "running", "addresses": ["100.114.45.115/32"], "routes": ["192.168.100.0/24"]}));
    wait_until("엔진 대역", || has_route(&platform, "192.168.100.0/25")
        || has_route(&platform, "192.168.100.0/24")).await;
    assert!(h.handle(ur(json!({"op": "put", "prefix": "192.168.100.128/25", "via": "direct"}))).await.ok);
    wait_until("사용자 규칙 반영", || has_route(&platform, "10.50.0.0/16")).await;
    assert!(has_route(&platform, "192.168.100.0/25") && !has_route(&platform, "192.168.100.0/24"));
    let w = h.handle(Request::Whereis { ip: "10.50.3.3".parse().unwrap() }).await.data.unwrap();
    assert_eq!(w["destination"], json!({"kind": "engine", "engine": "ts:home"}));
    assert_eq!(w["rule"]["custom"], true);
    let w = h.handle(Request::Whereis { ip: "192.168.100.200".parse().unwrap() }).await.data.unwrap();
    assert_eq!((w["rule"]["direct"].clone(), w["rule"]["custom"].clone()), (json!(true), json!(true)));

    // 엔진이 스스로 낸 대역도 끌 수 있다: 끄면 경로가 빠지고 규칙표 줄은 `enabled: false`로 남으며, 켜면 돌아온다.
    let routes_of = |h: Arc<dyn Handler>| async move { h.handle(Request::Routes).await.data.unwrap()["rules"].clone() };
    let has_row = |rules: &serde_json::Value, p: &str, on: bool| rules.as_array().unwrap().iter().any(|r| r["prefix"] == p && r["enabled"] == on && r["custom"] == false);
    assert!(h.handle(ur(json!({"op": "claim", "prefix": "192.168.100.0/24", "enabled": false}))).await.ok);
    wait_until("끈 대역 빠짐", || !has_route(&platform, "192.168.100.0/25")).await;
    assert!(has_row(&routes_of(h.clone()).await, "192.168.100.0/24", false));
    assert!(h.handle(ur(json!({"op": "claim", "prefix": "192.168.100.0/24", "enabled": true}))).await.ok);
    wait_until("켠 대역 돌아옴", || has_route(&platform, "192.168.100.0/25") || has_route(&platform, "192.168.100.0/24")).await;
    assert!(has_row(&routes_of(h.clone()).await, "192.168.100.0/25", true) || has_row(&routes_of(h.clone()).await, "192.168.100.0/24", true));

    // 바꾸기(접두사를 바꾼다)와 지우기.
    let r = h.handle(ur(json!({"op": "put", "prefix": "10.60.0.0/16", "via": "ts:home", "old_prefix": "10.50.0.0/16"}))).await;
    assert!(r.ok, "{r:?}");
    assert!(has_route(&platform, "10.60.0.0/16") && !has_route(&platform, "10.50.0.0/16"));
    assert!(h.handle(ur(json!({"op": "remove", "prefix": "192.168.100.128/25"}))).await.ok);
    assert!(has_route(&platform, "192.168.100.0/24"));
    assert!(!h.handle(ur(json!({"op": "remove", "prefix": "172.31.0.0/16"}))).await.ok);

    // 서비스를 다시 시작해도 남는다. 목록 바꾸기(앱이 서버와 맞춘 결과)도 된다.
    agent.shutdown().await;
    let agent2 = new_agent(tmp.path(), FakePlatform::new(), &fake);
    let h: Arc<dyn Handler> = Arc::new(agent2.clone());
    let r = h.handle(ur(json!({"op": "list"}))).await.data.unwrap();
    assert_eq!(r["items"], json!([{"prefix": "10.60.0.0/16", "via": "ts:home", "enabled": true, "active": false}]));
    let r = h.handle(ur(json!({"op": "replace", "items": [{"prefix": "10.1.0.0/16", "via": "direct"}]}))).await.data.unwrap();
    assert_eq!(r["items"], json!([{"prefix": "10.1.0.0/16", "via": "direct", "enabled": true, "active": true}]));

    // 끄면 규칙표에서 빠지고, 다시 켜면 돌아온다. 접두사를 바꿔도 켜짐 상태를 이어 받는다.
    let r = h.handle(ur(json!({"op": "put", "prefix": "10.1.0.0/16", "via": "direct", "enabled": false}))).await.data.unwrap();
    assert_eq!(r["items"], json!([{"prefix": "10.1.0.0/16", "via": "direct", "enabled": false, "active": false}]));
    let r = h.handle(ur(json!({"op": "put", "prefix": "10.2.0.0/16", "via": "direct", "old_prefix": "10.1.0.0/16"}))).await.data.unwrap();
    assert_eq!(r["items"], json!([{"prefix": "10.2.0.0/16", "via": "direct", "enabled": false, "active": false}]));
    let r = h.handle(ur(json!({"op": "put", "prefix": "10.2.0.0/16", "via": "direct", "enabled": true}))).await.data.unwrap();
    assert_eq!(r["items"], json!([{"prefix": "10.2.0.0/16", "via": "direct", "enabled": true, "active": true}]));
}

/// Headscale: 제어 서버를 정한 프로필을 사전 인증 키로 등록한다. 키는 보조 프로그램에 한 번만 가고 디스크에 남지 않는다.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn headscale_registers_with_a_one_time_key() {
    const KEY: &str = "hskey-auth-test-0123456789";
    let tmp = tempfile::tempdir().unwrap();
    let fake = FakeHelper::new();
    let agent = new_agent(tmp.path(), FakePlatform::new(), &fake);
    let h: Arc<dyn Handler> = Arc::new(agent.clone());
    let add = TsOp::Add { name: "hs".into(), hostname: Some("pc".into()), control_url: Some("https://hs.example.com".into()), accept_routes: None };
    assert!(h.handle(ts(add)).await.ok);
    let connect = |key: Option<&str>| ts(TsOp::Connect { name: "hs".into(), auth_key: key.map(|k| Secret(k.into())) });
    assert!(!h.handle(connect(Some("two words"))).await.ok);

    // 키 없이 연결하면 로그인을 기다린다.
    assert!(h.handle(connect(None)).await.ok);
    assert!(!fake.expected_key());
    fake.status(json!({"phase": "needs_login"}));
    let mut waiting = false;
    for _ in 0..200 {
        let l = h.handle(ts(TsOp::List)).await.data.unwrap();
        waiting = l["items"][0]["status"]["phase"] == "needs_login";
        if waiting {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(waiting);

    // 그 상태에서 키를 넣으면 다시 띄워 등록한다.
    assert!(h.handle(connect(Some(KEY))).await.ok);
    wait_until("인증 키", || !fake.auth_keys().is_empty()).await;
    assert!(fake.expected_key() && fake.spawns() == 2);
    assert_eq!(fake.auth_keys(), vec![KEY]);

    // 보조 프로그램이 죽어 다시 뜰 때는 키를 기다리지 않는다.
    fake.crash();
    wait_until("다시 띄움", || fake.spawns() == 3).await;
    assert!(!fake.expected_key());
    assert_eq!(fake.auth_keys().len(), 1);
    let file = std::fs::read_to_string(tmp.path().join("tailscale/hs.json")).unwrap();
    assert!(!file.contains(KEY) && file.contains("https://hs.example.com"));
    agent.shutdown().await;
}
