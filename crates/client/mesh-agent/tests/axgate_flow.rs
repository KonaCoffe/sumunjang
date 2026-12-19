//! AXGate 엔진을 IPC로 다룬다: 가져오기 → 목록(비밀 없음) → 연결 → 경로·DNS·규칙표 → 패킷 왕복 → 끊기 → 지우기.
//! 상대는 로컬 TLS로 도는 가짜 AXGate 서버다(실제 게이트웨이·계정은 쓰지 않는다).

use async_trait::async_trait;
use engine_axgate::fake_server::{Event, FakeAxgate, FakeConfig};
use engine_mesh::packet::build as tp;
use engine_mesh::packet::PacketInfo;
use mesh_agent::agent::Agent;
use mesh_agent::config::AgentConfig;
use mesh_agent::control::{ControlApi, ControlError};
use mesh_agent::ipc::{Handler, Request, Response};
use mesh_agent::secrets::{MemorySecretStore, SecretStore};
use mesh_proto::control::{EndpointUpdate, NetMap, RegisterRequest, RegisterResponse};
use platform::fake::FakePlatform;
use platform::RouteKind;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;

struct NoControl;

#[async_trait]
impl ControlApi for NoControl {
    async fn register(&self, _sso: &str, _req: &RegisterRequest) -> Result<RegisterResponse, ControlError> {
        Err(ControlError::Transport("시험".into()))
    }
    async fn map(&self, _token: &str, _since: u64, _timeout: u32) -> Result<Option<NetMap>, ControlError> {
        Err(ControlError::Transport("시험".into()))
    }
    async fn endpoints(&self, _token: &str, _u: &EndpointUpdate) -> Result<(), ControlError> {
        Ok(())
    }
    async fn logout(&self, _token: &str) -> Result<(), ControlError> {
        Ok(())
    }
}

async fn call(h: &Arc<dyn Handler>, v: serde_json::Value) -> Response {
    let req: Request = serde_json::from_value(v).expect("요청 JSON");
    h.handle(req).await
}

fn net(s: &str) -> ipnet::IpNet {
    s.parse().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn axgate_over_ipc() {
    let fake = FakeAxgate::start(FakeConfig::default()).await;
    let tmp = tempfile::tempdir().unwrap();
    let cfg = AgentConfig { state_dir: tmp.path().to_path_buf(), listen_port: 0, ..Default::default() };
    let platform = FakePlatform::new();
    let secrets = Arc::new(MemorySecretStore::default());
    let agent = Agent::new(cfg, platform.clone(), Arc::new(NoControl), secrets.clone());
    let h: Arc<dyn Handler> = Arc::new(agent.clone());

    let profile = json!({
        "host": "127.0.0.1",
        "port": fake.tunnel_addr.port(),
        "username": "me",
        "setup_url": format!("https://127.0.0.1:{}/", fake.auth_addr.port()),
        "server_cert_sha256": fake.pin(),
        "routes": ["10.99.0.0/16"],
        "heartbeat_secs": 1,
    });
    // 비밀번호 없이는 가져오지 않는다.
    let r = call(&h, json!({"cmd": "axgate", "op": "import", "name": "office", "profile": profile})).await;
    assert!(!r.ok && r.error.unwrap().contains("password"));
    // 0/0 경로는 받지 않는다.
    let mut bad = profile.clone();
    bad["routes"] = json!(["0.0.0.0/0"]);
    let r = call(&h, json!({"cmd": "axgate", "op": "import", "name": "office", "profile": bad, "secrets": {"password": "test-password", "vpn_key": "vk"}})).await;
    assert!(!r.ok && r.error.unwrap().contains("0/0"));
    assert!(secrets.get("axgate.office.password").unwrap().is_none(), "거부된 가져오기는 비밀을 남기지 않는다");

    let r = call(&h, json!({"cmd": "axgate", "op": "import", "name": "office", "profile": profile, "secrets": {"password": "test-password", "vpn_key": "vk"}})).await;
    assert!(r.ok, "{r:?}");
    assert_eq!(secrets.get("axgate.office.password").unwrap().unwrap(), b"test-password", "비밀번호는 비밀 저장소에");
    let file = std::fs::read_to_string(tmp.path().join("axgate/office.json")).unwrap();
    assert!(!file.contains("test-password") && !file.contains("\"vk\""));

    let r = call(&h, json!({"cmd": "axgate", "op": "list"})).await;
    let listed = serde_json::to_string(&r.data).unwrap();
    assert!(listed.contains("\"office\"") && !listed.contains("test-password"), "{listed}");
    assert_eq!(r.data.unwrap()["items"][0]["connected"], false);

    // 연결
    let r = call(&h, json!({"cmd": "axgate", "op": "connect", "name": "office"})).await;
    assert!(r.ok, "{r:?}");
    let mut st = json!(null);
    for _ in 0..200 {
        st = call(&h, json!({"cmd": "axgate", "op": "status", "name": "office"})).await.data.unwrap();
        if st["status"]["phase"] == "connected" && !platform.state().routes.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(st["status"]["phase"], "connected", "{st}");
    assert_eq!(st["status"]["address"], "10.77.0.9/24");

    // OS 상태: 어댑터 주소 /32, 프로필 경로 + DHCP 경로 + 서브넷, 0/0 없음, split DNS.
    let s = platform.state();
    let ifname = s.tuns[0].clone();
    assert_eq!(s.addresses[&ifname], vec![net("10.77.0.9/32")]);
    let routes: Vec<_> = s.routes.iter().map(|(_, r)| (r.prefix, r.kind)).collect();
    for p in ["10.99.0.0/16", "10.88.0.0/16", "10.77.0.0/24"] {
        assert!(routes.contains(&(net(p), RouteKind::Tun)), "{p} 없음: {routes:?}");
    }
    assert!(routes.iter().all(|(p, _)| p.prefix_len() > 1));
    assert_eq!(s.dns.domains.len(), 1);
    assert_eq!(s.dns.domains[0].domain, "corp.example");

    // 규칙표와 whereis
    let w = call(&h, json!({"cmd": "whereis", "ip": "10.88.3.3"})).await.data.unwrap();
    assert_eq!(w["destination"], json!({"kind": "engine", "engine": "axgate:office"}));

    // 패킷 왕복: 어댑터 → 분배기 → AXGate 엔진 → 가짜 서버(반사) → 어댑터
    let os = platform.tun_handle(&ifname).unwrap();
    os.inject(tp::udp4("10.77.0.9", 4000, "10.88.3.3", 80));
    let os2 = os.clone();
    let back = tokio::task::spawn_blocking(move || os2.take(Duration::from_secs(3))).await.unwrap().expect("응답");
    let info = PacketInfo::parse(&back).unwrap();
    assert_eq!((info.src.to_string(), info.dst_port), ("10.88.3.3".to_string(), Some(4000)));

    // 끊기: 탈퇴를 보내고, 마지막 엔진이라 어댑터와 경로·DNS가 사라진다.
    let r = call(&h, json!({"cmd": "axgate", "op": "disconnect", "name": "office"})).await;
    assert!(r.ok, "{r:?}");
    fake.wait_for("탈퇴", Duration::from_secs(3), |ev| ev.contains(&Event::Leave)).await;
    assert!(os.is_closed());
    let s = platform.state();
    assert!(s.routes.is_empty() && s.dns.domains.is_empty(), "{s:?}");
    assert_eq!(call(&h, json!({"cmd": "axgate", "op": "status", "name": "office"})).await.data.unwrap()["connected"], false);

    // 지우기: 비밀과 파일이 사라진다.
    let r = call(&h, json!({"cmd": "axgate", "op": "remove", "name": "office"})).await;
    assert!(r.ok, "{r:?}");
    assert!(secrets.get("axgate.office.password").unwrap().is_none());
    assert!(secrets.get("axgate.office.vpn_key").unwrap().is_none());
    assert!(!call(&h, json!({"cmd": "axgate", "op": "connect", "name": "office"})).await.ok);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_sign_in_shows_in_status_and_reconnect_restarts() {
    let fake = FakeAxgate::start(FakeConfig { refuse: true, ..Default::default() }).await;
    let tmp = tempfile::tempdir().unwrap();
    let cfg = AgentConfig { state_dir: tmp.path().to_path_buf(), ..Default::default() };
    let platform = FakePlatform::new();
    let agent = Agent::new(cfg, platform.clone(), Arc::new(NoControl), Arc::new(MemorySecretStore::default()));
    let h: Arc<dyn Handler> = Arc::new(agent.clone());
    let profile = json!({
        "host": "127.0.0.1", "port": fake.tunnel_addr.port(), "username": "me",
        "setup_url": format!("https://127.0.0.1:{}/", fake.auth_addr.port()), "server_cert_sha256": fake.pin(),
    });
    assert!(call(&h, json!({"cmd": "axgate", "op": "import", "name": "lab", "profile": profile, "secrets": {"password": "wrong", "vpn_key": "vk"}})).await.ok);
    assert!(call(&h, json!({"cmd": "axgate", "op": "connect", "name": "lab"})).await.ok);
    let mut st = json!(null);
    for _ in 0..200 {
        st = call(&h, json!({"cmd": "axgate", "op": "status", "name": "lab"})).await.data.unwrap();
        if st["status"]["phase"] == "failed" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(st["status"]["phase"], "failed");
    assert!(st["status"]["last_error"].as_str().unwrap().contains("거절"));
    // 실패한 엔진에 다시 연결하면 새로 띄운다(로그인을 한 번 더 시도).
    assert!(call(&h, json!({"cmd": "axgate", "op": "connect", "name": "lab"})).await.ok);
    fake.wait_for("두 번째 로그인", Duration::from_secs(5), |ev| ev.iter().filter(|e| matches!(e, Event::SignIn { .. })).count() == 2).await;
    agent.shutdown().await;
    assert!(platform.state().tuns.iter().all(|t| platform.tun_handle(t).unwrap().is_closed()));
}
