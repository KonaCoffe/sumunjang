//! FortiGate 엔진을 IPC로 다룬다: 프로필 가져오기(비밀번호는 비밀 저장소로) → 연결(가짜 게이트웨이) →
//! 어댑터·규칙표·DNS 반영 → 패킷 왕복 → 끊기 → 지우기. 실제 게이트웨이와 실제 계정은 쓰지 않는다.

use async_trait::async_trait;
use engine_fortinet::fake::{Fake, Mode, ASSIGNED, PASS, USER};
use engine_mesh::packet::build as tp;
use engine_mesh::packet::PacketInfo;
use mesh_agent::agent::Agent;
use mesh_agent::config::AgentConfig;
use mesh_agent::control::{ControlApi, ControlError};
use mesh_agent::fortinet::{FortiSettings, Secret};
use mesh_agent::ipc::{Handler, Request};
use mesh_agent::secrets::{MemorySecretStore, SecretStore};
use mesh_proto::control::{EndpointUpdate, NetMap, RegisterRequest, RegisterResponse};
use platform::fake::FakePlatform;
use platform::RouteKind;
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

/// 이 시험은 sumunjang mesh에 붙지 않는다.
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

fn settings(g: &Fake) -> FortiSettings {
    serde_json::from_value(serde_json::json!({
        "host": "127.0.0.1",
        "port": g.port,
        "username": USER,
        "server_cert_sha256": g.pin().to_colon_hex(),
        "options": {"dns_domains": ["lab.example"]},
    }))
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fortigate_profile_connect_route_and_disconnect() {
    let ck = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let g = Fake::start(Mode::Normal, ck.cert.der().to_vec(), ck.key_pair.serialize_der()).await;
    let tmp = tempfile::tempdir().unwrap();
    let cfg = AgentConfig { state_dir: tmp.path().to_path_buf(), listen_port: 0, ..Default::default() };
    let platform = FakePlatform::new();
    let secrets = Arc::new(MemorySecretStore::default());
    let agent = Agent::new(cfg, platform.clone(), Arc::new(NoControl), secrets.clone());
    let h: Arc<dyn Handler> = Arc::new(agent.clone());

    // 가져오기: 비밀번호는 비밀 저장소로만 간다.
    let r = h.handle(Request::FortiImport { name: "office".into(), settings: settings(&g), password: Some(Secret(PASS.into())) }).await;
    assert!(r.ok, "{r:?}");
    assert_eq!(secrets.get("forti.office.password").unwrap().unwrap(), PASS.as_bytes());
    let file = std::fs::read_to_string(tmp.path().join("fortinet/office.json")).unwrap();
    assert!(!file.contains(PASS));
    let r = h.handle(Request::FortiList).await.data.unwrap();
    assert_eq!(r["items"][0]["profile"]["name"], "office");
    assert_eq!(r["items"][0]["connected"], false);
    assert!(!r.to_string().contains(PASS), "목록에 비밀번호가 없다");

    // 비밀번호가 틀린 프로필: 연결이 거절되고 어댑터는 생기지 않는다. 로그인은 한 번만 시도한다.
    assert!(h.handle(Request::FortiImport { name: "bad".into(), settings: settings(&g), password: Some(Secret("wrong".into())) }).await.ok);
    let r = h.handle(Request::FortiConnect { name: "bad".into(), otp: None }).await;
    assert!(!r.ok && r.error.as_deref().unwrap().contains("거절"), "{r:?}");
    assert_eq!(g.logins.load(Ordering::SeqCst), 1);
    assert!(platform.state().tuns.is_empty());

    // 연결: 어댑터 하나, 게이트웨이가 준 주소·split 경로·DNS 도메인이 OS에 반영된다.
    let r = h.handle(Request::FortiConnect { name: "office".into(), otp: None }).await;
    assert!(r.ok, "{r:?}");
    assert_eq!(r.data.as_ref().unwrap()["phase"], "connected");
    let s = platform.state();
    assert_eq!(s.tuns.len(), 1);
    let ifname = s.tuns[0].clone();
    assert_eq!(s.addresses[&ifname], vec![net(&format!("{ASSIGNED}/32"))]);
    let routes: Vec<_> = s.routes.iter().map(|(_, r)| (r.prefix, r.kind)).collect();
    assert!(routes.contains(&(net("10.10.0.0/16"), RouteKind::Tun)), "{routes:?}");
    assert!(routes.contains(&(net("192.168.7.0/24"), RouteKind::Tun)));
    assert!(!routes.iter().any(|(p, _)| p.prefix_len() == 0));
    assert!(s.dns.domains.iter().any(|d| d.domain == "corp.example" && d.nameservers == vec!["10.10.0.53".parse::<IpAddr>().unwrap()]));
    assert!(s.dns.domains.iter().any(|d| d.domain == "lab.example"));

    // 규칙표: 사용자 엔진 forti:office가 그 접두사를 받는다.
    let r = h.handle(Request::Whereis { ip: "10.10.1.1".parse().unwrap() }).await.data.unwrap();
    assert_eq!(r["destination"], serde_json::json!({"kind": "engine", "engine": "forti:office"}));
    assert_eq!(r["rule"]["locked"], false);

    // 실제 분배기를 거쳐 패킷이 오간다.
    let os = platform.tun_handle(&ifname).unwrap();
    os.inject(tp::udp4(&ASSIGNED.to_string(), 5000, "10.10.1.1", 53));
    let got = tokio::task::spawn_blocking(move || os.take(Duration::from_secs(3))).await.unwrap().expect("응답");
    let info = PacketInfo::parse(&got).unwrap();
    assert_eq!((info.src, info.dst_port), ("10.10.1.1".parse::<IpAddr>().unwrap(), Some(5000)));
    let r = h.handle(Request::FortiList).await.data.unwrap();
    let office = r["items"].as_array().unwrap().iter().find(|i| i["profile"]["name"] == "office").unwrap().clone();
    assert_eq!(office["connected"], true);
    assert_eq!(office["status"]["tx_packets"], 1);
    assert_eq!(office["status"]["plan"]["address"], ASSIGNED.to_string());

    // 같은 이름으로 다시 연결하면 지금 상태를 돌려준다(두 번 로그인하지 않는다).
    let logins = g.logins.load(Ordering::SeqCst);
    assert!(h.handle(Request::FortiConnect { name: "office".into(), otp: None }).await.ok);
    assert_eq!(g.logins.load(Ordering::SeqCst), logins);

    // 끊기: 경로·주소·DNS를 지우고 어댑터를 닫는다. 게이트웨이에 Terminate와 로그아웃을 보낸다.
    assert!(h.handle(Request::FortiDisconnect { name: "office".into() }).await.ok);
    let s = platform.state();
    assert!(s.routes.is_empty() && s.dns.domains.is_empty());
    assert!(platform.tun_handle(&ifname).unwrap().is_closed());
    // 가짜 게이트웨이는 Terminate를 따로 처리하므로 잠깐 기다린다.
    for _ in 0..100 {
        if g.terms.load(Ordering::SeqCst) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(g.terms.load(Ordering::SeqCst), 1);
    assert_eq!(g.logouts.load(Ordering::SeqCst), 1);
    assert!(!h.handle(Request::FortiDisconnect { name: "office".into() }).await.ok);

    // 지우기: 프로필과 비밀번호가 사라진다.
    assert!(h.handle(Request::FortiRemove { name: "office".into() }).await.ok);
    assert!(secrets.get("forti.office.password").unwrap().is_none());
    assert!(!h.handle(Request::FortiConnect { name: "office".into(), otp: None }).await.ok);
    agent.shutdown().await;
}
