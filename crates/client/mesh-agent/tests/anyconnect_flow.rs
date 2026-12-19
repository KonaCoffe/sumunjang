//! AnyConnect 엔진을 에이전트 IPC로: 가져오기 → 연결(2단계 토큰) → 어댑터·규칙표·OS 반영 → 패킷 → 끊기 → 지우기.
//! 상대는 `engine-anyconnect`의 가짜 게이트웨이(로컬 TLS)다. 실제 게이트웨이와 계정은 쓰지 않는다.

use async_trait::async_trait;
use engine_anyconnect::cstp;
use engine_anyconnect::testgw::{Ev, Gw, GwOpts, PASSWORD, TOKEN, USER};
use engine_anyconnect::tls::pin_hex;
use engine_anyconnect::AcImport;
use mesh_agent::agent::anyconnect::AcRequest;
use mesh_agent::agent::Agent;
use mesh_agent::config::AgentConfig;
use mesh_agent::control::{ControlApi, ControlError};
use mesh_agent::ipc::{Handler, Request, Response};
use mesh_agent::secrets::{MemorySecretStore, SecretStore};
use mesh_proto::control::{EndpointUpdate, NetMap, RegisterRequest, RegisterResponse};
use platform::fake::FakePlatform;
use platform::RouteKind;
use std::net::IpAddr;
use std::sync::Arc;

/// 이 시험은 sumunjang mesh를 쓰지 않는다.
struct NoControl;

#[async_trait]
impl ControlApi for NoControl {
    async fn register(&self, _sso: &str, _req: &RegisterRequest) -> Result<RegisterResponse, ControlError> {
        Err(ControlError::NeedLogin("시험".into()))
    }
    async fn map(&self, _token: &str, _since: u64, _timeout: u32) -> Result<Option<NetMap>, ControlError> {
        Err(ControlError::NeedLogin("시험".into()))
    }
    async fn endpoints(&self, _token: &str, _u: &EndpointUpdate) -> Result<(), ControlError> {
        Ok(())
    }
    async fn logout(&self, _token: &str) -> Result<(), ControlError> {
        Ok(())
    }
}

fn ac(r: AcRequest) -> Request {
    Request::AnyConnect(r)
}

fn blocking<T>(f: impl FnOnce() -> T) -> T {
    tokio::task::block_in_place(f)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn import_connect_route_disconnect_remove() {
    let gw = Gw::start(GwOpts { two_factor: true, split: true, dpd_secs: 30 }).await;
    let tmp = tempfile::tempdir().unwrap();
    let cfg = AgentConfig { state_dir: tmp.path().to_path_buf(), ..Default::default() };
    let platform = FakePlatform::new();
    let secrets = Arc::new(MemorySecretStore::default());
    let agent = Agent::new(cfg, platform.clone(), Arc::new(NoControl), secrets.clone());
    let h: Arc<dyn Handler> = Arc::new(agent.clone());
    let ok = |r: Response| -> serde_json::Value {
        assert!(r.ok, "{r:?}");
        r.data.unwrap()
    };

    // 가져오기: 비밀번호는 비밀 저장소에만, 디스크와 목록에는 없다.
    let profile = AcImport {
        server: format!("127.0.0.1:{}", gw.addr.port()),
        group: Some("Staff".into()),
        username: USER.into(),
        password: Some(PASSWORD.into()),
        server_cert_sha256: Some(pin_hex(&gw.pin)),
        routes: vec![],
        dns_domains: vec![],
    };
    let d = ok(h.handle(ac(AcRequest::AcImport { name: "office".into(), profile: profile.clone() })).await);
    assert_eq!(d["profile"]["has_password"], true);
    assert_eq!(secrets.get("ac.office.password").unwrap().unwrap(), PASSWORD.as_bytes());
    let on_disk = std::fs::read_to_string(tmp.path().join("anyconnect/office.json")).unwrap();
    assert!(!on_disk.contains(PASSWORD));
    let d = ok(h.handle(ac(AcRequest::AcList)).await);
    assert_eq!(d["items"][0]["connected"], false);
    assert!(!d.to_string().contains(PASSWORD));

    // 토큰 없이 연결하면 2단계에서 멈추고, OS는 건드리지 않는다.
    let r = h.handle(ac(AcRequest::AcConnect { name: "office".into(), otp: None })).await;
    assert!(!r.ok && r.error.as_deref().unwrap().contains("2단계 토큰"), "{r:?}");
    assert!(platform.state().tuns.is_empty(), "실패한 연결은 어댑터를 만들지 않는다");

    // 토큰과 함께 연결.
    let d = ok(h.handle(ac(AcRequest::AcConnect { name: "office".into(), otp: Some(TOKEN.into()) })).await);
    assert_eq!(d["state"], "connected");
    let s = platform.state();
    assert_eq!(s.tuns.len(), 1);
    let ifname = s.tuns[0].clone();
    assert_eq!(s.addresses[&ifname], vec!["10.20.0.9/32".parse().unwrap()]);
    let routes: Vec<(ipnet::IpNet, RouteKind)> = s.routes.iter().map(|(_, r)| (r.prefix, r.kind)).collect();
    let covers = |ip: &str| routes.iter().any(|(p, k)| *k == RouteKind::Tun && p.contains(&ip.parse::<IpAddr>().unwrap()));
    assert!(covers("10.20.1.5") && covers("127.0.0.2"));
    assert!(!covers("10.20.9.1"), "Split-Exclude는 경로가 없다");
    assert!(!covers("127.0.0.1"), "게이트웨이 주소로 가는 TLS는 터널로 보내지 않는다");
    assert!(!routes.iter().any(|(p, _)| p.prefix_len() <= 1), "0/0은 설치하지 않는다");
    assert_eq!(s.dns.domains.len(), 1);
    assert_eq!(s.dns.domains[0].domain, "corp.example");
    assert_eq!(s.dns.domains[0].nameservers, vec!["10.20.0.53".parse::<IpAddr>().unwrap()]);

    // 규칙표에서 이 엔진이 그 대역을 받는다.
    let d = ok(h.handle(Request::Whereis { ip: "10.20.1.5".parse().unwrap() }).await);
    assert_eq!(d["destination"], serde_json::json!({"kind": "engine", "engine": "ac:office"}));
    assert_eq!(d["rule"]["locked"], false);
    // 이미 연결돼 있으면 다시 로그인하지 않고 상태만 준다.
    let d = ok(h.handle(ac(AcRequest::AcConnect { name: "office".into(), otp: None })).await);
    assert_eq!(d["state"], "connected");
    assert_eq!(gw.logins.load(std::sync::atomic::Ordering::SeqCst), 1);

    // 어댑터로 온 패킷이 게이트웨이로 간다.
    let os = platform.tun_handle(&ifname).unwrap();
    os.inject(engine_mesh::packet::build::udp4("10.20.0.9", 5000, "10.20.1.5", 53));
    blocking(|| gw.wait_for("DATA", |e| matches!(e, Ev::Frame(cstp::DATA, _))));
    let d = ok(h.handle(ac(AcRequest::AcList)).await);
    assert_eq!(d["items"][0]["connected"], true);
    assert_eq!(d["items"][0]["status"]["counters"]["tx_packets"], 1);

    // 끊기: 게이트웨이에 알리고, 마지막 엔진이라 OS 설정을 지우고 어댑터를 닫는다.
    ok(h.handle(ac(AcRequest::AcDisconnect { name: "office".into() })).await);
    blocking(|| gw.wait_for("DISCONNECT", |e| matches!(e, Ev::Frame(cstp::DISCONNECT, _))));
    let s = platform.state();
    assert!(s.routes.is_empty() && s.dns.domains.is_empty());
    assert!(os.is_closed());
    assert!(!h.handle(ac(AcRequest::AcDisconnect { name: "office".into() })).await.ok);

    // 지우기: 프로필과 비밀번호가 사라진다.
    ok(h.handle(ac(AcRequest::AcRemove { name: "office".into() })).await);
    assert!(secrets.get("ac.office.password").unwrap().is_none());
    assert!(!tmp.path().join("anyconnect/office.json").exists());
    assert!(!h.handle(ac(AcRequest::AcConnect { name: "office".into(), otp: None })).await.ok);
    agent.shutdown().await;
}
