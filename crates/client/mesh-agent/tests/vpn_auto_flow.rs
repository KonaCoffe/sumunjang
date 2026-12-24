//! SSL VPN 자동 연결: 켜 둔 프로필만 서비스 시작 때 붙고, 네트워크 오류는 다시 시도하며, 거절된 로그인은 한 번만 한다.
//! 상대는 로컬 가짜 게이트웨이다.

use async_trait::async_trait;
use engine_anyconnect::testgw::{Ev, Gw, GwOpts};
use engine_axgate::fake_server::{FakeAxgate, FakeConfig};
use engine_fortinet::fake::{Fake, Mode, PASS, USER};
use mesh_agent::agent::Agent;
use mesh_agent::config::AgentConfig;
use mesh_agent::control::{ControlApi, ControlError};
use mesh_agent::ipc::{Handler, Request};
use mesh_agent::secrets::MemorySecretStore;
use mesh_proto::control::{EndpointUpdate, NetMap, RegisterRequest, RegisterResponse};
use platform::fake::FakePlatform;
use serde_json::{json, Value};
use std::path::Path;
use std::sync::atomic::Ordering;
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

async fn gateway() -> Arc<Fake> {
    let ck = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    Fake::start(Mode::Normal, ck.cert.der().to_vec(), ck.key_pair.serialize_der()).await
}

fn agent(dir: &Path, platform: Arc<FakePlatform>, secrets: Arc<MemorySecretStore>) -> Arc<Agent> {
    let cfg = AgentConfig { state_dir: dir.to_path_buf(), listen_port: 0, retry_base_ms: 50, retry_max_ms: 200, ..Default::default() };
    Agent::new(cfg, platform, Arc::new(NoControl), secrets)
}

async fn call(a: &Arc<Agent>, v: Value) -> Value {
    let r = a.handle(serde_json::from_value::<Request>(v).unwrap()).await;
    assert!(r.ok, "{r:?}");
    r.data.unwrap_or_default()
}

async fn forti(a: &Arc<Agent>, g: &Fake, name: &str, port: u16, password: &str, auto: bool) {
    let settings = json!({"host": "127.0.0.1", "port": port, "username": USER, "server_cert_sha256": g.pin().to_colon_hex()});
    call(a, json!({"cmd": "forti_import", "name": name, "settings": settings, "password": password})).await;
    call(a, json!({"cmd": "forti_set_auto", "name": name, "enabled": auto})).await;
}

async fn item(a: &Arc<Agent>, list: Value, name: &str) -> Value {
    call(a, list).await["items"].as_array().unwrap().iter().find(|i| i["profile"]["name"] == name).unwrap().clone()
}

/// `f`가 참이 될 때까지 목록을 다시 본다.
async fn until(a: &Arc<Agent>, list: Value, name: &str, what: &str, f: impl Fn(&Value) -> bool) -> Value {
    for _ in 0..400 {
        let i = item(a, list.clone(), name).await;
        if f(&i) {
            return i;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("기다렸지만 오지 않았습니다: {what}: {}", item(a, list, name).await);
}

fn forti_list() -> Value {
    json!({"cmd": "forti_list"})
}

/// 지금 아무도 듣지 않는 포트.
fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn starts_only_enabled_profiles_and_retries_until_the_gateway_is_up() {
    let g = gateway().await;
    let (tmp, secrets) = (tempfile::tempdir().unwrap(), Arc::new(MemorySecretStore::default()));
    let port = free_port();
    let first = agent(tmp.path(), FakePlatform::new(), secrets.clone());
    forti(&first, &g, "office", port, PASS, true).await;
    forti(&first, &g, "manual", g.port, PASS, false).await;
    // 다른 기기에서 맞춘 설정으로 다시 가져와도 자동 연결은 그대로다.
    forti_reimport(&first, &g, "office", port).await;
    first.shutdown().await;

    // 서비스를 다시 시작한 것처럼 새 agent를 만든다.
    let platform = FakePlatform::new();
    let a = agent(tmp.path(), platform.clone(), secrets);
    a.vpn_autostart().await;
    let i = until(&a, forti_list(), "office", "닿지 않는다는 상태", |i| i["status"]["last_error"].is_string()).await;
    assert_eq!((i["connected"].as_bool(), i["status"]["phase"].as_str()), (Some(false), Some("connecting")), "{i}");
    assert_eq!(g.logins.load(Ordering::SeqCst), 0);

    // 게이트웨이가 뜨면(중계로 흉내) 저절로 붙는다.
    let (l, to) = (tokio::net::TcpListener::bind(("127.0.0.1", port)).await.unwrap(), g.port);
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            tokio::spawn(async move {
                if let Ok(mut s) = tokio::net::TcpStream::connect(("127.0.0.1", to)).await {
                    let _ = tokio::io::copy_bidirectional(&mut c, &mut s).await;
                }
            });
        }
    });
    until(&a, forti_list(), "office", "자동 연결", |i| i["connected"] == true).await;
    assert_eq!(platform.state().tuns.len(), 1);
    let m = item(&a, forti_list(), "manual").await;
    assert!(m["connected"] == false && m["status"].is_null(), "켜지 않은 프로필은 그대로다: {m}");
    a.shutdown().await;
}

async fn forti_reimport(a: &Arc<Agent>, g: &Fake, name: &str, port: u16) {
    let settings = json!({"host": "127.0.0.1", "port": port, "username": USER, "server_cert_sha256": g.pin().to_colon_hex()});
    let r = call(a, json!({"cmd": "forti_import", "name": name, "settings": settings})).await;
    assert_eq!(r["profile"]["auto_connect"], true);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_login_is_tried_once_and_the_reason_is_shown() {
    let g = gateway().await;
    let tmp = tempfile::tempdir().unwrap();
    let platform = FakePlatform::new();
    let a = agent(tmp.path(), platform.clone(), Arc::new(MemorySecretStore::default()));
    forti(&a, &g, "bad", g.port, "wrong", true).await;
    a.vpn_autostart().await;
    let i = until(&a, forti_list(), "bad", "거절", |i| i["status"]["phase"] == "failed").await;
    assert!(i["status"]["last_error"].as_str().unwrap().contains("거절"), "{i}");
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(g.logins.load(Ordering::SeqCst), 1, "계정이 잠기지 않게 한 번만 시도한다");
    assert!(platform.state().tuns.is_empty());
    a.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disconnect_and_switching_off_stop_a_pending_attempt() {
    let g = gateway().await;
    let tmp = tempfile::tempdir().unwrap();
    let a = agent(tmp.path(), FakePlatform::new(), Arc::new(MemorySecretStore::default()));
    forti(&a, &g, "one", free_port(), PASS, true).await;
    forti(&a, &g, "two", free_port(), PASS, true).await;
    a.vpn_autostart().await;
    until(&a, forti_list(), "one", "시도 중", |i| i["status"]["phase"] == "connecting").await;
    call(&a, json!({"cmd": "forti_disconnect", "name": "one"})).await;
    call(&a, json!({"cmd": "forti_set_auto", "name": "two", "enabled": false})).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    for n in ["one", "two"] {
        let i = item(&a, forti_list(), n).await;
        assert!(i["status"].is_null(), "{i}");
    }
    assert_eq!(item(&a, forti_list(), "one").await["profile"]["auto_connect"], true, "끊어도 설정은 남는다");
    a.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn axgate_starts_by_itself_too() {
    let fake = FakeAxgate::start(FakeConfig::default()).await;
    let tmp = tempfile::tempdir().unwrap();
    let a = agent(tmp.path(), FakePlatform::new(), Arc::new(MemorySecretStore::default()));
    let profile = json!({
        "host": "127.0.0.1", "port": fake.tunnel_addr.port(), "username": "me",
        "setup_url": format!("https://127.0.0.1:{}/", fake.auth_addr.port()),
        "server_cert_sha256": fake.pin(), "routes": ["10.99.0.0/16"], "heartbeat_secs": 1,
    });
    call(&a, json!({"cmd": "axgate", "op": "import", "name": "hq", "profile": profile, "secrets": {"password": "test-password", "vpn_key": "vk"}})).await;
    call(&a, json!({"cmd": "axgate", "op": "set_auto", "name": "hq", "enabled": true})).await;
    a.vpn_autostart().await;
    until(&a, json!({"cmd": "axgate", "op": "list"}), "hq", "AXGate 연결", |i| i["status"]["phase"] == "connected").await;
    a.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn anyconnect_starts_by_itself_and_never_repeats_a_refused_login() {
    let gw = Gw::start(GwOpts { two_factor: false, split: true, dpd_secs: 30 }).await;
    let tmp = tempfile::tempdir().unwrap();
    let a = agent(tmp.path(), FakePlatform::new(), Arc::new(MemorySecretStore::default()));
    let list = json!({"cmd": "ac_list"});
    let import = |name: &str, password: &str| {
        json!({"cmd": "ac_import", "name": name, "profile": {
            "server": format!("127.0.0.1:{}", gw.addr.port()), "group": "Staff", "username": engine_anyconnect::testgw::USER,
            "password": password, "server_cert_sha256": engine_anyconnect::tls::pin_hex(&gw.pin), "routes": [], "dns_domains": [],
        }})
    };
    call(&a, import("bad", "wrong")).await;
    call(&a, json!({"cmd": "ac_set_auto", "name": "bad", "enabled": true})).await;
    a.vpn_autostart().await;
    until(&a, list.clone(), "bad", "거절", |i| i["status"]["phase"] == "failed").await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    let tried = gw.drain().iter().filter(|e| matches!(e, Ev::PasswordTried { .. })).count();
    assert_eq!(tried, 1, "거절된 로그인을 되풀이하지 않는다");

    call(&a, json!({"cmd": "ac_set_auto", "name": "bad", "enabled": false})).await;
    call(&a, import("good", engine_anyconnect::testgw::PASSWORD)).await;
    call(&a, json!({"cmd": "ac_set_auto", "name": "good", "enabled": true})).await;
    a.vpn_autostart().await;
    until(&a, list.clone(), "good", "AnyConnect 연결", |i| i["connected"] == true).await;
    a.shutdown().await;
}
