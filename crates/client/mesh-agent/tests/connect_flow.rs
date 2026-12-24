//! FakePlatform과 가짜 제어 서버로 로그인 → 연결 → 맵 반영 → 출구 장애 → 끊기 → 재로그인 요구 흐름.

use async_trait::async_trait;
use mesh_agent::agent::{Agent, Phase};
use mesh_agent::config::{AgentConfig, AgentState};
use mesh_agent::control::{ControlApi, ControlError};
use mesh_agent::ipc::{Handler, Request};
use mesh_agent::secrets::{MemorySecretStore, SecretStore, DEVICE_TOKEN, NODE_PRIVATE_KEY};
use mesh_proto::control::{DnsConfig, EndpointUpdate, NetMap, Node, Peer, RegisterRequest, RegisterResponse, RelayNode};
use mesh_proto::keys::NodeKey;
use mesh_proto::policy::{EgressRoute, OnFailure};
use platform::fake::FakePlatform;
use platform::{Route, RouteKind};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;

type MapResult = Result<NetMap, ControlError>;

struct FakeControl {
    maps: tokio::sync::Mutex<mpsc::UnboundedReceiver<MapResult>>,
    registered: Mutex<Vec<RegisterRequest>>,
    map_calls: Mutex<Vec<(String, u64)>>,
    endpoints: Mutex<Vec<EndpointUpdate>>,
}

#[async_trait]
impl ControlApi for FakeControl {
    async fn register(&self, sso: &str, req: &RegisterRequest) -> Result<RegisterResponse, ControlError> {
        if sso != "sso-ok" {
            return Err(ControlError::NeedLogin("bad token".into()));
        }
        self.registered.lock().unwrap().push(req.clone());
        Ok(RegisterResponse {
            device_id: "me".into(),
            name: "my-mac".into(),
            addresses: vec!["100.64.0.1/32".parse().unwrap()],
            device_token: "dev-tok".into(),
            key_expiry: 0,
        })
    }

    async fn map(&self, token: &str, since: u64, _timeout: u32) -> Result<Option<NetMap>, ControlError> {
        self.map_calls.lock().unwrap().push((token.to_string(), since));
        let mut rx = self.maps.lock().await;
        match tokio::time::timeout(Duration::from_millis(200), rx.recv()).await {
            Ok(Some(r)) => r.map(Some),
            _ => Ok(None), // long-poll 시간 초과(204)
        }
    }

    async fn endpoints(&self, _token: &str, u: &EndpointUpdate) -> Result<(), ControlError> {
        self.endpoints.lock().unwrap().push(u.clone());
        Ok(())
    }

    async fn logout(&self, _token: &str) -> Result<(), ControlError> {
        Ok(())
    }
}

fn net(s: &str) -> ipnet::IpNet {
    s.parse().unwrap()
}

fn netmap(version: u64, self_key: NodeKey, gw_online: bool) -> NetMap {
    let node = |id: &str, k: u8, ip: &str| Node {
        device_id: id.into(),
        name: id.into(),
        node_key: NodeKey([k; 32]),
        addresses: vec![net(ip)],
        key_expiry: 0,
        user: None,
        tags: vec![],
    };
    let mut me = node("me", 0, "100.64.0.1/32");
    me.node_key = self_key;
    NetMap {
        version,
        self_node: me,
        peers: vec![
            Peer { node: node("nas", 2, "100.64.0.2/32"), allowed_ips: vec![net("100.64.0.2/32")], endpoints: vec![], home_relay: Some(1), online: true, last_seen: None },
            Peer {
                node: node("gw", 3, "100.64.0.3/32"),
                allowed_ips: vec![net("100.64.0.3/32"), net("203.0.113.0/24")],
                endpoints: vec![],
                home_relay: Some(1),
                online: gw_online,
                last_seen: None,
            },
        ],
        packet_filter: vec![],
        egress_routes: vec![EgressRoute {
            rule_id: "customer".into(),
            priority: 10,
            prefixes: vec![net("203.0.113.0/24"), net("0.0.0.0/0")],
            via: vec!["gw".into()],
            on_failure: OnFailure::Block,
            locked: true,
        }],
        egress_grants: vec![],
        dns: DnsConfig { suffix: "mesh.sumunjang.internal".into(), nameservers: vec!["100.64.0.53".parse().unwrap()], routes: vec![] },
        // 닫힌 포트: 중계는 붙지 못하고 뒤에서 재시도만 한다.
        relays: vec![RelayNode { id: 1, name: "r1".into(), url: "ws://127.0.0.1:9/relay".into(), stun: None }],
        keepalive_secs: 25,
        update: None,
    }
}

async fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..100 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("기다렸지만 되지 않음: {what}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn login_connect_failover_disconnect() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = AgentConfig {
        server_url: "https://mesh.example.com".into(),
        state_dir: tmp.path().to_path_buf(),
        listen_port: 0,
        retry_base_ms: 10,
        retry_max_ms: 50,
        ..Default::default()
    };
    let platform = FakePlatform::new();
    let (map_tx, map_rx) = mpsc::unbounded_channel();
    let control = Arc::new(FakeControl {
        maps: tokio::sync::Mutex::new(map_rx),
        registered: Mutex::new(vec![]),
        map_calls: Mutex::new(vec![]),
        endpoints: Mutex::new(vec![]),
    });
    let secrets = Arc::new(MemorySecretStore::default());
    let agent = Agent::new(cfg, platform.clone(), control.clone(), secrets.clone());

    // 등록 전
    assert_eq!(agent.status().await.phase, Phase::LoggedOut);
    assert!(agent.connect().await.is_err(), "등록 전에는 연결할 수 없다");
    assert!(agent.login("wrong").await.is_err());
    assert_eq!(agent.status().await.phase, Phase::LoggedOut);
    assert!(secrets.get(DEVICE_TOKEN).unwrap().is_none());

    // 첫 MAP은 실패(재시도), 두 번째에 맵이 온다.
    map_tx.send(Err(ControlError::Transport("connection reset".into()))).unwrap();
    let st = agent.login("sso-ok").await.unwrap();
    assert_eq!(st.device_id, "me");
    assert_eq!(secrets.get(DEVICE_TOKEN).unwrap().unwrap(), b"dev-tok");
    let key: [u8; 32] = secrets.get(NODE_PRIVATE_KEY).unwrap().unwrap().try_into().unwrap();
    let my_key = engine_mesh::engine::public_key(&key);
    assert_eq!(control.registered.lock().unwrap()[0].node_key, my_key, "등록 요청에는 공개키만 실린다");
    let state_text = std::fs::read_to_string(tmp.path().join("state.json")).unwrap();
    assert!(!state_text.contains("dev-tok"), "상태 파일에 기기 토큰이 없다");
    assert_eq!(AgentState::load(tmp.path()).unwrap().name, "my-mac");

    map_tx.send(Ok(netmap(1, my_key, true))).unwrap();
    wait_for("연결됨", || futures_like_phase(&agent) == Phase::Connected).await;
    assert!(control.map_calls.lock().unwrap().iter().all(|(t, _)| t == "dev-tok"), "MAP은 기기 토큰을 쓴다");

    // OS 상태: 주소, 피어 경로, 출구 경로(0/0 없음), DNS, 방화벽
    wait_for("경로 설치", || platform.state().routes.len() == 3).await;
    let s = platform.state();
    let ifname = s.tuns[0].clone();
    assert_eq!(s.addresses[&ifname], vec![net("100.64.0.1/32")]);
    let routes: Vec<(ipnet::IpNet, RouteKind)> = s.routes.iter().map(|(_, r)| (r.prefix, r.kind)).collect();
    assert!(routes.contains(&(net("100.64.0.2/32"), RouteKind::Tun)));
    assert!(routes.contains(&(net("100.64.0.3/32"), RouteKind::Tun)));
    assert!(routes.contains(&(net("203.0.113.0/24"), RouteKind::Tun)));
    assert!(!routes.iter().any(|(p, _)| p.prefix_len() == 0), "0/0은 설치하지 않는다");
    assert_eq!(s.dns.domains[0].domain, "mesh.sumunjang.internal");
    assert_eq!(s.firewall.tun_only, vec![net("203.0.113.0/24")]);

    // whereis / routes (IPC 처리기 경유)
    let h: Arc<dyn Handler> = Arc::new(agent.clone());
    let r = h.handle(Request::Whereis { ip: "203.0.113.7".parse().unwrap() }).await;
    assert!(r.ok, "{r:?}");
    let d = &r.data.unwrap()["destination"];
    assert_eq!(d["kind"], "egress");
    assert_eq!(d["rule_id"], "customer");
    assert_eq!(d["action"]["device_id"], "gw");
    let r = h.handle(Request::Whereis { ip: "8.8.8.8".parse().unwrap() }).await;
    assert_eq!(r.data.unwrap()["destination"]["kind"], "direct");
    let r = h.handle(Request::Routes).await;
    assert!(r.ok && r.data.unwrap()["routes"].as_array().unwrap().len() == 3);

    // 엔드포인트(집 중계) 보고
    wait_for("엔드포인트 보고", || control.endpoints.lock().unwrap().iter().any(|u| u.home_relay == Some(1))).await;

    // 출구 노드가 오프라인 → block: 블랙홀 경로 + 방화벽 차단
    map_tx.send(Ok(netmap(2, my_key, false))).unwrap();
    wait_for("block 전환", || platform.state().routes.iter().any(|(_, r)| *r == Route::blackhole(net("203.0.113.0/24")))).await;
    let s = platform.state();
    assert!(!s.routes.iter().any(|(_, r)| *r == Route::tun(net("203.0.113.0/24"))));
    assert_eq!(s.firewall.block, vec![net("203.0.113.0/24")]);
    assert!(control.map_calls.lock().unwrap().iter().any(|(_, since)| *since == 1), "다음 long-poll은 since=1");

    // 끊기: 이 프로그램이 넣은 것을 모두 지우고 어댑터를 닫는다
    agent.disconnect().await;
    let s = platform.state();
    assert!(s.routes.is_empty() && s.dns.domains.is_empty() && s.firewall.is_empty());
    assert!(platform.tun_handle(&ifname).unwrap().is_closed());
    assert_eq!(agent.status().await.phase, Phase::Disconnected);

    // 다시 연결했는데 서버가 기기를 거절 → 재로그인 필요
    agent.connect().await.unwrap();
    map_tx.send(Err(ControlError::NeedLogin("node_key_expired".into()))).unwrap();
    wait_for("재로그인 필요", || futures_like_phase(&agent) == Phase::NeedsLogin).await;
    agent.disconnect().await;
    assert_eq!(agent.status().await.phase, Phase::NeedsLogin);

    // 로그아웃: 비밀과 상태 파일을 지운다
    agent.logout().await.unwrap();
    assert!(secrets.get(DEVICE_TOKEN).unwrap().is_none() && secrets.get(NODE_PRIVATE_KEY).unwrap().is_none());
    assert!(AgentState::load(tmp.path()).is_none());
    assert_eq!(agent.status().await.phase, Phase::LoggedOut);
}

/// 동기 클로저 안에서 상태를 읽기 위한 도우미.
fn futures_like_phase(agent: &Arc<Agent>) -> Phase {
    let a = agent.clone();
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async move { a.status().await.phase })
    })
    .join()
    .unwrap()
}

/// 저장된 기기 토큰을 읽지 못하는 저장소(예: macOS 키체인이 다른 서명의 실행 파일을 막는 경우).
struct LockedSecrets;
impl SecretStore for LockedSecrets {
    fn get(&self, _name: &str) -> Result<Option<Vec<u8>>, mesh_agent::secrets::SecretError> {
        Err(mesh_agent::secrets::SecretError::Store("Keychain: 접근 거부".into()))
    }
    fn set(&self, _name: &str, _value: &[u8]) -> Result<(), mesh_agent::secrets::SecretError> {
        Ok(())
    }
    fn delete(&self, _name: &str) -> Result<(), mesh_agent::secrets::SecretError> {
        Ok(())
    }
}

#[tokio::test]
async fn unreadable_secrets_are_reported() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = AgentConfig { state_dir: tmp.path().to_path_buf(), ..Default::default() };
    let (_tx, map_rx) = mpsc::unbounded_channel();
    let control = Arc::new(FakeControl {
        maps: tokio::sync::Mutex::new(map_rx),
        registered: Mutex::new(vec![]),
        map_calls: Mutex::new(vec![]),
        endpoints: Mutex::new(vec![]),
    });
    let agent = Agent::new(cfg, FakePlatform::new(), control, Arc::new(LockedSecrets));
    let st = agent.status().await;
    assert_eq!(st.phase, Phase::LoggedOut, "읽지 못하면 등록 안 된 것으로 본다");
    let err = st.last_error.expect("이유를 상태에 남긴다");
    assert!(err.contains("다시 로그인"), "{err}");
    assert!(!st.version.is_empty() && st.pid > 0);
}

/// 어댑터를 만들지 못해 연결을 시작하지 못하면 이유가 상태에 남고, 다음에 연결되면 지워진다.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_failure_is_reported_in_status() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = AgentConfig { server_url: "https://mesh.example.com".into(), state_dir: tmp.path().to_path_buf(), listen_port: 0, ..Default::default() };
    let platform = FakePlatform::new();
    let (map_tx, map_rx) = mpsc::unbounded_channel();
    let control = Arc::new(FakeControl {
        maps: tokio::sync::Mutex::new(map_rx),
        registered: Mutex::new(vec![]),
        map_calls: Mutex::new(vec![]),
        endpoints: Mutex::new(vec![]),
    });
    let key = [7u8; 32];
    let secrets = Arc::new(MemorySecretStore::default());
    let agent = Agent::new(cfg, platform.clone(), control, secrets.clone());

    assert!(agent.connect().await.is_err());
    assert_eq!(agent.status().await.last_error, None, "등록 전 오류는 남기지 않는다");

    secrets.set(DEVICE_TOKEN, b"dev-tok").unwrap();
    secrets.set(NODE_PRIVATE_KEY, &key).unwrap();
    platform.tun_unavailable.store(true, std::sync::atomic::Ordering::Relaxed);
    assert!(agent.connect().await.is_err());
    let st = agent.status().await;
    assert!(st.last_error.as_deref().is_some_and(|e| e.contains("어댑터")), "{:?}", st.last_error);
    assert!(st.last_error_at.is_some());

    platform.tun_unavailable.store(false, std::sync::atomic::Ordering::Relaxed);
    agent.connect().await.unwrap();
    map_tx.send(Ok(netmap(1, engine_mesh::engine::public_key(&key), true))).unwrap();
    wait_for("연결됨", || futures_like_phase(&agent) == Phase::Connected).await;
    assert_eq!(agent.status().await.last_error, None);
    agent.disconnect().await;
}

/// 기기 키를 계정에 묶는 서버.
#[derive(Default)]
struct OwnedKeys {
    owners: Mutex<Vec<(NodeKey, String)>>,
    logged_out: Mutex<Vec<String>>,
}

#[async_trait]
impl ControlApi for OwnedKeys {
    async fn register(&self, sso: &str, req: &RegisterRequest) -> Result<RegisterResponse, ControlError> {
        let mut owners = self.owners.lock().unwrap();
        if sso == "blocked" {
            return Err(ControlError::Api { status: 403, code: "forbidden".into(), message: "막힌 사용자".into() });
        }
        match owners.iter().find(|(k, _)| *k == req.node_key) {
            Some((_, o)) if o != sso => return Err(ControlError::Api { status: 409, code: "node_key_in_use".into(), message: "다른 사용자의 키".into() }),
            Some(_) => {}
            None => owners.push((req.node_key, sso.into())),
        }
        Ok(RegisterResponse {
            device_id: format!("dev-{sso}"),
            name: "pc".into(),
            addresses: vec!["100.64.0.1/32".parse().unwrap()],
            device_token: format!("tok-{sso}"),
            key_expiry: 0,
        })
    }
    async fn map(&self, _: &str, _: u64, _: u32) -> Result<Option<NetMap>, ControlError> {
        tokio::time::sleep(Duration::from_millis(200)).await;
        Ok(None)
    }
    async fn endpoints(&self, _: &str, _: &EndpointUpdate) -> Result<(), ControlError> {
        Ok(())
    }
    async fn logout(&self, token: &str) -> Result<(), ControlError> {
        self.logged_out.lock().unwrap().push(token.into());
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_account_registers_with_a_new_key() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = AgentConfig { server_url: "https://mesh.example.com".into(), state_dir: tmp.path().to_path_buf(), listen_port: 0, ..Default::default() };
    let control = Arc::new(OwnedKeys::default());
    let secrets = Arc::new(MemorySecretStore::default());
    let agent = Agent::new(cfg, FakePlatform::new(), control.clone(), secrets.clone());
    let key = || secrets.get(NODE_PRIVATE_KEY).unwrap().unwrap();

    agent.login("admin").await.unwrap();
    let first = key();
    agent.login("admin").await.unwrap();
    assert_eq!(key(), first, "같은 계정이면 키를 그대로 쓴다");
    assert!(control.logged_out.lock().unwrap().is_empty());

    // 등록하지 못하면 예전 등록을 건드리지 않는다.
    assert!(agent.login("blocked").await.is_err());
    assert_eq!((key(), secrets.get(DEVICE_TOKEN).unwrap().unwrap()), (first.clone(), b"tok-admin".to_vec()));

    let st = agent.login("thhan").await.unwrap();
    assert_eq!(st.device_id, "dev-thhan");
    assert_ne!(key(), first);
    assert_eq!(secrets.get(DEVICE_TOKEN).unwrap().unwrap(), b"tok-thhan");
    assert_eq!(*control.logged_out.lock().unwrap(), ["tok-admin"], "예전 계정의 등록을 푼다");
    agent.disconnect().await;
}
