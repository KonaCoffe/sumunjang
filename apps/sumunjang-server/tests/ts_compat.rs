//! phase 8 통합 시험: Tailscale 호환 서브 앱(`mesh-ts-compat`).
//!
//! Go 없이 Rust로 Tailscale 클라이언트를 흉내 낸다(`mesh_ts_compat::testing::TsClient`):
//! `/key` → `/ts2021` Noise → HTTP/2 `/machine/register`(대화형 로그인 URL → OIDC 콜백 → Followup) → `/machine/map` 스트림.
//!
//! 확인하는 것
//! - 정책 규칙이 없으면 Tailscale 기기는 피어가 없고 패킷 필터가 "모두 거부"(`{"*": null}`)다.
//! - 규칙을 더하면 열려 있던 맵 스트림으로 바로 피어(sumunjang 기기)와 필터가 온다. 허용되지 않은 사용자의 기기는 안 보인다.
//! - Tailscale 기기와 sumunjang 기기가 같은 주소 공간(100.64.0.0/10)에서 서로를 피어로 본다.
//! - Tailscale 기기끼리는 디스코 키·기기 키가 피어 정보에 실린다.
//! - 노드 키는 공개값이므로 다른 기기 키(Noise)로는 맵을 받을 수 없다.
//! - DERP(`/derp`)는 등록된 노드만 받는다. 로그아웃하면 피어에서 빠지고 맵·DERP가 막힌다.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use mesh_agent::control::{ControlApi, HttpControl};
use mesh_common::UserInfo;
use sumunjang_server::{config::ServerConfig, Server};
use mesh_directory::{Actor, Change, Kind};
use mesh_identity::Identity;
use mesh_proto::control::{Os, RegisterRequest};
use mesh_proto::keys::NodeKey;
use mesh_proto::PROTOCOL_VERSION;
use mesh_ts_compat::tailcfg::{MapResponse, RegisterResponse};
use mesh_ts_compat::testing::{open_login, MapStream, TsClient};
use mesh_ts_compat::{BoxFuture, OidcClient, TsCompatConfig};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const CAPVER: u32 = 139;

fn user(sub: &str, groups: &[&str]) -> UserInfo {
    let mut attributes = std::collections::BTreeMap::new();
    attributes.insert("groups".to_string(), serde_json::json!(groups));
    UserInfo {
        sub: sub.into(),
        username: sub.into(),
        name: format!("{sub} 님"),
        email: String::new(),
        department: String::new(),
        roles: vec![],
        attributes,
    }
}

/// 가짜 IdP: 인가 코드 = 사용자 sub. 토큰은 진짜 `mesh-identity`가 발급한다(제어 서버가 그대로 검증).
/// PKCE: 인가 URL의 challenge와 교환 때의 verifier가 맞아야 한다.
struct FakeOidc {
    identity: Arc<Identity>,
    users: HashMap<String, UserInfo>,
    challenges: Mutex<HashMap<String, String>>,
}

impl OidcClient for FakeOidc {
    fn authorize_url(&self, redirect_uri: &str, state: &str, challenge: &str) -> String {
        assert!(redirect_uri.ends_with("/ts/oidc/callback"));
        self.challenges.lock().unwrap().insert(state.to_string(), challenge.to_string());
        format!("http://idp.invalid/authorize?state={state}&code_challenge={challenge}")
    }

    fn exchange<'a>(&'a self, code: &'a str, verifier: &'a str, _redirect: &'a str) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(async move {
            let want = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
            if !self.challenges.lock().unwrap().values().any(|c| *c == want) {
                return Err("PKCE 불일치".into());
            }
            let u = self.users.get(code).ok_or("모르는 코드")?;
            let (access, _) = self.identity.issue_tokens_for_test(u, "sumunjang-ts-compat").await.map_err(|e| e.to_string())?;
            Ok(access)
        })
    }
}

struct Env {
    server: Arc<Server>,
    base: String,
    addr: SocketAddr,
    dir: std::path::PathBuf,
}

async fn start(name: &str) -> Env {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = std::env::temp_dir().join(format!("kms-ts-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let base = format!("http://127.0.0.1:{}", addr.port());
    let server = Arc::new(
        Server::build(ServerConfig {
            listen: addr,
            public_url: Some(base.clone()),
            data_dir: dir.clone(),
            ts_compat: TsCompatConfig { enabled: true, login_wait_secs: 10, ..Default::default() },
            ..Default::default()
        })
        .await
        .unwrap(),
    );
    let users = [user("alice", &["it"]), user("bob", &["sales"])].into_iter().map(|u| (u.sub.clone(), u)).collect();
    server.ts_compat.as_ref().unwrap().set_oidc_for_test(Arc::new(FakeOidc {
        identity: server.identity.clone(),
        users,
        challenges: Mutex::new(HashMap::new()),
    }));
    // 공개 리스너용 Router: 새 경로(/key, /ts2021, /ts/, /derp)가 공개 경로 목록에 있는지도 함께 본다.
    let app = server.public_router();
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
    });
    Env { server, base, addr, dir }
}

fn seed(b: u8) -> [u8; 32] {
    let mut k = [b; 32];
    k[31] = 0x40;
    k
}

/// 대화형 로그인 전체: register → AuthURL → (브라우저) 로그인 링크 → OIDC 콜백 → Followup 응답.
async fn login(env: &Env, ts: &TsClient, code: &str) -> RegisterResponse {
    let mut c = ts.clone();
    let r = c.register("").await.unwrap();
    assert!(!r.machine_authorized);
    assert!(r.auth_url.starts_with(&format!("{}/ts/login/", env.base)), "{r:?}");
    let idp = open_login(&r.auth_url).await.unwrap();
    let state = idp.query_pairs().find(|(k, _)| k == "state").unwrap().1.to_string();
    let url = r.auth_url.clone();
    let wait = tokio::spawn(async move { c.register(&url).await.unwrap() });
    let res = reqwest::get(format!("{}/ts/oidc/callback?code={code}&state={state}", env.base)).await.unwrap();
    assert_eq!(res.status(), 200, "{}", res.text().await.unwrap());
    // 같은 state는 다시 쓸 수 없다.
    let again = reqwest::get(format!("{}/ts/oidc/callback?code={code}&state={state}", env.base)).await.unwrap();
    assert_eq!(again.status(), 400);
    tokio::time::timeout(Duration::from_secs(10), wait).await.unwrap().unwrap()
}

async fn next(s: &mut MapStream) -> MapResponse {
    loop {
        let m = tokio::time::timeout(Duration::from_secs(10), s.next()).await.expect("맵 메시지 시간 초과").unwrap().expect("스트림 끝");
        if !m.keep_alive {
            return m;
        }
    }
}

fn sumunjang_req(key: u8, host: &str) -> RegisterRequest {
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

fn allows(m: &MapResponse, src: &str, dst_port: u16) -> bool {
    let Some(base) = m.packet_filters.as_ref().and_then(|f| f.get("base")).and_then(|r| r.as_ref()) else {
        return false;
    };
    base.iter().any(|r| {
        r.src_ips.iter().any(|s| s == &format!("{src}/32"))
            && r.dst_ports.iter().any(|d| d.ports.first <= dst_port && dst_port <= d.ports.last)
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tailscale_client_registers_and_follows_policy() {
    let env = start("policy").await;
    let ctl = HttpControl::new(&env.base).unwrap();
    let ts = env.server.ts_compat.clone().unwrap();

    // sumunjang 기기: alice-mac(it), bob-pc(sales).
    let (tok_alice, _) = env.server.identity.issue_tokens_for_test(&user("alice", &["it"]), "mesh-agent").await.unwrap();
    let (tok_bob, _) = env.server.identity.issue_tokens_for_test(&user("bob", &["sales"]), "mesh-agent").await.unwrap();
    let mac = ctl.register(&tok_alice, &sumunjang_req(0xa1, "alice-mac")).await.unwrap();
    let pc = ctl.register(&tok_bob, &sumunjang_req(0xb1, "bob-pc")).await.unwrap();

    // Tailscale 폰(alice) 등록.
    let mut phone = TsClient::connect(&env.base, seed(1), seed(2), CAPVER, "alice-phone").await.unwrap();
    let r = login(&env, &phone, "alice").await;
    assert!(r.machine_authorized, "{r:?}");
    assert_eq!(r.login.login_name, "alice");
    assert!(r.error.is_empty());
    assert_eq!(ts.node_count(), 1);
    // 다시 붙어도(같은 노드 키·기기 키) 로그인 없이 바로 승인.
    let again = phone.register("").await.unwrap();
    assert!(again.machine_authorized && again.auth_url.is_empty());

    // 맵 스트림. 규칙이 없으면 피어가 없고 필터는 "모두 거부".
    let mut stream = phone.map(&phone.map_request(true, &["203.0.113.7:41641"])).await.unwrap();
    let m = next(&mut stream).await;
    let me = m.node.clone().unwrap();
    assert!(me.addresses[0].starts_with("100."), "같은 주소 공간: {:?}", me.addresses);
    assert_eq!(me.name, "alice-phone.ts.sumunjang.internal.");
    assert!(m.peers.is_empty(), "기본 거부: {:?}", m.peers);
    assert_eq!(serde_json::to_value(&m.packet_filters).unwrap(), serde_json::json!({"*": null}));
    assert!(!m.derp_map.as_ref().unwrap().regions.is_empty(), "public_url로 만든 중계 노드가 DERP 지역으로 실린다");
    let phone_ip = me.addresses[0].trim_end_matches("/32").to_string();

    // sumunjang 쪽에서 본 폰: 규칙이 없으니 아무도 폰을 보지 못한다.
    let mm = ctl.map(&mac.device_token, 0, 5).await.unwrap().unwrap();
    assert!(mm.peers.iter().all(|p| p.node.name != "alice-phone"));

    // 규칙: it → alice-mac tcp/22, sales → (Tailscale 폰) tcp/80.
    let phone_dev = env.server.control.devices().into_iter().find(|d| d.name == "alice-phone").unwrap();
    env.server
        .directory
        .apply(
            &Actor::system("test"),
            &[
                Change::Create { kind: Kind::Group, data: serde_json::json!({"id": "it", "match": "\"it\" in groups"}) },
                Change::Create { kind: Kind::Group, data: serde_json::json!({"id": "sales", "match": "\"sales\" in groups"}) },
                Change::Create {
                    kind: Kind::Access,
                    data: serde_json::json!({"id": "it-ssh", "from": [{"kind": "group", "id": "it"}],
                        "to": [{"kind": "device", "id": mac.device_id}], "proto": "tcp", "ports": [{"first": 22, "last": 22}]}),
                },
                Change::Create {
                    kind: Kind::Access,
                    data: serde_json::json!({"id": "sales-web", "from": [{"kind": "group", "id": "sales"}],
                        "to": [{"kind": "device", "id": phone_dev.device_id}], "proto": "tcp", "ports": [{"first": 80, "last": 80}]}),
                },
            ],
            None,
        )
        .unwrap();

    // 열려 있던 스트림으로 바로 바뀐 맵이 온다.
    let m = next(&mut stream).await;
    let names: Vec<&str> = m.peers.iter().map(|p| p.name.as_str()).collect();
    assert!(names.contains(&"alice-mac.ts.sumunjang.internal."), "{names:?}");
    assert!(names.contains(&"bob-pc.ts.sumunjang.internal."), "sales → 폰 규칙의 상대도 피어다: {names:?}");
    let mac_peer = m.peers.iter().find(|p| p.name.starts_with("alice-mac")).unwrap();
    assert!(mac_peer.disco_key.is_zero(), "sumunjang 기기는 디스코 키가 없다");
    assert_eq!(mac_peer.addresses, mac.addresses.iter().map(ToString::to_string).collect::<Vec<_>>());
    let bob_ip = pc.addresses[0].addr().to_string();
    let mac_ip = mac.addresses[0].addr().to_string();
    assert!(allows(&m, &bob_ip, 80), "폰의 들어오는 필터: bob-pc → 80 {:?}", m.packet_filters);
    assert!(!allows(&m, &bob_ip, 22), "다른 포트는 닫힘");
    assert!(!allows(&m, &mac_ip, 80), "alice-mac은 폰으로 들어올 권한이 없다");

    // sumunjang 쪽(alice-mac): 폰이 피어로 보이고, 필터가 폰 → 22를 연다.
    let mm = ctl.map(&mac.device_token, 0, 5).await.unwrap().unwrap();
    let p = mm.peers.iter().find(|p| p.node.name == "alice-phone").expect("sumunjang 기기가 Tailscale 기기를 피어로 본다");
    assert_eq!(p.node.addresses[0].addr().to_string(), phone_ip);
    assert!(p.endpoints.contains(&"203.0.113.7:41641".parse().unwrap()), "MapRequest의 엔드포인트가 제어 서버로 간다");
    assert!(mm.packet_filter.iter().any(|r| r.src.iter().any(|s| s.addr().to_string() == phone_ip)));

    // 두 번째 Tailscale 기기(alice 태블릿) + 규칙 it → it: Tailscale 기기끼리 디스코·기기 키를 본다.
    let tablet = TsClient::connect(&env.base, seed(3), seed(4), 120, "alice-tablet").await.unwrap();
    assert!(login(&env, &tablet, "alice").await.machine_authorized);
    let mut tablet_c = tablet.clone();
    let _ts = tablet_c.map(&tablet.map_request(false, &[])).await.unwrap().next().await.unwrap();
    env.server
        .directory
        .apply(
            &Actor::system("test"),
            &[Change::Create {
                kind: Kind::Access,
                data: serde_json::json!({"id": "it-it", "from": [{"kind": "group", "id": "it"}], "to": [{"kind": "group", "id": "it"}]}),
            }],
            None,
        )
        .unwrap();
    let m = loop {
        let m = next(&mut stream).await;
        if m.peers.iter().any(|p| p.name.starts_with("alice-tablet")) {
            break m;
        }
    };
    let t = m.peers.iter().find(|p| p.name.starts_with("alice-tablet")).unwrap();
    assert_eq!(t.disco_key.0, tablet.disco);
    assert_eq!(t.machine.0, tablet.machine_public());
    assert_eq!(t.cap, 120);
    assert_eq!(t.hostinfo.os, "iOS");

    // 노드 키는 공개값: 다른 기기 키(Noise)로 폰의 노드 키 맵을 달라고 하면 거부.
    let mut thief = TsClient::connect(&env.base, seed(9), seed(2), CAPVER, "thief").await.unwrap();
    assert!(thief.map(&thief.map_request(false, &[])).await.is_err());
    let r = thief.register("").await.unwrap();
    assert!(!r.error.is_empty() && !r.machine_authorized, "남의 노드 키로 등록 시작 불가: {r:?}");

    // DERP: 등록된 노드 키면 붙고, 모르는 키면 거부.
    assert!(derp_hello(env.addr, &seed(2)).await.is_ok());
    assert!(derp_hello(env.addr, &seed(77)).await.is_err());

    // 로그아웃: 피어에서 빠지고 맵·DERP가 막힌다.
    let r = phone.logout().await.unwrap();
    assert!(r.node_key_expired);
    let mm = ctl.map(&mac.device_token, 0, 5).await.unwrap().unwrap();
    assert!(mm.peers.iter().all(|p| p.node.name != "alice-phone"));
    assert!(phone.map(&phone.map_request(false, &[])).await.is_err());
    assert!(derp_hello(env.addr, &seed(2)).await.is_err());
    // 다시 등록하면 새 로그인이 필요하다.
    assert!(!phone.register("").await.unwrap().auth_url.is_empty());

    env.server.shutdown();
    let _ = std::fs::remove_dir_all(&env.dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejects_old_clients_and_auth_keys() {
    let env = start("capver").await;
    let mut old = TsClient::connect(&env.base, seed(5), seed(6), 100, "old").await.unwrap();
    let r = old.register("").await.unwrap();
    assert!(r.error.contains("113"), "{r:?}");
    assert!(r.auth_url.is_empty());

    let mut c = TsClient::connect(&env.base, seed(7), seed(8), CAPVER, "keyed").await.unwrap();
    let mut req = c.register_request("");
    req.auth = Some(mesh_ts_compat::tailcfg::RegisterResponseAuth { auth_key: "tskey-auth-x".into() });
    let r = c.register_raw(&req).await.unwrap();
    assert!(r.error.contains("auth key"), "{r:?}");

    // 로그인하지 않은 노드는 맵을 받을 수 없다.
    assert!(c.map(&c.map_request(true, &[])).await.is_err());

    // 로그인 링크를 열지 않은 채 Followup만 기다리면 같은 URL을 다시 받는다(시간 초과 = login_wait_secs).
    let r = c.register("").await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(15), c.register(&r.auth_url)).await.unwrap().unwrap();
    assert_eq!(got.auth_url, r.auth_url);
    assert!(!got.machine_authorized);

    // 모르는 로그인 링크와 상태.
    assert_eq!(reqwest::get(format!("{}/ts/login/nope", env.base)).await.unwrap().status(), 404);
    assert_eq!(reqwest::get(format!("{}/ts/oidc/callback?code=alice&state=nope", env.base)).await.unwrap().status(), 400);

    env.server.shutdown();
    let _ = std::fs::remove_dir_all(&env.dir);
}

/// DERP 업그레이드 + 핸드셰이크. 서버가 받아들이면 Ok.
async fn derp_hello(addr: SocketAddr, node_secret: &[u8; 32]) -> std::io::Result<()> {
    let mut tcp = tokio::net::TcpStream::connect(addr).await?;
    tcp.write_all(b"GET /derp HTTP/1.1\r\nHost: x\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n").await?;
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(tcp.read_u8().await?);
    }
    assert!(head.starts_with(b"HTTP/1.1 101"), "{}", String::from_utf8_lossy(&head));
    tokio::time::timeout(Duration::from_secs(3), mesh_relay::derp::client_handshake(&mut tcp, node_secret))
        .await
        .map_err(|_| std::io::Error::other("시간 초과"))?
        .map(|_| ())
}
