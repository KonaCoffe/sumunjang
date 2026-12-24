//! HTTP 경로를 통한 제어 서버 시험.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use ipnet::IpNet;
use mesh_control::{router, Control, ControlConfig, StaticVerifier};
use mesh_proto::control::{NetMap, RegisterResponse};
use mesh_proto::keys::NodeKey;
use mesh_proto::policy::{CompiledPolicy, DeviceInfo, PolicyProvider, SameUserOnly};
use mesh_relay::RelayAuth;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tower::ServiceExt;

fn verifier() -> Arc<StaticVerifier> {
    Arc::new(
        StaticVerifier::new()
            .with("sso-u1", "u1", &["dev"])
            .with("sso-u2", "u2", &[])
            .with("sso-ops", "ops", &["ops"]),
    )
}

fn cfg() -> ControlConfig {
    ControlConfig { map_coalesce_ms: 0, ..Default::default() }
}

fn setup_with(policy: Arc<dyn PolicyProvider>) -> (Arc<Control>, Router) {
    let store = mesh_store::Store::open(":memory:").unwrap();
    let c = Control::new(store, cfg(), verifier(), policy).unwrap();
    (c.clone(), router(c))
}

fn setup() -> (Arc<Control>, Router) {
    setup_with(Arc::new(SameUserOnly))
}

fn key(n: u8) -> NodeKey {
    NodeKey([n; 32])
}

async fn call(app: &Router, method: &str, uri: &str, token: &str, body: Option<Value>) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(uri).header("authorization", format!("Bearer {token}"));
    let body = match body {
        Some(v) => {
            req = req.header("content-type", "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    let resp = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    let v = if bytes.is_empty() { Value::Null } else { serde_json::from_slice(&bytes).unwrap() };
    (status, v)
}

fn reg_body(k: NodeKey, host: &str) -> Value {
    json!({ "protocol_version": 1, "node_key": k.to_base64(), "hostname": host, "os": "macos" })
}

async fn register(app: &Router, sso: &str, k: NodeKey, host: &str) -> RegisterResponse {
    let (s, v) = call(app, "POST", mesh_proto::paths::REGISTER, sso, Some(reg_body(k, host))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    serde_json::from_value(v).unwrap()
}

#[tokio::test]
async fn super_admins_are_marked_until_they_lose_the_role() {
    let (c, app) = setup();
    register(&app, "sso-u1", key(1), "pc").await;
    let sub = c.devices()[0].user_sub.clone().unwrap();
    assert!(!c.devices()[0].super_admin);
    c.set_super_admins([sub].into());
    assert!(c.devices()[0].super_admin);
    c.set_super_admins(Default::default());
    assert!(!c.devices()[0].super_admin);
}

async fn get_map(app: &Router, token: &str, since: u64, timeout: u32) -> (StatusCode, Option<NetMap>) {
    let uri = format!("{}?since={since}&timeout_secs={timeout}", mesh_proto::paths::MAP);
    let (s, v) = call(app, "GET", &uri, token, None).await;
    (s, if s == StatusCode::OK { Some(serde_json::from_value(v).unwrap()) } else { None })
}

fn peer_names(m: &NetMap) -> Vec<String> {
    m.peers.iter().map(|p| p.node.name.clone()).collect()
}

#[tokio::test]
async fn register_map_and_longpoll_wakes_on_new_device() {
    let (_c, app) = setup();
    let a = register(&app, "sso-u1", key(1), "Alpha.local").await;
    assert_eq!(a.name, "alpha");
    let (s, m) = get_map(&app, &a.device_token, 0, 30).await;
    assert_eq!(s, StatusCode::OK);
    let m = m.unwrap();
    assert_eq!(m.self_node.device_id, a.device_id);
    assert!(m.peers.is_empty());

    let app2 = app.clone();
    let tok = a.device_token.clone();
    let poll = tokio::spawn(async move { get_map(&app2, &tok, m.version, 30).await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!poll.is_finished(), "바뀐 것이 없는데 long-poll이 바로 끝났다");

    let b = register(&app, "sso-u1", key(2), "beta").await;
    let (s, m2) = tokio::time::timeout(Duration::from_secs(5), poll).await.expect("long-poll이 깨지 않았다").unwrap();
    assert_eq!(s, StatusCode::OK);
    let m2 = m2.unwrap();
    assert!(m2.version > m.version);
    assert_eq!(peer_names(&m2), vec!["beta"]);
    let p = &m2.peers[0];
    assert_eq!(p.node.device_id, b.device_id);
    assert_eq!(p.allowed_ips, b.addresses);
    assert!(p.online, "방금 등록한 기기는 온라인이다");
}

#[tokio::test(start_paused = true)]
async fn longpoll_times_out_with_204() {
    let (_c, app) = setup();
    let a = register(&app, "sso-u1", key(1), "a").await;
    let (_, m) = get_map(&app, &a.device_token, 0, 30).await;
    let v = m.unwrap().version;
    // timeout_secs=1은 5초로 올라간다. 시간을 멈춰 두었으므로 바로 끝난다.
    let start = tokio::time::Instant::now();
    let (s, _) = get_map(&app, &a.device_token, v, 1).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(start.elapsed().as_secs(), 5);
}

#[tokio::test]
async fn unrelated_change_does_not_change_my_map() {
    let (_c, app) = setup();
    let a = register(&app, "sso-u1", key(1), "a").await;
    let (_, m) = get_map(&app, &a.device_token, 0, 30).await;
    let v = m.unwrap().version;
    // 다른 사용자의 기기가 들어와도 a의 맵은 그대로다.
    register(&app, "sso-u2", key(3), "c").await;
    let app2 = app.clone();
    let tok = a.device_token.clone();
    let poll = tokio::spawn(async move { get_map(&app2, &tok, v, 30).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!poll.is_finished());
    poll.abort();
}

#[tokio::test]
async fn policy_hides_other_users_and_adds_extra_allowed_ips() {
    let (_c, app) = setup();
    let a = register(&app, "sso-u1", key(1), "a").await;
    register(&app, "sso-u1", key(2), "b").await;
    register(&app, "sso-u2", key(3), "c").await;
    let (_, m) = get_map(&app, &a.device_token, 0, 30).await;
    let m = m.unwrap();
    assert_eq!(peer_names(&m), vec!["b"]);
    assert_eq!(m.packet_filter.len(), 1);

    /// 모두 보이고, 이름이 gw인 기기에 0.0.0.0/0이 아닌 경로 하나를 더한다.
    struct Everyone;
    impl PolicyProvider for Everyone {
        fn compile_for(&self, d: &DeviceInfo, all: &[DeviceInfo]) -> CompiledPolicy {
            CompiledPolicy {
                visible_peers: all.iter().filter(|x| x.device_id != d.device_id).map(|x| x.device_id.clone()).collect(),
                extra_allowed_ips: all
                    .iter()
                    .filter(|x| x.name == "gw")
                    .map(|x| (x.device_id.clone(), vec!["203.0.113.0/24".parse().unwrap()]))
                    .collect(),
                ..Default::default()
            }
        }
        fn generation(&self) -> u64 {
            0
        }
    }
    let (_c, app) = setup_with(Arc::new(Everyone));
    let a = register(&app, "sso-u1", key(1), "a").await;
    let gw = register(&app, "sso-u2", key(2), "gw").await;
    let (_, m) = get_map(&app, &a.device_token, 0, 30).await;
    let m = m.unwrap();
    let mut want = gw.addresses.clone();
    want.push("203.0.113.0/24".parse::<IpNet>().unwrap());
    assert_eq!(m.peers[0].allowed_ips, want);
}

#[tokio::test]
async fn policy_generation_change_wakes_longpoll() {
    struct Gen(AtomicU64);
    impl PolicyProvider for Gen {
        fn compile_for(&self, d: &DeviceInfo, all: &[DeviceInfo]) -> CompiledPolicy {
            // generation이 홀수면 아무도 안 보인다.
            if self.0.load(Ordering::SeqCst) % 2 == 1 {
                return CompiledPolicy::default();
            }
            SameUserOnly.compile_for(d, all)
        }
        fn generation(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }
    let policy = Arc::new(Gen(AtomicU64::new(0)));
    let (c, app) = setup_with(policy.clone());
    let a = register(&app, "sso-u1", key(1), "a").await;
    register(&app, "sso-u1", key(2), "b").await;
    let (_, m) = get_map(&app, &a.device_token, 0, 30).await;
    let m = m.unwrap();
    assert_eq!(m.peers.len(), 1);

    let app2 = app.clone();
    let tok = a.device_token.clone();
    let poll = tokio::spawn(async move { get_map(&app2, &tok, m.version, 30).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    policy.0.store(1, Ordering::SeqCst);
    c.tick();
    let (s, m2) = tokio::time::timeout(Duration::from_secs(5), poll).await.unwrap().unwrap();
    assert_eq!(s, StatusCode::OK);
    assert!(m2.unwrap().peers.is_empty());
}

#[tokio::test]
async fn addresses_are_unique_and_stable() {
    let (_c, app) = setup();
    let mut v4 = HashSet::new();
    let mut v6 = HashSet::new();
    let mut names = HashSet::new();
    for i in 1..=40u8 {
        let r = register(&app, "sso-u1", key(i), "same-host").await;
        assert_eq!(r.addresses.len(), 2);
        let a4 = r.addresses[0];
        assert!("100.64.0.0/10".parse::<IpNet>().unwrap().contains(&a4));
        assert_ne!(a4, "100.64.0.1/32".parse::<IpNet>().unwrap(), "예약 주소");
        assert!("fd7a:115c:a1e0::/48".parse::<IpNet>().unwrap().contains(&r.addresses[1]));
        assert!(v4.insert(a4) && v6.insert(r.addresses[1]) && names.insert(r.name.clone()));
    }
    assert!(names.contains("same-host") && names.contains("same-host-2"));

    // 같은 키로 재등록하면 주소와 이름이 그대로다.
    let first = register(&app, "sso-u1", key(1), "renamed").await;
    let again = register(&app, "sso-u1", key(1), "renamed").await;
    assert_eq!(first.addresses, again.addresses);
    assert_eq!(first.device_id, again.device_id);
    assert_eq!(again.name, "same-host");
    assert_ne!(first.device_token, again.device_token);
    // 이전 토큰은 더 쓸 수 없다.
    let (s, _) = get_map(&app, &first.device_token, 0, 5).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn key_rotation_and_key_in_use() {
    let (_c, app) = setup();
    let a = register(&app, "sso-u1", key(1), "a").await;

    let (s, v) = call(&app, "POST", mesh_proto::paths::REGISTER, "sso-u2", Some(reg_body(key(1), "x"))).await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(v["code"], "node_key_in_use");

    let mut body = reg_body(key(9), "a");
    body["old_node_key"] = json!(key(1).to_base64());
    let (s, v) = call(&app, "POST", mesh_proto::paths::REGISTER, "sso-u2", Some(body.clone())).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");

    let (s, v) = call(&app, "POST", mesh_proto::paths::REGISTER, "sso-u1", Some(body)).await;
    assert_eq!(s, StatusCode::OK);
    let rotated: RegisterResponse = serde_json::from_value(v).unwrap();
    assert_eq!(rotated.device_id, a.device_id);
    assert_eq!(rotated.addresses, a.addresses);
    let (_, m) = get_map(&app, &rotated.device_token, 0, 5).await;
    assert_eq!(m.unwrap().self_node.node_key, key(9));
    // 이전 키는 이제 아무 기기의 것도 아니다.
    register(&app, "sso-u2", key(1), "c").await;
}

#[tokio::test]
async fn rejects_bad_requests() {
    let (_c, app) = setup();
    let (s, _) = call(&app, "POST", mesh_proto::paths::REGISTER, "nope", Some(reg_body(key(1), "a"))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let mut body = reg_body(key(1), "a");
    body["protocol_version"] = json!(99);
    let (s, v) = call(&app, "POST", mesh_proto::paths::REGISTER, "sso-u1", Some(body)).await;
    assert_eq!((s, v["code"].as_str()), (StatusCode::BAD_REQUEST, Some("unsupported_protocol_version")));
    let (s, v) = call(&app, "POST", mesh_proto::paths::REGISTER, "sso-u1", Some(json!({"x": 1}))).await;
    assert_eq!((s, v["code"].as_str()), (StatusCode::BAD_REQUEST, Some("bad_request")));
    let (s, _) = get_map(&app, "garbage", 0, 5).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn endpoints_logout_and_expiry() {
    let (c, app) = setup();
    let a = register(&app, "sso-u1", key(1), "a").await;
    let b = register(&app, "sso-u1", key(2), "b").await;
    let (s, _) = call(
        &app,
        "POST",
        mesh_proto::paths::ENDPOINTS,
        &b.device_token,
        Some(json!({"endpoints": ["203.0.113.9:41641", "0.0.0.0:1"], "home_relay": 1})),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, m) = get_map(&app, &a.device_token, 0, 5).await;
    let p = &m.unwrap().peers[0];
    assert_eq!(p.endpoints, vec!["203.0.113.9:41641".parse().unwrap()]);
    assert_eq!(p.home_relay, Some(1));

    let (s, _) = call(&app, "POST", mesh_proto::paths::LOGOUT, &b.device_token, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = get_map(&app, &b.device_token, 0, 5).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (_, m) = get_map(&app, &a.device_token, 0, 5).await;
    assert!(m.unwrap().peers.is_empty(), "로그아웃한 기기는 피어에서 빠진다");
    // 재등록하면 같은 주소로 돌아온다.
    let b2 = register(&app, "sso-u1", key(2), "b").await;
    assert_eq!(b2.addresses, b.addresses);

    assert_eq!(c.expire_user("u1").unwrap(), 2);
    let (s, v) = get_map(&app, &a.device_token, 0, 5).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(v.is_none());
    let (s, v) = call(&app, "GET", &format!("{}?since=0", mesh_proto::paths::MAP), &a.device_token, None).await;
    assert_eq!((s, v["code"].as_str()), (StatusCode::UNAUTHORIZED, Some("node_key_expired")));
}

#[tokio::test]
async fn tags_need_owner_group() {
    let store = mesh_store::Store::open(":memory:").unwrap();
    let mut cfg = cfg();
    cfg.tag_owners.insert("tag:server".into(), vec!["ops".into()]);
    let c = Control::new(store, cfg, verifier(), Arc::new(SameUserOnly)).unwrap();
    let app = router(c.clone());
    let mut body = reg_body(key(1), "srv");
    body["requested_tags"] = json!(["tag:server", "tag:other"]);
    call(&app, "POST", mesh_proto::paths::REGISTER, "sso-ops", Some(body.clone())).await;
    body["node_key"] = json!(key(2).to_base64());
    call(&app, "POST", mesh_proto::paths::REGISTER, "sso-u1", Some(body)).await;
    let devs = c.devices();
    let srv = devs.iter().find(|d| d.node_key == key(1)).unwrap();
    assert_eq!(srv.tags, vec!["tag:server"]);
    assert_eq!(srv.user_sub, None, "태그 기기는 사용자 소유가 아니다");
    let other = devs.iter().find(|d| d.node_key == key(2)).unwrap();
    assert!(other.tags.is_empty());
    assert_eq!(other.user_sub.as_deref(), Some("u1"));
}

#[tokio::test]
async fn token_stored_as_hash_and_survives_restart() {
    let dir = std::env::temp_dir().join(format!("mesh-control-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("m.db");
    let _ = std::fs::remove_file(&path);

    let c = Control::new(mesh_store::Store::open(&path).unwrap(), cfg(), verifier(), Arc::new(SameUserOnly)).unwrap();
    let app = router(c.clone());
    let a = register(&app, "sso-u1", key(1), "a").await;
    drop(app);
    drop(c);

    let raw = rusqlite::Connection::open(&path).unwrap();
    let stored: Vec<u8> = raw.query_row("SELECT token_hash FROM control_device", [], |r| r.get(0)).unwrap();
    use sha2::Digest;
    assert_eq!(stored, sha2::Sha256::digest(a.device_token.as_bytes()).to_vec());
    let n: i64 = raw
        .query_row("SELECT COUNT(*) FROM control_device WHERE CAST(token_hash AS TEXT) = ?1", [&a.device_token], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 0);
    drop(raw);

    let c = Control::new(mesh_store::Store::open(&path).unwrap(), cfg(), verifier(), Arc::new(SameUserOnly)).unwrap();
    let app = router(c);
    let (s, m) = get_map(&app, &a.device_token, 0, 5).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(m.unwrap().self_node.addresses, a.addresses);
    let b = register(&app, "sso-u1", key(2), "b").await;
    assert_ne!(b.addresses, a.addresses, "다시 연 뒤에도 쓰던 주소를 피한다");
    drop(app); // Windows는 열려 있는 DB 파일을 지우지 못한다.
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn relay_auth_adapter() {
    let (c, app) = setup();
    let a = register(&app, "sso-u1", key(1), "a").await;
    let b = register(&app, "sso-u1", key(2), "b").await;
    register(&app, "sso-u2", key(3), "c").await;
    assert!(c.authenticate(&key(1), &a.device_token));
    assert!(!c.authenticate(&key(2), &a.device_token), "토큰과 노드 키가 같은 기기여야 한다");
    assert!(!c.authenticate(&key(1), "bogus"));
    assert!(c.can_send(&key(1), &key(2)));
    assert!(!c.can_send(&key(1), &key(3)));
    assert!(!c.can_send(&key(1), &key(42)));
    call(&app, "POST", mesh_proto::paths::LOGOUT, &b.device_token, None).await;
    assert!(!c.can_send(&key(1), &key(2)), "로그아웃한 기기로는 보낼 수 없다");
}

#[tokio::test]
async fn online_goes_false_after_grace() {
    let store = mesh_store::Store::open(":memory:").unwrap();
    let cfg = ControlConfig { online_grace_secs: 0, ..cfg() };
    let c = Control::new(store, cfg, verifier(), Arc::new(SameUserOnly)).unwrap();
    let app = router(c.clone());
    let a = register(&app, "sso-u1", key(1), "a").await;
    register(&app, "sso-u1", key(2), "b").await;
    let (_, m) = get_map(&app, &a.device_token, 0, 5).await;
    assert!(m.unwrap().peers[0].online);
    c.tick();
    let (_, m) = get_map(&app, &a.device_token, 0, 5).await;
    let p = &m.unwrap().peers[0];
    assert!(!p.online);
    assert!(p.last_seen.is_some());
}

// ---- 중앙 배포 ----

async fn reg(app: &Router, token: &str, k: u8, os: &str) -> RegisterResponse {
    let body = json!({"protocol_version": mesh_proto::PROTOCOL_VERSION, "node_key": key(k).to_base64(), "hostname": format!("h{k}"), "os": os, "agent_version": "0.1.0"});
    let (s, v) = call(app, "POST", mesh_proto::paths::REGISTER, token, Some(body)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    serde_json::from_value(v).unwrap()
}

async fn report(app: &Router, token: &str, version: &str, state: &str, rollout: Option<u64>) -> Value {
    let body = json!({"agent_version": version, "channel": "stable", "state": state, "rollout_id": rollout});
    let (s, v) = call(app, "POST", mesh_proto::paths::UPDATE, token, Some(body)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v["order"].clone()
}

fn rollout(version: &str, device_ids: Vec<String>) -> mesh_control::rollout::NewRollout {
    mesh_control::rollout::NewRollout { os: "macos".into(), channel: "stable".into(), version: version.into(), device_ids, spread_secs: 0 }
}

#[tokio::test]
async fn a_rollout_wakes_only_matching_devices_until_they_finish_or_give_up() {
    let (c, app) = setup();
    let mac = reg(&app, "sso-u1", 1, "macos").await;
    let win = reg(&app, "sso-u1", 2, "windows").await;
    let old = reg(&app, "sso-u2", 3, "macos").await; // 보고하지 않는 옛 agent
    assert!(report(&app, &mac.device_token, "0.1.0", "idle", None).await.is_null());
    assert!(report(&app, &win.device_token, "0.1.0", "idle", None).await.is_null());

    // 기다리던 long-poll이 신호로 깨어난다.
    let (_, m) = call(&app, "GET", "/api/v1/mesh/map?since=0", &mac.device_token, None).await;
    let since = m["version"].as_u64().unwrap();
    assert!(m.get("update").is_none());
    let (app2, tok) = (app.clone(), mac.device_token.clone());
    let wait = tokio::spawn(async move { call(&app2, "GET", &format!("/api/v1/mesh/map?since={since}&timeout_secs=10"), &tok, None).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let r = c.start_rollout(rollout("0.2.0", vec![]), "admin").unwrap();
    let (s, m) = tokio::time::timeout(Duration::from_secs(3), wait).await.expect("신호로 깨어남").unwrap();
    assert_eq!(s, StatusCode::OK);
    assert_eq!(m["update"], json!({"rollout_id": r.id, "version": "0.2.0", "spread_secs": 0}));

    for other in [&win, &old] {
        let (_, m) = call(&app, "GET", "/api/v1/mesh/map?since=0", &other.device_token, None).await;
        assert!(m.get("update").is_none(), "다른 OS와 옛 agent에는 보내지 않는다");
    }

    // 진행 → 새 버전으로 보고하면 끝.
    assert!(!report(&app, &mac.device_token, "0.1.0", "installing", Some(r.id)).await.is_null());
    assert_eq!(c.update_overview().unwrap().0[0].counts.as_ref().unwrap().in_progress, 1);
    assert!(report(&app, &mac.device_token, "0.2.0", "installed", Some(r.id)).await.is_null());
    let (list, devs) = c.update_overview().unwrap();
    let n = list[0].counts.clone().unwrap();
    assert_eq!((n.total, n.done), (1, 1));
    assert_eq!(devs.iter().find(|d| d.device_id == mac.device_id).unwrap().version, "0.2.0");

    // 새 배포가 앞의 것을 대신하고, 실패한 기기에는 같은 배포를 다시 보내지 않는다.
    let r2 = c.start_rollout(rollout("0.3.0", vec![]), "admin").unwrap();
    assert!(report(&app, &mac.device_token, "0.2.0", "failed", Some(r2.id)).await.is_null());
    let r3 = c.start_rollout(rollout("0.3.0", vec![]), "admin").unwrap();
    assert_eq!(report(&app, &mac.device_token, "0.2.0", "failed", Some(r2.id)).await["rollout_id"], r3.id, "새 배포는 다시 시도");
    assert!(c.stop_rollout(r3.id, "admin").unwrap());
    assert!(!c.stop_rollout(r3.id, "admin").unwrap());
    assert!(report(&app, &mac.device_token, "0.2.0", "idle", None).await.is_null(), "멈춘 배포");
}

#[tokio::test]
async fn a_rollout_can_name_devices_and_rejects_bad_input_and_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mesh.db");
    let (a, b, id);
    {
        let c = Control::new(mesh_store::Store::open(&path).unwrap(), cfg(), verifier(), Arc::new(SameUserOnly)).unwrap();
        let app = router(c.clone());
        a = reg(&app, "sso-u1", 1, "macos").await;
        b = reg(&app, "sso-u1", 2, "macos").await;
        for bad in [rollout("0.2.x", vec![]), rollout("0.2.0", vec!["none".into()])] {
            assert_eq!(c.start_rollout(bad, "admin").unwrap_err().status, 400);
        }
        let mut wrong_os = rollout("0.2.0", vec![a.device_id.clone()]);
        wrong_os.os = "windows".into();
        assert_eq!(c.start_rollout(wrong_os, "admin").unwrap_err().status, 400);
        id = c.start_rollout(rollout("0.2.0", vec![a.device_id.clone()]), "admin").unwrap().id;
        assert_eq!(report(&app, &a.device_token, "0.1.0", "idle", None).await["rollout_id"], id);
        assert!(report(&app, &b.device_token, "0.1.0", "idle", None).await.is_null(), "고르지 않은 기기");
    }
    let c = Control::new(mesh_store::Store::open(&path).unwrap(), cfg(), verifier(), Arc::new(SameUserOnly)).unwrap();
    let app = router(c.clone());
    let (_, m) = call(&app, "GET", "/api/v1/mesh/map?since=0", &a.device_token, None).await;
    assert_eq!(m["update"]["rollout_id"], id, "재시작 뒤에도 이어진다");
    let bad = json!({"agent_version": "x", "channel": "../stable"});
    assert_eq!(call(&app, "POST", mesh_proto::paths::UPDATE, &a.device_token, Some(bad)).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(call(&app, "POST", mesh_proto::paths::UPDATE, "nope", Some(json!({"agent_version": "1", "channel": "stable"}))).await.0, StatusCode::UNAUTHORIZED);
}
