//! 저장소와 `/api/v1/directory/*`를 실제 계산 엔진(`mesh-policy`)과 함께 확인한다.

use axum::body::{to_bytes, Body};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::Router;
use chrono::NaiveDate;
use futures_util::future::BoxFuture;
use mesh_directory::api::{router, AdminAuth, ApiState, AuthError, DeviceSource};
use mesh_directory::{Actor, Change, DirError, DirectoryStore, Kind, SharedDirectory};
use mesh_policy::{Engine, PolicyService};
use mesh_proto::control::Os;
use mesh_proto::directory::SnapshotSource;
use mesh_proto::keys::NodeKey;
use mesh_proto::policy::{DeviceInfo, PolicyProvider};
use mesh_store::Store;
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;

fn today() -> Option<NaiveDate> {
    NaiveDate::from_ymd_opt(2026, 12, 5)
}

fn admin() -> Actor {
    Actor { id: "admin@example.com".into(), name: "관리자".into(), read_only: false }
}

fn dev(id: &str, user: Option<&str>, addr: &str) -> DeviceInfo {
    DeviceInfo {
        device_id: id.into(),
        name: id.into(),
        node_key: NodeKey([7; 32]),
        addresses: vec![addr.parse().unwrap()],
        os: Os::Windows,
        user_sub: user.map(Into::into),
        user_groups: vec![],
        tags: vec![],
        online: true,
        remote_port: None,
        super_admin: false,
    }
}

struct Devices;
impl DeviceSource for Devices {
    fn devices(&self) -> Vec<DeviceInfo> {
        vec![
            dev("alice-laptop", Some("alice"), "100.64.0.10/32"),
            dev("bob-laptop", Some("bob"), "100.64.0.11/32"),
            dev("carol-pc", Some("carol"), "100.64.0.12/32"),
            dev("exit-gw", None, "100.64.0.1/32"),
            dev("office-router", None, "100.64.0.2/32"),
            dev("office-router2", None, "100.64.0.3/32"),
            dev("home-nas", None, "100.64.0.4/32"),
        ]
    }
}

/// 헤더 `x-test-role`로 인증 결과를 정한다.
struct HeaderAuth;
impl AdminAuth for HeaderAuth {
    fn authenticate<'a>(&'a self, headers: &'a HeaderMap) -> BoxFuture<'a, Result<Actor, AuthError>> {
        Box::pin(async move {
            match headers.get("x-test-role").and_then(|v| v.to_str().ok()) {
                Some("admin") => Ok(admin()),
                Some("viewer") => Ok(Actor { id: "viewer".into(), name: "보기".into(), read_only: true }),
                Some(_) => Err(AuthError::Forbidden),
                None => Err(AuthError::Unauthenticated),
            }
        })
    }
}

/// 설계 3.5 예시(규칙 10은 빼 둠: 미리보기에서 더한다).
fn base_changes() -> Vec<Change> {
    let c = |kind: Kind, data: Value| Change::Create { kind, data };
    vec![
        c(Kind::Group, json!({"id": "dev", "match": "dept == \"개발\" and \"vpn\" in roles"})),
        c(Kind::Group, json!({"id": "admin", "match": "\"admin\" in roles"})),
        c(Kind::User, json!({"sub": "alice", "email": "alice@example.com", "roles": ["vpn"], "attributes": {"dept": "개발"}})),
        c(Kind::User, json!({"sub": "bob", "roles": ["admin", "vpn"], "attributes": {"dept": "운영"}})),
        c(Kind::User, json!({"sub": "carol", "roles": [], "attributes": {"dept": "개발"}})),
        c(Kind::EgressNode, json!({"id": "exit-gw", "device": "exit-gw", "nat": true, "allowed_prefixes": ["203.0.113.0/24"]})),
        c(Kind::EgressNode, json!({"id": "office-router", "device": "office-router", "allowed_prefixes": ["10.20.0.0/16"]})),
        c(Kind::EgressNode, json!({"id": "office-router2", "device": "office-router2", "allowed_prefixes": ["10.0.0.0/8"]})),
        c(Kind::EgressNode, json!({"id": "home-nas", "device": "home-nas", "allowed_prefixes": ["198.51.100.0/24"]})),
        c(Kind::EgressRule, json!({"id": "r20", "priority": 20, "match": ["10.20.0.0/16"], "via": ["office-router", "office-router2"], "apply_to": [{"kind": "all"}], "on_failure": "next"})),
        c(Kind::EgressRule, json!({"id": "r30", "priority": 30, "match": ["198.51.100.10/32"], "via": ["home-nas"], "apply_to": [{"kind": "group", "id": "admin"}], "on_failure": "block"})),
    ]
}

fn r10() -> Value {
    json!({"id": "r10", "priority": 10, "match": ["203.0.113.0/24"], "via": ["exit-gw"], "apply_to": [{"kind": "group", "id": "dev"}], "on_failure": "block"})
}

fn setup() -> (Arc<DirectoryStore>, Router) {
    let store = Arc::new(DirectoryStore::open_with_today(Store::open(":memory:").unwrap(), today()).unwrap());
    store.apply(&admin(), &base_changes(), None).unwrap();
    let app = router(ApiState { store: store.clone(), engine: Arc::new(Engine), devices: Arc::new(Devices), auth: Arc::new(HeaderAuth) });
    (store, app)
}

async fn call(app: &Router, method: &str, uri: &str, role: Option<&str>, body: Option<Value>) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(r) = role {
        req = req.header("x-test-role", r);
    }
    let req = match body {
        Some(b) => req.header("content-type", "application/json").body(Body::from(b.to_string())).unwrap(),
        None => req.body(Body::empty()).unwrap(),
    };
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = to_bytes(res.into_body(), 1 << 22).await.unwrap();
    let v = if bytes.is_empty() { Value::Null } else { serde_json::from_slice(&bytes).unwrap() };
    (status, v)
}

#[tokio::test]
async fn auth_is_required_and_read_only_is_enforced() {
    let (_, app) = setup();
    assert_eq!(call(&app, "GET", "/api/v1/directory/sites", None, None).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(call(&app, "GET", "/api/v1/directory/sites", Some("user"), None).await.0, StatusCode::FORBIDDEN);
    assert_eq!(call(&app, "GET", "/api/v1/directory/sites", Some("viewer"), None).await.0, StatusCode::OK);
    let site = json!({"id": "office", "name": "사무실"});
    let (s, v) = call(&app, "POST", "/api/v1/directory/sites", Some("viewer"), Some(site.clone())).await;
    assert_eq!((s, v["code"].as_str()), (StatusCode::FORBIDDEN, Some("forbidden")));
    // 읽기 전용이어도 미리보기와 시뮬레이터는 된다.
    let (s, _) = call(&app, "POST", "/api/v1/directory/changes/preview", Some("viewer"), Some(json!({"changes": []}))).await;
    assert_eq!(s, StatusCode::OK);
    let (s, v) = call(&app, "POST", "/api/v1/directory/sites", Some("admin"), Some(site)).await;
    assert_eq!(s, StatusCode::CREATED);
    assert_eq!(v["item"]["name"], "사무실");
}

#[tokio::test]
async fn crud_pagination_and_conflicts() {
    let (store, app) = setup();
    for i in 0..60 {
        let (s, _) = call(&app, "POST", "/api/v1/directory/sites", Some("admin"), Some(json!({"id": format!("site-{i:02}")}))).await;
        assert_eq!(s, StatusCode::CREATED);
    }
    let (_, v) = call(&app, "GET", "/api/v1/directory/sites", Some("admin"), None).await;
    assert_eq!((v["items"].as_array().unwrap().len(), v["total"].as_u64(), v["limit"].as_u64()), (50, Some(60), Some(50)));
    let (_, v) = call(&app, "GET", "/api/v1/directory/sites?offset=55&limit=10", Some("admin"), None).await;
    assert_eq!(v["items"].as_array().unwrap().len(), 5);
    let (_, v) = call(&app, "GET", "/api/v1/directory/sites?q=SITE-0", Some("admin"), None).await;
    assert_eq!(v["total"], 10);

    let (s, v) = call(&app, "POST", "/api/v1/directory/sites", Some("admin"), Some(json!({"id": "site-00"}))).await;
    assert_eq!((s, v["code"].as_str()), (StatusCode::CONFLICT, Some("already_exists")));
    let (s, _) = call(&app, "GET", "/api/v1/directory/sites/nope", Some("admin"), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, v) = call(&app, "PUT", "/api/v1/directory/sites/site-01", Some("admin"), Some(json!({"name": "바뀜"}))).await;
    assert_eq!((s, v["item"]["id"].as_str(), v["item"]["name"].as_str()), (StatusCode::OK, Some("site-01"), Some("바뀜")));
    let (s, _) = call(&app, "PUT", "/api/v1/directory/sites/site-01", Some("admin"), Some(json!({"id": "other"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // 세대 확인(낙관적 동시성).
    let gen = store.generation();
    let (s, v) = call(&app, "DELETE", &format!("/api/v1/directory/sites/site-02?expected_generation={}", gen - 1), Some("admin"), None).await;
    assert_eq!((s, v["code"].as_str()), (StatusCode::CONFLICT, Some("generation_mismatch")));
    let (s, v) = call(&app, "DELETE", &format!("/api/v1/directory/sites/site-02?expected_generation={gen}"), Some("admin"), None).await;
    assert_eq!((s, v["generation"].as_u64()), (StatusCode::OK, Some(gen + 1)));

    // 서브넷이 걸린 사이트는 지울 수 없다.
    call(&app, "POST", "/api/v1/directory/subnets", Some("admin"), Some(json!({"id": "lan", "site_id": "site-03", "cidr": "10.20.0.0/16"}))).await;
    let (s, v) = call(&app, "DELETE", "/api/v1/directory/sites/site-03", Some("admin"), None).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(v["details"]["errors"][0]["kind"], "subnet");
}

#[tokio::test]
async fn egress_rule_beyond_node_cap_is_rejected() {
    let (store, app) = setup();
    let gen = store.generation();
    let mut bad = r10();
    bad["match"] = json!(["203.0.0.0/16"]);
    let (s, v) = call(&app, "POST", "/api/v1/directory/egress-rules", Some("admin"), Some(bad)).await;
    assert_eq!((s, v["code"].as_str()), (StatusCode::UNPROCESSABLE_ENTITY, Some("validation_failed")));
    let err = &v["details"]["errors"][0];
    assert_eq!((err["kind"].as_str(), err["field"].as_str()), (Some("egress_rule"), Some("match")));
    assert!(err["message"].as_str().unwrap().contains("허용 범위"));
    assert_eq!(store.generation(), gen, "거부되면 세대가 오르지 않는다");

    let mut host_bits = r10();
    host_bits["match"] = json!(["203.0.113.7/24"]);
    let (s, v) = call(&app, "POST", "/api/v1/directory/egress-rules", Some("admin"), Some(host_bits)).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(v["details"]["errors"][0]["message"].as_str().unwrap().contains("203.0.113.0/24로 쓰세요"));

    let mut everything = r10();
    everything["match"] = json!(["0.0.0.0/0"]);
    assert_eq!(call(&app, "POST", "/api/v1/directory/egress-rules", Some("admin"), Some(everything)).await.0, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn overlap_warning_is_returned_on_save() {
    let (_, app) = setup();
    let wide = json!({"id": "r21", "priority": 20, "match": ["10.0.0.0/8"], "via": ["office-router2"], "apply_to": [{"kind": "all"}]});
    let (s, v) = call(&app, "POST", "/api/v1/directory/egress-rules", Some("admin"), Some(wide)).await;
    assert_eq!(s, StatusCode::CREATED);
    let w = v["warnings"].as_array().unwrap();
    assert_eq!(w.len(), 1);
    assert_eq!(w[0]["code"], "egress_overlap");
    assert!(w[0]["message"].as_str().unwrap().contains("'r20'이(가) 이깁니다"));
    let (_, v) = call(&app, "GET", "/api/v1/directory/check", Some("admin"), None).await;
    assert_eq!(v["warnings"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn group_preview_shows_members_and_error_positions() {
    let (_, app) = setup();
    let (_, v) = call(&app, "POST", "/api/v1/directory/groups/preview", Some("admin"), Some(json!({"match": "dept == \"개발\"", "id": "dev"}))).await;
    assert_eq!(v["valid"], true);
    assert_eq!(v["members"], json!(["alice", "carol"]));
    assert_eq!(v["added"], json!(["carol"]), "vpn 역할 조건을 빼면 carol이 새로 든다");
    assert_eq!(v["removed"], json!([]));
    assert_eq!(v["available_attributes"], json!(["dept"]));

    let (_, v) = call(&app, "POST", "/api/v1/directory/groups/preview", Some("admin"), Some(json!({"match": "dept == \"개발\" and"}))).await;
    assert_eq!(v["valid"], false);
    assert_eq!((v["error"]["start"].as_u64(), v["error"]["end"].as_u64()), (Some(16), Some(17)));

    let (_, v) = call(&app, "GET", "/api/v1/directory/groups/dev/members", Some("admin"), None).await;
    assert_eq!(v["items"][0]["sub"], "alice");
    assert_eq!(v["total"], 1);

    // 잘못된 식은 저장되지 않고 위치가 함께 온다.
    let (s, v) = call(&app, "PUT", "/api/v1/directory/groups/dev", Some("admin"), Some(json!({"match": "dept = 1"}))).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(v["details"]["errors"][0]["expr_error"]["start"], 5);
}

#[tokio::test]
async fn change_preview_diff_then_apply() {
    let (store, app) = setup();
    let gen = store.generation();
    let req = json!({"changes": [{"op": "create", "kind": "egress_rule", "data": r10()}]});
    let (s, v) = call(&app, "POST", "/api/v1/directory/changes/preview", Some("admin"), Some(req.clone())).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["valid"], true);
    assert_eq!(v["base_generation"], gen);
    // 영향: alice(dev)와 exit-gw(출구 허용, 피어).
    assert_eq!(v["policy"]["affected"], 2);
    let groups = v["policy"]["groups"].as_array().unwrap();
    let lines: Vec<String> = groups.iter().flat_map(|g| g["lines"].as_array().unwrap().iter().map(|l| l.as_str().unwrap().to_string())).collect();
    assert!(lines.contains(&"+ 203.0.113.0/24 → exit-gw 로 나감 (규칙 r10, 장애 시 block)".to_string()), "{lines:?}");
    assert!(lines.contains(&"+ 출구 허용: alice-laptop(100.64.0.10/32) → 203.0.113.0/24 대신 내보냄 (규칙 r10)".to_string()), "{lines:?}");
    assert_eq!(store.generation(), gen, "미리보기는 저장하지 않는다");

    // 그대로 적용.
    let mut apply = req;
    apply["expected_generation"] = json!(gen);
    let (s, v) = call(&app, "POST", "/api/v1/directory/changes/apply", Some("admin"), Some(apply.clone())).await;
    assert_eq!((s, v["generation"].as_u64()), (StatusCode::OK, Some(gen + 1)));
    // 같은 세대로 다시 적용하면 충돌.
    assert_eq!(call(&app, "POST", "/api/v1/directory/changes/apply", Some("admin"), Some(apply)).await.0, StatusCode::CONFLICT);

    // 사용자 비활성화 미리보기: 소속 변화와 잃는 경로.
    let req = json!({"changes": [{"op": "upsert", "kind": "user", "data": {"sub": "alice", "roles": ["vpn"], "attributes": {"dept": "개발"}, "active": false}}]});
    let (_, v) = call(&app, "POST", "/api/v1/directory/changes/preview", Some("admin"), Some(req)).await;
    assert_eq!(v["membership"], json!([{"group": "dev", "added": [], "removed": ["alice"]}]));
    let alice = v["policy"]["devices"].as_array().unwrap().iter().find(|d| d["device_id"] == "alice-laptop").unwrap();
    assert!(alice["added"].as_array().unwrap().is_empty());
    assert!(alice["removed"].as_array().unwrap().iter().any(|i| i["kind"] == "route" && i["rule_id"] == "r10"));

    // 잘못된 변경은 미리보기에서 오류로 나온다.
    let (_, v) = call(&app, "POST", "/api/v1/directory/changes/preview", Some("admin"), Some(json!({"changes": [{"op": "delete", "kind": "egress_node", "id": "exit-gw"}]}))).await;
    assert_eq!(v["valid"], false);
    assert!(v["errors"][0]["message"].as_str().unwrap().contains("'exit-gw'"));
}

#[tokio::test]
async fn simulator_endpoint() {
    let (store, app) = setup();
    store.apply(&admin(), &[Change::Create { kind: Kind::EgressRule, data: r10() }], None).unwrap();
    let (s, v) = call(&app, "POST", "/api/v1/directory/simulate", Some("admin"), Some(json!({"device_id": "alice-laptop", "dst": "203.0.113.25"}))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!((v["decision"]["kind"].as_str(), v["decision"]["node_id"].as_str()), (Some("via"), Some("exit-gw")));
    assert_eq!(v["fallback"][0]["on_down"], "차단");
    let (_, v) = call(&app, "POST", "/api/v1/directory/simulate", Some("admin"), Some(json!({"device_id": "bob-laptop", "dst": "203.0.113.25"}))).await;
    assert_eq!(v["decision"]["kind"], "direct");
    assert_eq!(v["rules"][0]["outcome"], "not_applied");
    let (s, _) = call(&app, "POST", "/api/v1/directory/simulate", Some("admin"), Some(json!({"device_id": "ghost", "dst": "1.1.1.1"}))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn generation_audit_persistence_and_provider() {
    let dir = std::env::temp_dir().join(format!("mesh-directory-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("dir.db");
    let _ = std::fs::remove_file(&path);

    let store = Arc::new(DirectoryStore::open_with_today(Store::open(&path).unwrap(), today()).unwrap());
    let mut rx = store.subscribe();
    assert_eq!(store.generation(), 0);
    let r = store.apply(&admin(), &base_changes(), None).unwrap();
    assert_eq!(r.generation, 1);
    assert!(rx.has_changed().unwrap());
    assert_eq!(*rx.borrow_and_update(), 1);
    // 바뀐 것이 없으면 세대를 올리지 않는다.
    let again = store.apply(&admin(), &[Change::Upsert { kind: Kind::EgressRule, data: json!({"id": "r30", "priority": 30, "match": ["198.51.100.10/32"], "via": ["home-nas"], "apply_to": [{"kind": "group", "id": "admin"}], "on_failure": "block"}) }], None).unwrap();
    assert!(again.changed.is_empty());
    assert_eq!(again.generation, 1);
    assert!(!rx.has_changed().unwrap());

    store.apply(&admin(), &[Change::Create { kind: Kind::EgressRule, data: r10() }], None).unwrap();
    let (entries, total) = store.audit(0, 50, Some("egress_rule"), Some("r10")).unwrap();
    assert_eq!(total, 1);
    assert_eq!((entries[0].actor.as_str(), entries[0].action.as_str(), entries[0].generation), ("admin@example.com", "create", 2));
    assert!(entries[0].before.is_none());
    assert_eq!(entries[0].after.as_ref().unwrap()["via"], json!(["exit-gw"]));

    // PolicyProvider로 꽂으면 세대와 결과가 따라온다.
    let provider = PolicyService::new(SharedDirectory(store.clone()));
    assert_eq!(provider.generation(), 2);
    let devices = Devices.devices();
    assert_eq!(provider.compile_for(&devices[0], &devices).egress_routes.len(), 2);

    // 다시 열면 같은 상태.
    let snap = store.snapshot();
    drop(provider);
    drop(store);
    let reopened = DirectoryStore::open_with_today(Store::open(&path).unwrap(), today()).unwrap();
    assert_eq!(reopened.generation(), 2);
    assert_eq!(*reopened.snapshot(), *snap);
    let err = reopened.apply(&admin(), &[Change::Delete { kind: Kind::Group, id: "dev".into() }], None).unwrap_err();
    assert!(matches!(err, DirError::Invalid(_)));
    drop(reopened);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn audit_endpoint_pages_newest_first() {
    let (_, app) = setup();
    let (s, v) = call(&app, "GET", "/api/v1/directory/audit?limit=3", Some("admin"), None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["total"], base_changes().len());
    assert_eq!(v["items"].as_array().unwrap().len(), 3);
    assert!(v["items"][0]["seq"].as_i64() > v["items"][1]["seq"].as_i64());
    assert_eq!(call(&app, "GET", "/api/v1/directory/audit?kind=bogus", Some("admin"), None).await.0, StatusCode::BAD_REQUEST);
}
