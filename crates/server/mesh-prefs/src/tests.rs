use super::*;
use axum::body::Body;
use axum::http::Request;
use serde_json::{json, Value};
use tower::ServiceExt;

/// 토큰 "a" → 사용자 alice, "b" → bob, 나머지는 거부.
struct Tokens;

impl PrefsAuth for Tokens {
    fn authenticate(&self, t: &str) -> Result<String, PrefsAuthError> {
        match t {
            "a" => Ok("alice".into()),
            "b" => Ok("bob".into()),
            _ => Err(PrefsAuthError { status: 401, code: "unauthorized".into(), message: "x".into() }),
        }
    }
}

fn app() -> Router {
    let store = Arc::new(PrefsStore::open(Store::open(":memory:").unwrap()).unwrap());
    router(PrefsState { store, auth: Arc::new(Tokens) })
}

async fn call(app: &Router, method: &str, kind: &str, token: Option<&str>, body: Option<Value>) -> (u16, Value) {
    let mut b = Request::builder().method(method).uri(format!("/api/v1/me/prefs/{kind}"));
    if let Some(t) = token {
        b = b.header("authorization", format!("Bearer {t}"));
    }
    let req = match body {
        Some(v) => b.header("content-type", "application/json").body(Body::from(v.to_string())).unwrap(),
        None => b.body(Body::empty()).unwrap(),
    };
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status().as_u16();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test]
async fn get_put_conflict_and_isolation() {
    let app = app();
    // 처음에는 빈 문서(판 0).
    let (st, doc) = call(&app, "GET", "routes", Some("a"), None).await;
    assert_eq!(st, 200);
    assert_eq!((doc["revision"].as_u64(), &doc["data"]), (Some(0), &Value::Null));

    let rules = json!({"items": [{"prefix": "10.1.0.0/16", "via": "forti:office"}]});
    let (st, doc) = call(&app, "PUT", "routes", Some("a"), Some(json!({"base_revision": 0, "data": rules}))).await;
    assert_eq!(st, 200, "{doc}");
    assert_eq!(doc["revision"], 1);
    assert!(doc["updated_at"].as_i64().unwrap() > 0);

    // 다른 기기가 옛 판으로 쓰면 409와 지금 문서.
    let (st, cur) = call(&app, "PUT", "routes", Some("a"), Some(json!({"base_revision": 0, "data": {"items": []}}))).await;
    assert_eq!(st, 409);
    assert_eq!(cur["revision"], 1);
    assert_eq!(cur["data"], rules);

    // 다른 사용자, 다른 종류는 따로다.
    let (_, doc) = call(&app, "GET", "routes", Some("b"), None).await;
    assert_eq!(doc["revision"], 0);
    let (_, doc) = call(&app, "GET", "vpn_profiles", Some("a"), None).await;
    assert_eq!(doc["revision"], 0);
}

#[tokio::test]
async fn rejects_bad_auth_kind_secret_and_size() {
    let app = app();
    assert_eq!(call(&app, "GET", "routes", None, None).await.0, 401);
    assert_eq!(call(&app, "GET", "routes", Some("zzz"), None).await.0, 401);
    assert_eq!(call(&app, "GET", "anything", Some("a"), None).await.0, 404);

    // 비밀이 든 내용은 저장하지 않는다. 표시용 불리언·빈 값은 괜찮다.
    let bad = json!({"base_revision": 0, "data": {"items": [{"name": "o", "settings": {"Password": "x"}}]}});
    let (st, e) = call(&app, "PUT", "vpn_profiles", Some("a"), Some(bad)).await;
    assert_eq!(st, 400);
    assert!(e["message"].as_str().unwrap().contains("items[0].settings.Password"), "{e}");
    let ok = json!({"base_revision": 0, "data": {"items": [{"name": "o", "has_password": true, "vpn_key": ""}]}});
    assert_eq!(call(&app, "PUT", "vpn_profiles", Some("a"), Some(ok)).await.0, 200);

    let big = "x".repeat(MAX_DOC_BYTES);
    let (st, _) = call(&app, "PUT", "routes", Some("a"), Some(json!({"base_revision": 0, "data": {"n": big}}))).await;
    assert!(st == 413 || st == 400, "{st}");
    assert_eq!(call(&app, "GET", "routes", Some("a"), None).await.1["revision"], 0);
}

#[test]
fn secret_keys() {
    for k in ["password", "private_key", "PrivateKey", "auth-key", "preshared_key", "tunnel_key", "access_token"] {
        assert!(find_secret(&json!({ k: "v" })).is_some(), "{k}");
    }
    assert!(find_secret(&json!({"name": "a", "server": "b", "routes": ["10.0.0.0/8"]})).is_none());
}
