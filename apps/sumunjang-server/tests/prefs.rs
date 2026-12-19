//! 개인 설정(`/api/v1/me/prefs/{kind}`): 실제 SSO access token으로 읽고 쓰고, 공개 리스너에서도 열리며,
//! 관리자가 비활성으로 바꾼 사용자는 거부한다.

use axum::body::Body;
use axum::http::Request;
use mesh_common::UserInfo;
use sumunjang_server::{config::ServerConfig, Server};
use mesh_directory::model::User;
use mesh_directory::{Actor, Change, Kind};
use serde_json::{json, Value};
use tower::ServiceExt;

fn user(sub: &str) -> UserInfo {
    UserInfo {
        sub: sub.into(),
        username: sub.into(),
        name: sub.into(),
        email: String::new(),
        department: String::new(),
        roles: vec![],
        attributes: Default::default(),
    }
}

async fn call(app: &axum::Router, method: &str, token: &str, body: Option<Value>) -> (u16, Value) {
    let b = Request::builder()
        .method(method)
        .uri(format!("{}/routes", mesh_proto::paths::ME_PREFS))
        .header("authorization", format!("Bearer {token}"));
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
async fn prefs_with_real_tokens() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = std::env::temp_dir().join(format!("kms-prefs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let server = Server::build(ServerConfig { data_dir: dir.clone(), ..Default::default() }).await.unwrap();
    let app = server.public_router();
    let (alice, id_token) = server.identity.issue_tokens_for_test(&user("alice"), "sumunjang-app").await.unwrap();

    // id token은 받지 않는다.
    assert_eq!(call(&app, "GET", &id_token, None).await.0, 401);

    let (st, doc) = call(&app, "GET", &alice, None).await;
    assert_eq!((st, doc["revision"].as_u64()), (200, Some(0)));
    let data = json!({"items": [{"prefix": "10.20.0.0/16", "via": "ts:home"}]});
    let (st, doc) = call(&app, "PUT", &alice, Some(json!({"base_revision": 0, "data": data}))).await;
    assert_eq!((st, doc["revision"].as_u64()), (200, Some(1)), "{doc}");
    assert_eq!(call(&app, "GET", &alice, None).await.1["data"], data);

    // 관리자가 비활성으로 바꾸면 거부한다(기본 거부).
    let mut u: User = server.directory.get("alice").expect("첫 호출 때 기준정보에 들어간다");
    u.active = false;
    server
        .directory
        .apply(&Actor::system("test"), &[Change::Upsert { kind: Kind::User, data: serde_json::to_value(&u).unwrap() }], None)
        .unwrap();
    assert_eq!(call(&app, "GET", &alice, None).await.0, 403);

    server.shutdown();
    drop(server);
    let _ = std::fs::remove_dir_all(&dir);
}
