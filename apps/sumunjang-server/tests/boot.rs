//! 임시 디렉터리에서 서버를 조립해 SSO 경로와 서버 정보가 한 라우터로 응답하는지 확인한다.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use sumunjang_server::{config::ServerConfig, Server};
use tower::ServiceExt;

#[tokio::test]
async fn boots_with_identity_and_info() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = std::env::temp_dir().join(format!("kms-boot-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let config = ServerConfig { data_dir: dir.clone(), ..Default::default() };
    let server = Server::build(config).await.expect("build");
    let app = server.router();

    let res = app
        .clone()
        .oneshot(Request::get("/api/v1/server/info").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res.into_body(), 1 << 16).await.unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["protocol_version"], mesh_proto::PROTOCOL_VERSION);

    let res = app
        .oneshot(Request::get("/.well-known/openid-configuration").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(v["claims_supported"].as_array().unwrap().iter().any(|c| c == "groups"));
    assert_eq!(v["code_challenge_methods_supported"], serde_json::json!(["S256"]));

    assert!(server.identity.verify_access_token("not-a-jwt").is_err());
    assert!(dir.join("identity/keys").exists() && dir.join("mesh.db").exists());
    server.shutdown();
    drop(server);
    std::fs::remove_dir_all(&dir).unwrap();
}
