//! 통합 서버를 `mesh-edge`로 띄워 공개 리스너와 tailnet 리스너가 경로를 제대로 나누는지 실제 TLS로 확인한다
//! (설계 3.9: 공개 리스너에는 관리 경로를 등록하지 않는다). 외부 네트워크 없이 127.0.0.1만 쓴다.

use sumunjang_server::{config::ServerConfig, public_filter, Server};
use mesh_edge::{CertConfig, CertMode, Edge, EdgeConfig, EdgeRouters, SelfSignedConfig};
use reqwest::{Client, StatusCode};
use std::net::SocketAddr;

fn https(pem: &str) -> Client {
    Client::builder()
        .use_rustls_tls()
        .add_root_certificate(reqwest::Certificate::from_pem(pem.as_bytes()).unwrap())
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

/// 공개 리스너에서 404여야 하는 경로: 기계끼리 쓰는 경로와 필터를 돌아가려는 시도.
const ADMIN_PATHS: &[(&str, &str)] = &[
    ("GET", "/admin"),
    ("GET", "/scim/v2/Users"),
    ("GET", "/SCIM/v2/Users"),
    ("GET", "/metrics"),
    ("POST", "/mock-external-idp/issue-jwt"),
    // 경로 조작으로 필터를 돌아가려는 시도
    ("GET", "/oauth2/../scim/v2/Users"),
    ("GET", "/oauth2/%2e%2e/metrics"),
    ("GET", "/api/v1/mesh/..%2f..%2fmetrics"),
    ("GET", "//metrics"),
    ("GET", "/health/../scim/v2/Users"),
];

/// 공개 경로: 공개 리스너에서 응답해야 한다(상태 코드는 핸들러 몫, 404만 아니면 된다).
const PUBLIC_PATHS: &[&str] = &[
    "/",
    "/login",
    "/download",
    "/users",
    "/api/v1/downloads",
    "/api/admin/init-status",
    "/health",
    "/.well-known/openid-configuration",
    "/.well-known/jwks.json",
    "/sso/portal",
    "/api/v1/server/info",
];

async fn status(c: &Client, method: &str, base: &str, path: &str) -> StatusCode {
    // reqwest(url)는 `..`를 미리 정규화하므로 그대로 보내려고 원문 URL을 쓰지 않고 경로를 붙인다.
    let url = format!("{base}{path}");
    let req = match method {
        "POST" => c.post(&url).header("content-type", "application/json").body("{}"),
        _ => c.get(&url),
    };
    req.send().await.unwrap_or_else(|e| panic!("{method} {path}: {e}")).status()
}

#[tokio::test]
async fn public_listener_hides_admin_paths_and_tailnet_serves_console() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = std::env::temp_dir().join(format!("kms-edge-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let local0: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let edge_cfg = EdgeConfig {
        public_bind: local0,
        tailnet_bind: Some(local0),
        cert: CertConfig {
            mode: CertMode::SelfSigned,
            self_signed: SelfSignedConfig { names: vec!["127.0.0.1".into(), "localhost".into()] },
            ..Default::default()
        },
        ..Default::default()
    };
    let config = ServerConfig { data_dir: dir.clone(), edge: Some(edge_cfg.clone()), ..Default::default() };
    let server = Server::build(config).await.expect("build");

    let edge = Edge::new(edge_cfg, &dir).await.unwrap();
    let pem = edge.self_signed_cert_pem().unwrap().to_string();
    let h = edge
        .start(EdgeRouters { public: server.public_router(), tailnet: Some(server.router()) })
        .await
        .unwrap();
    let public = format!("https://localhost:{}", h.public_addr().port());
    let mut tailnet_addr = None;
    for _ in 0..50 {
        tailnet_addr = h.tailnet_addr();
        if tailnet_addr.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let tailnet = format!("https://localhost:{}", tailnet_addr.expect("tailnet 리스너").port());
    let c = https(&pem);

    // 1) 공개 리스너: 관리 경로는 전부 404.
    for (m, p) in ADMIN_PATHS {
        assert_eq!(status(&c, m, &public, p).await, StatusCode::NOT_FOUND, "공개 리스너 {m} {p}는 404여야 한다");
    }
    // 2) 공개 리스너: 공개 경로는 열린다.
    for p in PUBLIC_PATHS {
        let s = status(&c, "GET", &public, p).await;
        assert_ne!(s, StatusCode::NOT_FOUND, "공개 리스너 {p}가 열려야 한다");
        assert!(s.is_success(), "공개 리스너 {p}: {s}");
    }
    // 관리 API도 공개 리스너에 있지만 토큰 없이는 401이다(게이트웨이 주소 하나로 로그인한다).
    assert_eq!(status(&c, "GET", &public, "/api/v1/console/summary").await, StatusCode::UNAUTHORIZED);
    assert_eq!(status(&c, "GET", &public, "/api/admin/config").await, StatusCode::UNAUTHORIZED);
    assert_eq!(status(&c, "POST", &public, "/api/admin/session").await, StatusCode::UNAUTHORIZED);
    // 예전 사용자 로그인 화면은 하나뿐인 로그인 화면으로 넘긴다(앱의 PKCE 인자는 그대로).
    let res = c.get(format!("{public}/sso/login?client_id=sumunjang-app&state=x")).send().await.unwrap();
    assert_eq!(res.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(res.headers()["location"], "/login?client_id=sumunjang-app&state=x");
    // 제어 API는 공개 리스너에 있다(인증은 핸들러가 본다).
    assert_ne!(status(&c, "POST", &public, "/api/v1/mesh/register").await, StatusCode::NOT_FOUND);
    // 공개 리스너에도 보안 헤더가 붙는다.
    let res = c.get(format!("{public}/health")).send().await.unwrap();
    assert_eq!(res.headers()["x-content-type-options"], "nosniff");

    // 3) tailnet 리스너: 콘솔과 관리 API가 열린다.
    let res = c.get(format!("{tailnet}/")).send().await.unwrap();
    assert_eq!(res.status(), StatusCode::OK, "tailnet 리스너는 콘솔을 준다");
    assert!(res.headers()["content-type"].to_str().unwrap().starts_with("text/html"));
    assert_eq!(status(&c, "GET", &tailnet, "/users").await, StatusCode::OK, "SPA 경로");
    assert_eq!(status(&c, "GET", &tailnet, "/api/admin/init-status").await, StatusCode::OK);
    // 관리 API는 열려 있지만 토큰 없이는 401이다(경로가 있다는 뜻).
    assert_eq!(status(&c, "GET", &tailnet, "/api/v1/console/summary").await, StatusCode::UNAUTHORIZED);
    assert_eq!(status(&c, "GET", &tailnet, "/api/v1/directory/users").await, StatusCode::UNAUTHORIZED);
    assert_eq!(status(&c, "GET", &tailnet, "/api/admin/config").await, StatusCode::UNAUTHORIZED);
    // 로그인 경로도 tailnet에서만: 틀린 비밀번호는 401(OAuth 오류), 404가 아니다.
    let res = c
        .post(format!("{tailnet}/api/admin/login"))
        .json(&serde_json::json!({"username": "nobody", "password": "wrong-password"}))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    // `/admin`은 없다: tailnet 리스너에서도 404다(콘솔 SPA 대체로 빠지지 않는다).
    for p in ["/admin", "/admin/", "/admin/index.html"] {
        assert_eq!(status(&c, "GET", &tailnet, p).await, StatusCode::NOT_FOUND, "tailnet {p}");
    }
    // 사용자 SSO 화면 중 포털·동의 등은 그대로 있다.
    assert_eq!(status(&c, "GET", &tailnet, "/sso/portal").await, StatusCode::OK);
    // tailnet에도 공개 경로가 있다(콘솔 화면이 SSO 정보를 읽을 수 있게).
    assert_eq!(status(&c, "GET", &tailnet, "/health").await, StatusCode::OK);

    h.shutdown().await;
    server.shutdown();
    drop(server);
    std::fs::remove_dir_all(&dir).ok();
}

/// 공개 리스너: 로그인·내려받기·콘솔은 열고, SCIM·지표만 tailnet에 남긴다.
#[test]
fn public_filter_keeps_machine_paths_on_tailnet() {
    let filter = public_filter();
    for p in ["/scim/v2/Users", "/metrics", "/mock-external-idp/issue-jwt"] {
        assert!(!filter.allows(p), "{p}는 공개 리스너에 있으면 안 된다");
    }
    for p in ["/", "/login", "/download", "/api/admin/session", "/api/v1/console/summary", "/health", "/oauth2/v1/token", "/sso/login", "/api/v1/mesh/map", "/api/v1/me/desk", "/api/v1/downloads"] {
        assert!(filter.allows(p), "{p}는 공개 리스너에 있어야 한다");
    }
}
