use super::*;
use crate::config::ServerConfig;
use axum::body::Body;
use axum::http::{header, Request};
use futures_util::future::BoxFuture;
use futures_util::StreamExt as _;
use mesh_directory::{Change, Kind};
use mesh_proto::control::{Os, RegisterRequest};
use mesh_proto::keys::NodeKey;
use tower::ServiceExt as _;

/// 시험용 인증: `Bearer admin`은 관리자, `Bearer ro`는 읽기 전용, 나머지는 로그인 안 됨.
struct FakeAuth;

impl AdminAuth for FakeAuth {
    fn authenticate<'a>(&'a self, headers: &'a HeaderMap) -> BoxFuture<'a, Result<Actor, AuthError>> {
        Box::pin(async move {
            match headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
                Some("Bearer admin") => Ok(Actor { id: "admin".into(), name: "관리자".into(), read_only: false }),
                Some("Bearer ro") => Ok(Actor { id: "ro".into(), name: "읽기".into(), read_only: true }),
                _ => Err(AuthError::Unauthenticated),
            }
        })
    }
}

struct Fixture {
    server: Server,
    dir: std::path::PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.shutdown();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn user(sub: &str) -> mesh_common::UserInfo {
    mesh_common::UserInfo {
        sub: sub.into(),
        username: sub.into(),
        name: format!("{sub} 님"),
        email: String::new(),
        department: String::new(),
        roles: vec![],
        attributes: Default::default(),
    }
}

/// 서버 하나와 기기 둘(alice-mac, bob-pc). alice-mac은 출구 노드 gw다.
async fn fixture(name: &str) -> (Fixture, Router, Vec<String>) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = std::env::temp_dir().join(format!("kms-console-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let server = Server::build(ServerConfig { data_dir: dir.clone(), ..Default::default() }).await.unwrap();
    let mut ids = vec![];
    for (i, (sub, host)) in [("alice", "alice-mac"), ("bob", "bob-pc")].into_iter().enumerate() {
        let (tok, _) = server.identity.issue_tokens_for_test(&user(sub), "mesh-agent").await.unwrap();
        let r = server
            .control
            .register(
                &tok,
                RegisterRequest {
                    protocol_version: mesh_proto::PROTOCOL_VERSION,
                    node_key: NodeKey([i as u8 + 1; 32]),
                    old_node_key: None,
                    hostname: host.into(),
                    os: Os::Macos,
                    os_version: String::new(),
                    agent_version: "test".into(),
                    requested_tags: vec![],
                },
            )
            .await
            .unwrap();
        ids.push(r.device_id);
    }
    server
        .directory
        .apply(
            &Actor::system("test"),
            &[Change::Create {
                kind: Kind::EgressNode,
                data: json!({"id": "gw", "device": ids[0], "allowed_prefixes": ["203.0.113.0/24"]}),
            }],
            None,
        )
        .unwrap();
    let app = router(ConsoleState {
        control: server.control.clone(),
        directory: server.directory.clone(),
        auth: Arc::new(FakeAuth),
        poll: Duration::from_millis(20),
    });
    (Fixture { server, dir }, app, ids)
}

async fn call(app: &Router, method: &str, path: &str, token: Option<&str>) -> (StatusCode, serde_json::Value) {
    let mut r = Request::builder().method(method).uri(path);
    if let Some(t) = token {
        r = r.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    let res = app.clone().oneshot(r.body(Body::empty()).unwrap()).await.unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn 인증_없으면_401_읽기전용은_쓰기_403() {
    let (_f, app, ids) = fixture("auth").await;
    for p in ["/api/v1/console/summary", "/api/v1/console/devices", "/api/v1/console/events"] {
        let (s, b) = call(&app, "GET", p, None).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{p}");
        assert_eq!(b["code"], "unauthorized");
        assert_eq!(call(&app, "GET", p, Some("nope")).await.0, StatusCode::UNAUTHORIZED, "{p}");
    }
    assert_eq!(call(&app, "GET", "/api/v1/console/devices", Some("ro")).await.0, StatusCode::OK);
    let del = format!("/api/v1/console/devices/{}", ids[1]);
    assert_eq!(call(&app, "DELETE", &del, Some("ro")).await.0, StatusCode::FORBIDDEN);
    assert_eq!(call(&app, "POST", "/api/v1/console/users/bob/expire", Some("ro")).await.0, StatusCode::FORBIDDEN);
    assert_eq!(call(&app, "DELETE", &del, None).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn 기기_목록과_상세() {
    let (_f, app, ids) = fixture("list").await;
    let (s, b) = call(&app, "GET", "/api/v1/console/devices", Some("admin")).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["total"], 2);
    let names: Vec<_> = b["items"].as_array().unwrap().iter().map(|d| d["name"].as_str().unwrap().to_string()).collect();
    assert_eq!(names, ["alice-mac", "bob-pc"], "이름 순");
    let alice = &b["items"][0];
    assert_eq!(alice["user_sub"], "alice");
    assert_eq!(alice["user_name"], "alice 님", "기준정보 표시 이름");
    assert_eq!(alice["user_active"], true);
    assert_eq!(alice["egress_nodes"], json!(["gw"]));
    assert!(alice["addresses"][0].as_str().unwrap().contains('/'));
    assert_eq!(alice["os"], "macos");

    // 검색과 페이지
    let (_, b) = call(&app, "GET", "/api/v1/console/devices?q=BOB", Some("admin")).await;
    assert_eq!(b["total"], 1);
    assert_eq!(b["items"][0]["name"], "bob-pc");
    let (_, b) = call(&app, "GET", "/api/v1/console/devices?offset=1&limit=1", Some("admin")).await;
    assert_eq!((b["total"].as_u64(), b["items"].as_array().unwrap().len()), (Some(2), 1));
    assert_eq!(b["items"][0]["name"], "bob-pc");

    let (s, d) = call(&app, "GET", &format!("/api/v1/console/devices/{}", ids[1]), Some("admin")).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(d["name"], "bob-pc");
    assert_eq!(call(&app, "GET", "/api/v1/console/devices/none", Some("admin")).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn 기기_삭제와_사용자_만료() {
    let (f, app, ids) = fixture("write").await;
    let del = format!("/api/v1/console/devices/{}", ids[1]);
    assert_eq!(call(&app, "DELETE", &del, Some("admin")).await.0, StatusCode::NO_CONTENT);
    assert_eq!(call(&app, "DELETE", &del, Some("admin")).await.0, StatusCode::NOT_FOUND, "두 번째는 없음");
    assert_eq!(f.server.control.devices().len(), 1);

    let (s, b) = call(&app, "POST", "/api/v1/console/users/alice/expire", Some("admin")).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["expired"], 1);
    assert!(f.server.control.devices().is_empty(), "만료한 기기는 활성 목록에서 빠짐");
    let (_, b) = call(&app, "POST", "/api/v1/console/users/alice/expire", Some("admin")).await;
    assert_eq!(b["expired"], 0, "이미 만료");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn 대시보드_요약() {
    let (_f, app, _) = fixture("summary").await;
    let (s, b) = call(&app, "GET", "/api/v1/console/summary", Some("ro")).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["devices"]["total"], 2);
    assert_eq!(b["users"]["total"], 2, "등록한 사용자가 기준정보에 반영됨");
    assert_eq!(b["egress_nodes"][0]["id"], "gw");
    assert_eq!(b["egress_nodes"][0]["device_name"], "alice-mac");
    assert_eq!(b["egress_nodes"][0]["registered"], true);
    assert!(b["generation"].as_u64().unwrap() >= 1);
    assert!(b["recent"].as_array().unwrap().iter().any(|e| e["entity_id"] == "gw"), "최근 변경에 출구 노드 생성");
    assert!(b["warnings"].is_array());
}

/// 스트림을 읽어 `want`가 나올 때까지 `text`에 붙인다(5초 제한).
async fn read_until(body: &mut axum::body::BodyDataStream, text: &mut String, want: &str) {
    tokio::time::timeout(Duration::from_secs(5), async {
        while !text.contains(want) {
            let chunk = body.next().await.expect("스트림 계속").unwrap();
            text.push_str(&String::from_utf8_lossy(&chunk));
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{want}를 받지 못함: {text}"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn 실시간_이벤트() {
    let (f, app, ids) = fixture("sse").await;
    let res = app
        .clone()
        .oneshot(Request::get("/api/v1/console/events").header(header::AUTHORIZATION, "Bearer admin").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert!(res.headers()[header::CONTENT_TYPE].to_str().unwrap().starts_with("text/event-stream"));
    let mut body = res.into_body().into_data_stream();
    let mut text = String::new();
    read_until(&mut body, &mut text, "event: ready").await;
    assert!(text.contains(r#""total":2"#), "{text}");

    // 기기를 지우면 devices 이벤트에 removed로 온다.
    f.server.control.remove_device(&ids[1]).unwrap();
    read_until(&mut body, &mut text, "event: devices").await;
    assert!(text.contains(&format!(r#""removed":["{}"]"#, ids[1])), "{text}");

    // 기준정보가 바뀌면 generation 이벤트.
    f.server
        .directory
        .apply(&Actor::system("test"), &[Change::Create { kind: Kind::Group, data: json!({"id": "g", "match": "true"}) }], None)
        .unwrap();
    read_until(&mut body, &mut text, "event: generation").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn 통합_서버에서는_관리자_토큰이_필요하다() {
    let (f, _, _) = fixture("wired").await;
    let app = f.server.router();
    assert_eq!(call(&app, "GET", "/api/v1/console/devices", None).await.0, StatusCode::UNAUTHORIZED);
    // 사용자 SSO 토큰은 관리자 토큰이 아니다.
    let (tok, _) = f.server.identity.issue_tokens_for_test(&user("alice"), "mesh-agent").await.unwrap();
    let (s, _) = call(&app, "GET", "/api/v1/console/devices", Some(&tok)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // 콘솔 API 밖의 없는 경로는 여전히 콘솔(SPA)이 받는다.
    let res = app.oneshot(Request::get("/devices").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
}
