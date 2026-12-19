//! 웹 콘솔 SSO 도구가 쓰는 관리 기능의 서버 쪽 시험(권한과 미리보기 → 확인), 그리고 `/admin` 화면이 없음.

use super::*;
use axum::body::Body;
use axum::extract::connect_info::MockConnectInfo;
use axum::http::Request;
use tower::ServiceExt as _;

struct Fx {
    id: Identity,
    app: Router,
    dir: std::path::PathBuf,
}

impl Drop for Fx {
    fn drop(&mut self) {
        self.id.shutdown();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn fixture(tag: &str) -> Fx {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let dir = std::env::temp_dir().join(format!("mesh-identity-tools-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let id = Identity::build(IdentityOptions {
        port: 4998,
        config_path: Some(dir.join("sso-config.json")),
        db_path: Some(dir.join("sso.db").to_string_lossy().into_owned()),
        key_dir: Some(dir.join("keys")),
        ..Default::default()
    })
    .await
    .unwrap();
    let table = id.state.db.current_config().password_reset.user_table;
    for (admin_id, role) in [("root", crate::dynamic_db::accounts::STORED_SUPER_ADMIN), ("ops", crate::dynamic_db::accounts::STORED_ADMIN)] {
        id.state
            .db
            .create_embedded_user(
                &table,
                &crate::dynamic_db::NewEmbeddedUser {
                    username: admin_id.into(),
                    password_hash: mesh_common::compute_hash_hex("argon2id", &format!("{}-{}", admin_id, Uuid::new_v4())).unwrap(),
                    name: admin_id.into(),
                    email: None,
                    department: None,
                    roles: vec![role.to_string()],
                },
            )
            .unwrap();
    }
    let app = id.router().layer(MockConnectInfo(SocketAddr::from(([127, 0, 0, 1], 50000))));
    Fx { id, app, dir }
}

/// 로그인 절차를 거친 것과 같은 정식 관리자 토큰(token_use=admin).
fn token(fx: &Fx, admin_id: &str, role: &str) -> String {
    let cfg = fx.id.state.db.current_config();
    let now = Utc::now().timestamp() as usize;
    let claims = JwtClaims {
        sub: admin_id.into(),
        iss: fx.id.state.issuer.clone(),
        aud: ADMIN_AUDIENCE.to_string(),
        exp: now + 600,
        iat: now,
        jti: Uuid::new_v4().to_string(),
        token_use: ADMIN_TOKEN_USE.to_string(),
        name: admin_id.into(),
        email: String::new(),
        department: String::new(),
        roles: vec![role.to_string(), "ADMIN".to_string()],
        attributes: BTreeMap::new(),
        nonce: None,
        sid: None,
        preferred_username: None,
        email_verified: None,
        groups: Vec::new(),
    };
    sign_admin_token(&cfg, &claims).unwrap()
}

async fn call(fx: &Fx, method: &str, path: &str, tok: Option<&str>, body: Option<Value>) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(path);
    if let Some(t) = tok {
        req = req.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    let req = match body {
        Some(b) => req.header(header::CONTENT_TYPE, "application/json").body(Body::from(b.to_string())),
        None => req.body(Body::empty()),
    }
    .unwrap();
    let res = fx.app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), 4 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

const NON_ADMIN: &str = "COALESCE(ROLES_CSV, '') NOT LIKE '%ADMIN%'";

fn emp_count(fx: &Fx) -> i64 {
    // 관리자도 계정 테이블에 있으므로 관리자가 아닌 행만 센다.
    fx.id.state.db.conn.lock().unwrap().query_row(&format!("SELECT COUNT(*) FROM TB_EMP_MASTER WHERE {NON_ADMIN}"), [], |r| r.get(0)).unwrap()
}

#[tokio::test]
async fn sql_and_sync_need_super_admin() {
    let fx = fixture("perm").await;
    let ops = token(&fx, "ops", "ADMIN");
    let sql = json!({"sql": "SELECT 1"});
    // 토큰 없음 → 401, ADMIN → 403
    for (m, p, b) in [
        ("POST", "/api/admin/sql/preview", sql.clone()),
        ("POST", "/api/admin/sql", sql.clone()),
        ("POST", "/api/sync/users", json!({"users": []})),
        ("POST", "/api/admin/test/db-connection", json!({"target": "user_db"})),
        ("POST", "/api/admin/test/smtp", json!({"to": "a@example.com"})),
    ] {
        assert_eq!(call(&fx, m, p, None, Some(b.clone())).await.0, StatusCode::UNAUTHORIZED, "{p}");
        assert_eq!(call(&fx, m, p, Some(&ops), Some(b)).await.0, StatusCode::FORBIDDEN, "{p}");
    }
    // 읽기만 하는 진단과 개요는 ADMIN도 된다.
    assert_eq!(call(&fx, "GET", "/api/admin/overview", Some(&ops), None).await.0, StatusCode::OK);
    assert_eq!(call(&fx, "GET", "/api/sync/status", Some(&ops), None).await.0, StatusCode::OK);
    let (s, v) = call(&fx, "POST", "/api/admin/test/access", Some(&ops), Some(json!({"ip": "10.0.0.1"}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // 비밀번호 변경·MFA 단계의 제한 토큰은 받지 않는다.
    let cfg = fx.id.state.db.current_config();
    let root = token(&fx, "root", ROLE_SUPER_ADMIN);
    let mut c = verify_admin_token_str(&fx.id.state, &root).unwrap();
    c.token_use = ADMIN_PWCHANGE_TOKEN_USE.into();
    let restricted = sign_admin_token(&cfg, &c).unwrap();
    assert_eq!(call(&fx, "POST", "/api/admin/sql/preview", Some(&restricted), Some(sql)).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn write_sql_runs_only_after_preview() {
    let fx = fixture("sql").await;
    let root = token(&fx, "root", ROLE_SUPER_ADMIN);
    let before = emp_count(&fx);
    let sql = &format!("DELETE FROM TB_EMP_MASTER WHERE {NON_ADMIN}");

    let (s, p) = call(&fx, "POST", "/api/admin/sql/preview", Some(&root), Some(json!({"sql": sql}))).await;
    assert_eq!(s, StatusCode::OK, "{p}");
    assert_eq!(p["readonly"], false);
    assert_eq!(p["total_changes"].as_i64().unwrap(), before);
    assert_eq!(emp_count(&fx), before, "미리보기는 되돌린다");
    let digest = p["digest"].as_str().unwrap().to_string();

    // confirm 없음·틀림 → 428, 아무것도 바뀌지 않는다.
    for confirm in [None, Some("nope".to_string()), Some(config_api::sql_digest("DELETE FROM SSO_AUDIT_LOGS"))] {
        let (s, v) = call(&fx, "POST", "/api/admin/sql", Some(&root), Some(json!({"sql": sql, "confirm": confirm}))).await;
        assert_eq!(s, StatusCode::PRECONDITION_REQUIRED, "{v}");
        assert_eq!(v["error"], "preview_required");
    }
    assert_eq!(emp_count(&fx), before);

    // 앞뒤 공백만 다른 같은 SQL은 같은 digest
    let (s, v) = call(&fx, "POST", "/api/admin/sql", Some(&root), Some(json!({"sql": format!("  {sql}\n"), "confirm": digest}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(emp_count(&fx), 0);
    let audit = fx.id.state.db.get_recent_audit_logs(50);
    assert!(audit.iter().any(|e| e.event_type == "ADMIN_SQL" && e.username == "root" && e.detail.contains(sql)), "감사 로그");

    // 조회는 confirm 없이 바로 된다.
    let (s, v) = call(&fx, "POST", "/api/admin/sql", Some(&root), Some(json!({"sql": format!("SELECT COUNT(*) AS N FROM TB_EMP_MASTER WHERE {NON_ADMIN}")}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["sync_result"]["rows"][0]["N"], 0);

    // 금지 문장은 미리보기도 실행도 400
    for bad in ["ATTACH DATABASE 'x.db' AS x", "COMMIT", "PRAGMA writable_schema = 1"] {
        let (s, _) = call(&fx, "POST", "/api/admin/sql/preview", Some(&root), Some(json!({"sql": bad}))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
        let (s, _) = call(&fx, "POST", "/api/admin/sql", Some(&root), Some(json!({"sql": bad, "confirm": config_api::sql_digest(bad)}))).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
    }
}

#[tokio::test]
async fn db_connection_test_uses_saved_connection_when_masked() {
    let fx = fixture("db").await;
    let root = token(&fx, "root", ROLE_SUPER_ADMIN);
    let cfg = fx.id.state.db.current_config();
    for body in [json!({"target": "user_db"}), json!({"target": "user_db", "connection_string": "********"})] {
        let (s, v) = call(&fx, "POST", "/api/admin/test/db-connection", Some(&root), Some(body)).await;
        assert_eq!(s, StatusCode::OK, "{v}");
        // 기본 설정(내장 SQLite)의 저장된 연결로 접속해 성공한다.
        assert_eq!(v["success"], true, "{v}");
        assert_eq!(v["target"], "user_db");
    }
    // 채우는 규칙 자체: 직접 준 값은 그대로 둔다.
    let mut req = mesh_common::DbConnectionTestRequest {
        target: Some("user_db".into()),
        driver: None,
        connection_string: Some("sqlite::memory:".into()),
        test_query: None,
        connect_timeout_ms: None,
    };
    diagnostics::fill_db_test_from_config(&cfg, &mut req);
    assert_eq!(req.connection_string.as_deref(), Some("sqlite::memory:"));
    req.connection_string = Some("********".into());
    diagnostics::fill_db_test_from_config(&cfg, &mut req);
    assert_eq!(req.connection_string.as_deref(), Some(cfg.database.connection_string.as_str()));
}

#[tokio::test]
async fn react_admin_ui_is_gone() {
    let fx = fixture("ui").await;
    for p in ["/admin", "/", "/admin/"] {
        let res = fx.app.clone().oneshot(Request::get(p).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND, "{p}");
    }
    // 사용자 SSO 화면은 남는다.
    for p in ["/sso/login", "/sso/portal", "/sso/consent", "/sso/device", "/sso/forgot", "/sso/reset"] {
        let res = fx.app.clone().oneshot(Request::get(p).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK, "{p}");
    }
    assert!(!SSO_UI_HTML.contains("/api/admin/login"), "묶음에 관리 화면 코드가 없다");
}

#[tokio::test]
async fn console_creates_sso_user() {
    let fx = fixture("create-user").await;
    let ops = token(&fx, "ops", "ADMIN");
    let root = token(&fx, "root", ROLE_SUPER_ADMIN);
    let body = json!({"username": "newuser", "password": "Correct-horse-9", "name": "시험 사용자", "roles": ["user", "SSO_USER"]});
    assert_eq!(call(&fx, "POST", "/api/admin/users", None, Some(body.clone())).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(call(&fx, "POST", "/api/admin/users", Some(&ops), Some(body.clone())).await.0, StatusCode::FORBIDDEN, "SUPER_ADMIN만");

    let (s, v) = call(&fx, "POST", "/api/admin/users", Some(&root), Some(body.clone())).await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let sub = v["sub"].as_str().unwrap().to_string();
    let info = fx.id.state.db.authenticate_user("newuser", "Correct-horse-9").expect("만든 사용자로 로그인된다");
    assert_eq!(info.sub, sub);
    let stored: String = fx
        .id
        .state
        .db
        .conn
        .lock()
        .unwrap()
        .query_row("SELECT LOGIN_PWD FROM TB_EMP_MASTER WHERE LOGIN_ID = 'newuser'", [], |r| r.get(0))
        .unwrap();
    assert!(stored.starts_with("$argon2id$"), "argon2id로 저장한다");

    let (s, v) = call(&fx, "POST", "/api/admin/users", Some(&root), Some(body)).await;
    assert_eq!((s, v["error"].as_str()), (StatusCode::CONFLICT, Some("user_exists")));
    let weak = json!({"username": "weak", "password": "123", "name": "x"});
    let (s, v) = call(&fx, "POST", "/api/admin/users", Some(&root), Some(weak)).await;
    assert_eq!((s, v["error"].as_str()), (StatusCode::BAD_REQUEST, Some("weak_password")));
    let bad = json!({"username": "a b", "password": "Correct-horse-9", "name": "x"});
    assert_eq!(call(&fx, "POST", "/api/admin/users", Some(&root), Some(bad)).await.0, StatusCode::BAD_REQUEST);

    // 삭제: SUPER_ADMIN만, 지우면 로그인되지 않고 같은 아이디로 다시 만들 수 있다.
    assert_eq!(call(&fx, "DELETE", "/api/admin/users/NEWUSER", Some(&ops), None).await.0, StatusCode::FORBIDDEN);
    let (s, v) = call(&fx, "DELETE", "/api/admin/users/NEWUSER", Some(&root), None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["sub"].as_str(), Some(sub.as_str()), "아이디 대소문자 무시");
    assert!(fx.id.state.db.authenticate_user("newuser", "Correct-horse-9").is_err(), "지운 사용자는 로그인되지 않는다");
    let (s, v) = call(&fx, "DELETE", "/api/admin/users/newuser", Some(&root), None).await;
    assert_eq!((s, v["error"].as_str()), (StatusCode::NOT_FOUND, Some("user_not_found")));
    let again = json!({"username": "newuser", "password": "Another-horse-7", "name": "다시"});
    assert_eq!(call(&fx, "POST", "/api/admin/users", Some(&root), Some(again)).await.0, StatusCode::CREATED);
    // 같은 경로 아래 다른 관리 API는 그대로 동작한다.
    let (s, _) = call(&fx, "POST", "/api/admin/users/password-expire", Some(&root), Some(json!({"username": "newuser"}))).await;
    assert_ne!(s, StatusCode::NOT_FOUND);
    assert_ne!(s, StatusCode::METHOD_NOT_ALLOWED);
}

/// 로그인 화면 하나: 사용자 로그인(`/oauth2/v1/session/login`)의 세션 쿠키를 관리자만 콘솔 토큰으로 바꾼다.
async fn session_login(fx: &Fx, user: &str, pw: &str) -> Option<String> {
    let req = Request::builder()
        .method("POST")
        .uri("/oauth2/v1/session/login")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(json!({"username": user, "password": pw}).to_string()))
        .unwrap();
    let res = fx.app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK, "{user} 로그인");
    let c = res.headers().get(header::SET_COOKIE)?.to_str().ok()?;
    Some(c.split(';').next()?.to_string())
}

async fn exchange(fx: &Fx, cookie: Option<&str>) -> (StatusCode, Value) {
    let mut req = Request::builder().method("POST").uri("/api/admin/session");
    if let Some(c) = cookie {
        req = req.header(header::COOKIE, c);
    }
    let res = fx.app.clone().oneshot(req.body(Body::empty()).unwrap()).await.unwrap();
    let st = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
    (st, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test]
async fn one_login_screen_routes_by_role() {
    let fx = fixture("one-login").await;
    let table = fx.id.state.db.current_config().password_reset.user_table;
    // staff는 사내 앱용 ADMIN 역할만 있다: 콘솔 관리자가 아니다.
    for (u, roles) in [("boss", vec![crate::dynamic_db::accounts::STORED_SUPER_ADMIN.to_string()]), ("staff", vec!["USER".to_string(), "ADMIN".to_string()])] {
        fx.id
            .state
            .db
            .create_embedded_user(
                &table,
                &crate::dynamic_db::NewEmbeddedUser {
                    username: u.into(),
                    password_hash: mesh_common::compute_hash_hex("argon2id", "Unified-Login-2026").unwrap(),
                    name: u.into(),
                    email: None,
                    department: None,
                    roles,
                },
            )
            .unwrap();
    }
    assert_eq!(exchange(&fx, None).await.0, StatusCode::UNAUTHORIZED);

    // 관리자: 같은 로그인으로 콘솔 토큰을 받고, 그 토큰으로 관리 API가 열린다.
    let c = session_login(&fx, "boss", "Unified-Login-2026").await.expect("세션 쿠키");
    let (s, v) = exchange(&fx, Some(&c)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let tok = v["token"].as_str().unwrap().to_string();
    assert_eq!(v["admin"]["role"], "SUPER_ADMIN");
    let (s, list) = call(&fx, "GET", "/api/admin/users", Some(&tok), None).await;
    assert_eq!(s, StatusCode::OK);
    let staff = list["users"].as_array().unwrap().iter().find(|u| u["username"] == "staff").unwrap().clone();
    assert!(staff["admin_role"].is_null());

    // 일반 사용자: 로그인은 되지만 콘솔 토큰은 없다(화면은 앱 내려받기로 간다).
    let c2 = session_login(&fx, "staff", "Unified-Login-2026").await.expect("세션 쿠키");
    let (s, v) = exchange(&fx, Some(&c2)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(v["error"], "not_admin");

    // 역할을 주면 같은 세션으로 콘솔에 들어갈 수 있고, 빼면 이미 받은 토큰도 무효가 된다.
    let (s, _) = call(&fx, "PUT", "/api/admin/users/staff/role", Some(&tok), Some(json!({"role": "ADMIN"}))).await;
    assert_eq!(s, StatusCode::OK);
    let (s, v) = exchange(&fx, Some(&c2)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let staff_tok = v["token"].as_str().unwrap().to_string();
    assert_eq!(call(&fx, "GET", "/api/admin/overview", Some(&staff_tok), None).await.0, StatusCode::OK);
    let (s, _) = call(&fx, "PUT", "/api/admin/users/staff/role", Some(&tok), Some(json!({"role": "USER"}))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(call(&fx, "GET", "/api/admin/overview", Some(&staff_tok), None).await.0, StatusCode::UNAUTHORIZED);

    // 역할 변경은 SUPER_ADMIN만, 마지막 SUPER_ADMIN은 강등·삭제할 수 없다.
    let ops = token(&fx, "ops", "ADMIN");
    assert_eq!(call(&fx, "PUT", "/api/admin/users/staff/role", Some(&ops), Some(json!({"role": "ADMIN"}))).await.0, StatusCode::FORBIDDEN);
    assert_eq!(call(&fx, "PUT", "/api/admin/users/boss/role", Some(&tok), Some(json!({"role": "BOSS"}))).await.0, StatusCode::BAD_REQUEST);
    // boss만 남을 때까지 다른 SUPER_ADMIN(고정 계정 root, 첫 시작 보호가 만든 계정)을 지운다.
    for a in fx.id.state.db.list_admin_accounts().unwrap() {
        if a.role == ROLE_SUPER_ADMIN && a.admin_id != "boss" {
            let path = format!("/api/admin/users/{}", a.admin_id);
            assert_eq!(call(&fx, "DELETE", &path, Some(&tok), None).await.0, StatusCode::OK);
        }
    }
    let (s, v) = call(&fx, "PUT", "/api/admin/users/boss/role", Some(&tok), Some(json!({"role": "USER"}))).await;
    assert_eq!((s, v["error"].as_str()), (StatusCode::BAD_REQUEST, Some("last_super_admin")));
    let (s, v) = call(&fx, "DELETE", "/api/admin/users/boss", Some(&tok), None).await;
    assert_eq!((s, v["error"].as_str()), (StatusCode::BAD_REQUEST, Some("last_super_admin")));
}
