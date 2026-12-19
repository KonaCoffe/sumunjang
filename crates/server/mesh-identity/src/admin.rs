//! Admin login, admin accounts, SSO app registry and overview handlers.

use super::*;
use crate::dynamic_db::AuditLogEntry;

// ============================================================================
// Admin Authentication, Self-DB Admin Accounts & SSO App Management Handlers
// ============================================================================

#[derive(Deserialize)]
pub(crate) struct AdminLoginRequest {
    username: String,
    password: String,
}

#[derive(Serialize)]
pub(crate) struct AdminLoginResponse {
    pub(crate) token: String,
    pub(crate) expires_in: u64,
    pub(crate) admin: AdminAccountRecord,
    /// `token` is only good for `POST /api/admin/login/mfa`
    pub(crate) mfa_required: bool,
    /// `token` is only good for enrolling TOTP (`/api/admin/mfa/setup`, `/api/admin/mfa/enable`)
    pub(crate) mfa_setup_required: bool,
}

pub(crate) async fn admin_init_status_handler(State(state): State<Arc<AppState>>) -> Response {
    let is_initial = state.db.is_initial_admin_password();
    (
        StatusCode::OK,
        Json(json!({
            "is_initial_password": is_initial,
            // true only for the old shipped default (password "admin"); false for a generated bootstrap password
            "legacy_default": false
        })),
    )
        .into_response()
}

/// Which kind of token an admin login step hands out.
#[derive(Clone, Copy, PartialEq)]
enum SessionStage {
    Full,
    /// Initial password must be replaced first
    PasswordChange,
    /// Password ok, TOTP code required
    MfaChallenge,
    /// MFA is on but this admin has not enrolled yet
    MfaSetup,
}

impl SessionStage {
    fn token_use(self) -> &'static str {
        match self {
            SessionStage::Full => ADMIN_TOKEN_USE,
            SessionStage::PasswordChange => ADMIN_PWCHANGE_TOKEN_USE,
            SessionStage::MfaChallenge => ADMIN_MFA_TOKEN_USE,
            SessionStage::MfaSetup => ADMIN_MFA_SETUP_TOKEN_USE,
        }
    }
    fn max_ttl(self) -> Option<u64> {
        match self {
            SessionStage::Full => None,
            SessionStage::PasswordChange => Some(600),
            SessionStage::MfaChallenge => Some(300),
            SessionStage::MfaSetup => Some(900),
        }
    }
}

/// Builds the admin token for the next login step. Order of gates: initial-password change, then MFA
/// (when `mfa.enabled`), then a full session. `skip_mfa` is set once the caller already proved the
/// second factor (or already holds a full session).
fn build_admin_session(
    state: &AppState,
    admin: AdminAccountRecord,
    skip_mfa: bool,
) -> Result<AdminLoginResponse, Response> {
    let cfg = state.db.current_config();
    let stage = if admin.require_password_change {
        SessionStage::PasswordChange
    } else if cfg.mfa.enabled && !skip_mfa {
        match state.db.get_admin_mfa(&admin.admin_id) {
            Some(rec) if rec.enabled => SessionStage::MfaChallenge,
            _ => SessionStage::MfaSetup,
        }
    } else {
        SessionStage::Full
    };

    let mut ttl = cfg.admin_auth.session_ttl_secs.max(300);
    if let Some(max) = stage.max_ttl() {
        ttl = ttl.min(max);
    }
    let now = Utc::now().timestamp() as usize;
    let exp = now + ttl as usize;

    // HS256 with the persisted, dedicated admin_auth.token_secret so restarts do not invalidate Admin sessions.
    let mut attrs = BTreeMap::new();
    attrs.insert("admin_role".to_string(), json!(admin.role));

    let claims = JwtClaims {
        sub: admin.admin_id.clone(),
        iss: state.issuer.clone(),
        aud: ADMIN_AUDIENCE.to_string(),
        exp,
        iat: now,
        jti: Uuid::new_v4().to_string(),
        token_use: stage.token_use().to_string(),
        name: admin.name.clone(),
        email: admin.email.clone(),
        department: "System Administration".to_string(),
        roles: vec![admin.role.clone(), "ADMIN".to_string()],
        attributes: attrs,
        nonce: None,
        sid: None,
        preferred_username: None,
        email_verified: None,
        groups: Vec::new(),
    };

    let token = sign_admin_token(&cfg, &claims)
        .map_err(|e| oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "sign_err", &e.to_string()))?;
    Ok(AdminLoginResponse {
        token,
        expires_in: ttl,
        admin,
        mfa_required: stage == SessionStage::MfaChallenge,
        mfa_setup_required: stage == SessionStage::MfaSetup,
    })
}

/// Full admin session for an already authenticated admin (used after the MFA step).
pub(crate) fn full_admin_session(state: &AppState, admin_id: &str) -> Result<AdminLoginResponse, Response> {
    let admin = state
        .db
        .admin_account(admin_id)
        .ok_or_else(|| oauth_error(StatusCode::UNAUTHORIZED, "admin_auth_failed", "관리자 계정을 찾을 수 없습니다."))?;
    build_admin_session(state, admin, true)
}

pub(crate) async fn admin_login_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<AdminLoginRequest>,
) -> Response {
    let admin = match guarded_admin_auth(&state, &req.username, &req.password).await {
        Ok(a) => a,
        Err(err_resp) => return err_resp,
    };
    match build_admin_session(&state, admin, false) {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(err_resp) => err_resp,
    }
}

/// Admin password check with account lockout. 사용자 로그인과 같은 `user:<id>` 범위를 써서 두 로그인 경로로 시도 횟수가 늘지 않게 한다.
async fn guarded_admin_auth(state: &AppState, username: &str, password: &str) -> Result<AdminAccountRecord, Response> {
    let protection = state.db.current_config().login_protection;
    if let Err(retry_after_secs) = state.login_guard.check_account(&protection, "user", username).await {
        state.db.log_audit("ADMIN_LOGIN_BLOCKED", username, "SYSTEM", "Account temporarily locked");
        return Err(locked_response(retry_after_secs));
    }
    match state.db.authenticate_admin(username, password) {
        Ok(a) => {
            state.login_guard.account_succeeded("user", username).await;
            Ok(a)
        }
        Err(e) => {
            if let Some(secs) = state.login_guard.account_failed(&protection, "user", username).await {
                warn!("🔒 Admin account '{}' locked for {}s after repeated failures", username, secs);
                state.db.log_audit(
                    "ACCOUNT_LOCKED",
                    username,
                    "SYSTEM",
                    &format!("scope=user lockout_secs={}", secs),
                );
            }
            Err(oauth_error(StatusCode::UNAUTHORIZED, "admin_auth_failed", &e.to_string()))
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct AdminChangePasswordRequest {
    current_password: String,
    new_password: String,
}

const MIN_ADMIN_PASSWORD_LEN: usize = 8;

/// `POST /api/admin/password` — change the caller's own password.
/// Accepts a normal admin token or the restricted `admin_pwchange` token, re-verifies the current
/// password, and returns a fresh full admin session.
pub(crate) async fn admin_change_password_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<AdminChangePasswordRequest>,
) -> Response {
    let claims = match bearer_admin_claims(&state, &headers, &[ADMIN_TOKEN_USE, ADMIN_PWCHANGE_TOKEN_USE]) {
        Ok(c) => c,
        Err(err_resp) => return err_resp,
    };

    let new_pw = req.new_password.trim();
    if new_pw.chars().count() < MIN_ADMIN_PASSWORD_LEN {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "weak_password",
            &format!("새 비밀번호는 {}자 이상이어야 합니다.", MIN_ADMIN_PASSWORD_LEN),
        );
    }
    if new_pw == req.current_password.trim()
        || new_pw.eq_ignore_ascii_case("admin")
        || new_pw.eq_ignore_ascii_case(&claims.sub)
    {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "weak_password",
            "현재/초기 비밀번호 또는 계정 ID와 다른 비밀번호를 입력해 주세요.",
        );
    }

    // Re-verify the current password so a stolen token alone cannot take over the account.
    let current = match guarded_admin_auth(&state, &claims.sub, &req.current_password).await {
        Ok(a) => a,
        Err(err_resp) => return err_resp,
    };

    // 계정은 사용자 테이블에 있다: 사용자 비밀번호 정책을 거쳐 사용자 비밀번호를 바꾼다.
    if let Err((st, code, msg)) = password_policy::check_new_password(&state, &current.admin_id, new_pw).await {
        return oauth_error(st, code, &msg);
    }
    let Some(hash) = mesh_common::compute_hash_hex("argon2id", new_pw) else {
        return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "비밀번호를 처리하지 못했습니다.");
    };
    let table = state.db.current_config().password_reset.user_table;
    match state.db.set_embedded_user_password(&table, &current.admin_id, &hash) {
        Ok(true) => {}
        Ok(false) => return oauth_error(StatusCode::BAD_REQUEST, "password_change_failed", "계정을 찾을 수 없습니다."),
        Err(e) => return oauth_error(StatusCode::BAD_REQUEST, "password_change_failed", &e.to_string()),
    }
    password_policy::record_change(&state, &current.admin_id, &hash);
    state.db.log_audit("PASSWORD_CHANGED", &current.admin_id, "SYSTEM", "Changed from the console");
    let Some(updated) = state.db.admin_account(&current.admin_id) else {
        return oauth_error(StatusCode::UNAUTHORIZED, "admin_auth_failed", "관리자 계정을 찾을 수 없습니다.");
    };
    // A caller that already holds a full (MFA-verified) session keeps it; restricted callers continue to the MFA gate.
    match build_admin_session(&state, updated, claims.token_use == ADMIN_TOKEN_USE) {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(err_resp) => err_resp,
    }
}

pub(crate) fn bearer_admin_claims(
    state: &AppState,
    headers: &HeaderMap,
    allowed_uses: &[&str],
) -> Result<JwtClaims, Response> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| {
            oauth_error(
                StatusCode::UNAUTHORIZED,
                "invalid_token",
                "Missing or invalid Authorization Bearer header",
            )
        })?;
    verify_admin_token_with_use(state, token, allowed_uses)
        .map_err(|e| oauth_error(StatusCode::UNAUTHORIZED, "invalid_token", &e))
}

/// Router middleware: every route behind it requires a valid admin console token
/// (HS256 with `admin_auth.token_secret`, `iss`, `aud == "sumunjang-admin-console"`, `token_use == "admin"`).
pub(crate) async fn require_admin_mw(
    State(state): State<Arc<AppState>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let claims = match verify_admin_bearer(&state, req.headers()) {
        Ok(c) => c,
        Err(err_resp) => return err_resp,
    };
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let resp = next.run(req).await;
    // Audit trail for every state-changing admin API call (who, what, outcome).
    if !matches!(method, axum::http::Method::GET | axum::http::Method::HEAD | axum::http::Method::OPTIONS) {
        state.db.log_audit(
            "ADMIN_API",
            &claims.sub,
            "SYSTEM",
            &format!("{} {} -> {}", method, path, resp.status().as_u16()),
        );
    }
    resp
}

/// Router middleware for routes that only a `SUPER_ADMIN` may call (runs after `require_admin_mw`).
pub(crate) async fn require_super_admin_mw(
    State(state): State<Arc<AppState>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    match verify_admin_bearer(&state, req.headers()) {
        Ok(c) if c.roles.iter().any(|r| r.eq_ignore_ascii_case(ROLE_SUPER_ADMIN)) => next.run(req).await,
        Ok(_) => oauth_error(StatusCode::FORBIDDEN, "forbidden", "SUPER_ADMIN 권한이 필요합니다."),
        Err(err_resp) => err_resp,
    }
}

pub(crate) const ROLE_SUPER_ADMIN: &str = "SUPER_ADMIN";
const ALLOWED_ADMIN_ROLES: [&str; 2] = [ROLE_SUPER_ADMIN, "ADMIN"];

/// Roles are a closed set (free text would let anyone invent a role that later gains meaning).
fn validate_admin_role(role: &str) -> Result<String, Response> {
    ALLOWED_ADMIN_ROLES
        .iter()
        .find(|r| r.eq_ignore_ascii_case(role.trim()))
        .map(|r| r.to_string())
        .ok_or_else(|| {
            oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_role",
                &format!("role은 {:?} 중 하나여야 합니다.", ALLOWED_ADMIN_ROLES),
            )
        })
}

/// Number of enabled SUPER_ADMIN accounts other than `except_id`.
fn other_active_super_admins(state: &AppState, except_id: &str) -> usize {
    state
        .db
        .list_admin_accounts()
        .unwrap_or_default()
        .iter()
        .filter(|a| a.enabled && a.role.eq_ignore_ascii_case(ROLE_SUPER_ADMIN) && !a.admin_id.eq_ignore_ascii_case(except_id))
        .count()
}

fn is_super_admin_account(state: &AppState, admin_id: &str) -> bool {
    state
        .db
        .list_admin_accounts()
        .unwrap_or_default()
        .iter()
        .any(|a| a.enabled && a.role.eq_ignore_ascii_case(ROLE_SUPER_ADMIN) && a.admin_id.eq_ignore_ascii_case(admin_id))
}

pub(crate) async fn admin_me_handler(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let claims = match verify_admin_bearer(&state, &headers) {
        Ok(c) => c,
        Err(err_resp) => return err_resp,
    };

    let admins = state.db.list_admin_accounts().unwrap_or_default();
    if let Some(mut found) = admins
        .into_iter()
        .find(|a| a.admin_id.eq_ignore_ascii_case(&claims.sub))
    {
        found.notification_prefs = state.db.get_admin_notification_prefs(&claims.sub);
        return (StatusCode::OK, Json(found)).into_response();
    }

    let prefs = state.db.get_admin_notification_prefs(&claims.sub);
    (
        StatusCode::OK,
        Json(AdminAccountRecord {
            admin_id: claims.sub,
            password_hash: "********".to_string(),
            name: claims.name,
            email: claims.email,
            role: claims.roles.first().cloned().unwrap_or_else(|| "ADMIN".to_string()),
            enabled: true,
            require_password_change: false,
            last_login_at: None,
            created_at: String::new(),
            updated_at: String::new(),
            notification_prefs: prefs,
        }),
    )
        .into_response()
}

pub(crate) async fn get_my_notification_prefs_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    let claims = match verify_admin_bearer(&state, &headers) {
        Ok(c) => c,
        Err(err_resp) => return err_resp,
    };
    let prefs = state.db.get_admin_notification_prefs(&claims.sub);
    (StatusCode::OK, Json(prefs)).into_response()
}

pub(crate) async fn update_my_notification_prefs_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(prefs): Json<AdminNotificationPrefs>,
) -> Response {
    let claims = match verify_admin_bearer(&state, &headers) {
        Ok(c) => c,
        Err(err_resp) => return err_resp,
    };
    match state.db.update_admin_notification_prefs(&claims.sub, prefs) {
        Ok(saved) => (StatusCode::OK, Json(saved)).into_response(),
        Err(e) => oauth_error(StatusCode::BAD_REQUEST, "prefs_error", &e.to_string()),
    }
}

pub(crate) async fn admin_revoke_session_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<RevokeAdminSessionRequest>,
) -> Response {
    let claims = match verify_admin_bearer(&state, &headers) {
        Ok(c) => c,
        Err(err_resp) => return err_resp,
    };

    let revoked_count = match state
        .store
        .revoke_refresh(
            req.revoke_all.unwrap_or(false),
            req.user_sub.as_deref(),
            req.client_id.as_deref(),
        )
        .await
    {
        Ok(n) => n,
        Err(e) => return store_unavailable(e),
    };

    state.emit_admin_event(AdminHubEvent {
        event_id: Uuid::new_v4().to_string(),
        timestamp: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        category: "session".to_string(),
        event_name: "SESSION_REVOKED".to_string(),
        severity: "warning".to_string(),
        summary: format!(
            "관리자({})가 {}개의 활성 세션을 강제 만료(Revoke)시켰습니다.",
            claims.sub, revoked_count
        ),
        scopes: vec!["overview".to_string()],
        payload: Some(json!({ "revoked_count": revoked_count })),
    });

    (
        StatusCode::OK,
        Json(json!({ "status": "ok", "revoked_sessions": revoked_count })),
    )
        .into_response()
}

pub(crate) async fn list_admin_accounts_handler(State(state): State<Arc<AppState>>) -> Response {
    match state.db.list_admin_accounts() {
        Ok(list) => (StatusCode::OK, Json(list)).into_response(),
        Err(e) => oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "db_error", &e.to_string()),
    }
}

#[derive(Deserialize)]
pub(crate) struct SetRoleRequest {
    /// `SUPER_ADMIN` | `ADMIN` | `USER`(관리자 아님)
    role: String,
}

/// `PUT /api/admin/users/{username}/role` (SUPER_ADMIN) — 사용자 한 명의 관리자 역할을 바꾼다. 다른 역할은 그대로 둔다.
pub(crate) async fn set_admin_role_handler(
    State(state): State<Arc<AppState>>,
    Path(username): Path<String>,
    Json(req): Json<SetRoleRequest>,
) -> Response {
    let username = username.trim().to_string();
    let role = if req.role.trim().eq_ignore_ascii_case("USER") {
        None
    } else {
        match validate_admin_role(&req.role) {
            Ok(r) => Some(r),
            Err(resp) => return resp,
        }
    };
    let stays_super = role.as_deref().is_some_and(|r| r.eq_ignore_ascii_case(ROLE_SUPER_ADMIN));
    if is_super_admin_account(&state, &username) && !stays_super && other_active_super_admins(&state, &username) == 0 {
        return oauth_error(StatusCode::BAD_REQUEST, "last_super_admin", "마지막 SUPER_ADMIN 계정은 강등할 수 없습니다.");
    }
    let current = match state.db.embedded_user_roles(&username) {
        Ok(Some(r)) => r,
        Ok(None) => return oauth_error(StatusCode::NOT_FOUND, "user_not_found", "그 아이디의 사용자가 없습니다."),
        Err(e) => return oauth_error(StatusCode::BAD_REQUEST, "role_change_failed", &e.to_string()),
    };
    let roles = crate::dynamic_db::with_admin_role(&current, role.as_deref());
    match state.db.set_embedded_user_roles(&username, &roles) {
        Ok(true) => {
            state.db.log_audit("USER_ROLE_CHANGED", &username, "SYSTEM", &format!("roles={}", roles.join(",")));
            (StatusCode::OK, Json(json!({ "username": username, "roles": roles }))).into_response()
        }
        Ok(false) => oauth_error(StatusCode::NOT_FOUND, "user_not_found", "그 아이디의 사용자가 없습니다."),
        Err(e) => oauth_error(StatusCode::BAD_REQUEST, "role_change_failed", &e.to_string()),
    }
}

/// `POST /api/admin/session` — 하나뿐인 로그인 화면이 쓴다. 사용자 로그인(`/oauth2/v1/session/login`)으로 받은
/// SSO 세션 쿠키를 콘솔 토큰으로 바꾼다. 관리자 역할이 없으면 403 `not_admin`(화면은 앱 내려받기로 간다).
pub(crate) async fn admin_session_handler(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let cfg = state.db.current_config();
    let Some(sid) = extract_session_id(&headers, &cfg.integration_spec.session_cookie_name, None) else {
        return oauth_error(StatusCode::UNAUTHORIZED, "session_required", "로그인이 필요합니다.");
    };
    let sess = match state.store.touch_session(&sid, None).await {
        Ok(Some(s)) => s,
        Ok(None) => return oauth_error(StatusCode::UNAUTHORIZED, "session_required", "로그인이 필요합니다."),
        Err(e) => return store_unavailable(e),
    };
    let user = match resolve_user(&state, &sess.user_sub).await {
        Ok(u) => u,
        Err(_) => return oauth_error(StatusCode::UNAUTHORIZED, "session_required", "로그인이 필요합니다."),
    };
    let Some(admin) = state.db.admin_account(&user.username) else {
        return oauth_error(StatusCode::FORBIDDEN, "not_admin", "관리자 권한이 없는 계정입니다.");
    };
    state.db.log_audit("ADMIN_LOGIN_OK", &admin.admin_id, &admin.role, "Console session from SSO login");
    // 사용자 로그인이 비밀번호 만료·잠금·사용자 MFA를 이미 거쳤다. 관리자 TOTP는 나중 과제라 여기서 다시 묻지 않는다.
    match build_admin_session(&state, admin, true) {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(r) => r,
    }
}

/// `GET /api/admin/users` — 계정 테이블의 활성 사용자(관리자 포함). 비밀번호는 내보내지 않는다.
pub(crate) async fn list_accounts_handler(State(state): State<Arc<AppState>>) -> Response {
    let snap = state.db.current_snapshot();
    let mut list: Vec<Value> = snap
        .by_username
        .values()
        .map(|r| {
            let u = &r.user_info;
            json!({
                "sub": u.sub,
                "username": u.username,
                "name": u.name,
                "email": u.email,
                "department": u.department,
                "roles": u.roles,
                "admin_role": crate::dynamic_db::admin_role_of(&u.roles),
                "require_password_change": state.db.password_changed_at(&u.username) == Some(0),
            })
        })
        .collect();
    list.sort_by(|a, b| a["username"].as_str().unwrap_or("").to_ascii_lowercase().cmp(&b["username"].as_str().unwrap_or("").to_ascii_lowercase()));
    (StatusCode::OK, Json(json!({ "users": list, "external_db": state.db.user_pool.read().map(|g| g.is_some()).unwrap_or(false) }))).into_response()
}

pub(crate) async fn list_apps_handler(State(state): State<Arc<AppState>>) -> Json<Vec<RegisteredSsoApp>> {
    Json(state.db.list_registered_apps())
}

pub(crate) async fn issue_app_key_handler(
    State(state): State<Arc<AppState>>,
    body: String,
) -> Response {
    let req: IssueSsoAppKeyRequest = if body.trim().is_empty() {
        IssueSsoAppKeyRequest::default()
    } else {
        serde_json::from_str(&body).unwrap_or_default()
    };
    let issued = state.db.issue_sso_app_key(&req);
    (StatusCode::OK, Json(issued)).into_response()
}

/// The server POSTs to `backchannel_logout_uri`, so only a SUPER_ADMIN may point it somewhere new.
fn guard_backchannel_uri_change(
    state: &AppState,
    headers: &HeaderMap,
    existing: Option<&RegisteredSsoApp>,
    new_uri: &Option<String>,
) -> Result<(), Response> {
    let norm = |u: &Option<String>| u.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    if norm(new_uri) == existing.and_then(|a| norm(&a.backchannel_logout_uri)) {
        return Ok(());
    }
    let claims = verify_admin_bearer(state, headers)?;
    if claims.roles.iter().any(|r| r.eq_ignore_ascii_case(ROLE_SUPER_ADMIN)) {
        Ok(())
    } else {
        Err(oauth_error(
            StatusCode::FORBIDDEN,
            "forbidden",
            "backchannel_logout_uri는 SUPER_ADMIN만 변경할 수 있습니다.",
        ))
    }
}

pub(crate) async fn upsert_app_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(app): Json<RegisteredSsoApp>,
) -> Response {
    if let Err(resp) = guard_backchannel_uri_change(
        &state,
        &headers,
        state.db.get_registered_app(&app.client_id).as_ref(),
        &app.backchannel_logout_uri,
    ) {
        return resp;
    }
    match state.db.upsert_registered_app(app) {
        Ok(saved) => (StatusCode::OK, Json(saved)).into_response(),
        Err(e) => oauth_error(StatusCode::BAD_REQUEST, "app_error", &e.to_string()),
    }
}

pub(crate) async fn update_app_by_id_handler(
    State(state): State<Arc<AppState>>,
    Path(client_id): Path<String>,
    headers: HeaderMap,
    Json(app): Json<RegisteredSsoApp>,
) -> Response {
    if let Err(resp) = guard_backchannel_uri_change(
        &state,
        &headers,
        state.db.get_registered_app(&client_id).as_ref(),
        &app.backchannel_logout_uri,
    ) {
        return resp;
    }
    match state.db.update_registered_app(&client_id, app) {
        Ok(saved) => (StatusCode::OK, Json(saved)).into_response(),
        Err(e) => oauth_error(StatusCode::BAD_REQUEST, "app_error", &e.to_string()),
    }
}

pub(crate) async fn delete_app_handler(
    State(state): State<Arc<AppState>>,
    Path(client_id): Path<String>,
) -> Response {
    match state.db.delete_registered_app(&client_id) {
        Ok(()) => (
            StatusCode::OK,
            Json(json!({ "status": "ok", "deleted_client_id": client_id })),
        )
            .into_response(),
        Err(e) => oauth_error(StatusCode::BAD_REQUEST, "app_error", &e.to_string()),
    }
}

#[derive(Deserialize, Default)]
pub(crate) struct RotateAppSecretRequest {
    custom_secret: Option<String>,
    key_format: Option<String>,
    key_prefix: Option<String>,
}

pub(crate) async fn rotate_app_secret_handler(
    State(state): State<Arc<AppState>>,
    Path(client_id): Path<String>,
    body: String,
) -> Response {
    let req: RotateAppSecretRequest = if body.trim().is_empty() {
        RotateAppSecretRequest::default()
    } else {
        serde_json::from_str(&body).unwrap_or_default()
    };
    match state.db.rotate_app_secret(
        &client_id,
        req.custom_secret.as_deref(),
        req.key_format.as_deref(),
        req.key_prefix.as_deref(),
    ) {
        Ok(app) => (StatusCode::OK, Json(app)).into_response(),
        Err(e) => oauth_error(StatusCode::BAD_REQUEST, "app_error", &e.to_string()),
    }
}

pub(crate) async fn build_admin_overview(state: &Arc<AppState>) -> Value {
    let cfg = state.db.current_config();
    let snap = state.db.current_snapshot();

    let mut active_tunnels = Vec::new();
    for t in tunnels::list_all(state).await.iter() {
        let user = resolve_user(state, &t.user_sub).await.ok();
        active_tunnels.push(json!({
            "tunnel_id": t.tunnel_id,
            "user_sub": t.user_sub,
            "username": user.as_ref().map(|u| u.username.clone()).unwrap_or_default(),
            "name": user.as_ref().map(|u| u.name.clone()).unwrap_or_default(),
            "department": user.as_ref().map(|u| u.department.clone()).unwrap_or_default(),
            "client_ip": t.client_ip,
        }));
    }

    let mut active_sessions = Vec::new();
    let refresh_tokens = state.store.list_refresh().await.unwrap_or_else(|e| {
        tracing::error!("session store error: {}", e);
        Vec::new()
    });
    for (_, rt) in refresh_tokens.iter() {
        let user = resolve_user(state, &rt.user_sub).await.ok();
        active_sessions.push(json!({
            "user_sub": rt.user_sub,
            "username": user.as_ref().map(|u| u.username.clone()).unwrap_or_default(),
            "name": user.as_ref().map(|u| u.name.clone()).unwrap_or_default(),
            "client_id": rt.client_id,
            "elapsed_secs": rt.age_secs(),
        }));
    }

    let mut users: Vec<UserInfo> = snap.by_sub.values().cloned().collect();
    users.sort_by(|a, b| a.sub.cmp(&b.sub));

    let admin_accounts = state.db.list_admin_accounts().unwrap_or_default();
    let audit_logs = state.db.get_recent_audit_logs(60);
    let enabled_apps = cfg.registered_apps.iter().filter(|a| a.enabled).count();

    json!({
        "server_info": {
            "issuer": state.issuer,
            "server_boot_id": state.server_boot_id,
            "started_at_iso": state.started_at_iso,
            "self_kid": state.keys.signing().kid,
            "external_relay_kid": state.ext_kid,
            "snapshot_version": snap.version,
            "loaded_at_iso": snap.loaded_at_iso,
            "total_active_users": users.len(),
            "total_registered_apps": cfg.registered_apps.len(),
            "enabled_apps_count": enabled_apps,
            "auth_source": cfg.remote_auth.auth_source,
            "jwt_mode": cfg.jwt_issuer.mode,
            "signing_algorithm": cfg.jwt_issuer.signing_algorithm,
            "enforce_registered_apps": cfg.integration_spec.enforce_registered_apps,
            "db_driver": cfg.database.driver,
            "db_connection": redact_connection_string(&cfg.database.connection_string),
        },
        "active_tunnels": active_tunnels,
        "active_sessions": active_sessions,
        "users": users,
        "admin_accounts": admin_accounts,
        "audit_logs": audit_logs,
    })
}

pub(crate) async fn admin_overview_handler(State(state): State<Arc<AppState>>) -> Response {
    (StatusCode::OK, Json(build_admin_overview(&state).await)).into_response()
}

#[derive(Deserialize, Default)]
pub(crate) struct AuditQuery {
    /// Exact event type, e.g. `ADMIN_LOGIN_FAIL`
    event_type: Option<String>,
    /// Case-insensitive match on the acting username / target
    username: Option<String>,
    /// Case-insensitive substring over event type, username, target and detail
    q: Option<String>,
    /// Inclusive lower bound, `YYYY-MM-DD` or `YYYY-MM-DD HH:MM:SS`
    from: Option<String>,
    /// Inclusive upper bound, same formats
    to: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
}

/// `GET /api/admin/audit` — filtered, paged view over the persistent audit trail (newest first).
/// Scans at most the newest `AUDIT_SCAN_LIMIT` rows.
pub(crate) async fn search_audit_logs_handler(
    State(state): State<Arc<AppState>>,
    Query(q): Query<AuditQuery>,
) -> Response {
    const AUDIT_SCAN_LIMIT: usize = 5000;
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let offset = q.offset.unwrap_or(0);
    let lc = |s: &Option<String>| s.as_deref().map(|v| v.trim().to_lowercase()).filter(|v| !v.is_empty());
    let (user_f, text_f) = (lc(&q.username), lc(&q.q));
    let event_f = q.event_type.as_deref().map(str::trim).filter(|v| !v.is_empty());
    let from = q.from.as_deref().map(str::trim).filter(|v| !v.is_empty());
    // `to` given as a bare date should include that whole day.
    let to = q.to.as_deref().map(str::trim).filter(|v| !v.is_empty()).map(|v| {
        if v.len() == 10 { format!("{} 23:59:59", v) } else { v.to_string() }
    });

    let matched: Vec<AuditLogEntry> = state
        .db
        .get_recent_audit_logs(AUDIT_SCAN_LIMIT)
        .into_iter()
        .filter(|e| event_f.map(|t| e.event_type.eq_ignore_ascii_case(t)).unwrap_or(true))
        .filter(|e| {
            user_f
                .as_ref()
                .map(|u| e.username.to_lowercase() == *u || e.sub_id.to_lowercase() == *u)
                .unwrap_or(true)
        })
        .filter(|e| from.map(|f| e.created_at.as_str() >= f).unwrap_or(true))
        .filter(|e| to.as_deref().map(|t| e.created_at.as_str() <= t).unwrap_or(true))
        .filter(|e| {
            text_f
                .as_ref()
                .map(|t| {
                    [&e.event_type, &e.username, &e.sub_id, &e.detail]
                        .iter()
                        .any(|f| f.to_lowercase().contains(t.as_str()))
                })
                .unwrap_or(true)
        })
        .collect();

    let total = matched.len();
    let items: Vec<AuditLogEntry> = matched.into_iter().skip(offset).take(limit).collect();
    (
        StatusCode::OK,
        Json(json!({ "total": total, "offset": offset, "limit": limit, "items": items })),
    )
        .into_response()
}
