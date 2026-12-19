//! OIDC token / userinfo / revoke handlers and JWT issuing & verification helpers.

use super::*;

// ============================================================================
// Standard OIDC Token / UserInfo Handlers (Dynamic DB + Remote Auth + Registered Apps)
// ============================================================================

pub(crate) async fn token_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let client_ip = extract_client_ip(&headers, addr, &state.db.current_config().login_protection);
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/json");

    let mut req: TokenRequest = if content_type.contains("application/x-www-form-urlencoded") {
        match serde_urlencoded_parse(&body) {
            Some(r) => r,
            None => {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "Failed to parse form-urlencoded body",
                )
            }
        }
    } else {
        match serde_json::from_str(&body) {
            Ok(r) => r,
            Err(e) => {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    &format!("Invalid JSON body: {}", e),
                )
            }
        }
    };

    // RFC 6749 §2.3.1: client credentials may come as HTTP Basic instead of body parameters.
    if let Some((id, secret)) = basic_client_credentials(&headers) {
        req.client_id.get_or_insert(id);
        req.client_secret.get_or_insert(secret);
    }

    let cfg = state.db.current_config();
    if !cfg.integration_spec.allowed_grant_types.is_empty()
        && !cfg
            .integration_spec
            .allowed_grant_types
            .iter()
            .any(|g| g.eq_ignore_ascii_case(&req.grant_type))
    {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            &format!(
                "Grant type '{}'은(는) 현재 연동 규격 설정에서 허용되지 않습니다.",
                req.grant_type
            ),
        );
    }

    match req.grant_type.as_str() {
        "password" => handle_password_grant(&state, req, &client_ip, &headers).await,
        "refresh_token" => handle_refresh_token_grant(&state, req, &client_ip).await,
        "authorization_code" => handle_authorization_code_grant(&state, req).await,
        "client_credentials" => handle_client_credentials_grant(&state, req).await,
        crate::device::DEVICE_GRANT => crate::device::handle_device_code_grant(&state, req, &client_ip).await,
        other => oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            &format!("Unsupported grant_type: {}", other),
        ),
    }
}

/// `Authorization: Basic base64(urlencode(client_id):urlencode(client_secret))`
pub(crate) fn basic_client_credentials(headers: &HeaderMap) -> Option<(String, String)> {
    use base64::engine::general_purpose::STANDARD;
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let b64 = raw.strip_prefix("Basic ").or_else(|| raw.strip_prefix("basic "))?;
    let decoded = String::from_utf8(STANDARD.decode(b64.trim()).ok()?).ok()?;
    let (id, secret) = decoded.split_once(':')?;
    Some((urlencoding_decode(id), urlencoding_decode(secret)))
}

pub(crate) fn invalid_client() -> Response {
    let mut resp = oauth_error(
        StatusCode::UNAUTHORIZED,
        "invalid_client",
        "클라이언트 인증에 실패했습니다.",
    );
    if let Ok(v) = header::HeaderValue::from_str("Basic realm=\"sumunjang-identity\"") {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, v);
    }
    resp
}

const CLIENT_TOKEN_MAX_TTL_SECS: u64 = 3600;

/// OAuth2 `client_credentials` (machine-to-machine): the app authenticates with its `client_secret` and
/// receives a short-lived ES256 access token (`token_use = "client"`, `sub = "client:<client_id>"`).
/// No user, no id token, no refresh token. Because `token_use` is not `access`/`id`, the server's own
/// user-facing endpoints reject these tokens; resource servers verify them with the JWKS.
pub(crate) async fn handle_client_credentials_grant(state: &AppState, req: TokenRequest) -> Response {
    let cfg = state.db.current_config();
    let (Some(client_id), Some(secret)) = (
        req.client_id.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        req.client_secret.as_deref().filter(|s| !s.is_empty()),
    ) else {
        return invalid_client();
    };

    let protection = cfg.login_protection.clone();
    if let Err(retry) = state.login_guard.check_account(&protection, "client", client_id).await {
        return locked_response(retry);
    }

    // Authenticate first and fail identically for unknown / disabled / wrong secret (no client oracle).
    let app = cfg
        .registered_apps
        .iter()
        .find(|a| a.client_id.eq_ignore_ascii_case(client_id) && a.enabled)
        .filter(|a| !a.client_secret.is_empty() && mesh_common::secrets_equal(&a.client_secret, secret));
    let Some(app) = app else {
        if let Some(secs) = state.login_guard.account_failed(&protection, "client", client_id).await {
            state.db.log_audit("ACCOUNT_LOCKED", client_id, "SYSTEM", &format!("scope=client lockout_secs={}", secs));
        }
        state.db.log_audit("CLIENT_AUTH_FAIL", client_id, "SYSTEM", "client_credentials authentication failed");
        return invalid_client();
    };
    state.login_guard.account_succeeded("client", client_id).await;

    if !app.allow_client_credentials {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "unauthorized_client",
            "이 앱은 client_credentials grant가 허용되지 않았습니다.",
        );
    }

    // Scope: requested ⊆ allowed (default: everything the app may use, minus the user-only `openid`).
    let allowed: Vec<&str> = app.allowed_scopes.iter().map(|s| s.as_str()).collect();
    let granted: Vec<String> = match req.scope.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(requested) => {
            let wanted: Vec<&str> = requested.split_whitespace().collect();
            if let Some(bad) = wanted.iter().find(|w| !allowed.iter().any(|a| a.eq_ignore_ascii_case(w))) {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_scope", &format!("허용되지 않은 scope: {}", bad));
            }
            wanted.iter().map(|s| s.to_string()).collect()
        }
        None => allowed.iter().filter(|s| !s.eq_ignore_ascii_case("openid")).map(|s| s.to_string()).collect(),
    };

    let ttl = app
        .access_token_ttl_secs
        .unwrap_or(cfg.integration_spec.access_token_ttl_secs)
        .clamp(60, CLIENT_TOKEN_MAX_TTL_SECS);
    let now = Utc::now().timestamp() as usize;
    let mut attributes = BTreeMap::new();
    attributes.insert("client_id".to_string(), json!(app.client_id));
    attributes.insert("scope".to_string(), json!(granted.join(" ")));
    let claims = JwtClaims {
        sub: format!("client:{}", app.client_id),
        iss: state.issuer.clone(),
        aud: app.client_id.clone(),
        exp: now + ttl as usize,
        iat: now,
        jti: Uuid::new_v4().to_string(),
        token_use: "client".to_string(),
        name: app.app_name.clone(),
        email: String::new(),
        department: String::new(),
        roles: if app.service_roles.is_empty() { vec!["SERVICE".to_string()] } else { app.service_roles.clone() },
        attributes,
        nonce: None,
        sid: None,
        preferred_username: None,
        email_verified: None,
        groups: Vec::new(),
    };
    let mut header = Header::new(Algorithm::ES256);
    let key = state.keys.signing();
    header.kid = Some(key.kid.clone());
    let token = match encode(&header, &claims, &key.encoding_key) {
        Ok(t) => t,
        Err(e) => return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", &e.to_string()),
    };

    state.db.log_audit(
        "CLIENT_TOKEN_ISSUED",
        &app.client_id,
        "SYSTEM",
        &format!("client_credentials scope='{}' ttl={}s", granted.join(" "), ttl),
    );
    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store"), (header::PRAGMA, "no-cache")],
        Json(json!({
            "access_token": token,
            "token_type": "Bearer",
            "expires_in": ttl,
            "scope": granted.join(" "),
        })),
    )
        .into_response()
}

pub(crate) async fn handle_password_grant(state: &AppState, req: TokenRequest, client_ip: &str, headers: &HeaderMap) -> Response {
    let username = match req.username.as_deref() {
        Some(u) if !u.is_empty() => u,
        _ => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "username is required",
            )
        }
    };
    let password = match req.password.as_deref() {
        Some(p) if !p.is_empty() => p,
        _ => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "password is required",
            )
        }
    };

    let client_id = req
        .client_id
        .unwrap_or_else(|| "mesh-tray-agent".to_string());

    let cfg = state.db.current_config();
    if let Err((st, code, desc)) = validate_registered_app(&cfg, &client_id, None, None, None, None)
    {
        return oauth_error(st, code, &desc);
    }

    let (user_profile, used_source) =
        match authenticate_user_with_policy(state, username, password, &client_id, None).await {
            Ok(pair) => pair,
            Err(e) => {
                if let Some(locked) = e.downcast_ref::<AccountLocked>() {
                    return locked_response(locked.retry_after_secs);
                }
                warn!("Failed SSO login for username={}: {}", username, e);
                state
                    .db
                    .log_audit("USER_LOGIN_FAIL", username, &client_id, &e.to_string());
                return oauth_error(StatusCode::UNAUTHORIZED, "invalid_grant", &e.to_string());
            }
        };

    if let Err(resp) = password_policy::enforce_expiry(state, &user_profile, &used_source, &client_id) {
        return resp;
    }

    // Native/API clients carry no cookie jar: their "device" is the User-Agent hash (see risk::evaluate).
    let risk_outcome = risk::evaluate(state, &user_profile, headers, client_ip, &client_id);
    if risk_outcome.assessment.action == risk::RiskAction::Deny {
        return risk::deny_response(state, &user_profile, &risk_outcome, &client_id);
    }
    let step_up = risk_outcome.assessment.action == risk::RiskAction::StepUp;
    if let Err(resp) = user_mfa::enforce_with_risk(state, &user_profile, req.mfa_code.as_deref(), &client_id, step_up).await {
        return resp;
    }

    if let Err(resp) = access_policy::enforce(state, &user_profile, Some(&client_id), client_ip) {
        return resp;
    }

    let refresh_token = format!("krt_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    if let Err(e) = state
        .store
        .put_refresh(
            &refresh_token,
            RefreshTokenRecord {
                user_sub: user_profile.sub.clone(),
                client_id: client_id.clone(),
                created_at_epoch: now_epoch(),
                session_id: None,
            },
            cfg.integration_spec.refresh_token_ttl_secs,
        )
        .await
    {
        return store_unavailable(e);
    }
    risk::record_success(state, &user_profile, &risk_outcome);

    state.db.log_audit(
        "MASTER_SSO_LOGIN",
        &user_profile.username,
        &user_profile.sub,
        &format!("source={} client={}", used_source, client_id),
    );

    info!(
        "✅ Master SSO Login succeeded via [{}]: user={} ({}) sub={}",
        used_source, user_profile.username, user_profile.name, user_profile.sub
    );

    match issue_token_response(state, &user_profile, &client_id, Some(refresh_token), None, None).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(e) => oauth_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            &e.to_string(),
        ),
    }
}

pub(crate) async fn handle_refresh_token_grant(state: &AppState, req: TokenRequest, client_ip: &str) -> Response {
    let old_rt = match req.refresh_token.as_deref() {
        Some(rt) if !rt.is_empty() => rt,
        _ => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "refresh_token is required",
            )
        }
    };

    let record = match state.store.take_refresh(old_rt).await {
        Ok(Some(rec)) => rec,
        Err(e) => return store_unavailable(e),
        Ok(None) => {
            return oauth_error(
                StatusCode::UNAUTHORIZED,
                "invalid_grant",
                "유효하지 않거나 만료된 Refresh Token입니다.",
            )
        }
    };

    let cfg = state.db.current_config();
    if record.age_secs() > cfg.integration_spec.refresh_token_ttl_secs {
        return oauth_error(
            StatusCode::UNAUTHORIZED,
            "invalid_grant",
            "Refresh Token 유효기간이 만료되었습니다.",
        );
    }

    if let Err((st, code, desc)) =
        validate_registered_app(&cfg, &record.client_id, None, None, None, None)
    {
        return oauth_error(st, code, &desc);
    }

    let user = match resolve_user(state, &record.user_sub).await {
        Ok(u) => u,
        Err(e) => {
            return oauth_error(StatusCode::UNAUTHORIZED, "invalid_grant", &e.to_string());
        }
    };

    if let Err(resp) = access_policy::enforce(state, &user, Some(&record.client_id), client_ip) {
        return resp;
    }

    // Directory users: the cached login-time snapshot must not outlive the directory account. Re-check it
    // (still exists, still in `require_group`, current roles) every time a refresh token is used.
    let user = if user.attributes.get("auth_source").and_then(|v| v.as_str()) == Some("ldap") {
        match refresh_ldap_user(&cfg.ldap, &user).await {
            Ok(fresh) => {
                let spec = &cfg.integration_spec;
                let _ = state
                    .store
                    .put_external_user(&fresh, spec.refresh_token_ttl_secs.max(spec.master_session_ttl_secs))
                    .await;
                fresh
            }
            Err(e) => {
                warn!("LDAP re-validation failed for sub={}: {}", user.sub, e);
                return oauth_error(
                    StatusCode::UNAUTHORIZED,
                    "invalid_grant",
                    "디렉터리 계정이 더 이상 유효하지 않습니다. 다시 로그인해 주세요.",
                );
            }
        }
    } else {
        user
    };

    let new_rt = format!("krt_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    if let Err(e) = state
        .store
        .put_refresh(
            &new_rt,
            RefreshTokenRecord {
                user_sub: user.sub.clone(),
                client_id: record.client_id.clone(),
                created_at_epoch: now_epoch(),
                session_id: record.session_id.clone(),
            },
            cfg.integration_spec.refresh_token_ttl_secs,
        )
        .await
    {
        return store_unavailable(e);
    }

    info!("🔄 Refreshed Master Token for user={}", user.username);

    match issue_token_response(state, &user, &record.client_id, Some(new_rt), None, record.session_id.as_deref()).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(e) => oauth_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            &e.to_string(),
        ),
    }
}

/// authorization_code 교환에서 refresh token을 줄지. 데스크톱 앱(`native`·`tray`)이 PKCE로 교환했고,
/// 연동 규격이 `refresh_token` grant를 허용할 때만 준다. 웹 앱은 브라우저 세션으로 다시 받으므로 주지 않는다.
fn issues_refresh_on_code(
    cfg: &SsoServerConfig,
    app: Option<&RegisteredSsoApp>,
    code_challenge: Option<&str>,
) -> bool {
    let Some(app) = app else { return false };
    matches!(app.app_type.as_str(), "native" | "tray")
        && code_challenge.is_some_and(|c| !c.is_empty())
        && cfg.integration_spec.allowed_grant_types.iter().any(|g| g == "refresh_token")
}

pub(crate) async fn handle_authorization_code_grant(state: &AppState, req: TokenRequest) -> Response {
    let code = match req.code.as_deref() {
        Some(c) if !c.is_empty() => c,
        _ => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "authorization code is required",
            )
        }
    };

    let record = match state.store.take_auth_code(code).await {
        Ok(Some(rec)) => rec,
        Err(e) => return store_unavailable(e),
        Ok(None) => {
            warn!("❌ Rejected invalid or already-used authorization_code");
            return oauth_error(
                StatusCode::UNAUTHORIZED,
                "invalid_grant",
                "일회용 인증 코드가 유효하지 않거나 이미 사용되었습니다.",
            );
        }
    };

    if record.age_secs() > record.ttl_secs {
        warn!("⏰ Expired authorization_code (client_id={})", record.client_id);
        return oauth_error(
            StatusCode::UNAUTHORIZED,
            "invalid_grant",
            &format!(
                "일회용 인증 코드 유효시간({}초)이 만료되었습니다.",
                record.ttl_secs
            ),
        );
    }

    if let Some(req_client_id) = req.client_id.as_deref() {
        if !req_client_id.eq_ignore_ascii_case(&record.client_id) {
            return oauth_error(
                StatusCode::UNAUTHORIZED,
                "invalid_grant",
                "client_id mismatch",
            );
        }
    }

    let cfg = state.db.current_config();
    let app_opt = match validate_registered_app(
        &cfg,
        &record.client_id,
        None,
        req.redirect_uri.as_deref(),
        record.code_challenge.as_deref(),
        record.code_challenge_method.as_deref(),
    ) {
        Ok(a) => a,
        Err((st, err_code, desc)) => return oauth_error(st, err_code, &desc),
    };

    if let Some(ref app) = app_opt {
        if app.require_client_secret {
            let provided_sec = req.client_secret.as_deref().unwrap_or("");
            if !mesh_common::secrets_equal(provided_sec, &app.client_secret) {
                return oauth_error(
                    StatusCode::UNAUTHORIZED,
                    "invalid_client",
                    "등록된 SSO 앱의 client_secret이 일치하지 않거나 누락되었습니다.",
                );
            }
        }
    }

    if !verify_pkce(
        record.code_challenge.as_deref(),
        record.code_challenge_method.as_deref(),
        req.code_verifier.as_deref(),
    ) {
        warn!(
            "❌ PKCE verification failed for client_id={}",
            record.client_id
        );
        return oauth_error(
            StatusCode::UNAUTHORIZED,
            "invalid_grant",
            "PKCE code_verifier 검증에 실패했습니다.",
        );
    }

    let user = match resolve_user(state, &record.user_sub).await {
        Ok(u) => u,
        Err(e) => {
            return oauth_error(StatusCode::UNAUTHORIZED, "invalid_grant", &e.to_string());
        }
    };

    state.db.log_audit(
        "SSO_TOKEN_EXCHANGED",
        &user.username,
        &record.client_id,
        "Exchanged one-time code -> JWT (Step 3)",
    );

    info!(
        "🎟️ Exchanged One-Time SSO Code -> JWT for user={} client_id={}",
        user.username, record.client_id
    );

    // 데스크톱 앱(native·tray)은 브라우저 세션 쿠키가 없으므로 refresh token을 함께 줘야 접근 토큰이 끝나도 로그인이
    // 유지된다. PKCE를 거친 교환에만 준다(공개 클라이언트가 가로챈 코드로 오래가는 토큰을 받지 못하게).
    let refresh_token = if issues_refresh_on_code(&cfg, app_opt.as_ref(), record.code_challenge.as_deref()) {
        let rt = format!("krt_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        if let Err(e) = state
            .store
            .put_refresh(
                &rt,
                RefreshTokenRecord {
                    user_sub: user.sub.clone(),
                    client_id: record.client_id.clone(),
                    created_at_epoch: now_epoch(),
                    session_id: record.session_id.clone(),
                },
                cfg.integration_spec.refresh_token_ttl_secs,
            )
            .await
        {
            return store_unavailable(e);
        }
        Some(rt)
    } else {
        None
    };

    match issue_token_response(state, &user, &record.client_id, refresh_token, record.nonce, record.session_id.as_deref()).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(e) => oauth_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            &e.to_string(),
        ),
    }
}

pub(crate) async fn create_sso_code_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<CreateSsoCodeRequest>,
) -> Response {
    let claims = match verify_bearer_token(&state, &headers) {
        Ok(c) => c,
        Err(err_resp) => return err_resp,
    };
    let client_ip = extract_client_ip(&headers, addr, &state.db.current_config().login_protection);
    if let Err(resp) = access_policy::enforce_sub(&state, &claims.sub, Some(&req.client_id), &client_ip).await {
        return resp;
    }

    let cfg = state.db.current_config();
    let app_opt = match validate_registered_app(
        &cfg,
        &req.client_id,
        req.target_origin.as_deref(),
        None,
        req.code_challenge.as_deref(),
        req.code_challenge_method.as_deref(),
    ) {
        Ok(a) => a,
        Err((st, err_code, desc)) => {
            warn!(
                "🚫 Blocked /oauth2/v1/sso-code for client_id={}: {}",
                req.client_id, desc
            );
            state
                .db
                .log_audit("SSO_BLOCKED", &claims.sub, &req.client_id, &desc);
            return oauth_error(st, err_code, &desc);
        }
    };

    if let Err(resp) = consent::gate_json(&state, &cfg, &claims.sub, &consent::Resume {
        client_id: &req.client_id,
        code_challenge: req.code_challenge.as_deref(),
        code_challenge_method: req.code_challenge_method.as_deref(),
        nonce: req.nonce.as_deref(),
        ..Default::default()
    }) {
        return resp;
    }
    let code_ttl = app_opt
        .as_ref()
        .and_then(|a| a.sso_code_ttl_secs)
        .unwrap_or(cfg.integration_spec.sso_code_ttl_secs)
        .max(5);

    let code = format!("koc_{}", Uuid::new_v4().simple());
    if let Err(e) = state
        .store
        .put_auth_code(
            &code,
            AuthorizationCodeRecord {
                user_sub: claims.sub.clone(),
                client_id: req.client_id.clone(),
                code_challenge: req.code_challenge,
                code_challenge_method: req.code_challenge_method,
                nonce: req.nonce,
                ttl_secs: code_ttl,
                created_at_epoch: now_epoch(),
                session_id: None,
            },
        )
        .await
    {
        return store_unavailable(e);
    }

    state.db.log_audit(
        "SSO_CODE_ISSUED",
        &claims.name,
        &req.client_id,
        "Issued via Tray Bridge / Push Launcher (Step 2)",
    );

    info!(
        "✨ Issued One-Time SSO Code for user_sub={} target_client={}",
        claims.sub, req.client_id
    );

    (
        StatusCode::OK,
        Json(CreateSsoCodeResponse {
            code,
            client_id: req.client_id,
            expires_in: code_ttl,
        }),
    )
        .into_response()
}

pub(crate) async fn userinfo_handler(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let claims = match verify_bearer_token(&state, &headers) {
        Ok(c) => c,
        Err(err_resp) => return err_resp,
    };

    match resolve_user(&state, &claims.sub).await {
        Ok(user) => (StatusCode::OK, Json(UserInfoResponse::new(&user))).into_response(),
        Err(_) => oauth_error(StatusCode::NOT_FOUND, "invalid_token", "User not found"),
    }
}

/// 토큰과 userinfo가 내보내는 클레임(discovery `claims_supported`).
pub(crate) const SUPPORTED_CLAIMS: &[&str] = &[
    "sub", "iss", "aud", "exp", "iat", "jti", "nonce", "sid", "name", "email", "email_verified",
    "preferred_username", "groups", "department", "roles", "attributes",
];

/// `/oauth2/v1/userinfo` 응답: 기존 `UserInfo` 필드에 OIDC 표준 클레임을 더한다.
#[derive(Serialize)]
pub(crate) struct UserInfoResponse<'a> {
    #[serde(flatten)]
    user: &'a UserInfo,
    #[serde(skip_serializing_if = "Option::is_none")]
    preferred_username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    email_verified: Option<bool>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    groups: Vec<String>,
}

impl<'a> UserInfoResponse<'a> {
    pub(crate) fn new(user: &'a UserInfo) -> Self {
        Self {
            user,
            preferred_username: user.preferred_username(),
            email_verified: user.email_verified(),
            groups: user.groups(),
        }
    }
}

#[derive(serde::Deserialize)]
pub(crate) struct RevokeRequest {
    refresh_token: Option<String>,
}

pub(crate) async fn revoke_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RevokeRequest>,
) -> Response {
    if let Some(rt) = req.refresh_token {
        if let Err(e) = state.store.remove_refresh(&rt).await {
            return store_unavailable(e);
        }
    }
    StatusCode::OK.into_response()
}

/// Issues OAuth2/OIDC JWTs according to the server's `jwt_issuer` and per-app `RegisteredSsoApp` settings
pub(crate) async fn issue_token_response(
    state: &AppState,
    user: &UserInfo,
    client_id: &str,
    refresh_token: Option<String>,
    nonce: Option<String>,
    session_id: Option<&str>,
) -> anyhow::Result<TokenResponse> {
    let cfg = state.db.current_config();
    let id_sid = session_id.map(|s| app_sid(state, s, client_id));
    let app_opt = cfg
        .registered_apps
        .iter()
        .find(|a| a.client_id.eq_ignore_ascii_case(client_id));

    let effective_ttl = app_opt
        .and_then(|a| a.access_token_ttl_secs)
        .unwrap_or(cfg.integration_spec.access_token_ttl_secs)
        .max(60);

    let effective_mode = app_opt
        .map(|a| a.jwt_mode.as_str())
        .filter(|m| !m.is_empty() && !m.eq_ignore_ascii_case("default"))
        .or_else(|| {
            cfg.jwt_issuer
                .client_mode_overrides
                .get(client_id)
                .map(|s| s.as_str())
        })
        .unwrap_or(cfg.jwt_issuer.mode.as_str());

    if effective_mode.eq_ignore_ascii_case("relay") {
        if let Some(ext_cfg) = &cfg.jwt_issuer.external_idp {
            let resolved_token_url =
                resolve_server_url(&ext_cfg.token_endpoint, &state.local_base_url);
            info!(
                "🔀 [JWT Relay Mode] Relaying JWT issuance to External IdP '{}' ({}) for client_id={}",
                ext_cfg.provider_name, resolved_token_url, client_id
            );
            let relay_req = ExternalIdpIssueRequest {
                client_id: client_id.to_string(),
                user: user.clone(),
                nonce: nonce.clone(),
            };
            let mut req_builder = crate::metrics::with_ctx(state.http_client.post(&resolved_token_url), &crate::metrics::Outbound::current());
            if let Some(api_key) = &ext_cfg.api_key {
                req_builder = req_builder.header("X-External-IdP-Key", api_key);
            }
            let resp = req_builder.json(&relay_req).send().await?;
            if resp.status().is_success() {
                let ext_resp: ExternalIdpIssueResponse = resp.json().await?;
                return Ok(TokenResponse {
                    access_token: ext_resp.access_token,
                    id_token: ext_resp.id_token,
                    refresh_token,
                    token_type: "Bearer".to_string(),
                    expires_in: effective_ttl,
                    scope: "openid profile email roles attributes".to_string(),
                    user: user.clone(),
                });
            } else {
                warn!(
                    "⚠️ External IdP returned {}, falling back to self-issuance",
                    resp.status()
                );
            }
        }
    }

    let now = Utc::now().timestamp() as usize;
    let exp = now + effective_ttl as usize;

    let sig_alg_str = app_opt
        .and_then(|a| a.signing_algorithm.as_deref())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(cfg.jwt_issuer.signing_algorithm.as_str())
        .trim()
        .to_ascii_uppercase();

    // Hold one key for kid + signature so a concurrent rotation cannot mismatch them.
    let signing_key = state.keys.signing();
    let (jwt_alg, kid_val, hmac_enc_key) = match sig_alg_str.as_str() {
        "HS256" | "SHA256" | "HMAC-SHA256" => (
            Algorithm::HS256,
            "sumunjang-hmac-sha256".to_string(),
            Some(EncodingKey::from_secret(
                cfg.jwt_issuer.hmac_secret.as_bytes(),
            )),
        ),
        "HS384" | "SHA384" | "HMAC-SHA384" => (
            Algorithm::HS384,
            "sumunjang-hmac-sha384".to_string(),
            Some(EncodingKey::from_secret(
                cfg.jwt_issuer.hmac_secret.as_bytes(),
            )),
        ),
        "HS512" | "SHA512" | "HMAC-SHA512" => (
            Algorithm::HS512,
            "sumunjang-hmac-sha512".to_string(),
            Some(EncodingKey::from_secret(
                cfg.jwt_issuer.hmac_secret.as_bytes(),
            )),
        ),
        _ => (Algorithm::ES256, signing_key.kid.clone(), None),
    };

    let mut header = Header::new(jwt_alg);
    header.kid = Some(kid_val);

    let mut attrs = user.attributes.clone();
    attrs.insert(
        "issued_by".to_string(),
        serde_json::json!("sumunjang_self_issuer"),
    );
    attrs.insert(
        "jwt_alg".to_string(),
        serde_json::json!(format!("{:?}", jwt_alg)),
    );

    let access_claims = JwtClaims {
        sub: user.sub.clone(),
        iss: state.issuer.clone(),
        aud: client_id.to_string(),
        exp,
        iat: now,
        jti: Uuid::new_v4().to_string(),
        token_use: "access".to_string(),
        name: user.name.clone(),
        email: user.email.clone(),
        department: user.department.clone(),
        roles: user.roles.clone(),
        attributes: attrs.clone(),
        nonce: None,
        sid: None,
        preferred_username: user.preferred_username(),
        email_verified: user.email_verified(),
        groups: user.groups(),
    };

    let id_claims = JwtClaims {
        sub: user.sub.clone(),
        iss: state.issuer.clone(),
        aud: client_id.to_string(),
        exp,
        iat: now,
        jti: Uuid::new_v4().to_string(),
        token_use: "id".to_string(),
        name: user.name.clone(),
        email: user.email.clone(),
        department: user.department.clone(),
        roles: user.roles.clone(),
        attributes: attrs,
        nonce,
        sid: id_sid,
        preferred_username: user.preferred_username(),
        email_verified: user.email_verified(),
        groups: user.groups(),
    };

    let enc_key_ref = hmac_enc_key.as_ref().unwrap_or(&signing_key.encoding_key);
    let access_token = encode(&header, &access_claims, enc_key_ref)?;
    let id_token = encode(&header, &id_claims, enc_key_ref)?;

    let scope_str = app_opt
        .filter(|a| !a.allowed_scopes.is_empty())
        .map(|a| a.allowed_scopes.join(" "))
        .unwrap_or_else(|| "openid profile email roles attributes".to_string());

    Ok(TokenResponse {
        access_token,
        id_token,
        refresh_token,
        token_type: "Bearer".to_string(),
        expires_in: effective_ttl,
        scope: scope_str,
        user: user.clone(),
    })
}

/// Verifies a *user* token (access or id token issued by this server or the relay IdP).
/// - HS256/384/512 are accepted only if that algorithm is actually enabled in the config.
/// - Self-issued tokens must carry `iss == state.issuer`.
/// - Admin console tokens and any other `token_use` are rejected.
pub(crate) fn verify_token_str(state: &AppState, token: &str) -> Result<JwtClaims, String> {
    let claims = verify_signed_token(state, token)?;
    if claims.token_use != "access" && claims.token_use != "id" {
        return Err("Token is not a user access/id token".to_string());
    }
    Ok(claims)
}

pub(crate) fn verify_signed_token(state: &AppState, token: &str) -> Result<JwtClaims, String> {
    let hdr = jsonwebtoken::decode_header(token).map_err(|e| format!("Invalid JWT header: {}", e))?;
    let cfg = state.db.current_config();

    if matches!(hdr.alg, Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512) {
        if !hmac_signing_algorithms(&cfg).any(|a| a == hdr.alg) {
            return Err(format!("{:?} tokens are not enabled on this server", hdr.alg));
        }
        let mut validation = Validation::new(hdr.alg);
        validation.validate_aud = false;
        validation.set_issuer(&[state.issuer.as_str()]);
        let key = DecodingKey::from_secret(cfg.jwt_issuer.hmac_secret.as_bytes());
        return decode::<JwtClaims>(token, &key, &validation)
            .map(|d| d.claims)
            .map_err(|e| format!("HMAC JWT verification failed: {}", e));
    }

    if hdr.alg != Algorithm::ES256 {
        return Err(format!("Unsupported JWT algorithm {:?}", hdr.alg));
    }

    let mut self_validation = Validation::new(Algorithm::ES256);
    self_validation.validate_aud = false;
    self_validation.set_issuer(&[state.issuer.as_str()]);
    if let Ok(data) = state.keys.verify::<JwtClaims>(token, &self_validation) {
        return Ok(data.claims);
    }

    // Built-in relay IdP key: only trusted while some client actually uses relay mode.
    if relay_mode_in_use(&cfg) {
        let mut ext_validation = Validation::new(Algorithm::ES256);
        ext_validation.validate_aud = false;
        if let Ok(data) = decode::<JwtClaims>(token, &state.ext_decoding_key, &ext_validation) {
            return Ok(data.claims);
        }
    }
    Err("JWT verification failed".to_string())
}

fn relay_mode_in_use(cfg: &SsoServerConfig) -> bool {
    let is_relay = |m: &str| m.eq_ignore_ascii_case("relay");
    is_relay(&cfg.jwt_issuer.mode)
        || cfg.jwt_issuer.client_mode_overrides.values().any(|m| is_relay(m))
        || cfg.registered_apps.iter().any(|a| is_relay(&a.jwt_mode))
}

pub(crate) const ADMIN_AUDIENCE: &str = "sumunjang-admin-console";

/// Signs an Admin console session token with the dedicated `admin_auth.token_secret` (HS256).
pub(crate) fn sign_admin_token(cfg: &SsoServerConfig, claims: &JwtClaims) -> Result<String, jsonwebtoken::errors::Error> {
    let mut header = Header::new(Algorithm::HS256);
    header.kid = Some("sumunjang-admin-hmac-sha256".to_string());
    encode(
        &header,
        claims,
        &EncodingKey::from_secret(cfg.admin_auth.token_secret.as_bytes()),
    )
}

/// Verifies an Admin console token: HS256 with `admin_auth.token_secret`, `iss`, `aud` and `token_use == "admin"`.
pub(crate) fn verify_admin_token_str(state: &AppState, token: &str) -> Result<JwtClaims, String> {
    verify_admin_token_with_use(state, token, &[ADMIN_TOKEN_USE])
}

pub(crate) const ADMIN_TOKEN_USE: &str = "admin";
/// Restricted token issued while the admin still has to replace an initial password.
/// Only accepted by `POST /api/admin/password`.
pub(crate) const ADMIN_PWCHANGE_TOKEN_USE: &str = "admin_pwchange";
/// Short-lived token issued after the password step when MFA is on; only accepted by `POST /api/admin/login/mfa`.
pub(crate) const ADMIN_MFA_TOKEN_USE: &str = "admin_mfa";
/// Restricted token for admins that still have to enrol TOTP; only accepted by the MFA setup/enable endpoints.
pub(crate) const ADMIN_MFA_SETUP_TOKEN_USE: &str = "admin_mfa_setup";

pub(crate) fn verify_admin_token_with_use(
    state: &AppState,
    token: &str,
    allowed_uses: &[&str],
) -> Result<JwtClaims, String> {
    let cfg = state.db.current_config();
    if mesh_common::is_weak_secret(&cfg.admin_auth.token_secret) {
        return Err("Admin token secret is not initialised".to_string());
    }
    let mut validation = Validation::new(Algorithm::HS256);
    validation.set_audience(&[ADMIN_AUDIENCE]);
    validation.set_issuer(&[state.issuer.as_str()]);
    let key = DecodingKey::from_secret(cfg.admin_auth.token_secret.as_bytes());
    let claims = decode::<JwtClaims>(token, &key, &validation)
        .map(|d| d.claims)
        .map_err(|e| format!("Admin JWT verification failed: {}", e))?;
    if !allowed_uses.contains(&claims.token_use.as_str()) {
        return Err("Token is not valid for this admin operation".to_string());
    }
    // Tokens are stateless, so re-check the account on every use: disabling, deleting or demoting an admin
    // must take effect immediately, not when the token happens to expire.
    // 관리자 = 계정 테이블에서 관리자 역할이 있는 활성 사용자(dynamic_db/accounts.rs). 역할이 바뀌었으면 토큰도 무효다.
    let still_valid = state
        .db
        .admin_account(&claims.sub)
        .is_some_and(|a| claims.roles.first().is_some_and(|r| r.eq_ignore_ascii_case(&a.role)));
    if !still_valid {
        return Err("Admin account is disabled, removed or its role changed".to_string());
    }
    Ok(claims)
}

fn bearer_token(headers: &HeaderMap) -> Result<&str, Response> {
    let auth_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    match auth_header.strip_prefix("Bearer ") {
        Some(t) if !t.trim().is_empty() => Ok(t.trim()),
        _ => Err(oauth_error(
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "Missing or invalid Authorization Bearer header",
        )),
    }
}

/// `Authorization: Bearer <user token>` → verified user claims.
pub(crate) fn verify_bearer_token(state: &AppState, headers: &HeaderMap) -> Result<JwtClaims, Response> {
    let token = bearer_token(headers)?;
    verify_token_str(state, token)
        .map_err(|e| oauth_error(StatusCode::UNAUTHORIZED, "invalid_token", &e))
}

/// `Authorization: Bearer <admin token>` → verified admin claims.
pub(crate) fn verify_admin_bearer(state: &AppState, headers: &HeaderMap) -> Result<JwtClaims, Response> {
    let token = bearer_token(headers)?;
    verify_admin_token_str(state, token)
        .map_err(|e| oauth_error(StatusCode::UNAUTHORIZED, "invalid_token", &e))
}

pub(crate) fn oauth_error(status: StatusCode, error: &str, description: &str) -> Response {
    (
        status,
        Json(OAuthErrorResponse {
            error: error.to_string(),
            error_description: description.to_string(),
        }),
    )
        .into_response()
}

pub(crate) fn serde_urlencoded_parse(body: &str) -> Option<TokenRequest> {
    let mut req = TokenRequest::default();
    for pair in body.split('&') {
        let mut parts = pair.splitn(2, '=');
        let key = parts.next()?.trim();
        let val = parts.next().unwrap_or("").replace('+', " ");
        let decoded = urlencoding_decode(&val);
        match key {
            "grant_type" => req.grant_type = decoded,
            "client_id" => req.client_id = Some(decoded),
            "client_secret" => req.client_secret = Some(decoded),
            "username" => req.username = Some(decoded),
            "password" => req.password = Some(decoded),
            "refresh_token" => req.refresh_token = Some(decoded),
            "code" => req.code = Some(decoded),
            "code_verifier" => req.code_verifier = Some(decoded),
            "redirect_uri" => req.redirect_uri = Some(decoded),
            "scope" => req.scope = Some(decoded),
            "device_code" => req.device_code = Some(decoded),
            "mfa_code" => req.mfa_code = Some(decoded),
            _ => {}
        }
    }
    if req.grant_type.is_empty() {
        None
    } else {
        Some(req)
    }
}

pub(crate) fn urlencoding_decode(input: &str) -> String {
    let mut out = Vec::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
