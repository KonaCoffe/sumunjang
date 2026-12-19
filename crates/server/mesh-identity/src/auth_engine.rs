//! Registered-app validation, client policy and dynamic user authentication (internal DB / remote API / hybrid).

use super::*;

// ============================================================================
// Registered SSO App Validation & Policy Enforcement
// ============================================================================

/// Validates whether `client_id` is allowed to participate in SSO flows.
/// When `integration_spec.enforce_registered_apps` is `true`, only apps present in
/// `registered_apps` with `enabled == true` are allowed.
/// Origins (`scheme://host[:port]`) of every instance running in this process (one per tenant).
static OWN_ORIGINS: std::sync::RwLock<Vec<String>> = std::sync::RwLock::new(Vec::new());

/// Registers a URL whose origin counts as "this server" for the registered-app origin check.
pub(crate) fn register_own_origin(url: &str) {
    if let Ok(u) = url::Url::parse(url.trim()) {
        let origin = u.origin().ascii_serialization();
        if origin != "null" {
            if let Ok(mut g) = OWN_ORIGINS.write() {
                if !g.iter().any(|o| o.eq_ignore_ascii_case(&origin)) {
                    g.push(origin);
                }
            }
        }
    }
}

fn is_own_origin(origin: &str) -> bool {
    OWN_ORIGINS.read().map(|g| g.iter().any(|o| o.eq_ignore_ascii_case(origin.trim_end_matches('/')))).unwrap_or(false)
}

pub(crate) fn validate_registered_app(
    cfg: &SsoServerConfig,
    client_id: &str,
    caller_origin: Option<&str>,
    redirect_uri: Option<&str>,
    pkce_challenge: Option<&str>,
    pkce_method: Option<&str>,
) -> Result<Option<RegisteredSsoApp>, (StatusCode, &'static str, String)> {
    let trimmed_id = client_id.trim();
    if trimmed_id.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "invalid_client",
            "client_id가 누락되었습니다.".to_string(),
        ));
    }

    let found_app = cfg
        .registered_apps
        .iter()
        .find(|a| a.client_id.eq_ignore_ascii_case(trimmed_id))
        .cloned();

    if cfg.integration_spec.enforce_registered_apps {
        let Some(ref app) = found_app else {
            return Err((
                StatusCode::UNAUTHORIZED,
                "unauthorized_client",
                format!(
                    "등록되지 않은 SSO 앱(client_id='{}')입니다. Admin 콘솔에서 먼저 SSO 앱을 등록해 주세요.",
                    trimmed_id
                ),
            ));
        };

        if !app.enabled {
            return Err((
                StatusCode::FORBIDDEN,
                "unauthorized_client",
                format!(
                    "비활성화(Disabled)된 SSO 앱(client_id='{}')입니다. Admin 콘솔에서 앱을 활성화해 주세요.",
                    trimmed_id
                ),
            ));
        }
    }

    if let Some(ref app) = found_app {
        if !app.enabled {
            return Err((
                StatusCode::FORBIDDEN,
                "unauthorized_client",
                format!("비활성화된 SSO 앱입니다: {}", trimmed_id),
            ));
        }

        // Validate Web Origin if provided and app has non-empty allowed_origins
        if let Some(orig) = caller_origin {
            let clean_orig = orig.trim();
            // The SSO server's own pages (login SPA, consent, portal) are same-origin by definition: their `Origin`
            // header is this server's issuer, whatever port it runs on. (The old dev port 14000 stays accepted.)
            let is_admin_origin = clean_orig.contains(":14000") || is_own_origin(clean_orig);
            if !clean_orig.is_empty()
                && !is_admin_origin
                && !app.allowed_origins.is_empty()
                && !app
                    .allowed_origins
                    .iter()
                    .any(|o| o.eq_ignore_ascii_case(clean_orig) || o == "*")
            {
                return Err((
                    StatusCode::FORBIDDEN,
                    "forbidden_origin",
                    format!(
                        "Origin '{}'은(는) 앱 '{}'의 허용된 Origin 목록({:?})에 포함되지 않습니다.",
                        clean_orig, app.client_id, app.allowed_origins
                    ),
                ));
            }
        }

        // Validate redirect_uri if provided and app has non-empty redirect_uris
        if let Some(redir) = redirect_uri {
            let clean_redir = redir.trim();
            // An app without registered redirect URIs cannot receive redirects (use "*" to allow any explicitly).
            if !clean_redir.is_empty()
                && !app
                    .redirect_uris
                    .iter()
                    .any(|r| r.eq_ignore_ascii_case(clean_redir) || r == "*")
            {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "invalid_redirect_uri",
                    format!(
                        "redirect_uri '{}'은(는) 앱 '{}'에 등록된 URI가 아닙니다.",
                        clean_redir, app.client_id
                    ),
                ));
            }
        }

        // Validate PKCE requirement
        let pkce_required = app.require_pkce || cfg.integration_spec.require_pkce_by_default;
        if pkce_required && pkce_challenge.map(str::trim).unwrap_or("").is_empty() {
            return Err((
                StatusCode::BAD_REQUEST,
                "invalid_request",
                format!(
                    "앱 '{}'은(는) PKCE(code_challenge) 검증이 필수입니다.",
                    app.client_id
                ),
            ));
        }

        if let Some(m) = pkce_method {
            let clean_m = m.trim();
            if !clean_m.is_empty() {
                let allowed_list = if !app.allowed_pkce_methods.is_empty() {
                    &app.allowed_pkce_methods
                } else {
                    &cfg.integration_spec.allowed_pkce_methods
                };
                if !allowed_list
                    .iter()
                    .any(|am| am.eq_ignore_ascii_case(clean_m))
                {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "invalid_request",
                        format!(
                            "PKCE 방식 '{}'은(는) 허용되지 않습니다. 허용 목록: {:?}",
                            clean_m, allowed_list
                        ),
                    ));
                }
            }
        }
    }

    // Never hand out redirects for an unknown client (only reachable when enforce_registered_apps is off).
    if found_app.is_none() && redirect_uri.map(|r| !r.trim().is_empty()).unwrap_or(false) {
        return Err((
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            format!("등록되지 않은 client_id('{}')에는 redirect_uri를 사용할 수 없습니다.", trimmed_id),
        ));
    }

    Ok(found_app)
}

pub(crate) async fn client_policy_handler(State(state): State<Arc<AppState>>) -> Json<ClientPolicyResponse> {
    let cfg = state.db.current_config();
    let mut origins = vec![
        "http://127.0.0.1:14000".to_string(),
        "http://localhost:14000".to_string(),
        "http://127.0.0.1:19876".to_string(),
        "http://localhost:19876".to_string(),
    ];
    let mut client_ids = Vec::new();
    for app in &cfg.registered_apps {
        if app.enabled {
            client_ids.push(app.client_id.clone());
            for o in &app.allowed_origins {
                if !origins.iter().any(|existing| existing.eq_ignore_ascii_case(o)) {
                    origins.push(o.clone());
                }
            }
        }
    }
    Json(ClientPolicyResponse {
        enforce_registered_apps: cfg.integration_spec.enforce_registered_apps,
        allowed_origins: origins,
        registered_client_ids: client_ids,
    })
}

// ============================================================================
// Dynamic User Authentication Engine (Internal DB / Remote Auth API / Hybrid)
// ============================================================================

/// Password login for SSO users with brute-force protection:
/// locked accounts fail fast with `AccountLocked`; failures count toward the lock, success resets it.
pub(crate) async fn authenticate_user_with_policy(
    state: &AppState,
    username: &str,
    password: &str,
    client_id: &str,
    source_override: Option<&str>,
) -> anyhow::Result<(UserInfo, String)> {
    let protection = state.db.current_config().login_protection;
    if let Err(retry_after_secs) = state.login_guard.check_account(&protection, "user", username).await {
        state.db.log_audit("USER_LOGIN_BLOCKED", username, client_id, "Account temporarily locked");
        return Err(AccountLocked { retry_after_secs }.into());
    }
    match authenticate_user_unguarded(state, username, password, client_id, source_override).await {
        Ok(res) => {
            state.login_guard.account_succeeded("user", username).await;
            // Directory users are not in the user DB; remember them so refresh/SSO lookups by `sub` work.
            if !res.1.starts_with("internal_db") {
                let spec = &state.db.current_config().integration_spec;
                let ttl = spec.refresh_token_ttl_secs.max(spec.master_session_ttl_secs);
                if let Err(e) = state.store.put_external_user(&res.0, ttl).await {
                    warn!("could not remember directory user '{}': {}", res.0.sub, e);
                }
            }
            Ok(res)
        }
        Err(e) => {
            if let Some(secs) = state.login_guard.account_failed(&protection, "user", username).await {
                warn!("🔒 User account '{}' locked for {}s after repeated failures", username, secs);
                state.db.log_audit(
                    "ACCOUNT_LOCKED",
                    username,
                    client_id,
                    &format!("scope=user lockout_secs={}", secs),
                );
            }
            Err(e)
        }
    }
}

async fn authenticate_user_unguarded(
    state: &AppState,
    username: &str,
    password: &str,
    client_id: &str,
    source_override: Option<&str>,
) -> anyhow::Result<(UserInfo, String)> {
    let cfg = state.db.current_config();
    let source = source_override
        .unwrap_or(cfg.remote_auth.auth_source.as_str())
        .trim()
        .to_ascii_lowercase();

    match source.as_str() {
        "remote_api" | "remote" => {
            let u = authenticate_via_remote_api(state, &cfg, username, password, client_id).await?;
            Ok((u, "remote_api".to_string()))
        }
        "ldap" => {
            let u = authenticate_via_ldap(&cfg.ldap, username, password).await?;
            Ok((u, "ldap".to_string()))
        }
        "hybrid_ldap_first" => match authenticate_via_ldap(&cfg.ldap, username, password).await {
            Ok(u) => Ok((u, "ldap (hybrid_ldap_first)".to_string())),
            Err(ldap_err) => {
                warn!(
                    "⚠️ LDAP auth failed ({}), falling back to Internal DB for user={}",
                    ldap_err, username
                );
                let u = state.db.authenticate_user(username, password)?;
                Ok((u, "internal_db (fallback_from_ldap)".to_string()))
            }
        },
        "hybrid_remote_first" => {
            match authenticate_via_remote_api(state, &cfg, username, password, client_id).await {
                Ok(u) => Ok((u, "remote_api (hybrid_remote_first)".to_string())),
                Err(remote_err) => {
                    warn!(
                        "⚠️ Remote Auth failed ({}), falling back to Internal DB for user={}",
                        remote_err, username
                    );
                    let u = state.db.authenticate_user(username, password)?;
                    Ok((u, "internal_db (fallback_from_remote)".to_string()))
                }
            }
        }
        "hybrid_db_first" | "hybrid" => match state.db.authenticate_user(username, password) {
            Ok(u) => Ok((u, "internal_db (hybrid_db_first)".to_string())),
            Err(_) => {
                let u =
                    authenticate_via_remote_api(state, &cfg, username, password, client_id).await?;
                Ok((u, "remote_api (fallback_from_db)".to_string()))
            }
        },
        _ => {
            let u = state.db.authenticate_user(username, password)?;
            Ok((u, "internal_db".to_string()))
        }
    }
}

/// Resolves relative paths (e.g. `/mock-remote-auth/verify`) or local `/mock-` URLs
/// against the server's active `issuer` URL so changing the port never breaks built-in endpoints.
pub(crate) fn resolve_server_url(raw_url: &str, active_issuer: &str) -> String {
    let trimmed = raw_url.trim();
    let base = active_issuer.trim_end_matches('/');
    if trimmed.starts_with('/') {
        return format!("{}{}", base, trimmed);
    }
    if (trimmed.starts_with("http://127.0.0.1:") || trimmed.starts_with("http://localhost:"))
        && trimmed.contains("/mock-")
    {
        if let Some(idx) = trimmed.find("/mock-") {
            return format!("{}{}", base, &trimmed[idx..]);
        }
    }
    trimmed.to_string()
}

pub(crate) async fn authenticate_via_remote_api(
    state: &AppState,
    cfg: &SsoServerConfig,
    username: &str,
    password: &str,
    client_id: &str,
) -> anyhow::Result<UserInfo> {
    let r_cfg = &cfg.remote_auth;
    let raw_endpoint = r_cfg.login_endpoint.trim();
    if raw_endpoint.is_empty() {
        anyhow::bail!("원격 인증 엔드포인트(remote_auth.login_endpoint)가 설정되지 않았습니다.");
    }
    let endpoint = resolve_server_url(raw_endpoint, &state.local_base_url);

    let mut payload = serde_json::Map::new();
    payload.insert(
        r_cfg.request_mapping.username_field.clone(),
        Value::String(username.to_string()),
    );
    payload.insert(
        r_cfg.request_mapping.password_field.clone(),
        Value::String(password.to_string()),
    );
    payload.insert(
        r_cfg.request_mapping.client_id_field.clone(),
        Value::String(client_id.to_string()),
    );
    for (k, v) in &r_cfg.request_mapping.static_fields {
        payload.insert(k.clone(), v.clone());
    }

    let timeout = Duration::from_millis(r_cfg.timeout_ms.max(500));
    let req_builder = if r_cfg.http_method.eq_ignore_ascii_case("GET") {
        state.http_client.get(&endpoint)
    } else {
        state.http_client.post(&endpoint)
    }
    .timeout(timeout);
    let mut req_builder = crate::metrics::with_ctx(req_builder, &crate::metrics::Outbound::current());

    if let Some(ref key) = r_cfg.api_key {
        if !r_cfg.api_key_header.trim().is_empty() && !key.trim().is_empty() {
            req_builder = req_builder.header(r_cfg.api_key_header.trim(), key.trim());
        }
    }
    for (hk, hv) in &r_cfg.custom_headers {
        if !hk.trim().is_empty() {
            req_builder = req_builder.header(hk.trim(), hv.trim());
        }
    }

    let resp = req_builder.json(&Value::Object(payload)).send().await?;
    if !resp.status().is_success() {
        let status = resp.status();
        let err_text = resp.text().await.unwrap_or_default();
        anyhow::bail!("원격 인증 서버 거부 (HTTP {}): {}", status, err_text);
    }

    let body_json: Value = resp.json().await?;
    let rm = &r_cfg.response_mapping;

    if let Some(success_val) = get_json_field(&body_json, &rm.success_field) {
        let is_ok = match success_val {
            Value::Bool(b) => *b,
            Value::String(s) => {
                s.eq_ignore_ascii_case("true")
                    || s.eq_ignore_ascii_case("ok")
                    || s.eq_ignore_ascii_case("y")
                    || s == "1"
            }
            Value::Number(n) => n.as_i64().unwrap_or(0) != 0,
            _ => true,
        };
        if !is_ok {
            let msg = get_json_field(&body_json, "message")
                .and_then(|v| v.as_str())
                .unwrap_or("원격 인증 서버에서 자격증명을 거부했습니다.");
            anyhow::bail!("{}", msg);
        }
    }

    let sub = get_json_field(&body_json, &rm.sub_field)
        .and_then(val_to_string)
        .unwrap_or_else(|| format!("REMOTE-{}", username.to_ascii_uppercase()));
    let mapped_username = get_json_field(&body_json, &rm.username_field)
        .and_then(val_to_string)
        .unwrap_or_else(|| username.to_string());
    let name = get_json_field(&body_json, &rm.name_field)
        .and_then(val_to_string)
        .unwrap_or_else(|| mapped_username.clone());
    let email = get_json_field(&body_json, &rm.email_field)
        .and_then(val_to_string)
        .unwrap_or_default();
    let department = get_json_field(&body_json, &rm.department_field)
        .and_then(val_to_string)
        .unwrap_or_else(|| "원격인증연동부서".to_string());

    let roles = match get_json_field(&body_json, &rm.roles_field) {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(val_to_string)
            .collect::<Vec<String>>(),
        Some(Value::String(csv)) => csv
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        _ => vec!["USER".to_string(), "REMOTE_SSO_USER".to_string()],
    };

    let mut attributes = BTreeMap::new();
    if let Some(Value::Object(attr_obj)) = get_json_field(&body_json, &rm.attributes_field) {
        for (k, v) in attr_obj {
            attributes.insert(k.clone(), v.clone());
        }
    }
    attributes.insert("auth_source".to_string(), json!("remote_api"));

    Ok(UserInfo {
        sub,
        username: mapped_username,
        name,
        email,
        department,
        roles,
        attributes,
    })
}

pub(crate) fn get_json_field<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = root;
    for part in path.split('.').map(str::trim).filter(|s| !s.is_empty()) {
        match cur {
            Value::Object(map) => {
                cur = map
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(part))
                    .map(|(_, v)| v)?;
            }
            _ => return None,
        }
    }
    Some(cur)
}

pub(crate) fn val_to_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// Built-in Remote Authentication API Simulator (`POST /mock-remote-auth/verify`)
/// Allows testing `remote_api` or `hybrid` authentication modes immediately out-of-the-box!
pub(crate) async fn mock_remote_auth_verify_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(payload): Json<BTreeMap<String, Value>>,
) -> Response {
    let cfg = state.db.current_config();

    // This simulator verifies real internal-DB passwords, so it must not be an anonymous oracle that
    // sidesteps login lockout: callers must present `remote_auth.api_key` (our own remote-auth client does).
    let expected_key = cfg.remote_auth.api_key.as_deref().map(str::trim).filter(|k| !k.is_empty());
    let presented = headers
        .get(cfg.remote_auth.api_key_header.trim())
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("");
    if expected_key.map(|k| !mesh_common::secrets_equal(k, presented)).unwrap_or(true) {
        return oauth_error(StatusCode::UNAUTHORIZED, "invalid_api_key", "Valid remote auth API key required");
    }
    let u_field = &cfg.remote_auth.request_mapping.username_field;
    let p_field = &cfg.remote_auth.request_mapping.password_field;

    let username = payload
        .get(u_field)
        .or_else(|| payload.get("username"))
        .and_then(val_to_string)
        .unwrap_or_default();
    let password = payload
        .get(p_field)
        .or_else(|| payload.get("password"))
        .and_then(val_to_string)
        .unwrap_or_default();

    // Verify against internal DB or built-in remote test account
    if let Ok(mut user) = state.db.authenticate_user(&username, &password) {
        user.attributes
            .insert("remote_idp_verified".to_string(), json!(true));
        user.attributes
            .insert("remote_node".to_string(), json!("CORP-REMOTE-AUTH-GW-01"));
        return (
            StatusCode::OK,
            Json(json!({
                "authenticated": true,
                "sub": user.sub,
                "username": user.username,
                "name": user.name,
                "email": user.email,
                "department": user.department,
                "roles": user.roles,
                "attributes": user.attributes
            })),
        )
            .into_response();
    }

    (
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "authenticated": false,
            "message": "원격 인증 서버: 아이디 또는 비밀번호가 일치하지 않습니다."
        })),
    )
        .into_response()
}
