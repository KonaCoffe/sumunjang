//! User consent for third-party apps (`registered_apps[].require_consent`).
//!
//! Every path that mints an authorization code asks `needs_consent` first. A browser redirect flow is sent
//! to the SPA page `/sso/consent` (the user sees the app and what it receives and approves or denies);
//! JSON endpoints answer `403 consent_required` with a `consent_url`. Approvals are stored per (user, app)
//! with the approved scopes; changing an app's scopes, an expired approval or a revocation asks again.
//! Revoking also kills the user's refresh tokens for that app.

use super::*;

/// What an app would receive: its configured scopes (default set when none are configured).
pub(crate) fn effective_scopes(app: &RegisteredSsoApp) -> Vec<String> {
    let mut s: Vec<String> = if app.allowed_scopes.is_empty() {
        ["openid", "profile", "email", "roles", "attributes"].iter().map(|s| s.to_string()).collect()
    } else {
        app.allowed_scopes.clone()
    };
    s.sort();
    s.dedup();
    s
}

fn describe(scope: &str) -> &'static str {
    match scope {
        "openid" => "로그인한 사용자임을 확인",
        "profile" => "이름, 부서 등 프로필 정보",
        "email" => "이메일 주소",
        "roles" => "소속 역할(권한 그룹)",
        "attributes" => "사번·직급 등 추가 사용자 속성",
        "offline_access" => "로그인하지 않은 동안에도 접근(리프레시 토큰)",
        _ => "앱이 요청한 추가 권한",
    }
}

fn find_app<'a>(cfg: &'a SsoServerConfig, client_id: &str) -> Option<&'a RegisteredSsoApp> {
    cfg.registered_apps.iter().find(|a| a.enabled && a.client_id.eq_ignore_ascii_case(client_id))
}

/// `true` when the app requires consent and this user has no valid, sufficient approval.
pub(crate) fn needs_consent(state: &AppState, cfg: &SsoServerConfig, client_id: &str, user_sub: &str) -> bool {
    let Some(app) = find_app(cfg, client_id).filter(|a| a.require_consent) else {
        return false;
    };
    let Some(grant) = state.db.get_consent(user_sub, client_id) else {
        return true;
    };
    let ttl = app.consent_ttl_days as i64 * 86_400;
    if ttl > 0 && Utc::now().timestamp() - grant.granted_at > ttl {
        return true;
    }
    !effective_scopes(app).iter().all(|s| grant.scopes.contains(s))
}

/// The authorization request to resume after approval, carried as query parameters.
#[derive(Default, Clone)]
pub(crate) struct Resume<'a> {
    pub client_id: &'a str,
    pub redirect_uri: Option<&'a str>,
    pub state: Option<&'a str>,
    pub code_challenge: Option<&'a str>,
    pub code_challenge_method: Option<&'a str>,
    pub nonce: Option<&'a str>,
}

fn query_of(r: &Resume) -> String {
    let mut q = format!("client_id={}", simple_percent_encode(r.client_id));
    for (k, v) in [
        ("redirect_uri", r.redirect_uri),
        ("state", r.state),
        ("code_challenge", r.code_challenge),
        ("code_challenge_method", r.code_challenge_method),
        ("nonce", r.nonce),
    ] {
        if let Some(v) = v.filter(|v| !v.is_empty()) {
            q.push_str(&format!("&{}={}", k, simple_percent_encode(v)));
        }
    }
    q
}

pub(crate) fn consent_url(r: &Resume) -> String {
    format!("/sso/consent?{}", query_of(r))
}

/// Response for JSON endpoints that cannot redirect.
pub(crate) fn consent_required_response(r: &Resume) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({
            "error": "consent_required",
            "error_description": "이 앱은 사용자의 동의가 필요합니다. consent_url에서 승인한 뒤 다시 시도하세요.",
            "consent_url": consent_url(r),
        })),
    )
        .into_response()
}

/// One-line gate for JSON endpoints: `Err(response)` when consent is missing.
pub(crate) fn gate_json(state: &AppState, cfg: &SsoServerConfig, user_sub: &str, r: &Resume) -> Result<(), Response> {
    if needs_consent(state, cfg, r.client_id, user_sub) {
        state.db.log_audit("CONSENT_REQUIRED", user_sub, r.client_id, "authorization code withheld");
        return Err(consent_required_response(r));
    }
    Ok(())
}

// ---- endpoints (browser session cookie) --------------------------------------------------------

/// The request must come from our own pages: a present `Origin` has to match the issuer.
pub(crate) fn same_origin(state: &AppState, headers: &HeaderMap) -> bool {
    match headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        None => true,
        Some(o) => {
            let issuer = state.issuer.trim_end_matches('/');
            let local = state.local_base_url.trim_end_matches('/');
            o.trim_end_matches('/') == issuer || o.trim_end_matches('/') == local
        }
    }
}

pub(crate) async fn session_user(state: &Arc<AppState>, headers: &HeaderMap) -> Result<SsoSessionRecord, Response> {
    let cfg = state.db.current_config();
    let Some(sid) = extract_session_id(headers, &cfg.integration_spec.session_cookie_name, None) else {
        return Err(oauth_error(StatusCode::UNAUTHORIZED, "session_required", "로그인이 필요합니다."));
    };
    match state.store.touch_session(&sid, None).await {
        Ok(Some(s)) => Ok(s),
        Ok(None) => Err(oauth_error(StatusCode::UNAUTHORIZED, "session_required", "로그인이 필요합니다.")),
        Err(e) => Err(store_unavailable(e)),
    }
}

#[derive(Deserialize)]
pub(crate) struct InfoQuery {
    client_id: String,
    redirect_uri: Option<String>,
}

/// `GET /oauth2/v1/consent/info?client_id=&redirect_uri=` — what the consent page shows.
pub(crate) async fn consent_info_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<InfoQuery>,
) -> Response {
    let sess = match session_user(&state, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let cfg = state.db.current_config();
    if let Err((st, code, desc)) = validate_registered_app(&cfg, &q.client_id, None, q.redirect_uri.as_deref(), None, None) {
        return oauth_error(st, code, &desc);
    }
    let Some(app) = find_app(&cfg, &q.client_id) else {
        return oauth_error(StatusCode::NOT_FOUND, "invalid_client", "등록되지 않은 앱입니다.");
    };
    let host = q
        .redirect_uri
        .as_deref()
        .and_then(|u| url::Url::parse(u).ok())
        .and_then(|u| u.host_str().map(|h| h.to_string()));
    let scopes: Vec<Value> = effective_scopes(app).iter().map(|s| json!({ "scope": s, "description": describe(s) })).collect();
    (
        StatusCode::OK,
        Json(json!({
            "client_id": app.client_id,
            "app_name": app.app_name,
            "description": app.description,
            "redirect_host": host,
            "scopes": scopes,
            "required": app.require_consent,
            "already_granted": !needs_consent(&state, &cfg, &q.client_id, &sess.user_sub),
            "user": { "name": sess.user.name, "username": sess.user.username },
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
pub(crate) struct DecisionRequest {
    client_id: String,
    approve: bool,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    code_challenge: Option<String>,
    #[serde(default)]
    code_challenge_method: Option<String>,
    #[serde(default)]
    nonce: Option<String>,
}

/// `POST /oauth2/v1/consent/decision` — records an approval (or denial) and says where to go next.
pub(crate) async fn consent_decision_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<DecisionRequest>,
) -> Response {
    if !same_origin(&state, &headers) {
        return oauth_error(StatusCode::FORBIDDEN, "invalid_origin", "허용되지 않은 출처의 요청입니다.");
    }
    let sess = match session_user(&state, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let cfg = state.db.current_config();
    // Same checks as the authorization endpoint: registered app, exact redirect_uri, PKCE rules.
    let app = match validate_registered_app(
        &cfg,
        &req.client_id,
        None,
        req.redirect_uri.as_deref(),
        req.code_challenge.as_deref(),
        req.code_challenge_method.as_deref(),
    ) {
        Ok(Some(a)) => a,
        Ok(None) => return oauth_error(StatusCode::BAD_REQUEST, "invalid_client", "등록되지 않은 앱입니다."),
        Err((st, code, desc)) => return oauth_error(st, code, &desc),
    };
    let resume = Resume {
        client_id: &app.client_id,
        redirect_uri: req.redirect_uri.as_deref(),
        state: req.state.as_deref(),
        code_challenge: req.code_challenge.as_deref(),
        code_challenge_method: req.code_challenge_method.as_deref(),
        nonce: req.nonce.as_deref(),
    };

    if !req.approve {
        state.db.log_audit("CONSENT_DENIED", &sess.user.username, &app.client_id, "user denied");
        let target = req.redirect_uri.as_deref().filter(|s| !s.is_empty()).map(|redir| {
            let sep = if redir.contains('?') { '&' } else { '?' };
            let mut t = format!("{}{}error=access_denied", redir, sep);
            if let Some(st) = req.state.as_deref() {
                t.push_str(&format!("&state={}", simple_percent_encode(st)));
            }
            t
        });
        return (StatusCode::OK, Json(json!({ "status": "denied", "redirect": target }))).into_response();
    }
    if !app.require_consent {
        return oauth_error(StatusCode::BAD_REQUEST, "consent_not_required", "이 앱은 동의가 필요하지 않습니다.");
    }
    state.db.put_consent(&sess.user_sub, &app.client_id, &effective_scopes(&app), Utc::now().timestamp());
    state.db.log_audit("CONSENT_GRANTED", &sess.user.username, &app.client_id, &effective_scopes(&app).join(" "));
    (
        StatusCode::OK,
        Json(json!({ "status": "granted", "redirect": format!("/oauth2/v1/authorize?{}", query_of(&resume)) })),
    )
        .into_response()
}

/// `GET /oauth2/v1/consents` — the signed-in user's approvals.
pub(crate) async fn list_consents_handler(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let sess = match session_user(&state, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let cfg = state.db.current_config();
    let items: Vec<Value> = state
        .db
        .list_consents(&sess.user_sub)
        .into_iter()
        .map(|g| {
            let name = find_app(&cfg, &g.client_id).map(|a| a.app_name.clone()).unwrap_or_else(|| g.client_id.clone());
            json!({ "client_id": g.client_id, "app_name": name, "scopes": g.scopes, "granted_at": g.granted_at })
        })
        .collect();
    (StatusCode::OK, Json(json!({ "items": items }))).into_response()
}

/// `DELETE /oauth2/v1/consents/:client_id` — withdraw an approval; the app's refresh tokens for this user die too.
pub(crate) async fn revoke_consent_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(client_id): Path<String>,
) -> Response {
    if !same_origin(&state, &headers) {
        return oauth_error(StatusCode::FORBIDDEN, "invalid_origin", "허용되지 않은 출처의 요청입니다.");
    }
    let sess = match session_user(&state, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let had = state.db.delete_consent(&sess.user_sub, &client_id);
    let revoked = state.store.revoke_refresh(false, Some(&sess.user_sub), Some(&client_id)).await.unwrap_or(0);
    state.db.log_audit("CONSENT_REVOKED", &sess.user.username, &client_id, &format!("refresh_tokens_revoked={}", revoked));
    (StatusCode::OK, Json(json!({ "status": "ok", "had_consent": had, "refresh_tokens_revoked": revoked }))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(scopes: &[&str]) -> RegisteredSsoApp {
        let mut a = mesh_common::default_registered_apps().remove(0);
        a.allowed_scopes = scopes.iter().map(|s| s.to_string()).collect();
        a
    }

    #[test]
    fn scopes_are_sorted_deduped_with_default_set() {
        assert_eq!(effective_scopes(&app(&["profile", "openid", "profile"])), vec!["openid", "profile"]);
        assert_eq!(effective_scopes(&app(&[])).len(), 5);
    }

    #[test]
    fn consent_url_encodes_the_request() {
        let r = Resume { client_id: "a b", redirect_uri: Some("https://x/cb?z=1&y=2"), state: Some("s&t"), ..Default::default() };
        let u = consent_url(&r);
        assert!(u.starts_with("/sso/consent?client_id=a%20b") || u.contains("client_id=a"), "{}", u);
        assert!(!u.contains("&y=2"), "redirect_uri must be percent-encoded: {}", u);
        assert!(!u.contains("s&t"));
    }
}
