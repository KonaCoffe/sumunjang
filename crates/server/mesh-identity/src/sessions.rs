//! Master-session lifecycle beyond login: concurrent-session limits, session termination with OIDC
//! Back-Channel Logout notifications, and RP-Initiated Logout (`/oauth2/v1/logout`).

use super::*;

const BACKCHANNEL_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";
pub(crate) const BACKCHANNEL_TIMEOUT_SECS: u64 = 5;

// ---- creating master sessions ------------------------------------------------------------------

/// Creates a master SSO session for `user` after the concurrent-session policy is applied.
/// Returns `(session_id, ttl_secs)`; the caller sets the cookie with [`session_cookie_value`].
pub(crate) async fn create_master_session(
    state: &Arc<AppState>,
    user: &UserInfo,
    channel: &str,
    client_ip: String,
    user_agent: String,
    participating_client: Option<&str>,
) -> Result<(String, u64), Response> {
    enforce_session_limit(state, &user.sub, &user.username).await?;
    let cfg = state.db.current_config();
    let session_id = format!("ksess_{}", Uuid::new_v4().simple());
    let now = Utc::now().timestamp() as u64;
    let ttl_secs = cfg.integration_spec.master_session_ttl_secs.max(300);
    let rec = SsoSessionRecord {
        session_id: session_id.clone(),
        user_sub: user.sub.clone(),
        user: user.clone(),
        auth_channel: channel.to_string(),
        bound_connection_id: None,
        client_ip,
        user_agent,
        participating_clients: participating_client.map(|c| vec![c.to_string()]).unwrap_or_default(),
        created_at_epoch: now,
        last_accessed_epoch: now,
        expires_at_epoch: now + ttl_secs,
    };
    state.store.put_session(rec).await.map_err(store_unavailable)?;
    Ok((session_id, ttl_secs))
}

/// `Set-Cookie` value for the master session cookie.
pub(crate) fn session_cookie_value(cfg: &SsoServerConfig, session_id: &str, ttl_secs: u64) -> String {
    let spec = &cfg.integration_spec;
    let secure = if spec.session_cookie_secure { "; Secure" } else { "" };
    format!(
        "{}={}; Path=/; HttpOnly; SameSite={}{}; Max-Age={}",
        spec.session_cookie_name, session_id, spec.session_cookie_same_site, secure, ttl_secs
    )
}

// ---- concurrent session limit ------------------------------------------------------------------

/// Applies `session_policy` before a new master session for `user_sub` is created.
/// `kick_oldest` ends the oldest sessions to make room; `deny_new` refuses the login.
pub(crate) async fn enforce_session_limit(state: &Arc<AppState>, user_sub: &str, username: &str) -> Result<(), Response> {
    let policy = state.db.current_config().session_policy;
    if policy.max_sessions_per_user == 0 {
        return Ok(());
    }
    let limit = policy.max_sessions_per_user as usize;
    let mut live = state.store.list_user_sessions(user_sub).await.map_err(store_unavailable)?;
    if live.len() < limit {
        return Ok(());
    }
    if policy.on_exceed.eq_ignore_ascii_case("deny_new") {
        state.db.log_audit(
            "SESSION_LIMIT_DENIED",
            username,
            user_sub,
            &format!("max_sessions_per_user={}", limit),
        );
        return Err(oauth_error(
            StatusCode::CONFLICT,
            "session_limit_reached",
            "동시 로그인 가능 수를 초과했습니다. 다른 기기에서 로그아웃한 뒤 다시 시도해 주세요.",
        ));
    }
    while live.len() >= limit {
        let oldest = live.remove(0);
        if let Some(rec) = state.store.remove_session(&oldest.session_id).await.map_err(store_unavailable)? {
            state.db.log_audit(
                "SESSION_KICKED",
                &rec.user.username,
                user_sub,
                &format!("Ended oldest session ({}) at limit {}", rec.auth_channel, limit),
            );
            terminate_session(state, rec);
        }
    }
    Ok(())
}

/// Opaque per-app session id for the `sid` claim of `id_token` and `logout_token`. Derived (not the cookie
/// value, which is a bearer credential) and different per client, so apps cannot correlate sessions.
pub(crate) fn app_sid(state: &AppState, session_id: &str, client_id: &str) -> String {
    let secret = state.db.current_config().admin_auth.token_secret;
    let digest = Sha256::digest(format!("sid|{}|{}|{}", secret, session_id, client_id.to_ascii_lowercase()).as_bytes());
    digest.iter().take(16).map(|b| format!("{:02x}", b)).collect()
}

/// Ends every master session of a user (admin force-logout). Returns how many were ended.
pub(crate) async fn end_user_sessions(state: &Arc<AppState>, user_sub: &str, reason: &str) -> usize {
    let sessions = match state.store.list_user_sessions(user_sub).await {
        Ok(s) => s,
        Err(e) => {
            tracing::error!("session store error: {}", e);
            return 0;
        }
    };
    let mut ended = 0;
    for s in sessions {
        if let Ok(Some(rec)) = state.store.remove_session(&s.session_id).await {
            state.db.log_audit("SESSION_ENDED", &rec.user.username, user_sub, reason);
            terminate_session(state, rec);
            ended += 1;
        }
    }
    ended
}

// ---- back-channel logout -----------------------------------------------------------------------

#[derive(Serialize)]
struct LogoutTokenClaims {
    iss: String,
    sub: String,
    aud: String,
    iat: usize,
    exp: usize,
    jti: String,
    sid: String,
    events: Value,
}

fn make_logout_token(state: &AppState, client_id: &str, rec: &SsoSessionRecord) -> anyhow::Result<String> {
    let now = Utc::now().timestamp() as usize;
    let claims = LogoutTokenClaims {
        iss: state.issuer.clone(),
        sub: rec.user_sub.clone(),
        aud: client_id.to_string(),
        iat: now,
        exp: now + 120,
        jti: Uuid::new_v4().to_string(),
        sid: app_sid(state, &rec.session_id, client_id),
        events: json!({ BACKCHANNEL_EVENT: {} }),
    };
    let mut header = Header::new(Algorithm::ES256);
    let key = state.keys.signing();
    header.kid = Some(key.kid.clone());
    header.typ = Some("logout+jwt".to_string());
    Ok(encode(&header, &claims, &key.encoding_key)?)
}

/// Back-channel endpoints must be absolute http(s) URLs with a host.
pub(crate) fn valid_backchannel_uri(uri: &str) -> bool {
    let u = uri.trim().to_ascii_lowercase();
    (u.starts_with("https://") || u.starts_with("http://")) && u.len() > 8 && !u.contains(char::is_whitespace)
}

/// Notifies every participating app that registered a `backchannel_logout_uri` (fire-and-forget; failures
/// are logged and audited, they never block the logout).
pub(crate) fn terminate_session(state: &Arc<AppState>, rec: SsoSessionRecord) {
    terminate_session_except_sp(state, rec, None);
}

/// Like `terminate_session`, but a SAML SP that itself initiated the logout is not sent a LogoutRequest back.
pub(crate) fn terminate_session_except_sp(state: &Arc<AppState>, rec: SsoSessionRecord, except_sp: Option<&str>) {
    saml::push_logout_to_sps(state, &rec, except_sp);
    let cfg = state.db.current_config();
    for client_id in &rec.participating_clients {
        let Some(app) = cfg.registered_apps.iter().find(|a| a.client_id.eq_ignore_ascii_case(client_id)) else {
            continue;
        };
        let Some(uri) = app.backchannel_logout_uri.as_deref().map(str::trim).filter(|u| !u.is_empty()) else {
            continue;
        };
        if !valid_backchannel_uri(uri) {
            warn!("ignoring invalid backchannel_logout_uri for client {}", app.client_id);
            continue;
        }
        let token = match make_logout_token(state, &app.client_id, &rec) {
            Ok(t) => t,
            Err(e) => {
                warn!("could not build logout_token: {}", e);
                continue;
            }
        };
        let (st, uri, cid, sub) = (Arc::clone(state), uri.to_string(), app.client_id.clone(), rec.user_sub.clone());
        let ctx = crate::metrics::Outbound::current();
        tokio::spawn(async move {
            // No redirects: a logout endpoint must answer directly.
            let client = match reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(BACKCHANNEL_TIMEOUT_SECS))
                .build()
            {
                Ok(c) => c,
                Err(_) => return,
            };
            let outcome = crate::metrics::with_ctx(client.post(&uri), &ctx).form(&[("logout_token", token.as_str())]).send().await;
            let (ok, detail) = match outcome {
                Ok(r) if r.status().is_success() => (true, format!("HTTP {}", r.status().as_u16())),
                Ok(r) => (false, format!("HTTP {}", r.status().as_u16())),
                // Coarse classes only: detailed errors would turn the audit log into a port-scan oracle.
                Err(e) if e.is_timeout() => (false, "timeout".to_string()),
                Err(e) if e.is_connect() => (false, "connection failed".to_string()),
                Err(_) => (false, "request failed".to_string()),
            };
            st.db.log_audit(
                if ok { "BACKCHANNEL_LOGOUT_OK" } else { "BACKCHANNEL_LOGOUT_FAIL" },
                &cid,
                &sub,
                &detail,
            );
        });
    }
}

// ---- RP-initiated logout -----------------------------------------------------------------------

#[derive(Deserialize, Default)]
pub(crate) struct RpLogoutParams {
    id_token_hint: Option<String>,
    /// Accepted for spec compatibility; the client is taken from the verified `id_token_hint`.
    #[allow(dead_code)]
    client_id: Option<String>,
    post_logout_redirect_uri: Option<String>,
    state: Option<String>,
}

/// Verifies an `id_token_hint`: signature and issuer must be ours, but expiry is ignored (RFC: an OP
/// should accept an expired hint).
fn decode_id_token_hint(state: &AppState, token: &str) -> Option<JwtClaims> {
    let mut v = Validation::new(Algorithm::ES256);
    v.validate_exp = false;
    v.validate_aud = false;
    v.set_issuer(&[state.issuer.as_str()]);
    let claims = state.keys.verify::<JwtClaims>(token, &v).ok()?.claims;
    (claims.token_use == "id").then_some(claims)
}

async fn rp_logout(state: Arc<AppState>, headers: HeaderMap, p: RpLogoutParams) -> Response {
    let cfg = state.db.current_config();
    let hint = p.id_token_hint.as_deref().and_then(|t| decode_id_token_hint(&state, t));

    if let Some(sid) = extract_session_id(&headers, &cfg.integration_spec.session_cookie_name, None) {
        match state.store.remove_session(&sid).await {
            Ok(Some(rec)) => {
                state.db.log_audit("SESSION_LOGOUT", &rec.user.username, "all", "RP-initiated logout");
                terminate_session(&state, rec);
            }
            Ok(None) => {}
            Err(e) => return store_unavailable(e),
        }
    }

    // The redirect target must be registered for the client identified by the (valid) hint or `client_id`
    // together with a valid hint — never an arbitrary URL.
    let client_id = hint.as_ref().map(|h| h.aud.clone());
    let redirect = match (client_id, p.post_logout_redirect_uri.as_deref().map(str::trim).filter(|s| !s.is_empty())) {
        (Some(cid), Some(uri)) => cfg
            .registered_apps
            .iter()
            .find(|a| a.enabled && a.client_id.eq_ignore_ascii_case(&cid))
            .filter(|a| a.post_logout_redirect_uris.iter().any(|r| r == uri))
            .map(|_| uri.to_string()),
        _ => None,
    };

    let cookie_name = &cfg.integration_spec.session_cookie_name;
    let same_site = &cfg.integration_spec.session_cookie_same_site;
    let secure_flag = if cfg.integration_spec.session_cookie_secure { "; Secure" } else { "" };
    let clear_cookie = format!("{}=; Path=/; HttpOnly; SameSite={}{}; Max-Age=0", cookie_name, same_site, secure_flag);

    let mut resp = match redirect {
        Some(uri) => {
            let sep = if uri.contains('?') { '&' } else { '?' };
            let mut target = uri;
            if let Some(st) = p.state.as_deref() {
                target = format!("{}{}state={}", target, sep, simple_percent_encode(st));
            }
            Redirect::to(&target).into_response()
        }
        None => (StatusCode::OK, Json(json!({ "status": "logged_out" }))).into_response(),
    };
    if let Ok(hv) = header::HeaderValue::from_str(&clear_cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

/// `GET` is a cross-site navigation an attacker can trigger, so it only ends the session when the caller holds
/// a valid `id_token_hint` (proof it comes from a relying party). Otherwise the user is asked to confirm with a
/// `POST`, which SameSite cookies protect against forgery.
pub(crate) async fn rp_logout_get_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(p): Query<RpLogoutParams>,
) -> Response {
    let has_valid_hint = p.id_token_hint.as_deref().and_then(|t| decode_id_token_hint(&state, t)).is_some();
    if has_valid_hint {
        return rp_logout(state, headers, p).await;
    }
    let field = |name: &str, v: &Option<String>| {
        v.as_deref()
            .map(|v| format!("<input type=\"hidden\" name=\"{}\" value=\"{}\">", name, html_escape(v)))
            .unwrap_or_default()
    };
    let page = format!(
        "<!doctype html><html lang=\"ko\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>로그아웃</title></head>\
         <body style=\"font-family:sans-serif;background:#0f172a;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0\">\
         <form method=\"post\" action=\"/oauth2/v1/logout\" style=\"background:#1e293b;padding:28px;border-radius:12px;text-align:center\">\
         <p>SSO에서 로그아웃하시겠습니까?</p>{}{}{}{}\
         <button type=\"submit\" style=\"padding:10px 22px;border-radius:8px;border:0;background:#0284c7;color:#fff;font-size:15px;cursor:pointer\">로그아웃</button></form></body></html>",
        field("id_token_hint", &p.id_token_hint),
        field("client_id", &p.client_id),
        field("post_logout_redirect_uri", &p.post_logout_redirect_uri),
        field("state", &p.state),
    );
    Html(page).into_response()
}

/// Form-encoded (or empty) body — parsed by hand so a bare `POST` with no body still logs out.
pub(crate) async fn rp_logout_post_handler(State(state): State<Arc<AppState>>, headers: HeaderMap, body: String) -> Response {
    let mut p = RpLogoutParams::default();
    for pair in body.split('&').filter(|s| !s.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let v = urlencoding_decode(&v.replace('+', " "));
        match k {
            "id_token_hint" => p.id_token_hint = Some(v),
            "client_id" => p.client_id = Some(v),
            "post_logout_redirect_uri" => p.post_logout_redirect_uri = Some(v),
            "state" => p.state = Some(v),
            _ => {}
        }
    }
    rp_logout(state, headers, p).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backchannel_uri_validation() {
        assert!(valid_backchannel_uri("https://app.corp/bcl"));
        assert!(valid_backchannel_uri("http://127.0.0.1:5080/logout"));
        assert!(!valid_backchannel_uri("ftp://x/y"));
        assert!(!valid_backchannel_uri("javascript:alert(1)"));
        assert!(!valid_backchannel_uri("https://"));
        assert!(!valid_backchannel_uri("https://a b/c"));
    }
}
