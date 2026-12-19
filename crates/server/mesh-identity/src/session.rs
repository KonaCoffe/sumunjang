//! Central SSO session, ticket, tunnel approval and force-logout handlers.

use super::*;

// ============================================================================
// Central Master SSO Session & Ticket Handlers (Agentless & Hybrid Support)
// ============================================================================

pub(crate) async fn session_login_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<SessionLoginRequest>,
) -> Response {
    let cfg = state.db.current_config();
    let caller_ip = extract_client_ip(&headers, addr, &state.db.current_config().login_protection);
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("unknown")
        .to_string();

    let client_id_ref = req.client_id.as_deref().unwrap_or("sumunjang-web-login");

    // Same checks as the other authorize paths: registered/enabled app, allowed origin, exact redirect_uri, PKCE.
    if let Some(cid) = req.client_id.as_deref() {
        let origin = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
        if let Err((st, code, desc)) = validate_registered_app(
            &cfg,
            cid,
            origin,
            req.redirect_uri.as_deref(),
            req.code_challenge.as_deref(),
            req.code_challenge_method.as_deref(),
        ) {
            return oauth_error(st, code, &desc);
        }
    }

    let (user, auth_source) = match authenticate_user_with_policy(
        &state,
        &req.username,
        &req.password,
        client_id_ref,
        None,
    )
    .await
    {
        Ok(res) => res,
        Err(e) => {
            if let Some(locked) = e.downcast_ref::<AccountLocked>() {
                return locked_response(locked.retry_after_secs);
            }
            warn!("❌ Session login failed for user={}: {}", req.username, e);
            state.db.log_audit("USER_LOGIN_FAIL", &req.username.chars().take(128).collect::<String>(), client_id_ref, &e.to_string());
            return oauth_error(StatusCode::UNAUTHORIZED, "invalid_credentials", &e.to_string());
        }
    };

    if let Err(resp) = password_policy::enforce_expiry(&state, &user, &auth_source, client_id_ref) {
        return resp;
    }

    let risk_outcome = risk::evaluate(&state, &user, &headers, &caller_ip, client_id_ref);
    if risk_outcome.assessment.action == risk::RiskAction::Deny {
        return risk::deny_response(&state, &user, &risk_outcome, client_id_ref);
    }
    let step_up = risk_outcome.assessment.action == risk::RiskAction::StepUp;
    if let Err(resp) = user_mfa::enforce_with_risk(&state, &user, req.mfa_code.as_deref(), client_id_ref, step_up).await {
        return resp;
    }

    if let Err(resp) = access_policy::enforce(&state, &user, req.client_id.as_deref(), &caller_ip) {
        return resp;
    }

    let (session_id, ttl_secs) = match create_master_session(
        &state,
        &user,
        "spa_web_login",
        caller_ip,
        user_agent,
        req.client_id.as_deref(),
    )
    .await
    {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    // Fully authenticated: this device/location is now part of the user's baseline.
    risk::record_success(&state, &user, &risk_outcome);

    state.db.log_audit(
        "SESSION_LOGIN",
        &user.username,
        client_id_ref,
        &format!("Created master session via {}", auth_source),
    );

    // Optional: issue OIDC authorization code immediately if client_id + redirect_uri requested
    let mut issued_code: Option<String> = None;
    let mut consent_url: Option<String> = None;
    let consent_missing = req.client_id.as_deref().map(|cid| consent::needs_consent(&state, &cfg, cid, &user.sub)).unwrap_or(false);
    if consent_missing {
        // Logged in, but a third-party app needs the user's approval first: no code until then.
        let cid = req.client_id.as_deref().unwrap_or_default();
        state.db.log_audit("CONSENT_REQUIRED", &user.username, cid, "authorization code withheld");
        consent_url = Some(consent::consent_url(&consent::Resume {
            client_id: cid,
            redirect_uri: req.redirect_uri.as_deref(),
            state: req.state.as_deref(),
            code_challenge: req.code_challenge.as_deref(),
            code_challenge_method: req.code_challenge_method.as_deref(),
            nonce: req.nonce.as_deref(),
        }));
    }
    if let Some(ref cid) = req.client_id.as_ref().filter(|_| !consent_missing) {
        let code_ttl = cfg.integration_spec.sso_code_ttl_secs.max(5);
        let code = match issue_auth_code(
            &state,
            &user.sub,
            &cid,
            req.code_challenge.clone(),
            req.code_challenge_method.clone(),
            req.nonce.clone(),
            code_ttl,
            Some(session_id.as_str()),
        )
        .await
        {
            Ok(c) => c,
            Err(e) => return store_unavailable(e),
        };
        issued_code = Some(code);
    }

    let cookie_val = session_cookie_value(&cfg, &session_id, ttl_secs);

    let redirect_url = if let (Some(ref redir), Some(ref c)) = (&req.redirect_uri, &issued_code) {
        let sep = if redir.contains('?') { '&' } else { '?' };
        let mut target = format!("{}{}code={}", redir, sep, c);
        if let Some(ref st) = req.state {
            target.push_str(&format!("&state={}", simple_percent_encode(st)));
        }
        Some(target)
    } else {
        None
    };

    let resp_body = SessionLoginResponse {
        success: true,
        session_id,
        user,
        code: issued_code,
        redirect_uri: redirect_url,
        state: req.state,
        consent_url,
    };

    let mut response = (StatusCode::OK, Json(resp_body)).into_response();
    if let Ok(hv) = header::HeaderValue::from_str(&cookie_val) {
        response.headers_mut().insert(header::SET_COOKIE, hv);
    }
    if let Some(did) = risk_outcome.new_cookie.as_deref().filter(|_| risk_outcome.active) {
        if let Ok(hv) = header::HeaderValue::from_str(&risk::device_set_cookie(&cfg, did)) {
            response.headers_mut().append(header::SET_COOKIE, hv);
        }
    }
    response
}

pub(crate) async fn session_status_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    let cfg = state.db.current_config();
    let sid_opt = extract_session_id(&headers, &cfg.integration_spec.session_cookie_name, None);

    let Some(sid) = sid_opt else {
        return (
            StatusCode::OK,
            Json(SessionStatusResponse {
                authenticated: false,
                session_id: None,
                user: None,
                auth_channel: None,
                bound_connection_id: None,
                expires_in: 0,
                available_apps: Vec::new(),
                branding: Some(cfg.login_branding.clone()),
            }),
        )
            .into_response();
    };

    let now_epoch = Utc::now().timestamp() as u64;
    match state.store.touch_session(&sid, None).await {
        Ok(Some(sess)) => {
            let rem_secs = sess.expires_at_epoch.saturating_sub(now_epoch);
            let apps: Vec<RegisteredSsoApp> = cfg
                .registered_apps
                .iter()
                .filter(|a| a.enabled)
                .cloned()
                .map(|mut a| {
                    // End users must never receive app credentials.
                    a.client_secret.clear();
                    a.backchannel_logout_uri = None;
                    a.post_logout_redirect_uris.clear();
                    a.service_roles.clear();
                    a.allow_client_credentials = false;
                    a
                })
                .collect();

            return (
                StatusCode::OK,
                Json(SessionStatusResponse {
                    authenticated: true,
                    session_id: Some(sess.session_id.clone()),
                    user: Some(sess.user.clone()),
                    auth_channel: Some(sess.auth_channel.clone()),
                    bound_connection_id: sess.bound_connection_id.clone(),
                    expires_in: rem_secs,
                    available_apps: apps,
                    branding: Some(cfg.login_branding.clone()),
                }),
            )
                .into_response();
        }
        Ok(None) => {}
        Err(e) => return store_unavailable(e),
    }

    (
        StatusCode::OK,
        Json(SessionStatusResponse {
            authenticated: false,
            session_id: None,
            user: None,
            auth_channel: None,
            bound_connection_id: None,
            expires_in: 0,
            available_apps: Vec::new(),
            branding: Some(cfg.login_branding.clone()),
        }),
    )
        .into_response()
}

pub(crate) async fn get_branding_handler(State(state): State<Arc<AppState>>) -> Json<LoginBrandingConfig> {
    let cfg = state.db.current_config();
    Json(cfg.login_branding)
}

pub(crate) async fn session_create_ticket_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<CreateSessionTicketRequest>,
) -> Response {
    let cfg = state.db.current_config();
    let sid_opt = req.session_id.clone().or_else(|| {
        extract_session_id(&headers, &cfg.integration_spec.session_cookie_name, None)
    });

    let mut user_sub_opt: Option<String> = None;
    if let Some(ref sid) = sid_opt {
        match state.store.get_session(sid).await {
            Ok(Some(sess)) if sess.expires_at_epoch > now_epoch() => user_sub_opt = Some(sess.user_sub.clone()),
            Ok(_) => {}
            Err(e) => return store_unavailable(e),
        }
    }

    if user_sub_opt.is_none() {
        if let Some(ref conn_id) = req.connection_id.clone().or_else(|| extract_connection_id(&headers, None)) {
            if let Some(tun) = tunnels::find(&state, conn_id).await {
                user_sub_opt = Some(tun.user_sub.clone());
            }
        }
    }

    let Some(user_sub) = user_sub_opt else {
        return oauth_error(
            StatusCode::UNAUTHORIZED,
            "session_required",
            "활성 세션 또는 연결이 없어 세션 티켓을 발급할 수 없습니다.",
        );
    };

    let ticket = format!("kst_{}", Uuid::new_v4().simple());
    let ttl_secs = cfg.integration_spec.session_ticket_ttl_secs.max(5);

    if let Err(e) = state
        .store
        .put_ticket(
            &ticket,
            SessionTicketRecord {
                ticket: ticket.clone(),
                session_id: sid_opt.clone(),
                connection_id: req.connection_id.clone(),
                user_sub,
                target_client_id: req.target_client_id,
                ttl_secs,
                created_at_epoch: now_epoch(),
            },
        )
        .await
    {
        return store_unavailable(e);
    }

    info!("🎟️ Issued one-time session ticket (sid present={})", sid_opt.is_some());

    (
        StatusCode::OK,
        Json(CreateSessionTicketResponse {
            session_ticket: ticket,
            session_id: sid_opt,
            connection_id: req.connection_id,
            expires_in: ttl_secs,
        }),
    )
        .into_response()
}

pub(crate) async fn session_authorize_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<SessionAuthorizeRequest>,
) -> Response {
    let cfg = state.db.current_config();
    let origin = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());

    let app_opt = match validate_registered_app(
        &cfg,
        &req.client_id,
        origin,
        req.redirect_uri.as_deref(),
        req.code_challenge.as_deref(),
        req.code_challenge_method.as_deref(),
    ) {
        Ok(a) => a,
        Err((st, code, desc)) => return oauth_error(st, code, &desc),
    };

    let mut resolved_user_sub: Option<String> = None;
    let mut resolved_session_id: Option<String> = None;

    // 1순위: session_ticket
    if let Some(ticket_str) = req.session_ticket.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let taken_ticket = match state.store.take_ticket(ticket_str).await {
            Ok(t) => t,
            Err(e) => return store_unavailable(e),
        };
        if let Some(ticket_rec) = taken_ticket {
            if ticket_rec.age_secs() <= ticket_rec.ttl_secs
                && ticket_rec.target_client_id.as_deref().map_or(true, |t| t == req.client_id)
            {
                resolved_session_id = ticket_rec.session_id.clone();
                resolved_user_sub = Some(ticket_rec.user_sub);
            }
        }
    }

    // 2순위: session_id
    if resolved_user_sub.is_none() {
        let sid_opt = req.session_id.clone().or_else(|| {
            extract_session_id(&headers, &cfg.integration_spec.session_cookie_name, None)
        });
        if let Some(ref sid) = sid_opt {
            match state.store.touch_session(sid, None).await {
                Ok(Some(sess)) => {
                    resolved_user_sub = Some(sess.user_sub.clone());
                    resolved_session_id = Some(sess.session_id.clone());
                }
                Ok(None) => {}
                Err(e) => return store_unavailable(e),
            }
        }
    }

    // 3순위: connection_id
    if resolved_user_sub.is_none() {
        let conn_opt = req.connection_id.clone().or_else(|| extract_connection_id(&headers, None));
        if let Some(ref cid) = conn_opt {
            if let Some(tun) = tunnels::find(&state, cid).await {
                resolved_user_sub = Some(tun.user_sub.clone());
            }
        }
    }

    let client_ip = extract_client_ip(&headers, addr, &cfg.login_protection);
    if let Some(sub) = resolved_user_sub.as_deref() {
        if let Err(resp) = access_policy::enforce_sub(&state, sub, Some(&req.client_id), &client_ip).await {
            return resp;
        }
    }
    let Some(user_sub) = resolved_user_sub else {
        return oauth_error(
            StatusCode::UNAUTHORIZED,
            "session_required",
            "유효한 세션, 티켓 또는 에이전트 연결 ID가 필요합니다.",
        );
    };

    let user = match resolve_user(&state, &user_sub).await {
        Ok(u) => u,
        Err(e) => return oauth_error(StatusCode::UNAUTHORIZED, "invalid_grant", &e.to_string()),
    };

    if let Err(resp) = consent::gate_json(&state, &cfg, &user.sub, &consent::Resume {
        client_id: &req.client_id,
        redirect_uri: req.redirect_uri.as_deref(),
        state: req.state.as_deref(),
        code_challenge: req.code_challenge.as_deref(),
        code_challenge_method: req.code_challenge_method.as_deref(),
        nonce: req.nonce.as_deref(),
    }) {
        return resp;
    }
    let code_ttl = app_opt
        .as_ref()
        .and_then(|a| a.sso_code_ttl_secs)
        .unwrap_or(cfg.integration_spec.sso_code_ttl_secs)
        .max(5);

    let code = match issue_auth_code(
        &state,
        &user.sub,
        &req.client_id,
        req.code_challenge,
        req.code_challenge_method,
        req.nonce,
        code_ttl,
        resolved_session_id.as_deref(),
    )
    .await
    {
        Ok(c) => c,
        Err(e) => return store_unavailable(e),
    };

    (
        StatusCode::OK,
        Json(TrayAuthorizeResponse {
            code,
            client_id: req.client_id,
            expires_in: code_ttl,
            state: req.state,
            user,
        }),
    )
        .into_response()
}

pub(crate) async fn session_logout_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    let cfg = state.db.current_config();
    let sid_opt = extract_session_id(&headers, &cfg.integration_spec.session_cookie_name, None);

    if let Some(ref sid) = sid_opt {
        let removed = match state.store.remove_session(sid).await {
            Ok(r) => r,
            Err(e) => return store_unavailable(e),
        };
        if let Some(sess) = removed {
            state.db.log_audit(
                "SESSION_LOGOUT",
                &sess.user.username,
                "all",
                "Revoked master session",
            );
            terminate_session(&state, sess);
        }
    }

    let cookie_name = &cfg.integration_spec.session_cookie_name;
    let same_site = &cfg.integration_spec.session_cookie_same_site;
    let secure_flag = if cfg.integration_spec.session_cookie_secure { "; Secure" } else { "" };
    let clear_cookie = format!(
        "{}=; Path=/; HttpOnly; SameSite={}{}; Max-Age=0",
        cookie_name, same_site, secure_flag
    );

    let mut response = (
        StatusCode::OK,
        Json(serde_json::json!({
            "success": true,
            "message": "마스터 세션이 성공적으로 로그아웃되었습니다."
        })),
    )
        .into_response();

    if let Ok(hv) = header::HeaderValue::from_str(&clear_cookie) {
        response.headers_mut().insert(header::SET_COOKIE, hv);
    }
    response
}

#[derive(Deserialize)]
pub(crate) struct TunnelBindQuery {
    connection_id: String,
    return_to: Option<String>,
}

/// Tunnel ids are `tun_` + 32 hex chars; anything else must never reach a Set-Cookie header.
fn is_valid_tunnel_id(id: &str) -> bool {
    id.len() == 36 && id.starts_with("tun_") && id[4..].bytes().all(|b| b.is_ascii_hexdigit())
}

/// Only same-site relative paths (`/path?x`) — no scheme, host, `//` or backslash tricks.
pub(crate) fn is_safe_return_to(r: &str) -> bool {
    r.starts_with('/') && !r.starts_with("//") && !r.contains('\\') && !r.chars().any(|c| c.is_control())
}

pub(crate) async fn tunnel_bind_cookie_handler(
    Query(q): Query<TunnelBindQuery>,
) -> Response {
    if !is_valid_tunnel_id(&q.connection_id) {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "connection_id 형식이 올바르지 않습니다.");
    }
    if q.return_to.as_deref().map(|r| !is_safe_return_to(r)).unwrap_or(false) {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "return_to는 같은 사이트의 상대 경로만 허용됩니다.");
    }
    let cookie_val = format!(
        "sumunjang_conn_id={}; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400",
        q.connection_id
    );

    let mut resp = if let Some(ref r) = q.return_to {
        Redirect::temporary(r).into_response()
    } else {
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "status": "ok",
                "bound_connection_id": q.connection_id
            })),
        )
            .into_response()
    };

    if let Ok(hv) = header::HeaderValue::from_str(&cookie_val) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp
}

pub(crate) async fn tunnel_approve_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<TunnelApproveRequest>,
) -> Response {
    let claims = match verify_bearer_token(&state, &headers) {
        Ok(c) => c,
        Err(err_resp) => return err_resp,
    };

    if tunnels::resolve_pending(&state, &req.request_id, &claims.sub, req.approved).await {
        return (StatusCode::OK, Json(serde_json::json!({ "status": "ok" }))).into_response();
    }

    oauth_error(
        StatusCode::BAD_REQUEST,
        "invalid_request",
        "Pending tunnel request not found or user mismatch",
    )
}

#[derive(serde::Deserialize)]
pub(crate) struct ForceLogoutRequest {
    username: Option<String>,
}

pub(crate) async fn tunnel_force_logout_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ForceLogoutRequest>,
) -> Response {
    let mut pushed = 0usize;
    let mut affected_subs: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for tunnel in tunnels::list_all(&state).await {
        let should_push = match req.username.as_deref() {
            Some(target_u) => resolve_user(&state, &tunnel.user_sub)
                .await
                .map(|u| u.username.eq_ignore_ascii_case(target_u))
                .unwrap_or(false),
            None => true,
        };
        if should_push {
            let data = r#"{"reason":"관리자에 의해 원격 로그아웃되었습니다."}"#.to_string();
            if tunnels::push_event(&state, &tunnel, "force_logout", data, false).await {
                pushed += 1;
            }
            affected_subs.insert(tunnel.user_sub.clone());
        }
    }
    // A named user is also logged out of the central web session(s), even without an open tunnel.
    if let Some(target_u) = req.username.as_deref() {
        let snap = state.db.current_snapshot();
        if let Some(row) = snap.by_username.get(&target_u.to_ascii_lowercase()).or_else(|| snap.by_username.get(target_u)) {
            affected_subs.insert(row.user_info.sub.clone());
        }
    }
    let mut ended_sessions = 0usize;
    for sub in &affected_subs {
        ended_sessions += end_user_sessions(&state, sub, "Admin force logout").await;
    }
    state.db.log_audit(
        "FORCE_LOGOUT",
        req.username.as_deref().unwrap_or("ALL_USERS"),
        "ADMIN",
        &format!("Pushed SSE force_logout to {} tunnel(s), ended {} web session(s)", pushed, ended_sessions),
    );
    info!("🚨 Pushed SSE force_logout to {} Tray tunnel(s)", pushed);
    (
        StatusCode::OK,
        Json(serde_json::json!({ "pushed_tunnels": pushed, "ended_sessions": ended_sessions })),
    )
        .into_response()
}
