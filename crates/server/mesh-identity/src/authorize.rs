//! Standard OIDC authorize redirect and SSE tunnel (events / authorize) handlers.

use super::*;

// ============================================================================
// Standard OIDC Redirect Authorize (`GET /oauth2/v1/authorize`) & Session Pipeline
// ============================================================================

#[derive(Deserialize)]
pub(crate) struct StandardAuthorizeQuery {
    client_id: String,
    redirect_uri: Option<String>,
    #[serde(rename = "response_type")]
    _response_type: Option<String>,
    state: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    nonce: Option<String>,
    prompt: Option<String>,
    /// Target specific active master session ("ksess_...")
    session_id: Option<String>,
    /// Target specific Tray SSE tunnel ("tun_...")
    connection_id: Option<String>,
    /// Target specific one-time session ticket ("kst_...")
    session_ticket: Option<String>,
    /// RFC 9126: reference to a request pushed to `/oauth2/v1/par`
    request_uri: Option<String>,
}

pub(crate) fn extract_cookie_value(headers: &HeaderMap, cookie_name: &str) -> Option<String> {
    headers.get(header::COOKIE).and_then(|v| v.to_str().ok()).and_then(|cookie_str| {
        for part in cookie_str.split(';') {
            let part = part.trim();
            if let Some((k, v)) = part.split_once('=') {
                if k.trim().eq_ignore_ascii_case(cookie_name) {
                    let clean = v.trim();
                    if !clean.is_empty() {
                        return Some(clean.to_string());
                    }
                }
            }
        }
        None
    })
}

pub(crate) fn extract_session_id(headers: &HeaderMap, cookie_name: &str, query_sid: Option<&str>) -> Option<String> {
    if let Some(s) = query_sid.filter(|s| !s.trim().is_empty()) {
        return Some(s.trim().to_string());
    }
    if let Some(s) = headers.get("x-sso-session-id").and_then(|v| v.to_str().ok()).filter(|s| !s.trim().is_empty()) {
        return Some(s.trim().to_string());
    }
    extract_cookie_value(headers, cookie_name)
}

pub(crate) fn extract_connection_id(headers: &HeaderMap, query_conn: Option<&str>) -> Option<String> {
    if let Some(s) = query_conn.filter(|s| !s.trim().is_empty()) {
        return Some(s.trim().to_string());
    }
    if let Some(s) = headers.get("x-sso-connection-id").and_then(|v| v.to_str().ok()).filter(|s| !s.trim().is_empty()) {
        return Some(s.trim().to_string());
    }
    extract_cookie_value(headers, "sumunjang_conn_id")
}

pub(crate) fn simple_percent_encode(input: &str) -> String {
    let mut out = String::new();
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' || b == b'~' {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

pub(crate) async fn standard_authorize_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(mut q): Query<StandardAuthorizeQuery>,
) -> Response {
    let cfg = state.db.current_config();
    if !cfg.integration_spec.enable_standard_authorize_redirect {
        return oauth_error(
            StatusCode::FORBIDDEN,
            "endpoint_disabled",
            "표준 /oauth2/v1/authorize 엔드포인트가 연동 규격 설정에서 비활성화되어 있습니다.",
        );
    }
    // RFC 9126: a pushed request replaces the query-string parameters; `require_par` apps cannot skip it.
    match crate::par::resolve(&state, &cfg, &q.client_id, q.request_uri.as_deref()).await {
        Ok(Some(p)) => {
            q.redirect_uri = p.redirect_uri;
            q.state = p.state;
            q.code_challenge = p.code_challenge;
            q.code_challenge_method = p.code_challenge_method;
            q.nonce = p.nonce;
        }
        Ok(None) => {}
        Err(resp) => return resp,
    }

    let origin = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
    let app_opt = match validate_registered_app(
        &cfg,
        &q.client_id,
        origin,
        q.redirect_uri.as_deref(),
        q.code_challenge.as_deref(),
        q.code_challenge_method.as_deref(),
    ) {
        Ok(a) => a,
        Err((st, code, desc)) => return oauth_error(st, code, &desc),
    };

    let caller_ip = extract_client_ip(&headers, addr, &state.db.current_config().login_protection);
    state.sse_tunnels.retain(|_, t| !t.tx.is_closed());

    let mut resolved_user_sub: Option<String> = None;
    let mut resolved_session_id: Option<String> = None;
    let mut resolved_channel = "unknown";

    // 1순위: 일회용 session_ticket 검증 및 소비
    if let Some(ticket_str) = q.session_ticket.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let taken_ticket = match state.store.take_ticket(ticket_str).await {
            Ok(t) => t,
            Err(e) => return store_unavailable(e),
        };
        if let Some(ticket_rec) = taken_ticket {
            if ticket_rec.age_secs() <= ticket_rec.ttl_secs {
                if ticket_rec.target_client_id.as_deref().map_or(true, |t| t == q.client_id) {
                    resolved_session_id = ticket_rec.session_id.clone();
                    resolved_user_sub = Some(ticket_rec.user_sub);
                    resolved_channel = "session_ticket";
                }
            }
        }
    }

    // 2순위: 중앙 웹 세션 session_id (sumunjang_sso_sid 쿠키 또는 헤더 또는 쿼리)
    if resolved_user_sub.is_none() {
        if let Some(ref sid) = extract_session_id(&headers, &cfg.integration_spec.session_cookie_name, q.session_id.as_deref()) {
            match state.store.touch_session(sid, Some(&q.client_id)).await {
                Ok(Some(sess_entry)) => {
                    resolved_user_sub = Some(sess_entry.user_sub.clone());
                    resolved_session_id = Some(sess_entry.session_id.clone());
                    resolved_channel = "central_web_session";
                }
                Ok(None) => {}
                Err(e) => return store_unavailable(e),
            }
        }
    }

    // 3순위: 명시적 연결 ID (connection_id 파라미터 / X-SSO-Connection-Id / sumunjang_conn_id 쿠키)
    if resolved_user_sub.is_none() {
        if let Some(ref conn_id) = extract_connection_id(&headers, q.connection_id.as_deref()) {
            if let Some(tun_entry) = tunnels::find(&state, conn_id).await {
                resolved_user_sub = Some(tun_entry.user_sub.clone());
                resolved_channel = "connection_id_tunnel";
            }
        }
    }

    // 4순위: 하위 호환용 IP 매칭 (allow_ip_fallback_matching: true 일 때만 허용)
    if resolved_user_sub.is_none() && cfg.integration_spec.allow_ip_fallback_matching {
        let matching_tunnels: Vec<tunnels::TunnelMeta> = tunnels::list_all(&state)
            .await
            .into_iter()
            .filter(|t| t.client_ip == caller_ip)
            .collect();

        if matching_tunnels.len() == 1 {
            resolved_user_sub = Some(matching_tunnels[0].user_sub.clone());
            resolved_channel = "ip_fallback_tunnel";
        } else if matching_tunnels.len() > 1 {
            warn!(
                "⚠️ Ambiguous multiple Tray tunnels ({}) detected for IP {}. Rejecting IP fallback.",
                matching_tunnels.len(),
                caller_ip
            );
        }
    }

    // 세션 식별 성공 시 일회용 OIDC code 발급
    if let Some(user_sub) = resolved_user_sub {
        if let Err(resp) = access_policy::enforce_sub(&state, &user_sub, Some(&q.client_id), &caller_ip).await {
            return resp;
        }
        let resume = consent::Resume {
            client_id: &q.client_id,
            redirect_uri: q.redirect_uri.as_deref(),
            state: q.state.as_deref(),
            code_challenge: q.code_challenge.as_deref(),
            code_challenge_method: q.code_challenge_method.as_deref(),
            nonce: q.nonce.as_deref(),
        };
        if consent::needs_consent(&state, &cfg, &q.client_id, &user_sub) {
            state.db.log_audit("CONSENT_REQUIRED", &user_sub, &q.client_id, "authorization code withheld");
            if q.prompt.as_deref() == Some("none") {
                return oauth_error(StatusCode::FORBIDDEN, "consent_required", "이 앱은 사용자의 동의가 필요합니다 (prompt=none).");
            }
            return Redirect::temporary(&consent::consent_url(&resume)).into_response();
        }
        let code_ttl = app_opt
            .as_ref()
            .and_then(|a| a.sso_code_ttl_secs)
            .unwrap_or(cfg.integration_spec.sso_code_ttl_secs)
            .max(5);

        let code = match issue_auth_code(
            &state,
            &user_sub,
            &q.client_id,
            q.code_challenge,
            q.code_challenge_method,
            q.nonce,
            code_ttl,
            resolved_session_id.as_deref(),
        )
        .await
        {
            Ok(c) => c,
            Err(e) => return store_unavailable(e),
        };

        info!(
            "⚡ [Authorize] Issued code for user_sub={} client_id={} via {}",
            user_sub, q.client_id, resolved_channel
        );

        if let Some(redir) = q.redirect_uri.as_deref().filter(|s| !s.is_empty()) {
            let sep = if redir.contains('?') { '&' } else { '?' };
            let mut target = format!("{}{}code={}", redir, sep, code);
            if let Some(st) = q.state.as_deref() {
                target.push_str(&format!("&state={}", simple_percent_encode(st)));
            }
            return Redirect::temporary(&target).into_response();
        }

        return (
            StatusCode::OK,
            Json(CreateSsoCodeResponse {
                code,
                client_id: q.client_id,
                expires_in: code_ttl,
            }),
        )
            .into_response();
    }

    // 활성 세션 미존재 시 처리
    if q.prompt.as_deref() == Some("none") {
        return oauth_error(
            StatusCode::UNAUTHORIZED,
            "login_required",
            "현재 세션이 없거나 만료되었습니다 (prompt=none).",
        );
    }

    // Agentless 내장 React SPA 로그인 화면(/sso/login)으로 리다이렉트
    let mut login_url = format!("/sso/login?client_id={}", simple_percent_encode(&q.client_id));
    if let Some(ref r) = q.redirect_uri {
        login_url.push_str(&format!("&redirect_uri={}", simple_percent_encode(r)));
    }
    if let Some(ref st) = q.state {
        login_url.push_str(&format!("&state={}", simple_percent_encode(st)));
    }
    if let Some(ref cc) = q.code_challenge {
        login_url.push_str(&format!("&code_challenge={}", simple_percent_encode(cc)));
    }
    if let Some(ref ccm) = q.code_challenge_method {
        login_url.push_str(&format!("&code_challenge_method={}", simple_percent_encode(ccm)));
    }
    if let Some(ref n) = q.nonce {
        login_url.push_str(&format!("&nonce={}", simple_percent_encode(n)));
    }

    Redirect::temporary(&login_url).into_response()
}

/// Client IP: the socket peer, unless `login_protection.trust_forwarded_for` says a trusted reverse proxy
/// sets `X-Forwarded-For` / `X-Real-IP` (otherwise any caller could claim any IP).
pub(crate) fn extract_client_ip(headers: &HeaderMap, addr: SocketAddr, cfg: &mesh_common::LoginProtectionConfig) -> String {
    if !cfg.trust_forwarded_for {
        return addr.ip().to_string();
    }
    // Count from the right: entries the client itself prepended are never trusted.
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        let entries: Vec<&str> = xff.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
        let hops = cfg.forwarded_hops.max(1) as usize;
        if entries.len() >= hops {
            return entries[entries.len() - hops].to_string();
        }
        // Fewer entries than trusted hops: the chain is not what we configured — use the socket peer.
        return addr.ip().to_string();
    }
    if let Some(real_ip) = headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return real_ip.to_string();
    }
    addr.ip().to_string()
}

pub(crate) async fn tunnel_sse_events_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let claims = match verify_bearer_token(&state, &headers) {
        Ok(c) => c,
        Err(err_resp) => return err_resp,
    };

    let client_ip = extract_client_ip(&headers, addr, &state.db.current_config().login_protection);
    let tunnel_id = format!("tun_{}", Uuid::new_v4().simple());
    let (tx, rx) = mpsc::unbounded_channel::<Event>();

    state.sse_tunnels.retain(|_, t| !t.tx.is_closed());

    let connected_payload = serde_json::json!({
        "tunnel_id": tunnel_id,
        "user_sub": claims.sub,
        "client_ip": client_ip,
    });
    let _ = tx.send(
        Event::default()
            .event("connected")
            .data(connected_payload.to_string()),
    );

    tunnels::register(
        &state,
        ActiveSseTunnel {
            tunnel_id: tunnel_id.clone(),
            user_sub: claims.sub.clone(),
            client_ip: client_ip.clone(),
            tx,
        },
    )
    .await;

    info!(
        "📡 Tray SSE Tunnel connected: tunnel_id={} user_sub={} ip={}",
        tunnel_id, claims.sub, client_ip
    );

    state.emit_admin_event(AdminHubEvent {
        event_id: Uuid::new_v4().to_string(),
        timestamp: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        category: "tunnel".to_string(),
        event_name: "TUNNEL_CONNECTED".to_string(),
        severity: "info".to_string(),
        summary: format!("Tray Tunnel 연결됨: 사용자 {} (IP: {})", claims.sub, client_ip),
        scopes: vec!["overview".to_string(), "tunnels".to_string()],
        payload: Some(serde_json::json!({
            "tunnel_id": tunnel_id,
            "user_sub": claims.sub,
            "client_ip": client_ip,
        })),
    });

    struct TunnelDisconnectGuard {
        state: Arc<AppState>,
        tunnel_id: String,
        user_sub: String,
        client_ip: String,
    }

    impl Drop for TunnelDisconnectGuard {
        fn drop(&mut self) {
            self.state.sse_tunnels.remove(&self.tunnel_id);
            if self.state.store.is_shared() {
                let (st, id) = (Arc::clone(&self.state), self.tunnel_id.clone());
                tokio::spawn(async move {
                    let _ = st.store.kv_del("tun", &id).await;
                });
            }
            self.state.emit_admin_event(AdminHubEvent {
                event_id: Uuid::new_v4().to_string(),
                timestamp: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                category: "tunnel".to_string(),
                event_name: "TUNNEL_DISCONNECTED".to_string(),
                severity: "warning".to_string(),
                summary: format!("Tray Tunnel 해제됨: 사용자 {} (IP: {})", self.user_sub, self.client_ip),
                scopes: vec!["overview".to_string(), "tunnels".to_string()],
                payload: Some(serde_json::json!({
                    "tunnel_id": self.tunnel_id,
                    "user_sub": self.user_sub,
                    "client_ip": self.client_ip,
                })),
            });
        }
    }

    let guard = Arc::new(TunnelDisconnectGuard {
        state: Arc::clone(&state),
        tunnel_id: tunnel_id.clone(),
        user_sub: claims.sub.clone(),
        client_ip: client_ip.clone(),
    });

    let stream = UnboundedReceiverStream::new(rx).map(move |item| {
        let _keep_guard = &guard;
        Ok::<Event, Infallible>(item)
    });

    Sse::new(stream)
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(15))
                .text("keep-alive"),
        )
        .into_response()
}

pub(crate) async fn tunnel_authorize_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<TunnelAuthorizeRequest>,
) -> Response {
    let cfg = state.db.current_config();
    let origin = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());

    let app_opt = match validate_registered_app(
        &cfg,
        &req.client_id,
        origin,
        None,
        req.code_challenge.as_deref(),
        req.code_challenge_method.as_deref(),
    ) {
        Ok(a) => a,
        Err((st, code, desc)) => {
            warn!(
                "🚫 Blocked SSE Tunnel SSO for unregistered/disabled client_id={}: {}",
                req.client_id, desc
            );
            state
                .db
                .log_audit("SSO_BLOCKED", "ANONYMOUS", &req.client_id, &desc);
            return oauth_error(st, code, &desc);
        }
    };

    let caller_ip = extract_client_ip(&headers, addr, &state.db.current_config().login_protection);
    state.sse_tunnels.retain(|_, t| !t.tx.is_closed());

    let code_ttl = app_opt
        .as_ref()
        .and_then(|a| a.sso_code_ttl_secs)
        .unwrap_or(cfg.integration_spec.sso_code_ttl_secs)
        .max(5);

    // 1순위: 일회용 session_ticket 검증
    if let Some(ticket_str) = req.session_ticket.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let taken_ticket = match state.store.take_ticket(ticket_str).await {
            Ok(t) => t,
            Err(e) => return store_unavailable(e),
        };
        if let Some(ticket_rec) = taken_ticket {
            if ticket_rec.age_secs() <= ticket_rec.ttl_secs
                && ticket_rec.target_client_id.as_deref().map_or(true, |t| t == req.client_id)
            {
                if let Ok(user) = resolve_user(&state, &ticket_rec.user_sub).await {
                    if let Err(resp) = access_policy::enforce(&state, &user, Some(&req.client_id), &caller_ip) {
                        return resp;
                    }
                    if let Err(resp) = consent::gate_json(&state, &cfg, &user.sub, &consent::Resume {
                        client_id: &req.client_id,
                        state: req.state.as_deref(),
                        code_challenge: req.code_challenge.as_deref(),
                        code_challenge_method: req.code_challenge_method.as_deref(),
                        nonce: req.nonce.as_deref(),
                        ..Default::default()
                    }) {
                        return resp;
                    }
                    let code = match issue_auth_code(
                        &state,
                        &user.sub,
                        &req.client_id,
                        req.code_challenge,
                        req.code_challenge_method,
                        req.nonce,
                        code_ttl,
                        ticket_rec.session_id.as_deref(),
                    )
                    .await
                    {
                        Ok(c) => c,
                        Err(e) => return store_unavailable(e),
                    };
                    info!(
                        "⚡ [Session Ticket SSO] Issued code for user={} client_id={}",
                        user.username, req.client_id
                    );
                    return (
                        StatusCode::OK,
                        Json(TrayAuthorizeResponse {
                            code,
                            client_id: req.client_id,
                            expires_in: code_ttl,
                            state: req.state,
                            user,
                        }),
                    )
                        .into_response();
                }
            }
        }
    }

    // 2순위: 중앙 웹 세션 session_id (req.session_id 또는 sumunjang_sso_sid 쿠키/헤더)
    let candidate_sid = req.session_id.clone().or_else(|| {
        extract_session_id(&headers, &cfg.integration_spec.session_cookie_name, None)
    });
    if let Some(ref sid) = candidate_sid {
        match state.store.touch_session(sid, Some(&req.client_id)).await {
            Ok(Some(sess_entry)) => {
                let user_sub = sess_entry.user_sub.clone();
                if let Ok(user) = resolve_user(&state, &user_sub).await {
                    if let Err(resp) = access_policy::enforce(&state, &user, Some(&req.client_id), &caller_ip) {
                        return resp;
                    }
                    if let Err(resp) = consent::gate_json(&state, &cfg, &user.sub, &consent::Resume {
                        client_id: &req.client_id,
                        state: req.state.as_deref(),
                        code_challenge: req.code_challenge.as_deref(),
                        code_challenge_method: req.code_challenge_method.as_deref(),
                        nonce: req.nonce.as_deref(),
                        ..Default::default()
                    }) {
                        return resp;
                    }
                    let code = match issue_auth_code(
                        &state,
                        &user.sub,
                        &req.client_id,
                        req.code_challenge,
                        req.code_challenge_method,
                        req.nonce,
                        code_ttl,
                        Some(sess_entry.session_id.as_str()),
                    )
                    .await
                    {
                        Ok(c) => c,
                        Err(e) => return store_unavailable(e),
                    };
                    info!(
                        "⚡ [Agentless Web Session SSO] Issued code for user={} client_id={}",
                        user.username, req.client_id
                    );
                    return (
                        StatusCode::OK,
                        Json(TrayAuthorizeResponse {
                            code,
                            client_id: req.client_id,
                            expires_in: code_ttl,
                            state: req.state,
                            user,
                        }),
                    )
                        .into_response();
                }
            }
            Ok(None) => {}
            Err(e) => return store_unavailable(e),
        }
    }

    // 3순위: 특정 connection_id로 Tray SSE 터널 타겟팅
    let candidate_conn_id = req.connection_id.clone().or_else(|| {
        extract_connection_id(&headers, None)
    });

    let target_tunnel: Option<tunnels::TunnelMeta> = if let Some(ref cid) = candidate_conn_id {
        tunnels::find(&state, cid).await
    } else if cfg.integration_spec.allow_ip_fallback_matching {
        // 4순위: 하위 호환용 IP 매칭 (단일 터널만 허용)
        let matching_tunnels: Vec<tunnels::TunnelMeta> = tunnels::list_all(&state)
            .await
            .into_iter()
            .filter(|t| t.client_ip == caller_ip)
            .collect();

        if matching_tunnels.len() > 1 {
            return oauth_error(
                StatusCode::CONFLICT,
                "ambiguous_ip_tunnels",
                &format!(
                    "동일 IP({})에 복수({})의 Tray 터널이 감지되었습니다. connection_id를 지정하거나 /sso/login 웹 로그인을 이용해 주세요.",
                    caller_ip, matching_tunnels.len()
                ),
            );
        }

        matching_tunnels.into_iter().next()
    } else {
        None
    };

    let Some(tunnel) = target_tunnel else {
        return oauth_error(
            StatusCode::UNAUTHORIZED,
            "no_active_tray_tunnel",
            "현재 PC에서 연결된 활성 Tray SSE 터널 또는 마스터 웹 세션이 없습니다. /sso/login 또는 Tray에서 먼저 로그인해 주세요.",
        );
    };

    let request_id = format!("treq_{}", Uuid::new_v4().simple());
    let (approve_tx, approve_rx) = oneshot::channel::<bool>();

    let wait_secs = cfg.integration_spec.tunnel_approve_timeout_secs.max(1);
    tunnels::register_pending(&state, &request_id, &tunnel.user_sub, approve_tx, wait_secs).await;

    let challenge_event = TunnelSseAuthChallenge {
        request_id: request_id.clone(),
        connection_id: Some(tunnel.tunnel_id.clone()),
        client_id: req.client_id.clone(),
        client_ip: caller_ip.clone(),
        code_challenge: req.code_challenge.clone(),
        code_challenge_method: req.code_challenge_method.clone(),
        nonce: req.nonce.clone(),
    };

    let event_json = serde_json::to_string(&challenge_event).unwrap_or_default();
    if !tunnels::push_event(&state, &tunnel, "sso_request", event_json, false).await {
        tunnels::cancel_pending(&state, &request_id).await;
        tunnels::unregister(&state, &tunnel.tunnel_id).await;
        return oauth_error(
            StatusCode::UNAUTHORIZED,
            "tunnel_disconnected",
            "Tray SSE 터널 연결이 끊어졌습니다.",
        );
    }

    let approved = match tokio::time::timeout(Duration::from_secs(wait_secs), approve_rx).await {
        Ok(Ok(is_approved)) => is_approved,
        _ => {
            tunnels::cancel_pending(&state, &request_id).await;
            return oauth_error(
                StatusCode::GATEWAY_TIMEOUT,
                "tray_timeout",
                "Tray Agent로부터 승인 응답 시간이 초과되었습니다.",
            );
        }
    };

    if !approved {
        return oauth_error(
            StatusCode::FORBIDDEN,
            "access_denied",
            "Tray Agent에서 인증 요청을 거부했습니다.",
        );
    }

    let user = match resolve_user(&state, &tunnel.user_sub).await {
        Ok(u) => u,
        Err(e) => return oauth_error(StatusCode::UNAUTHORIZED, "invalid_grant", &e.to_string()),
    };

    if let Err(resp) = access_policy::enforce(&state, &user, Some(&req.client_id), &caller_ip) {
        return resp;
    }
    if let Err(resp) = consent::gate_json(&state, &cfg, &user.sub, &consent::Resume {
        client_id: &req.client_id,
        state: req.state.as_deref(),
        code_challenge: req.code_challenge.as_deref(),
        code_challenge_method: req.code_challenge_method.as_deref(),
        nonce: req.nonce.as_deref(),
        ..Default::default()
    }) {
        return resp;
    }
    let code = match issue_auth_code(
        &state,
        &user.sub,
        &req.client_id,
        req.code_challenge,
        req.code_challenge_method,
        req.nonce,
        code_ttl,
        None,
    )
    .await
    {
        Ok(c) => c,
        Err(e) => return store_unavailable(e),
    };

    state.db.log_audit(
        "SSO_CODE_ISSUED",
        &user.username,
        &req.client_id,
        "Issued via SSE Tunnel (connection_id)",
    );

    info!(
        "⚡ [SSE Tunnel SSO] Approved & issued code for user={} client_id={}",
        user.username, req.client_id
    );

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
