//! Admin real-time hub (WebSocket + SSE fallback).

use super::*;

#[derive(Deserialize)]
pub(crate) struct AdminHubQuery {
    access_token: Option<String>,
}

pub(crate) fn authenticate_hub_request(
    state: &AppState,
    headers: &HeaderMap,
    query: &AdminHubQuery,
) -> Result<JwtClaims, String> {
    if let Some(token) = &query.access_token {
        if !token.trim().is_empty() {
            return verify_admin_token_str(state, token.trim());
        }
    }
    let auth_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if let Some(token) = auth_header.strip_prefix("Bearer ") {
        if !token.trim().is_empty() {
            return verify_admin_token_str(state, token.trim());
        }
    }
    Err("Missing or invalid access_token".to_string())
}

pub(crate) async fn admin_hub_ws_handler(
    State(state): State<Arc<AppState>>,
    ws: WebSocketUpgrade,
    headers: HeaderMap,
    Query(query): Query<AdminHubQuery>,
) -> Response {
    let claims = match authenticate_hub_request(&state, &headers, &query) {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "unauthorized", "error_description": e })),
            )
                .into_response();
        }
    };

    ws.on_upgrade(move |socket| handle_admin_hub_socket(socket, state, claims))
}

pub(crate) async fn handle_admin_hub_socket(socket: WebSocket, state: Arc<AppState>, claims: JwtClaims) {
    let (mut sender, mut receiver) = socket.split();
    let conn_id = format!("hub_{}", Uuid::new_v4().simple());
    let admin_id = claims.sub.clone();

    state.active_admin_hub_clients.fetch_add(1, Ordering::SeqCst);
    let mut prefs = state.db.get_admin_notification_prefs(&admin_id);

    // Initial connected frame
    let init_frame = json!({
        "type": "connected",
        "protocol": "sumunjang-hub-v1",
        "connection_id": conn_id,
        "server_boot_id": state.server_boot_id,
        "started_at_iso": state.started_at_iso,
        "admin_id": admin_id,
        "notification_prefs": prefs,
    });
    let _ = sender.send(Message::Text(init_frame.to_string())).await;

    let mut hub_rx = state.admin_hub_tx.subscribe();
    let mut heartbeat_interval = tokio::time::interval(Duration::from_secs(10));
    heartbeat_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // The socket authenticated once at upgrade; end it when that admin token expires.
    let expires_in = Duration::from_secs((claims.exp as u64).saturating_sub(Utc::now().timestamp().max(0) as u64));
    let token_expiry = tokio::time::sleep(expires_in);
    tokio::pin!(token_expiry);

    loop {
        tokio::select! {
            _ = &mut token_expiry => {
                let _ = sender.send(Message::Text(json!({"type": "session_expired"}).to_string())).await;
                break;
            }
            _ = heartbeat_interval.tick() => {
                let ping = json!({
                    "type": "ping",
                    "timestamp": Utc::now().to_rfc3339(),
                    "server_boot_id": state.server_boot_id,
                });
                if sender.send(Message::Text(ping.to_string())).await.is_err() {
                    break;
                }
            }
            hub_ev_res = hub_rx.recv() => {
                match hub_ev_res {
                    Ok(ev) => {
                        // Check if current admin's notification preferences allow this event
                        if prefs.is_event_enabled(&ev.category, &ev.severity) {
                            let frame = json!({
                                "type": "event",
                                "event": ev,
                            });
                            if sender.send(Message::Text(frame.to_string())).await.is_err() {
                                break;
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        warn!("Admin Hub connection {} lagged behind by {} events", conn_id, skipped);
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        break;
                    }
                }
            }
            client_msg = receiver.next() => {
                match client_msg {
                    Some(Ok(Message::Text(text))) => {
                        if let Ok(raw_val) = serde_json::from_str::<serde_json::Value>(&text) {
                            let msg_type = raw_val.get("type").and_then(|v| v.as_str()).unwrap_or("");
                            let req_id = raw_val.get("req_id").and_then(|v| v.as_str()).unwrap_or("").to_string();

                            match msg_type {
                                "ping" => {
                                    let pong = json!({
                                        "type": "pong",
                                        "req_id": req_id,
                                        "server_boot_id": state.server_boot_id,
                                        "timestamp": Utc::now().to_rfc3339(),
                                    });
                                    let _ = sender.send(Message::Text(pong.to_string())).await;
                                }
                                "get_overview" => {
                                    let overview = build_admin_overview(&state).await;
                                    let resp = json!({
                                        "type": "completion",
                                        "req_id": req_id,
                                        "data": overview,
                                    });
                                    let _ = sender.send(Message::Text(resp.to_string())).await;
                                }
                                "update_notification_prefs" => {
                                    if let Some(data) = raw_val.get("data") {
                                        if let Ok(new_prefs) = serde_json::from_value::<AdminNotificationPrefs>(data.clone()) {
                                            match state.db.update_admin_notification_prefs(&admin_id, new_prefs) {
                                                Ok(saved) => {
                                                    prefs = saved.clone();
                                                    let resp = json!({
                                                        "type": "completion",
                                                        "req_id": req_id,
                                                        "data": saved,
                                                    });
                                                    let _ = sender.send(Message::Text(resp.to_string())).await;
                                                }
                                                Err(e) => {
                                                    let resp = json!({
                                                        "type": "error",
                                                        "req_id": req_id,
                                                        "error": e.to_string(),
                                                    });
                                                    let _ = sender.send(Message::Text(resp.to_string())).await;
                                                }
                                            }
                                        }
                                    }
                                }
                                "revoke_session" => {
                                    let user_sub = raw_val.get("user_sub").and_then(|v| v.as_str());
                                    let client_id = raw_val.get("client_id").and_then(|v| v.as_str());
                                    let revoke_all = raw_val.get("revoke_all").and_then(|v| v.as_bool()).unwrap_or(false);

                                    let count = state
                                        .store
                                        .revoke_refresh(revoke_all, user_sub, client_id)
                                        .await
                                        .unwrap_or_else(|e| {
                                            tracing::error!("session store error: {}", e);
                                            0
                                        });
                                    state.emit_admin_event(AdminHubEvent {
                                        event_id: Uuid::new_v4().to_string(),
                                        timestamp: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                                        category: "session".to_string(),
                                        event_name: "SESSION_REVOKED".to_string(),
                                        severity: "warning".to_string(),
                                        summary: format!(
                                            "관리자({})가 {}개의 활성 세션을 강제 만료(Revoke)시켰습니다.",
                                            admin_id, count
                                        ),
                                        scopes: vec!["overview".to_string()],
                                        payload: Some(json!({ "revoked_count": count })),
                                    });
                                    let resp = json!({
                                        "type": "completion",
                                        "req_id": req_id,
                                        "data": { "revoked_sessions": count },
                                    });
                                    let _ = sender.send(Message::Text(resp.to_string())).await;
                                }
                                "force_logout" => {
                                    let user_sub = raw_val.get("user_sub").and_then(|v| v.as_str()).unwrap_or("");
                                    let mut closed_tunnel = false;
                                    for t in tunnels::list_all(&state).await {
                                        if t.user_sub.eq_ignore_ascii_case(user_sub) {
                                            let data = json!({"reason": "admin_revocation"}).to_string();
                                            if tunnels::push_event(&state, &t, "force_logout", data, true).await {
                                                closed_tunnel = true;
                                            }
                                        }
                                    }
                                    let ended_sessions = end_user_sessions(&state, user_sub, "Admin force logout (hub)").await;
                                    let resp = json!({
                                        "type": "completion",
                                        "req_id": req_id,
                                        "data": { "user_sub": user_sub, "closed_tunnel": closed_tunnel, "ended_sessions": ended_sessions },
                                    });
                                    let _ = sender.send(Message::Text(resp.to_string())).await;
                                }
                                _ => {}
                            }
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => break,
                    _ => {}
                }
            }
        }
    }

    state.active_admin_hub_clients.fetch_sub(1, Ordering::SeqCst);
}

pub(crate) async fn admin_hub_sse_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<AdminHubQuery>,
) -> Response {
    let claims = match authenticate_hub_request(&state, &headers, &query) {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "unauthorized", "error_description": e })),
            )
                .into_response();
        }
    };

    let admin_id = claims.sub.clone();
    state.active_admin_hub_clients.fetch_add(1, Ordering::SeqCst);
    let prefs = state.db.get_admin_notification_prefs(&admin_id);

    let (tx, rx) = mpsc::unbounded_channel::<Event>();

    // Initial connected frame
    let init_frame = json!({
        "type": "connected",
        "protocol": "sumunjang-hub-sse-v1",
        "server_boot_id": state.server_boot_id,
        "started_at_iso": state.started_at_iso,
        "admin_id": admin_id,
        "notification_prefs": prefs,
    });
    let _ = tx.send(Event::default().event("connected").data(init_frame.to_string()));

    let mut hub_rx = state.admin_hub_tx.subscribe();
    let state_clone = Arc::clone(&state);

    let expires_in = Duration::from_secs((claims.exp as u64).saturating_sub(Utc::now().timestamp().max(0) as u64));
    tokio::spawn(async move {
        let token_expiry = tokio::time::sleep(expires_in);
        tokio::pin!(token_expiry);
        loop {
            let received = tokio::select! {
                r = hub_rx.recv() => r,
                _ = &mut token_expiry => break,
            };
            match received {
                Ok(ev) => {
                    let current_prefs = state_clone.db.get_admin_notification_prefs(&admin_id);
                    if current_prefs.is_event_enabled(&ev.category, &ev.severity) {
                        let frame = json!({
                            "type": "event",
                            "event": ev,
                        });
                        if tx.send(Event::default().event("hub_event").data(frame.to_string())).is_err() {
                            break;
                        }
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
        state_clone.active_admin_hub_clients.fetch_sub(1, Ordering::SeqCst);
    });

    let stream = UnboundedReceiverStream::new(rx).map(Ok::<Event, Infallible>);

    Sse::new(stream)
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(10))
                .text("keep-alive"),
        )
        .into_response()
}
