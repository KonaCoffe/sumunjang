//! End-user self-service: "my sessions", "my devices" and "my recent activity" for the portal.
//!
//! Everything is scoped to the signed-in user (session cookie). Session ids are bearer credentials, so the API
//! only ever shows an opaque per-session *handle* (derived, not reversible) and revokes by handle after checking
//! it belongs to the caller. State-changing calls also require a same-origin request (CSRF).

use super::*;
use crate::consent::{same_origin, session_user};

fn session_handle(state: &AppState, session_id: &str) -> String {
    let secret = state.db.current_config().admin_auth.token_secret;
    Sha256::digest(format!("handle|{}|{}", secret, session_id).as_bytes()).iter().take(8).map(|b| format!("{:02x}", b)).collect()
}

fn iso(epoch: u64) -> String {
    chrono::DateTime::from_timestamp(epoch as i64, 0).map(|t| t.to_rfc3339()).unwrap_or_default()
}

/// `GET /oauth2/v1/me/sessions` — the user's active sessions; the one making the request is flagged.
pub(crate) async fn my_sessions_handler(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let me = match session_user(&state, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let cfg = state.db.current_config();
    let sessions = match state.store.list_user_sessions(&me.user_sub).await {
        Ok(s) => s,
        Err(e) => return store_unavailable(e),
    };
    let items: Vec<Value> = sessions
        .iter()
        .map(|s| {
            let apps: Vec<String> = s
                .participating_clients
                .iter()
                .map(|cid| cfg.registered_apps.iter().find(|a| a.client_id.eq_ignore_ascii_case(cid)).map(|a| a.app_name.clone()).unwrap_or_else(|| cid.clone()))
                .collect();
            json!({
                "handle": session_handle(&state, &s.session_id),
                "current": s.session_id == me.session_id,
                "channel": s.auth_channel,
                "ip": s.client_ip,
                "user_agent": s.user_agent.chars().take(200).collect::<String>(),
                "created_at": iso(s.created_at_epoch),
                "last_accessed_at": iso(s.last_accessed_epoch),
                "expires_at": iso(s.expires_at_epoch),
                "apps": apps,
            })
        })
        .collect();
    (StatusCode::OK, Json(json!({ "items": items }))).into_response()
}

async fn end_one(state: &Arc<AppState>, rec_id: &str, why: &str) -> bool {
    match state.store.remove_session(rec_id).await {
        Ok(Some(rec)) => {
            state.db.log_audit("SESSION_REVOKED_BY_USER", &rec.user.username, &rec.user_sub, why);
            // Apps that took part get their back-channel logout / SAML SLO like any other session end.
            terminate_session(state, rec);
            true
        }
        _ => false,
    }
}

/// `POST /oauth2/v1/me/sessions/:handle/revoke` — sign one of the user's own sessions out.
pub(crate) async fn revoke_my_session_handler(State(state): State<Arc<AppState>>, headers: HeaderMap, Path(handle): Path<String>) -> Response {
    if !same_origin(&state, &headers) {
        return oauth_error(StatusCode::FORBIDDEN, "invalid_origin", "허용되지 않은 출처의 요청입니다.");
    }
    let me = match session_user(&state, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let sessions = match state.store.list_user_sessions(&me.user_sub).await {
        Ok(s) => s,
        Err(e) => return store_unavailable(e),
    };
    // Only the caller's own sessions are candidates, so a handle of someone else's session matches nothing.
    let Some(target) = sessions.iter().find(|s| session_handle(&state, &s.session_id) == handle) else {
        return oauth_error(StatusCode::NOT_FOUND, "not_found", "해당 세션을 찾을 수 없습니다.");
    };
    let was_current = target.session_id == me.session_id;
    end_one(&state, &target.session_id.clone(), if was_current { "own current session" } else { "own other session" }).await;
    (StatusCode::OK, Json(json!({ "status": "ok", "was_current": was_current }))).into_response()
}

/// `POST /oauth2/v1/me/sessions/revoke-others` — sign out everywhere except here.
pub(crate) async fn revoke_other_sessions_handler(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !same_origin(&state, &headers) {
        return oauth_error(StatusCode::FORBIDDEN, "invalid_origin", "허용되지 않은 출처의 요청입니다.");
    }
    let me = match session_user(&state, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let sessions = match state.store.list_user_sessions(&me.user_sub).await {
        Ok(s) => s,
        Err(e) => return store_unavailable(e),
    };
    let mut ended = 0;
    for s in sessions.iter().filter(|s| s.session_id != me.session_id) {
        if end_one(&state, &s.session_id, "own other sessions (revoke-others)").await {
            ended += 1;
        }
    }
    // Refresh tokens belong to password-grant logins (no session): the user asked to sign out everywhere, so end them too.
    let _ = state.store.revoke_refresh(false, Some(&me.user_sub), None).await;
    (StatusCode::OK, Json(json!({ "status": "ok", "ended": ended }))).into_response()
}

/// `GET /oauth2/v1/me/devices` — devices the risk engine has seen this user sign in from.
pub(crate) async fn my_devices_handler(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let me = match session_user(&state, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let days = state.db.current_config().risk.history_days as i64;
    let history = state.db.login_history(&me.user.username, Utc::now().timestamp() - days * 86_400);
    // One entry per device, most recent first (history is newest first).
    let mut seen: Vec<String> = Vec::new();
    let mut items: Vec<Value> = Vec::new();
    for h in &history {
        if seen.contains(&h.device) {
            continue;
        }
        seen.push(h.device.clone());
        let logins = history.iter().filter(|x| x.device == h.device).count();
        items.push(json!({
            "device": h.device,
            "kind": if h.device.starts_with("ua:") { "client" } else { "browser" },
            "last_seen_at": iso(h.ts.max(0) as u64),
            "last_ip": h.ip,
            "last_location": h.location,
            "logins": logins,
        }));
    }
    (StatusCode::OK, Json(json!({ "enabled": state.db.current_config().risk.enabled, "items": items }))).into_response()
}

/// `DELETE /oauth2/v1/me/devices/:device` — forget a device (e.g. a lost laptop); it scores as new next time.
pub(crate) async fn forget_my_device_handler(State(state): State<Arc<AppState>>, headers: HeaderMap, Path(device): Path<String>) -> Response {
    if !same_origin(&state, &headers) {
        return oauth_error(StatusCode::FORBIDDEN, "invalid_origin", "허용되지 않은 출처의 요청입니다.");
    }
    let me = match session_user(&state, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let n = state.db.forget_login_device(&me.user.username, &device);
    state.db.log_audit("DEVICE_FORGOTTEN", &me.user.username, &me.user_sub, &format!("rows={}", n));
    (StatusCode::OK, Json(json!({ "status": "ok", "removed": n }))).into_response()
}

fn activity_label(event: &str) -> Option<&'static str> {
    Some(match event {
        "SESSION_LOGIN" => "로그인",
        "USER_LOGIN_FAIL" => "로그인 실패",
        "ACCOUNT_LOCKED" => "계정 잠김(반복 실패)",
        "PASSWORD_CHANGED" => "비밀번호 변경",
        "PASSWORD_RESET_DONE" => "비밀번호 재설정",
        "PASSWORD_EXPIRED" => "비밀번호 만료로 로그인 보류",
        "USER_MFA_ENABLED" => "2단계 인증 등록",
        "USER_MFA_DISABLED" => "2단계 인증 해제",
        "USER_MFA_FAIL" => "2단계 인증 코드 실패",
        "RISK_DENIED" => "평소와 다른 환경으로 차단됨",
        "SESSION_REVOKED_BY_USER" => "세션 로그아웃(내가 직접)",
        "DEVICE_FORGOTTEN" => "기기 삭제",
        "CONSENT_GRANTED" => "앱 접근 승인",
        "CONSENT_REVOKED" => "앱 접근 철회",
        _ => return None,
    })
}

const ACTIVITY_EVENTS: [&str; 14] = [
    "SESSION_LOGIN", "USER_LOGIN_FAIL", "ACCOUNT_LOCKED", "PASSWORD_CHANGED", "PASSWORD_RESET_DONE", "PASSWORD_EXPIRED", "USER_MFA_ENABLED",
    "USER_MFA_DISABLED", "USER_MFA_FAIL", "RISK_DENIED", "SESSION_REVOKED_BY_USER", "DEVICE_FORGOTTEN", "CONSENT_GRANTED", "CONSENT_REVOKED",
];

/// `GET /oauth2/v1/me/activity` — the last 30 security-relevant events on the user's own account (type + time only).
pub(crate) async fn my_activity_handler(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let me = match session_user(&state, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let items: Vec<Value> = state
        .db
        .user_activity(&me.user.username, &ACTIVITY_EVENTS, 30)
        .into_iter()
        .filter_map(|(ty, at)| activity_label(&ty).map(|label| json!({ "event": ty, "label": label, "at": at })))
        .collect();
    (StatusCode::OK, Json(json!({ "items": items }))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_activity_event_has_a_label() {
        for e in ACTIVITY_EVENTS {
            assert!(activity_label(e).is_some(), "{}", e);
        }
        assert!(activity_label("ADMIN_API").is_none(), "internal events are never shown to users");
    }
}
