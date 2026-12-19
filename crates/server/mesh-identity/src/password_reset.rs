//! Self-service password reset (`password_reset.enabled`).
//!
//! `POST /oauth2/v1/password/forgot` always answers `202` — whether or not the account exists — and hands the
//! reset link to the configured webhook (mail/SMS gateway). `POST /oauth2/v1/password/reset` consumes the
//! one-time token, applies the password policy, stores an Argon2id hash and ends the user's sessions/tokens.
//!
//! Only users in the **embedded** user DB can be reset; directory (LDAP/remote) and external-DB users must
//! change their password at their source.

use super::*;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

const REQUESTS_PER_USER_PER_HOUR: u32 = 3;
const REQUESTS_PER_IP_PER_HOUR: u32 = 20;
const HOUR_SECS: u64 = 3600;

#[derive(Serialize, Deserialize)]
struct ResetTicket {
    user_sub: String,
    username: String,
}

fn token_key(token: &str) -> String {
    Sha256::digest(token.as_bytes()).iter().map(|b| format!("{:02x}", b)).collect()
}

fn accepted() -> Response {
    (
        StatusCode::ACCEPTED,
        Json(json!({ "status": "accepted", "message": "계정이 확인되면 비밀번호 재설정 안내가 전달됩니다." })),
    )
        .into_response()
}

/// `Some(reason)` when `pw` violates the policy.
pub(crate) fn password_policy_violation(pw: &str, username: &str, min_len: usize) -> Option<String> {
    let pw_t = pw.trim();
    if pw_t.chars().count() < min_len {
        return Some(format!("비밀번호는 {}자 이상이어야 합니다.", min_len));
    }
    if pw_t.eq_ignore_ascii_case(username.trim()) {
        return Some("비밀번호는 아이디와 달라야 합니다.".to_string());
    }
    let first = pw_t.chars().next();
    if pw_t.chars().all(|c| Some(c) == first) {
        return Some("같은 문자를 반복한 비밀번호는 사용할 수 없습니다.".to_string());
    }
    let classes = [
        // uncased scripts (Hangul, CJK) count as lower-case letters
        pw_t.chars().any(|c| c.is_lowercase() || (c.is_alphabetic() && !c.is_uppercase())),
        pw_t.chars().any(|c| c.is_uppercase()),
        pw_t.chars().any(|c| c.is_ascii_digit()),
        pw_t.chars().any(|c| !c.is_alphanumeric()),
    ]
    .iter()
    .filter(|b| **b)
    .count();
    if classes < 2 {
        return Some("영문 대/소문자, 숫자, 특수문자 중 2가지 이상을 섞어 주세요.".to_string());
    }
    None
}

#[derive(Deserialize)]
pub(crate) struct ForgotRequest {
    /// Login name or e-mail address
    identifier: String,
}

pub(crate) async fn password_forgot_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<ForgotRequest>,
) -> Response {
    let cfg = state.db.current_config();
    let pr = &cfg.password_reset;
    let use_smtp = pr.delivery == "smtp";
    if !pr.enabled || (!use_smtp && pr.webhook_url.trim().is_empty()) || (use_smtp && pr.smtp.host.trim().is_empty()) {
        return oauth_error(StatusCode::NOT_FOUND, "not_enabled", "비밀번호 재설정이 활성화되어 있지 않습니다.");
    }
    let identifier = req.identifier.trim();
    if identifier.is_empty() || identifier.len() > 256 {
        return accepted();
    }

    // Throttle per IP and per target so the endpoint cannot be used to spam a mailbox.
    let ip = extract_client_ip(&headers, addr, &cfg.login_protection);
    let (ip_key, user_key) = (
        format!("pwreset:ip:{}", ip),
        format!("pwreset:user:{}", identifier.to_ascii_lowercase()),
    );
    for (key, max) in [(&ip_key, REQUESTS_PER_IP_PER_HOUR), (&user_key, REQUESTS_PER_USER_PER_HOUR)] {
        if state.store.guard_locked(key).await.ok().flatten().is_some() {
            return accepted();
        }
        let _ = state.store.guard_failed(key, max, HOUR_SECS, HOUR_SECS).await;
    }

    let Some(user) = state.db.find_user_for_reset(identifier).filter(|u| !u.email.trim().is_empty()) else {
        state.db.log_audit("PASSWORD_RESET_UNKNOWN", identifier, "SYSTEM", "No eligible account");
        return accepted();
    };

    // One live token per user: a new request replaces the previous one.
    let token = mesh_common::generate_random_secret();
    let hash = token_key(&token);
    let ticket = ResetTicket {
        user_sub: user.sub.clone(),
        username: user.username.clone(),
    };
    let ttl = pr.token_ttl_secs.clamp(60, 86_400);
    if let Ok(Some(old)) = state.store.kv_get::<String>("pwuser", &user.sub).await {
        let _ = state.store.kv_del("pwreset", &old).await;
    }
    if state.store.kv_put("pwreset", &hash, &ticket, ttl).await.is_err()
        || state.store.kv_put("pwuser", &user.sub, &hash, ttl).await.is_err()
    {
        return accepted();
    }

    let base = if pr.public_base_url.trim().is_empty() { state.issuer.as_str() } else { pr.public_base_url.trim() };
    let reset_url = format!("{}/sso/reset#token={}", base.trim_end_matches('/'), token);
    let body = json!({
        "event": "password_reset",
        "username": user.username,
        "name": user.name,
        "email": user.email,
        "reset_url": reset_url,
        "expires_in_secs": ttl,
    })
    .to_string();

    state.db.log_audit("PASSWORD_RESET_REQUESTED", &user.username, &user.sub, "Reset link issued");
    if use_smtp {
        let (st, smtp, name, uname, email, link) = (Arc::clone(&state), pr.smtp.clone(), user.name.clone(), user.username.clone(), user.email.clone(), reset_url.clone());
        tokio::spawn(async move {
            match crate::mailer::send_reset_mail(&smtp, &name, &uname, &email, &link, ttl).await {
                Ok(()) => st.db.log_audit("PASSWORD_RESET_MAIL_SENT", &uname, "SYSTEM", "smtp"),
                Err(why) => {
                    warn!("password reset mail failed: {}", why);
                    st.db.log_audit("PASSWORD_RESET_DELIVERY_FAIL", "SYSTEM", "SYSTEM", &why);
                }
            }
        });
        return accepted();
    }
    let (st, url, secret) = (Arc::clone(&state), pr.webhook_url.trim().to_string(), pr.webhook_secret.clone());
    let ctx = crate::metrics::Outbound::current();
    tokio::spawn(async move {
        let mut rb = crate::metrics::with_ctx(st.http_client.post(&url), &ctx)
            .timeout(Duration::from_secs(8))
            .header("Content-Type", "application/json");
        if !secret.is_empty() {
            if let Ok(mut mac) = <Hmac<Sha256> as Mac>::new_from_slice(secret.as_bytes()) {
                mac.update(body.as_bytes());
                let sig: String = mac.finalize().into_bytes().iter().map(|b| format!("{:02x}", b)).collect();
                rb = rb.header("X-Sumunjang-Signature", format!("sha256={}", sig));
            }
        }
        match rb.body(body).send().await {
            Ok(r) if r.status().is_success() => {}
            Ok(r) => {
                warn!("password reset webhook answered HTTP {}", r.status());
                st.db.log_audit("PASSWORD_RESET_DELIVERY_FAIL", "SYSTEM", "SYSTEM", &format!("HTTP {}", r.status().as_u16()));
            }
            Err(e) => {
                warn!("password reset webhook failed: {}", e);
                st.db.log_audit("PASSWORD_RESET_DELIVERY_FAIL", "SYSTEM", "SYSTEM", "request failed");
            }
        }
    });
    accepted()
}

#[derive(Deserialize)]
pub(crate) struct ResetRequest {
    token: String,
    new_password: String,
}

pub(crate) async fn password_reset_handler(State(state): State<Arc<AppState>>, Json(req): Json<ResetRequest>) -> Response {
    let cfg = state.db.current_config();
    let pr = &cfg.password_reset;
    if !pr.enabled {
        return oauth_error(StatusCode::NOT_FOUND, "not_enabled", "비밀번호 재설정이 활성화되어 있지 않습니다.");
    }
    let invalid = || {
        oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_token",
            "재설정 링크가 유효하지 않거나 만료되었습니다. 다시 요청해 주세요.",
        )
    };
    let hash = token_key(req.token.trim());

    // Validate the policy first so a typo does not burn the one-time token.
    let Ok(Some(ticket)) = state.store.kv_get::<ResetTicket>("pwreset", &hash).await else {
        return invalid();
    };
    if let Err((st, code, msg)) = check_new_password(&state, &ticket.username, &req.new_password).await {
        return oauth_error(st, code, &msg);
    }
    // Consume atomically: whoever takes the ticket first wins.
    let Ok(Some(ticket)) = state.store.kv_take::<ResetTicket>("pwreset", &hash).await else {
        return invalid();
    };
    let _ = state.store.kv_del("pwuser", &ticket.user_sub).await;

    let Some(new_hash) = mesh_common::compute_hash_hex("argon2id", req.new_password.trim()) else {
        return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "비밀번호를 처리하지 못했습니다.");
    };
    match state.db.set_embedded_user_password(&pr.user_table, &ticket.username, &new_hash) {
        Ok(true) => {}
        Ok(false) => return invalid(),
        Err(e) => {
            warn!("password reset could not be stored: {}", e);
            return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable", "비밀번호를 저장할 수 없습니다.");
        }
    }

    password_policy::record_change(&state, &ticket.username, &new_hash);

    // The old password is dead: end sessions, drop refresh tokens, clear any lockout.
    let _ = state.store.revoke_refresh(false, Some(&ticket.user_sub), None).await;
    end_user_sessions(&state, &ticket.user_sub, "Password reset").await;
    // A tunnel connection id is itself a login credential, so drop the user's tunnels too.
    tunnels::close_user_tunnels(&state, &ticket.user_sub).await;
    state.login_guard.account_succeeded("user", &ticket.username).await;
    state.db.log_audit("PASSWORD_RESET_DONE", &ticket.username, &ticket.user_sub, "Password changed via reset link");
    (StatusCode::OK, Json(json!({ "status": "ok", "message": "비밀번호가 변경되었습니다. 새 비밀번호로 로그인해 주세요." }))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_rules() {
        assert!(password_policy_violation("short1A", "bob", 10).is_some());
        assert!(password_policy_violation("bobbobbob1", "bobbobbob1", 10).is_some());
        assert!(password_policy_violation("aaaaaaaaaaaa", "bob", 10).is_some());
        assert!(password_policy_violation("alllowercaseonly", "bob", 10).is_some());
        assert!(password_policy_violation("Correct-horse-9", "bob", 10).is_none());
        assert!(password_policy_violation("비밀번호는안전하게12", "bob", 10).is_none());
    }

    #[test]
    fn token_hash_is_stable_and_hex() {
        let h = token_key("abc");
        assert_eq!(h.len(), 64);
        assert_eq!(h, token_key("abc"));
        assert_ne!(h, token_key("abd"));
    }
}
