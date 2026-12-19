//! Password lifecycle for embedded-DB users: maximum age (forced change at login), reuse history and a
//! breached-password check, plus the self-service change endpoint and admin "expire now".
//!
//! Directory (LDAP) and external-DB users are skipped: their passwords are owned by other systems.

use super::*;
use sha1::Sha1;

/// Very common / breached passwords (lower-case). Intentionally small: it catches the worst offenders
/// offline; `breached_check = "hibp"` adds the full Pwned Passwords corpus.
const COMMON_PASSWORDS: &[&str] = &[
    "password", "passw0rd", "p@ssw0rd", "p@ssword", "123456", "1234567", "12345678", "123456789", "1234567890",
    "12345678910", "111111", "000000", "123123", "654321", "qwerty", "qwerty123", "qwertyuiop", "qazwsx", "1q2w3e",
    "1q2w3e4r", "1qaz2wsx", "zxcvbnm", "asdfgh", "asdfghjkl", "abc123", "abcd1234", "iloveyou", "admin", "admin123",
    "administrator", "welcome", "welcome1", "welcome123", "letmein", "monkey", "dragon", "master", "login", "sunshine",
    "princess", "football", "baseball", "superman", "batman", "trustno1", "shadow", "michael", "jordan", "hello",
    "hello123", "freedom", "whatever", "changeme", "changeit", "default", "secret", "test", "test1234", "guest",
    "root", "toor", "pass", "pass1234", "pass123", "passwd", "temp1234", "summer", "winter", "spring", "autumn",
    "samsung", "korea", "korea123", "seoul", "seoul123", "dkssud", "tkddyd", "rlarhkdgml", "gksrmf", "tprtm",
    "kimchi", "pokemon", "starwars", "computer", "internet", "service", "company", "sumunjang", "sso1234", "dev1234",
    "admin1234", "gildong",
];

fn is_common(pw: &str) -> bool {
    let lc = pw.trim().to_lowercase();
    if COMMON_PASSWORDS.contains(&lc.as_str()) {
        return true;
    }
    // "Password123!" -> "password"; "Welcome2024" -> "welcome": strip trailing digits/symbols and retry.
    let stripped = lc.trim_end_matches(|c: char| !c.is_alphabetic());
    stripped.len() >= 4 && stripped != lc && COMMON_PASSWORDS.contains(&stripped)
}

/// `Ok(true)` when the Pwned Passwords range API lists the password.
async fn pwned(state: &AppState, url_base: &str, pw: &str) -> Result<bool, String> {
    let digest = Sha1::digest(pw.as_bytes());
    let hex: String = digest.iter().map(|b| format!("{:02X}", b)).collect();
    let (prefix, suffix) = hex.split_at(5);
    let url = format!("{}{}", url_base, prefix);
    let resp = state
        .http_client
        .get(&url)
        .header("Add-Padding", "true")
        .timeout(std::time::Duration::from_secs(3))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    let body = resp.text().await.map_err(|e| e.to_string())?;
    Ok(body.lines().any(|l| {
        let mut it = l.trim().splitn(2, ':');
        it.next().map(|s| s.eq_ignore_ascii_case(suffix)).unwrap_or(false)
            && it.next().and_then(|c| c.trim().parse::<u64>().ok()).unwrap_or(0) > 0
    }))
}

pub(crate) type PolicyError = (StatusCode, &'static str, String);

/// Full new-password check: strength rules, not the current password, not in history, not breached.
pub(crate) async fn check_new_password(state: &AppState, username: &str, new_pw: &str) -> Result<(), PolicyError> {
    let cfg = state.db.current_config();
    if let Some(msg) = password_policy_violation(new_pw, username, cfg.password_reset.min_length) {
        return Err((StatusCode::BAD_REQUEST, "weak_password", msg));
    }
    let pp = &cfg.password_policy;
    let reused = || (StatusCode::BAD_REQUEST, "password_reused", "현재 또는 이전에 사용한 비밀번호는 다시 쓸 수 없습니다.".to_string());
    // The current password can never be re-chosen (checked even when history is off).
    if state.db.authenticate_user(username, new_pw.trim()).is_ok() {
        return Err(reused());
    }
    if pp.history_count > 0 {
        if let Some(meta) = state.db.get_password_meta(username) {
            if meta.history.iter().take(pp.history_count as usize).any(|h| mesh_common::verify_argon2id(new_pw.trim(), h)) {
                return Err(reused());
            }
        }
    }
    let mode = pp.breached_check.trim().to_ascii_lowercase();
    if mode == "builtin" || mode == "hibp" {
        let breached = (StatusCode::BAD_REQUEST, "breached_password", "유출되었거나 너무 흔한 비밀번호입니다. 다른 비밀번호를 선택하세요.".to_string());
        if is_common(new_pw) {
            return Err(breached);
        }
        if mode == "hibp" {
            match pwned(state, &pp.hibp_api_url, new_pw.trim()).await {
                Ok(true) => return Err(breached),
                Ok(false) => {}
                Err(e) => {
                    warn!("breached-password lookup failed: {}", e);
                    if pp.breached_check_fail_closed {
                        return Err((
                            StatusCode::SERVICE_UNAVAILABLE,
                            "temporarily_unavailable",
                            "비밀번호 안전성 확인 서비스에 연결할 수 없어 잠시 후 다시 시도해 주세요.".to_string(),
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Stores a password change (hash already written to the user DB) in the age/history table.
pub(crate) fn record_change(state: &AppState, username: &str, new_hash: &str) {
    let keep = state.db.current_config().password_policy.history_count as usize;
    state.db.record_password_change(username, new_hash, Utc::now().timestamp(), keep);
}

/// Login gate: a password past `max_age_days` (or force-expired by an admin) must be changed first.
pub(crate) fn enforce_expiry(state: &AppState, user: &UserInfo, auth_source: &str, client_id: &str) -> Result<(), Response> {
    if !auth_source.starts_with("internal_db") {
        return Ok(());
    }
    let max_age = state.db.current_config().password_policy.max_age_days as i64;
    let now = Utc::now().timestamp();
    let changed_at = match state.db.password_changed_at(&user.username) {
        Some(changed_at) => changed_at,
        None if max_age > 0 => state.db.ensure_password_meta(&user.username, now),
        None => return Ok(()),
    };
    let forced = changed_at == 0;
    if forced || (max_age > 0 && now - changed_at > max_age * 86_400) {
        state.db.log_audit(
            "PASSWORD_EXPIRED",
            &user.username,
            client_id,
            if forced { "Forced by administrator" } else { "Maximum age exceeded" },
        );
        return Err(oauth_error(
            StatusCode::UNAUTHORIZED,
            "password_expired",
            "비밀번호가 만료되었습니다. 비밀번호를 변경한 뒤 다시 로그인하세요.",
        ));
    }
    Ok(())
}

#[derive(Deserialize)]
pub(crate) struct ChangeRequest {
    username: String,
    current_password: String,
    new_password: String,
    #[serde(default)]
    mfa_code: Option<String>,
}

/// `POST /oauth2/v1/password/change` — user changes (or, when expired, renews) their own password.
pub(crate) async fn password_change_handler(State(state): State<Arc<AppState>>, Json(req): Json<ChangeRequest>) -> Response {
    let (user, src) = match authenticate_user_with_policy(&state, &req.username, &req.current_password, "password-change", None).await {
        Ok(v) => v,
        Err(e) => {
            if let Some(locked) = e.downcast_ref::<AccountLocked>() {
                return locked_response(locked.retry_after_secs);
            }
            return oauth_error(StatusCode::UNAUTHORIZED, "invalid_credentials", &e.to_string());
        }
    };
    if !src.starts_with("internal_db") {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "not_supported",
            "이 계정의 비밀번호는 이 서버에서 변경할 수 없습니다. 계정을 관리하는 시스템에서 변경하세요.",
        );
    }
    // A password alone must not be enough to take over an account that has a second factor.
    if state.db.get_user_mfa(&user.username).map(|r| r.enabled).unwrap_or(false) {
        if let Err(r) = user_mfa::enforce(&state, &user, req.mfa_code.as_deref(), "password-change").await {
            return r;
        }
    }
    if let Err((st, code, msg)) = check_new_password(&state, &user.username, &req.new_password).await {
        return oauth_error(st, code, &msg);
    }
    let Some(new_hash) = mesh_common::compute_hash_hex("argon2id", req.new_password.trim()) else {
        return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "비밀번호를 처리하지 못했습니다.");
    };
    let table = state.db.current_config().password_reset.user_table;
    match state.db.set_embedded_user_password(&table, &user.username, &new_hash) {
        Ok(true) => {}
        Ok(false) => return oauth_error(StatusCode::BAD_REQUEST, "not_supported", "이 계정의 비밀번호는 이 서버에서 변경할 수 없습니다."),
        Err(e) => {
            warn!("password change could not be stored: {}", e);
            return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable", "비밀번호를 저장할 수 없습니다.");
        }
    }
    record_change(&state, &user.username, &new_hash);

    // The old password is dead everywhere: sessions, refresh tokens and tunnels (a tunnel id is a credential).
    let _ = state.store.revoke_refresh(false, Some(&user.sub), None).await;
    end_user_sessions(&state, &user.sub, "Password changed").await;
    tunnels::close_user_tunnels(&state, &user.sub).await;
    state.login_guard.account_succeeded("user", &user.username).await;
    state.db.log_audit("PASSWORD_CHANGED", &user.username, &user.sub, "Changed by the user");
    (StatusCode::OK, Json(json!({ "status": "ok", "message": "비밀번호가 변경되었습니다. 새 비밀번호로 로그인해 주세요." }))).into_response()
}

#[derive(Deserialize)]
pub(crate) struct ExpireRequest {
    username: String,
}

/// `POST /api/admin/users/password-expire` (SUPER_ADMIN) — the user must change the password at next login.
pub(crate) async fn admin_expire_password_handler(State(state): State<Arc<AppState>>, Json(req): Json<ExpireRequest>) -> Response {
    state.db.expire_password(&req.username);
    state.db.log_audit("PASSWORD_EXPIRED_BY_ADMIN", "ADMIN", &req.username, "Forced change at next login");
    (StatusCode::OK, Json(json!({ "status": "ok" }))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn common_password_detection() {
        assert!(is_common("Password"));
        assert!(is_common("Password123!"));
        assert!(is_common("QWERTY"));
        assert!(is_common("Welcome2024"));
        assert!(!is_common("Correct-horse-9"));
        assert!(!is_common("xyz"));
        // short stems must not trigger the strip rule ("Test" is listed, "Tes123" is not a stem match)
        assert!(!is_common("Tes123"));
    }
}
