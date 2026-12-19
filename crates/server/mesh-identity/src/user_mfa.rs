//! SSO end-user TOTP MFA (`mfa.user_mode`): login enforcement, self-service enrolment (QR + recovery
//! codes) and admin reset.
//!
//! Stateless flow: the password is verified first, then the second factor arrives in the same request
//! (`mfa_code` on `session/login` and the password grant). A user with MFA who sends no code gets
//! `401 mfa_required`; in `required` mode a user without MFA gets `401 mfa_setup_required` and enrols via
//! `POST /oauth2/v1/mfa/setup` + `/mfa/enable` (username + password, re-verified each call).
//! In `optional` mode enrolment additionally needs the user's own portal session, so someone who merely
//! knows a password cannot bind an authenticator to an account.

use super::*;
use mesh_common::{
    generate_recovery_codes, generate_totp_secret, hash_recovery_code, totp_otpauth_uri, verify_totp, AdminMfaRecord,
};

const RECOVERY_CODE_COUNT: usize = 8;
const GUARD_SCOPE: &str = "user-mfa";

fn now_unix() -> u64 {
    Utc::now().timestamp().max(0) as u64
}

fn mode(state: &AppState) -> String {
    state.db.current_config().mfa.user_mode.trim().to_ascii_lowercase()
}

async fn guard_check(state: &AppState, username: &str) -> Result<(), Response> {
    let protection = state.db.current_config().login_protection;
    state
        .login_guard
        .check_account(&protection, GUARD_SCOPE, &username.to_ascii_lowercase())
        .await
        .map_err(locked_response)
}

async fn guard_failed(state: &AppState, username: &str, client_id: &str) -> Response {
    let protection = state.db.current_config().login_protection;
    if let Some(secs) = state.login_guard.account_failed(&protection, GUARD_SCOPE, &username.to_ascii_lowercase()).await {
        warn!("🔒 MFA attempts for user '{}' locked for {}s", username, secs);
        state.db.log_audit("ACCOUNT_LOCKED", username, client_id, &format!("scope=user-mfa lockout_secs={}", secs));
    }
    state.db.log_audit("USER_MFA_FAIL", username, client_id, "Invalid MFA code");
    oauth_error(StatusCode::UNAUTHORIZED, "invalid_mfa_code", "인증 코드가 올바르지 않습니다.")
}

/// Checks `code` against the enrolment: a fresh TOTP step, else an unused recovery code (consumed).
/// Returns `Some(used_recovery)` on success.
fn accept_code(state: &AppState, username: &str, rec: &AdminMfaRecord, code: &str) -> Option<bool> {
    match verify_totp(&rec.totp_secret, code, now_unix(), 1) {
        Some(step) => state
            .db
            .update_user_mfa(username, |r| match r {
                // Replay protection: each step is usable once (re-checked under the store lock).
                Some(r) if step > r.last_used_step => {
                    r.last_used_step = step;
                    true
                }
                _ => false,
            })
            .then_some(false),
        None => {
            let h = hash_recovery_code(code);
            state
                .db
                .update_user_mfa(username, |r| match r {
                    Some(r) => match r.recovery_hashes.iter().position(|x| mesh_common::secrets_equal(x, &h)) {
                        Some(i) => {
                            r.recovery_hashes.remove(i);
                            true
                        }
                        None => false,
                    },
                    None => false,
                })
                .then_some(true)
        }
    }
}

/// Second-factor gate for password logins. Call after the password has been verified.
pub(crate) async fn enforce(state: &AppState, user: &UserInfo, code: Option<&str>, client_id: &str) -> Result<(), Response> {
    enforce_with_risk(state, user, code, client_id, false).await
}

/// Same gate, optionally escalated by risk scoring: with `step_up` an enrolled user must present a code even
/// when `mfa.user_mode` is `off`. A user with no second factor follows `risk.step_up_unenrolled`.
pub(crate) async fn enforce_with_risk(
    state: &AppState,
    user: &UserInfo,
    code: Option<&str>,
    client_id: &str,
    step_up: bool,
) -> Result<(), Response> {
    let m = mode(state);
    let mode_active = m == "optional" || m == "required";
    if !mode_active && !step_up {
        return Ok(());
    }
    let username = user.username.as_str();
    let Some(rec) = state.db.get_user_mfa(username).filter(|r| r.enabled) else {
        if step_up && m != "required" {
            if state.db.current_config().risk.step_up_unenrolled == "deny" {
                state.db.log_audit("RISK_DENIED", username, client_id, "step-up required but no second factor enrolled");
                return Err(oauth_error(
                    StatusCode::FORBIDDEN,
                    "access_denied",
                    "평소와 다른 환경에서의 로그인이라 추가 인증이 필요하지만 2단계 인증이 등록되어 있지 않아 차단되었습니다. 관리자에게 문의하세요.",
                ));
            }
            state.db.log_audit("RISK_STEP_UP_SKIPPED", username, client_id, "no second factor enrolled (step_up_unenrolled=allow)");
            return Ok(());
        }
        if m == "required" {
            state.db.log_audit("USER_MFA_SETUP_REQUIRED", username, client_id, "No second factor enrolled");
            return Err(oauth_error(
                StatusCode::UNAUTHORIZED,
                "mfa_setup_required",
                "2단계 인증 등록이 필요합니다. 인증 앱을 등록한 뒤 다시 로그인하세요.",
            ));
        }
        return Ok(());
    };
    let code = code.map(str::trim).filter(|c| !c.is_empty());
    let Some(code) = code else {
        return Err(oauth_error(StatusCode::UNAUTHORIZED, "mfa_required", "인증 앱의 6자리 코드(또는 복구 코드)를 입력하세요."));
    };
    guard_check(state, username).await?;
    match accept_code(state, username, &rec, code) {
        Some(used_recovery) => {
            state.login_guard.account_succeeded(GUARD_SCOPE, &username.to_ascii_lowercase()).await;
            state.db.log_audit(
                "USER_MFA_OK",
                username,
                client_id,
                if used_recovery { "Recovery code used" } else { "TOTP verified" },
            );
            Ok(())
        }
        None => Err(guard_failed(state, username, client_id).await),
    }
}

#[derive(Deserialize)]
pub(crate) struct MfaCredentials {
    username: String,
    password: String,
    #[serde(default)]
    code: String,
}

/// Verifies username + password (with the normal lockout) and the optional-mode session requirement.
async fn authenticate_for_enrolment(
    state: &Arc<AppState>,
    headers: &HeaderMap,
    req: &MfaCredentials,
) -> Result<UserInfo, Response> {
    let m = mode(state);
    if m != "optional" && m != "required" {
        return Err(oauth_error(StatusCode::NOT_FOUND, "mfa_disabled", "사용자 2단계 인증이 켜져 있지 않습니다."));
    }
    let (user, _src) = match authenticate_user_with_policy(state, &req.username, &req.password, "mfa-enrolment", None).await {
        Ok(v) => v,
        Err(e) => {
            if let Some(locked) = e.downcast_ref::<AccountLocked>() {
                return Err(locked_response(locked.retry_after_secs));
            }
            return Err(oauth_error(StatusCode::UNAUTHORIZED, "invalid_credentials", &e.to_string()));
        }
    };
    if m == "optional" {
        let cfg = state.db.current_config();
        let sid = extract_session_id(headers, &cfg.integration_spec.session_cookie_name, None);
        let owns_session = match sid {
            Some(sid) => matches!(state.store.touch_session(&sid, None).await, Ok(Some(s)) if s.user.sub == user.sub),
            None => false,
        };
        if !owns_session {
            return Err(oauth_error(
                StatusCode::FORBIDDEN,
                "session_required",
                "먼저 로그인한 상태(포털)에서 2단계 인증을 등록하세요.",
            ));
        }
    }
    Ok(user)
}

fn qr_svg(uri: &str) -> Option<String> {
    let code = qrcode::QrCode::new(uri.as_bytes()).ok()?;
    Some(code.render::<qrcode::render::svg::Color>().min_dimensions(220, 220).quiet_zone(true).build())
}

/// `POST /oauth2/v1/mfa/setup` — starts (or restarts, while unconfirmed) enrolment: secret, otpauth URI, QR (SVG).
pub(crate) async fn user_mfa_setup_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<MfaCredentials>,
) -> Response {
    let user = match authenticate_for_enrolment(&state, &headers, &req).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if state.db.get_user_mfa(&user.username).map(|r| r.enabled).unwrap_or(false) {
        return oauth_error(
            StatusCode::CONFLICT,
            "mfa_already_enabled",
            "이미 2단계 인증이 등록되어 있습니다. 재등록하려면 관리자가 초기화해야 합니다.",
        );
    }
    let secret = generate_totp_secret();
    let issuer = state.db.current_config().mfa.issuer_label;
    state.db.update_user_mfa(&user.username, |r| {
        *r = Some(AdminMfaRecord { totp_secret: secret.clone(), ..AdminMfaRecord::default() });
    });
    let uri = totp_otpauth_uri(&issuer, &user.username, &secret);
    (
        StatusCode::OK,
        Json(json!({ "secret": secret, "otpauth_uri": uri, "qr_svg": qr_svg(&uri), "issuer": issuer, "account": user.username })),
    )
        .into_response()
}

/// `POST /oauth2/v1/mfa/enable` — confirms the first code; returns the one-time recovery codes.
pub(crate) async fn user_mfa_enable_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<MfaCredentials>,
) -> Response {
    let user = match authenticate_for_enrolment(&state, &headers, &req).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = guard_check(&state, &user.username).await {
        return r;
    }
    let Some(rec) = state.db.get_user_mfa(&user.username).filter(|r| !r.enabled && !r.totp_secret.is_empty()) else {
        return oauth_error(StatusCode::BAD_REQUEST, "mfa_setup_missing", "먼저 2단계 인증 설정(setup)을 시작하세요.");
    };
    let Some(step) = verify_totp(&rec.totp_secret, &req.code, now_unix(), 1) else {
        return guard_failed(&state, &user.username, "mfa-enrolment").await;
    };
    let codes = generate_recovery_codes(RECOVERY_CODE_COUNT);
    let hashes: Vec<String> = codes.iter().map(|c| hash_recovery_code(c)).collect();
    state.db.update_user_mfa(&user.username, |r| {
        if let Some(r) = r {
            r.enabled = true;
            r.last_used_step = step;
            r.recovery_hashes = hashes;
        }
    });
    state.login_guard.account_succeeded(GUARD_SCOPE, &user.username.to_ascii_lowercase()).await;
    state.db.log_audit("USER_MFA_ENABLED", &user.username, "mfa-enrolment", "TOTP enrolment confirmed");
    (StatusCode::OK, Json(json!({ "status": "ok", "recovery_codes": codes }))).into_response()
}

/// `POST /oauth2/v1/mfa/disable` — user turns MFA off (password + a valid code). Not allowed in `required` mode.
pub(crate) async fn user_mfa_disable_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<MfaCredentials>,
) -> Response {
    if mode(&state) == "required" {
        return oauth_error(StatusCode::FORBIDDEN, "mfa_required_by_policy", "정책상 2단계 인증을 해제할 수 없습니다.");
    }
    let user = match authenticate_for_enrolment(&state, &headers, &req).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let Some(rec) = state.db.get_user_mfa(&user.username).filter(|r| r.enabled) else {
        return oauth_error(StatusCode::BAD_REQUEST, "mfa_not_enrolled", "2단계 인증이 등록되어 있지 않습니다.");
    };
    if let Err(r) = guard_check(&state, &user.username).await {
        return r;
    }
    if accept_code(&state, &user.username, &rec, req.code.trim()).is_none() {
        return guard_failed(&state, &user.username, "mfa-enrolment").await;
    }
    state.db.update_user_mfa(&user.username, |r| *r = None);
    state.db.log_audit("USER_MFA_DISABLED", &user.username, "mfa-enrolment", "Disabled by user");
    (StatusCode::OK, Json(json!({ "status": "ok" }))).into_response()
}

#[derive(Deserialize)]
pub(crate) struct UserMfaResetRequest {
    username: String,
}

/// `POST /api/admin/user-mfa/reset` (SUPER_ADMIN) — clears a user's enrolment (lost device).
pub(crate) async fn admin_user_mfa_reset_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<UserMfaResetRequest>,
) -> Response {
    let had = state.db.update_user_mfa(&req.username, |r| r.take().is_some());
    state.login_guard.unlock("account", &format!("{}:{}", GUARD_SCOPE, req.username.trim().to_ascii_lowercase())).await;
    state.db.log_audit(
        "USER_MFA_RESET",
        "ADMIN",
        &req.username,
        if had { "MFA enrolment cleared" } else { "No enrolment existed" },
    );
    (StatusCode::OK, Json(json!({ "status": "ok", "had_enrolment": had }))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qr_svg_renders_for_otpauth_uri() {
        let uri = totp_otpauth_uri("Sumunjang SSO", "gildong", &generate_totp_secret());
        let svg = qr_svg(&uri).expect("qr");
        assert!(svg.contains("<svg") && svg.len() > 500);
    }
}
