//! Admin MFA (TOTP): enrolment, second-factor login step, status and reset.
//!
//! Flow when `mfa.enabled`: password → (`admin_mfa` token → `POST /api/admin/login/mfa`) for enrolled admins,
//! or (`admin_mfa_setup` token → `/api/admin/mfa/setup` + `/api/admin/mfa/enable`) for admins still to enrol.

use super::*;
use mesh_common::{
    generate_recovery_codes, generate_totp_secret, hash_recovery_code, totp_otpauth_uri, verify_totp,
    AdminMfaRecord,
};

const RECOVERY_CODE_COUNT: usize = 8;
const MFA_GUARD_SCOPE: &str = "admin-mfa";

#[derive(Deserialize)]
pub(crate) struct MfaCodeRequest {
    /// 6-digit TOTP code, or (login step only) a recovery code
    code: String,
}

fn now_unix() -> u64 {
    Utc::now().timestamp().max(0) as u64
}

/// Applies the shared lockout to MFA code attempts. `Err` is the response to return.
async fn mfa_guard_check(state: &AppState, admin_id: &str) -> Result<(), Response> {
    let protection = state.db.current_config().login_protection;
    state
        .login_guard
        .check_account(&protection, MFA_GUARD_SCOPE, admin_id)
        .await
        .map_err(locked_response)
}

async fn mfa_guard_failed(state: &AppState, admin_id: &str) -> Response {
    let protection = state.db.current_config().login_protection;
    if let Some(secs) = state.login_guard.account_failed(&protection, MFA_GUARD_SCOPE, admin_id).await {
        warn!("🔒 MFA attempts for admin '{}' locked for {}s", admin_id, secs);
        state.db.log_audit(
            "ACCOUNT_LOCKED",
            admin_id,
            "SYSTEM",
            &format!("scope=admin-mfa lockout_secs={}", secs),
        );
    }
    state.db.log_audit("ADMIN_MFA_FAIL", admin_id, "SYSTEM", "Invalid MFA code");
    oauth_error(StatusCode::UNAUTHORIZED, "invalid_mfa_code", "인증 코드가 올바르지 않습니다.")
}

fn session_json(resp: AdminLoginResponse, extra: Option<(&str, serde_json::Value)>) -> Response {
    let mut v = serde_json::to_value(&resp).unwrap_or_else(|_| json!({}));
    if let (Some((k, val)), Some(obj)) = (extra, v.as_object_mut()) {
        obj.insert(k.to_string(), val);
    }
    (StatusCode::OK, Json(v)).into_response()
}

/// `POST /api/admin/login/mfa` — second login step. Bearer: `admin_mfa` token. Body: TOTP or recovery code.
pub(crate) async fn admin_mfa_login_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<MfaCodeRequest>,
) -> Response {
    let claims = match bearer_admin_claims(&state, &headers, &[ADMIN_MFA_TOKEN_USE]) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = mfa_guard_check(&state, &claims.sub).await {
        return r;
    }
    let Some(rec) = state.db.get_admin_mfa(&claims.sub).filter(|r| r.enabled) else {
        return oauth_error(StatusCode::BAD_REQUEST, "mfa_not_enrolled", "MFA가 등록되지 않은 계정입니다.");
    };

    let code = req.code.trim();
    let mut recovery_used = false;
    let accepted = match verify_totp(&rec.totp_secret, code, now_unix(), 1) {
        // Replay protection: a step may be used only once.
        Some(step) if step > rec.last_used_step => {
            state.db.update_admin_mfa(&claims.sub, |r| {
                if let Some(r) = r {
                    r.last_used_step = r.last_used_step.max(step);
                }
            });
            true
        }
        Some(_) => false,
        None => {
            let h = hash_recovery_code(code);
            let consumed = state.db.update_admin_mfa(&claims.sub, |r| match r {
                Some(r) => match r.recovery_hashes.iter().position(|x| mesh_common::secrets_equal(x, &h)) {
                    Some(i) => {
                        r.recovery_hashes.remove(i);
                        true
                    }
                    None => false,
                },
                None => false,
            });
            recovery_used = consumed;
            consumed
        }
    };
    if !accepted {
        return mfa_guard_failed(&state, &claims.sub).await;
    }

    state.login_guard.account_succeeded(MFA_GUARD_SCOPE, &claims.sub).await;
    state.db.log_audit(
        "ADMIN_MFA_OK",
        &claims.sub,
        "SYSTEM",
        if recovery_used { "Recovery code used" } else { "TOTP verified" },
    );
    match full_admin_session(&state, &claims.sub) {
        Ok(resp) => session_json(resp, None),
        Err(r) => r,
    }
}

/// `POST /api/admin/mfa/setup` — creates (or replaces an unconfirmed) TOTP secret for the caller.
/// Bearer: `admin_mfa_setup` token, or a full admin token. Refused once TOTP is enabled (use reset).
pub(crate) async fn admin_mfa_setup_handler(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let claims = match bearer_admin_claims(&state, &headers, &[ADMIN_MFA_SETUP_TOKEN_USE, ADMIN_TOKEN_USE]) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if state.db.get_admin_mfa(&claims.sub).map(|r| r.enabled).unwrap_or(false) {
        return oauth_error(
            StatusCode::CONFLICT,
            "mfa_already_enabled",
            "이미 MFA가 활성화되어 있습니다. 재등록하려면 SUPER_ADMIN이 MFA를 초기화해야 합니다.",
        );
    }
    let secret = generate_totp_secret();
    let issuer = state.db.current_config().mfa.issuer_label;
    state.db.update_admin_mfa(&claims.sub, |r| {
        *r = Some(AdminMfaRecord {
            totp_secret: secret.clone(),
            ..AdminMfaRecord::default()
        });
    });
    (
        StatusCode::OK,
        Json(json!({
            "secret": secret,
            "otpauth_uri": totp_otpauth_uri(&issuer, &claims.sub, &secret),
            "issuer": issuer,
            "account": claims.sub,
        })),
    )
        .into_response()
}

/// `POST /api/admin/mfa/enable` — confirms the first code, switches TOTP on and returns the one-time
/// recovery codes (shown only now) together with a full admin session.
pub(crate) async fn admin_mfa_enable_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<MfaCodeRequest>,
) -> Response {
    let claims = match bearer_admin_claims(&state, &headers, &[ADMIN_MFA_SETUP_TOKEN_USE, ADMIN_TOKEN_USE]) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = mfa_guard_check(&state, &claims.sub).await {
        return r;
    }
    let Some(rec) = state.db.get_admin_mfa(&claims.sub).filter(|r| !r.enabled && !r.totp_secret.is_empty()) else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "mfa_setup_missing",
            "먼저 MFA 설정(setup)을 시작해 주세요.",
        );
    };
    let Some(step) = verify_totp(&rec.totp_secret, &req.code, now_unix(), 1) else {
        return mfa_guard_failed(&state, &claims.sub).await;
    };

    let codes = generate_recovery_codes(RECOVERY_CODE_COUNT);
    let hashes: Vec<String> = codes.iter().map(|c| hash_recovery_code(c)).collect();
    state.db.update_admin_mfa(&claims.sub, |r| {
        if let Some(r) = r {
            r.enabled = true;
            r.last_used_step = step;
            r.recovery_hashes = hashes;
        }
    });
    state.login_guard.account_succeeded(MFA_GUARD_SCOPE, &claims.sub).await;
    state.db.log_audit("ADMIN_MFA_ENABLED", &claims.sub, "SYSTEM", "TOTP enrolment confirmed");

    match full_admin_session(&state, &claims.sub) {
        Ok(resp) => session_json(resp, Some(("recovery_codes", json!(codes)))),
        Err(r) => r,
    }
}

/// `GET /api/admin/mfa/status` (admin token) — global switch and the caller's enrolment state.
pub(crate) async fn admin_mfa_status_handler(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let claims = match bearer_admin_claims(&state, &headers, &[ADMIN_TOKEN_USE]) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let rec = state.db.get_admin_mfa(&claims.sub).filter(|r| r.enabled);
    (
        StatusCode::OK,
        Json(json!({
            "global_enabled": state.db.current_config().mfa.enabled,
            "enrolled": rec.is_some(),
            "recovery_codes_left": rec.map(|r| r.recovery_hashes.len()).unwrap_or(0),
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
pub(crate) struct MfaResetRequest {
    admin_id: String,
}

/// `POST /api/admin/mfa/reset` (admin token, `SUPER_ADMIN` only) — clears an admin's TOTP enrolment so
/// they can enrol again (lost device). The reset admin is forced to re-enrol at next login while MFA is on.
pub(crate) async fn admin_mfa_reset_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<MfaResetRequest>,
) -> Response {
    let claims = match bearer_admin_claims(&state, &headers, &[ADMIN_TOKEN_USE]) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !claims.roles.iter().any(|r| r.eq_ignore_ascii_case("SUPER_ADMIN")) {
        return oauth_error(StatusCode::FORBIDDEN, "forbidden", "SUPER_ADMIN 권한이 필요합니다.");
    }
    let had = state.db.update_admin_mfa(&req.admin_id, |r| r.take().is_some());
    state
        .login_guard
        .unlock("account", &format!("{}:{}", MFA_GUARD_SCOPE, req.admin_id.trim()))
        .await;
    state.db.log_audit(
        "ADMIN_MFA_RESET",
        &claims.sub,
        &req.admin_id,
        if had { "MFA enrolment cleared" } else { "No enrolment existed" },
    );
    (StatusCode::OK, Json(json!({ "status": "ok", "had_enrolment": had }))).into_response()
}
