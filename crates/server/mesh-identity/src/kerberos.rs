//! Kerberos/SPNEGO ("Integrated Windows Authentication"): a domain-joined browser sends its Kerberos ticket in
//! `Authorization: Negotiate …` and gets a master session without typing a password.
//!
//! Flow: `GET /oauth2/v1/session/negotiate` -> 401 `WWW-Authenticate: Negotiate` -> browser retries with a token ->
//! the system GSSAPI validates it against the service key in the keytab -> the principal `user@REALM` (realm must be
//! in `kerberos.allowed_realms`) is mapped to an existing user -> the same checks as a password login (lockout,
//! risk, user MFA, access policy) run, and the session is created. MFA-enrolled users get `mfa_required` and fall
//! back to the login page (Kerberos is one factor). Needs a build with the `kerberos` cargo feature.

use super::*;
use mesh_common::KerberosConfig;

const AUTH_CHANNEL: &str = "spnego";

pub(crate) fn validate(k: &KerberosConfig) -> Result<(), String> {
    if !k.enabled {
        return Ok(());
    }
    if !cfg!(feature = "kerberos") {
        return Err("kerberos.enabled needs a server built with the 'kerberos' feature".into());
    }
    if k.allowed_realms.iter().all(|r| r.trim().is_empty()) {
        return Err("kerberos.allowed_realms must list at least one realm".into());
    }
    if k.keytab_path.trim().is_empty() {
        return Err("kerberos.keytab_path is required".into());
    }
    Ok(())
}

/// `alice@CORP.EXAMPLE` -> ("alice", "CORP.EXAMPLE"); service principals (`HTTP/host@R`) are not users.
fn split_principal(p: &str) -> Option<(&str, &str)> {
    let (name, realm) = p.rsplit_once('@')?;
    (!name.is_empty() && !realm.is_empty() && !name.contains('/')).then_some((name, realm))
}

fn challenge(token: Option<&[u8]>, status: StatusCode, error: &str, desc: &str) -> Response {
    let mut resp = oauth_error(status, error, desc);
    let value = match token {
        Some(t) if !t.is_empty() => format!("Negotiate {}", base64::engine::general_purpose::STANDARD.encode(t)),
        _ => "Negotiate".to_string(),
    };
    if let Ok(hv) = header::HeaderValue::from_str(&value) {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, hv);
    }
    resp
}

#[cfg(feature = "kerberos")]
fn accept_token(k: &KerberosConfig, token: &[u8]) -> Result<(String, Option<Vec<u8>>), String> {
    use libgssapi::context::{SecurityContext, ServerCtx};
    use libgssapi::credential::{Cred, CredUsage};
    use libgssapi::name::Name;
    use libgssapi::oid::GSS_NT_HOSTBASED_SERVICE;

    // The library reads the service key from this keytab (set once; same value for every call).
    static KT: std::sync::Once = std::sync::Once::new();
    KT.call_once(|| std::env::set_var("KRB5_KTNAME", &k.keytab_path));

    let name = if k.service_principal.trim().is_empty() {
        None
    } else {
        Some(Name::new(k.service_principal.trim().as_bytes(), Some(&GSS_NT_HOSTBASED_SERVICE)).map_err(|e| e.to_string())?)
    };
    // no mechanism restriction: browsers wrap the Kerberos token in SPNEGO, which the default set includes
    let cred = Cred::acquire(name.as_ref(), None, CredUsage::Accept, None).map_err(|e| e.to_string())?;
    let mut ctx = ServerCtx::new(Some(cred));
    let out = ctx.step(token).map_err(|e| e.to_string())?;
    if !ctx.is_complete() {
        return Err("multi-round negotiation is not supported".into());
    }
    let principal = ctx.source_name().map_err(|e| e.to_string())?.to_string();
    Ok((principal, out.map(|b| b.to_vec())))
}

#[cfg(not(feature = "kerberos"))]
fn accept_token(_k: &KerberosConfig, _token: &[u8]) -> Result<(String, Option<Vec<u8>>), String> {
    Err("built without the 'kerberos' feature".into())
}

pub(crate) async fn negotiate_handler(State(state): State<Arc<AppState>>, ConnectInfo(addr): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    let cfg = state.db.current_config();
    let k = cfg.kerberos.clone();
    if !k.enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Negotiate ").or_else(|| v.strip_prefix("negotiate ")))
        .and_then(|b| base64::engine::general_purpose::STANDARD.decode(b.trim()).ok())
        .filter(|t| !t.is_empty());
    let Some(token) = token else {
        return challenge(None, StatusCode::UNAUTHORIZED, "negotiate_required", "Kerberos ticket required");
    };

    let k2 = k.clone();
    let accepted = tokio::task::spawn_blocking(move || accept_token(&k2, &token)).await.unwrap_or_else(|e| Err(e.to_string()));
    let caller_ip = extract_client_ip(&headers, addr, &cfg.login_protection);
    let (principal, out_token) = match accepted {
        Ok(v) => v,
        Err(e) => {
            warn!("SPNEGO rejected from {}: {}", caller_ip, e);
            state.db.log_audit("SPNEGO_FAIL", "-", AUTH_CHANNEL, "ticket rejected");
            return challenge(None, StatusCode::UNAUTHORIZED, "invalid_credentials", "Kerberos authentication failed");
        }
    };
    let Some((name, realm)) = split_principal(&principal) else {
        state.db.log_audit("SPNEGO_FAIL", &principal.chars().take(128).collect::<String>(), AUTH_CHANNEL, "not a user principal");
        return challenge(None, StatusCode::UNAUTHORIZED, "invalid_credentials", "Kerberos authentication failed");
    };
    if !k.allowed_realms.iter().any(|r| r.trim().eq_ignore_ascii_case(realm)) {
        state.db.log_audit("SPNEGO_FAIL", &principal.chars().take(128).collect::<String>(), AUTH_CHANNEL, "realm not allowed");
        return oauth_error(StatusCode::FORBIDDEN, "realm_not_allowed", "This Kerberos realm is not allowed to sign in");
    }
    let login = if k.lowercase_username { name.to_ascii_lowercase() } else { name.to_string() };

    let protection = cfg.login_protection.clone();
    if let Err(retry_after_secs) = state.login_guard.check_account(&protection, "user", &login).await {
        state.db.log_audit("USER_LOGIN_BLOCKED", &login, AUTH_CHANNEL, "Account temporarily locked");
        return locked_response(retry_after_secs);
    }
    let Some(user) = state.db.find_user_by_login(&login) else {
        state.db.log_audit("SPNEGO_FAIL", &login, AUTH_CHANNEL, "no matching user");
        return oauth_error(StatusCode::UNAUTHORIZED, "unknown_user", "No account matches this Kerberos identity");
    };

    let risk_outcome = risk::evaluate(&state, &user, &headers, &caller_ip, AUTH_CHANNEL);
    if risk_outcome.assessment.action == risk::RiskAction::Deny {
        return risk::deny_response(&state, &user, &risk_outcome, AUTH_CHANNEL);
    }
    let step_up = risk_outcome.assessment.action == risk::RiskAction::StepUp;
    if let Err(resp) = user_mfa::enforce_with_risk(&state, &user, None, AUTH_CHANNEL, step_up).await {
        return resp;
    }
    if let Err(resp) = access_policy::enforce(&state, &user, None, &caller_ip) {
        return resp;
    }
    let user_agent = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or("unknown").to_string();
    let (session_id, ttl_secs) = match create_master_session(&state, &user, "spnego_login", caller_ip, user_agent, None).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    state.login_guard.account_succeeded("user", &login).await;
    risk::record_success(&state, &user, &risk_outcome);
    state.db.log_audit("SESSION_LOGIN", &user.username, AUTH_CHANNEL, &format!("Created master session via spnego ({})", realm));

    let body = SessionLoginResponse { success: true, session_id: session_id.clone(), user, code: None, redirect_uri: None, state: None, consent_url: None };
    let mut resp = (StatusCode::OK, Json(body)).into_response();
    if let Ok(hv) = header::HeaderValue::from_str(&session_cookie_value(&cfg, &session_id, ttl_secs)) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    if let Some(t) = out_token.filter(|t| !t.is_empty()) {
        if let Ok(hv) = header::HeaderValue::from_str(&format!("Negotiate {}", base64::engine::general_purpose::STANDARD.encode(t))) {
            resp.headers_mut().insert(header::WWW_AUTHENTICATE, hv);
        }
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_user_principals_only() {
        assert_eq!(split_principal("alice@CORP.EXAMPLE"), Some(("alice", "CORP.EXAMPLE")));
        assert_eq!(split_principal("HTTP/sso.corp@CORP.EXAMPLE"), None);
        assert_eq!(split_principal("alice"), None);
        assert_eq!(split_principal("@R"), None);
    }

    #[test]
    fn validates_config() {
        assert!(validate(&KerberosConfig::default()).is_ok());
        let on = KerberosConfig { enabled: true, keytab_path: "/k".into(), allowed_realms: vec!["R".into()], ..Default::default() };
        assert_eq!(validate(&on).is_ok(), cfg!(feature = "kerberos"));
    }
}
