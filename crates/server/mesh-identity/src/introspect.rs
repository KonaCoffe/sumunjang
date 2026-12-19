//! OAuth 2.0 Token Introspection (RFC 7662): `POST /oauth2/v1/introspect`.
//!
//! A resource server (a registered app that authenticates with its `client_secret`) asks whether a token is
//! still good. Anything that is not an active token — unknown, expired, bad signature, wrong issuer, a user
//! that has since been removed — is the same bare `{"active": false}`, so the endpoint is no validity oracle
//! for anyone who is not an authenticated client.

use super::*;

fn inactive() -> Response {
    (StatusCode::OK, Json(json!({ "active": false }))).into_response()
}

/// Client authentication is mandatory and secret-based, regardless of the app's `require_client_secret`
/// (that flag only governs token issuance): an app without a secret cannot introspect.
fn authenticate_client(cfg: &SsoServerConfig, client_id: &str, secret: &str) -> Option<RegisteredSsoApp> {
    let app = cfg.registered_apps.iter().find(|a| a.enabled && a.client_id.eq_ignore_ascii_case(client_id.trim()))?;
    (!app.client_secret.is_empty() && mesh_common::secrets_equal(secret, &app.client_secret)).then(|| app.clone())
}

fn parse_form(body: &str) -> std::collections::HashMap<String, String> {
    body.split('&')
        .filter(|p| !p.is_empty())
        .filter_map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            Some((k.to_string(), urlencoding_decode(&v.replace('+', " "))))
        })
        .collect()
}

pub(crate) async fn introspect_handler(State(state): State<Arc<AppState>>, headers: HeaderMap, body: String) -> Response {
    let ct = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
    let mut form: std::collections::HashMap<String, String> = if ct.contains("application/json") {
        serde_json::from_str::<std::collections::HashMap<String, Value>>(&body)
            .map(|m| m.into_iter().filter_map(|(k, v)| v.as_str().map(|s| (k, s.to_string()))).collect())
            .unwrap_or_default()
    } else {
        parse_form(&body)
    };
    // Basic auth (RFC 6749 §2.3.1) wins over body parameters.
    if let Some((id, secret)) = basic_client_credentials(&headers) {
        form.insert("client_id".into(), id);
        form.insert("client_secret".into(), secret);
    }
    let cfg = state.db.current_config();
    // Same brute-force protection as the client_credentials grant (shared "client" lockout scope).
    let cid_for_guard = form.get("client_id").map(|s| s.trim().to_string()).unwrap_or_default();
    if !cid_for_guard.is_empty() {
        if let Err(retry) = state.login_guard.check_account(&cfg.login_protection, "client", &cid_for_guard).await {
            return locked_response(retry);
        }
    }
    let caller = authenticate_client(&cfg, form.get("client_id").map(String::as_str).unwrap_or(""), form.get("client_secret").map(String::as_str).unwrap_or(""));
    let Some(caller) = caller else {
        if !cid_for_guard.is_empty() {
            if let Some(secs) = state.login_guard.account_failed(&cfg.login_protection, "client", &cid_for_guard).await {
                state.db.log_audit("ACCOUNT_LOCKED", &cid_for_guard, "SYSTEM", &format!("scope=client lockout_secs={}", secs));
            }
        }
        state.db.log_audit("INTROSPECT_AUTH_FAIL", form.get("client_id").map(|s| s.chars().take(64).collect::<String>()).unwrap_or_default().as_str(), "SYSTEM", "invalid client credentials");
        return invalid_client();
    };
    state.login_guard.account_succeeded("client", &caller.client_id).await;
    let Some(token) = form.get("token").map(|t| t.trim()).filter(|t| !t.is_empty() && t.len() <= 8192) else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "token is required");
    };
    let hint = form.get("token_type_hint").map(String::as_str).unwrap_or("");

    // Refresh tokens are opaque (`krt_…`); everything else is a JWT. The hint only decides what to try first.
    let looks_refresh = token.starts_with("krt_");
    if looks_refresh || hint == "refresh_token" {
        if let Ok(Some(rec)) = state.store.peek_refresh(token).await {
            let ttl = cfg.integration_spec.refresh_token_ttl_secs;
            if rec.age_secs() <= ttl && resolve_user(&state, &rec.user_sub).await.is_ok() {
                let exp = rec.created_at_epoch + ttl;
                return (
                    StatusCode::OK,
                    Json(json!({
                        "active": true, "token_type": "refresh_token", "client_id": rec.client_id, "sub": rec.user_sub,
                        "iat": rec.created_at_epoch, "exp": exp, "iss": state.issuer,
                    })),
                )
                    .into_response();
            }
        }
        if looks_refresh {
            return inactive();
        }
    }

    let claims = match verify_signed_token(&state, token) {
        Ok(c) => c,
        Err(_) => return inactive(),
    };
    let now = Utc::now().timestamp().max(0) as usize;
    if claims.exp <= now {
        return inactive();
    }
    let is_client_token = claims.token_use == "client";
    if !is_client_token && claims.token_use != "access" && claims.token_use != "id" {
        return inactive(); // admin console and other internal tokens are never introspectable
    }
    // A token for a user that was deleted/deactivated since issuance is not active any more.
    let user = if is_client_token {
        None
    } else {
        match resolve_user(&state, &claims.sub).await {
            Ok(u) => Some(u),
            Err(_) => return inactive(),
        }
    };
    let app = cfg.registered_apps.iter().find(|a| a.client_id.eq_ignore_ascii_case(&claims.aud));
    let scope = if is_client_token {
        None
    } else {
        Some(app.filter(|a| !a.allowed_scopes.is_empty()).map(|a| a.allowed_scopes.join(" ")).unwrap_or_else(|| "openid profile email roles attributes".to_string()))
    };
    let _ = &caller; // authenticated; any registered resource server may introspect (see module docs)
    let mut out = json!({
        "active": true,
        "token_type": if claims.token_use == "id" { "id_token" } else { "Bearer" },
        "client_id": if is_client_token { claims.sub.trim_start_matches("client:").to_string() } else { claims.aud.clone() },
        "sub": claims.sub, "aud": claims.aud, "iss": claims.iss, "exp": claims.exp, "iat": claims.iat, "jti": claims.jti,
        "token_use": claims.token_use, "roles": claims.roles,
    });
    if let Some(obj) = out.as_object_mut() {
        if let Some(s) = scope {
            obj.insert("scope".into(), json!(s));
            obj.insert("username".into(), json!(user.as_ref().map(|u| u.username.clone()).unwrap_or_default()));
        }
    }
    (StatusCode::OK, Json(out)).into_response()
}
