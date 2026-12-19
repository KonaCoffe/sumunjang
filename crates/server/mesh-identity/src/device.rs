//! OAuth 2.0 Device Authorization Grant (RFC 8628) for input-constrained or headless clients (CLIs, TVs, tools).
//!
//! 1. The device calls `POST /oauth2/v1/device_authorization` and shows the user `verification_uri` + `user_code`.
//! 2. The user opens `/sso/device` on any browser, signs in (normal login incl. MFA/risk), checks the app and
//!    approves or denies.
//! 3. The device polls `POST /oauth2/v1/token` with `grant_type=urn:ietf:params:oauth:grant-type:device_code`
//!    until it gets tokens (`authorization_pending` / `slow_down` / `access_denied` / `expired_token` otherwise).
//!
//! The device code is a secret that only the device holds (stored hashed); the short user code is typed by a
//! human, so unknown-code attempts are rate limited and a code is single-use.

use super::*;
use crate::consent::{same_origin, session_user};

pub(crate) const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
const CODE_TTL_SECS: u64 = 600;
/// Minimum polling interval (RFC 8628 default 5 s). `SUMUNJANG_DEVICE_INTERVAL_SECS` shortens it for tests.
fn min_interval() -> u64 {
    static V: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *V.get_or_init(|| std::env::var("SUMUNJANG_DEVICE_INTERVAL_SECS").ok().and_then(|v| v.parse().ok()).filter(|v| *v >= 1).unwrap_or(5))
}
/// No vowels (no accidental words), no 0/1/O/I-style look-alikes: 20 symbols, 8 chars ≈ 2.6e10 codes.
const USER_CODE_ALPHABET: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ";

#[derive(Serialize, Deserialize, Clone)]
struct DeviceRec {
    client_id: String,
    scope: String,
    user_code: String,
    /// `pending` | `approved` | `denied`
    status: String,
    user_sub: Option<String>,
    session_id: Option<String>,
    created: u64,
    last_poll: u64,
    interval: u64,
}

fn hash_code(code: &str) -> String {
    Sha256::digest(code.as_bytes()).iter().map(|b| format!("{:02x}", b)).collect()
}

fn normalize_user_code(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_uppercase()
}

fn new_user_code() -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    let raw: String = (0..8).map(|_| USER_CODE_ALPHABET[rng.gen_range(0..USER_CODE_ALPHABET.len())] as char).collect();
    format!("{}-{}", &raw[..4], &raw[4..])
}

fn now() -> u64 {
    Utc::now().timestamp().max(0) as u64
}

fn parse_form(body: &str) -> std::collections::HashMap<String, String> {
    body.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (k.to_string(), urlencoding_decode(&v.replace('+', " ")))
        })
        .collect()
}

fn device_grant_enabled(cfg: &SsoServerConfig) -> bool {
    cfg.integration_spec.allowed_grant_types.iter().any(|g| g.eq_ignore_ascii_case(DEVICE_GRANT))
}

/// Looks the app up and checks it may use the device grant; confidential apps must present their secret.
async fn authenticate_app(state: &AppState, cfg: &SsoServerConfig, client_id: &str, secret: Option<&str>) -> Result<RegisteredSsoApp, Response> {
    let app = cfg
        .registered_apps
        .iter()
        .find(|a| a.enabled && a.client_id.eq_ignore_ascii_case(client_id.trim()))
        .cloned()
        .ok_or_else(invalid_client)?;
    if app.require_client_secret {
        if let Err(retry) = state.login_guard.check_account(&cfg.login_protection, "client", &app.client_id).await {
            return Err(locked_response(retry));
        }
        if !mesh_common::secrets_equal(secret.unwrap_or(""), &app.client_secret) {
            if let Some(secs) = state.login_guard.account_failed(&cfg.login_protection, "client", &app.client_id).await {
                state.db.log_audit("ACCOUNT_LOCKED", &app.client_id, "SYSTEM", &format!("scope=client lockout_secs={}", secs));
            }
            return Err(invalid_client());
        }
        state.login_guard.account_succeeded("client", &app.client_id).await;
    }
    if !device_grant_enabled(cfg) || !app.allow_device_grant {
        return Err(oauth_error(StatusCode::BAD_REQUEST, "unauthorized_client", "이 앱은 device 인증 grant가 허용되지 않았습니다."));
    }
    Ok(app)
}

/// `POST /oauth2/v1/device_authorization`
pub(crate) async fn device_authorization_handler(State(state): State<Arc<AppState>>, headers: HeaderMap, body: String) -> Response {
    let mut form = parse_form(&body);
    if let Some((id, secret)) = basic_client_credentials(&headers) {
        form.insert("client_id".into(), id);
        form.insert("client_secret".into(), secret);
    }
    let cfg = state.db.current_config();
    let Some(client_id) = form.get("client_id").map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "client_id is required");
    };
    let app = match authenticate_app(&state, &cfg, &client_id, form.get("client_secret").map(String::as_str)).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let allowed: Vec<&str> = app.allowed_scopes.iter().map(|s| s.as_str()).collect();
    let scope = match form.get("scope").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        Some(req) => {
            let asked: Vec<&str> = req.split_whitespace().collect();
            if !allowed.is_empty() && asked.iter().any(|s| !allowed.contains(s)) {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_scope", "허용되지 않은 scope가 포함되어 있습니다.");
            }
            asked.join(" ")
        }
        None => allowed.join(" "),
    };

    let device_code = format!("kdc_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let user_code = new_user_code();
    let rec = DeviceRec {
        client_id: app.client_id.clone(),
        scope,
        user_code: user_code.clone(),
        status: "pending".into(),
        user_sub: None,
        session_id: None,
        created: now(),
        last_poll: 0,
        interval: min_interval(),
    };
    let dhash = hash_code(&device_code);
    let ok = state.store.kv_put("dev", &dhash, &rec, CODE_TTL_SECS).await.is_ok()
        && state.store.kv_put("devuc", &normalize_user_code(&user_code), &dhash, CODE_TTL_SECS).await.is_ok();
    if !ok {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable", "세션 저장소를 사용할 수 없습니다.");
    }
    state.db.log_audit("DEVICE_AUTH_STARTED", &app.client_id, "SYSTEM", "device authorization requested");
    let verification_uri = format!("{}/sso/device", state.issuer.trim_end_matches('/'));
    let mut resp = (
        StatusCode::OK,
        Json(json!({
            "device_code": device_code,
            "user_code": user_code,
            "verification_uri": verification_uri,
            "verification_uri_complete": format!("{}?user_code={}", verification_uri, user_code),
            "expires_in": CODE_TTL_SECS,
            "interval": min_interval(),
        })),
    )
        .into_response();
    resp.headers_mut().insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
    resp
}

/// Resolves a typed user code; unknown codes count against the caller's IP (they are guessable by humans only).
async fn lookup_user_code(state: &AppState, cfg: &SsoServerConfig, ip: &str, user_code: &str) -> Result<(String, DeviceRec), Response> {
    if let Err(retry) = state.login_guard.check_account(&cfg.login_protection, "device-code", ip).await {
        return Err(locked_response(retry));
    }
    let norm = normalize_user_code(user_code);
    let found = async {
        let dhash: String = state.store.kv_get("devuc", &norm).await.ok().flatten()?;
        let rec: DeviceRec = state.store.kv_get("dev", &dhash).await.ok().flatten()?;
        Some((dhash, rec))
    }
    .await;
    match found {
        Some((h, rec)) if rec.status == "pending" => {
            state.login_guard.account_succeeded("device-code", ip).await;
            Ok((h, rec))
        }
        _ => {
            if let Some(secs) = state.login_guard.account_failed(&cfg.login_protection, "device-code", ip).await {
                state.db.log_audit("ACCOUNT_LOCKED", ip, "SYSTEM", &format!("scope=device-code lockout_secs={}", secs));
            }
            Err(oauth_error(StatusCode::NOT_FOUND, "invalid_user_code", "코드가 올바르지 않거나 만료되었습니다."))
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct InfoQuery {
    user_code: String,
}

/// `GET /oauth2/v1/device/info?user_code=` (session cookie) — what the user is being asked to approve.
pub(crate) async fn device_info_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<InfoQuery>,
) -> Response {
    let sess = match session_user(&state, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let cfg = state.db.current_config();
    let ip = extract_client_ip(&headers, addr, &cfg.login_protection);
    let (_, rec) = match lookup_user_code(&state, &cfg, &ip, &q.user_code).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let app = cfg.registered_apps.iter().find(|a| a.client_id.eq_ignore_ascii_case(&rec.client_id));
    (
        StatusCode::OK,
        Json(json!({
            "app_name": app.map(|a| a.app_name.clone()).unwrap_or_else(|| rec.client_id.clone()),
            "description": app.map(|a| a.description.clone()).unwrap_or_default(),
            "client_id": rec.client_id,
            "scopes": rec.scope.split_whitespace().collect::<Vec<_>>(),
            "user": { "name": sess.user.name, "username": sess.user.username },
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
pub(crate) struct DecisionRequest {
    user_code: String,
    approve: bool,
}

/// `POST /oauth2/v1/device/decision` (session cookie) — the signed-in user approves or denies the device.
pub(crate) async fn device_decision_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<DecisionRequest>,
) -> Response {
    if !same_origin(&state, &headers) {
        return oauth_error(StatusCode::FORBIDDEN, "invalid_origin", "허용되지 않은 출처의 요청입니다.");
    }
    let sess = match session_user(&state, &headers).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let cfg = state.db.current_config();
    let ip = extract_client_ip(&headers, addr, &cfg.login_protection);
    let (dhash, mut rec) = match lookup_user_code(&state, &cfg, &ip, &req.user_code).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if req.approve {
        if let Err(resp) = access_policy::enforce_sub(&state, &sess.user_sub, Some(&rec.client_id), &ip).await {
            return resp;
        }
        rec.status = "approved".into();
        rec.user_sub = Some(sess.user_sub.clone());
        rec.session_id = Some(sess.session_id.clone());
        state.db.log_audit("DEVICE_GRANT_APPROVED", &sess.user.username, &rec.client_id, &rec.scope);
    } else {
        rec.status = "denied".into();
        state.db.log_audit("DEVICE_GRANT_DENIED", &sess.user.username, &rec.client_id, "user denied");
    }
    let remaining = CODE_TTL_SECS.saturating_sub(now().saturating_sub(rec.created)).max(30);
    if state.store.kv_put("dev", &dhash, &rec, remaining).await.is_err() {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable", "세션 저장소를 사용할 수 없습니다.");
    }
    // The short code is single-use: it cannot be entered again.
    let _ = state.store.kv_del("devuc", &normalize_user_code(&rec.user_code)).await;
    (StatusCode::OK, Json(json!({ "status": if req.approve { "approved" } else { "denied" } }))).into_response()
}

/// Token endpoint branch for `grant_type=urn:ietf:params:oauth:grant-type:device_code`.
pub(crate) async fn handle_device_code_grant(state: &AppState, req: TokenRequest, client_ip: &str) -> Response {
    let cfg = state.db.current_config();
    let (Some(device_code), Some(client_id)) = (
        req.device_code.as_deref().map(str::trim).filter(|s| !s.is_empty()),
        req.client_id.as_deref().map(str::trim).filter(|s| !s.is_empty()),
    ) else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "device_code and client_id are required");
    };
    let app = match authenticate_app(state, &cfg, client_id, req.client_secret.as_deref()).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let dhash = hash_code(device_code);
    let Some(mut rec) = state.store.kv_get::<DeviceRec>("dev", &dhash).await.ok().flatten() else {
        return oauth_error(StatusCode::BAD_REQUEST, "expired_token", "device_code가 만료되었거나 유효하지 않습니다.");
    };
    // The code is bound to the client that asked for it.
    if !rec.client_id.eq_ignore_ascii_case(&app.client_id) {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", "device_code가 이 client에 발급된 것이 아닙니다.");
    }
    let t = now();
    if t.saturating_sub(rec.created) > CODE_TTL_SECS {
        let _ = state.store.kv_del("dev", &dhash).await;
        return oauth_error(StatusCode::BAD_REQUEST, "expired_token", "device_code가 만료되었습니다.");
    }
    // Polling too fast: RFC 8628 §3.5 — answer slow_down and make the interval 5 s longer.
    if rec.last_poll != 0 && t < rec.last_poll + rec.interval {
        rec.interval += min_interval();
        rec.last_poll = t;
        let _ = state.store.kv_put("dev", &dhash, &rec, CODE_TTL_SECS.saturating_sub(t.saturating_sub(rec.created)).max(30)).await;
        return oauth_error(StatusCode::BAD_REQUEST, "slow_down", &format!("요청이 너무 빠릅니다. 간격을 {}초로 늘리세요.", rec.interval));
    }
    match rec.status.as_str() {
        "pending" => {
            rec.last_poll = t;
            let _ = state.store.kv_put("dev", &dhash, &rec, CODE_TTL_SECS.saturating_sub(t.saturating_sub(rec.created)).max(30)).await;
            oauth_error(StatusCode::BAD_REQUEST, "authorization_pending", "사용자가 아직 승인하지 않았습니다.")
        }
        "denied" => {
            let _ = state.store.kv_del("dev", &dhash).await;
            oauth_error(StatusCode::BAD_REQUEST, "access_denied", "사용자가 요청을 거부했습니다.")
        }
        "approved" => {
            // Single use: whoever takes the record first gets the tokens.
            let Some(rec) = state.store.kv_take::<DeviceRec>("dev", &dhash).await.ok().flatten() else {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", "이미 사용된 device_code입니다.");
            };
            let Some(sub) = rec.user_sub.clone() else {
                return oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", "승인 정보가 없습니다.");
            };
            let user = match resolve_user(state, &sub).await {
                Ok(u) => u,
                Err(e) => return oauth_error(StatusCode::UNAUTHORIZED, "invalid_grant", &e.to_string()),
            };
            if let Err(resp) = access_policy::enforce(state, &user, Some(&rec.client_id), client_ip) {
                return resp;
            }
            let refresh = format!("krt_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
            if let Err(e) = state
                .store
                .put_refresh(
                    &refresh,
                    RefreshTokenRecord { user_sub: user.sub.clone(), client_id: rec.client_id.clone(), created_at_epoch: now(), session_id: rec.session_id.clone() },
                    cfg.integration_spec.refresh_token_ttl_secs,
                )
                .await
            {
                return store_unavailable(e);
            }
            state.db.log_audit("DEVICE_TOKEN_ISSUED", &user.username, &rec.client_id, "tokens issued to device");
            match issue_token_response(state, &user, &rec.client_id, Some(refresh), None, rec.session_id.as_deref()).await {
                Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
                Err(e) => oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", &e.to_string()),
            }
        }
        _ => oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", "알 수 없는 상태입니다."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_codes_are_unambiguous_and_normalised() {
        for _ in 0..200 {
            let c = new_user_code();
            assert_eq!(c.len(), 9);
            assert_eq!(c.as_bytes()[4], b'-');
            assert!(c.bytes().filter(|b| *b != b'-').all(|b| USER_CODE_ALPHABET.contains(&b)), "{}", c);
        }
        assert_eq!(normalize_user_code(" bcdf-ghjk "), "BCDFGHJK");
    }

    #[test]
    fn codes_are_stored_hashed() {
        assert_ne!(hash_code("kdc_secret"), "kdc_secret");
        assert_eq!(hash_code("a"), hash_code("a"));
        assert_eq!(hash_code("a").len(), 64);
    }
}
