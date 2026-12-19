//! Pushed Authorization Requests (RFC 9126): `POST /oauth2/v1/par`.
//!
//! The client sends the authorization parameters over a back channel (authenticated, TLS) and gets a short-lived,
//! single-use `request_uri`; the browser then only carries `client_id` + `request_uri` to `/oauth2/v1/authorize`.
//! That keeps `redirect_uri`, PKCE challenge, `state` and `nonce` out of URLs, history and logs, and — with
//! `require_par` — makes sure only requests the client itself signed off on (with its secret) are honoured.

use super::*;

const PAR_TTL_SECS: u64 = 60;
const URI_PREFIX: &str = "urn:ietf:params:oauth:request_uri:";

#[derive(Serialize, Deserialize)]
struct ParRecord {
    client_id: String,
    redirect_uri: Option<String>,
    state: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    nonce: Option<String>,
}

pub(crate) struct Pushed {
    pub redirect_uri: Option<String>,
    pub state: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub nonce: Option<String>,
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

/// `POST /oauth2/v1/par`
pub(crate) async fn par_handler(State(state): State<Arc<AppState>>, headers: HeaderMap, body: String) -> Response {
    let mut form = parse_form(&body);
    if let Some((id, secret)) = basic_client_credentials(&headers) {
        form.insert("client_id".into(), id);
        form.insert("client_secret".into(), secret);
    }
    if form.contains_key("request_uri") {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "request_uri must not be sent to the PAR endpoint");
    }
    let cfg = state.db.current_config();
    let Some(client_id) = form.get("client_id").map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "client_id is required");
    };
    // Client authentication is mandatory when the app has `require_client_secret` or `require_par` (confidential
    // clients); public apps without either may push unauthenticated, as RFC 9126 §2.1 allows.
    let app = match cfg.registered_apps.iter().find(|a| a.enabled && a.client_id.eq_ignore_ascii_case(&client_id)) {
        Some(a) => a.clone(),
        None => return invalid_client(),
    };
    if app.require_client_secret || app.require_par {
        if let Err(retry) = state.login_guard.check_account(&cfg.login_protection, "client", &app.client_id).await {
            return locked_response(retry);
        }
        let secret = form.get("client_secret").map(String::as_str).unwrap_or("");
        if app.client_secret.is_empty() || !mesh_common::secrets_equal(secret, &app.client_secret) {
            if let Some(secs) = state.login_guard.account_failed(&cfg.login_protection, "client", &app.client_id).await {
                state.db.log_audit("ACCOUNT_LOCKED", &app.client_id, "SYSTEM", &format!("scope=client lockout_secs={}", secs));
            }
            state.db.log_audit("CLIENT_AUTH_FAIL", &app.client_id, "SYSTEM", "PAR authentication failed");
            return invalid_client();
        }
        state.login_guard.account_succeeded("client", &app.client_id).await;
    }
    // Same validation as the authorization endpoint: registered redirect_uri (exact), PKCE rules.
    if let Err((st, code, desc)) = validate_registered_app(
        &cfg,
        &app.client_id,
        None,
        form.get("redirect_uri").map(String::as_str),
        form.get("code_challenge").map(String::as_str),
        form.get("code_challenge_method").map(String::as_str),
    ) {
        return oauth_error(st, code, &desc);
    }
    let rec = ParRecord {
        client_id: app.client_id.clone(),
        redirect_uri: form.get("redirect_uri").cloned(),
        state: form.get("state").cloned(),
        code_challenge: form.get("code_challenge").cloned(),
        code_challenge_method: form.get("code_challenge_method").cloned(),
        nonce: form.get("nonce").cloned(),
    };
    let id = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    if state.store.kv_put("par", &id, &rec, PAR_TTL_SECS).await.is_err() {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable", "세션 저장소를 사용할 수 없습니다.");
    }
    state.db.log_audit("PAR_STORED", &app.client_id, "SYSTEM", "pushed authorization request accepted");
    let mut resp = (StatusCode::CREATED, Json(json!({ "request_uri": format!("{}{}", URI_PREFIX, id), "expires_in": PAR_TTL_SECS }))).into_response();
    resp.headers_mut().insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
    resp
}

/// Called by the authorization endpoint. `Ok(Some(..))` = use these parameters; `Ok(None)` = ordinary request;
/// `Err` = refuse (bad/used/expired request_uri, wrong client, or PAR required but missing).
pub(crate) async fn resolve(state: &AppState, cfg: &SsoServerConfig, client_id: &str, request_uri: Option<&str>) -> Result<Option<Pushed>, Response> {
    let app = cfg.registered_apps.iter().find(|a| a.client_id.eq_ignore_ascii_case(client_id.trim()));
    let Some(uri) = request_uri.map(str::trim).filter(|u| !u.is_empty()) else {
        if app.map(|a| a.require_par).unwrap_or(false) {
            return Err(oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "이 앱은 Pushed Authorization Request(request_uri)가 필수입니다."));
        }
        return Ok(None);
    };
    let bad = || oauth_error(StatusCode::BAD_REQUEST, "invalid_request_uri", "request_uri가 유효하지 않거나 만료되었거나 이미 사용되었습니다.");
    let Some(id) = uri.strip_prefix(URI_PREFIX) else { return Err(bad()) };
    // Single use: the record is consumed here (a login redirect carries the resolved values onward).
    let rec: ParRecord = match state.store.kv_take("par", id).await {
        Ok(Some(r)) => r,
        _ => return Err(bad()),
    };
    if !rec.client_id.eq_ignore_ascii_case(client_id.trim()) {
        return Err(bad());
    }
    Ok(Some(Pushed {
        redirect_uri: rec.redirect_uri,
        state: rec.state,
        code_challenge: rec.code_challenge,
        code_challenge_method: rec.code_challenge_method,
        nonce: rec.nonce,
    }))
}
