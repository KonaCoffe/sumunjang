//! Federated login through external OpenID Connect providers (authorization-code flow + PKCE).
//!
//! `GET /oauth2/v1/idp/:id/start` → provider → `GET /oauth2/v1/idp/:id/callback` → master SSO session cookie
//! → redirect to a same-site `return_to`. Each login is bound to the browser that started it (state cookie),
//! the ID token is verified against the provider's JWKS (signature, `iss`, `aud`, `exp`, `nonce`), and access is
//! limited to `allowed_email_domains` (or `allow_any_account`). Federated users live in their own namespace
//! (`sub = idp:<id>:<provider sub>`); they are never merged with internal DB users by e-mail.

use super::*;
use jsonwebtoken::jwk::JwkSet;
use mesh_common::ExternalOidcProvider;
use sha2::{Digest, Sha256};

const STATE_TTL_SECS: u64 = 600;
const HTTP_TIMEOUT_SECS: u64 = 8;
const MAX_BODY_BYTES: usize = 512 * 1024;
const STATE_COOKIE: &str = "sumunjang_idp_state";

#[derive(Serialize, Deserialize)]
struct IdpState {
    provider_id: String,
    nonce: String,
    verifier: String,
    return_to: String,
}

#[derive(Clone, Serialize, Deserialize)]
struct Endpoints {
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
}

fn b64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn random_token() -> String {
    mesh_common::generate_random_secret()
}

/// Provider URLs must be https (plain http only for loopback, used for local testing).
pub(crate) fn check_idp_url(url: &str) -> anyhow::Result<()> {
    let parsed = reqwest::Url::parse(url.trim()).map_err(|_| anyhow::anyhow!("잘못된 URL: {}", url.trim()))?;
    anyhow::ensure!(
        parsed.username().is_empty() && parsed.password().is_none(),
        "URL에 사용자 정보(user:pass@)를 넣을 수 없습니다"
    );
    match parsed.scheme() {
        "https" => Ok(()),
        "http" => {
            let loopback = match parsed.host() {
                Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
                Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
                Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
                None => false,
            };
            anyhow::ensure!(loopback, "외부 IdP URL은 https:// 여야 합니다(루프백만 http 허용): {}", url.trim());
            Ok(())
        }
        other => anyhow::bail!("지원하지 않는 URL 스킴: {}", other),
    }
}

fn find_provider(cfg: &SsoServerConfig, id: &str) -> Option<ExternalOidcProvider> {
    cfg.external_idps.iter().find(|p| p.enabled && p.id.eq_ignore_ascii_case(id)).cloned()
}

async fn fetch_json(state: &AppState, url: &str) -> anyhow::Result<Value> {
    check_idp_url(url)?;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(HTTP_TIMEOUT_SECS))
        .build()?;
    let _ = state; // (kept for symmetry with other helpers)
    let resp = client.get(url).send().await?;
    anyhow::ensure!(resp.status().is_success(), "HTTP {} from {}", resp.status().as_u16(), url);
    let bytes = resp.bytes().await?;
    anyhow::ensure!(bytes.len() <= MAX_BODY_BYTES, "response too large");
    Ok(serde_json::from_slice(&bytes)?)
}

async fn endpoints(state: &AppState, p: &ExternalOidcProvider) -> anyhow::Result<Endpoints> {
    if !p.authorization_endpoint.trim().is_empty() && !p.token_endpoint.trim().is_empty() && !p.jwks_uri.trim().is_empty() {
        check_idp_url(&p.authorization_endpoint)?;
        check_idp_url(&p.token_endpoint)?;
        check_idp_url(&p.jwks_uri)?;
        return Ok(Endpoints {
            authorization_endpoint: p.authorization_endpoint.trim().to_string(),
            token_endpoint: p.token_endpoint.trim().to_string(),
            jwks_uri: p.jwks_uri.trim().to_string(),
        });
    }
    if let Ok(Some(cached)) = state.store.kv_get::<Endpoints>("idpdisc", &p.id).await {
        return Ok(cached);
    }
    let url = if p.discovery_url.trim().is_empty() {
        format!("{}/.well-known/openid-configuration", p.issuer.trim_end_matches('/'))
    } else {
        p.discovery_url.trim().to_string()
    };
    let doc = fetch_json(state, &url).await?;
    let get = |k: &str, fallback: &str| -> String {
        if !fallback.trim().is_empty() {
            return fallback.trim().to_string();
        }
        doc.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string()
    };
    let issuer_in_doc = doc.get("issuer").and_then(|v| v.as_str()).unwrap_or("");
    anyhow::ensure!(
        issuer_in_doc.trim_end_matches('/') == p.issuer.trim_end_matches('/'),
        "discovery issuer '{}' does not match configured issuer '{}'",
        issuer_in_doc,
        p.issuer
    );
    let ep = Endpoints {
        authorization_endpoint: get("authorization_endpoint", &p.authorization_endpoint),
        token_endpoint: get("token_endpoint", &p.token_endpoint),
        jwks_uri: get("jwks_uri", &p.jwks_uri),
    };
    anyhow::ensure!(
        !ep.authorization_endpoint.is_empty() && !ep.token_endpoint.is_empty() && !ep.jwks_uri.is_empty(),
        "discovery document is missing endpoints"
    );
    check_idp_url(&ep.authorization_endpoint)?;
    check_idp_url(&ep.token_endpoint)?;
    check_idp_url(&ep.jwks_uri)?;
    let _ = state.store.kv_put("idpdisc", &p.id, &ep, 3600).await;
    Ok(ep)
}

async fn jwks(state: &AppState, p: &ExternalOidcProvider, ep: &Endpoints, force: bool) -> anyhow::Result<JwkSet> {
    if !force {
        if let Ok(Some(raw)) = state.store.kv_get::<String>("idpjwks", &p.id).await {
            if let Ok(set) = serde_json::from_str::<JwkSet>(&raw) {
                return Ok(set);
            }
        }
    }
    let doc = fetch_json(state, &ep.jwks_uri).await?;
    let set: JwkSet = serde_json::from_value(doc.clone())?;
    let _ = state.store.kv_put("idpjwks", &p.id, &doc.to_string(), 600).await;
    Ok(set)
}

/// Verifies an ID token from the provider; returns its claims.
async fn verify_id_token(
    state: &AppState,
    p: &ExternalOidcProvider,
    ep: &Endpoints,
    id_token: &str,
    expected_nonce: &str,
) -> anyhow::Result<Value> {
    let header = jsonwebtoken::decode_header(id_token)?;
    // Asymmetric algorithms only: HS* would let anyone holding the (public) client_id forge tokens.
    let alg = header.alg;
    anyhow::ensure!(
        matches!(
            alg,
            Algorithm::RS256 | Algorithm::RS384 | Algorithm::RS512 | Algorithm::ES256 | Algorithm::ES384 | Algorithm::PS256
        ),
        "unsupported ID token algorithm {:?}",
        alg
    );

    let mut key = None;
    for force in [false, true] {
        let set = jwks(state, p, ep, force).await?;
        key = set
            .keys
            .iter()
            .find(|k| match (&header.kid, &k.common.key_id) {
                (Some(want), Some(have)) => want == have,
                (None, _) => set.keys.len() == 1,
                (Some(_), None) => false,
            })
            .cloned();
        if key.is_some() {
            break;
        }
    }
    let jwk = key.ok_or_else(|| anyhow::anyhow!("no matching signing key (kid={:?})", header.kid))?;
    let decoding_key = DecodingKey::from_jwk(&jwk)?;

    let mut validation = Validation::new(alg);
    validation.set_issuer(&[p.issuer.trim_end_matches('/'), p.issuer.as_str()]);
    validation.set_audience(&[p.client_id.as_str()]);
    validation.leeway = 60;
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    let claims = decode::<Value>(id_token, &decoding_key, &validation)?.claims;

    let nonce = claims.get("nonce").and_then(|v| v.as_str()).unwrap_or("");
    anyhow::ensure!(
        !expected_nonce.is_empty() && mesh_common::secrets_equal(nonce, expected_nonce),
        "nonce mismatch"
    );
    Ok(claims)
}

fn claim_str(claims: &Value, name: &str) -> String {
    claims.get(name).and_then(|v| v.as_str()).unwrap_or("").trim().to_string()
}

fn claim_true(claims: &Value, name: &str) -> bool {
    match claims.get(name) {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s.eq_ignore_ascii_case("true"),
        _ => false,
    }
}

/// Applies the provider's access rules and builds the federated user profile.
pub(crate) fn map_claims(p: &ExternalOidcProvider, claims: &Value) -> anyhow::Result<UserInfo> {
    let idp_sub = claim_str(claims, "sub");
    anyhow::ensure!(!idp_sub.is_empty(), "ID token has no sub");
    let email = claim_str(claims, "email").to_ascii_lowercase();

    if p.require_verified_email {
        anyhow::ensure!(claim_true(claims, "email_verified"), "e-mail address is not verified");
    }
    if !p.allowed_email_domains.is_empty() {
        let domain = email.rsplit_once('@').map(|(_, d)| d).unwrap_or("");
        anyhow::ensure!(
            !domain.is_empty() && p.allowed_email_domains.iter().any(|d| d.trim().trim_start_matches('@').eq_ignore_ascii_case(domain)),
            "e-mail domain '{}' is not allowed",
            domain
        );
    } else {
        anyhow::ensure!(p.allow_any_account, "no allowed_email_domains configured (and allow_any_account is off)");
    }

    let username = {
        let c = claim_str(claims, &p.username_claim).to_ascii_lowercase();
        if c.is_empty() { idp_sub.to_ascii_lowercase() } else { c }
    };
    let name = {
        let n = claim_str(claims, "name");
        if n.is_empty() { username.clone() } else { n }
    };
    let mut attributes = BTreeMap::new();
    attributes.insert("auth_source".to_string(), json!(format!("idp:{}", p.id)));
    attributes.insert("idp".to_string(), json!(p.id));
    attributes.insert("idp_sub".to_string(), json!(idp_sub));
    Ok(UserInfo {
        sub: format!("idp:{}:{}", p.id, idp_sub),
        username,
        name,
        email,
        department: String::new(),
        roles: p.default_roles.clone(),
        attributes,
    })
}

fn login_error_redirect(code: &str) -> Response {
    Redirect::to(&format!("/sso/login?idp_error={}", simple_percent_encode(code))).into_response()
}

fn state_cookie(cfg: &SsoServerConfig, value: &str, max_age: u64) -> String {
    let secure = if cfg.integration_spec.session_cookie_secure { "; Secure" } else { "" };
    format!("{}={}; Path=/oauth2/v1/idp; HttpOnly; SameSite=Lax{}; Max-Age={}", STATE_COOKIE, value, secure, max_age)
}

// ---- handlers --------------------------------------------------------------------------------

/// `GET /oauth2/v1/idps` — enabled providers for the login page buttons.
pub(crate) async fn list_idps_handler(State(state): State<Arc<AppState>>) -> Json<Vec<Value>> {
    let cfg = state.db.current_config();
    Json(
        cfg.external_idps
            .iter()
            .filter(|p| p.enabled)
            .map(|p| json!({ "id": p.id, "display_name": if p.display_name.is_empty() { p.id.clone() } else { p.display_name.clone() } }))
            .collect(),
    )
}

#[derive(Deserialize)]
pub(crate) struct IdpStartQuery {
    return_to: Option<String>,
}

pub(crate) async fn idp_start_handler(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(q): Query<IdpStartQuery>,
) -> Response {
    let cfg = state.db.current_config();
    let Some(p) = find_provider(&cfg, &id) else {
        return oauth_error(StatusCode::NOT_FOUND, "unknown_idp", "알 수 없거나 비활성화된 로그인 제공자입니다.");
    };
    let return_to = q.return_to.filter(|r| is_safe_return_to(r)).unwrap_or_else(|| "/sso/portal".to_string());

    let ep = match endpoints(&state, &p).await {
        Ok(e) => e,
        Err(e) => {
            warn!("IdP '{}' discovery failed: {}", p.id, e);
            return login_error_redirect("idp_unavailable");
        }
    };

    let (st, nonce) = (random_token(), random_token());
    let verifier = b64url(&Sha256::digest(random_token().as_bytes()));
    let challenge = b64url(&Sha256::digest(verifier.as_bytes()));
    let rec = IdpState { provider_id: p.id.clone(), nonce: nonce.clone(), verifier, return_to };
    if let Err(e) = state.store.kv_put("idpstate", &st, &rec, STATE_TTL_SECS).await {
        return store_unavailable(e);
    }

    let redirect_uri = format!("{}/oauth2/v1/idp/{}/callback", state.issuer.trim_end_matches('/'), p.id);
    let enc = simple_percent_encode;
    let sep = if ep.authorization_endpoint.contains('?') { '&' } else { '?' };
    let url = format!(
        "{}{}response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
        ep.authorization_endpoint,
        sep,
        enc(&p.client_id),
        enc(&redirect_uri),
        enc(&p.scopes.join(" ")),
        enc(&st),
        enc(&nonce),
        enc(&challenge),
    );
    let mut resp = Redirect::to(&url).into_response();
    if let Ok(hv) = header::HeaderValue::from_str(&state_cookie(&cfg, &st, STATE_TTL_SECS)) {
        resp.headers_mut().append(header::SET_COOKIE, hv);
    }
    resp
}

#[derive(Deserialize)]
pub(crate) struct IdpCallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

pub(crate) async fn idp_callback_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<IdpCallbackQuery>,
) -> Response {
    let cfg = state.db.current_config();
    let Some(p) = find_provider(&cfg, &id) else {
        return login_error_redirect("unknown_idp");
    };
    let clear = |mut resp: Response| {
        if let Ok(hv) = header::HeaderValue::from_str(&state_cookie(&cfg, "", 0)) {
            resp.headers_mut().append(header::SET_COOKIE, hv);
        }
        resp
    };

    if q.error.is_some() {
        return clear(login_error_redirect("idp_denied"));
    }
    let (Some(code), Some(st)) = (q.code.as_deref().filter(|s| !s.is_empty()), q.state.as_deref().filter(|s| !s.is_empty())) else {
        return clear(login_error_redirect("invalid_request"));
    };

    // Login-CSRF defence: the browser finishing the login must be the one that started it.
    let cookie_state = extract_cookie_value(&headers, STATE_COOKIE).unwrap_or_default();
    if cookie_state.is_empty() || !mesh_common::secrets_equal(&cookie_state, st) {
        return clear(login_error_redirect("invalid_state"));
    }
    let rec = match state.store.kv_take::<IdpState>("idpstate", st).await {
        Ok(Some(r)) if r.provider_id.eq_ignore_ascii_case(&p.id) => r,
        Ok(_) => return clear(login_error_redirect("invalid_state")),
        Err(e) => return clear(store_unavailable(e)),
    };

    let outcome: anyhow::Result<UserInfo> = async {
        let ep = endpoints(&state, &p).await?;
        let redirect_uri = format!("{}/oauth2/v1/idp/{}/callback", state.issuer.trim_end_matches('/'), p.id);
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(HTTP_TIMEOUT_SECS))
            .build()?;
        let mut form = vec![
            ("grant_type", "authorization_code".to_string()),
            ("code", code.to_string()),
            ("redirect_uri", redirect_uri),
            ("client_id", p.client_id.clone()),
            ("code_verifier", rec.verifier.clone()),
        ];
        if !p.client_secret.is_empty() {
            form.push(("client_secret", p.client_secret.clone()));
        }
        let resp = client.post(&ep.token_endpoint).form(&form).send().await?;
        anyhow::ensure!(resp.status().is_success(), "token endpoint answered HTTP {}", resp.status().as_u16());
        let bytes = resp.bytes().await?;
        anyhow::ensure!(bytes.len() <= MAX_BODY_BYTES, "token response too large");
        let body: Value = serde_json::from_slice(&bytes)?;
        let id_token = body.get("id_token").and_then(|v| v.as_str()).ok_or_else(|| anyhow::anyhow!("no id_token in response"))?;
        let claims = verify_id_token(&state, &p, &ep, id_token, &rec.nonce).await?;
        map_claims(&p, &claims)
    }
    .await;

    let user = match outcome {
        Ok(u) => u,
        Err(e) => {
            warn!("IdP '{}' login rejected: {}", p.id, e);
            state.db.log_audit("IDP_LOGIN_FAIL", &p.id, "SYSTEM", &e.to_string());
            return clear(login_error_redirect("login_failed"));
        }
    };

    // A federated login name must never equal an internal user's: relying apps that key on the username would
    // otherwise merge the two identities.
    if state.db.current_snapshot().by_username.contains_key(&user.username.to_ascii_lowercase()) {
        warn!("IdP '{}' login rejected: username '{}' collides with an internal user", p.id, user.username);
        state.db.log_audit("IDP_LOGIN_FAIL", &p.id, "SYSTEM", "username collides with an internal user");
        return clear(login_error_redirect("login_failed"));
    }

    let ttl = cfg.integration_spec.refresh_token_ttl_secs.max(cfg.integration_spec.master_session_ttl_secs);
    if let Err(e) = state.store.put_external_user(&user, ttl).await {
        return clear(store_unavailable(e));
    }
    let ip = extract_client_ip(&headers, addr, &cfg.login_protection);
    let ua = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or("unknown").to_string();
    if let Err(resp) = access_policy::enforce(&state, &user, None, &ip) {
        return clear(resp);
    }
    let (session_id, session_ttl) = match create_master_session(&state, &user, &format!("idp:{}", p.id), ip, ua, None).await {
        Ok(v) => v,
        Err(resp) => return clear(resp),
    };
    state.db.log_audit("SESSION_LOGIN", &user.username, &user.sub, &format!("Created master session via idp:{}", p.id));

    let mut resp = Redirect::to(&rec.return_to).into_response();
    if let Ok(hv) = header::HeaderValue::from_str(&session_cookie_value(&cfg, &session_id, session_ttl)) {
        resp.headers_mut().append(header::SET_COOKIE, hv);
    }
    clear(resp)
}

#[derive(Deserialize)]
pub(crate) struct IdpTestRequest {
    id: String,
}

/// `POST /api/admin/test/idp` — fetches discovery + JWKS for a provider and reports each step.
pub(crate) async fn test_idp_handler(State(state): State<Arc<AppState>>, Json(req): Json<IdpTestRequest>) -> Response {
    let cfg = state.db.current_config();
    let mut steps: Vec<Value> = Vec::new();
    let Some(p) = cfg.external_idps.iter().find(|p| p.id.eq_ignore_ascii_case(&req.id)).cloned() else {
        return oauth_error(StatusCode::NOT_FOUND, "unknown_idp", "해당 id의 외부 IdP 설정이 없습니다.");
    };
    match endpoints(&state, &p).await {
        Ok(ep) => {
            steps.push(json!({ "step": "discovery", "ok": true, "detail": format!("authorize={} token={}", ep.authorization_endpoint, ep.token_endpoint) }));
            match jwks(&state, &p, &ep, true).await {
                Ok(set) => steps.push(json!({ "step": "jwks", "ok": true, "detail": format!("{} key(s)", set.keys.len()) })),
                Err(e) => steps.push(json!({ "step": "jwks", "ok": false, "detail": e.to_string() })),
            }
        }
        Err(e) => steps.push(json!({ "step": "discovery", "ok": false, "detail": e.to_string() })),
    }
    if p.allowed_email_domains.is_empty() && !p.allow_any_account {
        steps.push(json!({ "step": "access_policy", "ok": false, "detail": "allowed_email_domains is empty: nobody can sign in" }));
    }
    let ok = steps.iter().all(|s| s["ok"] == true);
    (StatusCode::OK, Json(json!({ "ok": ok, "steps": steps }))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provider() -> ExternalOidcProvider {
        ExternalOidcProvider {
            id: "corp".into(),
            display_name: "Corp".into(),
            enabled: true,
            issuer: "https://idp.corp".into(),
            discovery_url: String::new(),
            authorization_endpoint: String::new(),
            token_endpoint: String::new(),
            jwks_uri: String::new(),
            client_id: "cid".into(),
            client_secret: "sec".into(),
            scopes: vec!["openid".into()],
            username_claim: "email".into(),
            allowed_email_domains: vec!["corp.com".into()],
            allow_any_account: false,
            require_verified_email: true,
            default_roles: vec!["USER".into()],
        }
    }

    #[test]
    fn maps_allowed_user() {
        let u = map_claims(&provider(), &json!({"sub":"123","email":"Jane@Corp.com","email_verified":true,"name":"Jane"})).unwrap();
        assert_eq!(u.sub, "idp:corp:123");
        assert_eq!(u.username, "jane@corp.com");
        assert_eq!(u.name, "Jane");
        assert_eq!(u.roles, vec!["USER".to_string()]);
    }

    #[test]
    fn rejects_wrong_domain_unverified_and_missing_policy() {
        let p = provider();
        assert!(map_claims(&p, &json!({"sub":"1","email":"x@evil.com","email_verified":true})).is_err());
        assert!(map_claims(&p, &json!({"sub":"1","email":"x@corp.com.evil.com","email_verified":true})).is_err());
        assert!(map_claims(&p, &json!({"sub":"1","email":"x@corp.com","email_verified":false})).is_err());
        assert!(map_claims(&p, &json!({"sub":"1","email":"x@corp.com"})).is_err());
        assert!(map_claims(&p, &json!({"email":"x@corp.com","email_verified":true})).is_err());
        let mut open = provider();
        open.allowed_email_domains.clear();
        assert!(map_claims(&open, &json!({"sub":"1","email":"x@any.com","email_verified":true})).is_err());
        open.allow_any_account = true;
        assert!(map_claims(&open, &json!({"sub":"1","email":"x@any.com","email_verified":true})).is_ok());
    }

    #[test]
    fn idp_urls_must_be_https_or_loopback() {
        assert!(check_idp_url("https://accounts.google.com/o/oauth2/v2/auth").is_ok());
        assert!(check_idp_url("http://127.0.0.1:9000/token").is_ok());
        assert!(check_idp_url("http://localhost/x").is_ok());
        assert!(check_idp_url("http://evil.example/x").is_err());
        assert!(check_idp_url("http://127.0.0.1.evil.example/x").is_err());
        assert!(check_idp_url("file:///etc/passwd").is_err());
        assert!(check_idp_url("http://localhost:80@evil.example/").is_err());
        assert!(check_idp_url("https://user:pw@idp.corp/").is_err());
        assert!(check_idp_url("http://[::1]:9000/").is_ok());
    }
}
