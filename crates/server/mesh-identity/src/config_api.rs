//! Dynamic configuration, SQL, user sync, crypto, external IdP simulator, health/OIDC discovery/JWKS handlers.

use super::*;

// ============================================================================
// Dynamic Configuration & External IdP Relay Handlers
// ============================================================================

/// Placeholder returned in place of secret values by `GET /api/admin/config`.
/// A `PUT` that echoes it back keeps the stored secret unchanged.
const SECRET_MASK: &str = "********";

fn is_secret_key(key: &str) -> bool {
    matches!(
        key,
        "client_secret" | "hmac_secret" | "token_secret" | "totp_secret" | "bind_password" | "siem_auth_header" | "webhook_secret" | "secret" | "bearer_token" | "api_key" | "password_hash" | "password"
    )
}

/// `connection_string` is secret only when it embeds credentials (URL userinfo or `password=`/`pwd=`).
/// Connection string safe to show in overview/diagnostics.
pub(crate) fn redact_connection_string(v: &str) -> String {
    if connection_string_has_credentials(v) {
        SECRET_MASK.to_string()
    } else {
        v.to_string()
    }
}

fn connection_string_has_credentials(v: &str) -> bool {
    let l = v.to_ascii_lowercase();
    l.contains('@') || l.contains("password=") || l.contains("pwd=")
}

fn mask_secrets(v: &mut serde_json::Value) {
    match v {
        serde_json::Value::Object(map) => {
            for (k, val) in map.iter_mut() {
                match val {
                    serde_json::Value::String(s) if !s.is_empty() => {
                        if is_secret_key(k)
                            || ((k == "connection_string" || k == "url") && connection_string_has_credentials(s))
                        {
                            *s = SECRET_MASK.to_string();
                        }
                    }
                    serde_json::Value::Object(headers) if k == "custom_headers" || k == "headers" => {
                        for hv in headers.values_mut() {
                            if hv.as_str().map(|s| !s.is_empty()).unwrap_or(false) {
                                *hv = serde_json::Value::String(SECRET_MASK.to_string());
                            }
                        }
                    }
                    _ => mask_secrets(val),
                }
            }
        }
        serde_json::Value::Array(items) => items.iter_mut().for_each(mask_secrets),
        _ => {}
    }
}

/// Replaces `SECRET_MASK` placeholders in `new` with the stored values from `old`.
/// Returns `false` if a placeholder has no stored counterpart to restore.
fn restore_masked(new: &mut serde_json::Value, old: Option<&serde_json::Value>) -> bool {
    match new {
        serde_json::Value::String(s) if s == SECRET_MASK => match old.and_then(|o| o.as_str()) {
            Some(prev) => {
                *s = prev.to_string();
                true
            }
            None => false,
        },
        serde_json::Value::Object(map) => map.iter_mut().all(|(k, val)| {
            restore_masked(val, old.and_then(|o| o.get(k)))
        }),
        serde_json::Value::Array(items) => {
            let old_items = old.and_then(|o| o.as_array());
            items.iter_mut().enumerate().all(|(i, item)| {
                // Entries that carry an identity key (apps, admin accounts, SCIM tokens, IdPs, SPs) are matched by it
                // and ONLY by it: falling back to the position would re-bind a removed entry's secret to a
                // different one. Entries without any identity key are matched by position.
                const ID_KEYS: [&str; 5] = ["client_id", "admin_id", "name", "id", "entity_id"];
                let identity = ID_KEYS.iter().find_map(|k| item.get(*k).and_then(|v| v.as_str()).map(|v| (*k, v)));
                let counterpart = old_items.and_then(|list| match identity {
                    Some((k, v)) => list.iter().find(|o| o.get(k).and_then(|x| x.as_str()) == Some(v)),
                    None => list.get(i),
                });
                restore_masked(item, counterpart)
            })
        }
        _ => true,
    }
}

pub(crate) async fn get_config_handler(State(state): State<Arc<AppState>>) -> Response {
    let mut value = match serde_json::to_value(state.db.current_config()) {
        Ok(v) => v,
        Err(e) => {
            return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "config_error", &e.to_string())
        }
    };
    mask_secrets(&mut value);
    // TOTP secrets / recovery hashes never leave the server.
    if let Some(admin_auth) = value.get_mut("admin_auth").and_then(|v| v.as_object_mut()) {
        admin_auth.remove("mfa_enrollments");
    }
    Json(value).into_response()
}

pub(crate) async fn update_config_handler(
    State(state): State<Arc<AppState>>,
    Json(mut incoming): Json<serde_json::Value>,
) -> Response {
    let current = match serde_json::to_value(state.db.current_config()) {
        Ok(v) => v,
        Err(e) => {
            return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "config_error", &e.to_string())
        }
    };
    if !restore_masked(&mut incoming, Some(&current)) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_config",
            "마스킹된 시크릿 값(********)을 복원할 기존 값이 없습니다. 실제 값을 입력하세요.",
        );
    }
    let mut new_cfg: SsoServerConfig = match serde_json::from_value(incoming) {
        Ok(c) => c,
        Err(e) => return oauth_error(StatusCode::BAD_REQUEST, "invalid_config", &e.to_string()),
    };
    if let Err(msg) = crate::access_policy::validate_policies(&new_cfg.access_policies) {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_config", &msg);
    }
    if let Err(msg) = crate::mailer::validate(&new_cfg.password_reset) {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_config", &msg);
    }
    if let Err(msg) = crate::metrics::validate(&new_cfg.metrics) {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_config", &msg);
    }
    if let Err(msg) = crate::kerberos::validate(&new_cfg.kerberos) {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_config", &msg);
    }
    if let Err(msg) = crate::otel::validate(&new_cfg.tracing) {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_config", &msg);
    }
    if let Err(msg) = crate::risk::validate(&new_cfg.risk) {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_config", &msg);
    }
    if let Err(msg) = crate::saml_enc::validate_sps(&new_cfg.saml_sps) {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_config", &msg);
    }
    // The admin token secret is server-managed: a config save must never reset or weaken it.
    let live = state.db.current_config();
    new_cfg.admin_auth.token_secret = live.admin_auth.token_secret;
    new_cfg.admin_auth.mfa_enrollments = live.admin_auth.mfa_enrollments;
    // SCIM tokens are issued/revoked through their own API only; a config save must never add, drop or re-bind them.
    new_cfg.scim.tokens = live.scim.tokens;
    if mesh_common::is_weak_secret(&new_cfg.jwt_issuer.hmac_secret)
        && hmac_signing_algorithms(&new_cfg).next().is_some()
    {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "weak_hmac_secret",
            "HS256/384/512 서명을 사용하려면 hmac_secret이 32바이트 이상의 강한 값이어야 합니다.",
        );
    }
    match state.db.update_config(new_cfg) {
        Ok(()) => {
            info!("⚙️ Updated Dynamic DB, Remote Auth, Integration Spec & App Registry at runtime!");
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "status": "ok",
                    "message": "모든 설정(원격/내부 인증, 연동 규격, 등록 앱, DB 매핑)이 무중단 스냅샷과 함께 즉시 서버에 반영되었습니다."
                })),
            )
                .into_response()
        }
        Err(e) => oauth_error(StatusCode::BAD_REQUEST, "invalid_config", &e.to_string()),
    }
}

#[derive(Deserialize)]
pub(crate) struct ExecuteSqlRequest {
    sql: String,
    /// 쓰기 SQL을 실행할 때 미리보기(`POST /api/admin/sql/preview`)가 준 `digest`. 조회 SQL에는 필요 없다.
    #[serde(default)]
    confirm: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct PreviewSqlRequest {
    sql: String,
}

/// 미리보기와 실행이 같은 SQL인지 맞춰 보는 값: 앞뒤 공백을 뗀 SQL의 SHA-256(hex).
pub(crate) fn sql_digest(sql: &str) -> String {
    use sha2::{Digest, Sha256};
    mesh_common::bytes_to_hex(&Sha256::digest(sql.trim().as_bytes()))
}

/// `POST /api/admin/sql/preview {sql}` (SUPER_ADMIN) — 쓰기 SQL을 트랜잭션 안에서 돌려 문장별로 바뀌는 행 수를 센 뒤
/// 되돌린다. 실행할 때 돌려줄 `digest`를 준다(미리보기 → 확인).
pub(crate) async fn preview_sql_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<PreviewSqlRequest>,
) -> Response {
    match state.db.preview_custom_sql(&req.sql) {
        Ok(p) => {
            let mut v = serde_json::to_value(&p).unwrap_or_default();
            v["digest"] = serde_json::Value::String(sql_digest(&req.sql));
            (StatusCode::OK, Json(v)).into_response()
        }
        Err(e) => oauth_error(StatusCode::BAD_REQUEST, "sql_error", &e.to_string()),
    }
}

/// `POST /api/admin/sql {sql, confirm?}` (SUPER_ADMIN). 조회는 바로 돌리고, 쓰기는 미리보기의 `digest`가 있어야 한다.
pub(crate) async fn execute_sql_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<ExecuteSqlRequest>,
) -> Response {
    let admin = match verify_admin_bearer(&state, &headers) {
        Ok(c) => c.sub,
        Err(resp) => return resp,
    };
    let readonly = match state.db.preview_readonly(&req.sql) {
        Ok(r) => r,
        Err(e) => return oauth_error(StatusCode::BAD_REQUEST, "sql_error", &e.to_string()),
    };
    if !readonly && req.confirm.as_deref() != Some(sql_digest(&req.sql).as_str()) {
        return oauth_error(
            StatusCode::PRECONDITION_REQUIRED,
            "preview_required",
            "쓰기 SQL은 미리보기(POST /api/admin/sql/preview)의 digest를 confirm으로 보내야 실행합니다.",
        );
    }
    match state.db.execute_custom_sql(&req.sql) {
        Ok(res) => {
            if !readonly {
                let shown: String = req.sql.trim().chars().take(500).collect();
                state.db.log_audit("ADMIN_SQL", &admin, "SYSTEM", &shown);
            }
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "status": "ok",
                    "message": res.message,
                    "sync_result": res
                })),
            )
                .into_response()
        }
        Err(e) => oauth_error(StatusCode::BAD_REQUEST, "sql_error", &e.to_string()),
    }
}

pub(crate) async fn sync_users_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<UserSyncPushRequest>,
) -> Response {
    match state.db.sync_users_from_interface(req) {
        Ok(res) => (StatusCode::OK, Json(res)).into_response(),
        Err(e) => oauth_error(StatusCode::BAD_REQUEST, "sync_error", &e.to_string()),
    }
}

pub(crate) async fn sync_status_handler(State(state): State<Arc<AppState>>) -> Response {
    let snap = state.db.current_snapshot();
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "snapshot_version": snap.version,
            "loaded_at_iso": snap.loaded_at_iso,
            "total_active_users": snap.by_username.len(),
            "zero_downtime_rcu_enabled": true
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
pub(crate) struct CryptoHashRequest {
    input: String,
    salt: Option<String>,
    salt_position: Option<String>,
}

pub(crate) async fn crypto_hash_handler(Json(req): Json<CryptoHashRequest>) -> Response {
    use base64::engine::general_purpose::STANDARD;
    use mesh_common::bytes_to_hex;

    let salt = req.salt.as_deref().unwrap_or("");
    let pos = req.salt_position.as_deref().unwrap_or("none");
    let combined = if !salt.is_empty() {
        match pos.to_ascii_lowercase().as_str() {
            "prefix" => format!("{}{}", salt, req.input),
            "suffix" => format!("{}{}", req.input, salt),
            _ => req.input.clone(),
        }
    } else {
        req.input.clone()
    };

    let argon2id_phc = mesh_common::compute_hash_hex("argon2id", &combined).unwrap_or_default();
    let md5_bytes = compute_hash_bytes("md5", combined.as_bytes()).unwrap_or_default();
    let sha256_bytes = compute_hash_bytes("sha256", combined.as_bytes()).unwrap_or_default();
    let sha512_bytes = compute_hash_bytes("sha512", combined.as_bytes()).unwrap_or_default();

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "effective_input": combined,
            "argon2id": argon2id_phc,
            "md5": {
                "hex": bytes_to_hex(&md5_bytes),
                "base64": STANDARD.encode(&md5_bytes),
            },
            "sha256": {
                "hex": bytes_to_hex(&sha256_bytes),
                "base64": STANDARD.encode(&sha256_bytes),
            },
            "sha512": {
                "hex": bytes_to_hex(&sha512_bytes),
                "base64": STANDARD.encode(&sha512_bytes),
            }
        })),
    )
        .into_response()
}

/// Request sent from Sumunjang Auth Server to an External Auth Server when `jwt_issuer.mode == "relay"`
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct ExternalIdpIssueRequest {
    pub client_id: String,
    pub user: UserInfo,
    pub nonce: Option<String>,
}

/// Response from the External Auth Server returning externally signed JWTs
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct ExternalIdpIssueResponse {
    pub access_token: String,
    pub id_token: String,
    pub issuer: String,
    pub kid: String,
}

pub(crate) async fn mock_external_idp_issue_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<ExternalIdpIssueRequest>,
) -> Response {
    let cfg = state.db.current_config();

    // The simulator signs tokens that this server trusts in relay mode, so it must not be anonymous:
    // callers must present the configured `external_idp.api_key`.
    let expected_key = cfg
        .jwt_issuer
        .external_idp
        .as_ref()
        .and_then(|e| e.api_key.as_deref())
        .filter(|k| !k.is_empty());
    let presented = headers
        .get("X-External-IdP-Key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if expected_key
        .map(|k| !mesh_common::secrets_equal(k, presented))
        .unwrap_or(true)
    {
        return oauth_error(
            StatusCode::UNAUTHORIZED,
            "invalid_api_key",
            "Valid X-External-IdP-Key required",
        );
    }

    let ttl = cfg.integration_spec.access_token_ttl_secs.max(60);
    let now = Utc::now().timestamp() as usize;
    let exp = now + ttl as usize;

    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some(state.ext_kid.clone());

    let ext_issuer = "https://idp.example.com".to_string();
    let mut attrs = req.user.attributes.clone();
    attrs.insert(
        "issued_by".to_string(),
        serde_json::json!("external_auth_server_relay"),
    );
    attrs.insert(
        "external_provider".to_string(),
        serde_json::json!("Example-Central-IdP"),
    );

    let access_claims = JwtClaims {
        sub: req.user.sub.clone(),
        iss: ext_issuer.clone(),
        aud: req.client_id.clone(),
        exp,
        iat: now,
        jti: Uuid::new_v4().to_string(),
        token_use: "access".to_string(),
        name: req.user.name.clone(),
        email: req.user.email.clone(),
        department: req.user.department.clone(),
        roles: req.user.roles.clone(),
        attributes: attrs.clone(),
        nonce: None,
        sid: None,
        preferred_username: req.user.preferred_username(),
        email_verified: req.user.email_verified(),
        groups: req.user.groups(),
    };

    let id_claims = JwtClaims {
        sub: req.user.sub.clone(),
        iss: ext_issuer.clone(),
        aud: req.client_id.clone(),
        exp,
        iat: now,
        jti: Uuid::new_v4().to_string(),
        token_use: "id".to_string(),
        name: req.user.name.clone(),
        email: req.user.email.clone(),
        department: req.user.department.clone(),
        roles: req.user.roles.clone(),
        attributes: attrs,
        nonce: req.nonce,
        sid: None,
        preferred_username: req.user.preferred_username(),
        email_verified: req.user.email_verified(),
        groups: req.user.groups(),
    };

    let access_token = match encode(&header, &access_claims, &state.ext_encoding_key) {
        Ok(t) => t,
        Err(e) => return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "sign_err", &e.to_string()),
    };
    let id_token = match encode(&header, &id_claims, &state.ext_encoding_key) {
        Ok(t) => t,
        Err(e) => return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "sign_err", &e.to_string()),
    };

    info!(
        "🌐 [External IdP Simulator] Issued relayed JWT (kid={}) for user={} client={}",
        state.ext_kid, req.user.username, req.client_id
    );

    (
        StatusCode::OK,
        Json(ExternalIdpIssueResponse {
            access_token,
            id_token,
            issuer: ext_issuer,
            kid: state.ext_kid.clone(),
        }),
    )
        .into_response()
}

pub(crate) async fn mock_external_idp_jwks_handler(State(state): State<Arc<AppState>>) -> Json<JwksDocument> {
    Json(JwksDocument {
        keys: vec![state.ext_jwk_key.clone()],
    })
}

#[derive(Serialize)]
pub(crate) struct HealthResponse {
    status: &'static str,
    server_boot_id: String,
    started_at_iso: String,
    issuer: String,
    self_kid: String,
    external_relay_kid: String,
    jwt_issuance_mode: String,
    auth_source: String,
    enforce_registered_apps: bool,
    registered_apps_count: usize,
    db_driver: String,
    snapshot_version: u64,
    total_active_users: usize,
    active_sse_tunnels: usize,
}

pub(crate) async fn health_handler(State(state): State<Arc<AppState>>) -> Json<HealthResponse> {
    let active_tunnels = tunnels::list_all(&state).await.len();
    let cfg = state.db.current_config();
    let snap = state.db.current_snapshot();
    Json(HealthResponse {
        status: "ok",
        server_boot_id: state.server_boot_id.clone(),
        started_at_iso: state.started_at_iso.clone(),
        issuer: state.issuer.clone(),
        self_kid: state.keys.signing().kid.clone(),
        external_relay_kid: state.ext_kid.clone(),
        jwt_issuance_mode: cfg.jwt_issuer.mode,
        auth_source: cfg.remote_auth.auth_source,
        enforce_registered_apps: cfg.integration_spec.enforce_registered_apps,
        registered_apps_count: cfg.registered_apps.len(),
        db_driver: cfg.database.driver,
        snapshot_version: snap.version,
        total_active_users: snap.by_username.len(),
        active_sse_tunnels: active_tunnels,
    })
}

pub(crate) async fn oidc_discovery_handler(
    State(state): State<Arc<AppState>>,
) -> Json<OidcDiscoveryDocument> {
    let base = state.issuer.trim_end_matches('/');
    let cfg = state.db.current_config();
    Json(OidcDiscoveryDocument {
        issuer: base.to_string(),
        authorization_endpoint: format!("{}/oauth2/v1/authorize", base),
        token_endpoint: format!("{}/oauth2/v1/token", base),
        userinfo_endpoint: format!("{}/oauth2/v1/userinfo", base),
        jwks_uri: format!("{}/.well-known/jwks.json", base),
        sso_code_endpoint: format!("{}/oauth2/v1/sso-code", base),
        revocation_endpoint: format!("{}/oauth2/v1/revoke", base),
        response_types_supported: vec!["code".to_string()],
        grant_types_supported: cfg.integration_spec.allowed_grant_types,
        subject_types_supported: vec!["public".to_string()],
        id_token_signing_alg_values_supported: vec![
            "ES256".to_string(),
            "HS256".to_string(),
            "HS384".to_string(),
            "HS512".to_string(),
        ],
        code_challenge_methods_supported: cfg.integration_spec.allowed_pkce_methods,
        claims_supported: SUPPORTED_CLAIMS.iter().map(|c| c.to_string()).collect(),
        end_session_endpoint: format!("{}/oauth2/v1/logout", base),
        backchannel_logout_supported: true,
        backchannel_logout_session_supported: true,
        introspection_endpoint: format!("{}/oauth2/v1/introspect", base),
        device_authorization_endpoint: format!("{}/oauth2/v1/device_authorization", base),
        pushed_authorization_request_endpoint: format!("{}/oauth2/v1/par", base),
    })
}

pub(crate) async fn jwks_handler(State(state): State<Arc<AppState>>) -> Json<JwksDocument> {
    Json(JwksDocument {
        keys: {
            let mut keys = state.keys.jwks();
            keys.push(state.ext_jwk_key.clone());
            keys
        },
    })
}

#[cfg(test)]
mod secret_mask_tests {
    use super::*;
    use serde_json::json;

    fn sample() -> serde_json::Value {
        json!({
            "jwt_issuer": { "hmac_secret": "real-hmac", "issuer": "x" },
            "registered_apps": [
                { "client_id": "a", "client_secret": "sec-a", "app_name": "A" },
                { "client_id": "b", "client_secret": "sec-b", "app_name": "B" }
            ],
            "remote_auth": { "api_key": "k", "custom_headers": { "Authorization": "Bearer t" } },
            "database": { "connection_string": "postgres://u:pw@db/x" },
            "session_store": { "backend": "redis", "url": "redis://:s3cret@cache:6379/0" },
            "admin_auth": { "admin_database": { "connection_string": "file:sumunjang.db" } }
        })
    }

    #[test]
    fn masks_secrets_but_not_plain_values() {
        let mut v = sample();
        mask_secrets(&mut v);
        assert_eq!(v["jwt_issuer"]["hmac_secret"], SECRET_MASK);
        assert_eq!(v["jwt_issuer"]["issuer"], "x");
        assert_eq!(v["registered_apps"][1]["client_secret"], SECRET_MASK);
        assert_eq!(v["remote_auth"]["api_key"], SECRET_MASK);
        assert_eq!(v["remote_auth"]["custom_headers"]["Authorization"], SECRET_MASK);
        assert_eq!(v["database"]["connection_string"], SECRET_MASK);
        assert_eq!(v["session_store"]["url"], SECRET_MASK);
        assert_eq!(v["session_store"]["backend"], "redis");
        assert_eq!(v["admin_auth"]["admin_database"]["connection_string"], "file:sumunjang.db");
    }

    #[test]
    fn restores_masked_values_even_when_apps_reordered() {
        let old = sample();
        let mut incoming = old.clone();
        mask_secrets(&mut incoming);
        incoming["registered_apps"].as_array_mut().unwrap().reverse();
        incoming["jwt_issuer"]["hmac_secret"] = json!("new-hmac");
        assert!(restore_masked(&mut incoming, Some(&old)));
        assert_eq!(incoming["jwt_issuer"]["hmac_secret"], "new-hmac");
        assert_eq!(incoming["registered_apps"][0]["client_secret"], "sec-b");
        assert_eq!(incoming["registered_apps"][1]["client_secret"], "sec-a");
        assert_eq!(incoming["database"]["connection_string"], "postgres://u:pw@db/x");
        assert_eq!(incoming["session_store"]["url"], "redis://:s3cret@cache:6379/0");
        assert_eq!(incoming["remote_auth"]["custom_headers"]["Authorization"], "Bearer t");
    }

    #[test]
    fn removed_entry_secret_is_not_rebound_to_another_by_position() {
        let old = json!({ "scim": { "tokens": [
            { "name": "A", "secret": "sA" }, { "name": "B", "secret": "sB" } ] } });
        let mut incoming = json!({ "scim": { "tokens": [ { "name": "B", "secret": SECRET_MASK } ] } });
        assert!(restore_masked(&mut incoming, Some(&old)));
        assert_eq!(incoming["scim"]["tokens"][0]["secret"], "sB");
        let mut renamed = json!({ "scim": { "tokens": [ { "name": "C", "secret": SECRET_MASK } ] } });
        assert!(!restore_masked(&mut renamed, Some(&old)), "unknown identity must not inherit a secret");
    }

    #[test]
    fn rejects_mask_without_stored_value() {
        let old = json!({ "registered_apps": [] });
        let mut incoming = json!({ "registered_apps": [{ "client_id": "new", "client_secret": SECRET_MASK }] });
        assert!(!restore_masked(&mut incoming, Some(&old)));
    }
}
