//! SCIM 2.0 (RFC 7643/7644) user provisioning into the embedded user DB.
//!
//! Auth: `Authorization: Bearer <token>` with a token from `scim.tokens` (create via
//! `POST /api/admin/scim/tokens`). Supported: `ServiceProviderConfig`, `ResourceTypes`, `Schemas`, and `Users`
//! (list with `eq` filters + paging, get, create, replace, patch, delete). Groups/bulk/etags are not supported.
//! A SCIM client can never grant `ADMIN` / `SUPER_ADMIN`, and only roles in `scim.assignable_roles`.

use super::*;
use crate::dynamic_db::{ScimGroup, ScimStoreError, ScimUser};

const SCIM_USER: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const SCIM_ENTERPRISE: &str = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
const SCIM_LIST: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const SCIM_ERROR: &str = "urn:ietf:params:scim:api:messages:2.0:Error";
const SCIM_GROUP: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const SCIM_PATCH: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
const SCIM_BULK_REQUEST: &str = "urn:ietf:params:scim:api:messages:2.0:BulkRequest";
const SCIM_BULK_RESPONSE: &str = "urn:ietf:params:scim:api:messages:2.0:BulkResponse";
pub(crate) const BULK_MAX_OPERATIONS: usize = 100;
pub(crate) const BULK_MAX_PAYLOAD: usize = 1_048_576;
const FORBIDDEN_ROLES: [&str; 3] = ["ADMIN", "SUPER_ADMIN", "USER_DB_ADMIN"];

#[derive(Clone)]
pub(crate) struct ScimCaller(pub String);

fn scim_json(status: StatusCode, body: Value) -> Response {
    (status, [(header::CONTENT_TYPE, "application/scim+json")], body.to_string()).into_response()
}

fn scim_error(status: StatusCode, scim_type: Option<&str>, detail: &str) -> Response {
    let mut body = json!({ "schemas": [SCIM_ERROR], "status": status.as_u16().to_string(), "detail": detail });
    if let Some(t) = scim_type {
        body["scimType"] = json!(t);
    }
    scim_json(status, body)
}

fn store_err(e: anyhow::Error) -> Response {
    tracing::error!("SCIM store error: {}", e);
    scim_error(StatusCode::INTERNAL_SERVER_ERROR, None, "internal error")
}

/// Bearer-token gate for `/scim/v2/*` (constant-time over every configured token).
pub(crate) async fn scim_auth_mw(State(state): State<Arc<AppState>>, mut req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let cfg = state.db.current_config().scim;
    if !cfg.enabled {
        return scim_error(StatusCode::NOT_FOUND, None, "SCIM is not enabled");
    }
    let presented = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|h| h.strip_prefix("Bearer "))
        .map(str::trim)
        .unwrap_or("");
    let mut caller: Option<String> = None;
    for t in &cfg.tokens {
        if !t.secret.is_empty() && mesh_common::secrets_equal(&t.secret, presented) && caller.is_none() {
            caller = Some(t.name.clone());
        }
    }
    match caller {
        Some(name) => {
            req.extensions_mut().insert(ScimCaller(name));
            next.run(req).await
        }
        None => {
            let mut resp = scim_error(StatusCode::UNAUTHORIZED, None, "valid bearer token required");
            resp.headers_mut().insert(header::WWW_AUTHENTICATE, header::HeaderValue::from_static("Bearer"));
            resp
        }
    }
}

// ---- representation ----------------------------------------------------------------------------

fn user_json(base: &str, u: &ScimUser) -> Value {
    let mut v = json!({
        "schemas": [SCIM_USER, SCIM_ENTERPRISE],
        "id": u.id,
        "userName": u.username,
        "displayName": u.display_name,
        "name": { "formatted": u.display_name },
        "active": u.active,
        "roles": u.roles.iter().map(|r| json!({ "value": r })).collect::<Vec<_>>(),
        "meta": { "resourceType": "User", "location": format!("{}/scim/v2/Users/{}", base, u.id) },
    });
    if let Some(e) = &u.external_id {
        v["externalId"] = json!(e);
    }
    if !u.email.is_empty() {
        v["emails"] = json!([{ "value": u.email, "type": "work", "primary": true }]);
    }
    if !u.department.is_empty() {
        v[SCIM_ENTERPRISE] = json!({ "department": u.department });
    }
    v
}

fn base(state: &AppState) -> String {
    state.issuer.trim_end_matches('/').to_string()
}

fn as_bool(v: &Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn str_of(v: &Value) -> Option<String> {
    v.as_str().map(|s| s.trim().to_string())
}

fn email_of(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.trim().to_string()),
        Value::Object(o) => o.get("value").and_then(str_of),
        Value::Array(a) => {
            let primary = a.iter().find(|e| e.get("primary").and_then(as_bool) == Some(true));
            primary.or_else(|| a.first()).and_then(email_of)
        }
        _ => None,
    }
}

fn roles_of(v: &Value) -> Vec<String> {
    match v {
        Value::Array(a) => a.iter().filter_map(|e| e.get("value").and_then(str_of).or_else(|| str_of(e))).collect(),
        Value::String(s) => vec![s.trim().to_string()],
        _ => vec![],
    }
}

/// Final role list: roles SCIM may not manage are kept from `existing`; managed ones come from the request.
fn merge_roles(cfg: &mesh_common::ScimConfig, existing: &[String], requested: &[String]) -> Vec<String> {
    let assignable = |r: &str| {
        !FORBIDDEN_ROLES.iter().any(|f| f.eq_ignore_ascii_case(r)) && cfg.assignable_roles.iter().any(|a| a.eq_ignore_ascii_case(r))
    };
    let mut out: Vec<String> = existing.iter().filter(|r| !assignable(r)).cloned().collect();
    for r in cfg.default_roles.iter().chain(requested.iter().filter(|r| assignable(r))) {
        if !r.is_empty() && !out.iter().any(|x| x.eq_ignore_ascii_case(r)) {
            out.push(r.clone());
        }
    }
    out
}

fn validate_username(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 128 || name.chars().any(|c| c.is_control()) {
        return Err("userName is invalid".to_string());
    }
    Ok(())
}

/// Why SCIM may not change this existing user (`None` = it may).
/// Privileged accounts are off limits whatever the config says; otherwise only rows SCIM created are touched
/// unless `manage_existing_users` is on.
fn protected_reason(u: &ScimUser, cfg: &mesh_common::ScimConfig) -> Option<&'static str> {
    if u.roles.iter().any(|r| FORBIDDEN_ROLES.iter().any(|f| f.eq_ignore_ascii_case(r.trim()))) {
        return Some("this account holds an administrative role and cannot be changed through SCIM");
    }
    if !cfg.manage_existing_users && !u.id.starts_with(&cfg.sub_prefix) {
        return Some("this account was not created by SCIM (scim.manage_existing_users is off)");
    }
    None
}

/// Fields of a create/replace body applied onto `u`. Returns the plaintext password if one was sent.
/// `active` keeps its current value when the body omits it.
fn apply_resource(u: &mut ScimUser, body: &Value, cfg: &mesh_common::ScimConfig) -> Result<Option<String>, String> {
    let name = body.get("userName").and_then(str_of).ok_or("userName is required")?;
    validate_username(&name)?;
    u.username = name;
    if let Some(e) = body.get("externalId") {
        u.external_id = str_of(e).filter(|s| !s.is_empty());
    }
    let given = body.pointer("/name/givenName").and_then(str_of).unwrap_or_default();
    let family = body.pointer("/name/familyName").and_then(str_of).unwrap_or_default();
    u.display_name = body
        .get("displayName")
        .and_then(str_of)
        .or_else(|| body.pointer("/name/formatted").and_then(str_of))
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let joined = format!("{} {}", given, family).trim().to_string();
            (!joined.is_empty()).then_some(joined)
        })
        .unwrap_or_else(|| u.username.clone());
    u.email = body.get("emails").and_then(email_of).unwrap_or_default();
    u.department = body.get(SCIM_ENTERPRISE).and_then(|e| e.get("department")).and_then(str_of).unwrap_or_default();
    u.active = body.get("active").and_then(as_bool).unwrap_or(u.active);
    let requested = body.get("roles").map(roles_of).unwrap_or_default();
    u.roles = merge_roles(cfg, &u.roles, &requested);
    Ok(body.get("password").and_then(str_of).filter(|p| !p.is_empty()))
}

fn apply_patch(u: &mut ScimUser, ops: &[Value], cfg: &mesh_common::ScimConfig) -> Result<Option<String>, String> {
    let mut password = None;
    let mut set = |u: &mut ScimUser, path: &str, op: &str, value: Option<&Value>| -> Result<(), String> {
        let p = path.trim().to_ascii_lowercase();
        let remove = op == "remove";
        match p.as_str() {
            "active" => {
                if let Some(b) = value.and_then(as_bool) {
                    u.active = b;
                }
            }
            "username" => {
                let n = value.and_then(str_of).ok_or("userName cannot be empty")?;
                validate_username(&n)?;
                u.username = n;
            }
            "displayname" | "name.formatted" => {
                if let Some(n) = value.and_then(str_of) {
                    u.display_name = n;
                }
            }
            "externalid" => u.external_id = if remove { None } else { value.and_then(str_of).filter(|s| !s.is_empty()) },
            "password" => password = value.and_then(str_of).filter(|s| !s.is_empty()),
            "roles" => {
                let requested = if remove { vec![] } else { value.map(roles_of).unwrap_or_default() };
                u.roles = merge_roles(cfg, &u.roles, &requested);
            }
            p if p.starts_with("emails") => u.email = if remove { String::new() } else { value.and_then(email_of).unwrap_or_default() },
            p if p.ends_with(":department") || p == "department" || p.ends_with("enterprise:2.0:user:department") => {
                u.department = if remove { String::new() } else { value.and_then(str_of).unwrap_or_default() };
            }
            _ => {} // unknown attributes are ignored (lenient towards IdP clients)
        }
        Ok(())
    };
    for op in ops {
        let kind = op.get("op").and_then(|v| v.as_str()).unwrap_or("").to_ascii_lowercase();
        if !matches!(kind.as_str(), "add" | "replace" | "remove") {
            return Err(format!("unsupported op '{}'", kind));
        }
        match (op.get("path").and_then(|v| v.as_str()), op.get("value")) {
            (Some(path), value) => set(u, path, &kind, value)?,
            (None, Some(Value::Object(map))) => {
                for (k, v) in map {
                    set(u, k, &kind, Some(v))?;
                }
            }
            _ => return Err("operation needs a path or an object value".to_string()),
        }
    }
    Ok(password)
}

fn parse_filter(f: &str) -> Result<(&'static str, String), String> {
    let f = f.trim();
    let lower = f.to_ascii_lowercase();
    let pos = lower.find(" eq ").ok_or("only `attr eq \"value\"` filters are supported")?;
    let (attr, val) = (f[..pos].trim().to_ascii_lowercase(), f[pos + 4..].trim());
    let val = val
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .ok_or("filter value must be a quoted string")?
        .replace("\\\"", "\"");
    let kind = match attr.as_str() {
        "username" => "userName",
        "externalid" => "externalId",
        "id" => "id",
        "emails.value" | "emails" => "email",
        _ => return Err(format!("unsupported filter attribute '{}'", attr)),
    };
    Ok((kind, val))
}

/// A deactivated or deleted user must lose every live credential immediately.
async fn cut_access(state: &Arc<AppState>, sub: &str) {
    end_user_sessions(state, sub, "SCIM deprovisioning").await;
    let _ = state.store.revoke_refresh(false, Some(sub), None).await;
    tunnels::close_user_tunnels(state, sub).await;
}

fn audit(state: &AppState, caller: &ScimCaller, event: &str, u: &ScimUser) {
    state.db.log_audit(event, &u.username, &u.id, &format!("via SCIM token '{}'", caller.0));
}

// ---- discovery ---------------------------------------------------------------------------------

pub(crate) async fn scim_service_provider_config() -> Response {
    scim_json(
        StatusCode::OK,
        json!({
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
            "patch": { "supported": true },
            "bulk": { "supported": true, "maxOperations": BULK_MAX_OPERATIONS, "maxPayloadSize": BULK_MAX_PAYLOAD },
            "filter": { "supported": true, "maxResults": 200 },
            "changePassword": { "supported": false },
            "sort": { "supported": false },
            "etag": { "supported": false },
            "authenticationSchemes": [{ "type": "oauthbearertoken", "name": "Bearer token", "description": "Static bearer token", "primary": true }],
        }),
    )
}

pub(crate) async fn scim_resource_types() -> Response {
    scim_json(
        StatusCode::OK,
        json!({
            "schemas": [SCIM_LIST], "totalResults": 2, "startIndex": 1, "itemsPerPage": 2,
            "Resources": [{
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
                "id": "User", "name": "User", "endpoint": "/Users", "schema": SCIM_USER,
                "schemaExtensions": [{ "schema": SCIM_ENTERPRISE, "required": false }]
            }, {
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
                "id": "Group", "name": "Group", "endpoint": "/Groups", "schema": SCIM_GROUP
            }]
        }),
    )
}

pub(crate) async fn scim_schemas() -> Response {
    scim_json(
        StatusCode::OK,
        json!({
            "schemas": [SCIM_LIST], "totalResults": 2, "startIndex": 1, "itemsPerPage": 2,
            "Resources": [{
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Schema"],
                "id": SCIM_USER, "name": "User",
                "description": "Subset of the core User schema: userName, externalId, displayName, name.formatted, emails, roles, active, password (write-only); enterprise extension: department."
            }, {
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Schema"],
                "id": SCIM_GROUP, "name": "Group",
                "description": "displayName, externalId, members. A group named like a role in scim.assignable_roles grants that role to its members."
            }]
        }),
    )
}

// ---- Users -------------------------------------------------------------------------------------

#[derive(Deserialize)]
pub(crate) struct ListQuery {
    filter: Option<String>,
    #[serde(rename = "startIndex")]
    start_index: Option<usize>,
    count: Option<usize>,
}

pub(crate) async fn scim_list_users(State(state): State<Arc<AppState>>, Query(q): Query<ListQuery>) -> Response {
    let filter = match q.filter.as_deref().map(parse_filter).transpose() {
        Ok(f) => f,
        Err(e) => return scim_error(StatusCode::BAD_REQUEST, Some("invalidFilter"), &e),
    };
    let start = q.start_index.unwrap_or(1).max(1);
    let count = q.count.unwrap_or(100).min(200);
    match state.db.scim_list(filter.as_ref().map(|(k, v)| (*k, v.as_str())), start, count) {
        Ok((total, users)) => {
            let b = base(&state);
            scim_json(
                StatusCode::OK,
                json!({
                    "schemas": [SCIM_LIST], "totalResults": total, "startIndex": start, "itemsPerPage": users.len(),
                    "Resources": users.iter().map(|u| user_json(&b, u)).collect::<Vec<_>>()
                }),
            )
        }
        Err(e) => store_err(e),
    }
}

pub(crate) async fn scim_get_user(State(state): State<Arc<AppState>>, Path(id): Path<String>) -> Response {
    match state.db.scim_get(&id) {
        Ok(Some(u)) => scim_json(StatusCode::OK, user_json(&base(&state), &u)),
        Ok(None) => scim_error(StatusCode::NOT_FOUND, None, "User not found"),
        Err(e) => store_err(e),
    }
}

fn random_password_hash() -> String {
    // Unknown to everybody: SCIM-provisioned users sign in through LDAP / federation / password reset only.
    mesh_common::compute_hash_hex("argon2id", &mesh_common::generate_random_secret()).unwrap_or_default()
}

fn hash_password(pw: &str) -> Result<String, Response> {
    mesh_common::compute_hash_hex("argon2id", pw)
        .ok_or_else(|| scim_error(StatusCode::INTERNAL_SERVER_ERROR, None, "could not hash password"))
}

pub(crate) async fn scim_create_user(
    State(state): State<Arc<AppState>>,
    axum::Extension(caller): axum::Extension<ScimCaller>,
    Json(body): Json<Value>,
) -> Response {
    let cfg = state.db.current_config().scim;
    let mut u = ScimUser {
        id: format!("{}{}", cfg.sub_prefix, Uuid::new_v4().simple()),
        active: true,
        ..Default::default()
    };
    let password = match apply_resource(&mut u, &body, &cfg) {
        Ok(p) => p,
        Err(e) => return scim_error(StatusCode::BAD_REQUEST, Some("invalidValue"), &e),
    };
    let hash = match password.as_deref().map(hash_password).transpose() {
        Ok(h) => h.unwrap_or_else(random_password_hash),
        Err(r) => return r,
    };
    match state.db.scim_insert(&u, &hash) {
        Ok(()) => {}
        Err(ScimStoreError::Conflict) => return scim_error(StatusCode::CONFLICT, Some("uniqueness"), "userName already exists"),
        Err(ScimStoreError::Other(e)) => return store_err(e),
    }
    if let Err(e) = state.db.scim_commit() {
        return store_err(e);
    }
    audit(&state, &caller, "SCIM_USER_CREATED", &u);
    let mut resp = scim_json(StatusCode::CREATED, user_json(&base(&state), &u));
    if let Ok(hv) = header::HeaderValue::from_str(&format!("{}/scim/v2/Users/{}", base(&state), u.id)) {
        resp.headers_mut().insert(header::LOCATION, hv);
    }
    resp
}

async fn save_user(
    state: &Arc<AppState>,
    caller: &ScimCaller,
    before: &ScimUser,
    after: ScimUser,
    password: Option<String>,
) -> Response {
    let hash = match password.as_deref().map(hash_password).transpose() {
        Ok(h) => h,
        Err(r) => return r,
    };
    match state.db.scim_update(&after.id, &after, hash.as_deref()) {
        Ok(true) => {}
        Ok(false) => return scim_error(StatusCode::NOT_FOUND, None, "User not found"),
        Err(ScimStoreError::Conflict) => return scim_error(StatusCode::CONFLICT, Some("uniqueness"), "userName already exists"),
        Err(ScimStoreError::Other(e)) => return store_err(e),
    }
    if let Err(e) = state.db.scim_commit() {
        return store_err(e);
    }
    let deactivated = before.active && !after.active;
    audit(state, caller, if deactivated { "SCIM_USER_DEACTIVATED" } else { "SCIM_USER_UPDATED" }, &after);
    // Losing the active flag, being renamed, or getting a new password all end existing access.
    if deactivated || password.is_some() || before.username != after.username {
        cut_access(state, &after.id).await;
    }
    scim_json(StatusCode::OK, user_json(&base(state), &after))
}

pub(crate) async fn scim_replace_user(
    State(state): State<Arc<AppState>>,
    axum::Extension(caller): axum::Extension<ScimCaller>,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let cfg = state.db.current_config().scim;
    let before = match state.db.scim_get(&id) {
        Ok(Some(u)) => u,
        Ok(None) => return scim_error(StatusCode::NOT_FOUND, None, "User not found"),
        Err(e) => return store_err(e),
    };
    if let Some(why) = protected_reason(&before, &cfg) {
        return scim_error(StatusCode::FORBIDDEN, Some("mutability"), why);
    }
    let mut after = before.clone();
    after.external_id = None;
    let password = match apply_resource(&mut after, &body, &cfg) {
        Ok(p) => p,
        Err(e) => return scim_error(StatusCode::BAD_REQUEST, Some("invalidValue"), &e),
    };
    save_user(&state, &caller, &before, after, password).await
}

pub(crate) async fn scim_patch_user(
    State(state): State<Arc<AppState>>,
    axum::Extension(caller): axum::Extension<ScimCaller>,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let cfg = state.db.current_config().scim;
    let ops = match body.get("Operations").and_then(|v| v.as_array()) {
        Some(o) if body.get("schemas").and_then(|s| s.as_array()).map(|s| s.iter().any(|x| x == SCIM_PATCH)).unwrap_or(true) => o.clone(),
        _ => return scim_error(StatusCode::BAD_REQUEST, Some("invalidSyntax"), "PatchOp with Operations required"),
    };
    let before = match state.db.scim_get(&id) {
        Ok(Some(u)) => u,
        Ok(None) => return scim_error(StatusCode::NOT_FOUND, None, "User not found"),
        Err(e) => return store_err(e),
    };
    if let Some(why) = protected_reason(&before, &cfg) {
        return scim_error(StatusCode::FORBIDDEN, Some("mutability"), why);
    }
    let mut after = before.clone();
    let password = match apply_patch(&mut after, &ops, &cfg) {
        Ok(p) => p,
        Err(e) => return scim_error(StatusCode::BAD_REQUEST, Some("invalidValue"), &e),
    };
    save_user(&state, &caller, &before, after, password).await
}

pub(crate) async fn scim_delete_user(
    State(state): State<Arc<AppState>>,
    axum::Extension(caller): axum::Extension<ScimCaller>,
    Path(id): Path<String>,
) -> Response {
    let cfg = state.db.current_config().scim;
    let user = match state.db.scim_get(&id) {
        Ok(Some(u)) => u,
        Ok(None) => return scim_error(StatusCode::NOT_FOUND, None, "User not found"),
        Err(e) => return store_err(e),
    };
    if let Some(why) = protected_reason(&user, &cfg) {
        return scim_error(StatusCode::FORBIDDEN, Some("mutability"), why);
    }
    if cfg.delete_mode.eq_ignore_ascii_case("delete") {
        if let Err(e) = state.db.scim_delete(&id) {
            return store_err(e);
        }
        audit(&state, &caller, "SCIM_USER_DELETED", &user);
    } else {
        let mut off = user.clone();
        off.active = false;
        if let Err(ScimStoreError::Other(e)) = state.db.scim_update(&id, &off, None) {
            return store_err(e);
        }
        audit(&state, &caller, "SCIM_USER_DEACTIVATED", &user);
    }
    if let Err(e) = state.db.scim_commit() {
        return store_err(e);
    }
    cut_access(&state, &id).await;
    StatusCode::NO_CONTENT.into_response()
}

// ---- Groups ------------------------------------------------------------------------------------
//
// A group is a named set of users. When its displayName equals a role in `scim.assignable_roles`
// (never ADMIN / SUPER_ADMIN / USER_DB_ADMIN), membership grants that role; other groups are stored only.

fn group_json(state: &AppState, g: &ScimGroup) -> Value {
    let b = base(state);
    let mut v = json!({
        "schemas": [SCIM_GROUP],
        "id": g.id,
        "displayName": g.display_name,
        "members": g.members.iter().map(|m| json!({ "value": m, "$ref": format!("{}/scim/v2/Users/{}", b, m) })).collect::<Vec<_>>(),
        "meta": { "resourceType": "Group", "location": format!("{}/scim/v2/Groups/{}", b, g.id) },
    });
    if let Some(e) = &g.external_id {
        v["externalId"] = json!(e);
    }
    v
}

fn group_role<'a>(cfg: &mesh_common::ScimConfig, g: &'a ScimGroup) -> Option<&'a str> {
    let r = g.display_name.as_str();
    let ok = !FORBIDDEN_ROLES.iter().any(|f| f.eq_ignore_ascii_case(r)) && cfg.assignable_roles.iter().any(|a| a.eq_ignore_ascii_case(r));
    ok.then_some(r)
}

fn member_ids(v: &Value) -> Vec<String> {
    match v {
        Value::Array(a) => a.iter().filter_map(|e| e.get("value").and_then(str_of)).filter(|s| !s.is_empty()).collect(),
        _ => vec![],
    }
}

fn validate_group_name(n: &str) -> Result<(), String> {
    if n.is_empty() || n.len() > 128 || n.chars().any(|c| c.is_control() || c == ',') {
        return Err("displayName is invalid".to_string());
    }
    Ok(())
}

/// Every member must be an existing user SCIM is allowed to manage.
fn check_members(state: &AppState, cfg: &mesh_common::ScimConfig, ids: &[String]) -> Result<(), String> {
    for id in ids {
        match state.db.scim_get(id) {
            Ok(Some(u)) => {
                if let Some(why) = protected_reason(&u, cfg) {
                    return Err(format!("member {}: {}", id, why));
                }
            }
            Ok(None) => return Err(format!("member {} does not exist", id)),
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(())
}

/// Gives / takes the group's role to / from the users whose membership changed.
async fn apply_group_roles(state: &Arc<AppState>, cfg: &mesh_common::ScimConfig, g: &ScimGroup, added: &[String], removed: &[String]) {
    let Some(role) = group_role(cfg, g) else { return };
    for (ids, add) in [(added, true), (removed, false)] {
        for id in ids {
            let Ok(Some(mut u)) = state.db.scim_get(id) else { continue };
            if protected_reason(&u, cfg).is_some() {
                continue;
            }
            let has = u.roles.iter().any(|r| r.eq_ignore_ascii_case(role));
            if add == has {
                continue;
            }
            if add {
                u.roles.push(role.to_string());
            } else {
                u.roles.retain(|r| !r.eq_ignore_ascii_case(role));
            }
            if state.db.scim_update(id, &u, None).is_ok() && !add {
                cut_access(state, id).await;
            }
        }
    }
    let _ = state.db.scim_commit();
}

fn diff(before: &[String], after: &[String]) -> (Vec<String>, Vec<String>) {
    let added = after.iter().filter(|m| !before.contains(m)).cloned().collect();
    let removed = before.iter().filter(|m| !after.contains(m)).cloned().collect();
    (added, removed)
}

fn group_audit(state: &AppState, caller: &ScimCaller, event: &str, g: &ScimGroup) {
    state.db.log_audit(event, &g.display_name, &g.id, &format!("members={} via SCIM token '{}'", g.members.len(), caller.0));
}

#[derive(Deserialize)]
pub(crate) struct GroupListQuery {
    filter: Option<String>,
}

pub(crate) async fn scim_list_groups(State(state): State<Arc<AppState>>, Query(q): Query<GroupListQuery>) -> Response {
    let name = match q.filter.as_deref().map(parse_group_filter).transpose() {
        Ok(f) => f,
        Err(e) => return scim_error(StatusCode::BAD_REQUEST, Some("invalidFilter"), &e),
    };
    match state.db.scim_group_list(name.as_deref()) {
        Ok(gs) => scim_json(
            StatusCode::OK,
            json!({
                "schemas": [SCIM_LIST], "totalResults": gs.len(), "startIndex": 1, "itemsPerPage": gs.len(),
                "Resources": gs.iter().map(|g| group_json(&state, g)).collect::<Vec<_>>()
            }),
        ),
        Err(e) => store_err(e),
    }
}

fn parse_group_filter(f: &str) -> Result<String, String> {
    match parse_filter_any(f)? {
        (a, v) if a == "displayname" => Ok(v),
        (a, _) => Err(format!("unsupported filter attribute '{}'", a)),
    }
}

fn parse_filter_any(f: &str) -> Result<(String, String), String> {
    let f = f.trim();
    let pos = f.to_ascii_lowercase().find(" eq ").ok_or("only `attr eq \"value\"` filters are supported")?;
    let val = f[pos + 4..]
        .trim()
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .ok_or("filter value must be a quoted string")?
        .replace("\\\"", "\"");
    Ok((f[..pos].trim().to_ascii_lowercase(), val))
}

pub(crate) async fn scim_get_group(State(state): State<Arc<AppState>>, Path(id): Path<String>) -> Response {
    match state.db.scim_group_get(&id) {
        Ok(Some(g)) => scim_json(StatusCode::OK, group_json(&state, &g)),
        Ok(None) => scim_error(StatusCode::NOT_FOUND, None, "Group not found"),
        Err(e) => store_err(e),
    }
}

fn group_from_body(body: &Value, mut g: ScimGroup) -> Result<ScimGroup, String> {
    g.display_name = body.get("displayName").and_then(str_of).unwrap_or(g.display_name);
    validate_group_name(&g.display_name)?;
    g.external_id = body.get("externalId").and_then(str_of).filter(|s| !s.is_empty());
    g.members = body.get("members").map(member_ids).unwrap_or_default();
    g.members.sort();
    g.members.dedup();
    Ok(g)
}

async fn persist_group(state: &Arc<AppState>, caller: &ScimCaller, cfg: &mesh_common::ScimConfig, before: Option<ScimGroup>, after: ScimGroup) -> Response {
    if let Err(e) = check_members(state, cfg, &after.members) {
        return scim_error(StatusCode::BAD_REQUEST, Some("invalidValue"), &e);
    }
    let create = before.is_none();
    match state.db.scim_group_save(&after, create) {
        Ok(true) => {}
        Ok(false) => return scim_error(StatusCode::NOT_FOUND, None, "Group not found"),
        Err(ScimStoreError::Conflict) => return scim_error(StatusCode::CONFLICT, Some("uniqueness"), "displayName already exists"),
        Err(ScimStoreError::Other(e)) => return store_err(e),
    }
    let old_members = before.as_ref().map(|b| b.members.clone()).unwrap_or_default();
    let (added, removed) = diff(&old_members, &after.members);
    // A rename moves the role: strip it under the old name, grant it under the new one.
    match &before {
        Some(b) if !b.display_name.eq_ignore_ascii_case(&after.display_name) => {
            apply_group_roles(state, cfg, b, &[], &old_members).await;
            apply_group_roles(state, cfg, &after, &after.members, &[]).await;
        }
        _ => apply_group_roles(state, cfg, &after, &added, &removed).await,
    }
    group_audit(state, caller, if create { "SCIM_GROUP_CREATED" } else { "SCIM_GROUP_UPDATED" }, &after);
    let mut resp = scim_json(if create { StatusCode::CREATED } else { StatusCode::OK }, group_json(state, &after));
    if create {
        if let Ok(hv) = header::HeaderValue::from_str(&format!("{}/scim/v2/Groups/{}", base(state), after.id)) {
            resp.headers_mut().insert(header::LOCATION, hv);
        }
    }
    resp
}

pub(crate) async fn scim_create_group(
    State(state): State<Arc<AppState>>,
    axum::Extension(caller): axum::Extension<ScimCaller>,
    Json(body): Json<Value>,
) -> Response {
    let cfg = state.db.current_config().scim;
    let g = match group_from_body(&body, ScimGroup { id: Uuid::new_v4().simple().to_string(), ..Default::default() }) {
        Ok(g) => g,
        Err(e) => return scim_error(StatusCode::BAD_REQUEST, Some("invalidValue"), &e),
    };
    persist_group(&state, &caller, &cfg, None, g).await
}

pub(crate) async fn scim_replace_group(
    State(state): State<Arc<AppState>>,
    axum::Extension(caller): axum::Extension<ScimCaller>,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let cfg = state.db.current_config().scim;
    let before = match state.db.scim_group_get(&id) {
        Ok(Some(g)) => g,
        Ok(None) => return scim_error(StatusCode::NOT_FOUND, None, "Group not found"),
        Err(e) => return store_err(e),
    };
    let after = match group_from_body(&body, before.clone()) {
        Ok(g) => g,
        Err(e) => return scim_error(StatusCode::BAD_REQUEST, Some("invalidValue"), &e),
    };
    persist_group(&state, &caller, &cfg, Some(before), after).await
}

pub(crate) async fn scim_patch_group(
    State(state): State<Arc<AppState>>,
    axum::Extension(caller): axum::Extension<ScimCaller>,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let cfg = state.db.current_config().scim;
    let ops = match body.get("Operations").and_then(|v| v.as_array()) {
        Some(o) => o.clone(),
        None => return scim_error(StatusCode::BAD_REQUEST, Some("invalidSyntax"), "PatchOp with Operations required"),
    };
    let before = match state.db.scim_group_get(&id) {
        Ok(Some(g)) => g,
        Ok(None) => return scim_error(StatusCode::NOT_FOUND, None, "Group not found"),
        Err(e) => return store_err(e),
    };
    let mut after = before.clone();
    for op in &ops {
        let kind = op.get("op").and_then(|v| v.as_str()).unwrap_or("").to_ascii_lowercase();
        if !matches!(kind.as_str(), "add" | "replace" | "remove") {
            return scim_error(StatusCode::BAD_REQUEST, Some("invalidValue"), &format!("unsupported op '{}'", kind));
        }
        let value = op.get("value");
        // (path, value) pairs: a path-less op carries an object of attributes.
        let mut targets: Vec<(String, Option<Value>)> = vec![];
        match (op.get("path").and_then(|v| v.as_str()), value) {
            (Some(p), v) => targets.push((p.trim().to_string(), v.cloned())),
            (None, Some(Value::Object(m))) => targets.extend(m.iter().map(|(k, v)| (k.clone(), Some(v.clone())))),
            _ => return scim_error(StatusCode::BAD_REQUEST, Some("invalidSyntax"), "operation needs a path or an object value"),
        }
        for (path, v) in targets {
            let lp = path.to_ascii_lowercase();
            if lp == "displayname" {
                if let Some(n) = v.as_ref().and_then(str_of) {
                    after.display_name = n;
                }
            } else if lp == "externalid" {
                after.external_id = if kind == "remove" { None } else { v.as_ref().and_then(str_of).filter(|s| !s.is_empty()) };
            } else if lp == "members" {
                let ids = v.as_ref().map(member_ids).unwrap_or_default();
                match kind.as_str() {
                    "add" => after.members.extend(ids),
                    "replace" => after.members = ids,
                    _ if ids.is_empty() => after.members.clear(),
                    _ => after.members.retain(|m| !ids.contains(m)),
                }
            } else if lp.starts_with("members[") {
                // members[value eq "id"]
                let target = path.split('"').nth(1).unwrap_or("").to_string();
                if kind == "remove" {
                    after.members.retain(|m| *m != target);
                } else if !target.is_empty() {
                    after.members.push(target);
                }
            }
        }
    }
    if let Err(e) = validate_group_name(&after.display_name) {
        return scim_error(StatusCode::BAD_REQUEST, Some("invalidValue"), &e);
    }
    after.members.sort();
    after.members.dedup();
    // Removing a member that is already gone, or one that no longer exists, must not make the PATCH fail.
    let only_new: Vec<String> = after.members.iter().filter(|m| !before.members.contains(m)).cloned().collect();
    if let Err(e) = check_members(&state, &cfg, &only_new) {
        return scim_error(StatusCode::BAD_REQUEST, Some("invalidValue"), &e);
    }
    persist_group(&state, &caller, &cfg, Some(before), after).await
}

pub(crate) async fn scim_delete_group(
    State(state): State<Arc<AppState>>,
    axum::Extension(caller): axum::Extension<ScimCaller>,
    Path(id): Path<String>,
) -> Response {
    let cfg = state.db.current_config().scim;
    let g = match state.db.scim_group_get(&id) {
        Ok(Some(g)) => g,
        Ok(None) => return scim_error(StatusCode::NOT_FOUND, None, "Group not found"),
        Err(e) => return store_err(e),
    };
    if let Err(e) = state.db.scim_group_delete(&id) {
        return store_err(e);
    }
    apply_group_roles(&state, &cfg, &g, &[], &g.members).await;
    group_audit(&state, &caller, "SCIM_GROUP_DELETED", &g);
    StatusCode::NO_CONTENT.into_response()
}

// ---- admin: token management (SUPER_ADMIN) -----------------------------------------------------

pub(crate) async fn scim_tokens_list_handler(State(state): State<Arc<AppState>>) -> Json<Value> {
    let cfg = state.db.current_config().scim;
    Json(json!({
        "enabled": cfg.enabled,
        "tokens": cfg.tokens.iter().map(|t| json!({ "name": t.name })).collect::<Vec<_>>(),
        "base_url": format!("{}/scim/v2", base(&state)),
    }))
}

#[derive(Deserialize)]
pub(crate) struct NewScimToken {
    name: String,
}

/// Creates a bearer token and returns it **once** (it is stored in the config like other client secrets).
pub(crate) async fn scim_token_create_handler(State(state): State<Arc<AppState>>, Json(req): Json<NewScimToken>) -> Response {
    let name = req.name.trim().to_string();
    if name.is_empty() || name.len() > 64 || name.chars().any(|c| c.is_control()) {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_name", "토큰 이름이 올바르지 않습니다.");
    }
    let secret = format!("kscim_{}", mesh_common::generate_random_secret());
    let created = state.db.mutate_config(|cfg| {
        if cfg.scim.tokens.iter().any(|t| t.name.eq_ignore_ascii_case(&name)) {
            return false;
        }
        cfg.scim.tokens.push(mesh_common::ScimToken { name: name.clone(), secret: secret.clone() });
        true
    });
    if !created {
        return oauth_error(StatusCode::CONFLICT, "exists", "같은 이름의 토큰이 이미 있습니다.");
    }
    state.db.log_audit("SCIM_TOKEN_CREATED", &name, "SYSTEM", "SCIM token created");
    (StatusCode::CREATED, Json(json!({ "name": name, "token": secret, "note": "이 값은 다시 표시되지 않습니다." }))).into_response()
}

pub(crate) async fn scim_token_delete_handler(State(state): State<Arc<AppState>>, Path(name): Path<String>) -> Response {
    let removed = state.db.mutate_config(|cfg| {
        let before = cfg.scim.tokens.len();
        cfg.scim.tokens.retain(|t| !t.name.eq_ignore_ascii_case(&name));
        cfg.scim.tokens.len() != before
    });
    if removed {
        state.db.log_audit("SCIM_TOKEN_REVOKED", &name, "SYSTEM", "SCIM token revoked");
        (StatusCode::OK, Json(json!({ "status": "ok" }))).into_response()
    } else {
        oauth_error(StatusCode::NOT_FOUND, "not_found", "해당 이름의 토큰이 없습니다.")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> mesh_common::ScimConfig {
        mesh_common::ScimConfig {
            assignable_roles: vec!["DEVELOPER".into(), "ADMIN".into()],
            ..Default::default()
        }
    }

    #[test]
    fn scim_can_never_grant_admin_roles() {
        let roles = merge_roles(&cfg(), &[], &["DEVELOPER".into(), "admin".into(), "SUPER_ADMIN".into(), "OTHER".into()]);
        assert_eq!(roles, vec!["USER".to_string(), "DEVELOPER".to_string()]);
    }

    #[test]
    fn roles_set_elsewhere_are_preserved_on_replace() {
        let existing = vec!["USER".to_string(), "ADMIN".to_string(), "SECURITY_MANAGER".to_string(), "DEVELOPER".to_string()];
        let roles = merge_roles(&cfg(), &existing, &[]);
        assert!(roles.contains(&"ADMIN".to_string()) && roles.contains(&"SECURITY_MANAGER".to_string()));
        assert!(!roles.contains(&"DEVELOPER".to_string()), "assignable roles follow the SCIM client");
    }

    #[test]
    fn parses_create_body() {
        let mut u = ScimUser::default();
        let body = json!({
            "userName": "jane", "externalId": "x-1", "name": {"givenName": "Jane", "familyName": "Kim"},
            "emails": [{"value": "j@corp.com", "primary": true}], "active": "false", "password": "pw",
            "roles": [{"value": "DEVELOPER"}], SCIM_ENTERPRISE: {"department": "R&D"}
        });
        let pw = apply_resource(&mut u, &body, &cfg()).unwrap();
        assert_eq!((u.username.as_str(), u.display_name.as_str(), u.email.as_str(), u.department.as_str()), ("jane", "Jane Kim", "j@corp.com", "R&D"));
        assert!(!u.active);
        assert_eq!(pw.as_deref(), Some("pw"));
        assert_eq!(u.external_id.as_deref(), Some("x-1"));
        assert!(apply_resource(&mut ScimUser::default(), &json!({}), &cfg()).is_err());
    }

    #[test]
    fn patch_variants_from_idp_clients() {
        let mut u = ScimUser { username: "jane".into(), active: true, ..Default::default() };
        // Entra style: path + string boolean
        apply_patch(&mut u, &[json!({"op": "Replace", "path": "active", "value": "False"})], &cfg()).unwrap();
        assert!(!u.active);
        // Okta style: no path, object value
        apply_patch(&mut u, &[json!({"op": "replace", "value": {"active": true, "displayName": "J K"}})], &cfg()).unwrap();
        assert!(u.active && u.display_name == "J K");
        apply_patch(&mut u, &[json!({"op": "add", "path": "emails[type eq \"work\"].value", "value": "a@b.c"})], &cfg()).unwrap();
        assert_eq!(u.email, "a@b.c");
        apply_patch(&mut u, &[json!({"op": "remove", "path": "emails"})], &cfg()).unwrap();
        assert_eq!(u.email, "");
        assert!(apply_patch(&mut u, &[json!({"op": "move", "path": "x"})], &cfg()).is_err());
        assert!(apply_patch(&mut u, &[json!({"op": "replace", "path": "userName", "value": ""})], &cfg()).is_err());
    }

    #[test]
    fn privileged_and_foreign_rows_are_protected() {
        let c = mesh_common::ScimConfig::default();
        let admin = ScimUser { id: "EMP-1".into(), roles: vec!["USER".into(), " admin ".into()], ..Default::default() };
        assert!(protected_reason(&admin, &mesh_common::ScimConfig { manage_existing_users: true, ..c.clone() }).is_some());
        let hr_row = ScimUser { id: "EMP-2".into(), roles: vec!["USER".into()], ..Default::default() };
        assert!(protected_reason(&hr_row, &c).is_some(), "rows not created by SCIM are off limits by default");
        assert!(protected_reason(&hr_row, &mesh_common::ScimConfig { manage_existing_users: true, ..c.clone() }).is_none());
        let mine = ScimUser { id: "SCIM-abc".into(), roles: vec!["USER".into()], ..Default::default() };
        assert!(protected_reason(&mine, &c).is_none());
    }

    #[test]
    fn put_without_active_keeps_current_state_and_patch_validates_username() {
        let mut u = ScimUser { username: "x".into(), active: false, ..Default::default() };
        apply_resource(&mut u, &json!({"userName": "x"}), &mesh_common::ScimConfig::default()).unwrap();
        assert!(!u.active, "an omitted `active` must not re-enable a deactivated user");
        let bad = format!("{}", "a".repeat(200));
        assert!(apply_patch(&mut u, &[json!({"op": "replace", "path": "userName", "value": bad})], &mesh_common::ScimConfig::default()).is_err());
    }

    #[test]
    fn filters() {
        assert_eq!(parse_filter("userName eq \"jane\"").unwrap(), ("userName", "jane".to_string()));
        assert_eq!(parse_filter("emails.value EQ \"a\\\"b\"").unwrap(), ("email", "a\"b".to_string()));
        assert!(parse_filter("userName co \"x\"").is_err());
        assert!(parse_filter("userName eq jane").is_err());
        assert!(parse_filter("password eq \"x\"").is_err());
    }
}

// ---- Bulk (RFC 7644 §3.7) ----------------------------------------------------------------------

/// Replaces `bulkId:<id>` references in every string of `v` with the id of the resource that operation created.
fn resolve_bulk_refs(v: &mut Value, created: &std::collections::HashMap<String, String>) -> Result<(), String> {
    match v {
        Value::String(s) => {
            // every occurrence, left to right (a created id never contains "bulkId:")
            while let Some(i) = s.find("bulkId:") {
                let key = s[i + 7..].split(|c: char| c == '/' || c == '"' || c.is_whitespace()).next().unwrap_or("").to_string();
                let id = created.get(&key).ok_or_else(|| format!("bulkId '{}' does not refer to an earlier successful POST", key))?;
                *s = format!("{}{}{}", &s[..i], id, &s[i + 7 + key.len()..]);
            }
            Ok(())
        }
        Value::Array(a) => a.iter_mut().try_for_each(|x| resolve_bulk_refs(x, created)),
        Value::Object(m) => m.values_mut().try_for_each(|x| resolve_bulk_refs(x, created)),
        _ => Ok(()),
    }
}

async fn split_response(resp: Response) -> (u16, Option<String>, Value) {
    let status = resp.status().as_u16();
    let location = resp.headers().get(header::LOCATION).and_then(|v| v.to_str().ok()).map(str::to_string);
    let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024).await.unwrap_or_default();
    (status, location, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

/// `POST /scim/v2/Bulk` — several Users/Groups operations in one request, run in order (not atomic). Each operation
/// goes through exactly the same handler (validation, protection rules, audit) as its single-resource endpoint.
/// `bulkId:<id>` references to resources created earlier in the same request are resolved; forward references are
/// reported as a 409 for that operation.
pub(crate) async fn scim_bulk(
    State(state): State<Arc<AppState>>,
    axum::Extension(caller): axum::Extension<ScimCaller>,
    Json(body): Json<Value>,
) -> Response {
    let too_big = serde_json::to_vec(&body).map(|b| b.len() > BULK_MAX_PAYLOAD).unwrap_or(true);
    if too_big {
        return scim_error(StatusCode::PAYLOAD_TOO_LARGE, Some("tooMany"), "bulk payload exceeds maxPayloadSize");
    }
    if !body.get("schemas").and_then(|s| s.as_array()).map(|a| a.iter().any(|x| x.as_str() == Some(SCIM_BULK_REQUEST))).unwrap_or(false) {
        return scim_error(StatusCode::BAD_REQUEST, Some("invalidSyntax"), "BulkRequest schema required");
    }
    let Some(ops) = body.get("Operations").and_then(|o| o.as_array()) else {
        return scim_error(StatusCode::BAD_REQUEST, Some("invalidSyntax"), "Operations array required");
    };
    if ops.len() > BULK_MAX_OPERATIONS {
        return scim_error(StatusCode::PAYLOAD_TOO_LARGE, Some("tooMany"), &format!("at most {} operations per request", BULK_MAX_OPERATIONS));
    }
    let fail_on_errors = body.get("failOnErrors").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
    let mut seen_ids = std::collections::HashSet::new();
    for op in ops {
        if let Some(b) = op.get("bulkId").and_then(|b| b.as_str()) {
            if !seen_ids.insert(b.to_string()) {
                return scim_error(StatusCode::BAD_REQUEST, Some("invalidValue"), &format!("duplicate bulkId '{}'", b));
            }
        }
    }

    let mut created: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut results: Vec<Value> = Vec::new();
    let mut errors = 0usize;
    for op in ops {
        if fail_on_errors > 0 && errors >= fail_on_errors {
            break;
        }
        let method = op.get("method").and_then(|m| m.as_str()).unwrap_or("").to_ascii_uppercase();
        let bulk_id = op.get("bulkId").and_then(|b| b.as_str()).map(str::to_string);
        let fail = |status: StatusCode, scim_type: &str, detail: &str| -> (u16, Option<String>, Value) {
            (
                status.as_u16(),
                None,
                json!({ "schemas": [SCIM_ERROR], "status": status.as_u16().to_string(), "scimType": scim_type, "detail": detail }),
            )
        };
        let outcome: (u16, Option<String>, Value) = 'op: {
            if !matches!(method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE") {
                break 'op fail(StatusCode::BAD_REQUEST, "invalidSyntax", "method must be POST, PUT, PATCH or DELETE");
            }
            if method == "POST" && bulk_id.is_none() {
                break 'op fail(StatusCode::BAD_REQUEST, "invalidSyntax", "bulkId is required for POST");
            }
            let mut path = op.get("path").and_then(|p| p.as_str()).unwrap_or("").to_string();
            let mut data = op.get("data").cloned().unwrap_or(Value::Null);
            let resolved = (|| {
                let mut p = Value::String(path.clone());
                resolve_bulk_refs(&mut p, &created)?;
                path = p.as_str().unwrap_or("").to_string();
                resolve_bulk_refs(&mut data, &created)
            })();
            if let Err(e) = resolved {
                break 'op fail(StatusCode::CONFLICT, "invalidValue", &e);
            }
            let segs: Vec<&str> = path.trim_matches('/').split('/').filter(|s| !s.is_empty()).collect();
            let (kind, id) = match segs.as_slice() {
                [k @ ("Users" | "Groups")] => (*k, None),
                [k @ ("Users" | "Groups"), id] => (*k, Some((*id).to_string())),
                _ => break 'op fail(StatusCode::BAD_REQUEST, "invalidPath", "path must be /Users, /Users/{id}, /Groups or /Groups/{id}"),
            };
            if (method == "POST") != id.is_none() {
                break 'op fail(StatusCode::BAD_REQUEST, "invalidPath", if method == "POST" { "POST path must be the collection" } else { "path must include the resource id" });
            }
            let (st, ca) = (State(Arc::clone(&state)), axum::Extension(caller.clone()));
            let resp = match (kind, method.as_str(), id) {
                ("Users", "POST", None) => scim_create_user(st, ca, Json(data)).await,
                ("Users", "PUT", Some(id)) => scim_replace_user(st, ca, Path(id), Json(data)).await,
                ("Users", "PATCH", Some(id)) => scim_patch_user(st, ca, Path(id), Json(data)).await,
                ("Users", "DELETE", Some(id)) => scim_delete_user(st, ca, Path(id)).await,
                ("Groups", "POST", None) => scim_create_group(st, ca, Json(data)).await,
                ("Groups", "PUT", Some(id)) => scim_replace_group(st, ca, Path(id), Json(data)).await,
                ("Groups", "PATCH", Some(id)) => scim_patch_group(st, ca, Path(id), Json(data)).await,
                ("Groups", "DELETE", Some(id)) => scim_delete_group(st, ca, Path(id)).await,
                _ => break 'op fail(StatusCode::BAD_REQUEST, "invalidSyntax", "unsupported operation"),
            };
            let (status, location, resp_body) = split_response(resp).await;
            if status < 300 && method == "POST" {
                if let (Some(b), Some(new_id)) = (bulk_id.as_ref(), resp_body.get("id").and_then(|i| i.as_str())) {
                    created.insert(b.clone(), new_id.to_string());
                }
            }
            (status, location, resp_body)
        };
        let (status, location, resp_body) = outcome;
        let ok = status < 300;
        if !ok {
            errors += 1;
        }
        let mut entry = json!({ "method": method, "status": status.to_string() });
        if let Some(b) = bulk_id {
            entry["bulkId"] = json!(b);
        }
        if let Some(l) = location {
            entry["location"] = json!(l);
        }
        if !ok {
            entry["response"] = resp_body;
        }
        results.push(entry);
    }
    scim_json(StatusCode::OK, json!({ "schemas": [SCIM_BULK_RESPONSE], "Operations": results }))
}
