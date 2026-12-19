//! Multi-tenant (multi-realm) mode: one process and listener serving several fully isolated SSO instances,
//! selected by the request's `Host` header.
//!
//! Each tenant has its **own** config file, user/admin database, signing keys (hence its own JWKS and
//! issuer), session store namespace, admin accounts, SAML/SCIM/OIDC settings and event hub — nothing is shared
//! but the process. Tokens from one tenant never verify at another (different keys and `iss`).
//!
//! Start with `--tenants tenants.json` (or `SUMUNJANG_SSO_TENANTS`):
//! `{"tenants":[{"id":"acme","hosts":["sso.acme.com"],"issuer":"https://sso.acme.com",
//!   "config_path":"data/acme/sso-config.json","db_path":"data/acme/sso.db","key_dir":"data/acme/keys"}]}`

use axum::{
    extract::{Request, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use serde::Deserialize;
use std::{collections::{HashMap, HashSet}, path::{Path, PathBuf}, sync::{Arc, Mutex, RwLock}};
use tower::ServiceExt;

#[derive(Debug, Deserialize)]
struct TenantsFile {
    tenants: Vec<RawTenant>,
}

#[derive(Debug, Deserialize)]
struct RawTenant {
    id: String,
    hosts: Vec<String>,
    issuer: String,
    config_path: PathBuf,
    #[serde(default)]
    db_path: Option<String>,
    key_dir: PathBuf,
}

#[derive(Debug, Clone)]
pub struct Tenant {
    pub id: String,
    /// lower-case host names (no port)
    pub hosts: Vec<String>,
    pub issuer: String,
    pub config_path: PathBuf,
    pub db_path: Option<String>,
    pub key_dir: PathBuf,
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 32 && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Parses and validates the tenant list: unique ids/hosts and **no shared storage paths** (sharing a key
/// directory, database or config file would silently merge two tenants).
pub fn parse_tenants(json: &str) -> anyhow::Result<Vec<Tenant>> {
    let file: TenantsFile = serde_json::from_str(json)?;
    anyhow::ensure!(!file.tenants.is_empty(), "tenants list is empty");
    let (mut ids, mut hosts, mut paths) = (HashSet::new(), HashSet::new(), HashSet::new());
    let mut out = Vec::new();
    for t in file.tenants {
        anyhow::ensure!(valid_id(&t.id), "invalid tenant id '{}' (use a-z, 0-9, '-', max 32 chars)", t.id);
        anyhow::ensure!(ids.insert(t.id.clone()), "duplicate tenant id '{}'", t.id);
        anyhow::ensure!(!t.hosts.is_empty(), "tenant '{}' has no hosts", t.id);
        anyhow::ensure!(
            t.issuer.starts_with("https://") || t.issuer.starts_with("http://"),
            "tenant '{}': issuer must be an absolute URL",
            t.id
        );
        let mut tenant_hosts = Vec::new();
        for h in &t.hosts {
            let h = h.trim().to_ascii_lowercase();
            anyhow::ensure!(!h.is_empty() && !h.contains('/') && !h.contains(':'), "tenant '{}': host '{}' must be a bare host name", t.id, h);
            anyhow::ensure!(hosts.insert(h.clone()), "host '{}' is assigned to more than one tenant", h);
            tenant_hosts.push(h);
        }
        let mut claim = |kind: &str, p: String| -> anyhow::Result<()> {
            anyhow::ensure!(paths.insert((kind.to_string(), p.clone())), "tenant '{}': {} '{}' is already used by another tenant", t.id, kind, p);
            Ok(())
        };
        claim("config_path", t.config_path.to_string_lossy().to_string())?;
        claim("key_dir", t.key_dir.to_string_lossy().to_string())?;
        // A missing db_path would fall back to process-wide defaults (env / in-memory) that tenants could share.
        let db = t.db_path.clone().filter(|d| !d.trim().is_empty());
        let db = db.ok_or_else(|| anyhow::anyhow!("tenant '{}': db_path is required", t.id))?;
        claim("db_path", db)?;
        out.push(Tenant {
            id: t.id,
            hosts: tenant_hosts,
            issuer: t.issuer.trim_end_matches('/').to_string(),
            config_path: t.config_path,
            db_path: t.db_path,
            key_dir: t.key_dir,
        });
    }
    Ok(out)
}

/// Request host without port / brackets, lower-cased.
pub fn request_host(host_header: &str) -> String {
    let h = host_header.trim();
    let h = if let Some(rest) = h.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        h.split(':').next().unwrap_or("")
    };
    h.to_ascii_lowercase()
}

/// Builds one tenant instance (state + router). Provided by `main` so this module stays independent of it.
pub type BuildFuture = std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<(Arc<crate::AppState>, Router)>> + Send>>;
pub type Builder = Arc<dyn Fn(Tenant, Option<String>) -> BuildFuture + Send + Sync>;

struct Running {
    tenant: Tenant,
    state: Arc<crate::AppState>,
}

/// The live tenant table. Hosts map to routers behind a lock, so tenants can be added and removed while the
/// process keeps serving the others (no restart, no dropped connections).
pub struct Registry {
    running: RwLock<Vec<Running>>,
    by_host: RwLock<HashMap<String, Router>>,
    routers: RwLock<HashMap<String, Router>>,
    file: PathBuf,
    data_root: Option<PathBuf>,
    platform_token: Option<String>,
    platform_hosts: Vec<String>,
    builder: Builder,
    failures: Mutex<HashMap<String, (u32, std::time::Instant)>>,
}

const PLATFORM_FAILS_PER_MINUTE: u32 = 10;

fn json_resp(status: StatusCode, v: serde_json::Value) -> Response {
    (status, Json(v)).into_response()
}

fn err(status: StatusCode, code: &str, msg: &str) -> Response {
    json_resp(status, serde_json::json!({ "error": code, "error_description": msg }))
}

impl Registry {
    /// Loads the tenants file, starts every tenant and returns the registry.
    pub async fn start(file: &Path, builder: Builder) -> anyhow::Result<Arc<Registry>> {
        let raw = std::fs::read_to_string(file).map_err(|e| anyhow::anyhow!("cannot read tenants file {:?}: {}", file, e))?;
        let tenants = parse_tenants(&raw)?;
        let extra: serde_json::Value = serde_json::from_str(&raw)?;
        let data_root = extra.get("data_root").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()).map(PathBuf::from);
        let platform_hosts: Vec<String> = extra
            .get("platform_hosts")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|h| h.as_str()).map(|h| h.trim().to_ascii_lowercase()).collect())
            .unwrap_or_default();
        let token = std::env::var("SUMUNJANG_SSO_PLATFORM_TOKEN")
            .ok()
            .or_else(|| extra.get("platform_admin_token").and_then(|v| v.as_str()).map(str::to_string))
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty());
        if let Some(t) = &token {
            anyhow::ensure!(t.len() >= 24, "platform admin token must be at least 24 characters (openssl rand -hex 24)");
        }
        let reg = Arc::new(Registry {
            running: RwLock::new(Vec::new()),
            by_host: RwLock::new(HashMap::new()),
            routers: RwLock::new(HashMap::new()),
            file: file.to_path_buf(),
            data_root,
            platform_token: token,
            platform_hosts,
            builder,
            failures: Mutex::new(HashMap::new()),
        });
        for t in tenants {
            reg.attach(t, None).await?;
        }
        Ok(reg)
    }

    async fn attach(&self, t: Tenant, admin_password: Option<String>) -> anyhow::Result<()> {
        let (state, router) = (self.builder)(t.clone(), admin_password).await?;
        {
            let mut hosts = self.by_host.write().unwrap();
            for h in &t.hosts {
                hosts.insert(h.clone(), router.clone());
            }
        }
        self.routers.write().unwrap().insert(t.id.clone(), router);
        self.running.write().unwrap().push(Running { tenant: t, state });
        Ok(())
    }

    pub fn states(&self) -> Vec<Arc<crate::AppState>> {
        self.running.read().unwrap().iter().map(|r| Arc::clone(&r.state)).collect()
    }

    pub fn count(&self) -> usize {
        self.running.read().unwrap().len()
    }

    /// Rewrites the tenants file (atomically) from the live table, keeping unknown keys of the file as they were.
    fn persist(&self) -> anyhow::Result<()> {
        let raw = std::fs::read_to_string(&self.file).unwrap_or_else(|_| "{}".to_string());
        let mut doc: serde_json::Value = serde_json::from_str(&raw).unwrap_or_else(|_| serde_json::json!({}));
        let list: Vec<serde_json::Value> = self
            .running
            .read()
            .unwrap()
            .iter()
            .map(|r| {
                serde_json::json!({
                    "id": r.tenant.id, "hosts": r.tenant.hosts, "issuer": r.tenant.issuer,
                    "config_path": r.tenant.config_path, "db_path": r.tenant.db_path, "key_dir": r.tenant.key_dir,
                })
            })
            .collect();
        doc["tenants"] = serde_json::Value::Array(list);
        let tmp = self.file.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(&doc)?)?;
        std::fs::rename(&tmp, &self.file)?;
        Ok(())
    }

    fn describe(r: &Running) -> serde_json::Value {
        serde_json::json!({ "id": r.tenant.id, "hosts": r.tenant.hosts, "issuer": r.tenant.issuer, "data_dir": r.tenant.key_dir.parent().map(|p| p.to_string_lossy().to_string()) })
    }

    // ---- request handling ----

    async fn handle(self: &Arc<Self>, req: Request) -> Response {
        let host = req.headers().get(header::HOST).and_then(|v| v.to_str().ok()).map(request_host).unwrap_or_default();
        if req.uri().path().starts_with("/platform/") {
            return self.platform(host, req).await;
        }
        let router = self.by_host.read().unwrap().get(&host).cloned();
        match router {
            // The inner router keeps the connection info extension, so per-tenant handlers see the real peer.
            Some(router) => router.oneshot(req).await.unwrap_or_else(|never| match never {}),
            None => (StatusCode::NOT_FOUND, "unknown host").into_response(),
        }
    }

    fn rate_limited(&self, ip: &str) -> bool {
        let mut f = self.failures.lock().unwrap();
        let e = f.entry(ip.to_string()).or_insert((0, std::time::Instant::now()));
        if e.1.elapsed() > std::time::Duration::from_secs(60) {
            *e = (0, std::time::Instant::now());
        }
        e.0 >= PLATFORM_FAILS_PER_MINUTE
    }

    fn note_failure(&self, ip: &str) {
        let mut f = self.failures.lock().unwrap();
        let e = f.entry(ip.to_string()).or_insert((0, std::time::Instant::now()));
        e.0 += 1;
    }

    async fn platform(self: &Arc<Self>, host: String, req: Request) -> Response {
        // Disabled unless a platform token is configured (and, if platform_hosts is set, only on those hosts).
        let Some(token) = self.platform_token.clone() else {
            return (StatusCode::NOT_FOUND, "unknown host").into_response();
        };
        if !self.platform_hosts.is_empty() && !self.platform_hosts.contains(&host) {
            return (StatusCode::NOT_FOUND, "unknown host").into_response();
        }
        let ip = req
            .extensions()
            .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
            .map(|c| c.0.ip().to_string())
            .unwrap_or_default();
        if self.rate_limited(&ip) {
            return err(StatusCode::TOO_MANY_REQUESTS, "too_many_attempts", "인증 실패가 너무 많습니다. 잠시 후 다시 시도하세요.");
        }
        let presented = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|h| h.strip_prefix("Bearer "))
            .map(str::trim)
            .unwrap_or("");
        if !mesh_common::secrets_equal(presented, &token) {
            self.note_failure(&ip);
            let mut r = err(StatusCode::UNAUTHORIZED, "invalid_token", "플랫폼 관리자 토큰이 필요합니다.");
            r.headers_mut().insert(header::WWW_AUTHENTICATE, header::HeaderValue::from_static("Bearer"));
            return r;
        }
        let method = req.method().clone();
        let path = req.uri().path().trim_end_matches('/').to_string();
        let segs: Vec<&str> = path.trim_start_matches("/platform/v1/").split('/').collect();
        let body = axum::body::to_bytes(req.into_body(), 64 * 1024).await.unwrap_or_default();
        match (method.as_str(), segs.as_slice()) {
            ("GET", ["tenants"]) => {
                let list: Vec<serde_json::Value> = self.running.read().unwrap().iter().map(Self::describe).collect();
                json_resp(StatusCode::OK, serde_json::json!({ "tenants": list }))
            }
            ("POST", ["tenants"]) => self.create(&body).await,
            ("PUT", ["tenants", id, "hosts"]) => self.set_hosts(id, &body),
            ("DELETE", ["tenants", id]) => self.remove(id),
            _ => err(StatusCode::NOT_FOUND, "not_found", "unknown platform endpoint"),
        }
    }

    async fn create(self: &Arc<Self>, body: &[u8]) -> Response {
        #[derive(Deserialize)]
        struct Req {
            id: String,
            hosts: Vec<String>,
            issuer: String,
            #[serde(default)]
            admin_password: Option<String>,
        }
        let Ok(req) = serde_json::from_slice::<Req>(body) else {
            return err(StatusCode::BAD_REQUEST, "invalid_request", "JSON body {id, hosts[], issuer, admin_password?} required");
        };
        let Some(root) = self.data_root.clone() else {
            return err(StatusCode::BAD_REQUEST, "no_data_root", "tenants 파일에 data_root가 없어 API로 테넌트를 만들 수 없습니다.");
        };
        if !valid_id(&req.id) {
            return err(StatusCode::BAD_REQUEST, "invalid_id", "id는 a-z, 0-9, '-' (최대 32자)여야 합니다.");
        }
        // Storage lives under data_root/<id> only: the API never accepts caller-chosen paths.
        let dir = root.join(&req.id);
        let candidate = serde_json::json!({ "tenants": [{
            "id": req.id, "hosts": req.hosts, "issuer": req.issuer,
            "config_path": dir.join("sso-config.json"), "db_path": dir.join("sso.db").to_string_lossy(), "key_dir": dir.join("keys"),
        }] });
        let mut all: Vec<Tenant> = self.running.read().unwrap().iter().map(|r| r.tenant.clone()).collect();
        let new_t = match parse_tenants(&candidate.to_string()) {
            Ok(mut v) => v.remove(0),
            Err(e) => return err(StatusCode::BAD_REQUEST, "invalid_tenant", &e.to_string()),
        };
        // Collision check against the live tenants (ids, hosts, paths) using the same validator as startup.
        all.push(new_t.clone());
        let combined = serde_json::json!({ "tenants": all.iter().map(|t| serde_json::json!({
            "id": t.id, "hosts": t.hosts, "issuer": t.issuer, "config_path": t.config_path, "db_path": t.db_path, "key_dir": t.key_dir })).collect::<Vec<_>>() });
        if let Err(e) = parse_tenants(&combined.to_string()) {
            return err(StatusCode::CONFLICT, "conflict", &e.to_string());
        }
        let (password, generated) = match req.admin_password.filter(|p| !p.is_empty()) {
            Some(p) if p.len() >= 12 => (p, false),
            Some(_) => return err(StatusCode::BAD_REQUEST, "weak_password", "admin_password는 12자 이상이어야 합니다."),
            None => (mesh_common::generate_random_secret()[..20].to_string(), true),
        };
        if dir.exists() {
            return err(StatusCode::CONFLICT, "conflict", "그 id의 데이터 디렉터리가 이미 있습니다(삭제된 테넌트의 데이터일 수 있음). 수동으로 확인하세요.");
        }
        if let Err(e) = std::fs::create_dir_all(&dir) {
            return err(StatusCode::INTERNAL_SERVER_ERROR, "io_error", &format!("디렉터리를 만들 수 없습니다: {}", e));
        }
        if let Err(e) = self.attach(new_t.clone(), Some(password.clone())).await {
            let _ = std::fs::remove_dir_all(&dir);
            return err(StatusCode::INTERNAL_SERVER_ERROR, "start_failed", &e.to_string());
        }
        if let Err(e) = self.persist() {
            tracing::error!("tenant '{}' is running but the tenants file could not be updated: {}", new_t.id, e);
        }
        tracing::info!("🏢 Tenant '{}' added at runtime for hosts {:?}", new_t.id, new_t.hosts);
        let mut out = serde_json::json!({ "tenant": { "id": new_t.id, "hosts": new_t.hosts, "issuer": new_t.issuer }, "admin_user": "admin" });
        if generated {
            out["initial_admin_password"] = serde_json::json!(password);
            out["note"] = serde_json::json!("초기 비밀번호는 이 응답에만 표시됩니다. 첫 로그인 시 변경해야 합니다.");
        }
        json_resp(StatusCode::CREATED, out)
    }

    fn set_hosts(&self, id: &str, body: &[u8]) -> Response {
        #[derive(Deserialize)]
        struct Req {
            hosts: Vec<String>,
        }
        let Ok(req) = serde_json::from_slice::<Req>(body) else {
            return err(StatusCode::BAD_REQUEST, "invalid_request", "JSON body {hosts[]} required");
        };
        let hosts: Vec<String> = req.hosts.iter().map(|h| h.trim().to_ascii_lowercase()).collect();
        if hosts.is_empty() || hosts.iter().any(|h| h.is_empty() || h.contains('/') || h.contains(':')) {
            return err(StatusCode::BAD_REQUEST, "invalid_hosts", "hosts는 포트 없는 호스트명이어야 하며 비어 있을 수 없습니다.");
        }
        let mut running = self.running.write().unwrap();
        let taken: HashSet<String> = running.iter().filter(|r| r.tenant.id != id).flat_map(|r| r.tenant.hosts.clone()).collect();
        if let Some(h) = hosts.iter().find(|h| taken.contains(*h)) {
            return err(StatusCode::CONFLICT, "conflict", &format!("host '{}' is assigned to another tenant", h));
        }
        let Some(r) = running.iter_mut().find(|r| r.tenant.id == id) else {
            return err(StatusCode::NOT_FOUND, "not_found", "no such tenant");
        };
        let Some(router) = self.routers.read().unwrap().get(id).cloned() else {
            return err(StatusCode::NOT_FOUND, "not_found", "no such tenant");
        };
        {
            let mut map = self.by_host.write().unwrap();
            for old in &r.tenant.hosts {
                map.remove(old);
            }
            for h in &hosts {
                map.insert(h.clone(), router.clone());
            }
        }
        r.tenant.hosts = hosts;
        let out = Self::describe(r);
        drop(running);
        let _ = self.persist();
        json_resp(StatusCode::OK, serde_json::json!({ "tenant": out }))
    }

    /// Takes a tenant out of service: its hosts stop answering at once, its background work ends and its audit
    /// queue is flushed. **Data on disk is left untouched** (delete the directory yourself once you are sure).
    fn remove(&self, id: &str) -> Response {
        let removed = {
            let mut running = self.running.write().unwrap();
            running.iter().position(|r| r.tenant.id == id).map(|i| running.remove(i))
        };
        let Some(r) = removed else {
            return err(StatusCode::NOT_FOUND, "not_found", "no such tenant");
        };
        {
            let mut map = self.by_host.write().unwrap();
            for h in &r.tenant.hosts {
                map.remove(h);
            }
        }
        self.routers.write().unwrap().remove(id);
        r.state.stopped.store(true, std::sync::atomic::Ordering::Relaxed);
        r.state.db.checkpoint_on_shutdown();
        let _ = self.persist();
        tracing::info!("🏢 Tenant '{}' removed from service (data kept on disk)", id);
        json_resp(StatusCode::OK, serde_json::json!({ "status": "removed", "id": id, "data_kept": true }))
    }
}

async fn dispatch(State(reg): State<Arc<Registry>>, req: Request) -> Response {
    reg.handle(req).await
}

/// Top-level router: `/healthz` answers for the process; `/platform/v1/*` is the platform admin API (needs the
/// platform token); everything else is routed by `Host`.
pub fn dispatcher(reg: Arc<Registry>) -> Router {
    let health = Arc::clone(&reg);
    Router::new()
        .route(
            "/healthz",
            get(move || {
                let r = Arc::clone(&health);
                async move { Json(serde_json::json!({ "status": "ok", "tenants": r.count() })) }
            }),
        )
        .fallback(dispatch)
        .with_state(reg)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(extra: &str) -> String {
        format!(
            r#"{{"tenants":[{{"id":"acme","hosts":["SSO.Acme.com"],"issuer":"https://sso.acme.com/","config_path":"a/cfg.json","db_path":"a/db","key_dir":"a/keys"}}{}]}}"#,
            extra
        )
    }

    #[test]
    fn parses_and_normalises() {
        let t = parse_tenants(&file("")).unwrap();
        assert_eq!(t[0].hosts, vec!["sso.acme.com".to_string()]);
        assert_eq!(t[0].issuer, "https://sso.acme.com");
    }

    #[test]
    fn rejects_collisions() {
        let other = |id: &str, host: &str, cfg: &str, key: &str, db: &str| {
            format!(
                r#",{{"id":"{}","hosts":["{}"],"issuer":"https://{}","config_path":"{}","db_path":"{}","key_dir":"{}"}}"#,
                id, host, host, cfg, db, key
            )
        };
        assert!(parse_tenants(&file(&other("b", "b.com", "b/c", "b/k", "b/d"))).is_ok());
        assert!(parse_tenants(&file(&other("acme", "b.com", "b/c", "b/k", "b/d"))).is_err(), "dup id");
        assert!(parse_tenants(&file(&other("b", "sso.acme.com", "b/c", "b/k", "b/d"))).is_err(), "dup host");
        assert!(parse_tenants(&file(&other("b", "b.com", "a/cfg.json", "b/k", "b/d"))).is_err(), "shared config");
        assert!(parse_tenants(&file(&other("b", "b.com", "b/c", "a/keys", "b/d"))).is_err(), "shared key dir");
        assert!(parse_tenants(&file(&other("b", "b.com", "b/c", "b/k", "a/db"))).is_err(), "shared db");
        assert!(parse_tenants(&file(&other("B_!", "b.com", "b/c", "b/k", "b/d"))).is_err(), "bad id");
        assert!(parse_tenants(&file(&other("b", "b.com:8080", "b/c", "b/k", "b/d"))).is_err(), "host with port");
        assert!(parse_tenants(r#"{"tenants":[]}"#).is_err());
        assert!(parse_tenants(r#"{"tenants":[{"id":"a","hosts":["a.com"],"issuer":"https://a.com","config_path":"c","key_dir":"k"}]}"#).is_err(), "db_path required");
    }

    #[test]
    fn host_header_parsing() {
        assert_eq!(request_host("SSO.Acme.com:8443"), "sso.acme.com");
        assert_eq!(request_host("[::1]:4000"), "::1");
        assert_eq!(request_host("localhost"), "localhost");
        assert_eq!(request_host(""), "");
    }
}
