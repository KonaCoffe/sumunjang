//! Brute-force protection: per-account lockout, per-IP throttling and the admin unlock API.
//!
//! - Account lockout is keyed by `scope:username` (`admin` / `user`), independent of the source IP.
//!   Unknown usernames are tracked the same way, so lockouts do not reveal which accounts exist.
//! - IP throttling counts failed login *responses* (401) on the login routes via `login_ip_guard_mw`.
//! - Counters and locks live in the session store (`store.rs`): in-process by default, shared across
//!   instances with the Redis backend. If the store is unreachable the guard fails open (logged) —
//!   logins themselves need the same store and fail closed with 503.

use super::*;
use mesh_common::LoginProtectionConfig;

/// Returned (via `anyhow` downcast) when an account is locked.
#[derive(Debug)]
pub(crate) struct AccountLocked {
    pub retry_after_secs: u64,
}

impl std::fmt::Display for AccountLocked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "로그인 시도가 너무 많아 계정이 일시 잠겼습니다. {}초 후 다시 시도해 주세요.",
            self.retry_after_secs
        )
    }
}

impl std::error::Error for AccountLocked {}

#[derive(Serialize)]
pub(crate) struct LockInfo {
    pub scope: String,
    pub key: String,
    pub failures: u32,
    pub locked: bool,
    pub retry_after_secs: u64,
}

pub(crate) struct LoginGuard {
    store: Arc<SessionStore>,
}

fn warn_open<T>(r: anyhow::Result<T>, default: T) -> T {
    r.unwrap_or_else(|e| {
        warn!("login guard store error (failing open): {}", e);
        default
    })
}

impl LoginGuard {
    pub(crate) fn new(store: Arc<SessionStore>) -> Self {
        Self { store }
    }

    fn account_key(scope: &str, username: &str) -> String {
        format!("account:{}:{}", scope, username.trim().to_ascii_lowercase())
    }

    fn ip_key(ip: &str) -> String {
        format!("ip:{}", ip)
    }

    async fn check(&self, key: &str) -> Result<(), u64> {
        match warn_open(self.store.guard_locked(key).await, None) {
            Some(secs) => Err(secs),
            None => Ok(()),
        }
    }

    /// `Err(retry_after_secs)` while the account is locked.
    pub(crate) async fn check_account(&self, cfg: &LoginProtectionConfig, scope: &str, username: &str) -> Result<(), u64> {
        if !cfg.enabled {
            return Ok(());
        }
        self.check(&Self::account_key(scope, username)).await
    }

    /// Records a failed attempt; `Some(lockout_secs)` means the account was just locked.
    pub(crate) async fn account_failed(&self, cfg: &LoginProtectionConfig, scope: &str, username: &str) -> Option<u64> {
        if !cfg.enabled {
            return None;
        }
        warn_open(
            self.store
                .guard_failed(&Self::account_key(scope, username), cfg.max_failures, cfg.failure_window_secs, cfg.lockout_secs)
                .await,
            None,
        )
    }

    pub(crate) async fn account_succeeded(&self, scope: &str, username: &str) {
        warn_open(self.store.guard_clear(&Self::account_key(scope, username)).await, false);
    }

    pub(crate) async fn check_ip(&self, cfg: &LoginProtectionConfig, ip: &str) -> Result<(), u64> {
        if !cfg.enabled {
            return Ok(());
        }
        self.check(&Self::ip_key(ip)).await
    }

    pub(crate) async fn ip_failed(&self, cfg: &LoginProtectionConfig, ip: &str) -> Option<u64> {
        if !cfg.enabled {
            return None;
        }
        warn_open(
            self.store
                .guard_failed(&Self::ip_key(ip), cfg.ip_max_failures, cfg.failure_window_secs, cfg.lockout_secs)
                .await,
            None,
        )
    }

    /// Locked or recently failing entries, for the admin console.
    pub(crate) async fn list(&self) -> Vec<LockInfo> {
        let mut out: Vec<LockInfo> = warn_open(self.store.guard_list().await, Vec::new())
            .into_iter()
            .filter_map(|e| {
                let (scope, key) = e.key.split_once(':')?;
                Some(LockInfo {
                    scope: scope.to_string(),
                    key: key.to_string(),
                    failures: e.failures,
                    locked: e.retry_after_secs.is_some(),
                    retry_after_secs: e.retry_after_secs.unwrap_or(0),
                })
            })
            .collect();
        out.sort_by(|a, b| b.locked.cmp(&a.locked).then(a.key.cmp(&b.key)));
        out
    }

    /// Clears one entry. `scope`: `account` (key like `admin:alice` / `user:bob`) or `ip`.
    pub(crate) async fn unlock(&self, scope: &str, key: &str) -> bool {
        let full = match scope {
            "account" => format!("account:{}", key.trim().to_ascii_lowercase()),
            "ip" => Self::ip_key(key.trim()),
            _ => return false,
        };
        warn_open(self.store.guard_clear(&full).await, false)
    }
}

pub(crate) fn locked_response(retry_after_secs: u64) -> Response {
    let mut resp = oauth_error(
        StatusCode::TOO_MANY_REQUESTS,
        "too_many_attempts",
        &AccountLocked { retry_after_secs }.to_string(),
    );
    if let Ok(v) = header::HeaderValue::from_str(&retry_after_secs.to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, v);
    }
    resp
}

fn guard_client_ip(cfg: &LoginProtectionConfig, headers: &HeaderMap, peer: SocketAddr) -> String {
    extract_client_ip(headers, peer, cfg)
}

/// Middleware for login routes: rejects throttled IPs and counts failed (401) responses per IP.
pub(crate) async fn login_ip_guard_mw(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let cfg = state.db.current_config().login_protection;
    if !cfg.enabled {
        return next.run(req).await;
    }
    let ip = guard_client_ip(&cfg, req.headers(), peer);
    if let Err(retry) = state.login_guard.check_ip(&cfg, &ip).await {
        return locked_response(retry);
    }
    let resp = next.run(req).await;
    if resp.status() == StatusCode::UNAUTHORIZED {
        if state.login_guard.ip_failed(&cfg, &ip).await.is_some() {
            warn!("🚫 IP {} throttled after repeated failed logins", ip);
            state.db.log_audit("IP_THROTTLED", &ip, "SYSTEM", "Too many failed login responses from this IP");
        }
    }
    resp
}

pub(crate) async fn list_locks_handler(State(state): State<Arc<AppState>>) -> Json<Vec<LockInfo>> {
    Json(state.login_guard.list().await)
}

#[derive(Deserialize)]
pub(crate) struct UnlockRequest {
    scope: String,
    key: String,
}

pub(crate) async fn unlock_handler(State(state): State<Arc<AppState>>, Json(req): Json<UnlockRequest>) -> Response {
    if state.login_guard.unlock(&req.scope, &req.key).await {
        state.db.log_audit("LOCK_RELEASED", "ADMIN", &req.key, &format!("scope={}", req.scope));
        (StatusCode::OK, Json(json!({ "status": "ok" }))).into_response()
    } else {
        oauth_error(StatusCode::NOT_FOUND, "not_found", "해당 잠금 항목이 없습니다.")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guard() -> LoginGuard {
        LoginGuard::new(Arc::new(SessionStore::memory()))
    }

    fn cfg() -> LoginProtectionConfig {
        LoginProtectionConfig {
            max_failures: 3,
            ..LoginProtectionConfig::default()
        }
    }

    #[tokio::test]
    async fn locks_after_max_failures_and_unlocks() {
        let g = guard();
        let c = cfg();
        assert!(g.check_account(&c, "user", "Bob").await.is_ok());
        assert!(g.account_failed(&c, "user", "bob").await.is_none());
        assert!(g.account_failed(&c, "user", "BOB").await.is_none());
        assert_eq!(g.account_failed(&c, "user", "bob").await, Some(c.lockout_secs));
        assert!(g.check_account(&c, "user", "bob").await.is_err());
        // other scope / other user unaffected
        assert!(g.check_account(&c, "admin", "bob").await.is_ok());
        assert!(g.check_account(&c, "user", "alice").await.is_ok());
        assert!(g.list().await.iter().any(|l| l.scope == "account" && l.key == "user:bob" && l.locked));
        assert!(g.unlock("account", "user:bob").await);
        assert!(g.check_account(&c, "user", "bob").await.is_ok());
    }

    #[tokio::test]
    async fn success_resets_counter() {
        let g = guard();
        let c = cfg();
        g.account_failed(&c, "user", "bob").await;
        g.account_failed(&c, "user", "bob").await;
        g.account_succeeded("user", "bob").await;
        assert!(g.account_failed(&c, "user", "bob").await.is_none());
        assert!(g.check_account(&c, "user", "bob").await.is_ok());
    }

    #[tokio::test]
    async fn disabled_guard_never_locks() {
        let g = guard();
        let c = LoginProtectionConfig { enabled: false, max_failures: 1, ..LoginProtectionConfig::default() };
        assert!(g.account_failed(&c, "user", "bob").await.is_none());
        assert!(g.check_account(&c, "user", "bob").await.is_ok());
    }

    #[tokio::test]
    async fn ip_throttle_uses_ip_threshold() {
        let g = guard();
        let c = LoginProtectionConfig { ip_max_failures: 2, ..LoginProtectionConfig::default() };
        assert!(g.ip_failed(&c, "10.0.0.1").await.is_none());
        assert!(g.ip_failed(&c, "10.0.0.1").await.is_some());
        assert!(g.check_ip(&c, "10.0.0.1").await.is_err());
        assert!(g.check_ip(&c, "10.0.0.2").await.is_ok());
        let listed = g.list().await;
        assert!(listed.iter().any(|l| l.scope == "ip" && l.key == "10.0.0.1" && l.locked));
    }
}
