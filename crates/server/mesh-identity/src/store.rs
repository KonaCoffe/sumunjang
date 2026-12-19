//! Pluggable store for short-lived auth state: master SSO sessions, one-time session tickets,
//! one-time authorization codes and refresh tokens.
//!
//! Two backends behind one API:
//! - `memory` (default): in-process `DashMap`s — single instance, lost on restart. When the caller gives a
//!   SQLite file (the integrated server passes `mesh.db`), refresh tokens and directory-user profiles go
//!   there instead (`durable_store`), so app logins survive restarts and deploys. Master sessions, tickets
//!   and authorization codes stay in memory: they live minutes and a restart only costs a fresh web login.
//! - `redis`: Redis / Valkey with native TTLs, shared by several instances. One-time items are consumed
//!   with `GETDEL`, so a ticket or code can be redeemed only once even across instances.
//!
//! Not stored here (they hold live connections and stay per instance): SSE tunnels and pending tunnel
//! approvals. Login lockout counters also still live in `LoginGuard` (per instance).

use super::*;
use redis::aio::ConnectionManager;

pub(crate) fn now_epoch() -> u64 {
    Utc::now().timestamp().max(0) as u64
}

/// Failure counter / lock state for one login-protection key (memory backend).
#[derive(Default)]
struct FailRecord {
    count: u32,
    window_start: Option<Instant>,
    locked_until: Option<Instant>,
}

fn remaining_lock(rec: &FailRecord) -> Option<u64> {
    rec.locked_until.and_then(|t| {
        let now = Instant::now();
        (t > now).then(|| (t - now).as_secs().max(1))
    })
}

const MAX_TRACKED_GUARD_KEYS: usize = 20_000;

/// Registers a failure; returns `Some(lockout_secs)` when this failure triggers the lock.
fn mem_record_failure(
    map: &DashMap<String, FailRecord>,
    key: &str,
    max_failures: u32,
    window_secs: u64,
    lockout_secs: u64,
) -> Option<u64> {
    if map.len() > MAX_TRACKED_GUARD_KEYS {
        let now = Instant::now();
        map.retain(|_, r| {
            r.locked_until.map(|t| t > now).unwrap_or(false)
                || r.window_start
                    .map(|w| now.duration_since(w).as_secs() <= window_secs)
                    .unwrap_or(false)
        });
    }
    let now = Instant::now();
    let mut rec = map.entry(key.to_string()).or_default();
    if rec.locked_until.map(|t| t <= now).unwrap_or(false) {
        *rec = FailRecord::default();
    }
    let expired = rec
        .window_start
        .map(|w| now.duration_since(w).as_secs() > window_secs)
        .unwrap_or(true);
    if expired {
        rec.count = 0;
        rec.window_start = Some(now);
    }
    rec.count += 1;
    if rec.count >= max_failures.max(1) && rec.locked_until.is_none() {
        rec.locked_until = Some(now + std::time::Duration::from_secs(lockout_secs));
        return Some(lockout_secs);
    }
    None
}

/// One row of the lock list shown to admins.
pub(crate) struct GuardEntry {
    pub key: String,
    pub failures: u32,
    pub retry_after_secs: Option<u64>,
}

#[derive(Default)]
struct MemoryStore {
    /// generic kv: "kind:id" -> (json, expiry epoch)
    kv: DashMap<String, (String, u64)>,
    /// user sub -> session ids (oldest first)
    user_sessions: DashMap<String, Vec<String>>,
    /// Users that live outside the user DB (LDAP / remote API): sub -> (profile, expiry epoch)
    ext_users: DashMap<String, (UserInfo, u64)>,
    guard: DashMap<String, FailRecord>,
    refresh: DashMap<String, RefreshTokenRecord>,
    codes: DashMap<String, AuthorizationCodeRecord>,
    tickets: DashMap<String, SessionTicketRecord>,
    sessions: DashMap<String, SsoSessionRecord>,
}

enum Backend {
    Memory(MemoryStore),
    Redis(ConnectionManager, redis::Client),
}

pub(crate) struct SessionStore {
    backend: Backend,
    prefix: String,
    /// Refresh tokens and directory users on disk (memory backend only; Redis already persists them).
    durable: Option<crate::durable_store::DurableAuthStore>,
}

fn ttl_or_min(ttl: u64) -> u64 {
    ttl.max(1)
}

/// Redis client for `session_store` (`SSO_REDIS_URL` overrides `url`; `ca_cert_pem` for a private CA).
pub(crate) fn redis_client(cfg: &mesh_common::SessionStoreConfig) -> anyhow::Result<redis::Client> {
    let url = std::env::var("SSO_REDIS_URL")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| cfg.url.trim().to_string());
    anyhow::ensure!(!url.is_empty(), "session_store.backend is 'redis' but no url is set (session_store.url or SSO_REDIS_URL)");
    if cfg.ca_cert_pem.trim().is_empty() {
        redis::Client::open(url.as_str())
    } else {
        redis::Client::build_with_tls(url.as_str(), redis::TlsCertificates { client_tls: None, root_cert: Some(cfg.ca_cert_pem.clone().into_bytes()) })
    }
    .map_err(|e| anyhow::anyhow!("invalid Redis URL / CA certificate: {}", e))
}

/// Tenants may share one Redis: their keys must never meet.
pub(crate) fn key_prefix(cfg: &mesh_common::SessionStoreConfig, namespace: Option<&str>) -> String {
    match namespace {
        Some(ns) => format!("{}{}:", cfg.key_prefix, ns),
        None => cfg.key_prefix.clone(),
    }
}

impl SessionStore {
    pub(crate) fn memory() -> Self {
        Self {
            backend: Backend::Memory(MemoryStore::default()),
            prefix: String::new(),
            durable: None,
        }
    }

    /// Memory backend whose refresh tokens and directory users live in `durable`.
    pub(crate) fn memory_with_durable(durable: crate::durable_store::DurableAuthStore) -> Self {
        Self { durable: Some(durable), ..Self::memory() }
    }

    /// Builds the store from config. `SSO_REDIS_URL` overrides `session_store.url`.
    /// Unknown backends and unreachable Redis fail startup instead of silently falling back to memory.
    /// `durable_db`: SQLite file for refresh tokens / directory users when the backend is memory.
    pub(crate) async fn from_config(
        cfg: &mesh_common::SessionStoreConfig,
        namespace: Option<&str>,
        durable_db: Option<&std::path::Path>,
    ) -> anyhow::Result<Self> {
        match cfg.backend.trim().to_ascii_lowercase().as_str() {
            "" | "memory" => Ok(match durable_db {
                Some(path) => Self::memory_with_durable(crate::durable_store::DurableAuthStore::open_path(path)?),
                None => Self::memory(),
            }),
            "redis" | "valkey" => {
                let client = redis_client(cfg)?;
                let timeout = std::time::Duration::from_millis(cfg.connect_timeout_ms.max(500));
                let mut conn = tokio::time::timeout(timeout, ConnectionManager::new(client.clone()))
                    .await
                    .map_err(|_| anyhow::anyhow!("Redis connection timed out after {:?}", timeout))?
                    .map_err(|e| anyhow::anyhow!("Redis connection failed: {}", e))?;
                let pong: String = redis::cmd("PING")
                    .query_async(&mut conn)
                    .await
                    .map_err(|e| anyhow::anyhow!("Redis PING failed: {}", e))?;
                info!("🧰 Session store: Redis connected (PING={}, prefix='{}')", pong, cfg.key_prefix);
                // Tenants may share one Redis: their keys must never meet.
                let prefix = key_prefix(cfg, namespace);
                Ok(Self { backend: Backend::Redis(conn, client), prefix, durable: None })
            }
            other => anyhow::bail!("unknown session_store.backend '{}' (use 'memory' or 'redis')", other),
        }
    }

    /// `true` when state is shared between instances (Redis).
    pub(crate) fn is_shared(&self) -> bool {
        matches!(self.backend, Backend::Redis(..))
    }

    // ---- generic shared key/value + pub/sub (cluster coordination; no-ops in memory mode) ----------

    pub(crate) async fn kv_put<T: Serialize>(&self, kind: &str, id: &str, value: &T, ttl_secs: u64) -> anyhow::Result<()> {
        match &self.backend {
            Backend::Memory(m) => {
                let now = now_epoch();
                if m.kv.len() > 10_000 {
                    m.kv.retain(|_, (_, exp)| *exp > now);
                }
                m.kv.insert(format!("{}:{}", kind, id), (serde_json::to_string(value)?, now + ttl_or_min(ttl_secs)));
                Ok(())
            }
            Backend::Redis(c, _) => Self::redis_set(c, &self.key(kind, id), value, ttl_secs).await,
        }
    }

    pub(crate) async fn kv_get<T: serde::de::DeserializeOwned>(&self, kind: &str, id: &str) -> anyhow::Result<Option<T>> {
        match &self.backend {
            Backend::Memory(m) => Ok(match m.kv.get(&format!("{}:{}", kind, id)) {
                Some(e) if e.value().1 > now_epoch() => Some(serde_json::from_str(&e.value().0)?),
                _ => None,
            }),
            Backend::Redis(c, _) => Self::redis_get(c, &self.key(kind, id), false).await,
        }
    }

    /// Atomically removes and returns the value (one-time use, e.g. reset tokens).
    pub(crate) async fn kv_take<T: serde::de::DeserializeOwned>(&self, kind: &str, id: &str) -> anyhow::Result<Option<T>> {
        match &self.backend {
            Backend::Memory(m) => Ok(match m.kv.remove(&format!("{}:{}", kind, id)) {
                Some((_, (json, exp))) if exp > now_epoch() => Some(serde_json::from_str(&json)?),
                _ => None,
            }),
            Backend::Redis(c, _) => Self::redis_get(c, &self.key(kind, id), true).await,
        }
    }

    pub(crate) async fn kv_del(&self, kind: &str, id: &str) -> anyhow::Result<bool> {
        match &self.backend {
            Backend::Memory(m) => Ok(m.kv.remove(&format!("{}:{}", kind, id)).is_some()),
            Backend::Redis(c, _) => Self::redis_del(c, &self.key(kind, id)).await,
        }
    }

    pub(crate) async fn kv_list<T: serde::de::DeserializeOwned>(&self, kind: &str) -> anyhow::Result<Vec<T>> {
        match &self.backend {
            Backend::Memory(m) => {
                let (now, prefix) = (now_epoch(), format!("{}:", kind));
                Ok(m.kv
                    .iter()
                    .filter(|e| e.key().starts_with(&prefix) && e.value().1 > now)
                    .filter_map(|e| serde_json::from_str(&e.value().0).ok())
                    .collect())
            }
            Backend::Redis(c, _) => {
                let mut out = Vec::new();
                for key in self.redis_scan(c, kind).await? {
                    if let Some(v) = Self::redis_get::<T>(c, &key, false).await? {
                        out.push(v);
                    }
                }
                Ok(out)
            }
        }
    }

    pub(crate) fn node_channel(&self, node_id: &str) -> String {
        self.key("node", node_id)
    }

    pub(crate) async fn publish(&self, channel: &str, msg: &str) -> anyhow::Result<()> {
        match &self.backend {
            Backend::Memory(_) => Ok(()),
            Backend::Redis(c, _) => {
                let mut c = c.clone();
                redis::cmd("PUBLISH").arg(channel).arg(msg).query_async::<i64>(&mut c).await?;
                Ok(())
            }
        }
    }

    /// Dedicated pub/sub connection subscribed to `channel` (Redis only).
    pub(crate) async fn subscribe(&self, channel: &str) -> anyhow::Result<redis::aio::PubSub> {
        match &self.backend {
            Backend::Memory(_) => anyhow::bail!("pub/sub needs the redis backend"),
            Backend::Redis(_, client) => {
                let mut ps = client.get_async_pubsub().await?;
                ps.subscribe(channel).await?;
                Ok(ps)
            }
        }
    }

    pub(crate) fn backend_name(&self) -> &'static str {
        match (&self.backend, &self.durable) {
            (Backend::Memory(_), Some(_)) => "memory (refresh tokens: sqlite)",
            (Backend::Memory(_), None) => "memory",
            (Backend::Redis(..), _) => "redis",
        }
    }

    fn key(&self, kind: &str, id: &str) -> String {
        format!("{}{}:{}", self.prefix, kind, id)
    }

    async fn redis_set<T: Serialize>(
        conn: &ConnectionManager,
        key: &str,
        value: &T,
        ttl_secs: u64,
    ) -> anyhow::Result<()> {
        let mut conn = conn.clone();
        let json = serde_json::to_string(value)?;
        redis::cmd("SET")
            .arg(key)
            .arg(json)
            .arg("EX")
            .arg(ttl_or_min(ttl_secs))
            .query_async::<()>(&mut conn)
            .await?;
        Ok(())
    }

    async fn redis_get<T: serde::de::DeserializeOwned>(
        conn: &ConnectionManager,
        key: &str,
        consume: bool,
    ) -> anyhow::Result<Option<T>> {
        let mut conn = conn.clone();
        let raw: Option<String> = redis::cmd(if consume { "GETDEL" } else { "GET" })
            .arg(key)
            .query_async(&mut conn)
            .await?;
        Ok(match raw {
            Some(s) => Some(serde_json::from_str(&s)?),
            None => None,
        })
    }

    async fn redis_del(conn: &ConnectionManager, key: &str) -> anyhow::Result<bool> {
        let mut conn = conn.clone();
        let n: u64 = redis::cmd("DEL").arg(key).query_async(&mut conn).await?;
        Ok(n > 0)
    }

    /// All keys of one kind (`SCAN`, never `KEYS`).
    async fn redis_scan(&self, conn: &ConnectionManager, kind: &str) -> anyhow::Result<Vec<String>> {
        let mut conn = conn.clone();
        let pattern = format!("{}{}:*", self.prefix, kind);
        let (mut cursor, mut out) = (0u64, Vec::new());
        loop {
            let (next, keys): (u64, Vec<String>) = redis::cmd("SCAN")
                .arg(cursor)
                .arg("MATCH")
                .arg(&pattern)
                .arg("COUNT")
                .arg(500)
                .query_async(&mut conn)
                .await?;
            out.extend(keys);
            cursor = next;
            if cursor == 0 {
                return Ok(out);
            }
        }
    }

    // ---- directory users (LDAP / remote API) that are not in the user DB -----------------------------

    /// Remembers a directory user so later token refresh / SSO lookups by `sub` can resolve it.
    pub(crate) async fn put_external_user(&self, user: &UserInfo, ttl_secs: u64) -> anyhow::Result<()> {
        if let Some(d) = &self.durable {
            return d.put_external_user(user, ttl_secs);
        }
        match &self.backend {
            Backend::Memory(m) => {
                m.ext_users
                    .insert(user.sub.clone(), (user.clone(), now_epoch() + ttl_secs));
                Ok(())
            }
            Backend::Redis(c, _) => Self::redis_set(c, &self.key("xuser", &user.sub), user, ttl_secs).await,
        }
    }

    pub(crate) async fn get_external_user(&self, sub: &str) -> anyhow::Result<Option<UserInfo>> {
        if let Some(d) = &self.durable {
            return d.get_external_user(sub);
        }
        match &self.backend {
            Backend::Memory(m) => Ok(m
                .ext_users
                .get(sub)
                .filter(|e| e.value().1 > now_epoch())
                .map(|e| e.value().0.clone())),
            Backend::Redis(c, _) => Self::redis_get(c, &self.key("xuser", sub), false).await,
        }
    }

    // ---- login protection counters / locks ---------------------------------------------------

    /// `Some(retry_after_secs)` while `key` is locked.
    pub(crate) async fn guard_locked(&self, key: &str) -> anyhow::Result<Option<u64>> {
        match &self.backend {
            Backend::Memory(m) => Ok(m.guard.get(key).and_then(|r| remaining_lock(&r))),
            Backend::Redis(c, _) => {
                let mut c = c.clone();
                let pttl: i64 = redis::cmd("PTTL").arg(self.key("gl", key)).query_async(&mut c).await?;
                Ok((pttl > 0).then(|| ((pttl as u64) + 999) / 1000))
            }
        }
    }

    /// Counts a failure for `key`; `Some(lockout_secs)` when this failure locks it.
    pub(crate) async fn guard_failed(
        &self,
        key: &str,
        max_failures: u32,
        window_secs: u64,
        lockout_secs: u64,
    ) -> anyhow::Result<Option<u64>> {
        match &self.backend {
            Backend::Memory(m) => Ok(mem_record_failure(&m.guard, key, max_failures, window_secs, lockout_secs)),
            Backend::Redis(c, _) => {
                let mut c = c.clone();
                let counter = self.key("gf", key);
                let n: u64 = redis::cmd("INCR").arg(&counter).query_async(&mut c).await?;
                if n == 1 {
                    redis::cmd("EXPIRE")
                        .arg(&counter)
                        .arg(window_secs.max(1))
                        .query_async::<()>(&mut c)
                        .await?;
                }
                if n >= max_failures.max(1) as u64 {
                    // NX: only the request that creates the lock reports it (one audit event, not one per node).
                    let set: Option<String> = redis::cmd("SET")
                        .arg(self.key("gl", key))
                        .arg("1")
                        .arg("NX")
                        .arg("EX")
                        .arg(lockout_secs.max(1))
                        .query_async(&mut c)
                        .await?;
                    redis::cmd("DEL").arg(&counter).query_async::<()>(&mut c).await?;
                    return Ok(set.map(|_| lockout_secs));
                }
                Ok(None)
            }
        }
    }

    /// Clears counter and lock for `key`; `true` if anything existed.
    pub(crate) async fn guard_clear(&self, key: &str) -> anyhow::Result<bool> {
        match &self.backend {
            Backend::Memory(m) => Ok(m.guard.remove(key).is_some()),
            Backend::Redis(c, _) => {
                let mut c = c.clone();
                let n: u64 = redis::cmd("DEL")
                    .arg(self.key("gf", key))
                    .arg(self.key("gl", key))
                    .query_async(&mut c)
                    .await?;
                Ok(n > 0)
            }
        }
    }

    /// Locked or recently failing keys.
    pub(crate) async fn guard_list(&self) -> anyhow::Result<Vec<GuardEntry>> {
        match &self.backend {
            Backend::Memory(m) => Ok(m
                .guard
                .iter()
                .filter_map(|e| {
                    let retry = remaining_lock(e.value());
                    (retry.is_some() || e.value().count > 0).then(|| GuardEntry {
                        key: e.key().clone(),
                        failures: e.value().count,
                        retry_after_secs: retry,
                    })
                })
                .collect()),
            Backend::Redis(c, _) => {
                use std::collections::BTreeMap;
                let mut c = c.clone();
                let mut rows: BTreeMap<String, GuardEntry> = BTreeMap::new();
                for key in self.redis_scan(&c, "gl").await? {
                    let name = key.strip_prefix(&format!("{}gl:", self.prefix)).unwrap_or(&key).to_string();
                    let pttl: i64 = redis::cmd("PTTL").arg(&key).query_async(&mut c).await?;
                    if pttl > 0 {
                        rows.insert(
                            name.clone(),
                            GuardEntry { key: name, failures: 0, retry_after_secs: Some(((pttl as u64) + 999) / 1000) },
                        );
                    }
                }
                for key in self.redis_scan(&c, "gf").await? {
                    let name = key.strip_prefix(&format!("{}gf:", self.prefix)).unwrap_or(&key).to_string();
                    let n: Option<u32> = redis::cmd("GET").arg(&key).query_async(&mut c).await?;
                    if let Some(n) = n {
                        rows.entry(name.clone())
                            .and_modify(|r| r.failures = n)
                            .or_insert(GuardEntry { key: name, failures: n, retry_after_secs: None });
                    }
                }
                Ok(rows.into_values().collect())
            }
        }
    }

    // ---- authorization codes (one-time) ------------------------------------------------------

    pub(crate) async fn put_auth_code(&self, code: &str, rec: AuthorizationCodeRecord) -> anyhow::Result<()> {
        match &self.backend {
            Backend::Memory(m) => {
                m.codes.retain(|_, v| v.age_secs() <= v.ttl_secs);
                m.codes.insert(code.to_string(), rec);
                Ok(())
            }
            Backend::Redis(c, _) => Self::redis_set(c, &self.key("code", code), &rec, rec.ttl_secs).await,
        }
    }

    /// Atomically removes and returns the code (a code can be redeemed only once).
    pub(crate) async fn take_auth_code(&self, code: &str) -> anyhow::Result<Option<AuthorizationCodeRecord>> {
        match &self.backend {
            Backend::Memory(m) => Ok(m.codes.remove(code).map(|(_, v)| v)),
            Backend::Redis(c, _) => Self::redis_get(c, &self.key("code", code), true).await,
        }
    }

    // ---- session tickets (one-time) ----------------------------------------------------------

    pub(crate) async fn put_ticket(&self, ticket: &str, rec: SessionTicketRecord) -> anyhow::Result<()> {
        match &self.backend {
            Backend::Memory(m) => {
                m.tickets.insert(ticket.to_string(), rec);
                Ok(())
            }
            Backend::Redis(c, _) => Self::redis_set(c, &self.key("ticket", ticket), &rec, rec.ttl_secs).await,
        }
    }

    pub(crate) async fn take_ticket(&self, ticket: &str) -> anyhow::Result<Option<SessionTicketRecord>> {
        match &self.backend {
            Backend::Memory(m) => Ok(m.tickets.remove(ticket).map(|(_, v)| v)),
            Backend::Redis(c, _) => Self::redis_get(c, &self.key("ticket", ticket), true).await,
        }
    }

    // ---- master SSO sessions -----------------------------------------------------------------

    pub(crate) async fn put_session(&self, rec: SsoSessionRecord) -> anyhow::Result<()> {
        match &self.backend {
            Backend::Memory(m) => {
                m.user_sessions
                    .entry(rec.user_sub.clone())
                    .or_default()
                    .push(rec.session_id.clone());
                m.sessions.insert(rec.session_id.clone(), rec);
                Ok(())
            }
            Backend::Redis(c, _) => {
                let ttl = rec.expires_at_epoch.saturating_sub(now_epoch());
                Self::redis_set(c, &self.key("sess", &rec.session_id), &rec, ttl).await?;
                // Per-user index (sorted by creation time) for concurrent-session limits.
                let mut conn = c.clone();
                let idx = self.key("usess", &rec.user_sub);
                redis::cmd("ZADD")
                    .arg(&idx)
                    .arg(rec.created_at_epoch)
                    .arg(&rec.session_id)
                    .query_async::<()>(&mut conn)
                    .await?;
                redis::cmd("EXPIRE")
                    .arg(&idx)
                    .arg(ttl_or_min(ttl) + 60)
                    .query_async::<()>(&mut conn)
                    .await?;
                Ok(())
            }
        }
    }

    /// Live master sessions of `user_sub`, oldest first. Stale index entries are pruned on the way.
    pub(crate) async fn list_user_sessions(&self, user_sub: &str) -> anyhow::Result<Vec<SsoSessionRecord>> {
        let now = now_epoch();
        let mut out: Vec<SsoSessionRecord> = Vec::new();
        match &self.backend {
            Backend::Memory(m) => {
                let ids: Vec<String> = m.user_sessions.get(user_sub).map(|v| v.clone()).unwrap_or_default();
                let mut keep = Vec::new();
                for id in ids {
                    if let Some(s) = m.sessions.get(&id).map(|e| e.value().clone()) {
                        if s.expires_at_epoch > now {
                            keep.push(id);
                            out.push(s);
                        }
                    }
                }
                if keep.is_empty() {
                    m.user_sessions.remove(user_sub);
                } else {
                    m.user_sessions.insert(user_sub.to_string(), keep);
                }
            }
            Backend::Redis(c, _) => {
                let mut conn = c.clone();
                let idx = self.key("usess", user_sub);
                let ids: Vec<String> = redis::cmd("ZRANGE").arg(&idx).arg(0).arg(-1).query_async(&mut conn).await?;
                for id in ids {
                    match Self::redis_get::<SsoSessionRecord>(c, &self.key("sess", &id), false).await? {
                        Some(s) if s.expires_at_epoch > now => out.push(s),
                        _ => {
                            redis::cmd("ZREM").arg(&idx).arg(&id).query_async::<()>(&mut conn).await?;
                        }
                    }
                }
            }
        }
        out.sort_by_key(|s| s.created_at_epoch);
        Ok(out)
    }

    pub(crate) async fn get_session(&self, id: &str) -> anyhow::Result<Option<SsoSessionRecord>> {
        match &self.backend {
            Backend::Memory(m) => Ok(m.sessions.get(id).map(|e| e.value().clone())),
            Backend::Redis(c, _) => Self::redis_get(c, &self.key("sess", id), false).await,
        }
    }

    /// Returns the live session after refreshing `last_accessed` (and recording `join_client` as a
    /// participating client). An expired session is removed and reported as `None`.
    /// Redis note: read-modify-write is not atomic; concurrent touches may drop one `participating_clients`
    /// entry, which is cosmetic.
    pub(crate) async fn touch_session(
        &self,
        id: &str,
        join_client: Option<&str>,
    ) -> anyhow::Result<Option<SsoSessionRecord>> {
        let now = now_epoch();
        let apply = |s: &mut SsoSessionRecord| {
            s.last_accessed_epoch = now;
            if let Some(c) = join_client {
                if !s.participating_clients.iter().any(|x| x == c) {
                    s.participating_clients.push(c.to_string());
                }
            }
        };
        match &self.backend {
            Backend::Memory(m) => {
                let Some(mut entry) = m.sessions.get_mut(id) else {
                    return Ok(None);
                };
                if entry.expires_at_epoch > now {
                    apply(&mut entry);
                    return Ok(Some(entry.clone()));
                }
                drop(entry);
                m.sessions.remove(id);
                Ok(None)
            }
            Backend::Redis(c, _) => {
                let key = self.key("sess", id);
                let Some(mut sess) = Self::redis_get::<SsoSessionRecord>(c, &key, false).await? else {
                    return Ok(None);
                };
                if sess.expires_at_epoch <= now {
                    Self::redis_del(c, &key).await?;
                    return Ok(None);
                }
                apply(&mut sess);
                Self::redis_set(c, &key, &sess, sess.expires_at_epoch - now).await?;
                Ok(Some(sess))
            }
        }
    }

    pub(crate) async fn remove_session(&self, id: &str) -> anyhow::Result<Option<SsoSessionRecord>> {
        match &self.backend {
            Backend::Memory(m) => {
                let removed = m.sessions.remove(id).map(|(_, v)| v);
                if let Some(rec) = &removed {
                    if let Some(mut ids) = m.user_sessions.get_mut(&rec.user_sub) {
                        ids.retain(|x| x != id);
                    }
                }
                Ok(removed)
            }
            Backend::Redis(c, _) => {
                let removed: Option<SsoSessionRecord> = Self::redis_get(c, &self.key("sess", id), true).await?;
                if let Some(rec) = &removed {
                    let mut conn = c.clone();
                    redis::cmd("ZREM")
                        .arg(self.key("usess", &rec.user_sub))
                        .arg(id)
                        .query_async::<()>(&mut conn)
                        .await?;
                }
                Ok(removed)
            }
        }
    }

    // ---- refresh tokens ----------------------------------------------------------------------

    pub(crate) async fn put_refresh(&self, token: &str, rec: RefreshTokenRecord, ttl_secs: u64) -> anyhow::Result<()> {
        if let Some(d) = &self.durable {
            return d.put_refresh(token, &rec, ttl_secs);
        }
        match &self.backend {
            Backend::Memory(m) => {
                m.refresh.insert(token.to_string(), rec);
                Ok(())
            }
            Backend::Redis(c, _) => Self::redis_set(c, &self.key("rt", token), &rec, ttl_secs).await,
        }
    }

    /// Atomically removes and returns the refresh token (rotation: each token is usable once).
    pub(crate) async fn take_refresh(&self, token: &str) -> anyhow::Result<Option<RefreshTokenRecord>> {
        if let Some(d) = &self.durable {
            return d.take_refresh(token);
        }
        match &self.backend {
            Backend::Memory(m) => Ok(m.refresh.remove(token).map(|(_, v)| v)),
            Backend::Redis(c, _) => Self::redis_get(c, &self.key("rt", token), true).await,
        }
    }

    /// Reads a refresh token without consuming it (introspection).
    pub(crate) async fn peek_refresh(&self, token: &str) -> anyhow::Result<Option<RefreshTokenRecord>> {
        if let Some(d) = &self.durable {
            return d.peek_refresh(token);
        }
        match &self.backend {
            Backend::Memory(m) => Ok(m.refresh.get(token).map(|e| e.value().clone())),
            Backend::Redis(c, _) => Self::redis_get(c, &self.key("rt", token), false).await,
        }
    }

    /// All live refresh tokens (admin overview / revoke). Redis: `SCAN` + `MGET`.
    /// The key is the raw token for memory/Redis and its SHA-256 for the SQLite store; callers only
    /// display the records.
    pub(crate) async fn list_refresh(&self) -> anyhow::Result<Vec<(String, RefreshTokenRecord)>> {
        if let Some(d) = &self.durable {
            return d.list_refresh();
        }
        match &self.backend {
            Backend::Memory(m) => Ok(m
                .refresh
                .iter()
                .map(|e| (e.key().clone(), e.value().clone()))
                .collect()),
            Backend::Redis(c, _) => {
                let keys = self.redis_scan(c, "rt").await?;
                let strip = format!("{}rt:", self.prefix);
                let mut out = Vec::with_capacity(keys.len());
                for key in keys {
                    if let Some(rec) = Self::redis_get::<RefreshTokenRecord>(c, &key, false).await? {
                        out.push((key.strip_prefix(&strip).unwrap_or(&key).to_string(), rec));
                    }
                }
                Ok(out)
            }
        }
    }

    pub(crate) async fn remove_refresh(&self, token: &str) -> anyhow::Result<bool> {
        if let Some(d) = &self.durable {
            return d.remove_refresh(token);
        }
        match &self.backend {
            Backend::Memory(m) => Ok(m.refresh.remove(token).is_some()),
            Backend::Redis(c, _) => Self::redis_del(c, &self.key("rt", token)).await,
        }
    }

    /// Revokes refresh tokens: everything, or those of `user_sub` (optionally limited to `client_id`).
    /// Returns how many were removed.
    pub(crate) async fn revoke_refresh(
        &self,
        all: bool,
        user_sub: Option<&str>,
        client_id: Option<&str>,
    ) -> anyhow::Result<usize> {
        if let Some(d) = &self.durable {
            return d.revoke_refresh(all, user_sub, client_id);
        }
        let tokens = self.list_refresh().await?;
        let mut removed = 0usize;
        for (token, rec) in tokens {
            let hit = all
                || user_sub
                    .map(|u| {
                        rec.user_sub.eq_ignore_ascii_case(u)
                            && client_id.map(|c| rec.client_id.eq_ignore_ascii_case(c)).unwrap_or(true)
                    })
                    .unwrap_or(false);
            if hit && self.remove_refresh(&token).await? {
                removed += 1;
            }
        }
        Ok(removed)
    }
}

/// 503 response for store failures (Redis down, bad data). Fails closed: nothing is issued or redeemed.
pub(crate) fn store_unavailable(e: anyhow::Error) -> Response {
    tracing::error!("session store error: {}", e);
    crate::metrics::STORE_ERRORS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    oauth_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        "세션 저장소를 사용할 수 없습니다. 잠시 후 다시 시도해 주세요.",
    )
}

/// Mints a one-time authorization code bound to `user_sub`/`client_id` and stores it.
pub(crate) async fn issue_auth_code(
    state: &AppState,
    user_sub: &str,
    client_id: &str,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    nonce: Option<String>,
    ttl_secs: u64,
    session_id: Option<&str>,
) -> anyhow::Result<String> {
    let code = format!("koc_{}", Uuid::new_v4().simple());
    state
        .store
        .put_auth_code(
            &code,
            AuthorizationCodeRecord {
                user_sub: user_sub.to_string(),
                client_id: client_id.to_string(),
                code_challenge,
                code_challenge_method,
                nonce,
                ttl_secs,
                created_at_epoch: now_epoch(),
                session_id: session_id.map(str::to_string),
            },
        )
        .await?;
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code_rec(ttl: u64, created: u64) -> AuthorizationCodeRecord {
        AuthorizationCodeRecord {
            user_sub: "u1".into(),
            client_id: "c1".into(),
            code_challenge: None,
            code_challenge_method: None,
            nonce: None,
            ttl_secs: ttl,
            created_at_epoch: created,
            session_id: None,
        }
    }

    fn session(id: &str, expires: u64) -> SsoSessionRecord {
        SsoSessionRecord {
            session_id: id.into(),
            user_sub: "u1".into(),
            user: UserInfo {
                sub: "u1".into(),
                username: "u1".into(),
                name: "User One".into(),
                email: String::new(),
                department: String::new(),
                roles: vec![],
                attributes: Default::default(),
            },
            auth_channel: "spa_web_login".into(),
            bound_connection_id: None,
            client_ip: "127.0.0.1".into(),
            user_agent: "t".into(),
            participating_clients: vec![],
            created_at_epoch: 0,
            last_accessed_epoch: 0,
            expires_at_epoch: expires,
        }
    }

    #[tokio::test]
    async fn codes_and_tickets_are_one_time() {
        let st = SessionStore::memory();
        st.put_auth_code("c", code_rec(30, now_epoch())).await.unwrap();
        assert!(st.take_auth_code("c").await.unwrap().is_some());
        assert!(st.take_auth_code("c").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn put_auth_code_sweeps_expired_entries() {
        let st = SessionStore::memory();
        st.put_auth_code("old", code_rec(1, now_epoch() - 100)).await.unwrap();
        st.put_auth_code("new", code_rec(30, now_epoch())).await.unwrap();
        assert!(st.take_auth_code("old").await.unwrap().is_none());
        assert!(st.take_auth_code("new").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn touch_session_updates_and_expires() {
        let st = SessionStore::memory();
        st.put_session(session("live", now_epoch() + 600)).await.unwrap();
        st.put_session(session("dead", now_epoch() - 1)).await.unwrap();

        let s = st.touch_session("live", Some("app-a")).await.unwrap().unwrap();
        assert_eq!(s.participating_clients, vec!["app-a".to_string()]);
        assert!(s.last_accessed_epoch > 0);
        // joining twice does not duplicate
        let s = st.touch_session("live", Some("app-a")).await.unwrap().unwrap();
        assert_eq!(s.participating_clients.len(), 1);

        assert!(st.touch_session("dead", None).await.unwrap().is_none());
        assert!(st.get_session("dead").await.unwrap().is_none(), "expired session is removed");
        assert!(st.remove_session("live").await.unwrap().is_some());
        assert!(st.get_session("live").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn refresh_revocation_filters() {
        let st = SessionStore::memory();
        let rec = |u: &str, c: &str| RefreshTokenRecord {
            user_sub: u.into(),
            client_id: c.into(),
            created_at_epoch: now_epoch(),
            session_id: None,
        };
        for (t, u, c) in [("t1", "alice", "a"), ("t2", "alice", "b"), ("t3", "bob", "a")] {
            st.put_refresh(t, rec(u, c), 100).await.unwrap();
        }
        assert_eq!(st.revoke_refresh(false, Some("ALICE"), Some("a")).await.unwrap(), 1);
        assert_eq!(st.list_refresh().await.unwrap().len(), 2);
        assert_eq!(st.revoke_refresh(false, Some("alice"), None).await.unwrap(), 1);
        assert_eq!(st.revoke_refresh(true, None, None).await.unwrap(), 1);
        assert!(st.list_refresh().await.unwrap().is_empty());
        assert!(st.take_refresh("t3").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn unknown_backend_is_rejected() {
        let cfg = mesh_common::SessionStoreConfig {
            backend: "memcached".into(),
            ..Default::default()
        };
        assert!(SessionStore::from_config(&cfg, None, None).await.is_err());
        let cfg = mesh_common::SessionStoreConfig {
            backend: "redis".into(),
            url: String::new(),
            ..Default::default()
        };
        if std::env::var("SSO_REDIS_URL").is_err() {
            assert!(SessionStore::from_config(&cfg, None, None).await.is_err());
        }
    }
}

/// Resolves a user by `sub`: user DB first, then directory users remembered at login (LDAP / remote API).
pub(crate) async fn resolve_user(state: &AppState, sub: &str) -> anyhow::Result<UserInfo> {
    match state.db.get_user_by_sub(sub) {
        Ok(u) => Ok(u),
        Err(db_err) => match state.store.get_external_user(sub).await {
            Ok(Some(u)) => Ok(u),
            Ok(None) => Err(db_err),
            Err(e) => {
                tracing::error!("session store error: {}", e);
                Err(db_err)
            }
        },
    }
}
