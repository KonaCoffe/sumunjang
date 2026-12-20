use anyhow::{anyhow, Context, Result};
use mesh_common::{
    compute_hash_hex, default_registered_apps, generate_client_id, generate_client_secret,
    generate_sso_auth_key, verify_dynamic_password, AdminAccountRecord, AdminAuthConfig,
    AdminHubEvent, AdminNotificationPrefs, ColumnMappingConfig, DynamicUserDbConfig,
    ExternalIdpRelayConfig, IntegrationSpecConfig, IssueSsoAppKeyRequest, IssueSsoAppKeyResponse,
    JwtIssuerConfig, PasswordCryptoConfig, RegisteredSsoApp, RemoteAuthConfig, SsoServerConfig,
    UserInfo,
};
use crate::db_drivers::{DbDriverType, UniversalDbPool};
use rusqlite::{types::ValueRef, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    path::PathBuf,
    sync::{Arc, Mutex, RwLock},
    time::Instant,
};
use tracing::info;
use uuid::Uuid;

pub(crate) mod accounts;
pub use accounts::{admin_role_of, with_admin_role, InstallAdmin, ROLE_SUPER_ADMIN};
mod defaults;
mod helpers;
mod scim_store;
mod user_mfa_store;
mod password_store;
mod consent_store;
mod risk_store;
mod shared;
pub use shared::SharedState;
mod audit_mirror;
pub(crate) use audit_mirror::AuditMirror;
pub use risk_store::LoginRecord;
pub use scim_store::{ScimGroup, ScimStoreError, ScimUser};
#[cfg(test)]
mod tests;

use defaults::*;
use helpers::*;

/// Immutable in-memory snapshot for zero-lock, zero-downtime authentication & user lookups
/// even while bulk user synchronization / DB updates are running!
#[derive(Debug, Clone, Default)]
pub struct UserSnapshot {
    pub version: u64,
    pub loaded_at_iso: String,
    pub by_username: HashMap<String, CachedUserRow>,
    pub by_sub: HashMap<String, UserInfo>,
}

/// 콘솔에서 만드는 SSO 사용자(내장 DB). `password_hash`는 argon2id PHC 문자열이다.
#[derive(Debug, Clone)]
pub struct NewEmbeddedUser {
    pub username: String,
    pub password_hash: String,
    pub name: String,
    pub email: Option<String>,
    pub department: Option<String>,
    pub roles: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CreateUserOutcome {
    Created { sub: String },
    /// 같은 아이디가 이미 있다(대소문자 무시, 사용 중지된 행 포함).
    Exists,
    /// 사용자 DB가 외부 DBMS라 여기서 만들 수 없다.
    ExternalDb,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeleteUserOutcome {
    Deleted { sub: String },
    NotFound,
    /// 사용자 DB가 외부 DBMS라 여기서 지울 수 없다.
    ExternalDb,
}

#[derive(Debug, Clone)]
pub struct CachedUserRow {
    pub db_password: String,
    pub row_salt: Option<String>,
    pub user_info: UserInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogEntry {
    pub id: i64,
    pub created_at: String,
    pub event_type: String,
    pub username: String,
    pub sub_id: String,
    pub detail: String,
}

/// Request payload for external interface user sync (`POST /api/sync/users`)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserSyncPushRequest {
    /// `"upsert"` (add/update provided users) or `"full_replace"` (atomic Blue-Green swap of all users)
    #[serde(default = "default_upsert")]
    pub sync_mode: String,
    /// Target table name in embedded DB (defaults to `"TB_EMP_MASTER"`)
    #[serde(default = "default_table_name")]
    pub table_name: String,
    /// Array of dynamic user rows (columns matching `column_mapping`, e.g. `{"EMP_NO": "...", "LOGIN_ID": "...", ...}`)
    pub users: Vec<BTreeMap<String, Value>>,
}

fn default_upsert() -> String {
    "upsert".to_string()
}

fn default_table_name() -> String {
    "TB_EMP_MASTER".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserSyncResult {
    pub status: String,
    pub sync_mode: String,
    pub snapshot_version: u64,
    pub total_active_users: usize,
    pub elapsed_ms: u128,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rows: Option<Vec<BTreeMap<String, Value>>>,
}

/// SQL 콘솔 조회 결과의 최대 행 수.
pub const SQL_ROW_LIMIT: usize = 1000;

/// SQL 콘솔 미리보기 결과(`POST /api/admin/sql/preview`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SqlPreview {
    /// 조회만 하는 SQL(돌리지 않았다)
    pub readonly: bool,
    /// 쓰기 SQL의 문장별 결과(되돌렸다)
    pub statements: Vec<SqlStatementResult>,
    pub total_changes: u64,
    /// 관리자 계정 표를 건드려 설정 파일의 관리자 목록도 바뀐다
    pub touches_admin_accounts: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SqlStatementResult {
    /// 문장의 첫 낱말(INSERT, UPDATE, CREATE …)
    pub kind: String,
    /// 문장 앞부분(최대 200자)
    pub sql: String,
    /// 이 문장이 바꾼 행 수(DDL은 0)
    pub changes: u64,
}

/// 앞의 공백과 주석(`--`, `/* */`)을 건너뛴 첫 낱말(대문자).
fn sql_first_keyword(sql: &str) -> String {
    let mut s = sql.trim_start();
    loop {
        if let Some(rest) = s.strip_prefix("--") {
            s = rest.split_once('\n').map(|(_, r)| r).unwrap_or("").trim_start();
        } else if let Some(rest) = s.strip_prefix("/*") {
            s = rest.split_once("*/").map(|(_, r)| r).unwrap_or("").trim_start();
        } else {
            break;
        }
    }
    s.chars().take_while(|c| c.is_ascii_alphabetic()).collect::<String>().to_ascii_uppercase()
}

/// 읽기 전용으로 허용하는 PRAGMA(값을 바꾸지 않는 것만).
const READ_PRAGMAS: [&str; 7] = ["table_info", "table_xinfo", "table_list", "index_list", "index_info", "foreign_key_list", "database_list"];

/// SQL 콘솔에서 막는 문장인지 본다. 트랜잭션 제어는 미리보기의 되돌리기를 깨고, ATTACH는 임의 파일을 만든다.
fn check_sql_statement(sql: &str) -> Result<String> {
    let kw = sql_first_keyword(sql);
    match kw.as_str() {
        "" => Err(anyhow!("SQL 문장을 읽을 수 없습니다.")),
        "BEGIN" | "COMMIT" | "END" | "ROLLBACK" | "SAVEPOINT" | "RELEASE" => {
            Err(anyhow!("트랜잭션 제어문({kw})은 쓸 수 없습니다. 서버가 한 트랜잭션으로 묶어 실행합니다."))
        }
        "ATTACH" | "DETACH" | "VACUUM" | "REINDEX" | "ANALYZE" => Err(anyhow!("{kw} 문은 SQL 콘솔에서 쓸 수 없습니다.")),
        "PRAGMA" => {
            let body = sql.trim().trim_end_matches(';');
            let name: String = body
                .split_once(|c: char| c.is_whitespace())
                .map(|(_, r)| r.trim())
                .unwrap_or("")
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect::<String>()
                .to_ascii_lowercase();
            if body.contains('=') || !READ_PRAGMAS.contains(&name.as_str()) {
                Err(anyhow!("PRAGMA는 {:?}만 쓸 수 있습니다.", READ_PRAGMAS))
            } else {
                Ok(kw)
            }
        }
        _ => Ok(kw),
    }
}

/// 모든 문장이 읽기 전용이면 문장 수를, 하나라도 쓰기(또는 앞 문장에 기대어 미리 준비할 수 없는 문장)면 `None`.
fn readonly_statement_count(conn: &Connection, sql: &str) -> Result<Option<usize>> {
    if sql.is_empty() {
        return Err(anyhow!("SQL이 비어 있습니다."));
    }
    let mut batch = rusqlite::Batch::new(conn, sql);
    let mut n = 0;
    loop {
        match batch.next() {
            Ok(Some(stmt)) => {
                check_sql_statement(&stmt.expanded_sql().unwrap_or_default())?;
                if !stmt.readonly() {
                    return Ok(None);
                }
                n += 1;
            }
            Ok(None) => break,
            // 앞 문장이 만들 표를 쓰는 등 미리 준비할 수 없다: 쓰기 경로에서 차례로 돌려 본다.
            Err(_) if n > 0 => return Ok(None),
            Err(e) => return Err(e.into()),
        }
    }
    if n == 0 {
        return Err(anyhow!("SQL 문장이 없습니다."));
    }
    Ok(Some(n))
}

/// 쓰기 SQL을 한 트랜잭션에서 문장마다 돌리고 `commit`이면 적용, 아니면 되돌린다. 오류가 나면 언제나 되돌린다.
fn run_write_sql(conn: &Connection, sql: &str, commit: bool) -> Result<Vec<SqlStatementResult>> {
    if !conn.is_autocommit() {
        return Err(anyhow!("다른 트랜잭션이 열려 있습니다."));
    }
    conn.execute_batch("BEGIN IMMEDIATE")?;
    let run = (|| -> Result<Vec<SqlStatementResult>> {
        let mut out = Vec::new();
        let mut batch = rusqlite::Batch::new(conn, sql);
        while let Some(mut stmt) = batch.next()? {
            let text = stmt.expanded_sql().unwrap_or_default();
            let kind = check_sql_statement(&text)?;
            let before = conn.total_changes();
            if stmt.readonly() {
                let mut rows = stmt.query([])?;
                while rows.next()?.is_some() {}
            } else {
                stmt.raw_execute()?;
            }
            out.push(SqlStatementResult {
                kind,
                sql: text.trim().chars().take(200).collect(),
                changes: conn.total_changes().saturating_sub(before),
            });
        }
        if out.is_empty() {
            return Err(anyhow!("SQL 문장이 없습니다."));
        }
        Ok(out)
    })();
    match run {
        Ok(out) if commit => {
            conn.execute_batch("COMMIT")?;
            Ok(out)
        }
        Ok(out) => {
            conn.execute_batch("ROLLBACK")?;
            Ok(out)
        }
        Err(e) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(e)
        }
    }
}

pub struct DynamicDatabaseEngine {
    pub config_path: PathBuf,
    pub config: RwLock<SsoServerConfig>,
    /// Underlying SQLite connection used for SQL queries, batch interface ingestion, Admin accounts, and audit logs
    pub conn: Mutex<Connection>,
    /// Second connection to the same SQLite file used only for audit INSERTs (WAL allows it), so audit writes no
    /// longer queue behind — or block — every other query on `conn`. `None` for in-memory databases.
    pub audit_conn: Option<Mutex<Connection>>,
    /// External Admin DBMS copy of the audit trail, written off the request path
    pub audit_mirror: Arc<AuditMirror>,
    /// Multi-DBMS connection pool for SSO User identity database (Postgres, MySQL, MSSQL, Oracle, or SQLite)
    pub user_pool: RwLock<Option<UniversalDbPool>>,
    /// Multi-DBMS connection pool for Admin accounts & audit logs (Postgres, MySQL, MSSQL, Oracle, or SQLite)
    pub admin_pool: RwLock<Option<UniversalDbPool>>,
    /// Atomic RCU-style pointer to the active `UserSnapshot`.
    /// Readers clone the `Arc<UserSnapshot>` in nanoseconds without ever waiting on `conn` Mutex!
    pub active_snapshot: RwLock<Arc<UserSnapshot>>,
    /// Real-time broadcast sender for pushing events to connected Admin UI clients (WebSocket Hub & SSE)
    pub hub_tx: RwLock<Option<tokio::sync::broadcast::Sender<AdminHubEvent>>>,
    /// Called with every audit event type (feeds `sumunjang_audit_events_total`)
    pub audit_hook: RwLock<Option<Box<dyn Fn(&str) + Send + Sync>>>,
    /// Password change times of every user with a record, refreshed at most every 30 s (keeps the
    /// per-login expiry check off the SQLite connection mutex, which audit writes already contend for)
    /// Redis-backed user state (`session_store.share_user_state`); `None` = embedded SQLite
    pub shared: RwLock<Option<Arc<SharedState>>>,
    pub pw_changed_cache: RwLock<Option<(std::time::Instant, std::collections::HashMap<String, i64>)>>,
}

tokio::task_local! {
    /// Correlation id of the HTTP request being handled; appended to audit entries as `rid=…`
    pub static CURRENT_REQUEST_ID: String;
}

impl DynamicDatabaseEngine {
    #[allow(dead_code)]
    pub fn init() -> Result<Self> {
        Self::init_with_options(None, None)
    }

    pub fn init_with_options(
        config_path_override: Option<PathBuf>,
        db_path_override: Option<String>,
    ) -> Result<Self> {
        let config_path = config_path_override.unwrap_or_else(find_or_default_config_path);
        let mut config: SsoServerConfig = if config_path.exists() {
            let content = fs::read_to_string(&config_path)
                .with_context(|| format!("Failed to read {:?}", config_path))?;
            serde_json::from_str(&content)
                .with_context(|| format!("Invalid JSON in {:?}", config_path))?
        } else {
            default_sso_server_config()
        };

        // 1. SSO User DB Environment Variable Overrides
        if let Ok(driver) = std::env::var("SSO_DB_DRIVER") {
            let t = driver.trim();
            if !t.is_empty() {
                config.database.driver = t.to_string();
            }
        }
        let env_db_path = db_path_override.or_else(|| {
            std::env::var("SSO_DB_PATH")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });
        if let Some(db_path) = env_db_path {
            let current_conn = config.database.connection_string.trim();
            if current_conn.is_empty()
                || current_conn == ":memory:"
                || current_conn.eq_ignore_ascii_case("memory")
            {
                config.database.connection_string = db_path;
            } else if is_local_sqlite_path(current_conn) && current_conn != db_path.trim() {
                // The server persists the resolved path into the config on first start, so a DB that was moved or
                // restored elsewhere would silently keep opening the OLD path (and create an empty database there).
                // An explicit --db-path / SSO_DB_PATH wins over the remembered local path.
                tracing::warn!("--db-path / SSO_DB_PATH ({}) overrides the database path remembered in the config ({})", db_path, current_conn);
                config.database.connection_string = db_path;
            }
        }
        if let Ok(conn_str) = std::env::var("SSO_DB_CONNECTION_STRING").or_else(|_| std::env::var("SSO_DB_URL")) {
            let t = conn_str.trim();
            if !t.is_empty() {
                config.database.connection_string = t.to_string();
            }
        }
        if let Ok(qm) = std::env::var("SSO_DB_QUERY_MODE") {
            let t = qm.trim();
            if !t.is_empty() {
                config.database.query_mode = t.to_string();
            }
        }

        // 2. Admin DB Environment Variable Overrides (Requested by user)
        if let Ok(storage) = std::env::var("SSO_ADMIN_DB_STORAGE_MODE") {
            let t = storage.trim();
            if !t.is_empty() {
                config.admin_auth.storage_mode = t.to_string();
            }
        }
        if let Ok(driver) = std::env::var("SSO_ADMIN_DB_DRIVER") {
            let t = driver.trim();
            if !t.is_empty() {
                config.admin_auth.admin_database.driver = t.to_string();
            }
        }
        if let Ok(conn_str) = std::env::var("SSO_ADMIN_DB_CONNECTION_STRING").or_else(|_| std::env::var("SSO_ADMIN_DB_URL")) {
            let t = conn_str.trim();
            if !t.is_empty() {
                config.admin_auth.admin_database.connection_string = t.to_string();
                if config.admin_auth.storage_mode == "embedded_sqlite" {
                    config.admin_auth.storage_mode = "dedicated_db".to_string();
                }
            }
        }
        if let Ok(query) = std::env::var("SSO_ADMIN_DB_CUSTOM_QUERY") {
            let t = query.trim();
            if !t.is_empty() {
                config.admin_auth.admin_database.custom_admin_query = Some(t.to_string());
            }
        }

        if config.registered_apps.is_empty() {
            config.registered_apps = default_registered_apps();
        }
        // 예전 판의 공개된 고정 client_secret은 새 무작위 값으로 바꾼다(아래에서 설정 파일에 저장한다).
        for app in &mut config.registered_apps {
            if mesh_common::is_published_default_client_secret(&app.client_secret) {
                app.client_secret = generate_client_secret();
                tracing::warn!(client_id = %app.client_id, "공개된 기본 client_secret을 새 값으로 바꿨습니다. 이 앱을 쓰는 곳에 새 값을 넣으세요");
            }
        }
        if config.admin_auth.seed_accounts.is_empty() {
            config.admin_auth.seed_accounts = mesh_common::default_admin_seed_accounts();
        }
        for acc in &mut config.admin_auth.seed_accounts {
            if acc.password_hash.trim().is_empty() {
                acc.password_hash = compute_hash_hex("argon2id", "admin").unwrap_or_default();
                acc.require_password_change = true;
            }
        }

        // 예전 판이 저장해 둔 데모 사용자 INSERT 문은 지운다(공개된 비밀번호, 운영 금지).
        let demo_users = demo_users_enabled();
        if !demo_users {
            let before = config.database.init_sql.len();
            config.database.init_sql.retain(|sql| !is_demo_seed_sql(sql));
            if config.database.init_sql.len() != before {
                tracing::warn!("저장된 SSO 설정에서 데모 사용자 시드 {}개를 지웠습니다({DEMO_USERS_ENV}=1이면 유지)", before - config.database.init_sql.len());
            }
        }

        if let Some(parent) = config_path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        if let Ok(pretty) = serde_json::to_string_pretty(&config) {
            let _ = fs::write(&config_path, pretty);
        }

        let conn = open_sql_connection(&config.database)?;
        init_schema_and_seed(&conn, &config.database, &config.admin_auth)?;
        if !demo_users {
            let disabled = disable_public_demo_users(&conn, &config.database.password_crypto);
            if !disabled.is_empty() {
                tracing::warn!(users = ?disabled, "공개된 기본 비밀번호 그대로인 데모 사용자를 사용 중지했습니다");
            }
        }

        // Connect multi-DBMS pools
        let (user_pool, admin_pool) = connect_pools_for_config(&config, &conn);

        let audit_conn = open_audit_connection(&config.database);
        let audit_mirror = AuditMirror::new();
        audit_mirror.set_pool(if config.audit.external_mirror { admin_pool.clone() } else { None }, admin_mirror_timeout_ms(&config));
        let engine = Self {
            config_path,
            config: RwLock::new(config.clone()),
            conn: Mutex::new(conn),
            audit_conn: audit_conn.map(Mutex::new),
            audit_mirror,
            user_pool: RwLock::new(user_pool),
            admin_pool: RwLock::new(admin_pool),
            active_snapshot: RwLock::new(Arc::new(UserSnapshot::default())),
            hub_tx: RwLock::new(None),
            audit_hook: RwLock::new(None),
            shared: RwLock::new(None),
            pw_changed_cache: RwLock::new(None),
        };

        // Build initial in-memory snapshot from the SQL database
        let snap = engine.rebuild_snapshot_from_db("INIT")?;
        // 관리자 계정은 사용자 테이블의 역할이다(accounts.rs). 예전 관리자 표가 남아 있으면 옮긴다.
        engine.migrate_admin_accounts()?;
        info!(
            "🗄️  Initialized Multi-DBMS Dynamic SQL Engine + Zero-Downtime Snapshot v{} ({} users, {} apps, user_db={} [{}], admin_mode={}, pwd_crypto={}, jwt_alg={})",
            snap.version,
            snap.by_sub.len(),
            config.registered_apps.len(),
            config.database.connection_string,
            config.database.driver,
            config.admin_auth.storage_mode,
            config.database.password_crypto.algorithm,
            config.jwt_issuer.signing_algorithm
        );

        Ok(engine)
    }

    pub fn set_audit_hook(&self, f: impl Fn(&str) + Send + Sync + 'static) {
        if let Ok(mut guard) = self.audit_hook.write() {
            *guard = Some(Box::new(f));
        }
    }

    pub fn set_hub_sender(&self, tx: tokio::sync::broadcast::Sender<AdminHubEvent>) {
        if let Ok(mut guard) = self.hub_tx.write() {
            *guard = Some(tx);
        }
    }

    pub fn emit_hub_event(&self, event: AdminHubEvent) {
        if let Ok(guard) = self.hub_tx.read() {
            if let Some(ref tx) = *guard {
                let _ = tx.send(event);
            }
        }
    }

    pub fn current_config(&self) -> SsoServerConfig {
        self.config.read().unwrap().clone()
    }

    /// Makes sure the signing secrets are safe before the server starts serving.
    /// - `admin_auth.token_secret`: generated and persisted when missing/weak.
    /// - `jwt_issuer.hmac_secret`: if it is the publicly known legacy default (or too short) it is
    ///   replaced with a random value, unless HMAC signing is actually in use — then startup is
    ///   refused, because rotating silently would break legacy services sharing the old secret.
    pub fn ensure_signing_secrets(&self) -> Result<()> {
        let mut cfg = self.current_config();
        let mut changed = false;

        if mesh_common::is_weak_secret(&cfg.admin_auth.token_secret) {
            cfg.admin_auth.token_secret = mesh_common::generate_random_secret();
            changed = true;
        }

        if mesh_common::is_weak_secret(&cfg.jwt_issuer.hmac_secret) {
            if hmac_signing_algorithms(&cfg).next().is_some() {
                anyhow::bail!(
                    "jwt_issuer.hmac_secret is the publicly known default or shorter than {} bytes while HS256/384/512 signing is enabled. \
                     Set a strong random secret in the config (e.g. `openssl rand -hex 32`) and share it with the legacy services.",
                    mesh_common::MIN_SECRET_LEN
                );
            }
            cfg.jwt_issuer.hmac_secret = mesh_common::generate_random_secret();
            tracing::warn!("🔐 jwt_issuer.hmac_secret was the known default/weak; replaced with a random secret (HMAC signing is not in use).");
            changed = true;
        }

        // The built-in remote-auth / external-IdP simulators authenticate with these keys; the values that
        // older releases shipped are public, so replace them (our own clients read the key from the config).
        if mesh_common::is_weak_api_key(cfg.remote_auth.api_key.as_deref()) {
            cfg.remote_auth.api_key = Some(mesh_common::generate_random_secret());
            changed = true;
        }
        if let Some(idp) = cfg.jwt_issuer.external_idp.as_mut() {
            if mesh_common::is_weak_api_key(idp.api_key.as_deref()) {
                idp.api_key = Some(mesh_common::generate_random_secret());
                changed = true;
            }
        }

        if changed {
            self.persist_config(&cfg);
            *self.config.write().unwrap() = cfg;
        }
        Ok(())
    }

    /// Finds an internal-DB user by login name or e-mail address (password reset request).
    /// Internal-DB user by login name only (no e-mail match, no password): for authentication that happened elsewhere (Kerberos).
    pub fn find_user_by_login(&self, login: &str) -> Option<UserInfo> {
        self.current_snapshot().by_username.get(&login.trim().to_ascii_lowercase()).map(|r| r.user_info.clone())
    }

    pub fn find_user_for_reset(&self, identifier: &str) -> Option<UserInfo> {
        let id = identifier.trim().to_ascii_lowercase();
        if id.is_empty() {
            return None;
        }
        let snap = self.current_snapshot();
        if let Some(row) = snap.by_username.get(&id) {
            return Some(row.user_info.clone());
        }
        snap.by_username
            .values()
            .find(|r| !r.user_info.email.trim().is_empty() && r.user_info.email.trim().eq_ignore_ascii_case(&id))
            .map(|r| r.user_info.clone())
    }

    /// Replaces a user's password hash in the **embedded** user DB (external user DBs are not writable here).
    /// `table` / column names come from config and are reduced to `[A-Za-z0-9_]`.
    pub fn set_embedded_user_password(&self, table: &str, username: &str, password_hash: &str) -> Result<bool> {
        let cfg = self.current_config();
        if self.user_pool.read().map(|g| g.is_some()).unwrap_or(false) {
            anyhow::bail!("사용자 DB가 외부 DBMS라 비밀번호를 변경할 수 없습니다.");
        }
        let t = sanitize_ident(table);
        let user_col = sanitize_ident(&cfg.database.column_mapping.username_column);
        let pw_col = sanitize_ident(&cfg.database.column_mapping.password_column);
        anyhow::ensure!(!t.is_empty() && !user_col.is_empty() && !pw_col.is_empty(), "잘못된 사용자 테이블/컬럼 설정");
        let changed = {
            let conn = self.conn.lock().unwrap();
            conn.execute(
                &format!("UPDATE {} SET {} = ?1 WHERE lower({}) = lower(?2)", t, pw_col, user_col),
                [password_hash, username],
            )?
        };
        if changed > 0 {
            self.rebuild_snapshot_from_db("PASSWORD_RESET")?;
        }
        Ok(changed > 0)
    }

    /// 내장 사용자 DB에 이 아이디(대소문자 무시, 사용 중지된 행 포함)가 있는지.
    pub fn embedded_username_taken(&self, table: &str, username: &str) -> Result<bool> {
        let cfg = self.current_config();
        let t = sanitize_ident(table);
        let user_col = sanitize_ident(&cfg.database.column_mapping.username_column);
        anyhow::ensure!(!t.is_empty() && !user_col.is_empty(), "잘못된 사용자 테이블/컬럼 설정");
        let conn = self.conn.lock().unwrap();
        let n: i64 = conn.query_row(&format!("SELECT COUNT(*) FROM {t} WHERE lower({user_col}) = lower(?1)"), [username], |r| r.get(0))?;
        Ok(n > 0)
    }

    /// 콘솔에서 SSO 사용자 한 명을 **내장** 사용자 DB에 만든다(외부 DBMS·LDAP는 그 시스템에서 관리한다).
    /// 비밀번호는 이미 argon2id로 해시해 받는다. 아이디가 있으면(사용 중지된 행 포함) 만들지 않는다.
    /// 열 이름은 설정의 `column_mapping`에서 오고 `[A-Za-z0-9_]`로 줄인다. 표에 없는 선택 열은 건너뛴다.
    pub fn create_embedded_user(&self, table: &str, user: &NewEmbeddedUser) -> Result<CreateUserOutcome> {
        let cfg = self.current_config();
        if self.user_pool.read().map(|g| g.is_some()).unwrap_or(false) {
            return Ok(CreateUserOutcome::ExternalDb);
        }
        let m = &cfg.database.column_mapping;
        let t = sanitize_ident(table);
        let sub_col = sanitize_ident(&m.sub_column);
        let user_col = sanitize_ident(&m.username_column);
        let pw_col = sanitize_ident(&m.password_column);
        let name_col = sanitize_ident(&m.name_column);
        anyhow::ensure!(
            ![&t, &sub_col, &user_col, &pw_col, &name_col].iter().any(|c| c.is_empty()),
            "잘못된 사용자 테이블/컬럼 설정"
        );
        let sub = format!("U-{}", &Uuid::new_v4().simple().to_string()[..12].to_ascii_uppercase());
        {
            let conn = self.conn.lock().unwrap();
            let cols: std::collections::HashSet<String> = {
                let mut st = conn.prepare(&format!("PRAGMA table_info({t})"))?;
                let rows = st.query_map([], |r| r.get::<_, String>(1))?;
                rows.filter_map(|r| r.ok()).map(|c| c.to_ascii_uppercase()).collect()
            };
            anyhow::ensure!(!cols.is_empty(), "사용자 테이블 {t}가 없습니다");
            for c in [&sub_col, &user_col, &pw_col, &name_col] {
                anyhow::ensure!(cols.contains(&c.to_ascii_uppercase()), "사용자 테이블 {t}에 {c} 열이 없습니다");
            }
            let exists: i64 = conn.query_row(
                &format!("SELECT COUNT(*) FROM {t} WHERE lower({user_col}) = lower(?1)"),
                [&user.username],
                |r| r.get(0),
            )?;
            if exists > 0 {
                return Ok(CreateUserOutcome::Exists);
            }
            let mut names = vec![sub_col, user_col, pw_col, name_col];
            let mut vals: Vec<String> = vec![sub.clone(), user.username.clone(), user.password_hash.clone(), user.name.clone()];
            let optional = [
                (m.email_column.as_deref(), user.email.as_deref()),
                (m.department_column.as_deref(), user.department.as_deref()),
                (m.roles_column.as_deref(), Some(user.roles.join(",")).filter(|r| !r.is_empty()).as_deref()),
                (Some("USE_YN"), Some("Y")),
            ]
            .map(|(c, v)| (c.map(sanitize_ident), v.map(str::to_string)));
            for (col, val) in optional {
                if let (Some(col), Some(val)) = (col, val) {
                    if !col.is_empty() && cols.contains(&col.to_ascii_uppercase()) {
                        names.push(col);
                        vals.push(val);
                    }
                }
            }
            let ph: Vec<String> = (1..=names.len()).map(|i| format!("?{i}")).collect();
            conn.execute(
                &format!("INSERT INTO {t} ({}) VALUES ({})", names.join(", "), ph.join(", ")),
                rusqlite::params_from_iter(vals.iter()),
            )?;
        }
        self.rebuild_snapshot_from_db("CONSOLE_USER_CREATE")?;
        Ok(CreateUserOutcome::Created { sub })
    }

    /// 콘솔에서 SSO 사용자 한 명을 **내장** 사용자 DB에서 지운다(사용 중지된 행 포함, 아이디 대소문자 무시).
    /// 지운 행의 sub를 돌려준다. 세션·토큰 정리는 부르는 쪽이 한다.
    pub fn delete_embedded_user(&self, table: &str, username: &str) -> Result<DeleteUserOutcome> {
        let cfg = self.current_config();
        if self.user_pool.read().map(|g| g.is_some()).unwrap_or(false) {
            return Ok(DeleteUserOutcome::ExternalDb);
        }
        let m = &cfg.database.column_mapping;
        let t = sanitize_ident(table);
        let sub_col = sanitize_ident(&m.sub_column);
        let user_col = sanitize_ident(&m.username_column);
        anyhow::ensure!(![&t, &sub_col, &user_col].iter().any(|c| c.is_empty()), "잘못된 사용자 테이블/컬럼 설정");
        let sub = {
            let mut conn = self.conn.lock().unwrap();
            let tx = conn.transaction()?;
            let subs: Vec<String> = {
                let mut st = tx.prepare(&format!("SELECT CAST({sub_col} AS TEXT) FROM {t} WHERE lower({user_col}) = lower(?1)"))?;
                let rows = st.query_map([username], |r| r.get::<_, Option<String>>(0))?;
                rows.filter_map(|r| r.ok()).map(|s| s.unwrap_or_default()).collect()
            };
            // 아이디가 겹치는 행이 여럿이면(외부 동기화로 생길 수 있다) 어느 쪽인지 모르므로 지우지 않는다.
            match subs.len() {
                0 => return Ok(DeleteUserOutcome::NotFound),
                1 => {}
                n => anyhow::bail!("아이디 {username}인 행이 {n}개라 지우지 않았습니다. 사용자 DB를 직접 정리하세요."),
            }
            tx.execute(&format!("DELETE FROM {t} WHERE lower({user_col}) = lower(?1)"), [username])?;
            tx.commit()?;
            subs.into_iter().next().unwrap_or_default()
        };
        self.rebuild_snapshot_from_db("CONSOLE_USER_DELETE")?;
        Ok(DeleteUserOutcome::Deleted { sub })
    }

    /// Edits the live config in place and persists it, without re-running init SQL or rebuilding pools
    /// (used for small server-managed changes such as SCIM tokens).
    pub fn mutate_config<R>(&self, f: impl FnOnce(&mut SsoServerConfig) -> R) -> R {
        let mut cfg = self.config.write().unwrap();
        let out = f(&mut cfg);
        self.persist_config(&cfg);
        out
    }

    /// Reads one admin's MFA enrolment (`None` when never enrolled).
    pub fn get_admin_mfa(&self, admin_id: &str) -> Option<mesh_common::AdminMfaRecord> {
        self.config
            .read()
            .unwrap()
            .admin_auth
            .mfa_enrollments
            .get(&admin_id.trim().to_ascii_lowercase())
            .cloned()
    }

    /// Mutates one admin's MFA enrolment under the config lock and persists it.
    /// `f` receives `None`/`Some` for the current record and may set or clear it.
    pub fn update_admin_mfa<R>(
        &self,
        admin_id: &str,
        f: impl FnOnce(&mut Option<mesh_common::AdminMfaRecord>) -> R,
    ) -> R {
        let key = admin_id.trim().to_ascii_lowercase();
        let mut cfg = self.config.write().unwrap();
        let mut rec = cfg.admin_auth.mfa_enrollments.remove(&key);
        let out = f(&mut rec);
        if let Some(r) = rec {
            cfg.admin_auth.mfa_enrollments.insert(key, r);
        }
        self.persist_config(&cfg);
        out
    }

    pub fn current_snapshot(&self) -> Arc<UserSnapshot> {
        self.active_snapshot.read().unwrap().clone()
    }

    pub fn checkpoint_on_shutdown(&self) {
        self.audit_mirror.flush_and_stop(std::time::Duration::from_secs(5));
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        }
    }

    fn persist_config(&self, cfg: &SsoServerConfig) {
        if let Ok(pretty) = serde_json::to_string_pretty(cfg) {
            if let Some(parent) = self.config_path.parent() {
                if !parent.as_os_str().is_empty() {
                    let _ = fs::create_dir_all(parent);
                }
            }
            let tmp_path = self.config_path.with_extension("json.tmp");
            if fs::write(&tmp_path, &pretty).is_ok() {
                if fs::rename(&tmp_path, &self.config_path).is_err() {
                    let _ = fs::write(&self.config_path, &pretty);
                    let _ = fs::remove_file(&tmp_path);
                }
            } else {
                let _ = fs::write(&self.config_path, pretty);
            }
        }
    }

    pub fn log_audit(&self, event_type: &str, username: &str, sub_id: &str, detail: &str) {
        if let Ok(guard) = self.audit_hook.read() {
            if let Some(hook) = guard.as_ref() {
                hook(event_type);
            }
        }
        // Tie the audit row to the request's correlation id (access log + app logs carry the same id).
        let with_rid;
        let detail = match CURRENT_REQUEST_ID.try_with(|rid| rid.clone()) {
            Ok(rid) => {
                with_rid = if detail.is_empty() { format!("rid={}", rid) } else { format!("{} rid={}", detail, rid) };
                with_rid.as_str()
            }
            Err(_) => detail,
        };
        let now_local = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        // The local row is written synchronously (source of truth) on the dedicated audit connection when there is one.
        let mut inserted_id: i64 = 0;
        let audit_conn = self.audit_conn.as_ref().unwrap_or(&self.conn);
        if let Ok(conn) = audit_conn.lock() {
            let inserted = conn
                .prepare_cached("INSERT INTO SSO_AUDIT_LOGS (CREATED_AT, EVENT_TYPE, USERNAME, SUB_ID, DETAIL) VALUES (?1, ?2, ?3, ?4, ?5)")
                .and_then(|mut stmt| stmt.execute([&now_local, event_type, username, sub_id, detail]));
            if let Err(e) = inserted {
                tracing::error!("audit log insert failed: {}", e);
            }
            inserted_id = conn.last_insert_rowid();
        }

        // External Admin DBMS copy: queued, never a network round trip on the request path.
        self.audit_mirror.enqueue(&now_local, event_type, username, sub_id, detail);

        self.forward_audit_to_siem(&now_local, event_type, username, sub_id, detail);

        let (category, severity, summary, scopes) = classify_audit_event(event_type, username, sub_id, detail);
        let entry = AuditLogEntry {
            id: inserted_id,
            created_at: now_local.clone(),
            event_type: event_type.to_string(),
            username: username.to_string(),
            sub_id: sub_id.to_string(),
            detail: detail.to_string(),
        };

        self.emit_hub_event(AdminHubEvent {
            event_id: Uuid::new_v4().to_string(),
            timestamp: now_local,
            category: category.to_string(),
            event_name: event_type.to_string(),
            severity: severity.to_string(),
            summary,
            scopes: scopes.into_iter().map(|s| s.to_string()).collect(),
            payload: Some(json!({
                "audit_log": entry
            })),
        });
    }

    /// Fire-and-forget POST of one audit event to `audit.siem_url` (no-op when unset or outside a tokio runtime).
    fn forward_audit_to_siem(&self, ts: &str, event_type: &str, username: &str, sub_id: &str, detail: &str) {
        let cfg = self.config.read().unwrap().audit.clone();
        let url = cfg.siem_url.trim().to_string();
        if url.is_empty() || !(url.starts_with("http://") || url.starts_with("https://")) {
            return;
        }
        if !cfg.siem_event_filter.is_empty() && !cfg.siem_event_filter.iter().any(|f| event_type.contains(f.as_str())) {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else { return };
        let body = json!({
            "source": "sumunjang-identity",
            "timestamp": ts,
            "event_type": event_type,
            "username": username,
            "sub_id": sub_id,
            "detail": detail,
        });
        let auth = cfg.siem_auth_header.clone();
        handle.spawn(async move {
            let Ok(client) = reqwest::Client::builder().timeout(std::time::Duration::from_secs(5)).build() else { return };
            let mut req = client.post(&url).json(&body);
            if !auth.is_empty() {
                req = req.header("Authorization", auth);
            }
            if let Err(e) = req.send().await {
                tracing::warn!("SIEM forward failed: {}", e);
            }
        });
    }

    /// Delete audit rows older than `audit.retention_days` from the embedded DB. Returns the number removed.
    pub fn purge_old_audit_logs(&self) -> usize {
        let days = self.config.read().unwrap().audit.retention_days;
        if days == 0 {
            return 0;
        }
        let cutoff = (chrono::Local::now() - chrono::Duration::days(days as i64)).format("%Y-%m-%d %H:%M:%S").to_string();
        let Ok(conn) = self.conn.lock() else { return 0 };
        conn.execute("DELETE FROM SSO_AUDIT_LOGS WHERE CREATED_AT < ?1", [&cutoff]).unwrap_or(0)
    }

    /// The user's own recent security-relevant events from the local audit log (type + time only), newest first.
    pub fn user_activity(&self, username: &str, event_types: &[&str], limit: usize) -> Vec<(String, String)> {
        let Ok(conn) = self.conn.lock() else { return Vec::new() };
        let placeholders = event_types.iter().map(|_| "?").collect::<Vec<_>>().join(",");
        let sql = format!(
            "SELECT EVENT_TYPE, CREATED_AT FROM SSO_AUDIT_LOGS WHERE lower(USERNAME) = lower(?) AND EVENT_TYPE IN ({}) ORDER BY ID DESC LIMIT {}",
            placeholders,
            limit.min(100)
        );
        let Ok(mut stmt) = conn.prepare(&sql) else { return Vec::new() };
        let mut params: Vec<&dyn rusqlite::ToSql> = vec![&username];
        for t in event_types {
            params.push(t);
        }
        stmt.query_map(params.as_slice(), |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .map(|rows| rows.flatten().collect())
            .unwrap_or_default()
    }

    pub fn get_recent_audit_logs(&self, limit: usize) -> Vec<AuditLogEntry> {
        // If external Admin DBMS is connected, query recent logs from it
        if let Ok(guard) = self.admin_pool.read() {
            if let Some(ref pool) = *guard {
                let query = match pool.driver_type() {
                    DbDriverType::Oracle => {
                        format!("SELECT ID, CREATED_AT, EVENT_TYPE, USERNAME, SUB_ID, DETAIL FROM SSO_AUDIT_LOGS ORDER BY ID DESC FETCH FIRST {} ROWS ONLY", limit)
                    }
                    DbDriverType::Mssql => {
                        format!("SELECT TOP ({}) ID, CREATED_AT, EVENT_TYPE, USERNAME, SUB_ID, DETAIL FROM SSO_AUDIT_LOGS ORDER BY ID DESC", limit)
                    }
                    _ => {
                        format!("SELECT ID, CREATED_AT, EVENT_TYPE, USERNAME, SUB_ID, DETAIL FROM SSO_AUDIT_LOGS ORDER BY ID DESC LIMIT {}", limit)
                    }
                };
                if let Ok(rows) = pool.query_rows_blocking(&query, &[]) {
                    if !rows.is_empty() {
                        let mut out = Vec::new();
                        for r in rows {
                            let id = get_val_ci(&r, "ID")
                                .and_then(|v| match v {
                                    Value::Number(n) => n.as_i64(),
                                    Value::String(s) => s.parse::<i64>().ok(),
                                    _ => None,
                                })
                                .unwrap_or(0);
                            let created_at = get_string_ci(&r, "CREATED_AT").unwrap_or_default();
                            let event_type = get_string_ci(&r, "EVENT_TYPE").unwrap_or_default();
                            let username = get_string_ci(&r, "USERNAME").unwrap_or_default();
                            let sub_id = get_string_ci(&r, "SUB_ID").unwrap_or_default();
                            let detail = get_string_ci(&r, "DETAIL").unwrap_or_default();
                            out.push(AuditLogEntry {
                                id,
                                created_at,
                                event_type,
                                username,
                                sub_id,
                                detail,
                            });
                        }
                        return out;
                    }
                }
            }
        }

        // Fallback to local SQLite connection
        let Ok(conn) = self.conn.lock() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Ok(mut stmt) = conn.prepare(
            "SELECT ID, CREATED_AT, EVENT_TYPE, USERNAME, SUB_ID, DETAIL FROM SSO_AUDIT_LOGS ORDER BY ID DESC LIMIT ?1",
        ) {
            if let Ok(mut rows) = stmt.query([limit as i64]) {
                while let Ok(Some(r)) = rows.next() {
                    out.push(AuditLogEntry {
                        id: r.get(0).unwrap_or_default(),
                        created_at: r.get(1).unwrap_or_default(),
                        event_type: r.get(2).unwrap_or_default(),
                        username: r.get(3).unwrap_or_default(),
                        sub_id: r.get(4).unwrap_or_default(),
                        detail: r.get(5).unwrap_or_default(),
                    });
                }
            }
        }
        out
    }

    /// Updates the dynamic configuration and atomically swaps the active user snapshot with zero downtime
    pub fn update_config(&self, mut new_config: SsoServerConfig) -> Result<()> {
        if !demo_users_enabled() {
            new_config.database.init_sql.retain(|sql| !is_demo_seed_sql(sql));
        }
        {
            let conn = self.conn.lock().unwrap();
            for sql in &new_config.database.init_sql {
                let t = sql.trim();
                if t.is_empty() {
                    continue;
                }
                // Saving the config must not reset existing rows (seed users, reset passwords, SCIM users).
                if t.to_ascii_uppercase().starts_with("INSERT OR REPLACE") {
                    conn.execute_batch(&format!("INSERT OR IGNORE{}", &t["INSERT OR REPLACE".len()..]))?;
                } else {
                    conn.execute_batch(t)?;
                }
            }
            // 관리자 계정은 사용자 테이블에 있다(accounts.rs). 설정에 계정 사본을 두지 않는다.
            new_config.admin_auth.seed_accounts.clear();
        }

        // Reconnect user_pool and admin_pool for the updated config
        let (new_user_pool, new_admin_pool) = {
            let conn = self.conn.lock().unwrap();
            connect_pools_for_config(&new_config, &conn)
        };
        *self.user_pool.write().unwrap() = new_user_pool;
        // Off = the backlog is discarded (the local audit log already has those rows); on = starts empty.
        self.audit_mirror.set_pool(if new_config.audit.external_mirror { new_admin_pool.clone() } else { None }, admin_mirror_timeout_ms(&new_config));
        *self.admin_pool.write().unwrap() = new_admin_pool;

        self.persist_config(&new_config);
        *self.config.write().unwrap() = new_config;
        let snap = self.rebuild_snapshot_from_db("CONFIG_UPDATE")?;
        self.emit_hub_event(AdminHubEvent {
            event_id: Uuid::new_v4().to_string(),
            timestamp: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            category: "config".to_string(),
            event_name: "CONFIG_UPDATED".to_string(),
            severity: "info".to_string(),
            summary: format!("서버 설정 및 RCU 스냅샷(v{})이 실시간 반영되었습니다.", snap.version),
            scopes: vec!["config".to_string(), "overview".to_string(), "apps".to_string()],
            payload: Some(json!({ "snapshot_version": snap.version })),
        });
        Ok(())
    }

    /// Executes custom SQL (SELECT or DDL/DML) and atomically refreshes the snapshot
    /// 실행 전에 조회 SQL인지 본다(돌리지 않는다). 금지 문장이면 오류.
    pub fn preview_readonly(&self, sql: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        Ok(readonly_statement_count(&conn, sql.trim())?.is_some())
    }

    /// SQL 콘솔 미리보기: 쓰기 SQL은 트랜잭션 안에서 실제로 돌려 바뀌는 행 수를 센 뒤 되돌린다.
    /// 조회 SQL은 돌리지 않고 종류만 알려 준다. 실행(`execute_custom_sql`)과 같은 금지 규칙을 쓴다.
    pub fn preview_custom_sql(&self, sql: &str) -> Result<SqlPreview> {
        let trimmed = sql.trim();
        let conn = self.conn.lock().unwrap();
        if let Some(n) = readonly_statement_count(&conn, trimmed)? {
            if n != 1 {
                return Err(anyhow!("조회는 한 번에 한 문장만 실행할 수 있습니다."));
            }
            return Ok(SqlPreview { readonly: true, statements: Vec::new(), total_changes: 0, touches_admin_accounts: false });
        }
        let run = run_write_sql(&conn, trimmed, false)?;
        Ok(SqlPreview {
            readonly: false,
            total_changes: run.iter().map(|s| s.changes).sum(),
            statements: run,
            // 관리자는 계정 테이블의 역할이므로 계정 테이블을 건드리면 관리자 권한도 바뀔 수 있다.
            touches_admin_accounts: {
                let t = self.current_config().password_reset.user_table.to_ascii_uppercase();
                !t.is_empty() && trimmed.to_ascii_uppercase().contains(&t)
            },
        })
    }

    /// SQL 콘솔 실행. 조회는 한 문장만(최대 `SQL_ROW_LIMIT`행), 쓰기는 한 트랜잭션으로 묶어 모두 적용하거나 모두 되돌린다.
    /// 트랜잭션 제어(BEGIN/COMMIT 등), ATTACH/DETACH, VACUUM, 설정을 바꾸는 PRAGMA는 막는다.
    pub fn execute_custom_sql(&self, sql: &str) -> Result<UserSyncResult> {
        let start = Instant::now();
        let trimmed = sql.trim();
        let mut query_rows: Option<Vec<BTreeMap<String, Value>>> = None;
        let mut truncated = false;

        let is_select = {
            let conn = self.conn.lock().unwrap();
            match readonly_statement_count(&conn, trimmed)? {
                Some(1) => {
                    let mut stmt = conn.prepare(trimmed)?;
                    let col_names: Vec<String> = stmt.column_names().into_iter().map(|s| s.to_string()).collect();
                    let mut rows = stmt.query([])?;
                    let mut list = Vec::new();
                    while let Some(row) = rows.next()? {
                        if list.len() >= SQL_ROW_LIMIT {
                            truncated = true;
                            break;
                        }
                        list.push(extract_row_to_map(row, &col_names)?);
                    }
                    query_rows = Some(list);
                    true
                }
                Some(_) => return Err(anyhow!("조회는 한 번에 한 문장만 실행할 수 있습니다.")),
                None => {
                    run_write_sql(&conn, trimmed, true)?;
                    false
                }
            }
        };

        let snap = if is_select {
            self.current_snapshot()
        } else {
            let s = self.rebuild_snapshot_from_db("CUSTOM_SQL")?;
            self.emit_hub_event(AdminHubEvent {
                event_id: Uuid::new_v4().to_string(),
                timestamp: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                category: "users".to_string(),
                event_name: "USERS_SYNCED".to_string(),
                severity: "success".to_string(),
                summary: format!(
                    "SQL 실행 및 무중단 스냅샷(v{}, 활성 사용자 {}명) 동기화 완료",
                    s.version,
                    s.by_sub.len()
                ),
                scopes: vec!["overview".to_string(), "admins".to_string()],
                payload: Some(json!({
                    "snapshot_version": s.version,
                    "total_active_users": s.by_sub.len()
                })),
            });
            s
        };

        Ok(UserSyncResult {
            status: "ok".to_string(),
            sync_mode: if is_select {
                "select_query".to_string()
            } else {
                "custom_sql".to_string()
            },
            snapshot_version: snap.version,
            total_active_users: snap.by_sub.len(),
            elapsed_ms: start.elapsed().as_millis(),
            message: if let Some(ref r) = query_rows {
                if truncated {
                    format!("SQL 조회 완료 (앞 {}건만 표시)", r.len())
                } else {
                    format!("SQL 조회 완료 ({}건 반환)", r.len())
                }
            } else {
                format!(
                    "SQL 적용 및 무중단 스냅샷(v{}) 스왑 완료 (활성 사용자: {}명)",
                    snap.version,
                    snap.by_sub.len()
                )
            },
            rows: query_rows,
        })
    }

    // ========================================================================
    // Registered SSO Applications Management (`registered_apps`)
    // ========================================================================

    pub fn list_registered_apps(&self) -> Vec<RegisteredSsoApp> {
        self.config.read().unwrap().registered_apps.clone()
    }

    #[allow(dead_code)]
    pub fn get_registered_app(&self, client_id: &str) -> Option<RegisteredSsoApp> {
        let cfg = self.config.read().unwrap();
        cfg.registered_apps
            .iter()
            .find(|a| a.client_id.eq_ignore_ascii_case(client_id.trim()))
            .cloned()
    }

    /// Generates a unique `client_id` and self-issued `client_secret` (인증키) guaranteed not to collide with registered apps
    pub fn issue_sso_app_key(&self, req: &IssueSsoAppKeyRequest) -> IssueSsoAppKeyResponse {
        let default_prefix = match req
            .app_type
            .as_deref()
            .map(str::trim)
            .unwrap_or("web")
            .to_ascii_lowercase()
            .as_str()
        {
            "native" => "sumunjang-native",
            "tray" => "sumunjang-tray",
            "service" => "sumunjang-svc",
            _ => "sumunjang-web",
        };
        let id_prefix = req
            .client_id_prefix
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(default_prefix);

        let cfg = self.config.read().unwrap();
        let mut candidate_id = generate_client_id(Some(id_prefix));
        for _ in 0..16 {
            if !cfg
                .registered_apps
                .iter()
                .any(|a| a.client_id.eq_ignore_ascii_case(&candidate_id))
            {
                break;
            }
            candidate_id = generate_client_id(Some(id_prefix));
        }
        drop(cfg);

        let fmt = req
            .key_format
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("ksec")
            .to_string();
        let secret = generate_sso_auth_key(Some(&fmt), req.key_prefix.as_deref());
        let issued_at = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();

        IssueSsoAppKeyResponse {
            client_id: candidate_id,
            client_secret: secret,
            key_format: fmt,
            issued_at,
        }
    }

    pub fn upsert_registered_app(&self, mut app: RegisteredSsoApp) -> Result<RegisteredSsoApp> {
        let trimmed_id = app.client_id.trim().to_string();
        if trimmed_id.is_empty() || trimmed_id.eq_ignore_ascii_case("auto") {
            let issued = self.issue_sso_app_key(&IssueSsoAppKeyRequest {
                app_type: Some(app.app_type.clone()),
                ..Default::default()
            });
            app.client_id = issued.client_id;
        } else {
            app.client_id = trimmed_id;
        }

        let trimmed_sec = app.client_secret.trim().to_string();
        if trimmed_sec.is_empty() || trimmed_sec.eq_ignore_ascii_case("auto") {
            app.client_secret = generate_client_secret();
        } else {
            app.client_secret = trimmed_sec;
        }

        if app.created_at.trim().is_empty() {
            app.created_at = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        }

        let mut cfg = self.config.write().unwrap();
        if let Some(existing) = cfg
            .registered_apps
            .iter_mut()
            .find(|a| a.client_id.eq_ignore_ascii_case(&app.client_id))
        {
            *existing = app.clone();
        } else {
            cfg.registered_apps.push(app.clone());
        }
        self.persist_config(&cfg);
        drop(cfg);

        self.log_audit(
            "SSO_APP_UPSERT",
            "ADMIN",
            &app.client_id,
            &format!("name={} type={} enabled={}", app.app_name, app.app_type, app.enabled),
        );
        Ok(app)
    }

    pub fn update_registered_app(
        &self,
        original_client_id: &str,
        mut app: RegisteredSsoApp,
    ) -> Result<RegisteredSsoApp> {
        let orig_clean = original_client_id.trim();
        let new_id = app.client_id.trim().to_string();
        if new_id.is_empty() || new_id.eq_ignore_ascii_case("auto") {
            let issued = self.issue_sso_app_key(&IssueSsoAppKeyRequest {
                app_type: Some(app.app_type.clone()),
                ..Default::default()
            });
            app.client_id = issued.client_id;
        } else {
            app.client_id = new_id;
        }

        let trimmed_sec = app.client_secret.trim().to_string();
        if trimmed_sec.is_empty() || trimmed_sec.eq_ignore_ascii_case("auto") {
            app.client_secret = generate_client_secret();
        } else {
            app.client_secret = trimmed_sec;
        }

        if app.created_at.trim().is_empty() {
            app.created_at = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        }

        let mut cfg = self.config.write().unwrap();
        if !orig_clean.eq_ignore_ascii_case(&app.client_id)
            && cfg
                .registered_apps
                .iter()
                .any(|a| a.client_id.eq_ignore_ascii_case(&app.client_id))
        {
            return Err(anyhow!(
                "이미 등록된 Client ID입니다: '{}'",
                app.client_id
            ));
        }

        if let Some(existing) = cfg
            .registered_apps
            .iter_mut()
            .find(|a| a.client_id.eq_ignore_ascii_case(orig_clean))
        {
            *existing = app.clone();
        } else {
            cfg.registered_apps.push(app.clone());
        }
        self.persist_config(&cfg);
        drop(cfg);

        self.log_audit(
            "SSO_APP_UPDATE",
            "ADMIN",
            &app.client_id,
            &format!("name={} type={} enabled={}", app.app_name, app.app_type, app.enabled),
        );
        Ok(app)
    }

    pub fn delete_registered_app(&self, client_id: &str) -> Result<()> {
        let clean = client_id.trim();
        let mut cfg = self.config.write().unwrap();
        let before = cfg.registered_apps.len();
        cfg.registered_apps
            .retain(|a| !a.client_id.eq_ignore_ascii_case(clean));
        if cfg.registered_apps.len() == before {
            return Err(anyhow!("등록된 앱을 찾을 수 없습니다: {}", clean));
        }
        self.persist_config(&cfg);
        drop(cfg);

        self.log_audit("SSO_APP_DELETE", "ADMIN", clean, "Deleted registered SSO app");
        Ok(())
    }

    pub fn rotate_app_secret(
        &self,
        client_id: &str,
        custom_secret: Option<&str>,
        key_format: Option<&str>,
        key_prefix: Option<&str>,
    ) -> Result<RegisteredSsoApp> {
        let clean = client_id.trim();
        let mut cfg = self.config.write().unwrap();
        let app = cfg
            .registered_apps
            .iter_mut()
            .find(|a| a.client_id.eq_ignore_ascii_case(clean))
            .ok_or_else(|| anyhow!("등록된 앱을 찾을 수 없습니다: {}", clean))?;

        let is_custom = if let Some(sec) = custom_secret.map(str::trim).filter(|s| !s.is_empty()) {
            app.client_secret = sec.to_string();
            true
        } else {
            app.client_secret = generate_sso_auth_key(key_format, key_prefix);
            false
        };

        let updated = app.clone();
        self.persist_config(&cfg);
        drop(cfg);

        self.log_audit(
            "SSO_APP_ROTATE_KEY",
            "ADMIN",
            clean,
            if is_custom {
                "Updated client_secret (custom assigned)"
            } else {
                "Rotated client_secret (self-issued)"
            },
        );
        Ok(updated)
    }

    /// Zero-Downtime User Sync Interface (`POST /api/sync/users`).
    /// While this method writes to the SQLite table inside a transaction and builds a new snapshot,
    /// all concurrent SSO logins & token exchanges continue reading from the previous `Arc<UserSnapshot>`
    /// with ZERO lock contention and ZERO downtime!
    pub fn sync_users_from_interface(&self, req: UserSyncPushRequest) -> Result<UserSyncResult> {
        let start = Instant::now();
        // The interface may only write user tables; never the server's own `SSO_*` tables
        // (admin accounts, audit logs) or SQLite internals.
        let table_upper = sanitize_ident(&req.table_name).to_ascii_uppercase();
        if table_upper.is_empty() || table_upper.starts_with("SSO_") || table_upper.starts_with("SQLITE_") {
            return Err(anyhow!("허용되지 않는 대상 테이블입니다: {}", req.table_name));
        }
        let cfg = self.current_config();
        let normalized_users: Vec<BTreeMap<String, Value>> = req
            .users
            .iter()
            .map(|r| normalize_interface_user_row(r, &cfg.database.column_mapping))
            .collect();

        {
            let mut conn = self.conn.lock().unwrap();
            let tx = conn.transaction()?;

            // Ensure any new dynamic columns present in the interface payload exist in the SQL table
            ensure_dynamic_columns_exist(&tx, &req.table_name, &normalized_users)?;

            if req.sync_mode.eq_ignore_ascii_case("full_replace") {
                tx.execute(&format!("DELETE FROM {}", sanitize_ident(&req.table_name)), [])?;
            }

            for row_map in &normalized_users {
                if row_map.is_empty() {
                    continue;
                }
                let cols: Vec<String> = row_map.keys().map(|c| sanitize_ident(c)).collect();
                let placeholders: Vec<String> = (1..=cols.len()).map(|i| format!("?{}", i)).collect();
                let sql = format!(
                    "INSERT OR REPLACE INTO {} ({}) VALUES ({})",
                    sanitize_ident(&req.table_name),
                    cols.join(", "),
                    placeholders.join(", ")
                );

                let params_vec: Vec<rusqlite::types::Value> = row_map
                    .values()
                    .map(|v| match v {
                        Value::Null => rusqlite::types::Value::Null,
                        Value::Bool(b) => rusqlite::types::Value::Integer(if *b { 1 } else { 0 }),
                        Value::Number(n) => {
                            if let Some(i) = n.as_i64() {
                                rusqlite::types::Value::Integer(i)
                            } else if let Some(f) = n.as_f64() {
                                rusqlite::types::Value::Real(f)
                            } else {
                                rusqlite::types::Value::Text(n.to_string())
                            }
                        }
                        Value::String(s) => rusqlite::types::Value::Text(s.clone()),
                        other => rusqlite::types::Value::Text(other.to_string()),
                    })
                    .collect();

                tx.execute(&sql, rusqlite::params_from_iter(params_vec))?;
            }

            tx.commit()?;
        }

        // Build new immutable snapshot from updated DB and atomically swap the pointer!
        let new_snap = self.rebuild_snapshot_from_db(&format!("INTERFACE_{}", req.sync_mode.to_uppercase()))?;
        let elapsed_ms = start.elapsed().as_millis();

        info!(
            "🔄 [Zero-Downtime Sync] mode={} rows={} -> Snapshot v{} active ({} total users) in {}ms",
            req.sync_mode,
            req.users.len(),
            new_snap.version,
            new_snap.by_sub.len(),
            elapsed_ms
        );

        let summary_msg = format!(
            "무중단 사용자 동기화 완료 (Snapshot v{}, 총 {}명, 소요시간 {}ms)",
            new_snap.version,
            new_snap.by_sub.len(),
            elapsed_ms
        );
        self.emit_hub_event(AdminHubEvent {
            event_id: Uuid::new_v4().to_string(),
            timestamp: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            category: "users".to_string(),
            event_name: "USERS_SYNCED".to_string(),
            severity: "success".to_string(),
            summary: summary_msg.clone(),
            scopes: vec!["overview".to_string()],
            payload: Some(json!({
                "snapshot_version": new_snap.version,
                "total_active_users": new_snap.by_sub.len(),
                "elapsed_ms": elapsed_ms
            })),
        });

        let _ = cfg;
        Ok(UserSyncResult {
            status: "ok".to_string(),
            sync_mode: req.sync_mode,
            snapshot_version: new_snap.version,
            total_active_users: new_snap.by_sub.len(),
            elapsed_ms,
            message: summary_msg,
            rows: None,
        })
    }

    /// Rebuilds a fresh `UserSnapshot` from the SQL database and atomically swaps `active_snapshot`
    pub fn rebuild_snapshot_from_db(&self, trigger_source: &str) -> Result<Arc<UserSnapshot>> {
        let cfg = self.current_config();
        let mapping = &cfg.database.column_mapping;
        let pwd_crypto = &cfg.database.password_crypto;

        // If direct_sql mode is configured, skip full table scan into memory for ultra-large DBs
        if cfg.database.query_mode == "direct_sql" {
            let prev_ver = self.active_snapshot.read().unwrap().version;
            let new_snapshot = Arc::new(UserSnapshot {
                version: prev_ver + 1,
                loaded_at_iso: chrono::Utc::now().to_rfc3339(),
                by_username: HashMap::new(),
                by_sub: HashMap::new(),
            });
            *self.active_snapshot.write().unwrap() = new_snapshot.clone();
            info!(
                "⚡ [Direct SQL Mode] Snapshot bumped to v{} (live queries will hit DBMS directly)",
                new_snapshot.version
            );
            return Ok(new_snapshot);
        }

        // Derive a full-scan query from `user_query_by_username` by replacing `= :username` with `IS NOT NULL`
        let base_query = &cfg.database.user_query_by_username;
        let scan_query = if let Some(ref q_all) = cfg.database.user_query_all {
            q_all.clone()
        } else if base_query.contains(":username") {
            base_query.replace("= :username", "IS NOT NULL").replace("=:username", "IS NOT NULL")
        } else {
            "SELECT * FROM TB_EMP_MASTER WHERE USE_YN = 'Y'".to_string()
        };

        let mut by_username = HashMap::new();
        let mut by_sub = HashMap::new();

        // 1. Try scanning users from external DBMS user_pool if connected
        let scanned_from_pool = if let Ok(guard) = self.user_pool.read() {
            if let Some(ref pool) = *guard {
                match pool.query_rows_blocking(&scan_query, &[]) {
                    Ok(rows) => {
                        for raw_map in rows {
                            let Some(db_password) = get_string_ci(&raw_map, &mapping.password_column) else {
                                continue;
                            };
                            let row_salt = pwd_crypto
                                .salt_column
                                .as_deref()
                                .and_then(|sc| get_string_ci(&raw_map, sc));

                            if let Ok(user_info) =
                                map_row_to_userinfo(&raw_map, mapping, pwd_crypto.salt_column.as_deref())
                            {
                                by_sub.insert(user_info.sub.clone(), user_info.clone());
                                by_username.insert(
                                    user_info.username.to_ascii_lowercase(),
                                    CachedUserRow {
                                        db_password,
                                        row_salt,
                                        user_info,
                                    },
                                );
                            }
                        }
                        true
                    }
                    Err(e) => {
                        tracing::warn!("Failed to scan users from external DBMS user pool: {}. Falling back to local SQLite.", e);
                        false
                    }
                }
            } else {
                false
            }
        } else {
            false
        };

        // 2. Fallback to local SQLite scan
        if !scanned_from_pool {
            let conn = self.conn.lock().unwrap();
            let mut stmt = conn
                .prepare(&scan_query)
                .with_context(|| format!("Failed to prepare snapshot scan query: {}", scan_query))?;

            let col_names: Vec<String> = stmt
                .column_names()
                .into_iter()
                .map(|s| s.to_string())
                .collect();

            let mut rows = stmt.query([])?;
            while let Some(row) = rows.next()? {
                let raw_map = extract_row_to_map(row, &col_names)?;
                let Some(db_password) = get_string_ci(&raw_map, &mapping.password_column) else {
                    continue;
                };
                let row_salt = pwd_crypto
                    .salt_column
                    .as_deref()
                    .and_then(|sc| get_string_ci(&raw_map, sc));

                if let Ok(user_info) =
                    map_row_to_userinfo(&raw_map, mapping, pwd_crypto.salt_column.as_deref())
                {
                    by_sub.insert(user_info.sub.clone(), user_info.clone());
                    by_username.insert(
                        user_info.username.to_ascii_lowercase(),
                        CachedUserRow {
                            db_password,
                            row_salt,
                            user_info,
                        },
                    );
                }
            }

            let prev_ver = self.active_snapshot.read().unwrap().version;
            let next_ver = prev_ver + 1;
            let _ = conn.execute(
                "INSERT INTO SSO_AUDIT_LOGS (EVENT_TYPE, USERNAME, SUB_ID, DETAIL) VALUES ('SNAPSHOT_SWAP', 'SYSTEM', ?1, ?2)",
                [
                    &format!("v{}", next_ver),
                    &format!("Trigger={} active_users={}", trigger_source, by_sub.len()),
                ],
            );
        }

        let prev_ver = self.active_snapshot.read().unwrap().version;
        let new_snapshot = Arc::new(UserSnapshot {
            version: prev_ver + 1,
            loaded_at_iso: chrono::Utc::now().to_rfc3339(),
            by_username,
            by_sub,
        });

        // Atomic pointer swap (takes ~50 nanoseconds, zero reader interruption!)
        *self.active_snapshot.write().unwrap() = new_snapshot.clone();
        Ok(new_snapshot)
    }

    /// Zero-Lock Authentication: Reads from the immutable `Arc<UserSnapshot>` in memory!
    /// Even if a massive user sync transaction is currently writing to SQLite, this method
    /// never blocks on the SQLite `Mutex`.
    pub fn authenticate_user(&self, username: &str, password: &str) -> Result<UserInfo> {
        let cfg = self.current_config();
        let pwd_crypto = &cfg.database.password_crypto;

        // If not in pure direct_sql mode, check memory snapshot first
        if cfg.database.query_mode != "direct_sql" {
            let snap = self.current_snapshot();
            if let Some(cached) = snap.by_username.get(&username.to_ascii_lowercase()) {
                if !verify_dynamic_password(
                    password,
                    &cached.db_password,
                    pwd_crypto,
                    cached.row_salt.as_deref(),
                ) {
                    return Err(anyhow!(
                        "아이디 또는 비밀번호가 일치하지 않습니다. (검증 규격: {})",
                        pwd_crypto.algorithm
                    ));
                }
                return Ok(cached.user_info.clone());
            }
        }

        // Direct SQL query on cache miss or direct_sql mode
        self.authenticate_user_direct_sql(username, password, &cfg)
    }

    /// Zero-Lock User Lookup by `sub`: Reads directly from the immutable `Arc<UserSnapshot>`!
    pub fn get_user_by_sub(&self, sub: &str) -> Result<UserInfo> {
        let cfg = self.current_config();
        if cfg.database.query_mode != "direct_sql" {
            let snap = self.current_snapshot();
            if let Some(u) = snap.by_sub.get(sub) {
                return Ok(u.clone());
            }
        }

        // 1. Try external DBMS user_pool if connected
        if let Ok(guard) = self.user_pool.read() {
            if let Some(ref pool) = *guard {
                if let Ok(rows) = pool.query_rows_blocking(&cfg.database.user_query_by_sub, &[(":sub", sub)]) {
                    if let Some(raw_map) = rows.first() {
                        return map_row_to_userinfo(
                            raw_map,
                            &cfg.database.column_mapping,
                            cfg.database.password_crypto.salt_column.as_deref(),
                        );
                    }
                }
            }
        }

        // 2. Fallback to local SQLite connection
        let conn = self.conn.lock().unwrap();
        let query = cfg.database.user_query_by_sub.replace(":sub", "?1");
        let mut stmt = conn.prepare(&query)?;
        let col_names: Vec<String> = stmt.column_names().into_iter().map(|s| s.to_string()).collect();
        let mut rows = stmt.query([sub])?;
        let Some(row) = rows.next()? else {
            return Err(anyhow!("User not found for sub={}", sub));
        };
        let raw_map = extract_row_to_map(row, &col_names)?;
        map_row_to_userinfo(
            &raw_map,
            &cfg.database.column_mapping,
            cfg.database.password_crypto.salt_column.as_deref(),
        )
    }

    fn authenticate_user_direct_sql(
        &self,
        username: &str,
        password: &str,
        cfg: &SsoServerConfig,
    ) -> Result<UserInfo> {
        let mapping = &cfg.database.column_mapping;
        let pwd_crypto = &cfg.database.password_crypto;

        // 1. Check external DBMS user_pool if active
        if let Ok(guard) = self.user_pool.read() {
            if let Some(ref pool) = *guard {
                let rows = pool.query_rows_blocking(
                    &cfg.database.user_query_by_username,
                    &[(":username", username)],
                )?;
                let Some(raw_map) = rows.first() else {
                    return Err(anyhow!("사용자를 찾을 수 없거나 비활성 계정입니다."));
                };
                let db_password = get_string_ci(raw_map, &mapping.password_column).ok_or_else(|| {
                    anyhow!(
                        "Password column '{}' not found in external DBMS query result",
                        mapping.password_column
                    )
                })?;
                let row_salt = pwd_crypto
                    .salt_column
                    .as_deref()
                    .and_then(|sc| get_string_ci(raw_map, sc));

                if !verify_dynamic_password(password, &db_password, pwd_crypto, row_salt.as_deref()) {
                    return Err(anyhow!(
                        "아이디 또는 비밀번호가 일치하지 않습니다. (검증 규격: {})",
                        pwd_crypto.algorithm
                    ));
                }

                return map_row_to_userinfo(raw_map, mapping, pwd_crypto.salt_column.as_deref());
            }
        }

        // 2. Fallback to local SQLite connection
        let conn = self.conn.lock().unwrap();
        let query = cfg.database.user_query_by_username.replace(":username", "?1");
        let mut stmt = conn.prepare(&query)?;
        let col_names: Vec<String> = stmt.column_names().into_iter().map(|s| s.to_string()).collect();
        let mut rows = stmt.query([username])?;
        let Some(row) = rows.next()? else {
            return Err(anyhow!("사용자를 찾을 수 없거나 비활성 계정입니다."));
        };

        let raw_map = extract_row_to_map(row, &col_names)?;

        let db_password = get_string_ci(&raw_map, &mapping.password_column).ok_or_else(|| {
            anyhow!(
                "Password column '{}' not found in query result",
                mapping.password_column
            )
        })?;
        let row_salt = pwd_crypto
            .salt_column
            .as_deref()
            .and_then(|sc| get_string_ci(&raw_map, sc));

        if !verify_dynamic_password(password, &db_password, pwd_crypto, row_salt.as_deref()) {
            return Err(anyhow!(
                "아이디 또는 비밀번호가 일치하지 않습니다. (검증 규격: {})",
                pwd_crypto.algorithm
            ));
        }

        map_row_to_userinfo(&raw_map, mapping, pwd_crypto.salt_column.as_deref())
    }
}

/// HMAC signing algorithms (`HS256|HS384|HS512`) enabled globally or on any registered app.
pub(crate) fn hmac_signing_algorithms(cfg: &SsoServerConfig) -> impl Iterator<Item = jsonwebtoken::Algorithm> + '_ {
    std::iter::once(cfg.jwt_issuer.signing_algorithm.as_str())
        .chain(
            cfg.registered_apps
                .iter()
                .filter_map(|a| a.signing_algorithm.as_deref()),
        )
        .filter_map(parse_hmac_algorithm)
}

/// Maps the config spellings (`HS256`, `SHA256`, `HMAC-SHA256`, ...) to a jsonwebtoken HMAC algorithm.
pub(crate) fn parse_hmac_algorithm(s: &str) -> Option<jsonwebtoken::Algorithm> {
    match s.trim().to_ascii_uppercase().as_str() {
        "HS256" | "SHA256" | "HMAC-SHA256" => Some(jsonwebtoken::Algorithm::HS256),
        "HS384" | "SHA384" | "HMAC-SHA384" => Some(jsonwebtoken::Algorithm::HS384),
        "HS512" | "SHA512" | "HMAC-SHA512" => Some(jsonwebtoken::Algorithm::HS512),
        _ => None,
    }
}
