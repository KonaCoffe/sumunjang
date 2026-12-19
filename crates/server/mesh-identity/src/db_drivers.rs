use anyhow::{anyhow, Context, Result};
use mesh_common::{DbConnectionTestRequest, DbConnectionTestResponse};
use rusqlite::types::ValueRef;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Instant,
};
use tokio_util::compat::{Compat, TokioAsyncWriteCompatExt};
use tracing::warn;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DbDriverType {
    Sqlite,
    Postgres,
    Mysql,
    Mssql,
    Oracle,
}

impl DbDriverType {
    pub fn from_str_loose(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "postgres" | "postgresql" | "pg" => DbDriverType::Postgres,
            "mysql" | "mariadb" => DbDriverType::Mysql,
            "mssql" | "sqlserver" | "tds" => DbDriverType::Mssql,
            "oracle" | "orcl" | "oci" => DbDriverType::Oracle,
            _ => DbDriverType::Sqlite,
        }
    }

    pub fn detect_from_connection_string(conn_str: &str, fallback_driver: &str) -> Self {
        let trimmed = conn_str.trim().to_ascii_lowercase();
        if trimmed.starts_with("postgres://") || trimmed.starts_with("postgresql://") {
            DbDriverType::Postgres
        } else if trimmed.starts_with("mysql://") {
            DbDriverType::Mysql
        } else if trimmed.starts_with("mssql://")
            || trimmed.starts_with("sqlserver://")
            || trimmed.starts_with("jdbc:sqlserver:")
            || (trimmed.contains("server=") && trimmed.contains("database="))
        {
            DbDriverType::Mssql
        } else if trimmed.starts_with("oracle://") || (trimmed.contains(':') && trimmed.contains("1521")) {
            DbDriverType::Oracle
        } else {
            Self::from_str_loose(fallback_driver)
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            DbDriverType::Sqlite => "sqlite",
            DbDriverType::Postgres => "postgres",
            DbDriverType::Mysql => "mysql",
            DbDriverType::Mssql => "mssql",
            DbDriverType::Oracle => "oracle",
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            DbDriverType::Sqlite => "SQLite (Embedded/File)",
            DbDriverType::Postgres => "PostgreSQL",
            DbDriverType::Mysql => "MySQL / MariaDB",
            DbDriverType::Mssql => "Microsoft SQL Server",
            DbDriverType::Oracle => "Oracle Database",
        }
    }
}

/// Query rewritten for target DBMS dialect with parameter mappings
#[derive(Debug, Clone)]
pub struct RewrittenQuery {
    pub sql: String,
    pub original_sql: String,
    pub param_names: Vec<String>,
}

/// Translates `:param` identifiers in SQL to the target DBMS placeholder dialect
pub fn rewrite_query_for_driver(driver: DbDriverType, query: &str) -> RewrittenQuery {
    let mut param_names = Vec::new();
    let mut out = String::with_capacity(query.len() + 32);

    let chars: Vec<char> = query.chars().collect();
    let mut i = 0;
    let mut param_idx = 1;

    while i < chars.len() {
        let c = chars[i];
        if c == '\'' {
            // String literal - consume until closing quote
            out.push(c);
            i += 1;
            while i < chars.len() {
                let sc = chars[i];
                out.push(sc);
                if sc == '\'' {
                    if i + 1 < chars.len() && chars[i + 1] == '\'' {
                        i += 1;
                        out.push('\'');
                    } else {
                        break;
                    }
                }
                i += 1;
            }
        } else if c == ':'
            && i + 1 < chars.len()
            && (chars[i + 1].is_ascii_alphabetic() || chars[i + 1] == '_')
            && (i == 0 || !chars[i - 1].is_ascii_alphanumeric() && chars[i - 1] != ':')
        {
            // Named parameter :param_name
            let mut name = String::new();
            i += 1;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                name.push(chars[i]);
                i += 1;
            }

            match driver {
                DbDriverType::Postgres => {
                    out.push_str(&format!("${}", param_idx));
                }
                DbDriverType::Mysql => {
                    out.push('?');
                }
                DbDriverType::Mssql => {
                    out.push_str(&format!("@P{}", param_idx));
                }
                DbDriverType::Oracle => {
                    out.push_str(&format!(":{}", param_idx));
                }
                DbDriverType::Sqlite => {
                    out.push_str(&format!("?{}", param_idx));
                }
            }

            param_names.push(name);
            param_idx += 1;
            continue;
        } else {
            out.push(c);
        }
        i += 1;
    }

    RewrittenQuery {
        sql: out,
        original_sql: query.to_string(),
        param_names,
    }
}

/// Looks a named parameter up by name, accepting the key with or without its leading `:` (both conventions
/// exist in callers; matching only the bare name silently bound an empty string for every `":name"` key).
fn named_param_value(named_params: &[(&str, &str)], name: &str) -> String {
    let bare = name.trim_start_matches(':');
    named_params
        .iter()
        .find(|(k, _)| k.trim_start_matches(':').eq_ignore_ascii_case(bare))
        .map(|(_, v)| v.to_string())
        .unwrap_or_default()
}

/// Unified multi-DBMS connection pool supporting SQLite, Postgres, MySQL, MSSQL, and Oracle
pub enum UniversalDbPool {
    Sqlite {
        conn: Arc<Mutex<rusqlite::Connection>>,
        conn_str: String,
    },
    Postgres {
        conn_str: String,
        client: Arc<PgHandle>,
    },
    Mysql {
        conn_str: String,
        pool: mysql::Pool,
    },
    Mssql {
        conn_str: String,
        client: Arc<tokio::sync::Mutex<tiberius::Client<Compat<tokio::net::TcpStream>>>>,
    },
    Oracle {
        conn_str: String,
        conn: Arc<Mutex<oracle::Connection>>,
    },
}

impl Clone for UniversalDbPool {
    fn clone(&self) -> Self {
        match self {
            Self::Sqlite { conn, conn_str } => Self::Sqlite {
                conn: Arc::clone(conn),
                conn_str: conn_str.clone(),
            },
            Self::Postgres { conn_str, client } => Self::Postgres {
                conn_str: conn_str.clone(),
                client: Arc::clone(client),
            },
            Self::Mysql { conn_str, pool } => Self::Mysql {
                conn_str: conn_str.clone(),
                pool: pool.clone(),
            },
            Self::Mssql { conn_str, client } => Self::Mssql {
                conn_str: conn_str.clone(),
                client: Arc::clone(client),
            },
            Self::Oracle { conn_str, conn } => Self::Oracle {
                conn_str: conn_str.clone(),
                conn: Arc::clone(conn),
            },
        }
    }
}

impl UniversalDbPool {
    pub fn driver_type(&self) -> DbDriverType {
        match self {
            Self::Sqlite { .. } => DbDriverType::Sqlite,
            Self::Postgres { .. } => DbDriverType::Postgres,
            Self::Mysql { .. } => DbDriverType::Mysql,
            Self::Mssql { .. } => DbDriverType::Mssql,
            Self::Oracle { .. } => DbDriverType::Oracle,
        }
    }

    pub fn connection_string(&self) -> &str {
        match self {
            Self::Sqlite { conn_str, .. } => conn_str,
            Self::Postgres { conn_str, .. } => conn_str,
            Self::Mysql { conn_str, .. } => conn_str,
            Self::Mssql { conn_str, .. } => conn_str,
            Self::Oracle { conn_str, .. } => conn_str,
        }
    }

    /// Connects to the designated DBMS backend
    pub async fn connect(driver: DbDriverType, conn_str: &str, timeout_ms: u64) -> Result<Self> {
        match driver {
            DbDriverType::Sqlite => {
                let conn = open_sqlite_conn(conn_str)?;
                Ok(Self::Sqlite {
                    conn: Arc::new(Mutex::new(conn)),
                    conn_str: conn_str.to_string(),
                })
            }
            DbDriverType::Postgres => {
                let client = connect_postgres(conn_str, timeout_ms).await?;
                Ok(Self::Postgres {
                    conn_str: conn_str.to_string(),
                    client: Arc::new(PgHandle::new(client, conn_str, timeout_ms)),
                })
            }
            DbDriverType::Mysql => {
                let pool = connect_mysql(conn_str)?;
                Ok(Self::Mysql {
                    conn_str: conn_str.to_string(),
                    pool,
                })
            }
            DbDriverType::Mssql => {
                let client = connect_mssql(conn_str, timeout_ms).await?;
                Ok(Self::Mssql {
                    conn_str: conn_str.to_string(),
                    client: Arc::new(tokio::sync::Mutex::new(client)),
                })
            }
            DbDriverType::Oracle => {
                let conn = connect_oracle(conn_str)?;
                Ok(Self::Oracle {
                    conn_str: conn_str.to_string(),
                    conn: Arc::new(Mutex::new(conn)),
                })
            }
        }
    }

    /// Blocking connect helper for sync contexts
    pub fn connect_blocking(driver: DbDriverType, conn_str: &str, timeout_ms: u64) -> Result<Self> {
        let fut = Self::connect(driver, conn_str, timeout_ms);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            tokio::task::block_in_place(|| handle.block_on(fut))
        } else {
            tokio::runtime::Runtime::new()?.block_on(fut)
        }
    }

    /// Asynchronously queries rows returning column-value maps
    pub async fn query_rows(
        &self,
        raw_sql: &str,
        named_params: &[(&str, &str)],
    ) -> Result<Vec<BTreeMap<String, Value>>> {
        let driver = self.driver_type();
        let rewritten = rewrite_query_for_driver(driver, raw_sql);
        let param_values: Vec<String> = rewritten
            .param_names
            .iter()
            .map(|name| named_param_value(named_params, name))
            .collect();

        match self {
            Self::Sqlite { conn, .. } => {
                let conn = Arc::clone(conn);
                tokio::task::spawn_blocking(move || {
                    let guard = conn.lock().unwrap();
                    let mut stmt = guard.prepare(&rewritten.sql)?;
                    let col_names: Vec<String> =
                        stmt.column_names().into_iter().map(|s| s.to_string()).collect();
                    let params_ref: Vec<&dyn rusqlite::ToSql> = param_values
                        .iter()
                        .map(|v| v as &dyn rusqlite::ToSql)
                        .collect();
                    let mut rows = stmt.query(params_ref.as_slice())?;
                    let mut out = Vec::new();
                    while let Some(row) = rows.next()? {
                        out.push(extract_sqlite_row(row, &col_names)?);
                    }
                    Ok(out)
                })
                .await?
            }
            Self::Postgres { client, .. } => {
                let client = client.get().await?;
                let params_ref: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = param_values
                    .iter()
                    .map(|v| v as &(dyn tokio_postgres::types::ToSql + Sync))
                    .collect();
                let rows = client.query(&rewritten.sql, params_ref.as_slice()).await?;
                let mut out = Vec::new();
                for row in rows {
                    let mut map = BTreeMap::new();
                    for (i, col) in row.columns().iter().enumerate() {
                        let name = col.name().to_string();
                        let val: Option<String> = row.get(i);
                        map.insert(name, val.map(Value::String).unwrap_or(Value::Null));
                    }
                    out.push(map);
                }
                Ok(out)
            }
            Self::Mysql { pool, .. } => {
                let pool = pool.clone();
                tokio::task::spawn_blocking(move || {
                    use mysql::prelude::Queryable;
                    let mut conn = pool.get_conn()?;
                    let params_vec: Vec<mysql::Value> = param_values
                        .into_iter()
                        .map(mysql::Value::from)
                        .collect();
                    let stmt = conn.prep(&rewritten.sql)?;
                    let query_result = conn.exec_iter(&stmt, params_vec)?;
                    let columns = query_result.columns().as_ref().to_vec();
                    let mut out = Vec::new();
                    for row_res in query_result {
                        let row = row_res?;
                        let mut map = BTreeMap::new();
                        for (idx, col) in columns.iter().enumerate() {
                            let col_name = col.name_str().to_string();
                            let val: mysql::Value = row.get(idx).unwrap_or(mysql::Value::NULL);
                            let json_val = match val {
                                mysql::Value::NULL => Value::Null,
                                mysql::Value::Bytes(b) => {
                                    Value::String(String::from_utf8_lossy(&b).into_owned())
                                }
                                mysql::Value::Int(i) => json!(i),
                                mysql::Value::UInt(u) => json!(u),
                                mysql::Value::Float(f) => json!(f),
                                mysql::Value::Double(d) => json!(d),
                                mysql::Value::Date(y, m, d, h, i, s, _) => {
                                    Value::String(format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", y, m, d, h, i, s))
                                }
                                mysql::Value::Time(neg, d, h, m, s, _) => {
                                    Value::String(format!("{}{:02}:{:02}:{:02}", if neg { "-" } else { "" }, d * 24 + u32::from(h), m, s))
                                }
                            };
                            map.insert(col_name, json_val);
                        }
                        out.push(map);
                    }
                    Ok(out)
                })
                .await?
            }
            Self::Mssql { client, .. } => {
                let mut guard = client.lock().await;
                let mut query = tiberius::Query::new(&rewritten.sql);
                for pv in param_values {
                    query.bind(pv);
                }
                let stream = query.query(&mut *guard).await?;
                let rows = stream.into_first_result().await?;
                let mut out = Vec::new();
                for row in rows {
                    let mut map = BTreeMap::new();
                    for (idx, col) in row.columns().iter().enumerate() {
                        let col_name = col.name().to_string();
                        let str_val: Option<&str> = row.get(idx);
                        if let Some(s) = str_val {
                            map.insert(col_name, Value::String(s.to_string()));
                        } else if let Some(i) = row.get::<i64, _>(idx) {
                            map.insert(col_name, json!(i));
                        } else if let Some(i) = row.get::<i32, _>(idx) {
                            map.insert(col_name, json!(i));
                        } else if let Some(b) = row.get::<bool, _>(idx) {
                            map.insert(col_name, json!(b));
                        } else {
                            map.insert(col_name, Value::Null);
                        }
                    }
                    out.push(map);
                }
                Ok(out)
            }
            Self::Oracle { conn, .. } => {
                let conn = Arc::clone(conn);
                tokio::task::spawn_blocking(move || {
                    let guard = conn.lock().unwrap();
                    let params_ref: Vec<&dyn oracle::sql_type::ToSql> = param_values
                        .iter()
                        .map(|v| v as &dyn oracle::sql_type::ToSql)
                        .collect();
                    let rows = guard.query(&rewritten.sql, params_ref.as_slice())?;
                    let col_names: Vec<String> = rows
                        .column_info()
                        .iter()
                        .map(|c| c.name().to_string())
                        .collect();
                    let mut out = Vec::new();
                    for row_res in rows {
                        let row = row_res?;
                        let mut map = BTreeMap::new();
                        for (idx, name) in col_names.iter().enumerate() {
                            let str_val: Option<String> = row.get(idx).ok();
                            map.insert(name.clone(), str_val.map(Value::String).unwrap_or(Value::Null));
                        }
                        out.push(map);
                    }
                    Ok(out)
                })
                .await?
            }
        }
    }

    /// Asynchronously executes DML (INSERT, UPDATE, DELETE)
    pub async fn execute_dml(&self, raw_sql: &str, named_params: &[(&str, &str)]) -> Result<u64> {
        let driver = self.driver_type();
        let rewritten = rewrite_query_for_driver(driver, raw_sql);
        let param_values: Vec<String> = rewritten
            .param_names
            .iter()
            .map(|name| named_param_value(named_params, name))
            .collect();

        match self {
            Self::Sqlite { conn, .. } => {
                let conn = Arc::clone(conn);
                tokio::task::spawn_blocking(move || {
                    let guard = conn.lock().unwrap();
                    let params_ref: Vec<&dyn rusqlite::ToSql> = param_values
                        .iter()
                        .map(|v| v as &dyn rusqlite::ToSql)
                        .collect();
                    let affected = guard.execute(&rewritten.sql, params_ref.as_slice())?;
                    Ok(affected as u64)
                })
                .await?
            }
            Self::Postgres { client, .. } => {
                let client = client.get().await?;
                let params_ref: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = param_values
                    .iter()
                    .map(|v| v as &(dyn tokio_postgres::types::ToSql + Sync))
                    .collect();
                let affected = client.execute(&rewritten.sql, params_ref.as_slice()).await?;
                Ok(affected)
            }
            Self::Mysql { pool, .. } => {
                let pool = pool.clone();
                tokio::task::spawn_blocking(move || {
                    use mysql::prelude::Queryable;
                    let mut conn = pool.get_conn()?;
                    let params_vec: Vec<mysql::Value> = param_values
                        .into_iter()
                        .map(mysql::Value::from)
                        .collect();
                    conn.exec_drop(&rewritten.sql, params_vec)?;
                    Ok(conn.affected_rows())
                })
                .await?
            }
            Self::Mssql { client, .. } => {
                let mut guard = client.lock().await;
                let mut query = tiberius::Query::new(&rewritten.sql);
                for pv in param_values {
                    query.bind(pv);
                }
                let res = query.execute(&mut *guard).await?;
                Ok(res.total() as u64)
            }
            Self::Oracle { conn, .. } => {
                let conn = Arc::clone(conn);
                tokio::task::spawn_blocking(move || {
                    let guard = conn.lock().unwrap();
                    let params_ref: Vec<&dyn oracle::sql_type::ToSql> = param_values
                        .iter()
                        .map(|v| v as &dyn oracle::sql_type::ToSql)
                        .collect();
                    guard.execute(&rewritten.sql, params_ref.as_slice())?;
                    guard.commit()?;
                    Ok(1u64)
                })
                .await?
            }
        }
    }

    /// Executes multiple SQL statements sequentially or batch
    pub async fn execute_batch(&self, sql: &str) -> Result<()> {
        let trimmed = sql.trim();
        if trimmed.is_empty() {
            return Ok(());
        }

        match self {
            Self::Sqlite { conn, .. } => {
                let conn = Arc::clone(conn);
                let sql_s = trimmed.to_string();
                tokio::task::spawn_blocking(move || {
                    let guard = conn.lock().unwrap();
                    guard.execute_batch(&sql_s)?;
                    Ok(())
                })
                .await?
            }
            Self::Postgres { client, .. } => {
                client.get().await?.batch_execute(trimmed).await?;
                Ok(())
            }
            Self::Mysql { pool, .. } => {
                let pool = pool.clone();
                let sql_s = trimmed.to_string();
                tokio::task::spawn_blocking(move || {
                    use mysql::prelude::Queryable;
                    let mut conn = pool.get_conn()?;
                    for stmt in sql_s.split(';') {
                        let st = stmt.trim();
                        if !st.is_empty() {
                            conn.query_drop(st)?;
                        }
                    }
                    Ok(())
                })
                .await?
            }
            Self::Mssql { client, .. } => {
                let mut guard = client.lock().await;
                for stmt in trimmed.split(';') {
                    let st = stmt.trim();
                    if !st.is_empty() {
                        guard.simple_query(st).await?;
                    }
                }
                Ok(())
            }
            Self::Oracle { conn, .. } => {
                let conn = Arc::clone(conn);
                let sql_s = trimmed.to_string();
                tokio::task::spawn_blocking(move || {
                    let guard = conn.lock().unwrap();
                    for stmt in sql_s.split(';') {
                        let st = stmt.trim();
                        if !st.is_empty() {
                            let _ = guard.execute(st, &[]);
                        }
                    }
                    let _ = guard.commit();
                    Ok(())
                })
                .await?
            }
        }
    }

    /// Blocking query helper for sync contexts
    pub fn query_rows_blocking(
        &self,
        raw_sql: &str,
        named_params: &[(&str, &str)],
    ) -> Result<Vec<BTreeMap<String, Value>>> {
        let fut = self.query_rows(raw_sql, named_params);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            tokio::task::block_in_place(|| handle.block_on(fut))
        } else {
            tokio::runtime::Runtime::new()?.block_on(fut)
        }
    }

    /// Blocking execute helper for sync contexts
    pub fn execute_dml_blocking(&self, raw_sql: &str, named_params: &[(&str, &str)]) -> Result<u64> {
        let fut = self.execute_dml(raw_sql, named_params);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            tokio::task::block_in_place(|| handle.block_on(fut))
        } else {
            tokio::runtime::Runtime::new()?.block_on(fut)
        }
    }

    /// Blocking execute_batch helper for sync contexts
    pub fn execute_batch_blocking(&self, sql: &str) -> Result<()> {
        let fut = self.execute_batch(sql);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            tokio::task::block_in_place(|| handle.block_on(fut))
        } else {
            tokio::runtime::Runtime::new()?.block_on(fut)
        }
    }

    /// Runs a connectivity ping and version check
    pub async fn ping_and_version(&self) -> Result<String> {
        match self {
            Self::Sqlite { conn, .. } => {
                let guard = conn.lock().unwrap();
                let ver: String = guard.query_row("SELECT sqlite_version()", [], |r| r.get(0))?;
                Ok(format!("SQLite v{}", ver))
            }
            Self::Postgres { client, .. } => {
                let row = client.get().await?.query_one("SELECT version()", &[]).await?;
                let ver: String = row.get(0);
                Ok(ver)
            }
            Self::Mysql { pool, .. } => {
                let pool = pool.clone();
                tokio::task::spawn_blocking(move || {
                    use mysql::prelude::Queryable;
                    let mut conn = pool.get_conn()?;
                    let ver: Option<String> = conn.query_first("SELECT VERSION()")?;
                    Ok(format!("MySQL/MariaDB v{}", ver.unwrap_or_default()))
                })
                .await?
            }
            Self::Mssql { client, .. } => {
                let mut guard = client.lock().await;
                let stream = guard.simple_query("SELECT @@VERSION").await?;
                let row = stream.into_row().await?.ok_or_else(|| anyhow!("No version row"))?;
                let ver = row.get::<&str, _>(0).unwrap_or("MSSQL Server");
                Ok(ver.to_string())
            }
            Self::Oracle { conn, .. } => {
                let conn = Arc::clone(conn);
                tokio::task::spawn_blocking(move || {
                    let guard = conn.lock().unwrap();
                    let ver = guard.server_version()?;
                    Ok(format!("Oracle DB v{} ({})", ver.0, ver.1))
                })
                .await?
            }
        }
    }
}

// ============================================================================
// Driver Specific Connection Factories
// ============================================================================

fn is_in_memory_sqlite(conn_str: &str) -> bool {
    let s = conn_str.trim();
    s.is_empty() || s == ":memory:" || s.eq_ignore_ascii_case("memory")
}

pub fn open_sqlite_conn(conn_str: &str) -> Result<rusqlite::Connection> {
    let conn = if is_in_memory_sqlite(conn_str) {
        rusqlite::Connection::open_in_memory()?
    } else {
        let path_str = conn_str.strip_prefix("file:").unwrap_or(conn_str);
        let path = std::path::Path::new(path_str);
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        rusqlite::Connection::open(path)
            .with_context(|| format!("Failed to open SQLite database at {}", path_str))?
    };
    let _ = conn.execute_batch(
        "PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;",
    );
    Ok(conn)
}

/// A PostgreSQL client that replaces itself when its connection has died (DBMS restart, dropped TCP):
/// `tokio_postgres::Client` never reconnects on its own, so without this every later query would fail forever.
pub struct PgHandle {
    client: std::sync::RwLock<Arc<tokio_postgres::Client>>,
    conn_str: String,
    timeout_ms: u64,
    reconnecting: tokio::sync::Mutex<()>,
}

impl PgHandle {
    fn new(client: tokio_postgres::Client, conn_str: &str, timeout_ms: u64) -> Self {
        Self {
            client: std::sync::RwLock::new(Arc::new(client)),
            conn_str: conn_str.to_string(),
            timeout_ms,
            reconnecting: tokio::sync::Mutex::new(()),
        }
    }

    /// A live client, reconnecting first if the current one is closed (one caller reconnects, the rest wait).
    async fn get(&self) -> Result<Arc<tokio_postgres::Client>> {
        let current = self.client.read().unwrap().clone();
        if !current.is_closed() {
            return Ok(current);
        }
        let _guard = self.reconnecting.lock().await;
        let current = self.client.read().unwrap().clone();
        if !current.is_closed() {
            return Ok(current);
        }
        let fresh = Arc::new(connect_postgres(&self.conn_str, self.timeout_ms).await?);
        *self.client.write().unwrap() = Arc::clone(&fresh);
        tracing::info!("🔁 PostgreSQL connection re-established");
        Ok(fresh)
    }
}

async fn connect_postgres(conn_str: &str, _timeout_ms: u64) -> Result<tokio_postgres::Client> {
    let (client, connection) = tokio_postgres::connect(conn_str, tokio_postgres::NoTls)
        .await
        .with_context(|| format!("PostgreSQL connection failed to '{}'", conn_str))?;

    tokio::spawn(async move {
        if let Err(e) = connection.await {
            warn!("PostgreSQL connection error: {}", e);
        }
    });

    Ok(client)
}

fn connect_mysql(conn_str: &str) -> Result<mysql::Pool> {
    let opts = mysql::Opts::from_url(conn_str)
        .with_context(|| format!("Invalid MySQL connection string: '{}'", conn_str))?;
    let pool = mysql::Pool::new(opts)
        .with_context(|| format!("Failed to initialize MySQL pool: '{}'", conn_str))?;
    Ok(pool)
}

async fn connect_mssql(
    conn_str: &str,
    _timeout_ms: u64,
) -> Result<tiberius::Client<Compat<tokio::net::TcpStream>>> {
    let config = if conn_str.starts_with("mssql://") || conn_str.starts_with("sqlserver://") {
        parse_mssql_url(conn_str)?
    } else if conn_str.starts_with("jdbc:sqlserver:") {
        tiberius::Config::from_jdbc_string(conn_str)?
    } else {
        tiberius::Config::from_ado_string(conn_str)?
    };

    let tcp = tokio::net::TcpStream::connect(config.get_addr())
        .await
        .with_context(|| format!("Failed to connect TCP stream for MSSQL"))?;
    tcp.set_nodelay(true)?;

    let client = tiberius::Client::connect(config, tcp.compat_write())
        .await
        .with_context(|| format!("TDS handshake failed for MSSQL"))?;

    Ok(client)
}

fn parse_mssql_url(url_str: &str) -> Result<tiberius::Config> {
    let url = url::Url::parse(url_str)?;
    let mut cfg = tiberius::Config::new();

    let host = url.host_str().unwrap_or("127.0.0.1");
    let port = url.port().unwrap_or(1433);
    cfg.host(host);
    cfg.port(port);

    if !url.username().is_empty() {
        cfg.authentication(tiberius::AuthMethod::sql_server(
            url.username(),
            url.password().unwrap_or(""),
        ));
    }

    let db_path = url.path().trim_start_matches('/');
    if !db_path.is_empty() {
        cfg.database(db_path);
    }

    for (k, v) in url.query_pairs() {
        if k.eq_ignore_ascii_case("trustservercertificate") && v == "true" {
            cfg.trust_cert();
        }
    }

    Ok(cfg)
}

fn connect_oracle(conn_str: &str) -> Result<oracle::Connection> {
    let trimmed = conn_str.trim();
    if let Some(rest) = trimmed.strip_prefix("oracle://") {
        if let Ok(url) = url::Url::parse(trimmed) {
            let user = url.username();
            let pass = url.password().unwrap_or("");
            let host = url.host_str().unwrap_or("localhost");
            let port = url.port().unwrap_or(1521);
            let service = url.path().trim_start_matches('/');
            let easy_connect = format!("//{}:{}/{}", host, port, service);
            return oracle::Connection::connect(user, pass, &easy_connect)
                .with_context(|| format!("Oracle EasyConnect failed to {}", easy_connect));
        }
        let _ = rest;
    }

    if trimmed.contains('/') && trimmed.contains('@') {
        let parts: Vec<&str> = trimmed.splitn(2, '@').collect();
        let user_pass: Vec<&str> = parts[0].splitn(2, '/').collect();
        let connect_string = parts[1];
        let user = user_pass[0];
        let pass = user_pass.get(1).copied().unwrap_or("");
        return oracle::Connection::connect(user, pass, connect_string)
            .with_context(|| format!("Oracle connect failed for user '{}'", user));
    }

    oracle::Connection::connect("system", "oracle", trimmed)
        .with_context(|| format!("Oracle connect failed: {}", trimmed))
}

fn extract_sqlite_row(
    row: &rusqlite::Row<'_>,
    col_names: &[String],
) -> Result<BTreeMap<String, Value>> {
    let mut map = BTreeMap::new();
    for (idx, col_name) in col_names.iter().enumerate() {
        let val_ref = row.get_ref(idx)?;
        let json_val = match val_ref {
            ValueRef::Null => Value::Null,
            ValueRef::Integer(i) => json!(i),
            ValueRef::Real(f) => json!(f),
            ValueRef::Text(t) => Value::String(String::from_utf8_lossy(t).into_owned()),
            ValueRef::Blob(b) => Value::String(format!("<blob:{} bytes>", b.len())),
        };
        map.insert(col_name.clone(), json_val);
    }
    Ok(map)
}

// ============================================================================
// DBMS Connectivity Test Diagnostic Helper
// ============================================================================

pub async fn run_db_connection_test(req: DbConnectionTestRequest) -> DbConnectionTestResponse {
    let start = Instant::now();
    let target = req.target.unwrap_or_else(|| "user_db".to_string());
    let conn_str = req.connection_string.unwrap_or_else(|| ":memory:".to_string());
    let driver = if let Some(d) = req.driver.as_deref().filter(|s| !s.trim().is_empty()) {
        DbDriverType::from_str_loose(d)
    } else {
        DbDriverType::detect_from_connection_string(&conn_str, "sqlite")
    };
    let timeout_ms = req.connect_timeout_ms.unwrap_or(5000);

    let test_query = req.test_query.as_deref().filter(|s| !s.trim().is_empty()).unwrap_or(
        match driver {
            DbDriverType::Oracle => "SELECT 1 FROM DUAL",
            DbDriverType::Sqlite => "SELECT sqlite_version()",
            DbDriverType::Postgres => "SELECT 1",
            DbDriverType::Mysql => "SELECT 1",
            DbDriverType::Mssql => "SELECT 1",
        },
    );

    let rewritten = rewrite_query_for_driver(driver, test_query);

    match UniversalDbPool::connect(driver, &conn_str, timeout_ms).await {
        Ok(pool) => {
            let ver = pool.ping_and_version().await.ok();
            match pool.query_rows(test_query, &[]).await {
                Ok(rows) => {
                    let elapsed = start.elapsed().as_millis();
                    DbConnectionTestResponse {
                        success: true,
                        target,
                        driver: driver.as_str().to_string(),
                        dialect: driver.display_name().to_string(),
                        elapsed_ms: elapsed,
                        dbms_version: ver,
                        sample_row_count: Some(rows.len()),
                        rewritten_query: Some(rewritten.sql),
                        message: format!(
                            "{} 연결 및 쿼리 테스트 성공 ({}ms)",
                            driver.display_name(),
                            elapsed
                        ),
                        error: None,
                    }
                }
                Err(e) => {
                    let elapsed = start.elapsed().as_millis();
                    DbConnectionTestResponse {
                        success: false,
                        target,
                        driver: driver.as_str().to_string(),
                        dialect: driver.display_name().to_string(),
                        elapsed_ms: elapsed,
                        dbms_version: ver,
                        sample_row_count: None,
                        rewritten_query: Some(rewritten.sql),
                        message: format!("{} 연결은 성공했으나 테스트 쿼리 실패", driver.display_name()),
                        error: Some(e.to_string()),
                    }
                }
            }
        }
        Err(e) => {
            let elapsed = start.elapsed().as_millis();
            DbConnectionTestResponse {
                success: false,
                target,
                driver: driver.as_str().to_string(),
                dialect: driver.display_name().to_string(),
                elapsed_ms: elapsed,
                dbms_version: None,
                sample_row_count: None,
                rewritten_query: Some(rewritten.sql),
                message: format!("{} 연결 실패", driver.display_name()),
                error: Some(e.to_string()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn named_params_match_with_or_without_colon_and_case() {
        let params = [(":Admin_Id", "alice"), ("pw", "s3cret")];
        assert_eq!(named_param_value(&params, "admin_id"), "alice");
        assert_eq!(named_param_value(&params, ":ADMIN_ID"), "alice");
        assert_eq!(named_param_value(&params, "pw"), "s3cret");
        assert_eq!(named_param_value(&params, "missing"), "");
    }

    #[tokio::test]
    async fn sqlite_pool_binds_colon_keys_instead_of_empty_strings() {
        let pool = UniversalDbPool::connect(DbDriverType::Sqlite, ":memory:", 1000).await.unwrap();
        pool.execute_batch("CREATE TABLE T (A TEXT, B TEXT)").await.unwrap();
        pool.execute_dml("INSERT INTO T (A, B) VALUES (:a, :b)", &[(":a", "one"), ("b", "two")]).await.unwrap();
        let rows = pool.query_rows("SELECT A, B FROM T WHERE A = :a", &[(":a", "one")]).await.unwrap();
        assert_eq!(rows.len(), 1, "a ':a' key must bind, not become an empty string");
        assert_eq!(rows[0]["B"], serde_json::json!("two"));
    }

    #[test]
    fn test_driver_detection_and_loose_parsing() {
        assert_eq!(DbDriverType::from_str_loose("oracle"), DbDriverType::Oracle);
        assert_eq!(DbDriverType::from_str_loose("PostgreSQL"), DbDriverType::Postgres);
        assert_eq!(DbDriverType::from_str_loose("mysql"), DbDriverType::Mysql);
        assert_eq!(DbDriverType::from_str_loose("mssql"), DbDriverType::Mssql);
        assert_eq!(DbDriverType::from_str_loose("sqlite"), DbDriverType::Sqlite);

        assert_eq!(
            DbDriverType::detect_from_connection_string("postgres://user:pass@localhost:5432/sso", "sqlite"),
            DbDriverType::Postgres
        );
        assert_eq!(
            DbDriverType::detect_from_connection_string("mysql://user:pass@localhost:3306/sso", "sqlite"),
            DbDriverType::Mysql
        );
        assert_eq!(
            DbDriverType::detect_from_connection_string("sqlserver://localhost:1433;database=sso", "sqlite"),
            DbDriverType::Mssql
        );
        assert_eq!(
            DbDriverType::detect_from_connection_string("oracle://sso_user:pass@localhost:1521/ORCLPDB", "sqlite"),
            DbDriverType::Oracle
        );
    }

    #[test]
    fn test_sql_rewrite_for_dialects() {
        let sql = "SELECT * FROM TB_EMP_MASTER WHERE LOGIN_ID = :username AND USE_YN = :yn";
        
        let pg = rewrite_query_for_driver(DbDriverType::Postgres, sql);
        assert_eq!(pg.sql, "SELECT * FROM TB_EMP_MASTER WHERE LOGIN_ID = $1 AND USE_YN = $2");
        assert_eq!(pg.param_names, vec!["username", "yn"]);

        let mysql = rewrite_query_for_driver(DbDriverType::Mysql, sql);
        assert_eq!(mysql.sql, "SELECT * FROM TB_EMP_MASTER WHERE LOGIN_ID = ? AND USE_YN = ?");

        let mssql = rewrite_query_for_driver(DbDriverType::Mssql, sql);
        assert_eq!(mssql.sql, "SELECT * FROM TB_EMP_MASTER WHERE LOGIN_ID = @P1 AND USE_YN = @P2");

        let orcl = rewrite_query_for_driver(DbDriverType::Oracle, sql);
        assert_eq!(orcl.sql, "SELECT * FROM TB_EMP_MASTER WHERE LOGIN_ID = :1 AND USE_YN = :2");

        let sqlite = rewrite_query_for_driver(DbDriverType::Sqlite, sql);
        assert_eq!(sqlite.sql, "SELECT * FROM TB_EMP_MASTER WHERE LOGIN_ID = ?1 AND USE_YN = ?2");
    }

    #[tokio::test]
    async fn test_db_connection_test_sqlite() {
        let req = DbConnectionTestRequest {
            target: Some("user_db".to_string()),
            driver: Some("sqlite".to_string()),
            connection_string: Some(":memory:".to_string()),
            test_query: Some("SELECT 1 AS TEST_VAL".to_string()),
            connect_timeout_ms: Some(2000),
        };
        let res = run_db_connection_test(req).await;
        assert!(res.success);
        assert_eq!(res.driver, "sqlite");
        assert_eq!(res.sample_row_count, Some(1));
    }
}
