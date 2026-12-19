//! Free helper functions: audit classification, row normalisation, pool/schema init and SQLite utilities.

use super::*;

pub(super) fn classify_audit_event<'a>(
    event_type: &str,
    username: &str,
    sub_id: &str,
    detail: &str,
) -> (&'static str, &'static str, String, Vec<&'static str>) {
    match event_type {
        "USER_LOGIN_FAIL" => (
            "security",
            "error",
            format!("사용자 로그인 실패: {} (대상: {}) - {}", username, sub_id, detail),
            vec!["overview"],
        ),
        "ADMIN_LOGIN_FAIL" => (
            "security",
            "error",
            format!("관리자 로그인 실패: {} - {}", username, detail),
            vec!["overview"],
        ),
        "SSO_BLOCKED" => (
            "security",
            "error",
            format!("비인가 SSO 접근 차단: client={} (주체: {}) - {}", sub_id, username, detail),
            vec!["overview"],
        ),
        "FORCE_LOGOUT" => (
            "tunnel",
            "warning",
            format!("Tray 터널 강제 로그아웃 전송: 대상={} ({})", username, detail),
            vec!["overview"],
        ),
        "MASTER_SSO_LOGIN" => (
            "session",
            "success",
            format!("마스터 SSO 로그인 성공: {} ({}) - {}", username, sub_id, detail),
            vec!["overview"],
        ),
        "SSO_CODE_ISSUED" => (
            "session",
            "info",
            format!("1회용 SSO 코드 발급: 사용자={} -> 앱={}", username, sub_id),
            vec!["overview"],
        ),
        "SSO_TOKEN_EXCHANGED" => (
            "session",
            "info",
            format!("SSO JWT 토큰 교환 완료: 사용자={} -> 앱={}", username, sub_id),
            vec!["overview"],
        ),
        "SSO_APP_UPSERT" | "SSO_APP_UPDATE" => (
            "apps",
            "success",
            format!("SSO 앱 등록/수정 반영: {} ({})", sub_id, detail),
            vec!["apps", "overview", "config"],
        ),
        "SSO_APP_DELETE" => (
            "apps",
            "warning",
            format!("SSO 앱 삭제 완료: {}", sub_id),
            vec!["apps", "overview", "config"],
        ),
        "SSO_APP_ROTATE_KEY" => (
            "apps",
            "warning",
            format!("SSO 앱 인증키(Secret) 재발급: {}", sub_id),
            vec!["apps", "overview", "config"],
        ),
        "ADMIN_CREATE" | "ADMIN_UPDATE" => (
            "admins",
            "success",
            format!("Admin 계정 저장 완료: {} ({})", username, sub_id),
            vec!["admins", "overview", "config"],
        ),
        "ADMIN_DELETE" => (
            "admins",
            "warning",
            format!("Admin 계정 삭제: {}", username),
            vec!["admins", "overview", "config"],
        ),
        "ADMIN_LOGIN_OK" => (
            "admins",
            "info",
            format!("관리자 콘솔 로그인: {} ({})", username, sub_id),
            vec!["admins", "overview"],
        ),
        _ => (
            "audit",
            "info",
            format!("[{}] {} ({}): {}", event_type, username, sub_id, detail),
            vec!["overview"],
        ),
    }
}

pub(super) fn sanitize_ident(ident: &str) -> String {
    ident
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect()
}

/// Normalizes an incoming interface JSON user row so that either raw DB column names (`EMP_NO`, `LOGIN_ID`, `LOGIN_PWD`)
/// OR semantic alias names (`user_id`, `sub`, `login_id`, `username`, `user_pw`, `password`, `full_name`, `name`, etc.)
/// are seamlessly mapped to the configured `ColumnMappingConfig` columns.
pub(super) fn normalize_interface_user_row(
    raw: &BTreeMap<String, Value>,
    mapping: &ColumnMappingConfig,
) -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    for (k, v) in raw {
        let lower = k.trim().to_ascii_lowercase();
        let target_col = match lower.as_str() {
            "sub" | "user_id" | "emp_no" if k.eq_ignore_ascii_case(&mapping.sub_column) || lower != "emp_no" => {
                mapping.sub_column.clone()
            }
            "username" | "login_id" => mapping.username_column.clone(),
            "password" | "user_pw" | "login_pwd" | "pwd" => mapping.password_column.clone(),
            "name" | "full_name" | "kor_nm" => mapping.name_column.clone(),
            "email" | "email_addr" => mapping
                .email_column
                .clone()
                .unwrap_or_else(|| "EMAIL_ADDR".to_string()),
            "department" | "dept_name" | "dept_nm" => mapping
                .department_column
                .clone()
                .unwrap_or_else(|| "DEPT_NM".to_string()),
            "roles" | "role_list" | "roles_csv" => mapping
                .roles_column
                .clone()
                .unwrap_or_else(|| "ROLES_CSV".to_string()),
            _ => {
                if let Some(mapped_db_col) = mapping.extra_attributes.get(&lower) {
                    mapped_db_col.clone()
                } else {
                    k.to_ascii_uppercase()
                }
            }
        };
        out.insert(target_col, v.clone());
    }
    if !out.contains_key("USE_YN") {
        out.insert("USE_YN".to_string(), Value::String("Y".to_string()));
    }
    out
}

/// Automatically adds any new columns sent via the User Sync Interface to the embedded SQLite table
pub(super) fn ensure_dynamic_columns_exist(
    conn: &Connection,
    table_name: &str,
    users: &[BTreeMap<String, Value>],
) -> Result<()> {
    let safe_table = sanitize_ident(table_name);
    let mut existing_cols = HashSet::new();
    {
        let mut stmt = conn.prepare(&format!("PRAGMA table_info({})", safe_table))?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            if let Ok(name) = row.get::<_, String>(1) {
                existing_cols.insert(name.to_ascii_uppercase());
            }
        }
    }

    for user_map in users {
        for col_key in user_map.keys() {
            let safe_col = sanitize_ident(col_key);
            if !safe_col.is_empty() && !existing_cols.contains(&safe_col.to_ascii_uppercase()) {
                let alter_sql = format!("ALTER TABLE {} ADD COLUMN {} TEXT", safe_table, safe_col);
                let _ = conn.execute(&alter_sql, []);
                existing_cols.insert(safe_col.to_ascii_uppercase());
            }
        }
    }
    Ok(())
}

pub(super) fn connect_pools_for_config(
    cfg: &SsoServerConfig,
    _local_conn: &Connection,
) -> (Option<UniversalDbPool>, Option<UniversalDbPool>) {
    let user_driver = DbDriverType::detect_from_connection_string(
        &cfg.database.connection_string,
        &cfg.database.driver,
    );
    let user_pool = if user_driver == DbDriverType::Sqlite {
        None
    } else {
        match UniversalDbPool::connect_blocking(
            user_driver,
            &cfg.database.connection_string,
            cfg.database.connect_timeout_ms,
        ) {
            Ok(p) => {
                info!(
                    "🔗 Connected to external User DBMS: {} ({})",
                    user_driver.display_name(),
                    cfg.database.connection_string
                );
                Some(p)
            }
            Err(e) => {
                tracing::warn!(
                    "⚠️ Failed to connect to external User DBMS ({}): {}. Falling back to embedded SQLite.",
                    cfg.database.connection_string, e
                );
                None
            }
        }
    };

    let admin_pool = match cfg.admin_auth.storage_mode.as_str() {
        "share_user_db" => {
            if let Some(ref up) = user_pool {
                if let Err(e) = init_external_admin_tables(up, &cfg.admin_auth) {
                    tracing::warn!("⚠️ Failed to initialize shared Admin tables on external DBMS: {}", e);
                }
                Some(up.clone())
            } else {
                None
            }
        }
        "dedicated_db" => {
            let adm_cfg = &cfg.admin_auth.admin_database;
            let adm_driver = DbDriverType::detect_from_connection_string(
                &adm_cfg.connection_string,
                &adm_cfg.driver,
            );
            if adm_driver == DbDriverType::Sqlite {
                None
            } else {
                match UniversalDbPool::connect_blocking(
                    adm_driver,
                    &adm_cfg.connection_string,
                    adm_cfg.connect_timeout_ms,
                ) {
                    Ok(p) => {
                        info!(
                            "🔗 Connected to dedicated Admin DBMS: {} ({})",
                            adm_driver.display_name(),
                            adm_cfg.connection_string
                        );
                        if let Err(e) = init_external_admin_tables(&p, &cfg.admin_auth) {
                            tracing::warn!("⚠️ Failed to initialize dedicated Admin tables on external DBMS: {}", e);
                        }
                        Some(p)
                    }
                    Err(e) => {
                        tracing::warn!(
                            "⚠️ Failed to connect to dedicated Admin DBMS ({}): {}. Falling back to embedded SQLite.",
                            adm_cfg.connection_string, e
                        );
                        None
                    }
                }
            }
        }
        _ => None, // "embedded_sqlite"
    };

    (user_pool, admin_pool)
}

pub(super) fn init_external_admin_tables(pool: &UniversalDbPool, admin_cfg: &AdminAuthConfig) -> Result<()> {
    let driver = pool.driver_type();
    match driver {
        DbDriverType::Sqlite => {}
        DbDriverType::Postgres => {
            let sql = "
                CREATE TABLE IF NOT EXISTS SSO_AUDIT_LOGS (
                    ID BIGSERIAL PRIMARY KEY,
                    CREATED_AT VARCHAR(64) DEFAULT CURRENT_TIMESTAMP,
                    EVENT_TYPE VARCHAR(64),
                    USERNAME VARCHAR(128),
                    SUB_ID VARCHAR(128),
                    DETAIL TEXT
                );
                CREATE TABLE IF NOT EXISTS SSO_ADMIN_ACCOUNTS (
                    ADMIN_ID VARCHAR(128) PRIMARY KEY,
                    PASSWORD_HASH VARCHAR(256) NOT NULL,
                    ADMIN_NAME VARCHAR(128) NOT NULL,
                    EMAIL VARCHAR(256) DEFAULT '',
                    ROLE VARCHAR(64) DEFAULT 'SUPER_ADMIN',
                    USE_YN VARCHAR(8) DEFAULT 'Y',
                    LAST_LOGIN_AT VARCHAR(64),
                    CREATED_AT VARCHAR(64) DEFAULT CURRENT_TIMESTAMP,
                    UPDATED_AT VARCHAR(64) DEFAULT CURRENT_TIMESTAMP,
                    NOTIFICATION_PREFS_JSON TEXT DEFAULT '{}'
                );
                CREATE TABLE IF NOT EXISTS SSO_ADMIN_PREFS (
                    ADMIN_ID VARCHAR(128) PRIMARY KEY,
                    PREFS_JSON TEXT NOT NULL DEFAULT '{}',
                    UPDATED_AT VARCHAR(64) DEFAULT CURRENT_TIMESTAMP
                );";
            pool.execute_batch_blocking(sql)?;
        }
        DbDriverType::Mysql => {
            let sql = "
                CREATE TABLE IF NOT EXISTS SSO_AUDIT_LOGS (
                    ID BIGINT AUTO_INCREMENT PRIMARY KEY,
                    CREATED_AT VARCHAR(64),
                    EVENT_TYPE VARCHAR(64),
                    USERNAME VARCHAR(128),
                    SUB_ID VARCHAR(128),
                    DETAIL TEXT
                );
                CREATE TABLE IF NOT EXISTS SSO_ADMIN_ACCOUNTS (
                    ADMIN_ID VARCHAR(128) PRIMARY KEY,
                    PASSWORD_HASH VARCHAR(256) NOT NULL,
                    ADMIN_NAME VARCHAR(128) NOT NULL,
                    EMAIL VARCHAR(256) DEFAULT '',
                    ROLE VARCHAR(64) DEFAULT 'SUPER_ADMIN',
                    USE_YN VARCHAR(8) DEFAULT 'Y',
                    LAST_LOGIN_AT VARCHAR(64),
                    CREATED_AT VARCHAR(64),
                    UPDATED_AT VARCHAR(64),
                    NOTIFICATION_PREFS_JSON TEXT
                );
                CREATE TABLE IF NOT EXISTS SSO_ADMIN_PREFS (
                    ADMIN_ID VARCHAR(128) PRIMARY KEY,
                    PREFS_JSON TEXT NOT NULL,
                    UPDATED_AT VARCHAR(64)
                );";
            pool.execute_batch_blocking(sql)?;
        }
        DbDriverType::Mssql => {
            let sql = "
                IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='SSO_AUDIT_LOGS' and xtype='U')
                CREATE TABLE SSO_AUDIT_LOGS (
                    ID BIGINT IDENTITY(1,1) PRIMARY KEY,
                    CREATED_AT NVARCHAR(64),
                    EVENT_TYPE NVARCHAR(64),
                    USERNAME NVARCHAR(128),
                    SUB_ID NVARCHAR(128),
                    DETAIL NVARCHAR(MAX)
                );
                IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='SSO_ADMIN_ACCOUNTS' and xtype='U')
                CREATE TABLE SSO_ADMIN_ACCOUNTS (
                    ADMIN_ID NVARCHAR(128) PRIMARY KEY,
                    PASSWORD_HASH NVARCHAR(256) NOT NULL,
                    ADMIN_NAME NVARCHAR(128) NOT NULL,
                    EMAIL NVARCHAR(256) DEFAULT '',
                    ROLE NVARCHAR(64) DEFAULT 'SUPER_ADMIN',
                    USE_YN NVARCHAR(8) DEFAULT 'Y',
                    LAST_LOGIN_AT NVARCHAR(64),
                    CREATED_AT NVARCHAR(64),
                    UPDATED_AT NVARCHAR(64),
                    NOTIFICATION_PREFS_JSON NVARCHAR(MAX)
                );
                IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='SSO_ADMIN_PREFS' and xtype='U')
                CREATE TABLE SSO_ADMIN_PREFS (
                    ADMIN_ID NVARCHAR(128) PRIMARY KEY,
                    PREFS_JSON NVARCHAR(MAX) NOT NULL,
                    UPDATED_AT NVARCHAR(64)
                );";
            pool.execute_batch_blocking(sql)?;
        }
        DbDriverType::Oracle => {
            let create_audit = "
                BEGIN
                    EXECUTE IMMEDIATE 'CREATE TABLE SSO_AUDIT_LOGS (
                        ID NUMBER GENERATED BY DEFAULT ON NULL AS IDENTITY PRIMARY KEY,
                        CREATED_AT VARCHAR2(64),
                        EVENT_TYPE VARCHAR2(64),
                        USERNAME VARCHAR2(128),
                        SUB_ID VARCHAR2(128),
                        DETAIL VARCHAR2(4000)
                    )';
                EXCEPTION
                    WHEN OTHERS THEN
                        IF SQLCODE != -955 THEN RAISE; END IF;
                END;";
            let create_admins = "
                BEGIN
                    EXECUTE IMMEDIATE 'CREATE TABLE SSO_ADMIN_ACCOUNTS (
                        ADMIN_ID VARCHAR2(128) PRIMARY KEY,
                        PASSWORD_HASH VARCHAR2(256) NOT NULL,
                        ADMIN_NAME VARCHAR2(128) NOT NULL,
                        EMAIL VARCHAR2(256),
                        ROLE VARCHAR2(64) DEFAULT ''SUPER_ADMIN'',
                        USE_YN VARCHAR2(8) DEFAULT ''Y'',
                        LAST_LOGIN_AT VARCHAR2(64),
                        CREATED_AT VARCHAR2(64),
                        UPDATED_AT VARCHAR2(64),
                        NOTIFICATION_PREFS_JSON VARCHAR2(4000)
                    )';
                EXCEPTION
                    WHEN OTHERS THEN
                        IF SQLCODE != -955 THEN RAISE; END IF;
                END;";
            let create_prefs = "
                BEGIN
                    EXECUTE IMMEDIATE 'CREATE TABLE SSO_ADMIN_PREFS (
                        ADMIN_ID VARCHAR2(128) PRIMARY KEY,
                        PREFS_JSON VARCHAR2(4000) NOT NULL,
                        UPDATED_AT VARCHAR2(64)
                    )';
                EXCEPTION
                    WHEN OTHERS THEN
                        IF SQLCODE != -955 THEN RAISE; END IF;
                END;";
            let _ = pool.execute_dml_blocking(create_audit, &[]);
            let _ = pool.execute_dml_blocking(create_admins, &[]);
            let _ = pool.execute_dml_blocking(create_prefs, &[]);
        }
    }

    // 외부 관리 DB에는 감사 로그만 쓴다. 관리자 계정은 사용자 테이블의 역할이다(accounts.rs).
    let _ = admin_cfg;
    Ok(())
}

/// A plain local SQLite file path (not a URL such as `postgres://…`, not in-memory).
pub(super) fn is_local_sqlite_path(conn_str: &str) -> bool {
    let s = conn_str.trim();
    !is_in_memory_conn_str(s) && !s.contains("://") && !s.contains(';')
}

pub(super) fn is_in_memory_conn_str(conn_str: &str) -> bool {
    let s = conn_str.trim();
    s.is_empty() || s == ":memory:" || s.eq_ignore_ascii_case("memory")
}

pub(super) fn open_sql_connection(db_cfg: &DynamicUserDbConfig) -> Result<Connection> {
    let conn_str = db_cfg.connection_string.trim();
    let conn = if is_in_memory_conn_str(conn_str) {
        Connection::open_in_memory()?
    } else {
        let path_str = conn_str.strip_prefix("file:").unwrap_or(conn_str);
        let db_path = std::path::Path::new(path_str);
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        Connection::open(db_path)
            .with_context(|| format!("Failed to open SQLite database at {}", path_str))?
    };
    let _ = conn.execute_batch(
        "PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;",
    );
    Ok(conn)
}

/// A second connection to the same SQLite file for audit writes; `None` for in-memory databases (a second
/// connection would be a different, empty database) or when the file cannot be opened a second time.
pub(super) fn open_audit_connection(db_cfg: &DynamicUserDbConfig) -> Option<Connection> {
    let conn_str = db_cfg.connection_string.trim();
    if is_in_memory_conn_str(conn_str) {
        return None;
    }
    let path = conn_str.strip_prefix("file:").unwrap_or(conn_str);
    let conn = Connection::open(path).ok()?;
    let _ = conn.execute_batch("PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;");
    Some(conn)
}

/// Connect timeout for the audit mirror's own connection (the admin DB's, or the user DB's when shared).
pub(super) fn admin_mirror_timeout_ms(cfg: &SsoServerConfig) -> u64 {
    if cfg.admin_auth.storage_mode == "share_user_db" {
        cfg.database.connect_timeout_ms
    } else {
        cfg.admin_auth.admin_database.connect_timeout_ms
    }
}

pub(super) fn init_schema_and_seed(
    conn: &Connection,
    db_cfg: &DynamicUserDbConfig,
    admin_cfg: &AdminAuthConfig,
) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS SSO_AUDIT_LOGS (
            ID INTEGER PRIMARY KEY AUTOINCREMENT,
            CREATED_AT TEXT DEFAULT (datetime('now', 'localtime')),
            EVENT_TYPE TEXT,
            USERNAME TEXT,
            SUB_ID TEXT,
            DETAIL TEXT
        );
        CREATE TABLE IF NOT EXISTS SSO_ADMIN_PREFS (
            ADMIN_ID TEXT PRIMARY KEY,
            PREFS_JSON TEXT NOT NULL DEFAULT '{}',
            UPDATED_AT TEXT DEFAULT (datetime('now', 'localtime'))
        );",
    )?;
    // 관리자 계정은 사용자 테이블의 역할이다(accounts.rs). 예전 SSO_ADMIN_ACCOUNTS는 만들지 않고, 남아 있으면 옮긴다.
    let is_persistent_file_db = !is_in_memory_conn_str(&db_cfg.connection_string);
    let _ = admin_cfg;

    let existing_emp_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM TB_EMP_MASTER", [], |r| r.get(0))
        .unwrap_or(0);
    let preserve_existing_emp = is_persistent_file_db && existing_emp_count > 0;

    for sql in &db_cfg.init_sql {
        let trimmed = sql.trim();
        if !trimmed.is_empty() {
            if preserve_existing_emp && trimmed.to_ascii_uppercase().starts_with("INSERT OR REPLACE")
            {
                let safe_sql = format!("INSERT OR IGNORE{}", &trimmed["INSERT OR REPLACE".len()..]);
                conn.execute_batch(&safe_sql)?;
            } else {
                conn.execute_batch(trimmed)?;
            }
        }
    }
    Ok(())
}

/// The old shipped default: the `admin` account still has the password `admin`.
pub(super) fn is_legacy_default_admin_hash(admin_id: &str, password_hash: &str) -> bool {
    if !admin_id.trim().eq_ignore_ascii_case("admin") {
        return false;
    }
    let crypto_auto = PasswordCryptoConfig::default();
    verify_dynamic_password("admin", password_hash, &crypto_auto, None)
}

/// Initial password state: either the legacy `admin`/`admin` default or a generated bootstrap password.
pub(super) fn is_initial_admin_hash(admin_id: &str, password_hash: &str) -> bool {
    password_hash.trim().starts_with(mesh_common::INITIAL_PASSWORD_PREFIX)
        || is_legacy_default_admin_hash(admin_id, password_hash)
}

pub(super) fn extract_row_to_map(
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

pub(super) fn get_val_ci<'a>(map: &'a BTreeMap<String, Value>, target_col: &str) -> Option<&'a Value> {
    map.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(target_col))
        .map(|(_, v)| v)
}

pub(super) fn get_string_ci(map: &BTreeMap<String, Value>, target_col: &str) -> Option<String> {
    get_val_ci(map, target_col).and_then(|v| match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    })
}

pub(super) fn map_row_to_userinfo(
    raw_map: &BTreeMap<String, Value>,
    mapping: &ColumnMappingConfig,
    salt_column: Option<&str>,
) -> Result<UserInfo> {
    let sub = get_string_ci(raw_map, &mapping.sub_column)
        .ok_or_else(|| anyhow!("Missing sub_column '{}'", mapping.sub_column))?;
    let username = get_string_ci(raw_map, &mapping.username_column)
        .ok_or_else(|| anyhow!("Missing username_column '{}'", mapping.username_column))?;
    let name = get_string_ci(raw_map, &mapping.name_column)
        .ok_or_else(|| anyhow!("Missing name_column '{}'", mapping.name_column))?;

    let email = mapping
        .email_column
        .as_deref()
        .and_then(|col| get_string_ci(raw_map, col))
        .unwrap_or_default();

    let department = mapping
        .department_column
        .as_deref()
        .and_then(|col| get_string_ci(raw_map, col))
        .unwrap_or_default();

    let roles = mapping
        .roles_column
        .as_deref()
        .and_then(|col| get_string_ci(raw_map, col))
        .map(|csv| {
            csv.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
        })
        .unwrap_or_else(|| vec!["USER".to_string()]);

    let mut attributes = BTreeMap::new();
    let mut consumed_cols: HashSet<String> = HashSet::new();

    for col in [
        Some(mapping.sub_column.as_str()),
        Some(mapping.username_column.as_str()),
        Some(mapping.password_column.as_str()),
        Some(mapping.name_column.as_str()),
        mapping.email_column.as_deref(),
        mapping.department_column.as_deref(),
        mapping.roles_column.as_deref(),
        salt_column,
        Some("USE_YN"),
    ]
    .into_iter()
    .flatten()
    {
        consumed_cols.insert(col.to_ascii_uppercase());
    }

    for (claim_key, db_col) in &mapping.extra_attributes {
        if db_col.eq_ignore_ascii_case(&mapping.password_column) {
            continue;
        }
        if let Some(sc) = salt_column {
            if db_col.eq_ignore_ascii_case(sc) {
                continue;
            }
        }
        if let Some(val) = get_val_ci(raw_map, db_col) {
            attributes.insert(claim_key.clone(), val.clone());
            consumed_cols.insert(db_col.to_ascii_uppercase());
        }
    }

    if mapping.include_unmapped_columns {
        for (col_name, val) in raw_map {
            if !consumed_cols.contains(&col_name.to_ascii_uppercase()) {
                attributes.insert(col_name.to_ascii_lowercase(), val.clone());
            }
        }
    }

    Ok(UserInfo {
        sub,
        username,
        name,
        email,
        department,
        roles,
        attributes,
    })
}
