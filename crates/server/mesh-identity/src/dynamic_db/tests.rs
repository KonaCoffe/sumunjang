use super::*;

fn create_test_engine(tag: &str) -> (DynamicDatabaseEngine, PathBuf) {
    let temp_path = std::env::temp_dir().join(format!(
        "sumunjang-test-config-{}-{}.json",
        tag,
        std::process::id()
    ));
    let _ = std::fs::remove_file(&temp_path);

    let config = default_sso_server_config();
    let conn = open_sql_connection(&config.database).expect("open sql");
    init_schema_and_seed(&conn, &config.database, &config.admin_auth).expect("seed sql");

    let engine = DynamicDatabaseEngine {
        config_path: temp_path.clone(),
        config: RwLock::new(config),
        conn: Mutex::new(conn),
        user_pool: RwLock::new(None),
        admin_pool: RwLock::new(None),
        active_snapshot: RwLock::new(Arc::new(UserSnapshot::default())),
        hub_tx: RwLock::new(None),
        audit_conn: None,
        audit_mirror: AuditMirror::new(),
        audit_hook: std::sync::RwLock::new(None),
        shared: std::sync::RwLock::new(None),
        pw_changed_cache: std::sync::RwLock::new(None),
    };
    engine.rebuild_snapshot_from_db("TEST_INIT").expect("snapshot");
    (engine, temp_path)
}

/// 시험용 데모 사용자(그중 `admin`은 ADMIN 역할)를 비운다.
fn clear_users(engine: &DynamicDatabaseEngine) {
    engine.conn.lock().unwrap().execute("DELETE FROM TB_EMP_MASTER", []).unwrap();
    engine.rebuild_snapshot_from_db("TEST").unwrap();
}

fn add_user(engine: &DynamicDatabaseEngine, id: &str, pw: &str, roles: &[&str]) {
    let table = engine.current_config().password_reset.user_table;
    let out = engine
        .create_embedded_user(
            &table,
            &NewEmbeddedUser {
                username: id.into(),
                password_hash: compute_hash_hex("argon2id", pw).unwrap(),
                name: id.into(),
                email: None,
                department: None,
                roles: roles.iter().map(|r| r.to_string()).collect(),
            },
        )
        .unwrap();
    assert!(matches!(out, CreateUserOutcome::Created { .. }));
}

#[test]
fn test_admin_is_a_role_in_the_single_account_table() {
    let (engine, temp_path) = create_test_engine("admin");
    clear_users(&engine);
    // 관리자 표가 따로 없다.
    let n: i64 = engine
        .conn
        .lock()
        .unwrap()
        .query_row("SELECT COUNT(*) FROM sqlite_master WHERE name = 'SSO_ADMIN_ACCOUNTS'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 0);
    assert!(engine.list_admin_accounts().unwrap().is_empty());

    add_user(&engine, "kim", "Kim-pass-2026", &["USER"]);
    // 같은 계정·같은 비밀번호로 사용자 로그인은 되고, 관리자 로그인은 역할이 없어 안 된다.
    assert!(engine.authenticate_user("kim", "Kim-pass-2026").is_ok());
    assert!(engine.authenticate_admin("kim", "Kim-pass-2026").is_err());

    let roles = engine.embedded_user_roles("kim").unwrap().unwrap();
    assert!(engine.set_embedded_user_roles("kim", &with_admin_role(&roles, Some("ADMIN"))).unwrap());
    let rec = engine.authenticate_admin("kim", "Kim-pass-2026").expect("역할을 주면 관리자");
    assert_eq!(rec.role, "ADMIN");
    assert_eq!(engine.embedded_user_roles("kim").unwrap().unwrap(), vec!["SUMUNJANG_ADMIN".to_string(), "USER".to_string()]);
    assert_eq!(engine.list_admin_accounts().unwrap().len(), 1);

    let roles = engine.embedded_user_roles("kim").unwrap().unwrap();
    engine.set_embedded_user_roles("kim", &with_admin_role(&roles, None)).unwrap();
    assert!(engine.authenticate_admin("kim", "Kim-pass-2026").is_err());
    assert_eq!(engine.embedded_user_roles("kim").unwrap().unwrap(), vec!["USER".to_string()]);
    assert_eq!(admin_role_of(&["user".into(), "sumunjang_super_admin".into()]), Some("SUPER_ADMIN"));
    // 사내 앱의 흔한 ADMIN·SUPER_ADMIN 역할(ERP 동기화·SCIM·외부 DB)은 콘솔 관리자가 아니다.
    assert_eq!(admin_role_of(&["ADMIN".into(), "SUPER_ADMIN".into()]), None);
    add_user(&engine, "erp-admin", "Erp-pass-2026", &["ADMIN", "SUPER_ADMIN"]);
    assert!(engine.authenticate_admin("erp-admin", "Erp-pass-2026").is_err());
    assert!(engine.admin_account("erp-admin").is_none());
    // 역할을 바꿔도 사내 앱 역할은 남는다.
    let roles = engine.embedded_user_roles("erp-admin").unwrap().unwrap();
    assert_eq!(with_admin_role(&roles, Some("SUPER_ADMIN")), vec!["SUMUNJANG_SUPER_ADMIN", "ADMIN", "SUPER_ADMIN"]);
    let _ = std::fs::remove_file(&temp_path);
}

#[test]
fn test_old_admin_table_is_migrated_into_users() {
    let (engine, temp_path) = create_test_engine("admin-migrate");
    clear_users(&engine);
    add_user(&engine, "both", "Both-user-pw-1", &["USER"]);
    {
        let conn = engine.conn.lock().unwrap();
        conn.execute_batch(
            "CREATE TABLE SSO_ADMIN_ACCOUNTS (ADMIN_ID TEXT PRIMARY KEY, PASSWORD_HASH TEXT NOT NULL, ADMIN_NAME TEXT NOT NULL, \
             EMAIL TEXT DEFAULT '', ROLE TEXT DEFAULT 'SUPER_ADMIN', USE_YN TEXT DEFAULT 'Y', LAST_LOGIN_AT TEXT, CREATED_AT TEXT, \
             UPDATED_AT TEXT, NOTIFICATION_PREFS_JSON TEXT DEFAULT '{}');",
        )
        .unwrap();
        for (id, pw, role) in [("secops", "Sec-pass-2026", "ADMIN"), ("both", "Admin-side-pw", "SUPER_ADMIN"), ("admin", "admin", "SUPER_ADMIN")] {
            conn.execute(
                "INSERT INTO SSO_ADMIN_ACCOUNTS (ADMIN_ID, PASSWORD_HASH, ADMIN_NAME, ROLE) VALUES (?1, ?2, ?1, ?3)",
                [id, &compute_hash_hex("argon2id", pw).unwrap(), role],
            )
            .unwrap();
        }
    }
    assert_eq!(engine.migrate_admin_accounts().unwrap(), 3);
    assert_eq!(engine.authenticate_admin("secops", "Sec-pass-2026").unwrap().role, "ADMIN");
    // 같은 아이디의 사용자는 관리자가 되지 않는다(그 사람의 비밀번호로 관리자가 되면 안 된다).
    // 관리자는 겹치지 않는 아이디로 옮겨지고 예전 관리자 비밀번호를 그대로 쓴다.
    assert!(engine.authenticate_admin("both", "Both-user-pw-1").is_err());
    assert!(engine.admin_account("both").is_none());
    assert_eq!(engine.authenticate_admin("mesh-both", "Admin-side-pw").unwrap().role, "SUPER_ADMIN");
    // 예전 표는 이름을 바꿔 남기고, 두 번째 시작에는 할 일이 없다.
    assert_eq!(engine.migrate_admin_accounts().unwrap(), 0);
    let n: i64 = engine
        .conn
        .lock()
        .unwrap()
        .query_row("SELECT COUNT(*) FROM SSO_ADMIN_ACCOUNTS_MIGRATED", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 3);
    // 공개 기본값 admin/admin은 첫 시작 보호가 바꾼다.
    let b = engine.ensure_bootstrap_admin(None).unwrap().expect("새 비밀번호");
    assert_eq!(b.username, "admin");
    let pw = b.password.unwrap();
    assert!(engine.authenticate_user("admin", "admin").is_err());
    assert!(engine.authenticate_admin("admin", &pw).unwrap().require_password_change);
    let _ = std::fs::remove_file(&temp_path);
}

#[test]
fn test_registered_sso_apps_and_secret_rotation() {
    let (engine, temp_path) = create_test_engine("apps");
    assert!(engine.get_registered_app("sumunjang-web-portal").is_some());

    let new_app = engine
        .upsert_registered_app(RegisteredSsoApp {
            client_id: "intra-hr-portal".to_string(),
            client_secret: String::new(),
            app_name: "사내 인사포털".to_string(),
            app_type: "web".to_string(),
            enabled: true,
            allowed_origins: vec!["http://localhost:18080".to_string()],
            redirect_uris: vec!["http://localhost:18080/sso/callback".to_string()],
            launch_url_or_path: Some("http://localhost:18080".to_string()),
            require_pkce: true,
            allowed_pkce_methods: vec!["S256".to_string()],
            require_client_secret: false,
            jwt_mode: "default".to_string(),
            signing_algorithm: None,
            access_token_ttl_secs: Some(3600),
            sso_code_ttl_secs: Some(30),
            allowed_scopes: vec!["openid".to_string(), "profile".to_string()],
            description: "HR Portal".to_string(),
            created_at: String::new(),
            allow_client_credentials: false,
            require_consent: false,
            consent_ttl_days: 365,
            allow_device_grant: false,
            require_par: false,
            service_roles: vec![],
            backchannel_logout_uri: None,
            post_logout_redirect_uris: vec![],
        })
        .expect("upsert registered app");

    assert!(!new_app.client_secret.is_empty());
    let old_secret = new_app.client_secret.clone();

    let rotated = engine
        .rotate_app_secret("intra-hr-portal", None, None, None)
        .expect("rotate secret");
    assert_ne!(rotated.client_secret, old_secret);

    let rotated_hex = engine
        .rotate_app_secret("intra-hr-portal", None, Some("hex64"), None)
        .expect("rotate secret hex64");
    assert_eq!(rotated_hex.client_secret.len(), 64);

    let issued_pair = engine.issue_sso_app_key(&IssueSsoAppKeyRequest {
        app_type: Some("native".to_string()),
        client_id_prefix: None,
        key_format: Some("ksec".to_string()),
        key_prefix: None,
    });
    assert!(issued_pair.client_id.starts_with("sumunjang-native-"));
    assert!(issued_pair.client_secret.starts_with("ksec_"));

    let auto_app = engine
        .upsert_registered_app(RegisteredSsoApp {
            client_id: String::new(),
            client_secret: String::new(),
            app_name: "자동 채번 앱".to_string(),
            app_type: "service".to_string(),
            enabled: true,
            allowed_origins: vec![],
            redirect_uris: vec![],
            launch_url_or_path: None,
            require_pkce: false,
            allowed_pkce_methods: vec![],
            require_client_secret: true,
            jwt_mode: "self".to_string(),
            signing_algorithm: None,
            access_token_ttl_secs: None,
            sso_code_ttl_secs: None,
            allowed_scopes: vec![],
            description: String::new(),
            created_at: String::new(),
            allow_client_credentials: false,
            require_consent: false,
            consent_ttl_days: 365,
            allow_device_grant: false,
            require_par: false,
            service_roles: vec![],
            backchannel_logout_uri: None,
            post_logout_redirect_uris: vec![],
        })
        .expect("auto-numbered app upsert");
    assert!(auto_app.client_id.starts_with("sumunjang-svc-"));
    assert!(auto_app.client_secret.starts_with("ksec_"));

    let fetched = engine
        .get_registered_app("intra-hr-portal")
        .expect("get app");
    assert_eq!(fetched.client_secret, rotated_hex.client_secret);

    engine
        .delete_registered_app("intra-hr-portal")
        .expect("delete app");
    assert!(engine.get_registered_app("intra-hr-portal").is_none());

    let _ = std::fs::remove_file(&temp_path);
}

#[test]
fn test_persistent_file_db_preserves_records_across_restart() {
    let base_dir = std::env::temp_dir().join(format!(
        "sumunjang-test-persist-{}-{}",
        std::process::id(),
        Uuid::new_v4().simple()
    ));
    let cfg_path = base_dir.join("conf").join("sso-config.json");
    let db_path = base_dir.join("data").join("sumunjang-identity.db");

    {
        let engine = DynamicDatabaseEngine::init_with_options(
            Some(cfg_path.clone()),
            Some(db_path.to_string_lossy().to_string()),
        )
        .expect("init persistent engine");

        // Modify employee name in persistent SQLite DB
        engine
            .execute_custom_sql(
                "UPDATE TB_EMP_MASTER SET KOR_NM = '홍길동(수정됨)' WHERE LOGIN_ID = 'gildong'",
            )
            .expect("update gildong name");
        engine.checkpoint_on_shutdown();
    }

    // Reboot engine against the same persistent SQLite DB
    {
        let engine2 = DynamicDatabaseEngine::init_with_options(
            Some(cfg_path.clone()),
            Some(db_path.to_string_lossy().to_string()),
        )
        .expect("re-init persistent engine");
        let user = engine2
            .authenticate_user("gildong", "pass1234")
            .expect("authenticate gildong after restart");
        assert_eq!(user.name, "홍길동(수정됨)");
    }

    let _ = std::fs::remove_dir_all(&base_dir);
}

#[test]
fn test_admin_db_env_overrides_and_query_mode() {
    let (engine, temp_path) = create_test_engine("env_test");
    
    // Test direct SQL user lookup with query_mode = direct_sql
    {
        let mut cfg = engine.current_config();
        cfg.database.query_mode = "direct_sql".to_string();
        engine.update_config(cfg).expect("update to direct_sql");
    }

    let user = engine
        .authenticate_user("gildong", "pass1234")
        .expect("direct_sql auth works");
    assert_eq!(user.username, "gildong");

    let by_sub = engine.get_user_by_sub(&user.sub).expect("get_user_by_sub works");
    assert_eq!(by_sub.username, "gildong");

    // Audit log works
    engine.log_audit("TEST_EVENT", "admin", "SYSTEM", "Test audit log");
    let logs = engine.get_recent_audit_logs(5);
    assert!(!logs.is_empty());
    assert_eq!(logs[0].event_type, "TEST_EVENT");

    let _ = std::fs::remove_file(&temp_path);
}

#[test]
fn test_ensure_signing_secrets_rotates_weak_defaults() {
    let (engine, temp_path) = create_test_engine("secrets-rotate");
    {
        let mut cfg = engine.config.write().unwrap();
        cfg.jwt_issuer.hmac_secret = mesh_common::LEGACY_DEFAULT_HMAC_SECRET.to_string();
        cfg.jwt_issuer.signing_algorithm = "ES256".to_string();
        for app in cfg.registered_apps.iter_mut() {
            app.signing_algorithm = None;
        }
        cfg.admin_auth.token_secret.clear();
    }
    engine.ensure_signing_secrets().expect("rotates when HMAC is unused");
    let cfg = engine.current_config();
    assert!(!mesh_common::is_weak_secret(&cfg.jwt_issuer.hmac_secret));
    assert!(!mesh_common::is_weak_secret(&cfg.admin_auth.token_secret));
    assert_ne!(cfg.jwt_issuer.hmac_secret, cfg.admin_auth.token_secret);

    // Strong secrets are left untouched on the next start.
    let before = (cfg.jwt_issuer.hmac_secret.clone(), cfg.admin_auth.token_secret.clone());
    engine.ensure_signing_secrets().unwrap();
    let after = engine.current_config();
    assert_eq!(before, (after.jwt_issuer.hmac_secret, after.admin_auth.token_secret));
    let _ = std::fs::remove_file(temp_path);
}

#[test]
fn test_ensure_signing_secrets_refuses_weak_secret_when_hmac_in_use() {
    let (engine, temp_path) = create_test_engine("secrets-refuse");
    {
        let mut cfg = engine.config.write().unwrap();
        cfg.jwt_issuer.hmac_secret = mesh_common::LEGACY_DEFAULT_HMAC_SECRET.to_string();
        cfg.jwt_issuer.signing_algorithm = "HS256".to_string();
    }
    assert!(engine.ensure_signing_secrets().is_err());
    let _ = std::fs::remove_file(temp_path);
}

#[test]
fn test_user_sync_rejects_system_tables() {
    let (engine, temp_path) = create_test_engine("sync-guard");
    for table in ["SSO_ADMIN_ACCOUNTS", "sso_audit_logs", "sqlite_master", "  ", "';--"] {
        let req = UserSyncPushRequest {
            sync_mode: "full_replace".to_string(),
            table_name: table.to_string(),
            users: vec![],
        };
        assert!(
            engine.sync_users_from_interface(req).is_err(),
            "table {:?} must be rejected",
            table
        );
    }
    let _ = std::fs::remove_file(temp_path);
}

#[test]
fn test_bootstrap_admin_is_created_when_no_admin_exists() {
    let (engine, temp_path) = create_test_engine("bootstrap");
    clear_users(&engine);
    let b = engine.ensure_bootstrap_admin(None).unwrap().expect("a generated password is returned");
    assert_eq!(b.username, "admin");
    let pw = b.password.unwrap();
    assert!(pw.len() >= 20);
    let rec = engine.authenticate_admin("admin", &pw).expect("bootstrap password logs in");
    assert_eq!(rec.role, "SUPER_ADMIN");
    assert!(rec.require_password_change);
    assert!(engine.is_initial_admin_password());

    // idempotent: a second start does not rotate again
    assert!(engine.ensure_bootstrap_admin(None).unwrap().is_none());
    assert!(engine.authenticate_admin("admin", &pw).is_ok());

    // choosing a real password clears the "initial" state
    let table = engine.current_config().password_reset.user_table;
    let hash = compute_hash_hex("argon2id", "A-Real-Passw0rd!").unwrap();
    engine.set_embedded_user_password(&table, "admin", &hash).unwrap();
    engine.record_password_change("admin", &hash, chrono::Utc::now().timestamp(), 3);
    assert!(!engine.is_initial_admin_password());
    assert!(!engine.authenticate_admin("admin", "A-Real-Passw0rd!").unwrap().require_password_change);
    let _ = std::fs::remove_file(temp_path);
}

#[test]
fn test_bootstrap_admin_uses_operator_supplied_password_without_returning_it() {
    let (engine, temp_path) = create_test_engine("bootstrap-env");
    clear_users(&engine);
    let b = engine.ensure_bootstrap_admin(Some("Operator-Chosen-1")).unwrap().unwrap();
    assert_eq!((b.username.as_str(), b.password), ("admin", None));
    assert!(engine.authenticate_admin("admin", "admin").is_err());
    assert!(engine.authenticate_admin("admin", "Operator-Chosen-1").unwrap().require_password_change);
    let _ = std::fs::remove_file(temp_path);
}

#[test]
fn test_install_admin_creates_chosen_admin_once() {
    let (engine, temp_path) = create_test_engine("install-admin");
    clear_users(&engine);
    // 정책에 어긋나는 비밀번호·아이디는 거부한다.
    assert!(engine.install_admin("ops", "short").is_err());
    assert!(engine.install_admin("bad id", "Chosen-Passw0rd").is_err());
    assert_eq!(engine.install_admin("ops", "Chosen-Passw0rd").unwrap(), InstallAdmin::Created("ops".into()));
    let rec = engine.authenticate_admin("ops", "Chosen-Passw0rd").expect("설치 때 고른 비밀번호로 로그인");
    assert_eq!(rec.role, "SUPER_ADMIN");
    assert!(!rec.require_password_change);
    assert!(!engine.is_initial_admin_password());
    // 첫 시작 보호는 관리자가 있으니 아무것도 만들지 않는다.
    assert!(engine.ensure_bootstrap_admin(None).unwrap().is_none());
    // 다시 실행해도 덮지 않는다.
    assert_eq!(engine.install_admin("other", "Another-Passw0rd").unwrap(), InstallAdmin::AlreadyExists(vec!["ops".into()]));
    assert!(engine.authenticate_admin("other", "Another-Passw0rd").is_err());
    let _ = std::fs::remove_file(temp_path);
}

#[test]
fn test_bootstrap_admin_leaves_a_normal_user_named_admin_alone() {
    let (engine, temp_path) = create_test_engine("bootstrap-collide");
    clear_users(&engine);
    add_user(&engine, "admin", "Employee-pass-1", &["USER", "ADMIN"]);
    let b = engine.ensure_bootstrap_admin(None).unwrap().unwrap();
    assert_eq!(b.username, "mesh-admin");
    // 사용자 admin의 비밀번호와 권한은 그대로다.
    assert!(engine.authenticate_user("admin", "Employee-pass-1").is_ok());
    assert!(engine.admin_account("admin").is_none());
    assert_eq!(engine.authenticate_admin("mesh-admin", &b.password.unwrap()).unwrap().role, "SUPER_ADMIN");
    assert!(engine.ensure_bootstrap_admin(None).unwrap().is_none());
    let _ = std::fs::remove_file(temp_path);
}

#[test]
fn test_admins_are_found_in_direct_sql_mode() {
    let (engine, temp_path) = create_test_engine("admin-direct-sql");
    clear_users(&engine);
    let b = engine.ensure_bootstrap_admin(Some("Direct-Sql-Pass-1")).unwrap().unwrap();
    engine.mutate_config(|c| c.database.query_mode = "direct_sql".into());
    engine.rebuild_snapshot_from_db("TEST").unwrap();
    assert!(engine.current_snapshot().by_username.is_empty());
    assert_eq!(engine.admin_account(&b.username).unwrap().role, "SUPER_ADMIN");
    assert_eq!(engine.list_admin_accounts().unwrap().len(), 1);
    // 관리자가 있으므로 다시 시작해도 비밀번호를 바꾸지 않는다.
    assert!(engine.ensure_bootstrap_admin(None).unwrap().is_none());
    let _ = std::fs::remove_file(temp_path);
}

#[test]
fn test_bootstrap_admin_needs_a_roles_column() {
    let (engine, temp_path) = create_test_engine("admin-no-roles");
    clear_users(&engine);
    engine.mutate_config(|c| c.database.column_mapping.roles_column = None);
    let e = engine.ensure_bootstrap_admin(None).unwrap_err().to_string();
    assert!(e.contains("roles_column"), "{e}");
    let _ = std::fs::remove_file(temp_path);
}

#[test]
fn test_audit_retention_purges_only_old_rows() {
    let (engine, temp_path) = create_test_engine("audit_retention");
    engine.log_audit("TEST_NEW", "u", "s", "recent");
    {
        let conn = engine.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO SSO_AUDIT_LOGS (CREATED_AT, EVENT_TYPE, USERNAME, SUB_ID, DETAIL) VALUES ('2000-01-01 00:00:00','TEST_OLD','u','s','old')",
            [],
        )
        .unwrap();
    }
    // disabled by default
    assert_eq!(engine.purge_old_audit_logs(), 0);
    engine.mutate_config(|c| c.audit.retention_days = 30);
    assert_eq!(engine.purge_old_audit_logs(), 1);
    let left = engine.get_recent_audit_logs(100);
    assert!(left.iter().any(|e| e.event_type == "TEST_NEW"));
    assert!(!left.iter().any(|e| e.event_type == "TEST_OLD"));
    let _ = std::fs::remove_file(temp_path);
}

fn emp_count(engine: &DynamicDatabaseEngine) -> i64 {
    let conn = engine.conn.lock().unwrap();
    conn.query_row("SELECT COUNT(*) FROM TB_EMP_MASTER", [], |r| r.get(0)).unwrap()
}

#[test]
fn sql_preview_rolls_back_and_counts_changes() {
    let (engine, temp_path) = create_test_engine("sql-preview");
    let before = emp_count(&engine);

    // 조회는 돌리지 않고 종류만 알려 준다.
    let p = engine.preview_custom_sql("SELECT * FROM TB_EMP_MASTER").unwrap();
    assert!(p.readonly);
    assert!(engine.preview_readonly("  -- 주석\n SELECT 1").unwrap());

    // 쓰기는 문장별 변경 수를 세고 되돌린다(뒤 문장이 앞 문장이 만든 표를 써도 된다).
    let sql = "CREATE TABLE T_PREVIEW (A TEXT); INSERT INTO T_PREVIEW VALUES ('x'), ('y'); DELETE FROM TB_EMP_MASTER";
    let p = engine.preview_custom_sql(sql).unwrap();
    assert!(!p.readonly);
    assert_eq!(p.statements.len(), 3);
    assert_eq!(p.statements[0].kind, "CREATE");
    assert_eq!(p.statements[1].changes, 2);
    assert_eq!(p.statements[2].changes as i64, before);
    assert_eq!(emp_count(&engine), before, "미리보기는 되돌린다");
    assert!(engine.preview_custom_sql("SELECT * FROM T_PREVIEW").is_err(), "미리보기에서 만든 표는 남지 않는다");

    // 실행은 한 트랜잭션: 중간 문장이 실패하면 앞 문장도 되돌린다.
    assert!(engine.execute_custom_sql("DELETE FROM TB_EMP_MASTER; INSERT INTO NO_SUCH_TABLE VALUES (1)").is_err());
    assert_eq!(emp_count(&engine), before);
    let _ = std::fs::remove_file(&temp_path);
}

#[test]
fn sql_console_blocks_transaction_control_attach_and_pragma_writes() {
    let (engine, temp_path) = create_test_engine("sql-block");
    for sql in [
        "COMMIT",
        "DELETE FROM TB_EMP_MASTER; COMMIT; BEGIN",
        "BEGIN; DELETE FROM TB_EMP_MASTER",
        "/* x */ ROLLBACK",
        "ATTACH DATABASE '/tmp/sumunjang-attach.db' AS x",
        "VACUUM",
        "PRAGMA journal_mode = DELETE",
        "PRAGMA writable_schema",
        "",
        "   ",
        "SELECT 1; SELECT 2",
    ] {
        assert!(engine.preview_custom_sql(sql).is_err(), "막혀야 한다: {sql:?}");
        assert!(engine.execute_custom_sql(sql).is_err(), "막혀야 한다: {sql:?}");
    }
    assert!(engine.preview_custom_sql("PRAGMA table_info(TB_EMP_MASTER)").unwrap().readonly);
    let r = engine.execute_custom_sql("PRAGMA table_info(TB_EMP_MASTER)").unwrap();
    assert!(!r.rows.unwrap().is_empty());
    let conn = engine.conn.lock().unwrap();
    assert!(conn.is_autocommit(), "막힌 뒤에도 트랜잭션이 열려 있지 않다");
    drop(conn);
    let _ = std::fs::remove_file(&temp_path);
}

#[test]
fn sql_select_is_capped() {
    let (engine, temp_path) = create_test_engine("sql-cap");
    let r = engine
        .execute_custom_sql("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1500) SELECT i FROM n")
        .unwrap();
    assert_eq!(r.rows.unwrap().len(), SQL_ROW_LIMIT);
    assert!(r.message.contains("앞"));
    let _ = std::fs::remove_file(&temp_path);
}

#[test]
fn demo_seed_sql_is_recognized() {
    let config = default_sso_server_config();
    let sql = &config.database.init_sql;
    assert_eq!(sql.iter().filter(|s| is_demo_seed_sql(s)).count(), DEMO_USERS.len(), "시험에서는 데모 사용자가 들어간다");
    assert!(!is_demo_seed_sql(&sql[0]), "표 만들기 문은 데모 시드가 아니다");
    assert!(!is_demo_seed_sql("INSERT OR REPLACE INTO TB_EMP_MASTER VALUES ('EMP-9', 'kim', 'x');"));
    let mut kept = sql.clone();
    kept.retain(|s| !is_demo_seed_sql(s));
    assert_eq!(kept.len(), 1, "운영 설정에서는 표 만들기만 남는다");
}

#[test]
fn public_demo_users_are_disabled_unless_password_changed() {
    let config = default_sso_server_config();
    let conn = open_sql_connection(&config.database).expect("open sql");
    init_schema_and_seed(&conn, &config.database, &config.admin_auth).expect("seed sql");
    // gildong은 관리자가 비밀번호를 바꾼 실제 계정으로 친다.
    let changed = compute_hash_hex("sha256", "changed-by-admin").unwrap();
    conn.execute("UPDATE TB_EMP_MASTER SET LOGIN_PWD = ?1 WHERE LOGIN_ID = 'gildong'", rusqlite::params![changed]).unwrap();

    let mut disabled = disable_public_demo_users(&conn, &config.database.password_crypto);
    disabled.sort();
    assert_eq!(disabled, vec!["admin".to_string(), "dev".to_string()]);
    let use_yn = |login: &str| -> String {
        conn.query_row("SELECT USE_YN FROM TB_EMP_MASTER WHERE LOGIN_ID = ?1", [login], |r| r.get(0)).unwrap()
    };
    assert_eq!(use_yn("gildong"), "Y");
    assert_eq!(use_yn("admin"), "N");
    assert_eq!(use_yn("dev"), "N");
    assert!(disable_public_demo_users(&conn, &config.database.password_crypto).is_empty(), "두 번째는 할 일이 없다");

    // 표가 없는 연결(외부 DB 등)에서는 아무것도 하지 않는다.
    let empty = Connection::open_in_memory().unwrap();
    assert!(disable_public_demo_users(&empty, &config.database.password_crypto).is_empty());
}

#[test]
fn console_creates_embedded_user_with_argon2() {
    let (engine, path) = create_test_engine("create-user");
    let hash = compute_hash_hex("argon2id", "Correct-horse-9").unwrap();
    let user = NewEmbeddedUser {
        username: "newuser".into(),
        password_hash: hash,
        name: "시험 사용자".into(),
        email: Some("hs@example.com".into()),
        department: None,
        roles: vec!["USER".into(), "SSO_USER".into()],
    };
    let out = engine.create_embedded_user("TB_EMP_MASTER", &user).unwrap();
    let CreateUserOutcome::Created { sub } = out else { panic!("{out:?}") };
    assert!(sub.starts_with("U-"));
    let info = engine.authenticate_user("newuser", "Correct-horse-9").expect("새 사용자로 로그인된다");
    assert_eq!(info.sub, sub);
    assert!(engine.authenticate_user("newuser", "wrong").is_err());
    // 대소문자만 다른 아이디, 사용 중지된 아이디는 다시 만들지 않는다.
    let mut dup = user.clone();
    dup.username = "NEWUSER".into();
    assert_eq!(engine.create_embedded_user("TB_EMP_MASTER", &dup).unwrap(), CreateUserOutcome::Exists);
    let mut disabled = user.clone();
    disabled.username = "dev".into();
    {
        let conn = engine.conn.lock().unwrap();
        conn.execute("UPDATE TB_EMP_MASTER SET USE_YN = 'N' WHERE LOGIN_ID = 'dev'", []).unwrap();
    }
    assert_eq!(engine.create_embedded_user("TB_EMP_MASTER", &disabled).unwrap(), CreateUserOutcome::Exists);
    assert!(engine.create_embedded_user("NO_SUCH_TABLE", &user).is_err());
    let _ = std::fs::remove_file(path);
}
