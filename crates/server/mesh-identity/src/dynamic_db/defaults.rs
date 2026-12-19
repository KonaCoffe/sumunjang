//! Default `SsoServerConfig` and config path discovery.

use super::*;

pub(super) fn find_or_default_config_path() -> PathBuf {
    if let Ok(env_path) = std::env::var("SSO_CONFIG_PATH") {
        return PathBuf::from(env_path);
    }
    let cwd_file = PathBuf::from("sso-config.json");
    if cwd_file.exists() {
        return cwd_file;
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(root) = exe.parent().and_then(|p| p.parent()).and_then(|p| p.parent()) {
            let candidate = root.join("sso-config.json");
            if candidate.exists() {
                return candidate;
            }
        }
    }
    cwd_file
}

/// 데모 SSO 사용자(사번, 아이디, 공개된 비밀번호). 비밀번호가 저장소에 적혀 있으므로 운영 서버에는 넣지 않는다.
pub(super) const DEMO_USERS: [(&str, &str, &str); 3] = [
    ("EMP-2026-001", "gildong", "pass1234"),
    ("EMP-2026-002", "admin", "admin1234"),
    ("EMP-2026-003", "dev", "dev1234"),
];

/// `1`이면 첫 시작 때 데모 사용자를 넣는다(로컬 개발·시연용). 기본은 넣지 않는다.
pub(super) const DEMO_USERS_ENV: &str = "SUMUNJANG_SSO_DEMO_USERS";

/// 데모 사용자를 쓸지. 단위 시험은 데모 사용자에 기대므로 항상 켠다.
pub(super) fn demo_users_enabled() -> bool {
    cfg!(test) || std::env::var(DEMO_USERS_ENV).is_ok_and(|v| v.trim() == "1")
}

/// 예전 기본 설정이 넣던 데모 사용자 `INSERT` 문인지.
pub(super) fn is_demo_seed_sql(sql: &str) -> bool {
    let t = sql.trim_start();
    t.get(..36).is_some_and(|h| h.eq_ignore_ascii_case("INSERT OR REPLACE INTO TB_EMP_MASTER"))
        && DEMO_USERS.iter().any(|(emp, login, _)| t.contains(&format!("VALUES ('{emp}', '{login}',")))
}

pub(super) fn default_sso_server_config() -> SsoServerConfig {
    let mut extra = BTreeMap::new();
    extra.insert("emp_no".to_string(), "EMP_NO".to_string());
    extra.insert("position".to_string(), "POS_NM".to_string());
    extra.insert("mobile".to_string(), "PHONE_NO".to_string());
    extra.insert("office_location".to_string(), "OFFICE_LOC".to_string());
    extra.insert("company_code".to_string(), "COMPANY_CD".to_string());

    let mut overrides = BTreeMap::new();
    overrides.insert("sumunjang-external-relay-demo".to_string(), "relay".to_string());

    let mut init_sql = vec![
        "CREATE TABLE IF NOT EXISTS TB_EMP_MASTER (EMP_NO TEXT PRIMARY KEY, LOGIN_ID TEXT UNIQUE, LOGIN_PWD TEXT, KOR_NM TEXT, EMAIL_ADDR TEXT, DEPT_NM TEXT, POS_NM TEXT, PHONE_NO TEXT, OFFICE_LOC TEXT, COMPANY_CD TEXT, HIRE_DT TEXT, SECURITY_LEVEL INTEGER, ROLES_CSV TEXT, USE_YN TEXT DEFAULT 'Y');".to_string(),
    ];
    if demo_users_enabled() {
        init_sql.extend(demo_seed_sql());
    }

    SsoServerConfig {
        admin_auth: AdminAuthConfig::default(),
        remote_auth: RemoteAuthConfig::default(),
        integration_spec: IntegrationSpecConfig::default(),
        registered_apps: default_registered_apps(),
        jwt_issuer: JwtIssuerConfig {
            mode: "self".to_string(),
            signing_algorithm: "ES256".to_string(),
            hmac_secret: mesh_common::generate_random_secret(),
            external_idp: Some(ExternalIdpRelayConfig {
                provider_name: "Example-Central-IdP".to_string(),
                token_endpoint: "/mock-external-idp/issue-jwt".to_string(),
                jwks_uri: Some("/mock-external-idp/jwks.json".to_string()),
                api_key: Some(mesh_common::generate_random_secret()),
                forward_user_attributes: true,
            }),
            client_mode_overrides: overrides,
            retired_key_retention_secs: 7 * 24 * 3600,
        },
        database: DynamicUserDbConfig {
            driver: "embedded_sql".to_string(),
            connection_string: ":memory:".to_string(),
            query_mode: "snapshot_rcu".to_string(),
            user_query_by_username: "SELECT * FROM TB_EMP_MASTER WHERE LOGIN_ID = :username AND USE_YN = 'Y'".to_string(),
            user_query_by_sub: "SELECT * FROM TB_EMP_MASTER WHERE EMP_NO = :sub AND USE_YN = 'Y'".to_string(),
            user_query_all: None,
            connect_timeout_ms: 5000,
            column_mapping: ColumnMappingConfig {
                sub_column: "EMP_NO".to_string(),
                username_column: "LOGIN_ID".to_string(),
                password_column: "LOGIN_PWD".to_string(),
                name_column: "KOR_NM".to_string(),
                email_column: Some("EMAIL_ADDR".to_string()),
                department_column: Some("DEPT_NM".to_string()),
                roles_column: Some("ROLES_CSV".to_string()),
                extra_attributes: extra,
                include_unmapped_columns: true,
            },
            password_crypto: PasswordCryptoConfig {
                algorithm: "auto".to_string(),
                encoding: "auto".to_string(),
                salt_column: None,
                static_salt: None,
                salt_position: "none".to_string(),
            },
            init_sql,
        },
        login_branding: mesh_common::LoginBrandingConfig::default(),
        login_protection: mesh_common::LoginProtectionConfig::default(),
        mfa: mesh_common::MfaConfig::default(),
        session_store: mesh_common::SessionStoreConfig::default(),
        ldap: mesh_common::LdapAuthConfig::default(),
        session_policy: mesh_common::SessionPolicyConfig::default(),
        password_reset: mesh_common::PasswordResetConfig::default(),
        password_policy: mesh_common::PasswordPolicyConfig::default(),
        external_idps: Vec::new(),
        saml: mesh_common::SamlIdpConfig::default(),
        saml_sps: Vec::new(),
        scim: mesh_common::ScimConfig::default(),
        audit: mesh_common::AuditConfig::default(),
        access_policies: Vec::new(),
        risk: mesh_common::RiskConfig::default(),
        metrics: mesh_common::MetricsConfig::default(),
        tracing: mesh_common::TracingConfig::default(),
        kerberos: mesh_common::KerberosConfig::default(),
    }
}

/// 데모 사용자 `INSERT` 문(`SUMUNJANG_SSO_DEMO_USERS=1`일 때만 쓴다).
fn demo_seed_sql() -> Vec<String> {
    let gildong_sha256 = compute_hash_hex("sha256", DEMO_USERS[0].2).unwrap();
    let admin_sha512 = compute_hash_hex("sha512", DEMO_USERS[1].2).unwrap();
    let dev_md5 = compute_hash_hex("md5", DEMO_USERS[2].2).unwrap();
    vec![
        format!("INSERT OR REPLACE INTO TB_EMP_MASTER VALUES ('EMP-2026-001', 'gildong', '{}', '홍길동 (Hong Gildong)', 'gildong@example.com', '클라우드플랫폼팀', '수석연구원', '010-1234-5678', '서울 본사 12층', 'EXAMPLE-KR', '2021-03-02', 4, 'USER,DEVELOPER,SSO_USER', 'Y');", gildong_sha256),
        format!("INSERT OR REPLACE INTO TB_EMP_MASTER VALUES ('EMP-2026-002', 'admin', '{}', '한관리 (System Admin)', 'admin@example.com', '보안인프라팀', '팀장', '010-9999-0001', '판교 IDC 센터', 'EXAMPLE-KR', '2018-07-15', 5, 'ADMIN,SECURITY_MANAGER,USER', 'Y');", admin_sha512),
        format!("INSERT OR REPLACE INTO TB_EMP_MASTER VALUES ('EMP-2026-003', 'dev', '{}', '김개발 (Kim Dev)', 'dev@example.com', '코어엔진개발팀', '책임연구원', '010-7777-8888', '서울 본사 11층', 'EXAMPLE-KR', '2023-01-10', 3, 'USER,ARCHITECT', 'Y');", dev_md5),
    ]
}

/// 데모 사용자를 쓰지 않을 때, 비밀번호가 아직 공개된 기본값인 데모 사용자 행을 사용 중지(`USE_YN='N'`)한다.
/// 예전 판이 이미 넣은 행을 막는다. 비밀번호를 바꾼 행은 실제 계정으로 보고 건드리지 않는다.
/// 표가 없거나(외부 DB) 열 이름이 다르면 아무것도 하지 않는다. 사용 중지한 아이디를 돌려준다.
pub(super) fn disable_public_demo_users(conn: &Connection, crypto: &PasswordCryptoConfig) -> Vec<String> {
    let mut disabled = Vec::new();
    for (emp, login, pw) in DEMO_USERS {
        let row: rusqlite::Result<(String, String)> = conn.query_row(
            "SELECT LOGIN_PWD, COALESCE(USE_YN, 'Y') FROM TB_EMP_MASTER WHERE EMP_NO = ?1 AND LOGIN_ID = ?2",
            rusqlite::params![emp, login],
            |r| Ok((r.get::<_, Option<String>>(0)?.unwrap_or_default(), r.get(1)?)),
        );
        let Ok((hash, use_yn)) = row else { continue };
        if use_yn.trim().eq_ignore_ascii_case("N") || !verify_dynamic_password(pw, &hash, crypto, None) {
            continue;
        }
        if conn
            .execute("UPDATE TB_EMP_MASTER SET USE_YN = 'N' WHERE EMP_NO = ?1 AND LOGIN_ID = ?2", rusqlite::params![emp, login])
            .is_ok()
        {
            disabled.push(login.to_string());
        }
    }
    disabled
}
