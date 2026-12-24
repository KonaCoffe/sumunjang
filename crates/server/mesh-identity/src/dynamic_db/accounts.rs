//! 계정 테이블은 하나다: 사용자 테이블(`password_reset.user_table`, 기본 `TB_EMP_MASTER`).
//! 관리자는 따로 두지 않고 역할 열(`column_mapping.roles_column`, 기본 `ROLES_CSV`)에 콘솔 관리자 역할
//! [`STORED_SUPER_ADMIN`]·[`STORED_ADMIN`]이 있는 사용자다. 사내 앱이 쓰는 `ADMIN` 같은 흔한 역할과 겹치지 않게
//! 전용 이름을 쓴다(ERP 동기화·SCIM·외부 DB로 들어온 `ADMIN` 역할이 콘솔 관리자가 되지 않게). 화면·API·토큰에서는
//! 예전처럼 `SUPER_ADMIN`/`ADMIN`으로 부른다.
//! 예전 관리자 표 `SSO_ADMIN_ACCOUNTS`는 시작할 때 한 번 사용자 테이블로 옮기고
//! `SSO_ADMIN_ACCOUNTS_MIGRATED`로 이름을 바꿔 남긴다(되돌릴 때 쓰려고, 서버는 더 읽지 않는다).
//!
//! 관리자 알림 설정만 `SSO_ADMIN_PREFS`(계정이 아니라 화면 설정)에 남는다.

use super::*;

/// 화면·API·콘솔 토큰에서 쓰는 관리자 역할 이름.
pub const ROLE_SUPER_ADMIN: &str = "SUPER_ADMIN";
pub const ROLE_ADMIN: &str = "ADMIN";
/// 사용자 테이블 역할 열에 적는 콘솔 관리자 역할. 이것만 관리자로 인정한다.
pub const STORED_SUPER_ADMIN: &str = "SUMUNJANG_SUPER_ADMIN";
pub const STORED_ADMIN: &str = "SUMUNJANG_ADMIN";
const MIGRATED_TABLE: &str = "SSO_ADMIN_ACCOUNTS_MIGRATED";

/// API 역할 이름(`SUPER_ADMIN`/`ADMIN`) → 역할 열에 적는 이름.
fn stored_role(role: &str) -> &'static str {
    if role.trim().eq_ignore_ascii_case(ROLE_ADMIN) || role.trim().eq_ignore_ascii_case(STORED_ADMIN) {
        STORED_ADMIN
    } else {
        STORED_SUPER_ADMIN
    }
}

/// 역할 목록에서 콘솔 관리자 역할(`SUPER_ADMIN`이 우선, API 이름으로). 관리자가 아니면 `None`.
/// 흔한 `ADMIN`·`SUPER_ADMIN` 역할은 관리자로 보지 않는다(전용 이름만).
pub fn admin_role_of(roles: &[String]) -> Option<&'static str> {
    if roles.iter().any(|r| r.trim().eq_ignore_ascii_case(STORED_SUPER_ADMIN)) {
        Some(ROLE_SUPER_ADMIN)
    } else if roles.iter().any(|r| r.trim().eq_ignore_ascii_case(STORED_ADMIN)) {
        Some(ROLE_ADMIN)
    } else {
        None
    }
}

/// 콘솔 관리자 역할을 `role`(API 이름, 없으면 일반 사용자)로 바꾼 역할 목록. 다른 역할(사내 앱의 `ADMIN` 포함)은 그대로 둔다.
pub fn with_admin_role(roles: &[String], role: Option<&str>) -> Vec<String> {
    let mut out: Vec<String> = roles
        .iter()
        .map(|r| r.trim().to_string())
        .filter(|r| !r.is_empty() && !r.eq_ignore_ascii_case(STORED_SUPER_ADMIN) && !r.eq_ignore_ascii_case(STORED_ADMIN))
        .collect();
    if let Some(r) = role {
        out.insert(0, stored_role(r).to_string());
    }
    out
}

/// 첫 관리자를 만들거나 비밀번호를 바꾼 결과. `password`는 서버가 무작위로 만든 때만 있다(운영자에게 한 번 보여 준다).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapAdmin {
    pub username: String,
    pub password: Option<String>,
}

/// 설치 프로그램의 첫 관리자 만들기 결과.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallAdmin {
    Created(String),
    /// 관리자가 이미 있어 아무것도 바꾸지 않았다(있는 관리자 아이디들).
    AlreadyExists(Vec<String>),
}

fn split_roles(csv: &str) -> Vec<String> {
    csv.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect()
}

impl DynamicDatabaseEngine {
    fn user_cols(&self) -> Result<(String, String, String, Option<String>)> {
        let cfg = self.current_config();
        let m = &cfg.database.column_mapping;
        let t = sanitize_ident(&cfg.password_reset.user_table);
        let user_col = sanitize_ident(&m.username_column);
        let pw_col = sanitize_ident(&m.password_column);
        let roles_col = m.roles_column.as_deref().map(sanitize_ident).filter(|c| !c.is_empty());
        anyhow::ensure!(!t.is_empty() && !user_col.is_empty() && !pw_col.is_empty(), "잘못된 사용자 테이블/컬럼 설정");
        Ok((t, user_col, pw_col, roles_col))
    }

    fn is_embedded_user_db(&self) -> bool {
        !self.user_pool.read().map(|g| g.is_some()).unwrap_or(false)
    }

    /// 관리자 역할을 적을 역할 열. 없으면 관리자를 둘 곳이 없으므로 설정 오류로 멈춘다.
    fn require_roles_column(&self) -> Result<()> {
        let (_, _, _, roles_col) = self.user_cols()?;
        anyhow::ensure!(
            roles_col.is_some(),
            "관리자 역할을 둘 사용자 테이블 역할 열이 없습니다. SSO 설정 database.column_mapping.roles_column을 지정하세요(기본 ROLES_CSV)."
        );
        Ok(())
    }

    /// `base`와 겹치지 않는 새 아이디(`mesh-<base>`, `mesh-<base>-2`, …).
    fn free_username(&self, table: &str, base: &str) -> Result<String> {
        for i in 1..1000 {
            let cand = if i == 1 { format!("mesh-{base}") } else { format!("mesh-{base}-{i}") };
            if !self.embedded_username_taken(table, &cand)? {
                return Ok(cand);
            }
        }
        anyhow::bail!("{base}와 겹치지 않는 관리자 아이디를 찾지 못했습니다")
    }

    /// 활성 최고 관리자의 `sub`.
    pub fn super_admin_subs(&self) -> Result<std::collections::HashSet<String>> {
        let accounts = self.list_admin_accounts()?;
        Ok(accounts
            .iter()
            .filter(|a| a.enabled && a.role == ROLE_SUPER_ADMIN)
            .filter_map(|a| self.active_user(&a.admin_id))
            .filter(|u| admin_role_of(&u.roles) == Some(ROLE_SUPER_ADMIN))
            .map(|u| u.sub)
            .collect())
    }

    /// 활성 사용자 한 명. 스냅샷을 쓰고, `direct_sql` 모드(스냅샷 없음)면 DB에 바로 묻는다.
    fn active_user(&self, username: &str) -> Option<UserInfo> {
        let key = username.trim().to_ascii_lowercase();
        if key.is_empty() {
            return None;
        }
        let cfg = self.current_config();
        if cfg.database.query_mode != "direct_sql" {
            return self.current_snapshot().by_username.get(&key).map(|r| r.user_info.clone());
        }
        let mapping = &cfg.database.column_mapping;
        let salt = cfg.database.password_crypto.salt_column.as_deref();
        if let Ok(guard) = self.user_pool.read() {
            if let Some(ref pool) = *guard {
                let rows = pool.query_rows_blocking(&cfg.database.user_query_by_username, &[(":username", username.trim())]).ok()?;
                return rows.first().and_then(|m| map_row_to_userinfo(m, mapping, salt).ok());
            }
        }
        let conn = self.conn.lock().ok()?;
        let query = cfg.database.user_query_by_username.replace(":username", "?1");
        let mut stmt = conn.prepare(&query).ok()?;
        let cols: Vec<String> = stmt.column_names().into_iter().map(|s| s.to_string()).collect();
        let mut rows = stmt.query([username.trim()]).ok()?;
        let row = rows.next().ok()??;
        let raw = extract_row_to_map(row, &cols).ok()?;
        map_row_to_userinfo(&raw, mapping, salt).ok()
    }

    /// 예전 `SSO_ADMIN_ACCOUNTS`의 행을 사용자 테이블로 옮긴다(내장 사용자 DB일 때만). 옮긴 수를 돌려준다.
    /// - 같은 아이디의 사용자가 있으면 그 사용자에게 관리자 역할만 더한다(비밀번호는 사용자 것을 쓴다).
    /// - 없으면 관리자 행의 해시·이름·이메일로 사용자를 만든다. 초기 비밀번호였으면 다음 로그인에 바꾸게 한다.
    pub fn migrate_admin_accounts(&self) -> Result<usize> {
        if !self.is_embedded_user_db() {
            return Ok(0);
        }
        let rows: Vec<(String, String, String, String, String, String, String)> = {
            let conn = self.conn.lock().unwrap();
            let exists: i64 = conn.query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'SSO_ADMIN_ACCOUNTS'",
                [],
                |r| r.get(0),
            )?;
            if exists == 0 {
                return Ok(0);
            }
            let n: i64 = conn.query_row("SELECT COUNT(*) FROM SSO_ADMIN_ACCOUNTS", [], |r| r.get(0))?;
            if n == 0 {
                conn.execute_batch(&format!("DROP TABLE IF EXISTS {MIGRATED_TABLE}; ALTER TABLE SSO_ADMIN_ACCOUNTS RENAME TO {MIGRATED_TABLE};"))?;
                return Ok(0);
            }
            let mut st = conn.prepare(
                "SELECT ADMIN_ID, PASSWORD_HASH, ADMIN_NAME, COALESCE(EMAIL, ''), COALESCE(ROLE, 'SUPER_ADMIN'), \
                 COALESCE(USE_YN, 'Y'), COALESCE(NOTIFICATION_PREFS_JSON, '{}') FROM SSO_ADMIN_ACCOUNTS",
            )?;
            let it = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)))?;
            it.filter_map(|r| r.ok()).collect()
        };
        self.require_roles_column()?;
        let (t, user_col, _, _) = self.user_cols()?;
        let table = self.current_config().password_reset.user_table;
        let mut moved = 0;
        for (old_id, hash, name, email, role, use_yn, prefs) in rows {
            let role = if role.trim().eq_ignore_ascii_case(ROLE_ADMIN) { ROLE_ADMIN } else { ROLE_SUPER_ADMIN };
            // 같은 아이디의 사용자가 이미 있으면 그 사용자에게 관리자 권한을 주지 않는다(그 사람의 비밀번호로
            // 관리자가 되는 것을 막으려고). 관리자는 겹치지 않는 새 아이디로 옮기고 로그·감사 기록에 남긴다.
            let id = if self.embedded_username_taken(&table, &old_id)? {
                let new_id = self.free_username(&table, &old_id)?;
                tracing::warn!("관리자 '{old_id}'와 같은 아이디의 사용자가 있어 관리자를 '{new_id}'(으)로 옮깁니다. 이 아이디와 예전 관리자 비밀번호로 로그인하세요");
                self.log_audit("ADMIN_ACCOUNT_RENAMED", &new_id, "SYSTEM", &format!("old_admin_id={old_id} (username already used by a user)"));
                new_id
            } else {
                old_id.clone()
            };
            {
                let user = NewEmbeddedUser {
                    username: id.clone(),
                    password_hash: hash.clone(),
                    name: if name.trim().is_empty() { id.clone() } else { name.clone() },
                    email: Some(email.clone()).filter(|e| !e.trim().is_empty()),
                    department: None,
                    roles: vec![stored_role(role).to_string()],
                };
                self.create_embedded_user(&table, &user)?;
                if use_yn.trim() != "Y" {
                    let conn = self.conn.lock().unwrap();
                    let _ = conn.execute(&format!("UPDATE {t} SET USE_YN = 'N' WHERE lower({user_col}) = lower(?1)"), [&id]);
                }
                if is_initial_admin_hash(&old_id, &hash) {
                    self.expire_password(&id);
                }
            }
            if prefs.trim() != "{}" && !prefs.trim().is_empty() {
                let conn = self.conn.lock().unwrap();
                let _ = conn.execute(
                    "INSERT OR IGNORE INTO SSO_ADMIN_PREFS (ADMIN_ID, PREFS_JSON) VALUES (lower(?1), ?2)",
                    [&id, &prefs],
                );
            }
            moved += 1;
        }
        {
            let conn = self.conn.lock().unwrap();
            conn.execute_batch(&format!("DROP TABLE IF EXISTS {MIGRATED_TABLE}; ALTER TABLE SSO_ADMIN_ACCOUNTS RENAME TO {MIGRATED_TABLE};"))?;
        }
        // 설정 파일에 남은 관리자 해시 사본도 지운다.
        self.mutate_config(|c| c.admin_auth.seed_accounts.clear());
        self.rebuild_snapshot_from_db("ADMIN_MIGRATE")?;
        self.log_audit("ADMIN_ACCOUNTS_MIGRATED", "SYSTEM", "SYSTEM", &format!("moved={moved} into {t}"));
        info!("관리자 계정 {moved}개를 사용자 테이블 {t}로 옮겼습니다(예전 표는 {MIGRATED_TABLE})");
        Ok(moved)
    }

    /// 사용자 한 명의 역할 목록(내장 DB 원본에서 읽는다). 없으면 `None`.
    pub fn embedded_user_roles(&self, username: &str) -> Result<Option<Vec<String>>> {
        let (t, user_col, _, roles_col) = self.user_cols()?;
        let Some(rc) = roles_col else { return Ok(Some(Vec::new())) };
        let conn = self.conn.lock().unwrap();
        let v: Option<Option<String>> = conn
            .query_row(&format!("SELECT {rc} FROM {t} WHERE lower({user_col}) = lower(?1)"), [username], |r| r.get(0))
            .ok();
        Ok(v.map(|s| split_roles(&s.unwrap_or_default())))
    }

    /// 내장 사용자 DB에서 역할을 바꾼다. 바꾼 행이 있으면 true.
    pub fn set_embedded_user_roles(&self, username: &str, roles: &[String]) -> Result<bool> {
        anyhow::ensure!(self.is_embedded_user_db(), "사용자 DB가 외부 DBMS라 역할을 바꿀 수 없습니다.");
        let (t, user_col, _, roles_col) = self.user_cols()?;
        let rc = roles_col.ok_or_else(|| anyhow!("역할 열(column_mapping.roles_column)이 설정되지 않았습니다."))?;
        let changed = {
            let conn = self.conn.lock().unwrap();
            conn.execute(&format!("UPDATE {t} SET {rc} = ?1 WHERE lower({user_col}) = lower(?2)"), [&roles.join(","), username])?
        };
        if changed > 0 {
            self.rebuild_snapshot_from_db("ROLE_CHANGE")?;
        }
        Ok(changed > 0)
    }

    fn admin_record(&self, u: &UserInfo) -> Option<AdminAccountRecord> {
        let role = admin_role_of(&u.roles)?;
        Some(AdminAccountRecord {
            admin_id: u.username.clone(),
            password_hash: "********".to_string(),
            name: u.name.clone(),
            email: u.email.clone(),
            role: role.to_string(),
            enabled: true,
            require_password_change: self.password_changed_at(&u.username) == Some(0),
            last_login_at: None,
            created_at: String::new(),
            updated_at: String::new(),
            notification_prefs: self.get_admin_notification_prefs(&u.username),
        })
    }

    /// 관리자 역할이 있는 활성 사용자 하나(사용 중지된 사용자는 조회되지 않으므로 `None`).
    pub fn admin_account(&self, username: &str) -> Option<AdminAccountRecord> {
        self.admin_record(&self.active_user(username)?)
    }

    /// 관리자 역할이 있는 활성 사용자 전부(아이디 순).
    /// `direct_sql` 모드는 스냅샷이 없어 내장 DB의 역할 열에서 관리자 후보를 찾는다(외부 DB면 비어 있다).
    pub fn list_admin_accounts(&self) -> Result<Vec<AdminAccountRecord>> {
        let mut out: Vec<AdminAccountRecord> = if self.current_config().database.query_mode != "direct_sql" {
            let snap = self.current_snapshot();
            snap.by_username.values().filter_map(|r| self.admin_record(&r.user_info)).collect()
        } else if self.is_embedded_user_db() {
            let (t, user_col, _, roles_col) = self.user_cols()?;
            let Some(rc) = roles_col else { return Ok(Vec::new()) };
            let names: Vec<String> = {
                let conn = self.conn.lock().unwrap();
                let mut st = conn.prepare(&format!("SELECT {user_col} FROM {t} WHERE upper(COALESCE({rc}, '')) LIKE '%SUMUNJANG_%ADMIN%'"))?;
                let it = st.query_map([], |r| r.get::<_, String>(0))?;
                it.filter_map(|r| r.ok()).collect()
            };
            names.iter().filter_map(|n| self.admin_account(n)).collect()
        } else {
            Vec::new()
        };
        out.sort_by_key(|a| a.admin_id.to_ascii_lowercase());
        Ok(out)
    }

    /// 비밀번호 확인 + 관리자 역할 확인. 사용자 로그인과 같은 계정·같은 비밀번호다.
    pub fn authenticate_admin(&self, username: &str, password: &str) -> Result<AdminAccountRecord> {
        let user = self.authenticate_user(username.trim(), password)?;
        let rec = self.admin_record(&user).ok_or_else(|| anyhow!("관리자 권한이 없는 계정입니다."))?;
        self.log_audit("ADMIN_LOGIN_OK", &rec.admin_id, &rec.role, "Console login (unified account table)");
        Ok(rec)
    }

    /// 아직 초기 비밀번호(다음 로그인에 바꿔야 함)인 관리자가 있는지.
    pub fn is_initial_admin_password(&self) -> bool {
        self.list_admin_accounts().unwrap_or_default().iter().any(|a| a.require_password_change)
    }

    /// 첫 시작 보호. 관리자 역할 사용자가 하나도 없으면 `admin`(SUPER_ADMIN)을 만들고, 관리자 `admin`이 공개 기본값
    /// `admin` 비밀번호 그대로면 바꾼다. 비밀번호는 `supplied`가 있으면 그것, 없으면 무작위이고 다음 로그인에 바꿔야 한다.
    /// 관리자가 아닌 사용자가 이미 `admin`을 쓰고 있으면 그 계정은 건드리지 않고 겹치지 않는 아이디(`mesh-admin` 등)로 만든다.
    pub fn ensure_bootstrap_admin(&self, supplied: Option<&str>) -> Result<Option<BootstrapAdmin>> {
        if !self.is_embedded_user_db() {
            return Ok(None);
        }
        let table = self.current_config().password_reset.user_table;
        let admins = self.list_admin_accounts()?;
        let admin_is_admin = admins.iter().any(|a| a.admin_id.eq_ignore_ascii_case("admin"));
        let legacy_default = admin_is_admin && self.authenticate_user("admin", "admin").is_ok();
        if !admins.is_empty() && !legacy_default {
            return Ok(None);
        }
        self.require_roles_column()?;
        let supplied = supplied.map(str::trim).filter(|s| !s.is_empty());
        let password = supplied.map(str::to_string).unwrap_or_else(|| mesh_common::generate_random_secret()[..24].to_string());
        let hash = compute_hash_hex("argon2id", &password).ok_or_else(|| anyhow!("could not hash bootstrap password"))?;
        let stored = format!("{}{}", mesh_common::INITIAL_PASSWORD_PREFIX, hash);
        let username = if legacy_default {
            // 이미 관리자인 `admin`의 공개 기본 비밀번호만 바꾼다.
            self.set_embedded_user_password(&table, "admin", &stored)?;
            "admin".to_string()
        } else {
            let id = if self.embedded_username_taken(&table, "admin")? { self.free_username(&table, "admin")? } else { "admin".to_string() };
            self.create_embedded_user(
                &table,
                &NewEmbeddedUser {
                    username: id.clone(),
                    password_hash: stored,
                    name: "시스템 관리자".into(),
                    email: None,
                    department: None,
                    roles: vec![STORED_SUPER_ADMIN.to_string()],
                },
            )?;
            id
        };
        self.expire_password(&username);
        self.rebuild_snapshot_from_db("ADMIN_BOOTSTRAP")?;
        anyhow::ensure!(self.admin_account(&username).is_some(), "첫 관리자 '{username}'를 만들지 못했습니다(역할 열·사용자 조회 질의를 확인하세요)");
        self.log_audit("ADMIN_BOOTSTRAP", &username, "SYSTEM", "Bootstrap admin password set (must change at first login)");
        Ok(Some(BootstrapAdmin { username, password: if supplied.is_some() { None } else { Some(password) } }))
    }

    /// 설치 프로그램이 운영자에게 받은 아이디·비밀번호로 첫 관리자(SUPER_ADMIN)를 만든다(`sumunjang-server --init-admin`).
    /// 관리자가 이미 있으면 아무것도 바꾸지 않는다(재설치·업데이트에서 비밀번호를 덮지 않는다).
    /// 운영자가 직접 고른 비밀번호라 다음 로그인 때 바꾸라고 하지 않지만, 비밀번호 정책은 그대로 검사한다.
    /// 공개 기본값 `admin`/`admin` 관리자가 남아 있으면 그 비밀번호는 무작위 초기값으로 바꿔 막는다.
    pub fn install_admin(&self, username: &str, password: &str) -> Result<InstallAdmin> {
        anyhow::ensure!(self.is_embedded_user_db(), "사용자 DB가 외부 DBMS라 설치 중에 관리자를 만들 수 없습니다");
        let username = username.trim();
        anyhow::ensure!(
            !username.is_empty()
                && username.len() <= 64
                && username.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@')),
            "관리자 아이디는 영문·숫자와 . _ - @ 로 64자 이내여야 합니다"
        );
        let cfg = self.current_config();
        if let Some(msg) = crate::password_reset::password_policy_violation(password, username, cfg.password_reset.min_length) {
            anyhow::bail!("{msg}");
        }
        let table = cfg.password_reset.user_table.clone();
        let admins = self.list_admin_accounts()?;
        let admin_is_admin = admins.iter().any(|a| a.admin_id.eq_ignore_ascii_case("admin"));
        let legacy_default = admin_is_admin && self.authenticate_user("admin", "admin").is_ok();
        if !admins.is_empty() && !legacy_default {
            return Ok(InstallAdmin::AlreadyExists(admins.into_iter().map(|a| a.admin_id).collect()));
        }
        self.require_roles_column()?;
        let hash = compute_hash_hex("argon2id", password.trim()).ok_or_else(|| anyhow!("비밀번호를 해시하지 못했습니다"))?;
        if legacy_default && username.eq_ignore_ascii_case("admin") {
            self.set_embedded_user_password(&table, "admin", &hash)?;
        } else {
            if legacy_default {
                let random = mesh_common::generate_random_secret()[..24].to_string();
                let h = compute_hash_hex("argon2id", &random).ok_or_else(|| anyhow!("비밀번호를 해시하지 못했습니다"))?;
                self.set_embedded_user_password(&table, "admin", &format!("{}{}", mesh_common::INITIAL_PASSWORD_PREFIX, h))?;
                self.expire_password("admin");
            }
            anyhow::ensure!(
                !self.embedded_username_taken(&table, username)?,
                "아이디 '{username}'는 이미 일반 사용자가 쓰고 있습니다. 다른 아이디를 고르세요"
            );
            self.create_embedded_user(
                &table,
                &NewEmbeddedUser {
                    username: username.to_string(),
                    password_hash: hash.clone(),
                    name: "시스템 관리자".into(),
                    email: None,
                    department: None,
                    roles: vec![STORED_SUPER_ADMIN.to_string()],
                },
            )?;
        }
        self.record_password_change(username, &hash, chrono::Utc::now().timestamp(), cfg.password_policy.history_count as usize);
        self.rebuild_snapshot_from_db("ADMIN_INSTALL")?;
        anyhow::ensure!(self.admin_account(username).is_some(), "관리자 '{username}'를 만들지 못했습니다(역할 열·사용자 조회 질의를 확인하세요)");
        self.log_audit("ADMIN_INSTALL", username, "SYSTEM", "Initial admin created by the installer");
        Ok(InstallAdmin::Created(username.to_string()))
    }

    pub fn get_admin_notification_prefs(&self, admin_id: &str) -> AdminNotificationPrefs {
        let Ok(conn) = self.conn.lock() else {
            return AdminNotificationPrefs::default();
        };
        conn.query_row(
            "SELECT PREFS_JSON FROM SSO_ADMIN_PREFS WHERE lower(ADMIN_ID) = lower(?1)",
            [admin_id.trim()],
            |r| r.get::<_, String>(0),
        )
        .ok()
        .and_then(|j| serde_json::from_str(&j).ok())
        .unwrap_or_default()
    }

    pub fn update_admin_notification_prefs(&self, admin_id: &str, prefs: AdminNotificationPrefs) -> Result<AdminNotificationPrefs> {
        let clean = admin_id.trim();
        anyhow::ensure!(!clean.is_empty(), "admin_id is empty");
        let prefs_json = serde_json::to_string(&prefs)?;
        let now_str = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO SSO_ADMIN_PREFS (ADMIN_ID, PREFS_JSON, UPDATED_AT) VALUES (lower(?1), ?2, ?3)",
            [clean, &prefs_json, &now_str],
        )?;
        Ok(prefs)
    }
}
