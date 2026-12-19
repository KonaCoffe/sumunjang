//! SCIM user storage on the embedded user table. Table/column names come from config and are reduced to
//! `[A-Za-z0-9_]`; every value is bound as a parameter.

use super::*;

#[derive(Debug, Clone, Default)]
pub struct ScimGroup {
    pub id: String,
    pub external_id: Option<String>,
    pub display_name: String,
    pub members: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ScimUser {
    pub id: String,
    pub external_id: Option<String>,
    pub username: String,
    pub display_name: String,
    pub email: String,
    pub department: String,
    pub roles: Vec<String>,
    pub active: bool,
}

struct Cols {
    table: String,
    id: String,
    user: String,
    name: String,
    email: Option<String>,
    dept: Option<String>,
    roles: Option<String>,
    pw: String,
    active: String,
}

fn ident(s: &str) -> String {
    sanitize_ident(s)
}

#[derive(Debug)]
pub enum ScimStoreError {
    /// `userName` (or id) already exists
    Conflict,
    Other(anyhow::Error),
}

impl From<rusqlite::Error> for ScimStoreError {
    fn from(e: rusqlite::Error) -> Self {
        if let rusqlite::Error::SqliteFailure(f, _) = &e {
            if f.code == rusqlite::ErrorCode::ConstraintViolation {
                return ScimStoreError::Conflict;
            }
        }
        ScimStoreError::Other(e.into())
    }
}

impl DynamicDatabaseEngine {
    fn scim_cols(&self) -> Result<Cols> {
        let cfg = self.current_config();
        if self.user_pool.read().map(|g| g.is_some()).unwrap_or(false) {
            anyhow::bail!("SCIM은 임베디드 사용자 DB에서만 지원됩니다.");
        }
        let m = &cfg.database.column_mapping;
        let opt = |o: &Option<String>| o.as_deref().map(ident).filter(|s| !s.is_empty());
        let c = Cols {
            table: ident(&cfg.scim.user_table),
            id: ident(&m.sub_column),
            user: ident(&m.username_column),
            name: ident(&m.name_column),
            email: opt(&m.email_column),
            dept: opt(&m.department_column),
            roles: opt(&m.roles_column),
            pw: ident(&m.password_column),
            active: ident(&cfg.scim.active_column),
        };
        anyhow::ensure!(
            ![&c.table, &c.id, &c.user, &c.name, &c.pw, &c.active].iter().any(|s| s.is_empty()),
            "SCIM 테이블/컬럼 설정이 올바르지 않습니다."
        );
        Ok(c)
    }

    /// `externalId` lives in a side table so the user table's schema (and its positional seed INSERTs) never changes.
    fn scim_prepare(&self, conn: &Connection, _c: &Cols) {
        let _ = conn.execute(
            "CREATE TABLE IF NOT EXISTS SCIM_EXTERNAL_ID_MAP (USER_ID TEXT PRIMARY KEY, EXTERNAL_ID TEXT)",
            [],
        );
    }

    fn scim_set_external_id(conn: &Connection, id: &str, external: Option<&str>) -> Result<(), rusqlite::Error> {
        conn.execute("DELETE FROM SCIM_EXTERNAL_ID_MAP WHERE USER_ID = ?1", [id])?;
        if let Some(e) = external.filter(|e| !e.is_empty()) {
            conn.execute("INSERT INTO SCIM_EXTERNAL_ID_MAP (USER_ID, EXTERNAL_ID) VALUES (?1, ?2)", [id, e])?;
        }
        Ok(())
    }

    fn scim_select(c: &Cols) -> String {
        let opt = |o: &Option<String>| o.as_ref().map(|s| format!("t.{}", s)).unwrap_or_else(|| "NULL".to_string());
        format!(
            "SELECT t.{id}, m.EXTERNAL_ID, t.{user}, t.{name}, {email}, {dept}, {roles}, t.{active} \
             FROM {t} t LEFT JOIN SCIM_EXTERNAL_ID_MAP m ON m.USER_ID = t.{id}",
            id = c.id,
            user = c.user,
            name = c.name,
            email = opt(&c.email),
            dept = opt(&c.dept),
            roles = opt(&c.roles),
            active = c.active,
            t = c.table
        )
    }

    fn scim_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ScimUser> {
        let s = |i: usize| r.get::<_, Option<String>>(i).map(|v| v.unwrap_or_default());
        let roles = s(6)?;
        Ok(ScimUser {
            id: s(0)?,
            external_id: r.get::<_, Option<String>>(1)?.filter(|v| !v.is_empty()),
            username: s(2)?,
            display_name: s(3)?,
            email: s(4)?,
            department: s(5)?,
            roles: roles.split(',').map(str::trim).filter(|x| !x.is_empty()).map(str::to_string).collect(),
            active: !s(7)?.trim().eq_ignore_ascii_case("N"),
        })
    }

    /// `filter`: column kind (`id|userName|externalId|email`) and the (case-insensitive) value to match.
    pub fn scim_list(
        &self,
        filter: Option<(&str, &str)>,
        start_index: usize,
        count: usize,
    ) -> Result<(usize, Vec<ScimUser>)> {
        let c = self.scim_cols()?;
        let conn = self.conn.lock().unwrap();
        self.scim_prepare(&conn, &c);
        let (where_sql, param): (String, Option<String>) = match filter {
            Some((kind, v)) => {
                let col = match kind {
                    "id" => format!("t.{}", c.id),
                    "userName" => format!("t.{}", c.user),
                    "externalId" => "m.EXTERNAL_ID".to_string(),
                    "email" => format!("t.{}", c.email.clone().ok_or_else(|| anyhow!("이메일 컬럼이 설정되지 않았습니다."))?),
                    other => anyhow::bail!("unsupported filter attribute {}", other),
                };
                (format!(" WHERE lower({}) = lower(?1)", col), Some(v.to_string()))
            }
            None => (String::new(), None),
        };
        let params: Vec<&dyn rusqlite::ToSql> = param.iter().map(|p| p as &dyn rusqlite::ToSql).collect();
        let total: i64 = conn.query_row(
            &format!(
                "SELECT COUNT(*) FROM {} t LEFT JOIN SCIM_EXTERNAL_ID_MAP m ON m.USER_ID = t.{}{}",
                c.table, c.id, where_sql
            ),
            params.as_slice(),
            |r| r.get(0),
        )?;
        let offset = start_index.saturating_sub(1);
        let sql = format!(
            "{}{} ORDER BY t.{} LIMIT {} OFFSET {}",
            Self::scim_select(&c),
            where_sql,
            c.id,
            count.min(200),
            offset
        );
        let mut st = conn.prepare(&sql)?;
        let rows = st.query_map(params.as_slice(), Self::scim_row)?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok((total as usize, rows))
    }

    pub fn scim_get(&self, id: &str) -> Result<Option<ScimUser>> {
        Ok(self.scim_list(Some(("id", id)), 1, 1)?.1.into_iter().next())
    }

    /// `true` if another row (not `except_id`) already uses this login name or e-mail, ignoring case.
    /// The login snapshot is keyed by lower-cased user name, so a case-variant would shadow the real user.
    fn scim_identity_taken(conn: &Connection, c: &Cols, u: &ScimUser, except_id: &str) -> Result<bool, rusqlite::Error> {
        let by_name: i64 = conn.query_row(
            &format!("SELECT COUNT(*) FROM {} WHERE lower({}) = lower(?1) AND {} <> ?2", c.table, c.user, c.id),
            [u.username.as_str(), except_id],
            |r| r.get(0),
        )?;
        if by_name > 0 {
            return Ok(true);
        }
        match (&c.email, u.email.trim().is_empty()) {
            (Some(col), false) => {
                let by_mail: i64 = conn.query_row(
                    &format!("SELECT COUNT(*) FROM {} WHERE lower({}) = lower(?1) AND {} <> ?2", c.table, col, c.id),
                    [u.email.trim(), except_id],
                    |r| r.get(0),
                )?;
                Ok(by_mail > 0)
            }
            _ => Ok(false),
        }
    }

    pub fn scim_insert(&self, u: &ScimUser, password_hash: &str) -> std::result::Result<(), ScimStoreError> {
        let c = self.scim_cols().map_err(ScimStoreError::Other)?;
        let conn = self.conn.lock().unwrap();
        self.scim_prepare(&conn, &c);
        if Self::scim_identity_taken(&conn, &c, u, &u.id)? {
            return Err(ScimStoreError::Conflict);
        }
        let mut cols = vec![c.id.clone(), c.user.clone(), c.name.clone(), c.pw.clone(), c.active.clone()];
        let mut vals: Vec<String> = vec![
            u.id.clone(),
            u.username.clone(),
            u.display_name.clone(),
            password_hash.to_string(),
            if u.active { "Y" } else { "N" }.to_string(),
        ];
        for (col, val) in [(&c.email, &u.email), (&c.dept, &u.department)] {
            if let Some(col) = col {
                cols.push(col.clone());
                vals.push(val.clone());
            }
        }
        if let Some(col) = &c.roles {
            cols.push(col.clone());
            vals.push(u.roles.join(","));
        }
        let placeholders: Vec<String> = (1..=cols.len()).map(|i| format!("?{}", i)).collect();
        conn.execute(
            &format!("INSERT INTO {} ({}) VALUES ({})", c.table, cols.join(", "), placeholders.join(", ")),
            rusqlite::params_from_iter(vals.iter()),
        )?;
        Self::scim_set_external_id(&conn, &u.id, u.external_id.as_deref())?;
        Ok(())
    }

    /// Replaces the mutable attributes of user `id`; the password only changes when `password_hash` is given.
    pub fn scim_update(&self, id: &str, u: &ScimUser, password_hash: Option<&str>) -> std::result::Result<bool, ScimStoreError> {
        let c = self.scim_cols().map_err(ScimStoreError::Other)?;
        let conn = self.conn.lock().unwrap();
        self.scim_prepare(&conn, &c);
        if Self::scim_identity_taken(&conn, &c, u, id)? {
            return Err(ScimStoreError::Conflict);
        }
        let mut sets = vec![
            (c.user.clone(), u.username.clone()),
            (c.name.clone(), u.display_name.clone()),
            (c.active.clone(), if u.active { "Y" } else { "N" }.to_string()),
        ];
        if let Some(col) = &c.email {
            sets.push((col.clone(), u.email.clone()));
        }
        if let Some(col) = &c.dept {
            sets.push((col.clone(), u.department.clone()));
        }
        if let Some(col) = &c.roles {
            sets.push((col.clone(), u.roles.join(",")));
        }
        if let Some(h) = password_hash {
            sets.push((c.pw.clone(), h.to_string()));
        }
        let assign: Vec<String> = sets.iter().enumerate().map(|(i, (col, _))| format!("{} = ?{}", col, i + 1)).collect();
        let mut vals: Vec<String> = sets.into_iter().map(|(_, v)| v).collect();
        vals.push(id.to_string());
        let n = conn.execute(
            &format!("UPDATE {} SET {} WHERE {} = ?{}", c.table, assign.join(", "), c.id, vals.len()),
            rusqlite::params_from_iter(vals.iter()),
        )?;
        if n > 0 {
            Self::scim_set_external_id(&conn, id, u.external_id.as_deref())?;
        }
        Ok(n > 0)
    }

    pub fn scim_delete(&self, id: &str) -> Result<bool> {
        let c = self.scim_cols()?;
        let conn = self.conn.lock().unwrap();
        self.scim_prepare(&conn, &c);
        let _ = conn.execute("DELETE FROM SCIM_EXTERNAL_ID_MAP WHERE USER_ID = ?1", [id]);
        let _ = conn.execute("DELETE FROM SCIM_GROUP_MEMBERS WHERE USER_ID = ?1", [id]);
        Ok(conn.execute(&format!("DELETE FROM {} WHERE {} = ?1", c.table, c.id), [id])? > 0)
    }

    /// Makes SCIM changes visible to logins (rebuilds the user snapshot).
    pub fn scim_commit(&self) -> Result<()> {
        self.rebuild_snapshot_from_db("SCIM")?;
        Ok(())
    }

    // ---- Groups: a group maps to the role of the same name; membership lives in side tables ----

    fn scim_group_prepare(conn: &Connection) {
        let _ = conn.execute(
            "CREATE TABLE IF NOT EXISTS SCIM_GROUPS (ID TEXT PRIMARY KEY, DISPLAY_NAME TEXT NOT NULL COLLATE NOCASE UNIQUE, EXTERNAL_ID TEXT)",
            [],
        );
        let _ = conn.execute(
            "CREATE TABLE IF NOT EXISTS SCIM_GROUP_MEMBERS (GROUP_ID TEXT NOT NULL, USER_ID TEXT NOT NULL, PRIMARY KEY (GROUP_ID, USER_ID))",
            [],
        );
    }

    fn scim_group_members(conn: &Connection, id: &str) -> rusqlite::Result<Vec<String>> {
        let mut st = conn.prepare("SELECT USER_ID FROM SCIM_GROUP_MEMBERS WHERE GROUP_ID = ?1 ORDER BY USER_ID")?;
        let rows = st.query_map([id], |r| r.get::<_, String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Groups, optionally filtered by (case-insensitive) display name.
    pub fn scim_group_list(&self, display_name: Option<&str>) -> Result<Vec<ScimGroup>> {
        let conn = self.conn.lock().unwrap();
        Self::scim_group_prepare(&conn);
        let mut st = conn.prepare(
            "SELECT ID, DISPLAY_NAME, EXTERNAL_ID FROM SCIM_GROUPS WHERE (?1 IS NULL OR lower(DISPLAY_NAME) = lower(?1)) ORDER BY DISPLAY_NAME",
        )?;
        let mut groups = st
            .query_map([display_name], |r| {
                Ok(ScimGroup {
                    id: r.get(0)?,
                    display_name: r.get(1)?,
                    external_id: r.get::<_, Option<String>>(2)?.filter(|v| !v.is_empty()),
                    members: vec![],
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for g in &mut groups {
            g.members = Self::scim_group_members(&conn, &g.id)?;
        }
        Ok(groups)
    }

    pub fn scim_group_get(&self, id: &str) -> Result<Option<ScimGroup>> {
        Ok(self.scim_group_list(None)?.into_iter().find(|g| g.id == id))
    }

    /// Inserts (`exists == false`) or replaces the group row and its full member list.
    pub fn scim_group_save(&self, g: &ScimGroup, create: bool) -> std::result::Result<bool, ScimStoreError> {
        let conn = self.conn.lock().unwrap();
        Self::scim_group_prepare(&conn);
        if create {
            conn.execute(
                "INSERT INTO SCIM_GROUPS (ID, DISPLAY_NAME, EXTERNAL_ID) VALUES (?1, ?2, ?3)",
                rusqlite::params![g.id, g.display_name, g.external_id.clone().unwrap_or_default()],
            )?;
        } else {
            let n = conn.execute(
                "UPDATE SCIM_GROUPS SET DISPLAY_NAME = ?2, EXTERNAL_ID = ?3 WHERE ID = ?1",
                rusqlite::params![g.id, g.display_name, g.external_id.clone().unwrap_or_default()],
            )?;
            if n == 0 {
                return Ok(false);
            }
        }
        conn.execute("DELETE FROM SCIM_GROUP_MEMBERS WHERE GROUP_ID = ?1", [&g.id])?;
        for m in &g.members {
            conn.execute("INSERT OR IGNORE INTO SCIM_GROUP_MEMBERS (GROUP_ID, USER_ID) VALUES (?1, ?2)", [&g.id, m])?;
        }
        Ok(true)
    }

    pub fn scim_group_delete(&self, id: &str) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        Self::scim_group_prepare(&conn);
        conn.execute("DELETE FROM SCIM_GROUP_MEMBERS WHERE GROUP_ID = ?1", [id])?;
        Ok(conn.execute("DELETE FROM SCIM_GROUPS WHERE ID = ?1", [id])? > 0)
    }
}
