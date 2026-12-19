//! 서버를 다시 띄워도 남아야 하는 인증 상태를 SQLite(`mesh-store`)에 둔다.
//!
//! - refresh token: 앱 로그인이 배포·재시작 뒤에도 이어지게 한다. 원문은 저장하지 않고 SHA-256 해시만
//!   키로 둔다. 토큰은 무작위 256비트 가까이(UUIDv4 두 개)라 솔트 없는 해시로 충분하고, DB 파일이 새어도
//!   해시로는 토큰을 쓸 수 없다.
//! - 디렉터리 사용자(LDAP·원격 API) 프로필: 사용자 DB에 없는 사용자는 refresh 때 이 기록으로 찾으므로
//!   refresh token과 함께 살아남아야 한다. LDAP 사용자는 refresh마다 디렉터리에서 다시 확인한다.
//!
//! Redis 백엔드를 쓰면 이 저장소는 쓰지 않는다(Redis가 영속·공유를 맡는다).
//! 웹 세션·인증 코드·티켓은 수 분 안에 끝나므로 계속 메모리에 둔다(`docs/design.md` 3.1 "인증 상태를 어디에 두나").

use super::*;
use mesh_store::{Migration, Store};
use rusqlite::{params, OptionalExtension};
use std::sync::Mutex;

const MIGRATIONS: &[Migration] = &[Migration {
    module: "identity_auth",
    version: 1,
    sql: "CREATE TABLE identity_refresh_tokens (
    token_hash TEXT    PRIMARY KEY,
    user_sub   TEXT    NOT NULL,
    client_id  TEXT    NOT NULL,
    session_id TEXT,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX identity_refresh_tokens_user ON identity_refresh_tokens (user_sub);
CREATE INDEX identity_refresh_tokens_expires ON identity_refresh_tokens (expires_at);
CREATE TABLE identity_external_users (
    sub        TEXT    PRIMARY KEY,
    profile    TEXT    NOT NULL,
    expires_at INTEGER NOT NULL
);",
}];

/// 저장 키: 토큰 원문의 SHA-256(16진수).
fn token_hash(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    digest.iter().map(|b| format!("{:02x}", b)).collect()
}

fn row_to_record(r: &rusqlite::Row<'_>, base: usize) -> rusqlite::Result<RefreshTokenRecord> {
    Ok(RefreshTokenRecord {
        user_sub: r.get(base)?,
        client_id: r.get(base + 1)?,
        session_id: r.get(base + 2)?,
        created_at_epoch: r.get::<_, i64>(base + 3)?.max(0) as u64,
    })
}

fn epoch_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

pub(crate) struct DurableAuthStore {
    db: Mutex<Store>,
}

impl DurableAuthStore {
    pub(crate) fn open(mut store: Store) -> anyhow::Result<Self> {
        store.migrate(MIGRATIONS)?;
        Ok(Self { db: Mutex::new(store) })
    }

    pub(crate) fn open_path(path: &std::path::Path) -> anyhow::Result<Self> {
        Self::open(Store::open(path)?)
    }

    fn with<T>(&self, f: impl FnOnce(&rusqlite::Connection) -> rusqlite::Result<T>) -> anyhow::Result<T> {
        let guard = self.db.lock().map_err(|_| anyhow::anyhow!("durable auth store lock poisoned"))?;
        Ok(f(guard.conn())?)
    }

    // ---- refresh tokens ------------------------------------------------------------------------

    pub(crate) fn put_refresh(&self, token: &str, rec: &RefreshTokenRecord, ttl_secs: u64) -> anyhow::Result<()> {
        let now = now_epoch();
        let expires = epoch_i64(now.saturating_add(ttl_secs.max(1)));
        self.with(|c| {
            c.execute("DELETE FROM identity_refresh_tokens WHERE expires_at <= ?1", [epoch_i64(now)])?;
            c.execute(
                "INSERT OR REPLACE INTO identity_refresh_tokens
                     (token_hash, user_sub, client_id, session_id, created_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    token_hash(token),
                    rec.user_sub,
                    rec.client_id,
                    rec.session_id,
                    epoch_i64(rec.created_at_epoch),
                    expires
                ],
            )?;
            Ok(())
        })
    }

    /// 지우면서 읽는다. `DELETE … RETURNING` 한 문장이라 같은 토큰을 두 번 쓸 수 없다(회전).
    pub(crate) fn take_refresh(&self, token: &str) -> anyhow::Result<Option<RefreshTokenRecord>> {
        let now = epoch_i64(now_epoch());
        self.with(|c| {
            let row = c
                .query_row(
                    "DELETE FROM identity_refresh_tokens WHERE token_hash = ?1
                     RETURNING user_sub, client_id, session_id, created_at, expires_at",
                    [token_hash(token)],
                    |r| Ok((row_to_record(r, 0)?, r.get::<_, i64>(4)?)),
                )
                .optional()?;
            Ok(row.and_then(|(rec, exp)| (exp > now).then_some(rec)))
        })
    }

    pub(crate) fn peek_refresh(&self, token: &str) -> anyhow::Result<Option<RefreshTokenRecord>> {
        let now = epoch_i64(now_epoch());
        self.with(|c| {
            c.query_row(
                "SELECT user_sub, client_id, session_id, created_at FROM identity_refresh_tokens
                 WHERE token_hash = ?1 AND expires_at > ?2",
                params![token_hash(token), now],
                |r| row_to_record(r, 0),
            )
            .optional()
        })
    }

    /// 살아 있는 토큰 전부. 키는 원문이 아니라 해시다(관리 화면은 키를 보여 주지 않는다).
    pub(crate) fn list_refresh(&self) -> anyhow::Result<Vec<(String, RefreshTokenRecord)>> {
        let now = epoch_i64(now_epoch());
        self.with(|c| {
            let mut stmt = c.prepare(
                "SELECT token_hash, user_sub, client_id, session_id, created_at FROM identity_refresh_tokens
                 WHERE expires_at > ?1 ORDER BY created_at",
            )?;
            let rows = stmt.query_map([now], |r| Ok((r.get::<_, String>(0)?, row_to_record(r, 1)?)))?;
            rows.collect()
        })
    }

    pub(crate) fn remove_refresh(&self, token: &str) -> anyhow::Result<bool> {
        self.with(|c| Ok(c.execute("DELETE FROM identity_refresh_tokens WHERE token_hash = ?1", [token_hash(token)])? > 0))
    }

    /// 전부, 또는 `user_sub`(그리고 주어지면 `client_id`)의 토큰을 지운다. 비교는 ASCII 대소문자를 가리지 않는다.
    pub(crate) fn revoke_refresh(&self, all: bool, user_sub: Option<&str>, client_id: Option<&str>) -> anyhow::Result<usize> {
        self.with(|c| {
            if all {
                return c.execute("DELETE FROM identity_refresh_tokens", []);
            }
            let Some(user) = user_sub else { return Ok(0) };
            match client_id {
                Some(cid) => c.execute(
                    "DELETE FROM identity_refresh_tokens
                     WHERE user_sub = ?1 COLLATE NOCASE AND client_id = ?2 COLLATE NOCASE",
                    params![user, cid],
                ),
                None => c.execute("DELETE FROM identity_refresh_tokens WHERE user_sub = ?1 COLLATE NOCASE", [user]),
            }
        })
    }

    // ---- directory users -----------------------------------------------------------------------

    pub(crate) fn put_external_user(&self, user: &UserInfo, ttl_secs: u64) -> anyhow::Result<()> {
        let now = now_epoch();
        let profile = serde_json::to_string(user)?;
        self.with(|c| {
            c.execute("DELETE FROM identity_external_users WHERE expires_at <= ?1", [epoch_i64(now)])?;
            c.execute(
                "INSERT OR REPLACE INTO identity_external_users (sub, profile, expires_at) VALUES (?1, ?2, ?3)",
                params![user.sub, profile, epoch_i64(now.saturating_add(ttl_secs))],
            )?;
            Ok(())
        })
    }

    pub(crate) fn get_external_user(&self, sub: &str) -> anyhow::Result<Option<UserInfo>> {
        let now = epoch_i64(now_epoch());
        let raw: Option<String> = self.with(|c| {
            c.query_row(
                "SELECT profile FROM identity_external_users WHERE sub = ?1 AND expires_at > ?2",
                params![sub, now],
                |r| r.get(0),
            )
            .optional()
        })?;
        Ok(match raw {
            Some(s) => Some(serde_json::from_str(&s)?),
            None => None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(u: &str, c: &str) -> RefreshTokenRecord {
        RefreshTokenRecord { user_sub: u.into(), client_id: c.into(), created_at_epoch: now_epoch(), session_id: Some("s1".into()) }
    }

    fn temp_db(name: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("mesh-identity-durable-{}-{}.db", name, std::process::id()));
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{}", p.display(), suffix));
        }
        p
    }

    #[test]
    fn stores_hash_not_token() {
        let st = DurableAuthStore::open(Store::open(":memory:").unwrap()).unwrap();
        st.put_refresh("krt_secret", &rec("alice", "app"), 100).unwrap();
        let listed = st.list_refresh().unwrap();
        assert_eq!(listed.len(), 1);
        assert_ne!(listed[0].0, "krt_secret");
        assert_eq!(listed[0].0, token_hash("krt_secret"));
        assert_eq!(listed[0].1.session_id.as_deref(), Some("s1"));
    }

    #[test]
    fn take_is_one_time_and_expired_tokens_are_dead() {
        let st = DurableAuthStore::open(Store::open(":memory:").unwrap()).unwrap();
        st.put_refresh("t", &rec("alice", "app"), 100).unwrap();
        assert!(st.peek_refresh("t").unwrap().is_some());
        assert!(st.take_refresh("t").unwrap().is_some());
        assert!(st.take_refresh("t").unwrap().is_none());
        assert!(st.peek_refresh("t").unwrap().is_none());

        // 만료 시각이 지난 행은 읽히지도, 쓰이지도 않는다.
        st.put_refresh("old", &rec("alice", "app"), 100).unwrap();
        st.with(|c| c.execute("UPDATE identity_refresh_tokens SET expires_at = 1", [])).unwrap();
        assert!(st.peek_refresh("old").unwrap().is_none());
        assert!(st.list_refresh().unwrap().is_empty());
        assert!(st.take_refresh("old").unwrap().is_none());
    }

    #[test]
    fn revoke_filters() {
        let st = DurableAuthStore::open(Store::open(":memory:").unwrap()).unwrap();
        for (t, u, c) in [("t1", "alice", "a"), ("t2", "alice", "b"), ("t3", "bob", "a")] {
            st.put_refresh(t, &rec(u, c), 100).unwrap();
        }
        assert_eq!(st.revoke_refresh(false, Some("ALICE"), Some("A")).unwrap(), 1);
        assert_eq!(st.revoke_refresh(false, None, None).unwrap(), 0);
        assert_eq!(st.revoke_refresh(false, Some("alice"), None).unwrap(), 1);
        assert_eq!(st.revoke_refresh(true, None, None).unwrap(), 1);
        assert!(st.list_refresh().unwrap().is_empty());
    }

    #[test]
    fn survives_reopen() {
        let path = temp_db("reopen");
        {
            let st = DurableAuthStore::open_path(&path).unwrap();
            st.put_refresh("krt_keep", &rec("alice", "app"), 100).unwrap();
            let user = UserInfo {
                sub: "ldap-1".into(),
                username: "kim".into(),
                name: "Kim".into(),
                email: String::new(),
                department: String::new(),
                roles: vec![],
                attributes: Default::default(),
            };
            st.put_external_user(&user, 100).unwrap();
        }
        let st = DurableAuthStore::open_path(&path).unwrap();
        assert_eq!(st.take_refresh("krt_keep").unwrap().unwrap().user_sub, "alice");
        assert_eq!(st.get_external_user("ldap-1").unwrap().unwrap().username, "kim");
        drop(st);
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{}", path.display(), suffix));
        }
    }
}
