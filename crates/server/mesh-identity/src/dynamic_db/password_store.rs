//! Password change dates and reuse history for embedded-DB users (`SSO_USER_PASSWORD`). Kept beside, not in,
//! the user table so the HR schema never changes. History stores argon2id hashes only, newest first.

use super::*;

const CREATE: &str = "CREATE TABLE IF NOT EXISTS SSO_USER_PASSWORD (\
    USERNAME TEXT PRIMARY KEY, CHANGED_AT INTEGER NOT NULL, HISTORY TEXT NOT NULL DEFAULT '[]')";

static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn key(username: &str) -> String {
    username.trim().to_ascii_lowercase()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordMeta {
    pub changed_at: i64,
    pub history: Vec<String>,
}

/// How long the in-memory `changed_at` map may be stale (default 30 s). Writes on this instance invalidate it at once; another
/// instance sharing the DB file is seen within this window (an admin "expire now" takes at most this long).
fn pw_cache_ttl() -> std::time::Duration {
    static TTL: std::sync::OnceLock<std::time::Duration> = std::sync::OnceLock::new();
    // SUMUNJANG_PW_CACHE_TTL_SECS is for tests that edit the DB file behind the server's back.
    *TTL.get_or_init(|| {
        std::time::Duration::from_secs(std::env::var("SUMUNJANG_PW_CACHE_TTL_SECS").ok().and_then(|v| v.parse().ok()).unwrap_or(30))
    })
}

impl DynamicDatabaseEngine {
    /// `changed_at` of a user (`Some(0)` = forced to change), `None` when there is no record. Served from memory;
    /// the table is read in one query when the cache is empty or older than `PW_CACHE_TTL`.
    pub fn password_changed_at(&self, username: &str) -> Option<i64> {
        if let Some(sh) = self.shared() {
            return sh.get_json::<PasswordMeta>(&sh.key("pw", &key(username))).ok().flatten().map(|m| m.changed_at);
        }
        if let Ok(g) = self.pw_changed_cache.read() {
            if let Some((at, map)) = g.as_ref() {
                if at.elapsed() < pw_cache_ttl() {
                    return map.get(&key(username)).copied();
                }
            }
        }
        let map: std::collections::HashMap<String, i64> = self
            .conn
            .lock()
            .ok()
            .map(|conn| {
                conn.prepare("SELECT USERNAME, CHANGED_AT FROM SSO_USER_PASSWORD")
                    .and_then(|mut stmt| stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))).map(|rows| rows.flatten().collect()))
                    .unwrap_or_default()
            })
            .unwrap_or_default();
        let found = map.get(&key(username)).copied();
        if let Ok(mut g) = self.pw_changed_cache.write() {
            *g = Some((std::time::Instant::now(), map));
        }
        found
    }

    fn invalidate_pw_cache(&self) {
        if let Ok(mut g) = self.pw_changed_cache.write() {
            *g = None;
        }
    }

    pub fn get_password_meta(&self, username: &str) -> Option<PasswordMeta> {
        if let Some(sh) = self.shared() {
            return sh.get_json::<PasswordMeta>(&sh.key("pw", &key(username))).ok().flatten();
        }
        let conn = self.conn.lock().ok()?;
        conn.query_row("SELECT CHANGED_AT, HISTORY FROM SSO_USER_PASSWORD WHERE USERNAME = ?1", [key(username)], |r| {
            let h: String = r.get(1)?;
            Ok(PasswordMeta { changed_at: r.get(0)?, history: serde_json::from_str(&h).unwrap_or_default() })
        })
        .ok()
    }

    /// Like `get_password_meta`, but a failed read is an `Err` so writers never rebuild a record from nothing.
    fn load_password_meta(&self, username: &str) -> std::result::Result<Option<PasswordMeta>, ()> {
        match self.shared() {
            Some(sh) => sh.get_json::<PasswordMeta>(&sh.key("pw", &key(username))).map_err(|e| tracing::warn!("shared user state unreadable (password): {}", e)),
            None => Ok(self.get_password_meta(username)),
        }
    }

    fn put_password_meta(&self, username: &str, meta: &PasswordMeta) {
        if let Some(sh) = self.shared() {
            if let Err(e) = sh.set_json(&sh.key("pw", &key(username)), meta) {
                tracing::warn!("shared user state: password record not stored: {}", e);
            }
            return;
        }
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute(CREATE, []);
            let _ = conn.execute(
                "INSERT OR REPLACE INTO SSO_USER_PASSWORD (USERNAME, CHANGED_AT, HISTORY) VALUES (?1, ?2, ?3)",
                rusqlite::params![key(username), meta.changed_at, serde_json::to_string(&meta.history).unwrap_or_else(|_| "[]".into())],
            );
        }
        self.invalidate_pw_cache();
    }

    /// Starts the age clock for a user we have no record of (first login after the policy was enabled).
    /// Returns the effective `changed_at`.
    pub fn ensure_password_meta(&self, username: &str, now: i64) -> i64 {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        match self.load_password_meta(username) {
            Ok(Some(m)) => return m.changed_at,
            Ok(None) => {}
            Err(()) => return now,
        }
        self.put_password_meta(username, &PasswordMeta { changed_at: now, history: Vec::new() });
        now
    }

    /// Records a password change: new `changed_at`, and the *new* hash joins the history (capped).
    pub fn record_password_change(&self, username: &str, new_hash: &str, now: i64, keep: usize) {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(existing) = self.load_password_meta(username) else { return };
        let mut meta = existing.unwrap_or(PasswordMeta { changed_at: now, history: Vec::new() });
        meta.changed_at = now;
        if keep > 0 {
            meta.history.insert(0, new_hash.to_string());
            meta.history.truncate(keep);
        } else {
            meta.history.clear();
        }
        self.put_password_meta(username, &meta);
    }

    /// Forces a change at the next login (admin action / suspected breach).
    pub fn expire_password(&self, username: &str) {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(existing) = self.load_password_meta(username) else { return };
        let mut meta = existing.unwrap_or(PasswordMeta { changed_at: 0, history: Vec::new() });
        meta.changed_at = 0;
        self.put_password_meta(username, &meta);
    }
}
