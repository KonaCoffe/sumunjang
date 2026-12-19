//! Per-user login history for risk scoring (`SSO_LOGIN_HISTORY`, embedded SQLite): the devices and locations
//! a user has successfully logged in from recently.

use super::*;

const CREATE: &str = "CREATE TABLE IF NOT EXISTS SSO_LOGIN_HISTORY (\
    ID INTEGER PRIMARY KEY AUTOINCREMENT, USERNAME TEXT NOT NULL, DEVICE TEXT NOT NULL, IP TEXT NOT NULL, \
    LOCATION TEXT, LAT REAL, LON REAL, TS INTEGER NOT NULL)";
const MAX_ROWS_PER_USER: i64 = 100;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginRecord {
    pub device: String,
    pub ip: String,
    pub location: Option<String>,
    pub lat: Option<f64>,
    pub lon: Option<f64>,
    pub ts: i64,
}

/// Sorted-set member for Redis: the record plus a nonce so two identical logins are two entries.
pub(super) fn encode_member(rec: &LoginRecord) -> String {
    serde_json::json!({ "r": rec, "n": Uuid::new_v4().simple().to_string() }).to_string()
}

fn decode_member(s: &str) -> Option<LoginRecord> {
    serde_json::from_str::<serde_json::Value>(s).ok().and_then(|v| serde_json::from_value(v.get("r")?.clone()).ok())
}

fn key(username: &str) -> String {
    username.trim().to_ascii_lowercase()
}

impl DynamicDatabaseEngine {
    /// Successful logins since `since_ts`, newest first.
    pub fn login_history(&self, username: &str, since_ts: i64) -> Vec<LoginRecord> {
        if let Some(sh) = self.shared() {
            return sh.risk_since(&key(username), since_ts, MAX_ROWS_PER_USER).unwrap_or_default().iter().filter_map(|m| decode_member(m)).collect();
        }
        let Ok(conn) = self.conn.lock() else { return Vec::new() };
        let Ok(mut stmt) = conn.prepare(
            "SELECT DEVICE, IP, LOCATION, LAT, LON, TS FROM SSO_LOGIN_HISTORY WHERE USERNAME = ?1 AND TS >= ?2 ORDER BY TS DESC, ID DESC LIMIT ?3",
        ) else {
            return Vec::new();
        };
        stmt.query_map(rusqlite::params![key(username), since_ts, MAX_ROWS_PER_USER], |r| {
            Ok(LoginRecord { device: r.get(0)?, ip: r.get(1)?, location: r.get(2)?, lat: r.get(3)?, lon: r.get(4)?, ts: r.get(5)? })
        })
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default()
    }

    /// Adds a login and prunes: rows older than `keep_since_ts` and anything beyond the newest 100 per user.
    pub fn record_login(&self, username: &str, rec: &LoginRecord, keep_since_ts: i64) {
        if let Some(sh) = self.shared() {
            if let Err(e) = sh.risk_add(&key(username), &encode_member(rec), rec.ts, keep_since_ts, MAX_ROWS_PER_USER) {
                tracing::warn!("shared user state: login history not stored: {}", e);
            }
            return;
        }
        let Ok(conn) = self.conn.lock() else { return };
        let _ = conn.execute(CREATE, []);
        let u = key(username);
        let _ = conn.execute(
            "INSERT INTO SSO_LOGIN_HISTORY (USERNAME, DEVICE, IP, LOCATION, LAT, LON, TS) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            rusqlite::params![u, rec.device, rec.ip, rec.location, rec.lat, rec.lon, rec.ts],
        );
        let _ = conn.execute("DELETE FROM SSO_LOGIN_HISTORY WHERE USERNAME = ?1 AND TS < ?2", rusqlite::params![u, keep_since_ts]);
        let _ = conn.execute(
            "DELETE FROM SSO_LOGIN_HISTORY WHERE USERNAME = ?1 AND ID NOT IN (SELECT ID FROM SSO_LOGIN_HISTORY WHERE USERNAME = ?1 ORDER BY TS DESC, ID DESC LIMIT ?2)",
            rusqlite::params![u, MAX_ROWS_PER_USER],
        );
    }

    /// Forgets one device (the next login from it scores as a new device). Returns rows removed.
    pub fn forget_login_device(&self, username: &str, device: &str) -> usize {
        if let Some(sh) = self.shared() {
            let u = key(username);
            let hit: Vec<String> = sh.risk_all(&u).unwrap_or_default().into_iter().filter(|m| decode_member(m).map(|r| r.device == device).unwrap_or(false)).collect();
            return sh.risk_remove(&u, &hit).unwrap_or(0);
        }
        let Ok(conn) = self.conn.lock() else { return 0 };
        conn.execute("DELETE FROM SSO_LOGIN_HISTORY WHERE USERNAME = ?1 AND DEVICE = ?2", rusqlite::params![key(username), device]).unwrap_or(0)
    }

    /// Forgets everything about a user's devices/locations (returns the number of rows removed).
    pub fn clear_login_history(&self, username: &str) -> usize {
        if let Some(sh) = self.shared() {
            return sh.risk_clear(&key(username)).unwrap_or(0);
        }
        let Ok(conn) = self.conn.lock() else { return 0 };
        let _ = conn.execute(CREATE, []);
        conn.execute("DELETE FROM SSO_LOGIN_HISTORY WHERE USERNAME = ?1", [key(username)]).unwrap_or(0)
    }
}
