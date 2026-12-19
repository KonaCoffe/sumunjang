//! End-user consent grants for third-party apps (`SSO_CONSENT`, embedded SQLite). One row per
//! (user, app): the scopes the user approved and when.

use super::*;

const CREATE: &str = "CREATE TABLE IF NOT EXISTS SSO_CONSENT (\
    USER_SUB TEXT NOT NULL, CLIENT_ID TEXT NOT NULL, SCOPES TEXT NOT NULL, GRANTED_AT INTEGER NOT NULL, \
    PRIMARY KEY (USER_SUB, CLIENT_ID))";

#[derive(Debug, Clone, Serialize)]
pub struct ConsentGrant {
    pub client_id: String,
    pub scopes: Vec<String>,
    pub granted_at: i64,
}

impl DynamicDatabaseEngine {
    pub fn get_consent(&self, user_sub: &str, client_id: &str) -> Option<ConsentGrant> {
        if let Some(sh) = self.shared() {
            return sh.consent_get(user_sub, client_id).ok().flatten().map(|(s, at)| grant_from_row(client_id.to_ascii_lowercase(), s, at));
        }
        let conn = self.conn.lock().ok()?;
        conn.query_row(
            "SELECT CLIENT_ID, SCOPES, GRANTED_AT FROM SSO_CONSENT WHERE USER_SUB = ?1 AND lower(CLIENT_ID) = lower(?2)",
            [user_sub, client_id],
            |r| Ok(grant_from_row(r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .ok()
    }

    pub fn list_consents(&self, user_sub: &str) -> Vec<ConsentGrant> {
        if let Some(sh) = self.shared() {
            let mut v: Vec<ConsentGrant> = sh.consent_all(user_sub).unwrap_or_default().into_iter().map(|(c, s, at)| grant_from_row(c, s, at)).collect();
            v.sort_by(|a, b| b.granted_at.cmp(&a.granted_at));
            return v;
        }
        let Ok(conn) = self.conn.lock() else { return Vec::new() };
        let Ok(mut stmt) = conn.prepare("SELECT CLIENT_ID, SCOPES, GRANTED_AT FROM SSO_CONSENT WHERE USER_SUB = ?1 ORDER BY GRANTED_AT DESC") else {
            return Vec::new();
        };
        stmt.query_map([user_sub], |r| Ok(grant_from_row(r.get(0)?, r.get(1)?, r.get(2)?)))
            .map(|rows| rows.flatten().collect())
            .unwrap_or_default()
    }

    pub fn put_consent(&self, user_sub: &str, client_id: &str, scopes: &[String], now: i64) {
        if let Some(sh) = self.shared() {
            if let Err(e) = sh.consent_put(user_sub, client_id, &scopes.join(" "), now) {
                tracing::warn!("shared user state: consent not stored: {}", e);
            }
            return;
        }
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute(CREATE, []);
            let _ = conn.execute(
                "INSERT OR REPLACE INTO SSO_CONSENT (USER_SUB, CLIENT_ID, SCOPES, GRANTED_AT) VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![user_sub, client_id.to_ascii_lowercase(), scopes.join(" "), now],
            );
        }
    }

    /// Returns whether a grant existed.
    pub fn delete_consent(&self, user_sub: &str, client_id: &str) -> bool {
        if let Some(sh) = self.shared() {
            return sh.consent_del(user_sub, client_id).unwrap_or(false);
        }
        let Ok(conn) = self.conn.lock() else { return false };
        let _ = conn.execute(CREATE, []);
        conn.execute("DELETE FROM SSO_CONSENT WHERE USER_SUB = ?1 AND lower(CLIENT_ID) = lower(?2)", [user_sub, client_id])
            .map(|n| n > 0)
            .unwrap_or(false)
    }
}

fn grant_from_row(client_id: String, scopes: String, granted_at: i64) -> ConsentGrant {
    ConsentGrant { client_id, scopes: scopes.split_whitespace().map(str::to_string).collect(), granted_at }
}
