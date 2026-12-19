//! SSO end-user TOTP enrolments (`SSO_USER_MFA`, embedded SQLite). Users usually live in an external HR
//! DB / directory that Sumunjang cannot write to, so the second factor is kept on the Sumunjang side, keyed by
//! the lower-cased login name. The `SSO_` prefix keeps the table out of reach of `/api/sync/users`.

use super::*;
use mesh_common::AdminMfaRecord;

const CREATE: &str = "CREATE TABLE IF NOT EXISTS SSO_USER_MFA (\
    USERNAME TEXT PRIMARY KEY, TOTP_SECRET TEXT NOT NULL, ENABLED INTEGER NOT NULL DEFAULT 0, \
    RECOVERY_HASHES TEXT NOT NULL DEFAULT '[]', LAST_USED_STEP INTEGER NOT NULL DEFAULT 0, UPDATED_AT TEXT)";

/// Serialises read-modify-write cycles so concurrent logins cannot both consume one recovery code or TOTP step.
static UPDATE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Stand-in when the shared record cannot be read: enabled, with a secret nobody can satisfy and no recovery
/// codes, so the login fails closed instead of skipping the second factor.
fn unreadable_record() -> AdminMfaRecord {
    AdminMfaRecord { totp_secret: String::new(), enabled: true, recovery_hashes: Vec::new(), last_used_step: u64::MAX }
}

fn key(username: &str) -> String {
    username.trim().to_ascii_lowercase()
}

impl DynamicDatabaseEngine {
    pub fn get_user_mfa(&self, username: &str) -> Option<AdminMfaRecord> {
        if let Some(sh) = self.shared() {
            return match sh.get_json::<AdminMfaRecord>(&sh.key("mfa", &key(username))) {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!("shared user state unreadable (MFA): {}", e);
                    Some(unreadable_record())
                }
            };
        }
        let conn = self.conn.lock().ok()?;
        conn.query_row(
            "SELECT TOTP_SECRET, ENABLED, RECOVERY_HASHES, LAST_USED_STEP FROM SSO_USER_MFA WHERE USERNAME = ?1",
            [key(username)],
            |r| {
                let hashes: String = r.get(2)?;
                Ok(AdminMfaRecord {
                    totp_secret: r.get(0)?,
                    enabled: r.get::<_, i64>(1)? != 0,
                    recovery_hashes: serde_json::from_str(&hashes).unwrap_or_default(),
                    last_used_step: r.get::<_, i64>(3)?.max(0) as u64,
                })
            },
        )
        .ok()
    }

    /// Atomic read-modify-write. `f` may set the record to `None` to delete it.
    pub fn update_user_mfa<R>(&self, username: &str, f: impl FnOnce(&mut Option<AdminMfaRecord>) -> R) -> R {
        if let Some(sh) = self.shared() {
            let k = sh.key("mfa", &key(username));
            let mut f = Some(f);
            let r = sh.with_lock(&sh.key("mfalock", &key(username)), || {
                let (mut rec, readable) = match sh.get_json::<AdminMfaRecord>(&k) {
                    Ok(r) => (r, true),
                    Err(e) => {
                        tracing::warn!("shared user state unreadable (MFA update): {}", e);
                        (Some(unreadable_record()), false)
                    }
                };
                let out = (f.take().expect("once"))(&mut rec);
                if readable {
                    let _ = match &rec {
                        Some(r) => sh.set_json(&k, r),
                        None => sh.del(&k).map(|_| ()),
                    };
                }
                out
            });
            return match r {
                Ok(out) => out,
                // lock busy / Redis down: nothing was changed; run on the locked-out record so the caller fails the check
                Err(e) => {
                    tracing::warn!("shared user state unavailable (MFA update): {}", e);
                    let mut rec = Some(unreadable_record());
                    (f.take().expect("unused"))(&mut rec)
                }
            };
        }
        let _guard = UPDATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut rec = self.get_user_mfa(username);
        let out = f(&mut rec);
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute(CREATE, []);
            match &rec {
                Some(r) => {
                    let _ = conn.execute(
                        "INSERT OR REPLACE INTO SSO_USER_MFA (USERNAME, TOTP_SECRET, ENABLED, RECOVERY_HASHES, LAST_USED_STEP, UPDATED_AT) \
                         VALUES (?1, ?2, ?3, ?4, ?5, datetime('now'))",
                        rusqlite::params![
                            key(username),
                            r.totp_secret,
                            r.enabled as i64,
                            serde_json::to_string(&r.recovery_hashes).unwrap_or_else(|_| "[]".into()),
                            r.last_used_step as i64
                        ],
                    );
                }
                None => {
                    let _ = conn.execute("DELETE FROM SSO_USER_MFA WHERE USERNAME = ?1", [key(username)]);
                }
            }
        }
        out
    }
}
