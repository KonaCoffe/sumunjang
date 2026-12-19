//! Per-user state in Redis instead of the instance's SQLite file (`session_store.share_user_state`), so that
//! several instances behind a load balancer see the same MFA enrolments, consent grants, password history and
//! login-risk history. Uses a blocking Redis connection with short timeouts (the SQLite path it replaces is
//! also synchronous). Failure policy: a Redis error never *weakens* a check — an unreadable MFA record locks the
//! user out (instead of skipping the second factor), and password-history writes are skipped rather than
//! rebuilt from a failed read.

use super::*;
use mesh_common::AdminMfaRecord;
use std::time::Duration;

type RResult<T> = std::result::Result<T, redis::RedisError>;

pub struct SharedState {
    client: redis::Client,
    conn: Mutex<Option<redis::Connection>>,
    prefix: String,
}

const IO_TIMEOUT: Duration = Duration::from_secs(2);
const RISK_TTL_SECS: i64 = 400 * 24 * 3600;

impl SharedState {
    pub fn new(client: redis::Client, prefix: String) -> Self {
        Self { client, conn: Mutex::new(None), prefix }
    }

    pub fn key(&self, kind: &str, id: &str) -> String {
        format!("{}state:{}:{}", self.prefix, kind, id)
    }

    /// Runs `f` on the shared connection, reconnecting once if it was dropped.
    pub fn run<T>(&self, f: impl Fn(&mut redis::Connection) -> RResult<T>) -> RResult<T> {
        let mut g = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut last: Option<redis::RedisError> = None;
        for _ in 0..2 {
            if g.is_none() {
                let c = self.client.get_connection_with_timeout(IO_TIMEOUT)?;
                c.set_read_timeout(Some(IO_TIMEOUT))?;
                c.set_write_timeout(Some(IO_TIMEOUT))?;
                *g = Some(c);
            }
            match f(g.as_mut().expect("connection")) {
                Ok(v) => return Ok(v),
                Err(e) => {
                    let dropped = e.is_io_error() || e.is_connection_dropped() || e.is_timeout();
                    if dropped {
                        *g = None;
                    }
                    if !dropped {
                        return Err(e);
                    }
                    last = Some(e);
                }
            }
        }
        Err(last.expect("error"))
    }

    pub fn get_json<T: serde::de::DeserializeOwned>(&self, key: &str) -> RResult<Option<T>> {
        let raw: Option<String> = self.run(|c| redis::cmd("GET").arg(key).query(c))?;
        Ok(raw.and_then(|s| serde_json::from_str(&s).ok()))
    }

    pub fn set_json<T: Serialize>(&self, key: &str, v: &T) -> RResult<()> {
        let s = serde_json::to_string(v).unwrap_or_default();
        self.run(|c| redis::cmd("SET").arg(key).arg(&s).query::<()>(c))
    }

    pub fn del(&self, key: &str) -> RResult<bool> {
        Ok(self.run(|c| redis::cmd("DEL").arg(key).query::<i64>(c))? > 0)
    }

    /// Short-lived mutual exclusion across instances (read-modify-write of one record).
    pub fn with_lock<R>(&self, lock_key: &str, f: impl FnOnce() -> R) -> RResult<R> {
        let token = Uuid::new_v4().simple().to_string();
        let mut got = false;
        for _ in 0..60 {
            let r: Option<String> = self.run(|c| redis::cmd("SET").arg(lock_key).arg(&token).arg("NX").arg("PX").arg(5000).query(c))?;
            if r.is_some() {
                got = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        if !got {
            return Err(redis::RedisError::from((redis::ErrorKind::Io, "lock busy")));
        }
        let out = f();
        let _ = self.run(|c| {
            redis::cmd("EVAL")
                .arg("if redis.call('get',KEYS[1])==ARGV[1] then return redis.call('del',KEYS[1]) else return 0 end")
                .arg(1)
                .arg(lock_key)
                .arg(&token)
                .query::<i64>(c)
        });
        Ok(out)
    }

    // ---- consent: HASH state:consent:<sub>, field = client id (lower case) ----

    pub fn consent_get(&self, sub: &str, client: &str) -> RResult<Option<(String, i64)>> {
        let raw: Option<String> = self.run(|c| redis::cmd("HGET").arg(self.key("consent", sub)).arg(client.to_ascii_lowercase()).query(c))?;
        Ok(raw.and_then(|s| serde_json::from_str(&s).ok()))
    }

    pub fn consent_all(&self, sub: &str) -> RResult<Vec<(String, String, i64)>> {
        let m: std::collections::HashMap<String, String> = self.run(|c| redis::cmd("HGETALL").arg(self.key("consent", sub)).query(c))?;
        Ok(m.into_iter().filter_map(|(k, v)| serde_json::from_str::<(String, i64)>(&v).ok().map(|(s, t)| (k, s, t))).collect())
    }

    pub fn consent_put(&self, sub: &str, client: &str, scopes: &str, at: i64) -> RResult<()> {
        let v = serde_json::to_string(&(scopes, at)).unwrap_or_default();
        self.run(|c| redis::cmd("HSET").arg(self.key("consent", sub)).arg(client.to_ascii_lowercase()).arg(&v).query::<i64>(c)).map(|_| ())
    }

    pub fn consent_del(&self, sub: &str, client: &str) -> RResult<bool> {
        Ok(self.run(|c| redis::cmd("HDEL").arg(self.key("consent", sub)).arg(client.to_ascii_lowercase()).query::<i64>(c))? > 0)
    }

    // ---- login history: ZSET state:risk:<user>, score = ts, member = JSON (+ nonce) ----

    pub fn risk_add(&self, user: &str, member: &str, ts: i64, keep_since: i64, max: i64) -> RResult<()> {
        let k = self.key("risk", user);
        self.run(|c| {
            redis::pipe()
                .cmd("ZADD").arg(&k).arg(ts).arg(member).ignore()
                .cmd("ZREMRANGEBYSCORE").arg(&k).arg("-inf").arg(format!("({}", keep_since)).ignore()
                .cmd("ZREMRANGEBYRANK").arg(&k).arg(0).arg(-(max + 1)).ignore()
                .cmd("EXPIRE").arg(&k).arg(RISK_TTL_SECS).ignore()
                .query::<()>(c)
        })
    }

    pub fn risk_since(&self, user: &str, since: i64, max: i64) -> RResult<Vec<String>> {
        self.run(|c| redis::cmd("ZREVRANGEBYSCORE").arg(self.key("risk", user)).arg("+inf").arg(since).arg("LIMIT").arg(0).arg(max).query(c))
    }

    pub fn risk_all(&self, user: &str) -> RResult<Vec<String>> {
        self.run(|c| redis::cmd("ZRANGE").arg(self.key("risk", user)).arg(0).arg(-1).query(c))
    }

    pub fn risk_remove(&self, user: &str, members: &[String]) -> RResult<usize> {
        if members.is_empty() {
            return Ok(0);
        }
        Ok(self.run(|c| redis::cmd("ZREM").arg(self.key("risk", user)).arg(members).query::<i64>(c))? as usize)
    }

    pub fn risk_clear(&self, user: &str) -> RResult<usize> {
        let k = self.key("risk", user);
        let n: i64 = self.run(|c| redis::cmd("ZCARD").arg(&k).query(c))?;
        self.run(|c| redis::cmd("DEL").arg(&k).query::<i64>(c))?;
        Ok(n as usize)
    }
}

impl DynamicDatabaseEngine {
    pub(super) fn shared(&self) -> Option<Arc<SharedState>> {
        self.shared.read().ok().and_then(|g| g.clone())
    }

    /// Switches the user-state stores to Redis. The first instance to get here copies its local rows over
    /// (guarded by a marker key); later instances just start using the shared copy.
    pub fn enable_shared_state(&self, s: Arc<SharedState>) -> Result<()> {
        s.run(|c| redis::cmd("PING").query::<String>(c)).map_err(|e| anyhow!("shared user state: Redis unreachable: {}", e))?;
        let marker = s.key("migrated", "v1");
        let first = s
            .run(|c| redis::cmd("SET").arg(&marker).arg(chrono::Utc::now().timestamp()).arg("NX").query::<Option<String>>(c))
            .map_err(|e| anyhow!("shared user state: {}", e))?
            .is_some();
        if first {
            let n = self.copy_local_state_to(&s);
            info!("🧰 Shared user state: copied {} local rows (MFA/consent/password/risk) to Redis", n);
        }
        if let Ok(mut g) = self.shared.write() {
            *g = Some(s);
        }
        info!("🧰 Shared user state: MFA enrolments, consent, password history and login history now live in Redis");
        Ok(())
    }

    fn copy_local_state_to(&self, s: &SharedState) -> usize {
        let Ok(conn) = self.conn.lock() else { return 0 };
        let mut n = 0;
        if let Ok(mut st) = conn.prepare("SELECT USERNAME, TOTP_SECRET, ENABLED, RECOVERY_HASHES, LAST_USED_STEP FROM SSO_USER_MFA") {
            let rows: Vec<(String, AdminMfaRecord)> = st
                .query_map([], |r| {
                    let h: String = r.get(3)?;
                    Ok((r.get::<_, String>(0)?, AdminMfaRecord { totp_secret: r.get(1)?, enabled: r.get::<_, i64>(2)? != 0, recovery_hashes: serde_json::from_str(&h).unwrap_or_default(), last_used_step: r.get::<_, i64>(4)?.max(0) as u64 }))
                })
                .map(|it| it.flatten().collect())
                .unwrap_or_default();
            for (u, rec) in rows {
                if s.set_json(&s.key("mfa", &u), &rec).is_ok() {
                    n += 1;
                }
            }
        }
        if let Ok(mut st) = conn.prepare("SELECT USER_SUB, CLIENT_ID, SCOPES, GRANTED_AT FROM SSO_CONSENT") {
            let rows: Vec<(String, String, String, i64)> = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).map(|it| it.flatten().collect()).unwrap_or_default();
            for (sub, client, scopes, at) in rows {
                if s.consent_put(&sub, &client, &scopes, at).is_ok() {
                    n += 1;
                }
            }
        }
        if let Ok(mut st) = conn.prepare("SELECT USERNAME, CHANGED_AT, HISTORY FROM SSO_USER_PASSWORD") {
            let rows: Vec<(String, i64, String)> = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map(|it| it.flatten().collect()).unwrap_or_default();
            for (u, at, h) in rows {
                let meta = super::password_store::PasswordMeta { changed_at: at, history: serde_json::from_str(&h).unwrap_or_default() };
                if s.set_json(&s.key("pw", &u), &meta).is_ok() {
                    n += 1;
                }
            }
        }
        if let Ok(mut st) = conn.prepare("SELECT USERNAME, DEVICE, IP, LOCATION, LAT, LON, TS FROM SSO_LOGIN_HISTORY ORDER BY TS ASC") {
            let rows: Vec<(String, super::risk_store::LoginRecord)> = st
                .query_map([], |r| Ok((r.get::<_, String>(0)?, super::risk_store::LoginRecord { device: r.get(1)?, ip: r.get(2)?, location: r.get(3)?, lat: r.get(4)?, lon: r.get(5)?, ts: r.get(6)? })))
                .map(|it| it.flatten().collect())
                .unwrap_or_default();
            for (u, rec) in rows {
                let member = super::risk_store::encode_member(&rec);
                if s.risk_add(&u, &member, rec.ts, 0, 100).is_ok() {
                    n += 1;
                }
            }
        }
        n
    }
}
