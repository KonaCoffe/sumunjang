//! 원격 호스트 보고와 원격 로그인 감사 기록.
//!
//! 허가를 발급하고 쓰는 것은 `mesh-desk`다. 여기서는 기기가 보고한 값과 감사 기록만 저장한다.

use crate::control::{now, CResult, Control, ControlError};
use mesh_proto::control::{error_codes, DeviceId};
use mesh_proto::remote::{normalize_key, RemoteHostReport};
use rusqlite::{params, Connection};
use serde::Serialize;
use std::collections::HashMap;

pub(crate) const SCHEMA: &str = "CREATE TABLE control_remote_host (
    device_id  TEXT    PRIMARY KEY,
    report     TEXT    NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE control_remote_audit (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    at          INTEGER NOT NULL,
    event       TEXT    NOT NULL,
    reason      TEXT    NOT NULL DEFAULT '',
    user_sub    TEXT    NOT NULL DEFAULT '',
    from_device TEXT    NOT NULL DEFAULT '',
    from_name   TEXT    NOT NULL DEFAULT '',
    to_device   TEXT    NOT NULL DEFAULT '',
    to_name     TEXT    NOT NULL DEFAULT ''
);";

/// 남겨 두는 감사 기록 수. 넘으면 오래된 것부터 지운다.
const AUDIT_KEEP: i64 = 20_000;
/// 요청이 보낸 기기 ID는 확인 전 값이라 길이를 자른다.
const MAX_ID: usize = 128;

/// 원격 로그인 감사 한 줄. 토큰과 키는 담지 않는다.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RemoteAudit {
    pub id: i64,
    pub at: i64,
    /// `issued`(허가 발급), `redeemed`(대상 PC가 허가를 씀), `refused`(거절).
    pub event: String,
    pub reason: String,
    pub user_sub: String,
    pub from_device: DeviceId,
    /// 기록한 때의 이름(기기를 지운 뒤에도 알아보게).
    pub from_name: String,
    pub to_device: DeviceId,
    pub to_name: String,
}

pub(crate) fn load(conn: &Connection) -> rusqlite::Result<HashMap<DeviceId, RemoteHostReport>> {
    let mut st = conn.prepare("SELECT device_id, report FROM control_remote_host")?;
    let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
    let mut out = HashMap::new();
    for row in rows {
        let (id, report) = row?;
        // 읽지 못하는 기록은 꺼진 것으로 본다. 기기가 다음에 다시 보고한다.
        if let Ok(r) = serde_json::from_str(&report) {
            out.insert(id, r);
        }
    }
    Ok(out)
}

pub(crate) fn forget(conn: &Connection, id: &str) -> rusqlite::Result<()> {
    conn.execute("DELETE FROM control_remote_host WHERE device_id = ?1", [id]).map(drop)
}

impl Control {
    /// 원격 호스트 상태를 기록한다. 포트가 바뀌면 다른 기기의 맵도 바뀐다.
    pub fn report_remote_host(&self, id: &str, r: RemoteHostReport) -> CResult<()> {
        let bad = |m: &str| ControlError::new(400, error_codes::BAD_REQUEST, m);
        let report = if r.enabled {
            if r.port == 0 {
                return Err(bad("포트가 올바르지 않습니다"));
            }
            let host_key = match r.host_key.trim() {
                "" => String::new(),
                k => normalize_key(k).ok_or_else(|| bad("호스트 키 형식이 올바르지 않습니다"))?,
            };
            // 호스트 키를 모르면 앱이 상대를 확인할 수 없으므로 비밀번호 없는 접속도 없다.
            RemoteHostReport { sso: r.sso && !host_key.is_empty(), host_key, ..r }
        } else {
            RemoteHostReport::default()
        };
        let mut guard = self.lock();
        let inner = &mut *guard;
        if !inner.devs.contains_key(id) {
            return Err(ControlError::unauthorized("기기가 없습니다"));
        }
        if inner.remote_hosts.get(id) == Some(&report) {
            return Ok(());
        }
        let json = serde_json::to_string(&report).map_err(ControlError::internal)?;
        inner
            .store
            .conn()
            .execute(
                "INSERT INTO control_remote_host (device_id, report, updated_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT(device_id) DO UPDATE SET report = ?2, updated_at = ?3",
                params![id, json, now()],
            )
            .map_err(ControlError::internal)?;
        inner.remote_hosts.insert(id.into(), report);
        self.changed(inner);
        Ok(())
    }

    /// 기기가 마지막으로 보고한 원격 호스트 상태.
    pub fn remote_host(&self, id: &str) -> Option<RemoteHostReport> {
        self.lock().remote_hosts.get(id).cloned()
    }

    pub fn audit_remote(&self, event: &str, reason: &str, user_sub: &str, from: &str, to: &str) -> CResult<()> {
        let clip = |s: &str| s.chars().filter(|c| !c.is_control()).take(MAX_ID).collect::<String>();
        let (from, to) = (clip(from), clip(to));
        let inner = self.lock();
        let name = |id: &str| inner.devs.get(id).map(|d| d.row.name.clone()).unwrap_or_default();
        let conn = inner.store.conn();
        conn.execute(
            "INSERT INTO control_remote_audit (at, event, reason, user_sub, from_device, from_name, to_device, to_name)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![now(), event, reason, user_sub, from, name(&from), to, name(&to)],
        )
        .and_then(|_| conn.execute("DELETE FROM control_remote_audit WHERE id <= ?1", [conn.last_insert_rowid() - AUDIT_KEEP]))
        .map_err(ControlError::internal)?;
        Ok(())
    }

    /// 감사 기록(새것 먼저)과 전체 수.
    pub fn remote_audit(&self, offset: usize, limit: usize) -> CResult<(Vec<RemoteAudit>, usize)> {
        let inner = self.lock();
        let conn = inner.store.conn();
        let read = || -> rusqlite::Result<_> {
            let total: i64 = conn.query_row("SELECT COUNT(*) FROM control_remote_audit", [], |r| r.get(0))?;
            let mut st = conn.prepare("SELECT * FROM control_remote_audit ORDER BY id DESC LIMIT ?1 OFFSET ?2")?;
            let rows = st.query_map(params![limit as i64, offset as i64], |r| {
                Ok(RemoteAudit {
                    id: r.get("id")?,
                    at: r.get("at")?,
                    event: r.get("event")?,
                    reason: r.get("reason")?,
                    user_sub: r.get("user_sub")?,
                    from_device: r.get("from_device")?,
                    from_name: r.get("from_name")?,
                    to_device: r.get("to_device")?,
                    to_name: r.get("to_name")?,
                })
            })?;
            Ok((rows.collect::<rusqlite::Result<Vec<_>>>()?, total as usize))
        };
        read().map_err(ControlError::internal)
    }
}
