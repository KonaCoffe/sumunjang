//! 중앙 배포: 관리자가 "이 OS·채널의 기기를 이 버전으로 올려라"를 정하고, 기기별 진행 상태를 모은다.
//!
//! - 신호는 [`mesh_proto::control::NetMap::update`]로 바로 가고(long-poll), 메시가 끊긴 기기는 상태 보고의 응답으로 받는다.
//! - 서버는 설치 파일이 믿을 만한지 판단하지 않는다. 기기가 릴리스 서명을 확인한다(`mesh-update`).
//! - 한 OS·채널에서 진행 중인 배포는 하나다. 새로 시작하면 앞의 것은 끝난다.
//! - 채널은 기기가 보고한 값만 믿는다. 한 번도 보고하지 않은 기기(이 기능이 없는 옛 agent)는 신호를 받지 않는다.

use crate::control::{now, CResult, Control, ControlError};
use crate::db::{os_str, DeviceRow};
use mesh_proto::control::{error_codes, DeviceId};
use mesh_proto::update::{is_channel_name, is_newer, parse_version, UpdateOrder, UpdateReport, UpdateState, OSES};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub(crate) const SCHEMA: &str = "CREATE TABLE control_rollout (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    os          TEXT    NOT NULL,
    channel     TEXT    NOT NULL,
    version     TEXT    NOT NULL,
    device_ids  TEXT    NOT NULL DEFAULT '[]',
    spread_secs INTEGER NOT NULL DEFAULT 0,
    created_by  TEXT    NOT NULL,
    created_at  INTEGER NOT NULL,
    stopped_by  TEXT,
    stopped_at  INTEGER
);
CREATE TABLE control_device_update (
    device_id  TEXT    PRIMARY KEY,
    report     TEXT    NOT NULL,
    updated_at INTEGER NOT NULL
);";

/// 기기가 보낸 글의 길이 상한(글자).
const MAX_TEXT: usize = 300;
/// 분산 시간 상한(하루).
pub const MAX_SPREAD_SECS: u32 = 86_400;
/// 목록에 보이는 끝난 배포 수.
const HISTORY: usize = 20;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Rollout {
    pub id: u64,
    pub os: String,
    pub channel: String,
    pub version: String,
    /// 비어 있으면 그 OS·채널의 모든 기기.
    pub device_ids: Vec<DeviceId>,
    pub spread_secs: u32,
    pub created_by: String,
    pub created_at: i64,
    pub stopped_by: Option<String>,
    pub stopped_at: Option<i64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NewRollout {
    pub os: String,
    pub channel: String,
    pub version: String,
    #[serde(default)]
    pub device_ids: Vec<DeviceId>,
    #[serde(default)]
    pub spread_secs: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeviceUpdate {
    #[serde(flatten)]
    pub report: UpdateReport,
    pub updated_at: i64,
}

/// 배포가 기기 하나에서 어디까지 왔나.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Progress {
    /// 아직 신호를 받지 않았다(꺼져 있음 등).
    Pending,
    InProgress,
    Done,
    Failed,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Counts {
    pub total: usize,
    pub pending: usize,
    pub in_progress: usize,
    pub done: usize,
    pub failed: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct RolloutView {
    #[serde(flatten)]
    pub rollout: Rollout,
    /// 진행 중인 배포만 센다.
    pub counts: Option<Counts>,
}

/// 활성 기기 하나의 업데이트 상태(콘솔용).
#[derive(Debug, Clone, Serialize)]
pub struct DeviceUpdateView {
    pub device_id: DeviceId,
    pub name: String,
    pub os: String,
    pub online: bool,
    /// 한 번도 보고하지 않았으면 등록 때의 버전.
    pub version: String,
    /// 보고한 적이 없으면 없음: 이 기기의 agent는 중앙 배포를 모른다.
    pub update: Option<DeviceUpdate>,
    /// 진행 중인 배포의 대상이면 그 번호와 진행 상태.
    pub rollout_id: Option<u64>,
    pub progress: Option<Progress>,
}

impl Rollout {
    fn targets(&self, d: &DeviceRow, u: &DeviceUpdate) -> bool {
        self.stopped_at.is_none()
            && self.os == os_str(d.os)
            && self.channel == u.report.channel
            && (self.device_ids.is_empty() || self.device_ids.contains(&d.id))
    }

    fn progress(&self, u: &DeviceUpdate) -> Progress {
        if !is_newer(&self.version, &u.report.agent_version) {
            return Progress::Done;
        }
        if u.report.rollout_id != Some(self.id) {
            return Progress::Pending;
        }
        match u.report.state {
            UpdateState::Failed | UpdateState::Disabled => Progress::Failed,
            UpdateState::Waiting | UpdateState::Downloading | UpdateState::Installing => Progress::InProgress,
            UpdateState::Idle | UpdateState::Installed | UpdateState::Unknown => Progress::Pending,
        }
    }
}

#[derive(Default)]
pub(crate) struct Updates {
    /// 진행 중인 배포(OS·채널마다 하나).
    active: Vec<Rollout>,
    devices: HashMap<DeviceId, DeviceUpdate>,
}

fn rollouts(conn: &Connection, filter: &str) -> rusqlite::Result<Vec<Rollout>> {
    let mut st = conn.prepare(&format!("SELECT * FROM control_rollout {filter}"))?;
    let rows = st.query_map([], |r| {
        Ok(Rollout {
            id: r.get::<_, i64>("id")? as u64,
            os: r.get("os")?,
            channel: r.get("channel")?,
            version: r.get("version")?,
            // 읽지 못하면 "모든 기기"로 넓히지 않고 오류로 둔다.
            device_ids: serde_json::from_str(&r.get::<_, String>("device_ids")?)
                .map_err(|e| rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e)))?,
            spread_secs: r.get("spread_secs")?,
            created_by: r.get("created_by")?,
            created_at: r.get("created_at")?,
            stopped_by: r.get("stopped_by")?,
            stopped_at: r.get("stopped_at")?,
        })
    })?;
    rows.collect()
}

impl Updates {
    pub(crate) fn load(conn: &Connection) -> rusqlite::Result<Self> {
        let mut st = conn.prepare("SELECT device_id, report, updated_at FROM control_device_update")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?)))?;
        let mut devices = HashMap::new();
        for row in rows {
            let (id, report, updated_at) = row?;
            // 읽지 못하는 옛 기록은 버린다. 기기가 다음 보고 때 다시 채운다.
            if let Ok(report) = serde_json::from_str(&report) {
                devices.insert(id, DeviceUpdate { report, updated_at });
            }
        }
        Ok(Self { active: rollouts(conn, "WHERE stopped_at IS NULL")?, devices })
    }

    /// 이 기기가 지금 따라야 할 배포. 이미 올렸거나 이 배포를 포기한 기기에는 주지 않는다.
    pub(crate) fn order_for(&self, d: &DeviceRow) -> Option<UpdateOrder> {
        let u = self.devices.get(&d.id)?;
        let r = self.active.iter().find(|r| r.targets(d, u))?;
        matches!(r.progress(u), Progress::Pending | Progress::InProgress)
            .then(|| UpdateOrder { rollout_id: r.id, version: r.version.clone(), spread_secs: r.spread_secs })
    }

    pub(crate) fn forget(&mut self, conn: &Connection, id: &str) -> rusqlite::Result<()> {
        self.devices.remove(id);
        conn.execute("DELETE FROM control_device_update WHERE device_id = ?1", [id])?;
        Ok(())
    }
}

fn bad(m: impl Into<String>) -> ControlError {
    ControlError::new(400, error_codes::BAD_REQUEST, m)
}

fn clip(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(MAX_TEXT).collect()
}

impl Control {
    /// 기기의 업데이트 상태를 기록하고, 지금 따라야 할 배포를 돌려준다.
    pub fn report_update(&self, id: &str, r: UpdateReport) -> CResult<Option<UpdateOrder>> {
        if !is_channel_name(&r.channel) || parse_version(&r.agent_version).is_none() || r.agent_version.len() > 64 {
            return Err(bad("버전이나 채널 형식이 올바르지 않습니다"));
        }
        let report = UpdateReport { detail: clip(&r.detail), ..r };
        let mut guard = self.lock();
        let inner = &mut *guard;
        let dev = inner.devs.get_mut(id).ok_or_else(|| ControlError::unauthorized("기기가 없습니다"))?;
        if dev.row.agent_version != report.agent_version {
            dev.row.agent_version = report.agent_version.clone();
            crate::db::upsert(inner.store.conn(), &dev.row).map_err(ControlError::internal)?;
        }
        let json = serde_json::to_string(&report).map_err(ControlError::internal)?;
        let updated_at = now();
        inner
            .store
            .conn()
            .execute(
                "INSERT INTO control_device_update (device_id, report, updated_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT(device_id) DO UPDATE SET report = ?2, updated_at = ?3",
                params![id, json, updated_at],
            )
            .map_err(ControlError::internal)?;
        inner.updates.devices.insert(id.to_string(), DeviceUpdate { report, updated_at });
        // 다른 기기의 맵은 바뀌지 않는다. 이 기기는 응답으로 바로 안다.
        Ok(inner.updates.order_for(&inner.devs[id].row))
    }

    /// 배포를 시작하고 기다리는 기기를 깨운다. 같은 OS·채널의 앞선 배포는 끝난다.
    pub fn start_rollout(&self, new: NewRollout, by: &str) -> CResult<Rollout> {
        if !OSES.contains(&new.os.as_str()) || !is_channel_name(&new.channel) {
            return Err(bad("OS나 채널이 올바르지 않습니다"));
        }
        if parse_version(&new.version).is_none() {
            return Err(bad("버전 형식이 올바르지 않습니다"));
        }
        if new.spread_secs > MAX_SPREAD_SECS {
            return Err(bad("분산 시간은 하루를 넘을 수 없습니다"));
        }
        let mut guard = self.lock();
        let inner = &mut *guard;
        for id in &new.device_ids {
            match inner.devs.get(id) {
                Some(d) if os_str(d.row.os) == new.os => {}
                Some(d) => return Err(bad(format!("{}은(는) {} 기기가 아닙니다", d.row.name, new.os))),
                None => return Err(bad(format!("없는 기기입니다: {}", clip(id)))),
            }
        }
        let t = now();
        let ids = serde_json::to_string(&new.device_ids).map_err(ControlError::internal)?;
        let tx = inner.store.conn_mut().transaction().map_err(ControlError::internal)?;
        tx.execute(
            "UPDATE control_rollout SET stopped_by = ?1, stopped_at = ?2 WHERE os = ?3 AND channel = ?4 AND stopped_at IS NULL",
            params![by, t, new.os, new.channel],
        )
        .map_err(ControlError::internal)?;
        tx.execute(
            "INSERT INTO control_rollout (os, channel, version, device_ids, spread_secs, created_by, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![new.os, new.channel, new.version, ids, new.spread_secs, by, t],
        )
        .map_err(ControlError::internal)?;
        let id = tx.last_insert_rowid() as u64;
        tx.commit().map_err(ControlError::internal)?;
        let r = Rollout {
            id,
            os: new.os,
            channel: new.channel,
            version: new.version,
            device_ids: new.device_ids,
            spread_secs: new.spread_secs,
            created_by: by.into(),
            created_at: t,
            stopped_by: None,
            stopped_at: None,
        };
        inner.updates.active.retain(|a| (&a.os, &a.channel) != (&r.os, &r.channel));
        inner.updates.active.push(r.clone());
        self.changed(inner);
        tracing::info!(rollout = id, os = %r.os, channel = %r.channel, version = %r.version, admin = by, "배포 시작");
        Ok(r)
    }

    /// 진행 중인 배포를 멈춘다. 이미 설치를 시작한 기기는 되돌리지 않는다. 진행 중이 아니면 false.
    pub fn stop_rollout(&self, id: u64, by: &str) -> CResult<bool> {
        let mut guard = self.lock();
        let inner = &mut *guard;
        if !inner.updates.active.iter().any(|r| r.id == id) {
            return Ok(false);
        }
        inner
            .store
            .conn()
            .execute("UPDATE control_rollout SET stopped_by = ?1, stopped_at = ?2 WHERE id = ?3", params![by, now(), id as i64])
            .map_err(ControlError::internal)?;
        inner.updates.active.retain(|r| r.id != id);
        self.changed(inner);
        tracing::info!(rollout = id, admin = by, "배포 중지");
        Ok(true)
    }

    /// 최근 배포(새것 먼저)와 활성 기기별 상태(이름순).
    pub fn update_overview(&self) -> CResult<(Vec<RolloutView>, Vec<DeviceUpdateView>)> {
        let inner = self.lock();
        let list = rollouts(inner.store.conn(), &format!("ORDER BY stopped_at IS NOT NULL, id DESC LIMIT {}", HISTORY + inner.updates.active.len()))
            .map_err(ControlError::internal)?;
        let mut counts: HashMap<u64, Counts> = inner.updates.active.iter().map(|r| (r.id, Counts::default())).collect();
        let mut devices = Vec::new();
        for d in inner.devs.values().filter(|d| d.active) {
            let update = inner.updates.devices.get(&d.row.id).cloned();
            let hit = update.as_ref().and_then(|u| {
                let r = inner.updates.active.iter().find(|r| r.targets(&d.row, u))?;
                Some((r.id, r.progress(u)))
            });
            if let Some((id, p)) = hit {
                let c = counts.entry(id).or_default();
                c.total += 1;
                match p {
                    Progress::Pending => c.pending += 1,
                    Progress::InProgress => c.in_progress += 1,
                    Progress::Done => c.done += 1,
                    Progress::Failed => c.failed += 1,
                }
            }
            devices.push(DeviceUpdateView {
                device_id: d.row.id.clone(),
                name: d.row.name.clone(),
                os: os_str(d.row.os).into(),
                online: d.online,
                version: d.row.agent_version.clone(),
                update,
                rollout_id: hit.map(|h| h.0),
                progress: hit.map(|h| h.1),
            });
        }
        devices.sort_by(|a, b| a.name.cmp(&b.name));
        let list = list.into_iter().map(|r| RolloutView { counts: counts.remove(&r.id), rollout: r }).collect();
        Ok((list, devices))
    }
}
