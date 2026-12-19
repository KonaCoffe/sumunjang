//! 영구 저장(`mesh-store`, 모듈 `directory`)과 메모리 캐시, 세대, 감사 기록.
//!
//! 쓰기는 모두 [`DirectoryStore::apply`] 하나를 지난다: 후보 모델 만들기 → 전체 검증 →
//! 한 트랜잭션에 엔티티·감사·세대 기록 → 캐시와 스냅샷 교체 → 구독자에게 새 세대 알림.

use crate::diff::{diff, PolicyDiff};
use crate::dsl::{Expr, ExprError};
use crate::model::{is_member, Applied, Change, ChangeError, Entity, GroupRule, Kind, Model, User, ValidationError, Warning};
use crate::model::{Access, EgressNode, EgressRule, Service, Site, Subnet};
use chrono::NaiveDate;
use mesh_proto::directory::{DirectorySnapshot, PolicyEngine, SnapshotSource};
use mesh_proto::policy::DeviceInfo;
use mesh_store::{Migration, Store, StoreError};
use rusqlite::params;
use serde::Serialize;
use serde_json::Value as Json;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::watch;

pub const MIGRATIONS: &[Migration] = &[Migration {
    module: "directory",
    version: 1,
    sql: "
CREATE TABLE directory_entity (
    kind       TEXT    NOT NULL,
    id         TEXT    NOT NULL,
    data       TEXT    NOT NULL,
    updated_at INTEGER NOT NULL DEFAULT (unixepoch()),
    PRIMARY KEY (kind, id)
);
CREATE TABLE directory_meta (
    key   TEXT    PRIMARY KEY,
    value INTEGER NOT NULL
);
INSERT INTO directory_meta (key, value) VALUES ('generation', 0);
CREATE TABLE directory_audit (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    at         INTEGER NOT NULL DEFAULT (unixepoch()),
    actor      TEXT    NOT NULL,
    generation INTEGER NOT NULL,
    kind       TEXT    NOT NULL,
    entity_id  TEXT    NOT NULL,
    action     TEXT    NOT NULL,
    before     TEXT,
    after      TEXT
);
CREATE INDEX directory_audit_entity ON directory_audit (kind, entity_id);
",
}];

#[derive(Debug, thiserror::Error)]
pub enum DirError {
    #[error(transparent)]
    Change(#[from] ChangeError),
    #[error("검증 오류 {}건", .0.len())]
    Invalid(Vec<ValidationError>),
    #[error("세대가 바뀌었습니다(기대 {expected}, 현재 {actual}). 다시 불러온 뒤 시도하세요")]
    GenerationMismatch { expected: u64, actual: u64 },
    #[error("저장소: {0}")]
    Store(#[from] StoreError),
    #[error("저장소: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("저장된 {kind} '{id}'을(를) 읽을 수 없습니다: {message}")]
    Corrupt { kind: String, id: String, message: String },
}

/// 누가 바꿨나.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Actor {
    pub id: String,
    pub name: String,
    /// true면 읽기만 할 수 있다.
    pub read_only: bool,
}

impl Actor {
    pub fn system(name: &str) -> Actor {
        Actor { id: format!("system:{name}"), name: name.into(), read_only: false }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AuditEntry {
    pub seq: i64,
    pub at: i64,
    pub actor: String,
    pub generation: u64,
    pub kind: String,
    pub entity_id: String,
    pub action: String,
    pub before: Option<Json>,
    pub after: Option<Json>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ApplyResult {
    /// 적용 뒤 세대. 바뀐 것이 없으면 그대로다.
    pub generation: u64,
    pub changed: Vec<Applied>,
    pub warnings: Vec<Warning>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MembershipChange {
    pub group: String,
    pub added: Vec<String>,
    pub removed: Vec<String>,
}

/// 변경 미리보기 결과. `valid`가 false면 `errors`를 보여 주고 저장하지 않는다.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Preview {
    pub valid: bool,
    pub base_generation: u64,
    pub errors: Vec<ValidationError>,
    pub warnings: Vec<Warning>,
    pub changed: Vec<Applied>,
    pub membership: Vec<MembershipChange>,
    pub policy: PolicyDiff,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EvalIssue {
    pub sub: String,
    pub error: ExprError,
}

/// 그룹 조건식 편집기의 즉시 미리보기.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GroupPreview {
    pub valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ExprError>,
    /// 식에 쓰인 이름.
    pub identifiers: Vec<String>,
    /// 사용자 속성에 실제로 있는 키(자동 완성용).
    pub available_attributes: Vec<String>,
    pub member_count: usize,
    /// 소속자 `sub`(최대 [`PREVIEW_LIMIT`]명).
    pub members: Vec<String>,
    /// 기존 그룹(`id`)과 비교해 새로 드는 사람과 빠지는 사람.
    pub added: Vec<String>,
    pub removed: Vec<String>,
    /// 평가 중 형 오류가 난 사용자(소속 아님으로 처리됨).
    pub eval_errors: Vec<EvalIssue>,
}

pub const PREVIEW_LIMIT: usize = 500;

struct State {
    model: Arc<Model>,
    snapshot: Arc<DirectorySnapshot>,
    today: NaiveDate,
}

pub struct DirectoryStore {
    db: Mutex<Store>,
    state: RwLock<State>,
    tx: watch::Sender<u64>,
    fixed_today: Option<NaiveDate>,
}

fn today_local() -> NaiveDate {
    chrono::Local::now().date_naive()
}

impl DirectoryStore {
    /// 마이그레이션을 적용하고 모든 엔티티를 읽어 들인다.
    pub fn open(store: Store) -> Result<Self, DirError> {
        Self::open_with_today(store, None)
    }

    /// 시험용: `today()`와 만료 계산의 기준일을 고정한다.
    pub fn open_with_today(mut store: Store, fixed_today: Option<NaiveDate>) -> Result<Self, DirError> {
        store.migrate(MIGRATIONS)?;
        let generation: u64 = store
            .conn()
            .query_row("SELECT value FROM directory_meta WHERE key = 'generation'", [], |r| r.get::<_, i64>(0))?
            as u64;
        let model = load(&store)?;
        let today = fixed_today.unwrap_or_else(today_local);
        let snapshot = Arc::new(model.snapshot(generation, today));
        let (tx, _) = watch::channel(generation);
        Ok(Self {
            db: Mutex::new(store),
            state: RwLock::new(State { model: Arc::new(model), snapshot, today }),
            tx,
            fixed_today,
        })
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, State> {
        self.state.read().unwrap_or_else(|e| e.into_inner())
    }

    pub fn model(&self) -> Arc<Model> {
        self.read().model.clone()
    }

    pub fn generation(&self) -> u64 {
        self.read().snapshot.generation
    }

    /// 세대가 바뀔 때마다 새 값을 받는다(`mesh-control`이 맵을 다시 만들 신호).
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.tx.subscribe()
    }

    pub fn get<T: Entity>(&self, id: &str) -> Option<T> {
        T::table(&self.read().model).get(id).cloned()
    }

    /// 현재 모델의 경고.
    pub fn warnings(&self) -> Vec<Warning> {
        self.read().model.warnings()
    }

    /// 변경을 검증하고 저장한다. `expected_generation`이 있으면 현재 세대와 같아야 한다.
    pub fn apply(&self, actor: &Actor, changes: &[Change], expected_generation: Option<u64>) -> Result<ApplyResult, DirError> {
        let mut db = self.db.lock().unwrap_or_else(|e| e.into_inner());
        let (base, today) = {
            let s = self.read();
            (s.model.clone(), s.today)
        };
        let generation = self.generation();
        if let Some(expected) = expected_generation {
            if expected != generation {
                return Err(DirError::GenerationMismatch { expected, actual: generation });
            }
        }
        let mut candidate = (*base).clone();
        let changed = candidate.apply(changes)?;
        let errors = candidate.validate();
        if !errors.is_empty() {
            return Err(DirError::Invalid(errors));
        }
        let warnings = candidate.warnings();
        if changed.is_empty() {
            return Ok(ApplyResult { generation, changed, warnings });
        }

        let next = generation + 1;
        let tx = db.conn_mut().transaction()?;
        for a in &changed {
            match &a.after {
                Some(after) => tx.execute(
                    "INSERT INTO directory_entity (kind, id, data, updated_at) VALUES (?1, ?2, ?3, unixepoch())
                     ON CONFLICT (kind, id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at",
                    params![a.kind.as_str(), a.id, after.to_string()],
                )?,
                None => tx.execute("DELETE FROM directory_entity WHERE kind = ?1 AND id = ?2", params![a.kind.as_str(), a.id])?,
            };
            tx.execute(
                "INSERT INTO directory_audit (actor, generation, kind, entity_id, action, before, after) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    actor.id,
                    next as i64,
                    a.kind.as_str(),
                    a.id,
                    a.action,
                    a.before.as_ref().map(|v| v.to_string()),
                    a.after.as_ref().map(|v| v.to_string())
                ],
            )?;
        }
        tx.execute("UPDATE directory_meta SET value = ?1 WHERE key = 'generation'", [next as i64])?;
        tx.commit()?;

        let snapshot = Arc::new(candidate.snapshot(next, today));
        {
            let mut s = self.state.write().unwrap_or_else(|e| e.into_inner());
            s.model = Arc::new(candidate);
            s.snapshot = snapshot;
        }
        drop(db);
        self.tx.send_replace(next);
        tracing::info!(actor = %actor.id, generation = next, changes = changed.len(), "기준정보 변경");
        Ok(ApplyResult { generation: next, changed, warnings })
    }

    /// 날짜가 바뀌면 만료(`expires_field`, `today()`)를 다시 계산한다. 소속이 바뀌면 세대를 올린다.
    /// 통합 쪽에서 몇 분마다 부른다. 세대가 올라갔으면 true.
    pub fn tick(&self) -> Result<bool, DirError> {
        let today = self.fixed_today.unwrap_or_else(today_local);
        let _db_guard = self.db.lock().unwrap_or_else(|e| e.into_inner());
        let (model, snap, old_today) = {
            let s = self.read();
            (s.model.clone(), s.snapshot.clone(), s.today)
        };
        if today == old_today {
            return Ok(false);
        }
        let users = model.memberships(today);
        if users == snap.users {
            self.state.write().unwrap_or_else(|e| e.into_inner()).today = today;
            return Ok(false);
        }
        let next = snap.generation + 1;
        {
            let db = &*_db_guard;
            db.conn().execute("UPDATE directory_meta SET value = ?1 WHERE key = 'generation'", [next as i64])?;
            db.conn().execute(
                "INSERT INTO directory_audit (actor, generation, kind, entity_id, action) VALUES ('system:clock', ?1, 'group', '*', 'recompute')",
                [next as i64],
            )?;
        }
        {
            let mut s = self.state.write().unwrap_or_else(|e| e.into_inner());
            s.today = today;
            s.snapshot = Arc::new(model.snapshot(next, today));
        }
        self.tx.send_replace(next);
        Ok(true)
    }

    /// 적용하지 않고 결과를 계산한다: 검증, 경고, 그룹 소속 변화, 기기별 정책 차이.
    pub fn preview(&self, changes: &[Change], engine: &dyn PolicyEngine, devices: &[DeviceInfo]) -> Result<Preview, DirError> {
        let (base, snap, today) = {
            let s = self.read();
            (s.model.clone(), s.snapshot.clone(), s.today)
        };
        let mut candidate = (*base).clone();
        let changed = candidate.apply(changes)?;
        let errors = candidate.validate();
        let warnings = candidate.warnings();
        if !errors.is_empty() {
            return Ok(Preview {
                valid: false,
                base_generation: snap.generation,
                errors,
                warnings,
                changed,
                membership: vec![],
                policy: PolicyDiff::default(),
            });
        }
        let next = candidate.snapshot(snap.generation + 1, today);
        let membership = membership_changes(&snap, &next);
        let policy = if changed.is_empty() {
            PolicyDiff::default()
        } else {
            diff(devices, &engine.compile_all(&snap, devices), &engine.compile_all(&next, devices))
        };
        Ok(Preview { valid: true, base_generation: snap.generation, errors, warnings, changed, membership, policy })
    }

    /// 그룹 조건식 미리보기. `id`가 있으면 그 그룹의 지금 소속과 비교한다.
    pub fn preview_group(&self, expr: &str, expires_field: Option<&str>, id: Option<&str>) -> GroupPreview {
        let (model, snap, today) = {
            let s = self.read();
            (s.model.clone(), s.snapshot.clone(), s.today)
        };
        let available_attributes: Vec<String> = model
            .users
            .values()
            .flat_map(|u| u.attributes.keys().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let parsed = match Expr::parse(expr) {
            Ok(e) => e,
            Err(error) => {
                return GroupPreview {
                    valid: false,
                    error: Some(error),
                    identifiers: vec![],
                    available_attributes,
                    member_count: 0,
                    members: vec![],
                    added: vec![],
                    removed: vec![],
                    eval_errors: vec![],
                }
            }
        };
        let mut members = Vec::new();
        let mut eval_errors = Vec::new();
        for u in model.users.values() {
            match is_member(&parsed, expires_field, u, today) {
                Ok(true) => members.push(u.sub.clone()),
                Ok(false) => {}
                Err(error) => eval_errors.push(EvalIssue { sub: u.sub.clone(), error }),
            }
        }
        let (added, removed) = match id {
            Some(gid) => {
                let current: BTreeSet<&String> =
                    snap.users.iter().filter(|(_, m)| m.groups.iter().any(|g| g == gid)).map(|(s, _)| s).collect();
                let new: BTreeSet<&String> = members.iter().collect();
                (
                    new.difference(&current).map(|s| s.to_string()).collect(),
                    current.difference(&new).map(|s| s.to_string()).collect(),
                )
            }
            None => (vec![], vec![]),
        };
        eval_errors.truncate(PREVIEW_LIMIT);
        GroupPreview {
            valid: true,
            error: None,
            identifiers: parsed.identifiers(),
            available_attributes,
            member_count: members.len(),
            members: members.into_iter().take(PREVIEW_LIMIT).collect(),
            added,
            removed,
            eval_errors,
        }
    }

    /// 그룹의 지금 소속자.
    pub fn group_members(&self, id: &str) -> Vec<String> {
        self.read().snapshot.users.iter().filter(|(_, m)| m.groups.iter().any(|g| g == id)).map(|(s, _)| s.clone()).collect()
    }

    /// 감사 기록(최근 것부터).
    pub fn audit(&self, offset: usize, limit: usize, kind: Option<&str>, entity_id: Option<&str>) -> Result<(Vec<AuditEntry>, usize), DirError> {
        let db = self.db.lock().unwrap_or_else(|e| e.into_inner());
        let conn = db.conn();
        let filter = "WHERE (?1 IS NULL OR kind = ?1) AND (?2 IS NULL OR entity_id = ?2)";
        let total: i64 = conn.query_row(&format!("SELECT COUNT(*) FROM directory_audit {filter}"), params![kind, entity_id], |r| r.get(0))?;
        let mut stmt = conn.prepare(&format!(
            "SELECT seq, at, actor, generation, kind, entity_id, action, before, after FROM directory_audit {filter}
             ORDER BY seq DESC LIMIT ?3 OFFSET ?4"
        ))?;
        let json = |s: Option<String>| s.and_then(|s| serde_json::from_str(&s).ok());
        let rows = stmt
            .query_map(params![kind, entity_id, limit as i64, offset as i64], |r| {
                Ok(AuditEntry {
                    seq: r.get(0)?,
                    at: r.get(1)?,
                    actor: r.get(2)?,
                    generation: r.get::<_, i64>(3)? as u64,
                    kind: r.get(4)?,
                    entity_id: r.get(5)?,
                    action: r.get(6)?,
                    before: json(r.get(7)?),
                    after: json(r.get(8)?),
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok((rows, total as usize))
    }
}

impl SnapshotSource for DirectoryStore {
    fn snapshot(&self) -> Arc<DirectorySnapshot> {
        self.read().snapshot.clone()
    }
}

/// `Arc<DirectoryStore>`를 그대로 `PolicyService::new`에 넘길 수 있게 한다.
#[derive(Clone)]
pub struct SharedDirectory(pub Arc<DirectoryStore>);

impl SnapshotSource for SharedDirectory {
    fn snapshot(&self) -> Arc<DirectorySnapshot> {
        self.0.snapshot()
    }
}

fn membership_changes(before: &DirectorySnapshot, after: &DirectorySnapshot) -> Vec<MembershipChange> {
    let index = |s: &DirectorySnapshot| {
        let mut m: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (sub, u) in &s.users {
            for g in &u.groups {
                m.entry(g.clone()).or_default().insert(sub.clone());
            }
        }
        m
    };
    let (b, a) = (index(before), index(after));
    let groups: BTreeSet<&String> = b.keys().chain(a.keys()).collect();
    let empty = BTreeSet::new();
    groups
        .into_iter()
        .filter_map(|g| {
            let (old, new) = (b.get(g).unwrap_or(&empty), a.get(g).unwrap_or(&empty));
            let added: Vec<String> = new.difference(old).cloned().collect();
            let removed: Vec<String> = old.difference(new).cloned().collect();
            (!added.is_empty() || !removed.is_empty()).then(|| MembershipChange { group: g.clone(), added, removed })
        })
        .collect()
}

fn load(store: &Store) -> Result<Model, DirError> {
    let mut model = Model::default();
    let mut stmt = store.conn().prepare("SELECT kind, id, data FROM directory_entity")?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)))?;
    for row in rows {
        let (kind, id, data) = row?;
        let corrupt = |message: String| DirError::Corrupt { kind: kind.clone(), id: id.clone(), message };
        let Some(k) = Kind::parse(&kind) else { return Err(corrupt("알 수 없는 종류".into())) };
        let json: Json = serde_json::from_str(&data).map_err(|e| corrupt(e.to_string()))?;
        fn put<T: Entity>(m: &mut Model, json: Json) -> Result<(), String> {
            let v: T = serde_json::from_value(json).map_err(|e| e.to_string())?;
            T::table_mut(m).insert(v.id().to_string(), v);
            Ok(())
        }
        match k {
            Kind::User => put::<User>(&mut model, json),
            Kind::Group => put::<GroupRule>(&mut model, json),
            Kind::Site => put::<Site>(&mut model, json),
            Kind::Subnet => put::<Subnet>(&mut model, json),
            Kind::Service => put::<Service>(&mut model, json),
            Kind::Access => put::<Access>(&mut model, json),
            Kind::EgressNode => put::<EgressNode>(&mut model, json),
            Kind::EgressRule => put::<EgressRule>(&mut model, json),
        }
        .map_err(corrupt)?;
    }
    Ok(model)
}
