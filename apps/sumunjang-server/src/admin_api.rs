//! 웹 콘솔 전용 관리 API(`/api/v1/console/*`). 기준정보 API(`/api/v1/directory/*`)에 없는 것만 둔다.
//!
//! | 메서드 | 경로 | 내용 |
//! |---|---|---|
//! | GET | `/api/v1/console/summary` | 대시보드 요약 |
//! | GET | `/api/v1/console/devices?offset&limit&q` | 등록 기기(`mesh-control`) + 소유자 이름·출구 노드·사이트 라우터 역할 |
//! | GET | `/api/v1/console/devices/{id}` | 기기 하나 |
//! | DELETE | `/api/v1/console/devices/{id}` | 기기 삭제(주소 반납). 204, 없으면 404 |
//! | POST | `/api/v1/console/users/{sub}/expire` | 사용자의 모든 기기 키를 지금 만료 → `{expired}` |
//! | GET | `/api/v1/console/updates` | 올려 둔 업데이트, 배포 목록, 기기별 상태 |
//! | POST | `/api/v1/console/updates/rollouts` | 배포 시작 `{os, channel, version, device_ids?, spread_secs?}` → 201 |
//! | DELETE | `/api/v1/console/updates/rollouts/{id}` | 배포 중지. 204, 진행 중이 아니면 404 |
//! | GET | `/api/v1/console/remote-audit?offset&limit` | 비밀번호 없는 원격 로그인의 발급·사용·거절 기록(새것 먼저) |
//! | GET | `/api/v1/console/events` | SSE: `ready`, `devices`(온라인 변화), `generation`(기준정보 변경), `unauthorized` |
//!
//! 인증은 기준정보 API와 같은 [`AdminAuth`](관리자 콘솔 토큰, `Authorization: Bearer`). 읽기 전용 관리자는 GET만 쓴다.
//! 형식은 `docs/api/console.md`.

use crate::adapters::IdentityAdmin;
use crate::Server;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use mesh_control::rollout::NewRollout;
use mesh_control::Control;
use mesh_directory::{Actor, AdminAuth, AuthError, DirectoryStore};
use mesh_proto::policy::DeviceInfo;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

#[derive(Clone)]
pub struct ConsoleState {
    pub control: Arc<Control>,
    pub directory: Arc<DirectoryStore>,
    pub auth: Arc<dyn AdminAuth>,
    /// SSE가 상태를 확인하는 간격.
    pub poll: Duration,
    /// 서명된 업데이트 정보가 있는 폴더(`updates.rs`).
    pub updates_dir: std::path::PathBuf,
}

/// 통합 서버의 관리자 토큰 검증으로 묶은 Router.
pub fn router_for(server: &Server) -> Router {
    router(ConsoleState {
        control: server.control.clone(),
        directory: server.directory.clone(),
        auth: Arc::new(IdentityAdmin(server.identity.clone())),
        poll: Duration::from_secs(1),
        updates_dir: server.config.updates_dir(),
    })
}

pub fn router(state: ConsoleState) -> Router {
    Router::new()
        .route("/api/v1/console/summary", get(summary))
        .route("/api/v1/console/devices", get(devices))
        .route("/api/v1/console/devices/:id", get(device).delete(delete_device))
        .route("/api/v1/console/users/:sub/expire", post(expire_user))
        .route("/api/v1/console/updates", get(updates))
        .route("/api/v1/console/updates/rollouts", post(start_rollout))
        .route("/api/v1/console/updates/rollouts/:id", axum::routing::delete(stop_rollout))
        .route("/api/v1/console/remote-audit", get(remote_audit))
        .route("/api/v1/console/events", get(events))
        .with_state(state)
}

// ---- 오류·인증 ----

fn error(status: StatusCode, code: &str, message: &str) -> Response {
    (status, Json(json!({ "code": code, "message": message }))).into_response()
}

async fn admin(s: &ConsoleState, headers: &HeaderMap, write: bool) -> Result<Actor, Response> {
    match s.auth.authenticate(headers).await {
        Ok(a) if write && a.read_only => Err(error(StatusCode::FORBIDDEN, "forbidden", "읽기 전용 관리자는 바꿀 수 없습니다.")),
        Ok(a) => Ok(a),
        Err(AuthError::Unauthenticated) => Err(error(StatusCode::UNAUTHORIZED, "unauthorized", "관리자 로그인이 필요합니다.")),
        Err(AuthError::Forbidden) => Err(error(StatusCode::FORBIDDEN, "forbidden", "관리자 권한이 없습니다.")),
    }
}

// ---- 기기 ----

/// 콘솔이 보는 기기 한 줄.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ConsoleDevice {
    pub device_id: String,
    pub name: String,
    pub addresses: Vec<String>,
    pub os: mesh_proto::control::Os,
    pub user_sub: Option<String>,
    /// 기준정보 사용자의 표시 이름(없으면 null).
    pub user_name: Option<String>,
    /// 기준정보에 있는 사용자가 비활성이면 false. 사용자 없는 태그 기기는 true.
    pub user_active: bool,
    pub tags: Vec<String>,
    pub online: bool,
    /// 이 기기가 출구 노드면 그 노드 ID들.
    pub egress_nodes: Vec<String>,
    /// 이 기기가 라우터인 사이트 ID들.
    pub router_of: Vec<String>,
}

fn console_devices(s: &ConsoleState) -> Vec<ConsoleDevice> {
    let model = s.directory.model();
    let mut out: Vec<ConsoleDevice> = s
        .control
        .devices()
        .into_iter()
        .map(|d: DeviceInfo| {
            let user = d.user_sub.as_ref().and_then(|sub| model.users.get(sub));
            ConsoleDevice {
                egress_nodes: model.egress_nodes.values().filter(|n| n.device == d.device_id).map(|n| n.id.clone()).collect(),
                router_of: model.sites.values().filter(|x| x.router.as_deref() == Some(&d.device_id)).map(|x| x.id.clone()).collect(),
                user_name: user.map(|u| if u.display_name.is_empty() { u.sub.clone() } else { u.display_name.clone() }),
                // 기준정보에 없는 사용자의 기기는 정책을 받지 못한다(기본 거부) → 비활성으로 보인다.
                user_active: match &d.user_sub {
                    Some(_) => user.is_some_and(|u| u.active),
                    None => true,
                },
                device_id: d.device_id,
                name: d.name,
                addresses: d.addresses.iter().map(|a| a.to_string()).collect(),
                os: d.os,
                user_sub: d.user_sub,
                tags: d.tags,
                online: d.online,
            }
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.device_id.cmp(&b.device_id)));
    out
}

#[derive(Deserialize, Default)]
struct PageQuery {
    #[serde(default)]
    offset: usize,
    limit: Option<usize>,
    #[serde(default)]
    q: String,
}

const DEVICE_LIMIT_DEFAULT: usize = 500;
const DEVICE_LIMIT_MAX: usize = 5000;

async fn devices(State(s): State<ConsoleState>, headers: HeaderMap, Query(q): Query<PageQuery>) -> Response {
    if let Err(r) = admin(&s, &headers, false).await {
        return r;
    }
    let limit = q.limit.unwrap_or(DEVICE_LIMIT_DEFAULT).clamp(1, DEVICE_LIMIT_MAX);
    let needle = q.q.trim().to_lowercase();
    let all: Vec<ConsoleDevice> = console_devices(&s)
        .into_iter()
        .filter(|d| {
            needle.is_empty()
                || d.name.to_lowercase().contains(&needle)
                || d.device_id.to_lowercase().contains(&needle)
                || d.user_sub.as_deref().is_some_and(|x| x.to_lowercase().contains(&needle))
                || d.user_name.as_deref().is_some_and(|x| x.to_lowercase().contains(&needle))
                || d.addresses.iter().any(|a| a.contains(&needle))
        })
        .collect();
    let total = all.len();
    let items: Vec<_> = all.into_iter().skip(q.offset).take(limit).collect();
    Json(json!({ "items": items, "total": total, "offset": q.offset, "limit": limit })).into_response()
}

async fn device(State(s): State<ConsoleState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if let Err(r) = admin(&s, &headers, false).await {
        return r;
    }
    match console_devices(&s).into_iter().find(|d| d.device_id == id) {
        Some(d) => Json(d).into_response(),
        None => error(StatusCode::NOT_FOUND, "not_found", "기기를 찾을 수 없습니다."),
    }
}

async fn delete_device(State(s): State<ConsoleState>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    let actor = match admin(&s, &headers, true).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    match s.control.remove_device(&id) {
        Ok(true) => {
            tracing::info!(device = %id, admin = %actor.id, "콘솔에서 기기 삭제");
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(false) => error(StatusCode::NOT_FOUND, "not_found", "기기를 찾을 수 없습니다."),
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, "internal", &e.to_string()),
    }
}

async fn expire_user(State(s): State<ConsoleState>, headers: HeaderMap, Path(sub): Path<String>) -> Response {
    let actor = match admin(&s, &headers, true).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    match s.control.expire_user(&sub) {
        Ok(n) => {
            tracing::info!(user = %sub, expired = n, admin = %actor.id, "콘솔에서 사용자 기기 만료");
            Json(json!({ "expired": n })).into_response()
        }
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, "internal", &e.to_string()),
    }
}

// ---- 원격 로그인 감사 ----

async fn remote_audit(State(s): State<ConsoleState>, headers: HeaderMap, Query(q): Query<PageQuery>) -> Response {
    if let Err(r) = admin(&s, &headers, false).await {
        return r;
    }
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    match s.control.remote_audit(q.offset, limit) {
        Ok((items, total)) => {
            let model = s.directory.model();
            let items: Vec<_> = items
                .into_iter()
                .map(|a| {
                    let name = model.users.get(&a.user_sub).map(|u| u.display_name.clone()).filter(|n| !n.is_empty());
                    let mut v = json!(a);
                    v["user_name"] = json!(name);
                    v
                })
                .collect();
            Json(json!({ "items": items, "total": total, "offset": q.offset, "limit": limit })).into_response()
        }
        Err(e) => e.into_response(),
    }
}

// ---- 중앙 배포 ----

async fn updates(State(s): State<ConsoleState>, headers: HeaderMap) -> Response {
    if let Err(r) = admin(&s, &headers, false).await {
        return r;
    }
    let available = crate::updates::available(&s.updates_dir).await;
    match s.control.update_overview() {
        Ok((rollouts, devices)) => Json(json!({ "available": available, "rollouts": rollouts, "devices": devices })).into_response(),
        Err(e) => e.into_response(),
    }
}

async fn start_rollout(State(s): State<ConsoleState>, headers: HeaderMap, body: Result<Json<NewRollout>, JsonRejection>) -> Response {
    let actor = match admin(&s, &headers, true).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let new = match body {
        Ok(Json(b)) => b,
        Err(e) => return error(StatusCode::BAD_REQUEST, "bad_request", &e.body_text()),
    };
    // 관리자가 본 버전이 지금 올려 둔 것과 다르면 모든 기기가 실패하므로 여기서 막는다.
    let placed = crate::updates::available(&s.updates_dir).await.into_iter().find(|a| a.os == new.os && a.channel == new.channel);
    match placed {
        None => return error(StatusCode::CONFLICT, "no_update", "이 OS·채널에 올려 둔 업데이트가 없습니다."),
        Some(a) if a.version != new.version => {
            return error(StatusCode::CONFLICT, "version_changed", &format!("올려 둔 업데이트는 {}입니다. 새로 고친 뒤 다시 시작하세요.", a.version))
        }
        Some(a) if a.expired => return error(StatusCode::CONFLICT, "expired", "올려 둔 업데이트의 서명 기한이 지났습니다."),
        Some(_) => {}
    }
    match s.control.start_rollout(new, &actor.id) {
        Ok(r) => (StatusCode::CREATED, Json(r)).into_response(),
        Err(e) => e.into_response(),
    }
}

async fn stop_rollout(State(s): State<ConsoleState>, headers: HeaderMap, Path(id): Path<u64>) -> Response {
    let actor = match admin(&s, &headers, true).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    match s.control.stop_rollout(id, &actor.id) {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => error(StatusCode::NOT_FOUND, "not_found", "진행 중인 배포가 아닙니다."),
        Err(e) => e.into_response(),
    }
}

// ---- 요약 ----

async fn summary(State(s): State<ConsoleState>, headers: HeaderMap) -> Response {
    if let Err(r) = admin(&s, &headers, false).await {
        return r;
    }
    let model = s.directory.model();
    let devs = s.control.devices();
    let online: BTreeMap<&str, (&str, bool)> = devs.iter().map(|d| (d.device_id.as_str(), (d.name.as_str(), d.online))).collect();
    let egress_nodes: Vec<_> = model
        .egress_nodes
        .values()
        .map(|n| {
            let d = online.get(n.device.as_str());
            json!({
                "id": n.id,
                "device": n.device,
                "device_name": d.map(|x| x.0),
                "registered": d.is_some(),
                "online": d.is_some_and(|x| x.1),
                "allowed_prefixes": n.allowed_prefixes.iter().map(|p| p.to_string()).collect::<Vec<_>>(),
                "rules": model.egress_rules.values().filter(|r| r.via.contains(&n.id)).count(),
                "description": n.description,
            })
        })
        .collect();
    let recent = match s.directory.audit(0, 8, None, None) {
        Ok((v, _)) => v,
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, "internal", &e.to_string()),
    };
    Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "generation": s.directory.generation(),
        "devices": { "total": devs.len(), "online": devs.iter().filter(|d| d.online).count() },
        "users": { "total": model.users.len(), "active": model.users.values().filter(|u| u.active).count() },
        "counts": {
            "groups": model.groups.len(),
            "sites": model.sites.len(),
            "subnets": model.subnets.len(),
            "services": model.services.len(),
            "access": model.access.len(),
            "egress_rules": model.egress_rules.len(),
        },
        "egress_nodes": egress_nodes,
        "warnings": s.directory.warnings(),
        "recent": recent,
    }))
    .into_response()
}

// ---- 실시간(SSE) ----

struct Watch {
    s: ConsoleState,
    headers: HeaderMap,
    started: bool,
    generation: u64,
    version: u64,
    seen: BTreeMap<String, (String, bool)>,
    queue: VecDeque<Event>,
    ticks: u64,
    done: bool,
}

/// 인증을 다시 확인하는 간격(틱 수). 토큰이 만료되면 `unauthorized`를 보내고 끊는다.
const REAUTH_TICKS: u64 = 30;

impl Watch {
    fn snapshot(&self) -> BTreeMap<String, (String, bool)> {
        self.s.control.devices().into_iter().map(|d| (d.device_id, (d.name, d.online))).collect()
    }

    fn counts(m: &BTreeMap<String, (String, bool)>) -> (usize, usize) {
        (m.len(), m.values().filter(|x| x.1).count())
    }

    /// 바뀐 것을 큐에 넣는다.
    fn diff(&mut self) {
        let generation = self.s.directory.generation();
        if generation != self.generation {
            self.generation = generation;
            self.queue.push_back(json_event("generation", &json!({ "generation": generation })));
        }
        let version = self.s.control.version();
        if version != self.version {
            self.version = version;
            let now = self.snapshot();
            let changed: Vec<_> = now
                .iter()
                .filter(|(id, v)| self.seen.get(*id) != Some(v))
                .map(|(id, (name, online))| json!({ "device_id": id, "name": name, "online": online }))
                .collect();
            let removed: Vec<_> = self.seen.keys().filter(|id| !now.contains_key(*id)).cloned().collect();
            if !changed.is_empty() || !removed.is_empty() {
                let (total, online) = Self::counts(&now);
                self.queue.push_back(json_event(
                    "devices",
                    &json!({ "total": total, "online": online, "changed": changed, "removed": removed }),
                ));
            }
            self.seen = now;
        }
    }
}

fn json_event(name: &str, v: &serde_json::Value) -> Event {
    Event::default().event(name).data(v.to_string())
}

async fn events(State(s): State<ConsoleState>, headers: HeaderMap) -> Response {
    if let Err(r) = admin(&s, &headers, false).await {
        return r;
    }
    let poll = s.poll;
    let w = Watch {
        s,
        headers,
        started: false,
        generation: 0,
        version: 0,
        seen: BTreeMap::new(),
        queue: VecDeque::new(),
        ticks: 0,
        done: false,
    };
    let stream = futures_util::stream::unfold(w, move |mut w| async move {
        loop {
            if let Some(e) = w.queue.pop_front() {
                return Some((Ok::<_, std::convert::Infallible>(e), w));
            }
            if w.done {
                return None;
            }
            if !w.started {
                w.started = true;
                w.generation = w.s.directory.generation();
                w.version = w.s.control.version();
                w.seen = w.snapshot();
                let (total, online) = Watch::counts(&w.seen);
                w.queue.push_back(json_event(
                    "ready",
                    &json!({ "generation": w.generation, "devices": { "total": total, "online": online } }),
                ));
                continue;
            }
            tokio::time::sleep(poll).await;
            w.ticks += 1;
            if w.ticks % REAUTH_TICKS == 0 && w.s.auth.authenticate(&w.headers).await.is_err() {
                w.done = true;
                w.queue.push_back(json_event("unauthorized", &json!({})));
                continue;
            }
            w.diff();
        }
    });
    Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15))).into_response()
}

#[cfg(test)]
mod tests;
