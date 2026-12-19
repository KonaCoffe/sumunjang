//! `mesh-desk`: 원격 데스크톱 카탈로그(설계 3.7, 3.10).
//!
//! 수단은 Sumunjang Remote(`term-remote`), RDP, VNC다. 대상의 메시 IP로 바로 붙으므로 서버가 할 일은
//! "이 기기에서 어느 대상에 어떤 수단으로 붙을 수 있나"를 알려 주는 것뿐이다.
//!
//! 계산 규칙
//! - 후보는 기준정보의 Service 중 원격 데스크톱 종류(`sumunjang-remote`, `rdp`, `vnc`)다.
//! - 판정은 다시 하지 않고 `mesh-policy` 결과를 그대로 쓴다: 대상 기기(사이트 장비면 사이트 라우터)의
//!   [`CompiledPolicy::packet_filter`]가 호출 기기의 주소에서 그 서비스 주소·프로토콜·포트로 오는 패킷을
//!   허용할 때만 카탈로그에 넣는다. 그래서 카탈로그와 실제 통신 가능 여부가 어긋나지 않는다.
//! - 기본 거부: 정책 결과가 없거나(목록에 없는 기기, 비활성 사용자) 규칙에 맞지 않으면 넣지 않는다.
//!
//! 다른 서버 모듈에 의존하지 않는다. 기기 인증과 기기 목록은 [`DeskBackend`], 정책은
//! [`PolicyProvider`], 기준정보는 [`SnapshotSource`]로 받고, 조립은 `apps/sumunjang-server`가 한다.

use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use mesh_proto::control::{error_codes, ApiError, DeviceId};
use mesh_proto::desk::{DeskCatalog, DeskMethod, DeskTarget};
use mesh_proto::directory::{DirectorySnapshot, ServiceHost, SnapshotSource};
use mesh_proto::policy::{CompiledPolicy, DeviceInfo, PolicyProvider, Proto};
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;

/// 호출 기기의 정책 결과로 원격 데스크톱 카탈로그를 계산한다.
/// `caller`가 `devices`에 없으면 `None`(호출자는 401로 다룬다).
pub fn catalog(
    snapshot: &DirectorySnapshot,
    devices: &[DeviceInfo],
    caller: &str,
    policy: &dyn PolicyProvider,
) -> Option<DeskCatalog> {
    let me = devices.iter().find(|d| d.device_id == caller)?;
    let my_addrs: Vec<IpAddr> = me.addresses.iter().map(|n| n.addr()).collect();
    let mut seen = BTreeSet::new();
    let mut targets = Vec::new();

    for svc in &snapshot.services {
        let Some(method) = DeskMethod::from_service_kind(&svc.kind) else { continue };
        // (정책을 볼 기기, 접속 주소, 메시 기기 ID)
        let (host, address, device_id) = match &svc.host {
            ServiceHost::Device { id } => {
                let Some(d) = devices.iter().find(|d| &d.device_id == id) else { continue };
                let Some(addr) = primary_address(d) else { continue };
                (d, addr, Some(d.device_id.clone()))
            }
            ServiceHost::Address { addr } => {
                let Some(r) = router_for(snapshot, devices, *addr) else { continue };
                (r, *addr, None)
            }
        };
        if host.device_id == me.device_id {
            continue;
        }
        let compiled = policy.compile_for(host, devices);
        if !allows(&compiled, &my_addrs, address, svc.proto, svc.port) {
            continue;
        }
        if !seen.insert((svc.id.clone(), address, svc.port)) {
            continue;
        }
        targets.push(DeskTarget {
            service_id: svc.id.clone(),
            name: if svc.name.is_empty() { host.name.clone() } else { svc.name.clone() },
            method,
            address,
            port: svc.port,
            proto: svc.proto,
            device_id,
            device_name: host.name.clone(),
            os: Some(host.os),
            online: host.online,
            description: svc.description.clone(),
        });
    }
    targets.sort_by(|a, b| (&a.name, a.method, &a.service_id).cmp(&(&b.name, b.method, &b.service_id)));
    Some(DeskCatalog { generation: snapshot.generation, device_id: me.device_id.clone(), targets })
}

/// 접속에 쓸 메시 주소. IPv4가 있으면 IPv4.
fn primary_address(d: &DeviceInfo) -> Option<IpAddr> {
    d.addresses.iter().map(|n| n.addr()).find(IpAddr::is_ipv4).or_else(|| d.addresses.first().map(|n| n.addr()))
}

/// 사이트 장비 주소를 품는 서브넷 중 가장 긴 것의 라우터 기기(`mesh-policy`와 같은 규칙).
fn router_for<'a>(snapshot: &DirectorySnapshot, devices: &'a [DeviceInfo], addr: IpAddr) -> Option<&'a DeviceInfo> {
    let id = snapshot
        .subnets
        .iter()
        .filter(|s| s.cidr.contains(&addr) && s.router.is_some())
        .max_by_key(|s| s.cidr.prefix_len())?
        .router
        .as_deref()?;
    devices.iter().find(|d| d.device_id == id)
}

/// 대상의 들어오는 방향 허용 규칙이 (출발 주소 중 하나 → `dst`:`port`/`proto`)를 허용하는가.
fn allows(compiled: &CompiledPolicy, src: &[IpAddr], dst: IpAddr, proto: Proto, port: u16) -> bool {
    compiled.packet_filter.iter().any(|r| {
        let proto_ok = r.proto == Proto::Any || r.proto == proto;
        let port_ok = !matches!(proto, Proto::Tcp | Proto::Udp)
            || r.ports.is_empty()
            || r.ports.iter().any(|p| p.contains(port));
        proto_ok
            && port_ok
            && r.dst.iter().any(|n| n.contains(&dst))
            && r.src.iter().any(|n| src.iter().any(|a| n.contains(a)))
    })
}

// ---- HTTP ----

/// 기기 인증 실패. 응답은 제어 API와 같은 [`ApiError`] 모양이다.
#[derive(Debug, Clone)]
pub struct DeskAuthError {
    pub status: u16,
    pub code: String,
    pub message: String,
}

/// 기기 인증과 기기 목록. 통합 서버가 `mesh-control`로 구현한다.
pub trait DeskBackend: Send + Sync + 'static {
    /// 기기 토큰 → 기기 ID.
    fn authenticate(&self, device_token: &str) -> Result<DeviceId, DeskAuthError>;
    /// 등록된 활성 기기 전부(정책 계산 입력과 같은 목록).
    fn devices(&self) -> Vec<DeviceInfo>;
}

#[derive(Clone)]
pub struct DeskState {
    pub backend: Arc<dyn DeskBackend>,
    pub snapshot: Arc<dyn SnapshotSource>,
    pub policy: Arc<dyn PolicyProvider>,
}

/// `GET /api/v1/me/desk`. 기기 토큰(`Authorization: Bearer`)으로 부른다.
pub fn router(state: DeskState) -> Router {
    Router::new().route(mesh_proto::paths::ME_DESK, get(me_desk)).with_state(state)
}

fn api_error(status: u16, code: &str, message: &str) -> Response {
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (status, Json(ApiError { code: code.to_string(), message: message.to_string() })).into_response()
}

async fn me_desk(State(s): State<DeskState>, headers: HeaderMap) -> Response {
    let Some(token) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
        .map(str::trim)
        .filter(|t| !t.is_empty())
    else {
        return api_error(401, error_codes::UNAUTHORIZED, "Bearer 토큰이 필요합니다");
    };
    let id = match s.backend.authenticate(token) {
        Ok(id) => id,
        Err(e) => return api_error(e.status, &e.code, &e.message),
    };
    let devices = s.backend.devices();
    let snap = s.snapshot.snapshot();
    match catalog(&snap, &devices, &id, s.policy.as_ref()) {
        Some(c) => {
            let mut res = Json(c).into_response();
            // 정책이 바뀌면 내용이 달라진다. 중간 캐시에 남기지 않는다.
            res.headers_mut().insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
            res
        }
        // 인증은 됐지만 활성 기기 목록에 없다(만료 처리 중 등). 근거가 없으니 거부한다.
        None => api_error(401, error_codes::UNAUTHORIZED, "기기를 찾을 수 없습니다"),
    }
}

#[cfg(test)]
mod tests;
