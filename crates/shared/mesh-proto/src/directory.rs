//! 기준정보 스냅샷: `mesh-directory`가 만들고 `mesh-policy`가 읽는다.
//!
//! 두 모듈은 서로 의존하지 않는다. `mesh-directory`는 [`SnapshotSource`]를 구현하고,
//! `mesh-policy`는 [`PolicyEngine`]을 구현한다. 통합 바이너리가 둘을 잇는다.
//!
//! 스냅샷은 계산용으로 풀어 둔 형태다. 그룹 조건식은 이미 평가되어 사용자별 소속 그룹으로 들어 있다.

use crate::control::DeviceId;
use crate::policy::{CompiledPolicy, DeviceInfo, OnFailure, PortRange, Proto};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

/// 정책 계산에 필요한 기준정보 전체. 바뀔 때마다 `generation`이 올라간다.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectorySnapshot {
    pub generation: u64,
    /// SSO `sub` → 상태와 소속 그룹. 여기에 없는 사용자의 기기는 아무 권한도 얻지 못한다(기본 거부).
    #[serde(default)]
    pub users: BTreeMap<String, UserMembership>,
    #[serde(default)]
    pub subnets: Vec<SubnetDef>,
    #[serde(default)]
    pub services: Vec<ServiceDef>,
    #[serde(default)]
    pub access: Vec<AccessDef>,
    #[serde(default)]
    pub egress_nodes: Vec<EgressNodeDef>,
    #[serde(default)]
    pub egress_rules: Vec<EgressRuleDef>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserMembership {
    /// 비활성 사용자의 기기는 모든 규칙에서 빠진다.
    pub active: bool,
    pub groups: Vec<String>,
}

/// 규칙의 "누가"(접근 규칙의 `from`, 출구 규칙의 `apply_to`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Selector {
    /// 활성 사용자의 기기와 태그 기기 전부.
    All,
    Group { id: String },
    Tag { tag: String },
    Device { id: DeviceId },
    User { sub: String },
}

/// 접근 규칙의 "어디로".
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AccessTarget {
    Group { id: String },
    Tag { tag: String },
    Device { id: DeviceId },
    User { sub: String },
    /// 서비스의 프로토콜과 포트가 규칙의 것보다 우선한다.
    Service { id: String },
    /// 사이트 라우터를 거쳐 닿는 서브넷.
    Subnet { id: String },
    /// 사이트의 모든 서브넷.
    Site { id: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubnetDef {
    pub id: String,
    pub site_id: String,
    pub cidr: IpNet,
    /// 사이트 라우터 기기. 없으면 이 서브넷으로는 갈 수 없다.
    #[serde(default)]
    pub router: Option<DeviceId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ServiceHost {
    /// 메시 기기 자체가 서비스를 연다.
    Device { id: DeviceId },
    /// 사이트 서브넷 안의 주소. 그 서브넷의 라우터를 거친다.
    Address { addr: IpAddr },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceDef {
    pub id: String,
    #[serde(default)]
    pub name: String,
    /// ssh, sftp, rdp, vnc, sumunjang-remote, http, https, custom.
    pub kind: String,
    pub host: ServiceHost,
    pub proto: Proto,
    pub port: u16,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessDef {
    pub id: String,
    pub from: Vec<Selector>,
    pub to: Vec<AccessTarget>,
    #[serde(default = "any_proto")]
    pub proto: Proto,
    /// 비어 있으면 모든 포트.
    #[serde(default)]
    pub ports: Vec<PortRange>,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressNodeDef {
    pub id: String,
    /// 출구 역할을 하는 기기.
    pub device: DeviceId,
    /// 내보낼 때 SNAT 할지.
    #[serde(default = "yes")]
    pub nat: bool,
    /// 이 노드로 보낼 수 있는 목적지의 상한. 출구 규칙의 `match`는 이 안에 있어야 한다.
    pub allowed_prefixes: Vec<IpNet>,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressRuleDef {
    pub id: String,
    /// 작을수록 먼저 본다.
    pub priority: i32,
    #[serde(rename = "match")]
    pub matches: Vec<IpNet>,
    /// 출구 노드 ID([`EgressNodeDef::id`]) 순서. 앞이 우선.
    pub via: Vec<String>,
    pub apply_to: Vec<Selector>,
    #[serde(default)]
    pub on_failure: OnFailure,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub description: String,
}

fn yes() -> bool {
    true
}

fn any_proto() -> Proto {
    Proto::Any
}

/// `mesh-directory`가 현재 스냅샷을 내주는 창구.
pub trait SnapshotSource: Send + Sync + 'static {
    fn snapshot(&self) -> Arc<DirectorySnapshot>;
}

/// `mesh-policy`가 구현하는 순수 계산. `mesh-directory`는 변경 미리보기와 경로 시뮬레이터에 쓴다.
pub trait PolicyEngine: Send + Sync + 'static {
    /// 모든 기기의 정책. 결과 순서는 `devices` 순서와 같다.
    fn compile_all(&self, snapshot: &DirectorySnapshot, devices: &[DeviceInfo]) -> Vec<CompiledPolicy>;

    /// "이 기기에서 이 주소는 어디로 가나?" 기기가 없으면 `None`.
    fn trace_route(
        &self,
        snapshot: &DirectorySnapshot,
        devices: &[DeviceInfo],
        device_id: &str,
        dst: IpAddr,
    ) -> Option<RouteTrace>;
}

/// 경로 시뮬레이터 결과.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteTrace {
    pub device_id: DeviceId,
    pub dst: IpAddr,
    pub generation: u64,
    /// 목적지 접두사가 맞은 출구 규칙들을 평가 순서(우선순위, 긴 접두사)대로.
    pub rules: Vec<TraceRule>,
    /// 지금 상태(기기 온라인 여부)에서의 결정.
    pub decision: RouteDecision,
    /// 선택된 규칙의 출구 노드 순서와 각 노드가 죽었을 때 일어나는 일.
    #[serde(default)]
    pub fallback: Vec<FallbackStep>,
    /// 목적지가 메시 기기 주소이거나 접근 규칙의 서브넷이면 그 판정.
    #[serde(default)]
    pub mesh: Option<MeshReach>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceRule {
    pub rule_id: String,
    pub priority: i32,
    /// 목적지와 맞은 가장 긴 접두사.
    pub matched_prefix: IpNet,
    pub outcome: TraceOutcome,
    /// 사람이 읽는 이유.
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceOutcome {
    /// 이 규칙이 이겼다.
    Selected,
    /// 꺼진 규칙.
    Disabled,
    /// 이 기기(사용자 그룹, 태그)에 적용되지 않는다.
    NotApplied,
    /// 더 앞선 규칙이 이겼다.
    Lost,
    /// 쓸 수 있는 출구 노드가 없다(정의 누락, 허용 범위 밖, 자기 자신).
    NoUsableNode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RouteDecision {
    /// 기기의 원래 인터넷으로 나간다.
    Direct { reason: String },
    /// 출구 노드로 나간다.
    Via { rule_id: String, node_id: String, device_id: DeviceId, snat: bool, reason: String },
    /// 차단.
    Blocked { rule_id: String, reason: String },
    /// 메시 안의 목적지(기기 주소 또는 서브넷 경로).
    Mesh { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FallbackStep {
    pub node_id: String,
    #[serde(default)]
    pub device_id: Option<DeviceId>,
    pub online: bool,
    /// 이 노드까지 모두 죽었을 때 일어나는 일.
    pub on_down: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshReach {
    /// 목적지를 가진 기기(또는 서브넷 라우터).
    pub peer: DeviceId,
    pub allowed: bool,
    pub reason: String,
}
