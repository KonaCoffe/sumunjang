//! `mesh-policy`: 기준정보 스냅샷 + 기기 목록 → 기기별 [`CompiledPolicy`]. 순수 계산이다.
//!
//! - [`Engine`]: [`PolicyEngine`] 구현. `mesh-directory`가 변경 미리보기와 경로 시뮬레이터에 쓴다.
//! - [`PolicyService`]: [`PolicyProvider`] 구현. `mesh-control`이 기기 맵을 만들 때 쓴다.
//!   스냅샷 세대와 기기 목록이 그대로면 색인을 다시 만들지 않는다.
//!
//! 계산 규칙
//! - 기본 거부: 접근 규칙(`Access`)에 맞는 흐름만 패킷 필터와 피어 목록에 들어간다.
//!   비활성 사용자와 기준정보에 없는 사용자의 기기는 아무것도 받지 못하고 남의 규칙에도 나오지 않는다.
//! - 같은 사용자의 활성 기기끼리는 규칙이 없어도 보고된 원격 접속 포트(`DeviceInfo::remote_port`, TCP) 하나만 연다.
//!   포트를 여는 것뿐이고 로그인은 대상 PC가 따로 확인한다. 태그 기기는 사용자가 없어 해당하지 않는다.
//! - 최고 관리자의 기기(`DeviceInfo::super_admin`)는 규칙이 없어도 모든 활성 기기의 원격 접속 포트에 닿는다.
//! - 출구 경로: 기기에 적용되는(`apply_to`) 규칙만 내려보낸다. `priority`가 먼저, 같으면 긴 접두사.
//!   우선순위가 더 높은 규칙의 접두사에 완전히 덮이는 접두사는 내려보내지 않는다
//!   (WireGuard AllowedIPs는 긴 접두사를 먼저 고르기 때문).
//! - 출구 노드의 `allowed_prefixes` 밖의 규칙은 그 노드를 쓰지 않는다(저장 때도 거부되지만 한 번 더 막는다).
//!   쓸 노드가 하나도 없으면 `via`가 빈 경로를 내려보내 차단하게 한다(장애 시 `direct`인 규칙은 예외).
//! - 장애(서버 감지): 출구 노드 기기의 제어 연결이 끊기면(`DeviceInfo::online == false`) `on_failure`대로
//!   `next`는 죽은 노드를 `via`에서 빼고, `block`은 `via`를 비우고(차단), `direct`는 경로를 빼서 내려보낸다.
//!   출구 노드 쪽 허용(`egress_grants`)은 장애와 무관하게 `via` 전체에 미리 준다. 그래야 기기가 핸드셰이크
//!   실패로 스스로 다음 노드로 넘길 때 그 노드가 바로 받아 준다.
//! - 출구 노드는 경로표에 자기를 둔 기기의 (출발 주소, 목적지 접두사) 조합만 `egress_grants`로 받는다.

mod index;
mod trace;

pub use index::Index;

use mesh_proto::directory::{DirectorySnapshot, PolicyEngine, RouteTrace, SnapshotSource};
use mesh_proto::policy::{CompiledPolicy, DeviceInfo, PolicyProvider};
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

/// 순수 계산 엔진. 상태가 없다.
#[derive(Debug, Clone, Copy, Default)]
pub struct Engine;

impl PolicyEngine for Engine {
    fn compile_all(&self, snapshot: &DirectorySnapshot, devices: &[DeviceInfo]) -> Vec<CompiledPolicy> {
        let ix = Index::build(Arc::new(snapshot.clone()), devices.to_vec());
        (0..devices.len()).map(|i| ix.compile(i)).collect()
    }

    fn trace_route(
        &self,
        snapshot: &DirectorySnapshot,
        devices: &[DeviceInfo],
        device_id: &str,
        dst: IpAddr,
    ) -> Option<RouteTrace> {
        Index::build(Arc::new(snapshot.clone()), devices.to_vec()).trace(device_id, dst)
    }
}

/// [`PolicyProvider`] 구현. 스냅샷은 `source`에서 그때그때 읽는다.
pub struct PolicyService<S: SnapshotSource> {
    source: S,
    cache: Mutex<Option<Cached>>,
}

struct Cached {
    generation: u64,
    fingerprint: u64,
    index: Arc<Index>,
}

impl<S: SnapshotSource> PolicyService<S> {
    pub fn new(source: S) -> Self {
        Self { source, cache: Mutex::new(None) }
    }

    /// 현재 스냅샷과 이 기기 목록으로 만든 색인(같으면 재사용).
    pub fn index(&self, devices: &[DeviceInfo]) -> Arc<Index> {
        let snap = self.source.snapshot();
        let fp = fingerprint(&snap, devices);
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = cache.as_ref() {
            if c.generation == snap.generation && c.fingerprint == fp {
                return c.index.clone();
            }
        }
        let index = Arc::new(Index::build(snap.clone(), devices.to_vec()));
        *cache = Some(Cached { generation: snap.generation, fingerprint: fp, index: index.clone() });
        index
    }

    /// 경로 시뮬레이터. 온라인 여부를 지금 값으로 봐야 하므로 캐시를 쓰지 않는다.
    pub fn trace(&self, devices: &[DeviceInfo], device_id: &str, dst: IpAddr) -> Option<RouteTrace> {
        Index::build(self.source.snapshot(), devices.to_vec()).trace(device_id, dst)
    }
}

impl<S: SnapshotSource> PolicyProvider for PolicyService<S> {
    fn compile_for(&self, device: &DeviceInfo, devices: &[DeviceInfo]) -> CompiledPolicy {
        let ix = self.index(devices);
        match ix.device_index(&device.device_id) {
            Some(i) => ix.compile(i),
            // 목록에 없는 기기는 계산할 근거가 없다. 기본 거부.
            None => CompiledPolicy::default(),
        }
    }

    fn generation(&self) -> u64 {
        self.source.snapshot().generation
    }
}

/// 정책 결과에 영향을 주는 기기 필드만 본다(이름, 키는 결과에 들어가지 않는다).
/// 온라인 여부는 출구 노드 기기 것만 본다. 출구 노드가 끊기면 장애 동작(`on_failure`)이 바뀌기 때문이다.
fn fingerprint(snap: &DirectorySnapshot, devices: &[DeviceInfo]) -> u64 {
    let mut h = DefaultHasher::new();
    devices.len().hash(&mut h);
    for d in devices {
        d.device_id.hash(&mut h);
        d.addresses.hash(&mut h);
        d.user_sub.hash(&mut h);
        d.tags.hash(&mut h);
        d.remote_port.hash(&mut h);
        d.super_admin.hash(&mut h);
        if snap.egress_nodes.iter().any(|n| n.device == d.device_id) {
            d.online.hash(&mut h);
        }
    }
    h.finish()
}
