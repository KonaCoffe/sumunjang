//! sumunjang 중계 서버.
//!
//! - [`router`]: [`mesh_proto::paths::RELAY`]의 WebSocket. P2P가 안 될 때 WireGuard 패킷을 대신 전달한다.
//!   프레임 형식은 [`mesh_proto::relay::Frame`]이다.
//! - [`derp_router`]: `/derp`. 공식 Tailscale 클라이언트용 DERP 호환 중계. 같은 허브를 써서 두 방식의 기기가 서로 닿는다.
//! - [`stun`]: RFC 5389 Binding 요청에 XOR-MAPPED-ADDRESS로 답하는 UDP 서버.
//!
//! 기기 토큰 검증과 "누가 누구에게 보낼 수 있는가"는 [`RelayAuth`]로 밖에서 받는다.
//! 구현은 `mesh-control`이 제공한다(이 crate는 `mesh-control`을 모른다).

pub mod derp;
mod server;
pub mod stun;

pub use derp::derp_router;
pub use server::{router, Relay, RelayConfig, RelayStats};

use mesh_proto::keys::NodeKey;

/// 중계 접속 인증과 전달 허용 판단.
///
/// 두 메서드 모두 패킷 경로에서 불리므로 빨라야 하고 블로킹 I/O를 하면 안 된다.
/// 중계는 `can_send` 결과를 연결마다 [`RelayConfig::allow_cache_ttl`] 동안 기억한다.
pub trait RelayAuth: Send + Sync + 'static {
    /// ClientHello의 (노드 키, 기기 토큰)이 유효한 등록 기기인가.
    fn authenticate(&self, node_key: &NodeKey, device_token: &str) -> bool;

    /// `src`가 `dst`에게 패킷을 보내도 되는가(정책상 `dst`가 `src`의 피어인가).
    fn can_send(&self, src: &NodeKey, dst: &NodeKey) -> bool;

    /// DERP 접속 인증: 노드 개인키 소유는 DERP 핸드셰이크가 증명한다. 여기서는 그 노드 키가
    /// 지금 유효한(만료·로그아웃되지 않은) 등록 기기인지만 본다. 기본은 거부.
    fn authenticate_key(&self, _node_key: &NodeKey) -> bool {
        false
    }
}
