//! sumunjang의 공통 계약.
//!
//! 서버 모듈(`mesh-control`, `mesh-relay`, `mesh-policy`, `mesh-directory`)과
//! 클라이언트(`mesh-agent`)가 이 crate의 타입만으로 서로 맞물린다. 모듈끼리 직접 의존하지 않는다.
//!
//! - [`control`]: 기기 등록, 네트워크 맵(long-poll), 엔드포인트 보고. HTTPS + JSON.
//! - [`policy`]: `mesh-policy`가 계산해 `mesh-control`이 기기에 내려주는 결과와, 둘을 잇는 trait.
//! - [`directory`]: `mesh-directory`가 만들고 `mesh-policy`가 읽는 기준정보 스냅샷과 계산 trait.
//! - [`desk`]: `mesh-desk`가 계산하는 원격 데스크톱 카탈로그(`GET /api/v1/me/desk`).
//! - [`prefs`]: 사용자별 개인 설정(`/api/v1/me/prefs/{kind}`). 앱이 여러 기기에서 맞춘다.
//! - [`relay`]: P2P가 안 될 때 쓰는 중계 프레임(바이너리).
//! - [`keys`]: WireGuard 공개키 표현.
//! - [`update`]: 서명된 자체 업데이트 정보(`GET /api/v1/updates/{os}/{channel}`)와 중앙 배포 신호.
//!
//! 바꿀 때 규칙: 필드를 지우거나 뜻을 바꾸지 않는다. 새 필드는 `#[serde(default)]`로 더한다.
//! 호환이 깨지는 변경은 [`PROTOCOL_VERSION`]을 올린다.

pub mod control;
pub mod desk;
pub mod directory;
pub mod keys;
pub mod policy;
pub mod prefs;
pub mod relay;
pub mod remote;
pub mod update;

/// 제어 프로토콜 버전. 등록 요청에 실어 보내고, 서버는 지원하지 않는 버전을 거절한다.
pub const PROTOCOL_VERSION: u32 = 1;

/// API 경로. 콘솔과 클라이언트가 함께 쓰는 `/api/v1` 아래에 둔다.
pub mod paths {
    pub const REGISTER: &str = "/api/v1/mesh/register";
    pub const MAP: &str = "/api/v1/mesh/map";
    pub const ENDPOINTS: &str = "/api/v1/mesh/endpoints";
    /// 업데이트 상태 보고와 배포 신호 확인. 기기 토큰으로 부른다.
    pub const UPDATE: &str = "/api/v1/mesh/update";
    pub const LOGOUT: &str = "/api/v1/mesh/logout";
    /// 원격 호스트 상태 보고([`crate::remote::RemoteHostReport`], 기기 토큰).
    pub const REMOTE_HOST: &str = "/api/v1/mesh/remote-host";
    /// 원격 로그인 허가를 한 번 쓴다([`crate::remote::RedeemRequest`], 기기 토큰).
    pub const REMOTE_REDEEM: &str = "/api/v1/mesh/remote-host/redeem";
    /// 원격 로그인 허가를 받는다([`crate::remote::GrantRequest`], SSO access token).
    pub const REMOTE_GRANTS: &str = "/api/v1/me/remote/grants";
    /// 중계: TLS 위 WebSocket(바이너리 메시지 하나 = [`crate::relay::Frame`] 하나).
    pub const RELAY: &str = "/api/v1/mesh/relay";
    /// 원격 데스크톱 카탈로그. 기기 토큰으로 부른다.
    pub const ME_DESK: &str = "/api/v1/me/desk";
    /// 사용자별 개인 설정 접두사. 전체 경로는 `{ME_PREFS}/{kind}`. SSO access token으로 부른다.
    pub const ME_PREFS: &str = "/api/v1/me/prefs";
    /// 서명된 업데이트 정보 접두사. 전체 경로는 `{UPDATES}/{os}/{channel}`. 인증 없이 부른다(서명이 내용을 지킨다).
    pub const UPDATES: &str = "/api/v1/updates";
}
