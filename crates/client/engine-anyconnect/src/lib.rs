//! AnyConnect 호환 SSL VPN 엔진(Cisco ASA/FTD, ocserv 게이트웨이).
//!
//! 공개 문서(IETF 개인 초안 draft-mavrogiannopoulos-openconnect, openconnect의 프로토콜 설명 페이지)를 보고
//! 새로 썼다. openconnect(LGPL)·sing-openconnect(GPL) 코드는 옮겨 오지 않았고, 외부 바이너리도 부르지 않는다.
//!
//! - [`auth`]: XML 로그인(`config-auth`). 그룹 선택, 아이디·비밀번호, 2단계 토큰. SAML은 알아보고 거절한다.
//! - [`http`]: 로그인 POST와 `CONNECT /CSCOSSLC/tunnel`에 쓰는 최소 HTTP/1.1(TLS 위).
//! - [`tls`]: 서버 인증서 검증. 시스템 신뢰 저장소, 또는 프로필에 고정한 SHA-256 지문. 검증을 끄는 길은 없다.
//! - [`cstp`]: `X-CSTP-*` 머리말 해석과 CSTP 프레임(`STF\x01`).
//! - [`plan`]: 받은 분할 경로·DNS를 규칙표에 낼 접두사와 split DNS로 바꾼다(0/0을 설치하지 않는다).
//! - [`nat`]: 어댑터를 함께 쓸 때 출발지 주소를 게이트웨이가 준 주소로 바꾸는 작은 SNAT.
//! - [`engine`]: 런타임. 로그인 → 터널 → 패킷 왕복, DPD·keepalive, 끊기면 다시 연결.
//! - [`profile`]: 프로필 보관(비밀 없음)과 비밀번호(금고, `mesh_vault::Vault`).
//!
//! OS 경로·DNS는 이 crate가 바꾸지 않는다. 엔진은 원하는 접두사·주소·DNS만 내고, `mesh-agent`가 규칙표로 합쳐 적용한다.
//! DTLS는 아직 없다(TLS 위 CSTP만). 자세한 한계는 `docs/client-agent.md` 12장.

pub mod auth;
pub mod cstp;
pub mod engine;
pub mod http;
/// 출발지 바꾸기는 다른 사용자 VPN 엔진과 함께 쓴다(`engine_mesh::snat`).
pub use engine_mesh::snat as nat;
pub mod plan;
pub mod profile;
pub mod tls;
#[cfg(feature = "fake-gateway")]
pub mod testgw;

pub use engine::{AcEngine, AcRuntimeConfig, AcState, AcStatus};
pub use profile::{AcImport, AcProfile, AcStore};

/// 다시 시도해도 고쳐지지 않는 실패와 그렇지 않은 실패를 나눈다.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AcError {
    /// 게이트웨이가 로그인을 거절했다. 다시 시도하면 계정이 잠길 수 있으므로 멈춘다.
    #[error("게이트웨이가 로그인을 거절했습니다{0}")]
    AuthRefused(String),
    #[error("2단계 토큰이 필요합니다{0}. 연결 요청에 토큰(otp)을 함께 보내세요")]
    NeedToken(String),
    #[error("게이트웨이가 아이디·비밀번호·토큰 밖의 입력({0})을 요구합니다. 아직 지원하지 않습니다")]
    MoreInput(String),
    #[error("게이트웨이가 SAML(SSO) 로그인을 요구합니다. 아직 지원하지 않습니다")]
    SamlUnsupported,
    #[error("로그인 그룹을 골라야 합니다. 프로필의 group에 다음 중 하나를 적으세요: {0}")]
    GroupRequired(String),
    #[error("서버 인증서를 믿을 수 없습니다: {0}")]
    Certificate(String),
    #[error("AnyConnect 게이트웨이처럼 답하지 않습니다: {0}")]
    NotAnyConnect(String),
    #[error("게이트웨이가 로그인 단계를 끝내지 않습니다")]
    LoginLoop,
    #[error("{0}")]
    Routes(String),
    #[error("설정 오류: {0}")]
    Config(String),
    /// 네트워크 오류 등 다시 시도할 만한 것.
    #[error("{0}")]
    Transient(String),
    /// 세션 쿠키가 더는 통하지 않는다(다시 로그인).
    #[error("세션이 끝났습니다: {0}")]
    SessionExpired(String),
}

impl AcError {
    /// 다시 시도하지 않을 실패인가.
    pub fn is_fatal(&self) -> bool {
        !matches!(self, AcError::Transient(_) | AcError::SessionExpired(_))
    }
}

/// 엔진 ID(`ac:<이름>`).
pub fn engine_id(name: &str) -> String {
    format!("ac:{name}")
}
