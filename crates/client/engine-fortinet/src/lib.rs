//! FortiGate(Fortinet SSL VPN) 엔진. 외부 바이너리(openfortivpn, pppd 등) 없이 순수 Rust로 붙는다.
//!
//! - [`gateway`]: HTTPS 로그인(아이디·비밀번호, 2단계 토큰), 세션 쿠키, 터널 설정 XML, 터널 열기, 로그아웃
//! - [`ppp`]: 터널 프레임 머리, HDLC 주소·제어 필드, LCP·IPCP 협상(입출력 없는 순수 코드)
//! - [`tls`]: 인증서 검증(OS 신뢰 저장소, 또는 프로필에 고정한 SHA-256 지문). 검증을 끄는 선택은 없다
//! - [`plan`]: 게이트웨이 경로·DNS를 규칙표 접두사와 split DNS로(0/0은 넣지 않는다)
//! - [`engine`]: 런타임(패킷 옮기기, 기본 거부, LCP Echo, 다시 연결)
//!
//! OS 경로·DNS는 바꾸지 않는다. `mesh-agent`가 규칙표(설계 4.2)에 넣어 적용한다.
//! 근거: 공개 프로토콜 설명과 실제 FortiGate에서 확인한 로그인 흐름. GPL 코드(openfortivpn)는 옮기지 않았다.

pub mod engine;
pub mod error;
/// 시험용 가짜 FortiGate. 제품 코드는 쓰지 않는다.
pub mod fake;
pub mod gateway;
pub mod plan;
pub mod ppp;
pub mod tls;

pub use engine::{Established, FortiEngine, FortiParams, FortiPhase, FortiStatus, Timings};
pub use error::FortiError;
pub use gateway::Credentials;
pub use plan::{RouteOptions, TunnelPlan};
pub use tls::{probe_server_cert, CertPin, ProbedCert, Trust};
