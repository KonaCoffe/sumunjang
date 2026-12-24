//! sumunjang 제어 서버.
//!
//! [`mesh_proto::control`] 계약을 구현한다: 기기 등록, 주소 할당, 네트워크 맵 long-poll,
//! 엔드포인트 보고, 로그아웃. 정책은 [`mesh_proto::policy::PolicyProvider`]로 밖에서 받는다.
//!
//! 조립 예
//! ```ignore
//! let store = mesh_store::Store::open("data/mesh.db")?;
//! let verifier = Arc::new(JwksVerifier::fetch(issuer, None, jwks_uri).await?);
//! let control = Control::new(store, ControlConfig::default(), verifier, Arc::new(SameUserOnly))?;
//! control.spawn_sweeper();
//! let relay = mesh_relay::Relay::new(control.clone(), mesh_relay::RelayConfig::default());
//! let app = mesh_control::router(control).merge(mesh_relay::router(relay));
//! ```

mod api;
pub mod config;
mod control;
pub mod db;
mod relay_auth;
pub mod remote;
pub mod rollout;
pub mod sso;

pub use api::router;
pub use config::ControlConfig;
pub use control::{Control, ControlError};
pub use sso::{JwksVerifier, SsoIdentity, SsoVerifier, StaticVerifier, VerifyError};
