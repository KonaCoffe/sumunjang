//! `mesh-directory`: 기준정보의 저장, 검증, 감사, JSON API.
//!
//! - [`dsl`]: 그룹 규칙 조건식(파서, 평가기, 오류 위치).
//! - [`model`]: 엔티티, 변경 적용, 전체 검증(CIDR, 참조, 출구 노드 허용 범위), 경고(겹침, 덮임).
//! - [`store`]: `mesh-store` 영구 저장, 세대, 감사 기록, 스냅샷([`mesh_proto::directory::SnapshotSource`]),
//!   변경 미리보기(기기별 정책 차이).
//! - [`diff`]: 변경 전후 정책 비교.
//! - [`api`]: `/api/v1/directory/*` axum 라우터.
//!
//! 정책 계산은 `mesh-policy`가 한다. 이 crate는 [`mesh_proto::directory::PolicyEngine`] trait으로만 부른다.

pub mod api;
pub mod diff;
pub mod dsl;
pub mod model;
pub mod store;

pub use api::{router, AdminAuth, ApiState, AuthError, DeviceSource};
pub use model::{Change, Kind, Model};
pub use store::{Actor, DirError, DirectoryStore, SharedDirectory};
