//! sumunjang mesh 엔진.
//!
//! - [`netmap`]: 서버 NetMap → WireGuard 피어 설정, 패킷 경로 선택, OS에 설치할 상태(순수 함수)
//! - [`egress`]: 목적지별 출구 경로표와 장애 시 동작(순수 함수)
//! - [`filter`]: 들어오는 패킷 필터(기본 거부)와 연결 추적
//! - [`path`]: 피어별 직접/중계 경로 선택과 생존 판정(시간을 인자로 받는 상태 기계)
//! - [`stun`], [`relay`]: NAT 통과
//! - [`engine`]: 위를 묶어 boringtun으로 실제 패킷을 옮기는 런타임

pub mod backoff;
pub mod egress;
pub mod engine;
pub mod filter;
pub mod netmap;
pub mod packet;
pub mod path;
pub mod relay;
pub mod snat;
pub mod stun;

pub use engine::{DesiredOs, Engine, EngineConfig, EngineStatus};
