//! `mesh-agent`: Sumunjang 앱의 특권 서비스(macOS launchd 데몬, Windows SYSTEM 서비스).
//!
//! - [`agent`]: 등록, 연결, MAP long-poll, OS 상태 반영
//! - [`control`]: 제어 서버 HTTPS 클라이언트
//! - [`secrets`]: Keychain / DPAPI 비밀 저장소
//! - [`ipc`]: 로컬 JSON IPC(Unix socket / named pipe)
//! - [`config`]: 설정·상태 파일
//! - [`engines`]: 엔진 trait, 규칙표 하나, 어댑터 하나를 나눠 쓰는 분배기(설계 4.2)
//! - [`wireguard`]: 표준 WireGuard 엔진(`.conf` 가져오기)
//! - [`updater`]: 중앙 배포 신호로 스스로 업데이트
//! - [`fortinet`]: FortiGate SSL VPN 엔진(`engine-fortinet`) 프로필·비밀번호·IPC

pub mod agent;
pub mod config;
pub mod control;
pub mod engines;
pub mod fortinet;
pub mod ipc;
pub mod run;
pub mod secrets;
#[cfg(windows)]
pub mod service;
pub mod updater;
#[cfg(any(windows, test))]
pub mod user_app;
pub mod wireguard;
