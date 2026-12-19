//! FortiGate SSL VPN 엔진(`engine-fortinet`)을 에이전트에 붙이는 층: 프로필 보관, 비밀번호, [`VpnEngine`] 감싸개, CLI.
//!
//! - 엔진 ID는 `forti:<이름>`. 사용자 엔진이라 규칙표에서 서버 규칙(잠김) 뒤에 온다.
//! - 받을 접두사는 게이트웨이 split-tunnel 경로(+프로필 `routes`). 0/0은 넣지 않는다(`engine_fortinet::plan`).
//! - 비밀번호는 에이전트 비밀 저장소에만 둔다([`store`]). 2단계 토큰은 연결할 때만 받고 저장하지 않는다.

pub mod cli;
pub mod store;

use crate::engines::{Claim, VpnEngine};
use engine_fortinet::FortiEngine;
use engine_mesh::DesiredOs;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

pub use store::{FortiProfile, FortiSettings, FortiStore};

/// IPC로 오가는 비밀(비밀번호, 2단계 토큰). `Debug`에 값을 내지 않는다.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Secret(pub String);

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(***)")
    }
}

/// FortiGate 엔진을 [`VpnEngine`]으로 본다.
pub struct FortiVpn(pub FortiEngine);

impl VpnEngine for FortiVpn {
    fn id(&self) -> &str {
        self.0.id()
    }
    fn locked(&self) -> bool {
        false
    }
    fn priority(&self) -> u32 {
        self.0.priority()
    }
    fn claims(&self) -> Vec<Claim> {
        self.0.routes().into_iter().map(|prefix| Claim { prefix, direct: false }).collect()
    }
    fn desired_os(&self) -> DesiredOs {
        DesiredOs { addresses: self.0.addresses(), dns: self.0.split_dns(), ..Default::default() }
    }
    fn os_changes(&self) -> watch::Receiver<u64> {
        self.0.os_changes()
    }
    fn status(&self) -> serde_json::Value {
        serde_json::to_value(self.0.status()).unwrap_or_default()
    }
    fn stop(&self) {
        self.0.stop()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_debug_hides_value() {
        let s = Secret("hunter2".into());
        assert_eq!(format!("{s:?}"), "Secret(***)");
        assert_eq!(serde_json::to_string(&s).unwrap(), "\"hunter2\"");
    }
}
