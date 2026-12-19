//! AXGate SSL VPN 엔진(설계 4.2). 외부 바이너리나 벤더 클라이언트를 쓰지 않는다.
//!
//! 근거는 공식 클라이언트 1.6.12 정적 분석이다.
//! 서버로 확인하지 않은 부분은 **미검증**으로 표시한다. 요약은 `docs/client-agent.md` 13장.
//!
//! - [`auth`]: 터널 전 HTTPS 로그인(`/key.cgi`, `/user_v3.cgi`)
//! - [`wire`]: Dcube 터널 헤더(20바이트), 메시지, 이더넷·ARP
//! - [`crypto`]: 비밀번호 암호화, 터널 "Evp" 변환, `convertKey`
//! - [`dhcp`]: 터널 안 DHCP(레이어 2 터널이라 주소를 DHCP로 받는다)
//! - [`tls`]: 서버 인증서 검증(OS 신뢰 저장소, 또는 SHA-256 지문 고정. 끄는 옵션 없음)
//! - [`profile`], [`store`]: 프로필(비밀 없음)과 금고(`mesh-vault`)
//! - [`engine`]: 런타임. 가상 어댑터 몫(`platform::Tun`)과 터널 사이에서 IP 패킷을 옮긴다

pub mod auth;
pub mod crypto;
pub mod dhcp;
pub mod engine;
#[cfg(feature = "fake-server")]
pub mod fake_server;
pub mod profile;
pub mod store;
pub mod tls;
pub mod wire;

pub use engine::{AxgateEngine, AxgateRuntime, AxgateStatus, Phase};
pub use profile::{CipherSpec, Profile};
pub use store::{AxgateStore, ImportSecrets};

use serde::{Deserialize, Serialize};

/// 비밀 문자열. `Debug`에 값을 내지 않고, 버릴 때 메모리를 0으로 덮는다.
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(***)")
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        // SAFETY: 0바이트는 올바른 UTF-8이다.
        unsafe { self.0.as_bytes_mut() }.fill(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_hides_value() {
        let s = Secret::new("hunter2");
        assert_eq!(format!("{s:?}"), "Secret(***)");
        assert_eq!(s.expose(), "hunter2");
        assert_eq!(serde_json::to_string(&s).unwrap(), "\"hunter2\"");
        assert_eq!(serde_json::from_str::<Secret>("\"x\"").unwrap().expose(), "x");
    }
}
