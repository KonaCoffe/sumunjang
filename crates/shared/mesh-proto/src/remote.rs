//! 원격 호스트 보고와 비밀번호 없는 원격 로그인(설계: `docs/remote-sso-login.md`).
//!
//! 1. 받는 PC의 agent가 자기 원격 호스트 상태를 보고한다([`RemoteHostReport`], 기기 토큰).
//! 2. 보는 PC의 앱이 일회용 SSH 공개키로 허가를 받는다([`GrantRequest`] → [`Grant`], SSO access token).
//! 3. 받는 PC의 agent가 그 키를 제시한 연결이 오면 허가를 한 번만 쓴다([`RedeemRequest`], 기기 토큰).
//!
//! 허가는 공개값(공개키)으로만 찾는다. 개인키는 보는 PC의 메모리를 떠나지 않고, 받는 PC의 SSH 서버가 서명을 확인한다.

use crate::control::DeviceId;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// 비밀번호 없는 로그인이 쓰는 SSH 사용자 이름. Windows 계정 이름을 서버에 알리지 않으려고 고정한다.
pub const SSO_USER: &str = "sumunjang-sso";
/// 허가의 수명(초).
pub const GRANT_SECS: u64 = 60;
/// 같은 사용자의 원격 포트 자동 허용이 경로 시뮬레이터에 보이는 규칙 이름.
pub const AUTO_RULE: &str = "auto:remote";
/// 최고 관리자의 기기에 원격 접속 포트를 여는 자동 규칙의 ID.
pub const ADMIN_RULE: &str = "auto:super-admin";
/// 최고 관리자에게 여는 잘 알려진 원격 접속 포트(SSH, RDP, VNC). 보고된 원격 호스트 포트도 함께 연다.
pub const REMOTE_PORTS: [u16; 3] = [22, 3389, 5900];

/// `POST /api/v1/mesh/remote-host`: 이 기기의 원격 호스트 상태. 마지막 보고가 남는다.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteHostReport {
    /// 원격 호스트 서비스가 켜져 있다.
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub port: u16,
    /// SSH 공개 호스트 키(`ssh-ed25519 <base64>`). 앱은 이 키와 정확히 같을 때만 비밀번호 없이 연결한다.
    #[serde(default)]
    pub host_key: String,
    /// 비밀번호 없는 접속을 이 PC에서 허용했다.
    #[serde(default)]
    pub sso: bool,
}

/// `POST /api/v1/me/remote/grants`: 이 키로 한 번 접속하게 해 달라.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantRequest {
    pub from_device: DeviceId,
    pub to_device: DeviceId,
    /// 일회용 공개키(`ssh-ed25519 <base64>`).
    pub public_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    pub address: IpAddr,
    pub port: u16,
    pub host_key: String,
    pub expires_in_secs: u64,
}

/// `POST /api/v1/mesh/remote-host/redeem`: 이 키를 제시한 연결을 받아도 되나. 통과하면 204이고 허가는 사라진다.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedeemRequest {
    /// 연결의 출발 주소를 가진 피어.
    pub from_device: DeviceId,
    pub public_key: String,
}

/// ed25519 공개키를 비교할 수 있는 한 가지 모양(`ssh-ed25519 <base64>`, 설명 없음)으로 만든다. 다른 종류면 `None`.
pub fn normalize_key(s: &str) -> Option<String> {
    // "ssh-ed25519"(길이 11)과 32바이트 키의 길이까지: 앞 19바이트는 늘 같다.
    const HEAD: &[u8] = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20";
    use base64::Engine as _;
    let mut f = s.split_ascii_whitespace();
    if s.len() > 512 || f.next()? != "ssh-ed25519" {
        return None;
    }
    let std = &base64::engine::general_purpose::STANDARD;
    let raw = std.decode(f.next()?).ok()?;
    (raw.len() == HEAD.len() + 32 && raw.starts_with(HEAD)).then(|| format!("ssh-ed25519 {}", std.encode(raw)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB";

    #[test]
    fn keys_are_normalized() {
        assert_eq!(normalize_key(&format!(" {KEY} me@pc\n")).as_deref(), Some(KEY));
        for bad in ["", "ssh-ed25519", "ssh-rsa AAAAB3NzaC1yc2EAAAADAQAB", "ssh-ed25519 AAAA", &KEY[..KEY.len() - 4], &format!("ssh-rsa {}", &KEY[12..])] {
            assert_eq!(normalize_key(bad), None, "{bad}");
        }
    }

    #[test]
    fn an_empty_report_allows_nothing() {
        assert_eq!(serde_json::from_str::<RemoteHostReport>("{}").unwrap(), RemoteHostReport::default());
        assert!(!RemoteHostReport::default().enabled && !RemoteHostReport::default().sso);
    }
}
