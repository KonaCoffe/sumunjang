//! 원격 데스크톱 카탈로그: `mesh-desk`가 계산해 `GET /api/v1/me/desk`로 주고, Sumunjang 앱과 콘솔이 읽는다.
//!
//! 수단은 Sumunjang Remote(`term-remote`), RDP, VNC다. 대상의 메시 IP(사이트 장비면 LAN 주소)로 바로 붙는다(설계 3.7).
//! 카탈로그에 나오는 대상은 정책(`mesh-policy`)이 대상 기기의 패킷 필터에서 호출 기기를 그 포트로 허용한 것뿐이다.

use crate::control::{DeviceId, Os};
use crate::policy::Proto;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// 원격 데스크톱 수단.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DeskMethod {
    /// term-cli Sumunjang Remote. SSH 위로 지나간다(기본 22).
    SumunjangRemote,
    Rdp,
    Vnc,
}

impl DeskMethod {
    /// 기준정보 Service의 `kind` → 수단. 원격 데스크톱이 아닌 종류는 `None`.
    pub fn from_service_kind(kind: &str) -> Option<Self> {
        match kind {
            "sumunjang-remote" => Some(Self::SumunjangRemote),
            "rdp" => Some(Self::Rdp),
            "vnc" => Some(Self::Vnc),
            _ => None,
        }
    }

    pub fn default_port(self) -> u16 {
        match self {
            Self::SumunjangRemote => 22,
            Self::Rdp => 3389,
            Self::Vnc => 5900,
        }
    }
}

/// `GET /api/v1/me/desk` 응답.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeskCatalog {
    /// 계산에 쓴 기준정보 세대.
    pub generation: u64,
    /// 요청한 기기. 접속은 이 기기에서 출발한다고 보고 계산했다.
    pub device_id: DeviceId,
    /// 이름, 수단 순으로 정렬돼 있다.
    #[serde(default)]
    pub targets: Vec<DeskTarget>,
}

/// 접속할 수 있는 대상 하나(수단 하나).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeskTarget {
    /// 근거가 된 기준정보 Service ID. 서비스 없이 자동으로 나온 내 장비면 빈 값.
    pub service_id: String,
    /// 보여 줄 이름: Service 이름, 없으면 기기 이름.
    pub name: String,
    pub method: DeskMethod,
    /// 접속할 주소. 메시 기기면 그 기기의 메시 IP, 사이트 장비면 LAN 주소(사이트 라우터를 거친다).
    pub address: IpAddr,
    pub port: u16,
    pub proto: Proto,
    /// 메시 기기면 그 기기 ID. 사이트 LAN 장비면 없음.
    #[serde(default)]
    pub device_id: Option<DeviceId>,
    /// 메시 기기 이름(사이트 장비면 사이트 라우터 이름).
    #[serde(default)]
    pub device_name: String,
    #[serde(default)]
    pub os: Option<Os>,
    /// 대상 기기(사이트 장비면 라우터)가 지금 온라인인지.
    #[serde(default)]
    pub online: bool,
    #[serde(default)]
    pub description: String,
    /// 호출 기기와 같은 사용자의 장비다.
    #[serde(default)]
    pub own: bool,
    /// 비밀번호 없는 로그인을 시도할 수 있다(내 장비이고 대상 PC가 허용함). `method`가 `sumunjang-remote`일 때만 참이다.
    #[serde(default)]
    pub sso: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn method_names() {
        assert_eq!(serde_json::to_value(DeskMethod::SumunjangRemote).unwrap(), "sumunjang-remote");
        assert_eq!(serde_json::to_value(DeskMethod::Rdp).unwrap(), "rdp");
        assert_eq!(DeskMethod::from_service_kind("sumunjang-remote"), Some(DeskMethod::SumunjangRemote));
        assert_eq!(DeskMethod::from_service_kind("ssh"), None);
        assert_eq!(DeskMethod::Rdp.default_port(), 3389);
    }
}
