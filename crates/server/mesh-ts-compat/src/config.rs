//! `mesh-ts-compat` 설정. 모든 필드에 기본값이 있고, 기본은 **꺼짐**이다.

use serde::{Deserialize, Serialize};

/// 검증한 Tailscale 클라이언트의 가장 낮은 capability version(1.80.0, 2025-01).
///
/// 근거: 111에서 `Node.HomeDERP`, 112에서 "AllowedIPs가 nil이면 Addresses"를 클라이언트가 이해한다.
/// 이 서버는 두 동작을 전제로 맵을 만든다. 81(`PacketFilters`)도 이 범위 안에 있다.
pub const MIN_CAPVER: u32 = 113;

/// 이 서버를 맞춰 본 가장 높은 capability version(tailscale v1.104.4, 2026-05).
pub const MAX_CAPVER: u32 = 139;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TsCompatConfig {
    /// 켜면 `/key`, `/ts2021`, `/derp`, `/ts/*`를 연다. 기본 꺼짐.
    pub enabled: bool,
    /// `mesh-identity`에 등록한 OIDC 공개 클라이언트(PKCE 필수) ID.
    /// redirect URI는 `<public_url>/ts/oidc/callback`이다. 기본 `sumunjang-ts-compat`.
    pub oidc_client_id: String,
    /// 받는 가장 낮은 capability version. 기본 [`MIN_CAPVER`].
    pub min_capver: u32,
    /// 검증한 가장 높은 capability version. 기본 [`MAX_CAPVER`].
    pub max_capver: u32,
    /// `max_capver`보다 새 클라이언트를 받을지. 기본 true(폰 앱은 자동으로 올라가므로 막으면 갑자기 끊긴다).
    /// 받을 때는 경고 로그를 남긴다.
    pub allow_newer: bool,
    /// 로그인 URL이 유효한 시간(초). 기본 600.
    pub login_ttl_secs: u64,
    /// 대화형 로그인을 기다리는 `Followup` 요청 하나가 붙잡혀 있는 최대 시간(초). 기본 60.
    /// 시간이 다 되면 같은 로그인 URL을 다시 돌려주고, 클라이언트가 또 기다린다.
    pub login_wait_secs: u64,
    /// 맵 스트림 keep-alive 간격(초). 클라이언트는 2분 동안 아무것도 못 받으면 끊는다. 기본 50.
    pub keepalive_secs: u32,
    /// 제어 서버 DNS 접미사(`control.dns.suffix`)가 비어 있을 때 쓰는 MagicDNS 도메인. 기본 `ts.sumunjang.internal`.
    pub base_domain: String,
}

impl Default for TsCompatConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            oidc_client_id: "sumunjang-ts-compat".into(),
            min_capver: MIN_CAPVER,
            max_capver: MAX_CAPVER,
            allow_newer: true,
            login_ttl_secs: 600,
            login_wait_secs: 60,
            keepalive_secs: 50,
            base_domain: "ts.sumunjang.internal".into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_off_and_unknown_rejected() {
        let c: TsCompatConfig = serde_json::from_str("{}").unwrap();
        assert!(!c.enabled);
        assert_eq!((c.min_capver, c.max_capver), (113, 139));
        assert!(serde_json::from_str::<TsCompatConfig>(r#"{"enable":true}"#).is_err());
    }
}
