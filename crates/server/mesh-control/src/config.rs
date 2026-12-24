//! `mesh-control` 설정. 모든 필드에 기본값이 있어 설정 파일에서 생략할 수 있다.

use ipnet::{Ipv4Net, Ipv6Net};
use mesh_proto::control::{DnsConfig, RelayNode};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::Ipv4Addr;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ControlConfig {
    /// 기기 IPv4 주소 풀. 기본 `100.64.0.0/10`.
    pub ipv4_pool: Ipv4Net,
    /// 기기 IPv6 접두사. 기기 주소는 이 접두사 + IPv4 주소 32비트다. 기본 `fd7a:115c:a1e0::/48`.
    pub ipv6_prefix: Ipv6Net,
    /// 기기에 주지 않는 IPv4 주소. 기본 `100.64.0.1`(서버 자신의 메시 주소).
    pub reserved_ipv4: Vec<Ipv4Addr>,
    /// 노드 키 수명(일). 기본 180.
    pub key_lifetime_days: u32,
    /// long-poll이 끝난 뒤에도 온라인으로 보는 시간(초). 기본 60.
    pub online_grace_secs: u64,
    /// 온라인·만료·정책 generation 점검 주기(초). 기본 10.
    pub sweep_interval_secs: u64,
    /// 변경 알림을 받은 뒤 맵을 만들기 전에 기다리는 시간(밀리초). 몰려오는 변경을 한 번에 묶는다. 기본 250.
    pub map_coalesce_ms: u64,
    /// 동시에 만드는 맵 수 상한(메모리 상한). 기본 8.
    pub max_concurrent_maps: usize,
    /// 기기가 `timeout_secs`를 주지 않았을 때의 long-poll 대기(초). 5..=120으로 자른다. 기본 60.
    pub default_map_timeout_secs: u32,
    /// 맵에 실어 보내는 WireGuard persistent keepalive(초). 기본 25.
    pub keepalive_secs: u16,
    /// 기기가 보고할 수 있는 엔드포인트 수 상한. 기본 16.
    pub max_endpoints: usize,
    pub dns: DnsConfig,
    pub relays: Vec<RelayNode>,
    /// 태그 → 그 태그를 요청할 수 있는 SSO 그룹. 여기에 없는 태그는 붙지 않는다. 기본 비어 있음.
    pub tag_owners: HashMap<String, Vec<String>>,
    /// 같은 사용자의 기기끼리 원격 접속 포트를 규칙 없이 연다(로그인은 따로 확인한다). 기본 켜짐.
    pub auto_remote: bool,
    /// 최고 관리자의 기기에서 모든 기기의 원격 접속 포트로 규칙 없이 닿게 한다(로그인은 따로 확인한다). 기본 켜짐.
    pub super_admin_remote: bool,
}

impl Default for ControlConfig {
    fn default() -> Self {
        Self {
            ipv4_pool: "100.64.0.0/10".parse().unwrap(),
            ipv6_prefix: "fd7a:115c:a1e0::/48".parse().unwrap(),
            reserved_ipv4: vec![Ipv4Addr::new(100, 64, 0, 1)],
            key_lifetime_days: 180,
            online_grace_secs: 60,
            sweep_interval_secs: 10,
            map_coalesce_ms: 250,
            max_concurrent_maps: 8,
            default_map_timeout_secs: 60,
            keepalive_secs: 25,
            max_endpoints: 16,
            dns: DnsConfig::default(),
            relays: vec![],
            tag_owners: HashMap::new(),
            auto_remote: true,
            super_admin_remote: true,
        }
    }
}
