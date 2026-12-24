//! 정책: `mesh-policy`가 기준정보(`mesh-directory`)와 기기 목록으로 계산하고,
//! `mesh-control`이 [`crate::control::NetMap`]에 실어 기기에 내려준다.
//!
//! 두 모듈은 서로 의존하지 않고 [`PolicyProvider`] trait으로만 만난다.
//! 통합 바이너리(`apps/sumunjang-server`)가 구현체를 꽂는다.

use crate::control::{DeviceId, Os};
use crate::keys::NodeKey;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Any,
    Tcp,
    Udp,
    Icmp,
}

/// 포트 범위(양 끝 포함). `0..=65535`는 모든 포트.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PortRange {
    pub first: u16,
    pub last: u16,
}

impl PortRange {
    pub const ALL: PortRange = PortRange { first: 0, last: 65535 };
    pub fn single(p: u16) -> Self {
        Self { first: p, last: p }
    }
    pub fn contains(&self, p: u16) -> bool {
        self.first <= p && p <= self.last
    }
}

/// 허용 규칙 하나. 기기는 들어오는 패킷이 어느 규칙에도 맞지 않으면 버린다(기본 거부).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterRule {
    pub src: Vec<IpNet>,
    pub dst: Vec<IpNet>,
    pub proto: Proto,
    /// `proto`가 tcp/udp일 때만 본다. 비어 있으면 모든 포트.
    #[serde(default)]
    pub ports: Vec<PortRange>,
}

/// 출구 노드가 죽었을 때의 동작. 기본은 차단(설계 결정: IP 화이트리스트 대상이 원래 IP로 새면 안 된다).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OnFailure {
    #[default]
    Block,
    /// `via`의 다음 노드로 넘긴다. 모두 죽으면 차단.
    Next,
    /// 기기의 원래 인터넷으로 직접 내보낸다.
    Direct,
}

/// 기기 쪽 출구 경로 한 줄. 기기는 `priority` 오름차순, 같으면 긴 접두사 우선으로 첫 일치를 쓴다.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressRoute {
    pub rule_id: String,
    pub priority: i32,
    pub prefixes: Vec<IpNet>,
    /// 출구 노드(기기 ID) 순서. 앞이 우선, 뒤는 `on_failure = next`일 때의 대체.
    pub via: Vec<DeviceId>,
    pub on_failure: OnFailure,
    /// 서버 규칙이면 true. 기기의 로컬 규칙이 덮어쓸 수 없다.
    #[serde(default = "yes")]
    pub locked: bool,
}

fn yes() -> bool {
    true
}

/// 출구 노드 쪽 허용: 이 출발지에서 이 목적지로 가는 패킷만 전달(필요하면 SNAT)한다.
/// 출구 노드가 범용 프록시가 되지 않게 하는 장치다.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressGrant {
    pub rule_id: String,
    pub src: Vec<IpNet>,
    pub dst: Vec<IpNet>,
    pub snat: bool,
}

impl EgressGrant {
    /// 이 조합이 (출발 주소, 목적지 주소)를 허용하나. 기본 경로(0/0, ::/0) 목적지는 무엇도 허용하지 않는다.
    pub fn permits(&self, src: std::net::IpAddr, dst: std::net::IpAddr) -> bool {
        self.src.iter().any(|n| n.contains(&src)) && self.dst.iter().any(|n| n.prefix_len() > 0 && n.contains(&dst))
    }

    /// 조합 목록 중 하나라도 허용하면 그 조합. 없으면 출구 노드는 전달하지 않는다(기본 거부).
    pub fn find(grants: &[EgressGrant], src: std::net::IpAddr, dst: std::net::IpAddr) -> Option<&EgressGrant> {
        grants.iter().find(|g| g.permits(src, dst))
    }
}

/// 정책 계산에 필요한 기기 정보. `mesh-control`이 자기 저장소에서 만들어 넘긴다.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub device_id: DeviceId,
    pub name: String,
    pub node_key: NodeKey,
    pub addresses: Vec<IpNet>,
    pub os: Os,
    /// 소유 사용자(SSO `sub`). 태그 기기(서버 등)는 없음.
    #[serde(default)]
    pub user_sub: Option<String>,
    /// 등록 때 SSO 토큰의 `groups` 클레임.
    #[serde(default)]
    pub user_groups: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub online: bool,
    /// 같은 사용자의 다른 기기에 자동으로 열 원격 접속 포트(TCP). 원격 호스트가 꺼져 있거나 서버가 자동 허용을 껐으면 없음.
    #[serde(default)]
    pub remote_port: Option<u16>,
    /// 소유자가 지금 최고 관리자다. 규칙 없이 모든 기기의 원격 접속 포트에 닿는다.
    #[serde(default)]
    pub super_admin: bool,
}

/// 기기 하나에 대한 계산 결과.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledPolicy {
    /// 이 기기가 볼 수 있는(통신 가능한) 피어 기기 ID.
    pub visible_peers: Vec<DeviceId>,
    /// 이 기기에서 강제할 들어오는 방향 허용 규칙.
    pub packet_filter: Vec<FilterRule>,
    pub egress_routes: Vec<EgressRoute>,
    pub egress_grants: Vec<EgressGrant>,
    /// 피어별로 AllowedIPs에 더할 접두사(출구·서브넷 경로). 키는 피어 기기 ID.
    #[serde(default)]
    pub extra_allowed_ips: Vec<(DeviceId, Vec<IpNet>)>,
}

/// `mesh-control`이 정책을 얻는 창구. 구현은 `mesh-policy`(+`mesh-directory`)가 한다.
pub trait PolicyProvider: Send + Sync + 'static {
    /// `devices`는 등록된 모든 기기(대상 기기 포함).
    fn compile_for(&self, device: &DeviceInfo, devices: &[DeviceInfo]) -> CompiledPolicy;

    /// 기준정보가 바뀔 때마다 올라가는 값. `mesh-control`은 이 값이 바뀌면 모든 기기의 맵을 다시 만든다.
    fn generation(&self) -> u64;
}

/// 시험과 초기 기동용: 같은 사용자의 기기끼리만 모두 허용, 출구 없음.
pub struct SameUserOnly;

impl PolicyProvider for SameUserOnly {
    fn compile_for(&self, device: &DeviceInfo, devices: &[DeviceInfo]) -> CompiledPolicy {
        let mine: Vec<&DeviceInfo> = devices
            .iter()
            .filter(|d| d.device_id != device.device_id && d.user_sub.is_some() && d.user_sub == device.user_sub)
            .collect();
        let src: Vec<IpNet> = mine.iter().flat_map(|d| d.addresses.iter().copied()).collect();
        CompiledPolicy {
            visible_peers: mine.iter().map(|d| d.device_id.clone()).collect(),
            packet_filter: if src.is_empty() {
                vec![]
            } else {
                vec![FilterRule { src, dst: device.addresses.clone(), proto: Proto::Any, ports: vec![] }]
            },
            ..Default::default()
        }
    }

    fn generation(&self) -> u64 {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(id: &str, user: Option<&str>, ip: &str) -> DeviceInfo {
        DeviceInfo {
            device_id: id.into(),
            name: id.into(),
            node_key: NodeKey([id.as_bytes()[0]; 32]),
            addresses: vec![ip.parse().unwrap()],
            os: Os::Linux,
            user_sub: user.map(Into::into),
            user_groups: vec![],
            tags: vec![],
            online: true,
            remote_port: None,
            super_admin: false,
        }
    }

    #[test]
    fn same_user_only() {
        let all = vec![dev("a", Some("u1"), "100.64.0.1/32"), dev("b", Some("u1"), "100.64.0.2/32"), dev("c", Some("u2"), "100.64.0.3/32"), dev("s", None, "100.64.0.9/32")];
        let p = SameUserOnly.compile_for(&all[0], &all);
        assert_eq!(p.visible_peers, vec!["b"]);
        assert_eq!(p.packet_filter[0].src, vec!["100.64.0.2/32".parse::<IpNet>().unwrap()]);
        let p = SameUserOnly.compile_for(&all[3], &all);
        assert!(p.visible_peers.is_empty() && p.packet_filter.is_empty());
    }

    #[test]
    fn grant_permits_only_listed_pairs() {
        let g = EgressGrant {
            rule_id: "r".into(),
            src: vec!["100.64.0.10/32".parse().unwrap()],
            dst: vec!["203.0.113.0/24".parse().unwrap(), "0.0.0.0/0".parse().unwrap()],
            snat: true,
        };
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        assert!(g.permits(ip("100.64.0.10"), ip("203.0.113.9")));
        assert!(!g.permits(ip("100.64.0.11"), ip("203.0.113.9")), "다른 출발 기기");
        assert!(!g.permits(ip("100.64.0.10"), ip("8.8.8.8")), "0/0은 허용으로 치지 않는다");
        assert!(EgressGrant::find(&[g], ip("100.64.0.10"), ip("203.0.113.1")).is_some());
        assert!(EgressGrant::find(&[], ip("100.64.0.10"), ip("203.0.113.1")).is_none());
    }

    #[test]
    fn on_failure_defaults_to_block() {
        assert_eq!(OnFailure::default(), OnFailure::Block);
        let r: EgressRoute = serde_json::from_value(serde_json::json!({
            "rule_id": "r1", "priority": 10, "prefixes": ["203.0.113.0/24"], "via": ["gw"], "on_failure": "block"
        }))
        .unwrap();
        assert!(r.locked);
    }
}
