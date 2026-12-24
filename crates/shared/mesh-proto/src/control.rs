//! 제어 평면: 기기 ↔ `mesh-control`. HTTPS + JSON.
//!
//! 흐름
//! 1. 기기는 SSO(`mesh-identity`) access token을 `Authorization: Bearer`로 실어
//!    [`RegisterRequest`]를 [`crate::paths::REGISTER`]에 보낸다.
//!    서버는 [`RegisterResponse`]로 기기 ID, 주소, **기기 토큰**을 준다.
//! 2. 이후 요청은 모두 기기 토큰(`Authorization: Bearer <device_token>`)을 쓴다.
//! 3. 기기는 [`crate::paths::MAP`]에 `?since=<version>`으로 long-poll 한다.
//!    서버는 버전이 바뀌었거나 `timeout_secs`가 지나면 [`NetMap`]을 돌려준다
//!    (바뀐 것이 없으면 `204 No Content`).
//! 4. 기기는 자기 엔드포인트(STUN으로 알아낸 공인 주소 포함)를 [`EndpointUpdate`]로 보고한다.
//!
//! 오류 응답은 모두 [`ApiError`] JSON이다.

use crate::keys::NodeKey;
use crate::policy::{EgressGrant, EgressRoute, FilterRule};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};

/// 기기 ID(서버가 발급, UUID 문자열).
pub type DeviceId = String;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Os {
    Windows,
    Macos,
    Linux,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterRequest {
    pub protocol_version: u32,
    pub node_key: NodeKey,
    /// 이미 등록된 기기가 키를 교체할 때 이전 키. 새 기기면 없음.
    #[serde(default)]
    pub old_node_key: Option<NodeKey>,
    pub hostname: String,
    pub os: Os,
    #[serde(default)]
    pub os_version: String,
    #[serde(default)]
    pub agent_version: String,
    /// 기기가 요청하는 태그(예: `tag:server`). 서버가 허용한 것만 붙는다.
    #[serde(default)]
    pub requested_tags: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterResponse {
    pub device_id: DeviceId,
    /// 서버가 붙인 기기 이름(중복이면 접미사가 붙는다).
    pub name: String,
    /// 메시 주소(IPv4 100.64.0.0/10, IPv6 fd7a:…/48 중 할당분, 각 /32·/128).
    pub addresses: Vec<IpNet>,
    /// 이후 요청에 쓰는 기기 토큰(불투명 문자열). 서버에는 해시만 저장한다.
    pub device_token: String,
    /// 노드 키 만료(Unix 초). 만료되면 다시 SSO 로그인으로 등록한다.
    pub key_expiry: i64,
}

/// `GET /api/v1/mesh/map?since=<version>&timeout_secs=<n>`
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapQuery {
    #[serde(default)]
    pub since: u64,
    /// long-poll 최대 대기(초). 서버는 5..=120으로 자른다.
    #[serde(default)]
    pub timeout_secs: Option<u32>,
}

/// 기기 하나가 보는 네트워크 전체 상태. 서버가 기기마다 따로 계산한다.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetMap {
    /// 단조 증가. 다음 long-poll의 `since`로 쓴다.
    pub version: u64,
    pub self_node: Node,
    /// 이 기기가 통신할 수 있는 피어만 들어 있다(정책으로 걸러진 결과).
    pub peers: Vec<Peer>,
    /// 이 기기에서 강제할 패킷 필터(들어오는 방향). 비어 있으면 모두 거부.
    pub packet_filter: Vec<FilterRule>,
    /// 목적지별 출구 경로(서버 잠금 규칙). 0/0은 들어오지 않는다.
    #[serde(default)]
    pub egress_routes: Vec<EgressRoute>,
    /// 이 기기가 출구 노드일 때, 대신 내보내도 되는 (출발, 목적지) 조합.
    #[serde(default)]
    pub egress_grants: Vec<EgressGrant>,
    pub dns: DnsConfig,
    pub relays: Vec<RelayNode>,
    /// WireGuard persistent keepalive(초). 0이면 끔.
    #[serde(default)]
    pub keepalive_secs: u16,
    /// 중앙 배포 신호. 이 기기가 지금 올려야 할 버전이 있을 때만 있다.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update: Option<crate::update::UpdateOrder>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Node {
    pub device_id: DeviceId,
    pub name: String,
    pub node_key: NodeKey,
    pub addresses: Vec<IpNet>,
    pub key_expiry: i64,
    #[serde(default)]
    pub user: Option<UserRef>,
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRef {
    pub sub: String,
    #[serde(default)]
    pub login: String,
    #[serde(default)]
    pub display_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Peer {
    #[serde(flatten)]
    pub node: Node,
    /// WireGuard AllowedIPs: 메시 주소 + (이 피어가 출구·서브넷 노드면) 경로 접두사.
    pub allowed_ips: Vec<IpNet>,
    /// 직접 연결 후보 주소.
    #[serde(default)]
    pub endpoints: Vec<SocketAddr>,
    /// 이 피어가 붙어 있는 중계 노드 ID.
    #[serde(default)]
    pub home_relay: Option<u16>,
    pub online: bool,
    /// 마지막 접속(Unix 초).
    #[serde(default)]
    pub last_seen: Option<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsConfig {
    /// 메시 내부 이름 접미사(예: `mesh.sumunjang.internal`). 기기 이름은 `<name>.<suffix>`로 풀린다.
    #[serde(default)]
    pub suffix: String,
    /// 기기가 내부 이름 질의를 보낼 서버(보통 서버의 메시 주소).
    #[serde(default)]
    pub nameservers: Vec<IpAddr>,
    /// 특정 도메인만 보낼 DNS 서버(split DNS).
    #[serde(default)]
    pub routes: Vec<DnsRoute>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRoute {
    pub domain: String,
    pub nameservers: Vec<IpAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayNode {
    pub id: u16,
    pub name: String,
    /// 중계 WebSocket URL(`wss://host/api/v1/mesh/relay`).
    pub url: String,
    /// STUN 주소(`host:3478`). 없으면 이 노드로는 STUN을 하지 않는다.
    #[serde(default)]
    pub stun: Option<String>,
}

/// `POST /api/v1/mesh/endpoints`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointUpdate {
    pub endpoints: Vec<SocketAddr>,
    #[serde(default)]
    pub home_relay: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    /// 기계가 읽는 코드. [`error_codes`] 참고.
    pub code: String,
    pub message: String,
}

pub mod error_codes {
    pub const UNAUTHORIZED: &str = "unauthorized";
    pub const FORBIDDEN: &str = "forbidden";
    pub const UNSUPPORTED_VERSION: &str = "unsupported_protocol_version";
    pub const KEY_EXPIRED: &str = "node_key_expired";
    pub const KEY_IN_USE: &str = "node_key_in_use";
    pub const BAD_REQUEST: &str = "bad_request";
    pub const NOT_FOUND: &str = "not_found";
    pub const ADDRESS_EXHAUSTED: &str = "address_pool_exhausted";
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_request_minimal_json() {
        let k = NodeKey([1; 32]);
        let j = serde_json::json!({
            "protocol_version": 1, "node_key": k.to_base64(),
            "hostname": "mac", "os": "macos"
        });
        let r: RegisterRequest = serde_json::from_value(j).unwrap();
        assert_eq!(r.os, Os::Macos);
        assert!(r.old_node_key.is_none() && r.requested_tags.is_empty());
    }

    #[test]
    fn peer_flattens_node() {
        let p = Peer {
            node: Node {
                device_id: "d1".into(),
                name: "nas".into(),
                node_key: NodeKey([2; 32]),
                addresses: vec!["100.64.0.2/32".parse().unwrap()],
                key_expiry: 0,
                user: None,
                tags: vec![],
            },
            allowed_ips: vec!["100.64.0.2/32".parse().unwrap()],
            endpoints: vec!["203.0.113.5:41641".parse().unwrap()],
            home_relay: Some(1),
            online: true,
            last_seen: None,
        };
        let v = serde_json::to_value(&p).unwrap();
        assert_eq!(v["device_id"], "d1");
        assert_eq!(v["addresses"][0], "100.64.0.2/32");
        let back: Peer = serde_json::from_value(v).unwrap();
        assert_eq!(back, p);
    }
}
