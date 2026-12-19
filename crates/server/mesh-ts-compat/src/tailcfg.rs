//! Tailscale 제어 프로토콜 메시지(`tailscale.com/tailcfg`)의 일부.
//!
//! JSON 필드 이름은 Go 구조체 필드 이름 그대로다(태그가 없으면 대문자로 시작).
//! 이 서버가 읽거나 쓰는 필드만 둔다. 모르는 필드는 읽을 때 무시한다.
//! 형식 출처: tailscale v1.104.4 `tailcfg/tailcfg.go`(BSD-3-Clause, Copyright (c) Tailscale Inc & AUTHORS).

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;
use std::fmt;

macro_rules! ts_key {
    ($name:ident, $prefix:literal) => {
        /// Curve25519 공개키. JSON에서는
        #[doc = concat!("`", $prefix, "<hex 64자>`")]
        /// 문자열이다.
        #[derive(Clone, Copy, PartialEq, Eq, Hash, Default, PartialOrd, Ord)]
        pub struct $name(pub [u8; 32]);

        impl $name {
            pub const PREFIX: &'static str = $prefix;
            pub fn is_zero(&self) -> bool {
                self.0 == [0; 32]
            }
            pub fn to_text(&self) -> String {
                format!("{}{}", $prefix, hex::encode(self.0))
            }
            pub fn parse(s: &str) -> Result<Self, String> {
                if s.is_empty() {
                    return Ok(Self::default());
                }
                let h = s.strip_prefix($prefix).ok_or_else(|| format!("{}로 시작해야 합니다", $prefix))?;
                let v = hex::decode(h).map_err(|e| e.to_string())?;
                Ok(Self(v.try_into().map_err(|_| "키 길이가 32바이트가 아닙니다".to_string())?))
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}{}…", $prefix, &hex::encode(self.0)[..8])
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(&self.to_text())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let s = Option::<String>::deserialize(d)?.unwrap_or_default();
                Self::parse(&s).map_err(serde::de::Error::custom)
            }
        }
    };
}

ts_key!(MachineKey, "mkey:");
ts_key!(NodePublic, "nodekey:");
ts_key!(DiscoKey, "discokey:");

fn is_false(b: &bool) -> bool {
    !*b
}
fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

/// `GET /key?v=<capver>`의 응답.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OverTlsPublicKeyResponse {
    #[serde(rename = "legacyPublicKey")]
    pub legacy_public_key: MachineKey,
    #[serde(rename = "publicKey")]
    pub public_key: MachineKey,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct RegisterResponseAuth {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub auth_key: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct Hostinfo {
    #[serde(rename = "IPNVersion", skip_serializing_if = "String::is_empty")]
    pub ipn_version: String,
    #[serde(rename = "OS", skip_serializing_if = "String::is_empty")]
    pub os: String,
    #[serde(rename = "OSVersion", skip_serializing_if = "String::is_empty")]
    pub os_version: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub hostname: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub device_model: String,
    #[serde(rename = "RoutableIPs", skip_serializing_if = "Vec::is_empty")]
    pub routable_ips: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub request_tags: Vec<String>,
    #[serde(skip_serializing)]
    pub net_info: Option<NetInfoLoose>,
}

/// `NetInfo`는 필드가 많고 자주 바뀐다. 필요한 값만 꺼내고 나머지는 무시한다.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default)]
pub struct NetInfoLoose {
    #[serde(rename = "PreferredDERP")]
    pub preferred_derp: i64,
}

/// `POST /machine/register`(Noise 안쪽 HTTP/2).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct RegisterRequest {
    pub version: u32,
    pub node_key: NodePublic,
    pub old_node_key: NodePublic,
    pub auth: Option<RegisterResponseAuth>,
    /// RFC 3339. 과거 시각이면 로그아웃 요청이다. Go의 0 시각은 `0001-01-01T00:00:00Z`.
    pub expiry: Option<String>,
    /// 대화형 로그인 대기: 앞서 받은 `AuthURL`.
    pub followup: String,
    pub hostinfo: Option<Hostinfo>,
    pub ephemeral: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct User {
    #[serde(rename = "ID")]
    pub id: i64,
    #[serde(rename = "DisplayName")]
    pub display_name: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Login {
    #[serde(rename = "ID")]
    pub id: i64,
    #[serde(rename = "Provider")]
    pub provider: String,
    #[serde(rename = "LoginName")]
    pub login_name: String,
    #[serde(rename = "DisplayName")]
    pub display_name: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct RegisterResponse {
    pub user: User,
    pub login: Login,
    pub node_key_expired: bool,
    pub machine_authorized: bool,
    #[serde(rename = "AuthURL")]
    pub auth_url: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

/// `POST /machine/map`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct MapRequest {
    pub version: u32,
    pub compress: String,
    pub keep_alive: bool,
    pub node_key: NodePublic,
    pub disco_key: DiscoKey,
    pub stream: bool,
    pub hostinfo: Option<Hostinfo>,
    /// `ip:port` 문자열(IPv6는 `[ip]:port`).
    pub endpoints: Vec<String>,
    pub omit_peers: bool,
    pub read_only: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PortRange {
    #[serde(rename = "First")]
    pub first: u16,
    #[serde(rename = "Last")]
    pub last: u16,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct NetPortRange {
    /// IP, CIDR, 범위 또는 `*`.
    #[serde(rename = "IP")]
    pub ip: String,
    #[serde(rename = "Ports")]
    pub ports: PortRange,
}

/// 들어오는 방향 허용 규칙. `IPProto`가 비면 TCP·UDP·ICMPv4·ICMPv6.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FilterRule {
    #[serde(rename = "SrcIPs")]
    pub src_ips: Vec<String>,
    #[serde(rename = "DstPorts", skip_serializing_if = "Vec::is_empty")]
    pub dst_ports: Vec<NetPortRange>,
    #[serde(rename = "IPProto", skip_serializing_if = "Vec::is_empty")]
    pub ip_proto: Vec<i32>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Resolver {
    #[serde(rename = "Addr", skip_serializing_if = "String::is_empty")]
    pub addr: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct DnsConfig {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub resolvers: Vec<Resolver>,
    /// 도메인 → 그 도메인만 보낼 DNS 서버. 값이 비면 MagicDNS가 직접 답한다.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub routes: BTreeMap<String, Vec<Resolver>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub domains: Vec<String>,
    /// MagicDNS를 켠다.
    #[serde(skip_serializing_if = "is_false")]
    pub proxied: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct DerpNode {
    pub name: String,
    #[serde(rename = "RegionID")]
    pub region_id: i32,
    pub host_name: String,
    #[serde(rename = "IPv4", skip_serializing_if = "String::is_empty")]
    pub ipv4: String,
    #[serde(rename = "IPv6", skip_serializing_if = "String::is_empty")]
    pub ipv6: String,
    /// 0이면 3478, -1이면 STUN을 하지 않는다.
    #[serde(rename = "STUNPort", skip_serializing_if = "is_zero_i32")]
    pub stun_port: i32,
    /// 0이면 443.
    #[serde(rename = "DERPPort", skip_serializing_if = "is_zero_i32")]
    pub derp_port: i32,
    #[serde(skip_serializing_if = "is_false")]
    pub insecure_for_tests: bool,
}

fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct DerpRegion {
    #[serde(rename = "RegionID")]
    pub region_id: i32,
    pub region_code: String,
    pub region_name: String,
    pub nodes: Vec<DerpNode>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DerpMap {
    /// JSON에서는 지역 번호가 문자열 키다.
    #[serde(rename = "Regions")]
    pub regions: BTreeMap<i32, DerpRegion>,
    /// 클라이언트에 내장된 Tailscale 공용 DERP를 쓰지 않는다.
    #[serde(rename = "omitDefaultRegions", skip_serializing_if = "is_false")]
    pub omit_default_regions: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct Node {
    #[serde(rename = "ID")]
    pub id: i64,
    #[serde(rename = "StableID")]
    pub stable_id: String,
    /// MagicDNS 이름(FQDN, 끝에 점).
    pub name: String,
    pub user: i64,
    pub key: NodePublic,
    /// RFC 3339. 없으면 만료 없음.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_expiry: Option<String>,
    #[serde(skip_serializing_if = "MachineKey::is_zero")]
    pub machine: MachineKey,
    #[serde(skip_serializing_if = "DiscoKey::is_zero")]
    pub disco_key: DiscoKey,
    pub addresses: Vec<String>,
    #[serde(rename = "AllowedIPs")]
    pub allowed_ips: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<String>,
    /// 1.x 초기 클라이언트용 홈 DERP 표기(`127.3.3.40:<지역>`).
    #[serde(rename = "DERP", skip_serializing_if = "String::is_empty")]
    pub legacy_derp: String,
    #[serde(rename = "HomeDERP", skip_serializing_if = "is_zero_i32")]
    pub home_derp: i32,
    pub hostinfo: Hostinfo,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created: Option<String>,
    #[serde(skip_serializing_if = "is_zero_i64")]
    pub cap: i64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub primary_routes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub online: Option<bool>,
    #[serde(skip_serializing_if = "is_false")]
    pub machine_authorized: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub expired: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct UserProfile {
    #[serde(rename = "ID")]
    pub id: i64,
    #[serde(rename = "LoginName")]
    pub login_name: String,
    #[serde(rename = "DisplayName")]
    pub display_name: String,
}

/// 맵 응답 하나. 비어 있는(생략된) 필드는 Tailscale 클라이언트에서 "바뀌지 않음"이다.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub struct MapResponse {
    #[serde(skip_serializing_if = "is_false")]
    pub keep_alive: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node: Option<Node>,
    #[serde(rename = "DERPMap", skip_serializing_if = "Option::is_none")]
    pub derp_map: Option<DerpMap>,
    /// 비어 있지 않으면 피어 전체를 이것으로 바꾼다.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<Node>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub peers_removed: Vec<i64>,
    #[serde(rename = "DNSConfig", skip_serializing_if = "Option::is_none")]
    pub dns_config: Option<DnsConfig>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub domain: String,
    /// 이름 붙은 패킷 필터. `"*": null`은 이전 필터를 모두 지운다(capver 81부터).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub packet_filters: Option<BTreeMap<String, Option<Vec<FilterRule>>>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub user_profiles: Vec<UserProfile>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub control_time: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_text_roundtrip() {
        let k = NodePublic([0xab; 32]);
        let j = serde_json::to_string(&k).unwrap();
        assert_eq!(j, format!("\"nodekey:{}\"", "ab".repeat(32)));
        assert_eq!(serde_json::from_str::<NodePublic>(&j).unwrap(), k);
        assert!(serde_json::from_str::<NodePublic>("\"mkey:00\"").is_err());
        assert!(serde_json::from_str::<MachineKey>("\"\"").unwrap().is_zero());
        assert!(serde_json::from_str::<MachineKey>("null").unwrap().is_zero());
    }

    #[test]
    fn register_request_from_go_json() {
        // tailscale v1.104 클라이언트가 보내는 모양(필드 일부를 줄임).
        let j = r#"{"Version":139,"NodeKey":"nodekey:0101010101010101010101010101010101010101010101010101010101010101",
            "OldNodeKey":"nodekey:0000000000000000000000000000000000000000000000000000000000000000",
            "NLKey":"nlpub:0202020202020202020202020202020202020202020202020202020202020202",
            "Auth":null,"Expiry":"0001-01-01T00:00:00Z","Followup":"","Hostinfo":{"IPNVersion":"1.104.4",
            "OS":"iOS","Hostname":"phone","NetInfo":{"PreferredDERP":1,"WorkingUDP":true}},
            "Ephemeral":false,"NodeKeySignature":null,"Timestamp":"2026-12-05T00:00:00Z"}"#;
        let r: RegisterRequest = serde_json::from_str(j).unwrap();
        assert_eq!(r.version, 139);
        assert_eq!(r.node_key, NodePublic([1; 32]));
        assert!(r.old_node_key.is_zero());
        let h = r.hostinfo.unwrap();
        assert_eq!((h.os.as_str(), h.hostname.as_str()), ("iOS", "phone"));
        assert_eq!(h.net_info.unwrap().preferred_derp, 1);
    }

    #[test]
    fn map_response_shape() {
        let mut pf = BTreeMap::new();
        pf.insert("*".to_string(), None);
        let r = MapResponse {
            packet_filters: Some(pf),
            derp_map: Some(DerpMap {
                regions: [(900, DerpRegion { region_id: 900, ..Default::default() })].into_iter().collect(),
                omit_default_regions: true,
            }),
            ..Default::default()
        };
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["PacketFilters"]["*"], serde_json::Value::Null);
        assert_eq!(v["DERPMap"]["Regions"]["900"]["RegionID"], 900);
        assert_eq!(v["DERPMap"]["omitDefaultRegions"], true);
        assert!(v.get("Peers").is_none() && v.get("KeepAlive").is_none());
        assert_eq!(serde_json::to_string(&MapResponse { keep_alive: true, ..Default::default() }).unwrap(), r#"{"KeepAlive":true}"#);
    }
}
