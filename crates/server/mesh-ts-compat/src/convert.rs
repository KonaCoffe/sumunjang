//! sumunjang 네트워크 맵([`mesh_proto::control::NetMap`]) → Tailscale [`MapResponse`].
//!
//! 정책은 다시 계산하지 않는다. `mesh-control`이 `mesh-policy` 결과로 걸러 준 피어와 패킷 필터를
//! Tailscale 형식으로 바꾸기만 한다. 패킷 필터가 비면 **모두 거부**다(`PacketFilters: {"*": null}`).
//!
//! 출구 흉내: 정책이 출구·서브넷 접두사를 피어의 AllowedIPs에 넣어 주므로, 그 접두사를
//! `PrimaryRoutes`(subnet route)로 광고한다. 장애 시 동작(`block`/`next`/`direct`)은 옮길 수 없다(설계 3.5).

use crate::store::NodeRecord;
use crate::tailcfg::{self, DerpMap, DerpNode, DerpRegion, DiscoKey, FilterRule, MachineKey, MapResponse, NetPortRange, NodePublic, Resolver, UserProfile};
use chrono::{TimeZone, Utc};
use ipnet::IpNet;
use mesh_proto::control::{DnsConfig, NetMap, Node, Peer, RelayNode};
use mesh_proto::policy::{self, Proto};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};

/// 태그 기기의 사용자 ID. Tailscale도 태그 기기를 이런 가상 사용자 하나로 보인다.
pub const TAGGED_USER_ID: i64 = 2_147_455_555;

fn hash53(s: &str) -> i64 {
    let h = Sha256::digest(s.as_bytes());
    let v = u64::from_be_bytes(h[..8].try_into().unwrap()) >> 11;
    (v as i64).max(1)
}

/// sumunjang 기기 ID(UUID) → Tailscale `NodeID`(정수, 53비트 안).
pub fn node_id(device_id: &str) -> i64 {
    hash53(&format!("node:{device_id}"))
}

/// SSO `sub` → Tailscale `UserID`.
pub fn user_id(sub: &str) -> i64 {
    hash53(&format!("user:{sub}"))
}

pub fn rfc3339(unix: i64) -> String {
    Utc.timestamp_opt(unix, 0).single().unwrap_or_default().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// 변환에 필요한 바깥 정보.
pub struct Ctx<'a> {
    /// MagicDNS 도메인(제어 서버 DNS 접미사가 비면 설정값).
    pub domain: &'a str,
    /// Tailscale 기기(노드 키 → 기록). 디스코 키·기기 키·capver·hostinfo를 여기서 채운다.
    pub ts_nodes: &'a HashMap<[u8; 32], NodeRecord>,
    pub now: i64,
}

pub fn domain_of<'a>(dns: &'a DnsConfig, fallback: &'a str) -> &'a str {
    let s = dns.suffix.trim_matches('.');
    if s.is_empty() {
        fallback
    } else {
        s
    }
}

fn node(n: &Node, allowed: &[IpNet], ctx: &Ctx) -> tailcfg::Node {
    let ts = ctx.ts_nodes.get(&n.node_key.0);
    let user = match &n.user {
        Some(u) if n.tags.is_empty() => user_id(&u.sub),
        _ => TAGGED_USER_ID,
    };
    let mut hostinfo = ts.map(|t| t.hostinfo.clone()).unwrap_or_default();
    hostinfo.net_info = None;
    if hostinfo.hostname.is_empty() {
        hostinfo.hostname = n.name.clone();
    }
    let primary: Vec<String> =
        allowed.iter().filter(|p| !n.addresses.contains(p)).map(ToString::to_string).collect();
    tailcfg::Node {
        id: node_id(&n.device_id),
        stable_id: n.device_id.clone(),
        name: format!("{}.{}.", n.name, ctx.domain),
        user,
        key: NodePublic(n.node_key.0),
        key_expiry: (n.key_expiry > 0).then(|| rfc3339(n.key_expiry)),
        machine: ts.map(|t| MachineKey(t.machine_key)).unwrap_or_default(),
        disco_key: ts.map(|t| DiscoKey(t.disco_key)).unwrap_or_default(),
        addresses: n.addresses.iter().map(ToString::to_string).collect(),
        allowed_ips: allowed.iter().map(ToString::to_string).collect(),
        hostinfo,
        cap: ts.map(|t| i64::from(t.capver)).unwrap_or(0),
        tags: n.tags.clone(),
        primary_routes: primary,
        machine_authorized: true,
        expired: n.key_expiry > 0 && n.key_expiry <= ctx.now,
        created: ts.map(|t| rfc3339(t.created_at)),
        ..Default::default()
    }
}

fn peer(p: &Peer, ctx: &Ctx) -> tailcfg::Node {
    let mut n = node(&p.node, &p.allowed_ips, ctx);
    n.endpoints = p.endpoints.iter().map(ToString::to_string).collect();
    if let Some(r) = p.home_relay {
        n.home_derp = i32::from(r);
        n.legacy_derp = format!("127.3.3.40:{r}");
    }
    n.online = Some(p.online);
    n.last_seen = p.last_seen.map(rfc3339);
    n
}

/// sumunjang 패킷 필터 → Tailscale 패킷 필터. 같은 뜻을 유지하되, 옮길 수 없으면 **좁히는** 쪽을 고른다.
/// - `Any`: `IPProto`를 비운다(= TCP·UDP·ICMP). 다른 IP 프로토콜은 막힌다.
/// - 포트 목록이 비면 모든 포트. ICMP·Any에서는 포트를 보지 않는다.
pub fn filter_rules(rules: &[policy::FilterRule]) -> Vec<FilterRule> {
    rules
        .iter()
        .filter(|r| !r.src.is_empty() && !r.dst.is_empty())
        .map(|r| {
            let ports: Vec<tailcfg::PortRange> = match r.proto {
                Proto::Tcp | Proto::Udp if !r.ports.is_empty() => {
                    r.ports.iter().map(|p| tailcfg::PortRange { first: p.first, last: p.last }).collect()
                }
                _ => vec![tailcfg::PortRange { first: 0, last: 65535 }],
            };
            FilterRule {
                src_ips: r.src.iter().map(ToString::to_string).collect(),
                dst_ports: r
                    .dst
                    .iter()
                    .flat_map(|d| ports.iter().map(move |p| NetPortRange { ip: d.to_string(), ports: p.clone() }))
                    .collect(),
                ip_proto: match r.proto {
                    Proto::Any => vec![],
                    Proto::Tcp => vec![6],
                    Proto::Udp => vec![17],
                    Proto::Icmp => vec![1, 58],
                },
            }
        })
        .collect()
}

/// 중계 노드 목록 → DERP 맵. 중계 노드 ID가 DERP 지역 번호다(같은 서버가 `/derp`를 연다).
pub fn derp_map(relays: &[RelayNode]) -> DerpMap {
    let mut regions = BTreeMap::new();
    for r in relays {
        let Ok(u) = url::Url::parse(&r.url) else { continue };
        let Some(host) = u.host_str() else { continue };
        let host = host.trim_matches(['[', ']']).to_string();
        let tls = matches!(u.scheme(), "wss" | "https");
        let port = u.port().map(i32::from).unwrap_or(if tls { 443 } else { 80 });
        let stun_port = r
            .stun
            .as_deref()
            .and_then(|s| s.rsplit_once(':'))
            .and_then(|(_, p)| p.parse::<i32>().ok())
            .unwrap_or(-1);
        let ip: Option<std::net::IpAddr> = host.parse().ok();
        let id = i32::from(r.id);
        regions.insert(
            id,
            DerpRegion {
                region_id: id,
                region_code: format!("sumunjang{id}"),
                region_name: if r.name.is_empty() { format!("sumunjang {id}") } else { r.name.clone() },
                nodes: vec![DerpNode {
                    name: format!("{id}a"),
                    region_id: id,
                    host_name: host.clone(),
                    ipv4: ip.filter(|i| i.is_ipv4()).map(|i| i.to_string()).unwrap_or_default(),
                    ipv6: ip.filter(|i| i.is_ipv6()).map(|i| i.to_string()).unwrap_or_default(),
                    stun_port,
                    derp_port: if port == 443 { 0 } else { port },
                    // 평문 중계(개발용)는 Tailscale 클라이언트가 TLS 검증 없이 붙게 둔다.
                    // 실제로 평문으로 붙으려면 클라이언트에 TS_DEBUG_USE_DERP_HTTP=1이 필요하다.
                    insecure_for_tests: !tls,
                }],
            },
        );
    }
    DerpMap { regions, omit_default_regions: true }
}

pub fn dns_config(dns: &DnsConfig, domain: &str) -> tailcfg::DnsConfig {
    let res = |ips: &[std::net::IpAddr]| ips.iter().map(|ip| Resolver { addr: ip.to_string() }).collect::<Vec<_>>();
    let mut routes: BTreeMap<String, Vec<Resolver>> =
        dns.routes.iter().map(|r| (r.domain.trim_end_matches('.').to_string(), res(&r.nameservers))).collect();
    // 메시 이름은 클라이언트가 맵으로 직접 답한다(MagicDNS).
    routes.entry(domain.to_string()).or_default();
    tailcfg::DnsConfig { resolvers: res(&dns.nameservers), routes, domains: vec![domain.to_string()], proxied: true }
}

/// 맵 하나를 응답으로. `prev_peers`는 이 스트림에서 지난번에 보낸 피어 ID(없어진 피어를 알리는 데 쓴다).
pub fn map_response(nm: &NetMap, ctx: &Ctx, prev_peers: &[i64]) -> MapResponse {
    let self_node = node(&nm.self_node, &nm.self_node.addresses, ctx);
    let peers: Vec<tailcfg::Node> = nm.peers.iter().map(|p| peer(p, ctx)).collect();
    let mut profiles: BTreeMap<i64, UserProfile> = BTreeMap::new();
    for n in std::iter::once(&nm.self_node).chain(nm.peers.iter().map(|p| &p.node)) {
        match &n.user {
            Some(u) if n.tags.is_empty() => {
                profiles.entry(user_id(&u.sub)).or_insert_with(|| UserProfile {
                    id: user_id(&u.sub),
                    login_name: if u.login.is_empty() { u.sub.clone() } else { u.login.clone() },
                    display_name: if u.display_name.is_empty() { u.login.clone() } else { u.display_name.clone() },
                });
            }
            _ => {
                profiles.entry(TAGGED_USER_ID).or_insert_with(|| UserProfile {
                    id: TAGGED_USER_ID,
                    login_name: "tagged-devices".into(),
                    display_name: "Tagged Devices".into(),
                });
            }
        }
    }
    let mut filters = BTreeMap::new();
    filters.insert("*".to_string(), None);
    let rules = filter_rules(&nm.packet_filter);
    if !rules.is_empty() {
        filters.insert("base".to_string(), Some(rules));
    }
    MapResponse {
        node: Some(self_node),
        derp_map: Some(derp_map(&nm.relays)),
        // 피어가 하나라도 있으면 전체 교체. 하나도 없으면(빈 목록은 "변경 없음"이라) 지난번 피어를 지운다.
        peers_removed: if peers.is_empty() { prev_peers.to_vec() } else { vec![] },
        peers,
        dns_config: Some(dns_config(&nm.dns, ctx.domain)),
        domain: ctx.domain.to_string(),
        packet_filters: Some(filters),
        user_profiles: profiles.into_values().collect(),
        control_time: Some(rfc3339(ctx.now)),
        ..Default::default()
    }
}

/// 응답에 담긴 피어 ID(다음 응답의 `prev_peers`).
pub fn peer_ids(r: &MapResponse) -> Vec<i64> {
    r.peers.iter().map(|p| p.id).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_proto::control::{DnsRoute, UserRef};
    use mesh_proto::keys::NodeKey;
    use mesh_proto::policy::PortRange;

    fn n(id: &str, ip: &str, user: Option<&str>) -> Node {
        Node {
            device_id: id.into(),
            name: id.into(),
            node_key: NodeKey([id.as_bytes()[0]; 32]),
            addresses: vec![ip.parse().unwrap()],
            key_expiry: 2_000_000_000,
            user: user.map(|s| UserRef { sub: s.into(), login: s.into(), display_name: String::new() }),
            tags: vec![],
        }
    }

    #[test]
    fn filter_conversion() {
        let r = filter_rules(&[
            policy::FilterRule {
                src: vec!["100.64.0.2/32".parse().unwrap()],
                dst: vec!["100.64.0.3/32".parse().unwrap()],
                proto: Proto::Tcp,
                ports: vec![PortRange::single(22), PortRange { first: 3389, last: 3390 }],
            },
            policy::FilterRule {
                src: vec!["100.64.0.0/10".parse().unwrap()],
                dst: vec!["100.64.0.3/32".parse().unwrap()],
                proto: Proto::Icmp,
                ports: vec![PortRange::single(1)],
            },
            policy::FilterRule { src: vec![], dst: vec!["100.64.0.3/32".parse().unwrap()], proto: Proto::Any, ports: vec![] },
        ]);
        assert_eq!(r.len(), 2, "출발지가 빈 규칙은 아무것도 허용하지 않으므로 뺀다");
        assert_eq!(r[0].src_ips, vec!["100.64.0.2/32"]);
        assert_eq!(r[0].ip_proto, vec![6]);
        assert_eq!(r[0].dst_ports.len(), 2);
        assert_eq!(r[0].dst_ports[1], NetPortRange { ip: "100.64.0.3/32".into(), ports: tailcfg::PortRange { first: 3389, last: 3390 } });
        assert_eq!(r[1].ip_proto, vec![1, 58]);
        assert_eq!(r[1].dst_ports[0].ports, tailcfg::PortRange { first: 0, last: 65535 });
    }

    #[test]
    fn derp_map_from_relays() {
        let m = derp_map(&[
            RelayNode { id: 1, name: "default".into(), url: "wss://mesh.example.com/api/v1/mesh/relay".into(), stun: Some("mesh.example.com:3478".into()) },
            RelayNode { id: 2, name: "".into(), url: "ws://127.0.0.1:4000/api/v1/mesh/relay".into(), stun: None },
        ]);
        let a = &m.regions[&1].nodes[0];
        assert_eq!((a.host_name.as_str(), a.derp_port, a.stun_port, a.insecure_for_tests), ("mesh.example.com", 0, 3478, false));
        let b = &m.regions[&2].nodes[0];
        assert_eq!((b.ipv4.as_str(), b.derp_port, b.stun_port, b.insecure_for_tests), ("127.0.0.1", 4000, -1, true));
        assert!(m.omit_default_regions);
    }

    #[test]
    fn empty_filter_is_deny_all_and_removed_peers_are_reported() {
        let nm = NetMap {
            version: 3,
            self_node: n("a", "100.64.0.2/32", Some("u1")),
            peers: vec![],
            packet_filter: vec![],
            egress_routes: vec![],
            egress_grants: vec![],
            dns: DnsConfig { suffix: "mesh.example".into(), nameservers: vec![], routes: vec![DnsRoute { domain: "corp.".into(), nameservers: vec!["10.0.0.53".parse().unwrap()] }] },
            relays: vec![],
            keepalive_secs: 25,
            update: None,
        };
        let ts = HashMap::new();
        let ctx = Ctx { domain: domain_of(&nm.dns, "x"), ts_nodes: &ts, now: 1 };
        let r = map_response(&nm, &ctx, &[5, 6]);
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["PacketFilters"], serde_json::json!({"*": null}), "필터가 없으면 이전 필터를 지워 모두 거부");
        assert_eq!(v["PeersRemoved"], serde_json::json!([5, 6]));
        assert!(v.get("Peers").is_none());
        assert_eq!(v["Node"]["Name"], "a.mesh.example.");
        assert_eq!(v["Domain"], "mesh.example");
        assert_eq!(v["DNSConfig"]["Routes"]["corp"][0]["Addr"], "10.0.0.53");
        assert!(v["DNSConfig"]["Routes"]["mesh.example"].as_array().unwrap().is_empty());
    }

    #[test]
    fn peers_users_routes_and_ts_extras() {
        let mut gw = n("g", "100.64.0.9/32", None);
        gw.tags = vec!["tag:exit".into()];
        let nm = NetMap {
            version: 1,
            self_node: n("a", "100.64.0.2/32", Some("u1")),
            peers: vec![
                Peer {
                    node: n("b", "100.64.0.3/32", Some("u1")),
                    allowed_ips: vec!["100.64.0.3/32".parse().unwrap()],
                    endpoints: vec!["203.0.113.5:41641".parse().unwrap()],
                    home_relay: Some(1),
                    online: true,
                    last_seen: None,
                },
                Peer {
                    node: gw,
                    allowed_ips: vec!["100.64.0.9/32".parse().unwrap(), "203.0.113.0/24".parse().unwrap()],
                    endpoints: vec![],
                    home_relay: None,
                    online: false,
                    last_seen: Some(1_700_000_000),
                },
            ],
            packet_filter: vec![policy::FilterRule { src: vec!["100.64.0.3/32".parse().unwrap()], dst: vec!["100.64.0.2/32".parse().unwrap()], proto: Proto::Any, ports: vec![] }],
            egress_routes: vec![],
            egress_grants: vec![],
            dns: DnsConfig::default(),
            relays: vec![],
            keepalive_secs: 25,
            update: None,
        };
        let mut ts = HashMap::new();
        ts.insert(
            [b'b'; 32],
            NodeRecord {
                node_key: [b'b'; 32],
                machine_key: [7; 32],
                device_id: "b".into(),
                disco_key: [8; 32],
                capver: 139,
                hostinfo: tailcfg::Hostinfo { os: "iOS".into(), hostname: "phone".into(), ..Default::default() },
                user_sub: "u1".into(),
                user_login: "u1".into(),
                user_name: "".into(),
                created_at: 1,
                logged_out: false,
            },
        );
        let ctx = Ctx { domain: "ts.sumunjang.internal", ts_nodes: &ts, now: 1 };
        let r = map_response(&nm, &ctx, &[]);
        assert_eq!(r.peers.len(), 2);
        let b = &r.peers[0];
        assert_eq!(b.disco_key, DiscoKey([8; 32]));
        assert_eq!(b.machine, MachineKey([7; 32]));
        assert_eq!((b.home_derp, b.legacy_derp.as_str()), (1, "127.3.3.40:1"));
        assert_eq!(b.endpoints, vec!["203.0.113.5:41641"]);
        assert_eq!(b.hostinfo.os, "iOS");
        assert_eq!(b.user, user_id("u1"));
        let g = &r.peers[1];
        assert!(g.disco_key.is_zero(), "sumunjang 기기는 디스코 키가 없다");
        assert_eq!(g.primary_routes, vec!["203.0.113.0/24"], "출구 접두사를 subnet route로 광고");
        assert_eq!(g.user, TAGGED_USER_ID);
        assert_eq!(g.online, Some(false));
        assert_eq!(r.user_profiles.len(), 2);
        assert!(r.packet_filters.as_ref().unwrap().contains_key("base"));
        assert!(r.peers_removed.is_empty());
        assert_eq!(peer_ids(&r), vec![node_id("b"), node_id("g")]);
        // 맵 형식으로 바꿔도 Go 쪽에서 읽을 모양: 끝에 점이 붙은 FQDN, CIDR 문자열.
        assert_eq!(r.node.as_ref().unwrap().name, "a.ts.sumunjang.internal.");
        assert_eq!(r.node.as_ref().unwrap().addresses, vec!["100.64.0.2/32"]);
    }

    #[test]
    fn ids_are_stable_and_positive() {
        assert_eq!(node_id("x"), node_id("x"));
        assert_ne!(node_id("x"), user_id("x"));
        assert!(node_id("x") > 0 && node_id("x") < (1 << 53));
    }
}
