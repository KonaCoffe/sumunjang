//! NetMap → 피어 설정, 패킷 경로 선택, OS에 설치할 상태. 모두 순수 함수다.

use crate::egress::{EgressAction, EgressPlan};
use ipnet::IpNet;
use mesh_proto::control::{DeviceId, DnsConfig, NetMap};
use mesh_proto::keys::NodeKey;
use platform::{DnsDomain, FirewallRules, Route, SplitDns};
use serde::Serialize;
use std::collections::{BTreeSet, HashSet};
use std::net::{IpAddr, SocketAddr};

/// WireGuard 피어 하나의 설정.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerConfig {
    pub device_id: DeviceId,
    pub name: String,
    pub key: NodeKey,
    /// 메시 주소 중 AllowedIPs 안에 있는 것.
    pub addresses: Vec<IpNet>,
    /// 이 피어에게서 받아들일 출발지(cryptokey routing). 0/0은 빠진다.
    pub allowed_ips: Vec<IpNet>,
    pub endpoints: Vec<SocketAddr>,
    pub home_relay: Option<u16>,
    pub online: bool,
    pub keepalive: Option<u16>,
}

impl PeerConfig {
    pub fn allows_src(&self, ip: IpAddr) -> bool {
        self.allowed_ips.iter().any(|n| n.contains(&ip))
    }
}

/// NetMap의 피어를 WireGuard 설정으로 바꾼다.
///
/// - 자기 자신, 중복 키, 키가 만료된 피어(`key_expiry`가 0이 아니고 `now_unix` 이전)는 뺀다.
/// - AllowedIPs의 0/0은 버린다. 메시 주소도 AllowedIPs 안에 있는 것만 쓴다(서버가 권한의 출처).
pub fn peer_configs(map: &NetMap, now_unix: i64) -> Vec<PeerConfig> {
    let keepalive = (map.keepalive_secs > 0).then_some(map.keepalive_secs);
    let mut seen: HashSet<NodeKey> = HashSet::from([map.self_node.node_key]);
    let mut out = vec![];
    for p in &map.peers {
        let n = &p.node;
        if !seen.insert(n.node_key) {
            tracing::warn!(peer = %n.name, key = %n.node_key.short(), "자기 자신이거나 중복된 키라 뺍니다");
            continue;
        }
        if n.key_expiry != 0 && n.key_expiry <= now_unix {
            tracing::info!(peer = %n.name, "키가 만료된 피어라 뺍니다");
            continue;
        }
        let allowed_ips: Vec<IpNet> = p.allowed_ips.iter().map(|a| a.trunc()).filter(|a| a.prefix_len() != 0).collect();
        let addresses = n.addresses.iter().copied().filter(|a| allowed_ips.iter().any(|al| al.contains(a))).collect();
        out.push(PeerConfig {
            device_id: n.device_id.clone(),
            name: n.name.clone(),
            key: n.node_key,
            addresses,
            allowed_ips,
            endpoints: p.endpoints.clone(),
            home_relay: p.home_relay,
            online: p.online,
            keepalive,
        });
    }
    out
}

/// 나가는 패킷의 목적지 판정.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Destination {
    /// 메시 피어 주소.
    Mesh { device_id: DeviceId, name: String },
    /// 출구 규칙에 맞음.
    Egress { rule_id: String, action: EgressAction, degraded: bool, via_name: Option<String> },
    /// 피어가 광고한 서브넷(출구 규칙이 아닌 AllowedIPs).
    Subnet { device_id: DeviceId, name: String, prefix: IpNet },
    /// 이 기기 자신.
    SelfAddr,
    /// 어느 규칙에도 맞지 않음: 원래 인터넷으로 나간다(어댑터로 오면 버린다).
    Direct,
}

/// 패킷 경로 선택기. 순서: 자기 주소 → 메시 주소 → 출구 규칙(첫 일치) → 서브넷(최장 일치) → 직접.
#[derive(Debug, Clone, Default)]
pub struct Router {
    self_addrs: Vec<IpNet>,
    peers: Vec<PeerConfig>,
    egress_prefixes: Vec<IpNet>,
    plan: EgressPlan,
}

impl Router {
    /// `egress_prefixes`는 서버 출구 규칙의 원래 접두사 전체(동작과 무관하게 서브넷 경로에서 뺄 범위).
    pub fn new(self_addrs: Vec<IpNet>, peers: Vec<PeerConfig>, egress_prefixes: Vec<IpNet>, plan: EgressPlan) -> Self {
        Self { self_addrs, peers, egress_prefixes, plan }
    }

    pub fn plan(&self) -> &EgressPlan {
        &self.plan
    }

    /// 이 피어에게서 온 패킷의 출발지로 받아들이는가: 서버가 준 AllowedIPs,
    /// 또는 지금 이 피어로 내보내는 출구 접두사(장애로 넘긴 경우 서버 AllowedIPs에는 없다).
    pub fn accepts_from(&self, peer: &PeerConfig, src: IpAddr) -> bool {
        peer.allows_src(src) || self.plan.routes_via(&peer.device_id, src)
    }

    pub fn is_self(&self, ip: IpAddr) -> bool {
        self.self_addrs.iter().any(|a| a.addr() == ip)
    }

    fn peer_by_id(&self, id: &str) -> Option<&PeerConfig> {
        self.peers.iter().find(|p| p.device_id == id)
    }

    fn in_egress(&self, n: &IpNet) -> bool {
        self.egress_prefixes.iter().any(|e| e.contains(n) || n.contains(e))
    }

    /// 서브넷 경로로 쓸 (피어, 접두사): 메시 주소도 아니고 출구 규칙 범위와도 겹치지 않는 AllowedIPs.
    fn subnet_routes(&self) -> impl Iterator<Item = (&PeerConfig, IpNet)> {
        self.peers.iter().flat_map(move |p| {
            p.allowed_ips
                .iter()
                .filter(move |a| !p.addresses.contains(a) && !self.in_egress(a))
                .map(move |a| (p, *a))
        })
    }

    pub fn lookup(&self, ip: IpAddr) -> Destination {
        if self.is_self(ip) {
            return Destination::SelfAddr;
        }
        if let Some(p) = self.peers.iter().find(|p| p.addresses.iter().any(|a| a.contains(&ip))) {
            return Destination::Mesh { device_id: p.device_id.clone(), name: p.name.clone() };
        }
        if let Some(e) = self.plan.lookup(ip) {
            let via_name = match &e.action {
                EgressAction::Via(id) => self.peer_by_id(id).map(|p| p.name.clone()),
                _ => None,
            };
            return Destination::Egress { rule_id: e.rule_id.clone(), action: e.action.clone(), degraded: e.degraded, via_name };
        }
        if let Some((p, prefix)) =
            self.subnet_routes().filter(|(_, n)| n.contains(&ip)).max_by_key(|(_, n)| n.prefix_len())
        {
            return Destination::Subnet { device_id: p.device_id.clone(), name: p.name.clone(), prefix };
        }
        Destination::Direct
    }

    /// 패킷을 보낼 피어 키. 차단·직접·모름은 `None`(버림).
    pub fn peer_for(&self, ip: IpAddr) -> Option<NodeKey> {
        let id = match self.lookup(ip) {
            Destination::Mesh { device_id, .. } | Destination::Subnet { device_id, .. } => device_id,
            Destination::Egress { action: EgressAction::Via(id), .. } => id,
            _ => return None,
        };
        self.peer_by_id(&id).map(|p| p.key)
    }

    /// OS에 설치할 경로.
    pub fn routes(&self) -> BTreeSet<Route> {
        let mut out = BTreeSet::new();
        for p in &self.peers {
            for a in &p.addresses {
                out.insert(Route::tun(*a));
            }
        }
        for (_, n) in self.subnet_routes() {
            out.insert(Route::tun(n));
        }
        for e in &self.plan.entries {
            match e.action {
                EgressAction::Via(_) => {
                    out.insert(Route::tun(e.prefix));
                }
                EgressAction::Block => {
                    out.insert(Route::blackhole(e.prefix));
                }
                EgressAction::Direct => {}
            }
        }
        out.retain(|r| r.prefix.prefix_len() != 0);
        out
    }

    pub fn firewall(&self) -> FirewallRules {
        let mut fw = FirewallRules::default();
        for e in &self.plan.entries {
            match e.action {
                EgressAction::Via(_) => fw.tun_only.push(e.prefix),
                EgressAction::Block => fw.block.push(e.prefix),
                EgressAction::Direct => {}
            }
        }
        fw
    }
}

/// NetMap의 DNS 설정을 split DNS로.
pub fn split_dns(dns: &DnsConfig) -> SplitDns {
    let mut domains = vec![];
    if !dns.suffix.is_empty() && !dns.nameservers.is_empty() {
        domains.push(DnsDomain { domain: dns.suffix.clone(), nameservers: dns.nameservers.clone() });
    }
    for r in &dns.routes {
        if !r.nameservers.is_empty() {
            domains.push(DnsDomain { domain: r.domain.clone(), nameservers: r.nameservers.clone() });
        }
    }
    SplitDns { domains }
}

/// 경로 차이: (지울 것, 더할 것). 같은 접두사의 종류가 바뀌면 지우고 더한다.
pub fn diff_routes(old: &BTreeSet<Route>, new: &BTreeSet<Route>) -> (Vec<Route>, Vec<Route>) {
    (old.difference(new).copied().collect(), new.difference(old).copied().collect())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
        use mesh_proto::control::{Node, Peer};
    use mesh_proto::policy::{EgressRoute, OnFailure};
    use std::collections::BTreeMap;

    pub fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    pub fn node(id: &str, key: u8, addr: &str) -> Node {
        Node {
            device_id: id.into(),
            name: format!("{id}-name"),
            node_key: NodeKey([key; 32]),
            addresses: vec![net(addr)],
            key_expiry: 0,
            user: None,
            tags: vec![],
        }
    }

    pub fn peer(id: &str, key: u8, addr: &str, extra: &[&str]) -> Peer {
        let mut allowed = vec![net(addr)];
        allowed.extend(extra.iter().map(|e| net(e)));
        Peer { node: node(id, key, addr), allowed_ips: allowed, endpoints: vec![], home_relay: Some(1), online: true, last_seen: None }
    }

    pub fn map(peers: Vec<Peer>) -> NetMap {
        NetMap {
            version: 1,
            self_node: node("me", 1, "100.64.0.1/32"),
            peers,
            packet_filter: vec![],
            egress_routes: vec![],
            egress_grants: vec![],
            dns: DnsConfig::default(),
            relays: vec![],
            keepalive_secs: 25,
            update: None,
        }
    }

    #[test]
    fn netmap_to_peer_configs() {
        let mut m = map(vec![
            peer("a", 2, "100.64.0.2/32", &["10.20.0.0/16", "0.0.0.0/0"]),
            peer("dup", 2, "100.64.0.3/32", &[]),
            peer("self", 1, "100.64.0.4/32", &[]),
            peer("old", 5, "100.64.0.5/32", &[]),
        ]);
        m.peers[0].endpoints = vec!["203.0.113.5:41641".parse().unwrap()];
        m.peers[3].node.key_expiry = 100;
        // 주소가 AllowedIPs 밖이면 쓰지 않는다
        let mut b = peer("b", 6, "100.64.0.6/32", &[]);
        b.allowed_ips = vec![net("100.64.0.99/32")];
        m.peers.push(b);

        let cfg = peer_configs(&m, 200);
        assert_eq!(cfg.iter().map(|c| c.device_id.as_str()).collect::<Vec<_>>(), vec!["a", "b"]);
        let a = &cfg[0];
        assert_eq!(a.allowed_ips, vec![net("100.64.0.2/32"), net("10.20.0.0/16")], "0/0 제거");
        assert_eq!(a.addresses, vec![net("100.64.0.2/32")]);
        assert_eq!(a.keepalive, Some(25));
        assert_eq!(a.endpoints.len(), 1);
        assert!(cfg[1].addresses.is_empty());
        m.keepalive_secs = 0;
        assert_eq!(peer_configs(&m, 0)[0].keepalive, None);
    }

    fn router_with_egress(gw_up: bool) -> Router {
        let mut m = map(vec![
            peer("gw", 2, "100.64.0.2/32", &["203.0.113.0/24"]),
            peer("office", 3, "100.64.0.3/32", &["10.20.0.0/16"]),
        ]);
        m.egress_routes =
            vec![EgressRoute { rule_id: "cust".into(), priority: 10, prefixes: vec![net("203.0.113.0/24")], via: vec!["gw".into()], on_failure: OnFailure::Block, locked: true }];
        let peers = peer_configs(&m, 0);
        let exits = BTreeMap::from([("gw".to_string(), gw_up)]);
        let plan = EgressPlan::compute(&m.egress_routes, &exits);
        Router::new(m.self_node.addresses.clone(), peers, vec![net("203.0.113.0/24")], plan)
    }

    #[test]
    fn router_lookup_order() {
        let r = router_with_egress(true);
        assert_eq!(r.lookup("100.64.0.1".parse().unwrap()), Destination::SelfAddr);
        assert!(matches!(r.lookup("100.64.0.3".parse().unwrap()), Destination::Mesh { device_id, .. } if device_id == "office"));
        assert!(matches!(r.lookup("203.0.113.9".parse().unwrap()), Destination::Egress { action: EgressAction::Via(ref id), .. } if id == "gw"));
        assert!(matches!(r.lookup("10.20.1.1".parse().unwrap()), Destination::Subnet { ref device_id, .. } if device_id == "office"));
        assert_eq!(r.lookup("8.8.8.8".parse().unwrap()), Destination::Direct);
        assert_eq!(r.peer_for("203.0.113.9".parse().unwrap()), Some(NodeKey([2; 32])));
        assert_eq!(r.peer_for("8.8.8.8".parse().unwrap()), None);
    }

    #[test]
    fn os_state_follows_plan() {
        let up = router_with_egress(true);
        let routes = up.routes();
        assert!(routes.contains(&Route::tun(net("203.0.113.0/24"))));
        assert!(routes.contains(&Route::tun(net("10.20.0.0/16"))));
        assert!(routes.contains(&Route::tun(net("100.64.0.2/32"))));
        assert_eq!(up.firewall().tun_only, vec![net("203.0.113.0/24")]);

        let down = router_with_egress(false);
        assert_eq!(down.peer_for("203.0.113.9".parse().unwrap()), None, "block이면 어느 피어로도 안 보낸다");
        let (remove, add) = diff_routes(&routes, &down.routes());
        assert_eq!(remove, vec![Route::tun(net("203.0.113.0/24"))]);
        assert_eq!(add, vec![Route::blackhole(net("203.0.113.0/24"))]);
        assert_eq!(down.firewall().block, vec![net("203.0.113.0/24")]);
    }

    #[test]
    fn next_failover_moves_prefix_to_backup_peer() {
        // mesh-policy는 출구 접두사를 via[0]에만 붙인다. 백업(gw2)의 AllowedIPs에는 없다.
        let mut m = map(vec![
            peer("gw1", 2, "100.64.0.2/32", &["10.20.0.0/16"]),
            peer("gw2", 3, "100.64.0.3/32", &[]),
        ]);
        m.egress_routes = vec![EgressRoute {
            rule_id: "office".into(),
            priority: 20,
            prefixes: vec![net("10.20.0.0/16")],
            via: vec!["gw1".into(), "gw2".into()],
            on_failure: OnFailure::Next,
            locked: true,
        }];
        let peers = peer_configs(&m, 0);
        let gw2 = peers[1].clone();
        let ip: IpAddr = "10.20.1.1".parse().unwrap();
        let mk = |gw1_up: bool| {
            let exits = BTreeMap::from([("gw1".to_string(), gw1_up), ("gw2".to_string(), true)]);
            Router::new(m.self_node.addresses.clone(), peers.clone(), vec![net("10.20.0.0/16")], EgressPlan::compute(&m.egress_routes, &exits))
        };
        let r = mk(true);
        assert_eq!(r.peer_for(ip), Some(NodeKey([2; 32])));
        assert!(!r.accepts_from(&gw2, ip), "평소에는 gw2가 그 대역 출발지로 보낼 수 없다");
        let r = mk(false);
        assert_eq!(r.peer_for(ip), Some(NodeKey([3; 32])));
        assert!(r.accepts_from(&gw2, ip), "넘긴 뒤에는 gw2의 응답을 받는다");
        assert!(!r.accepts_from(&gw2, "8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn dns_conversion() {
        let d = DnsConfig {
            suffix: "mesh.sumunjang.internal".into(),
            nameservers: vec!["100.64.0.53".parse().unwrap()],
            routes: vec![
                mesh_proto::control::DnsRoute { domain: "corp.example".into(), nameservers: vec!["10.0.0.53".parse().unwrap()] },
                mesh_proto::control::DnsRoute { domain: "empty.example".into(), nameservers: vec![] },
            ],
        };
        let s = split_dns(&d);
        assert_eq!(s.domains.iter().map(|d| d.domain.as_str()).collect::<Vec<_>>(), vec!["mesh.sumunjang.internal", "corp.example"]);
        assert!(split_dns(&DnsConfig::default()).domains.is_empty());
    }
}
