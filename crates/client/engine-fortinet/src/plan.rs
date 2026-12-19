//! 게이트웨이가 준 설정을 규칙표·DNS로 바꾸는 순수 함수.
//!
//! - 0/0은 설치하지 않는다(설계 원칙). 게이트웨이 경로 중 `/0`·`/1`은 버리고, "제외" 목록(split-exclude)이나 경로 없음(전체 터널)은
//!   게이트웨이 경로를 쓰지 않는다. 그때는 프로필에서 사용자가 고른 접두사(`routes`)만 보낸다. 받을 접두사가 하나도 없으면 연결하지 않는다.
//! - DNS: 도메인이 있으면 그 도메인만 게이트웨이 DNS로 보내는 split DNS. 도메인 없이 서버만 있으면 전역 DNS를 바꾸지 않는다(경고).
//!   DNS 서버 주소가 경로에 없으면 `/32`로 더해 터널로 보낸다.

use crate::error::FortiError;
use crate::gateway::TunnelConfig;
use ipnet::{IpNet, Ipv4Net};
use platform::{DnsDomain, SplitDns};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr};

/// 프로필의 경로·DNS 선택.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteOptions {
    /// 게이트웨이의 split-tunnel 경로를 쓴다(기본 true).
    #[serde(default = "yes")]
    pub use_gateway_routes: bool,
    /// 더 보낼 접두사(IPv4). `/0`·`/1`은 받지 않는다.
    #[serde(default)]
    pub routes: Vec<Ipv4Net>,
    /// 게이트웨이 DNS로 보낼 도메인(게이트웨이가 준 것에 더한다).
    #[serde(default)]
    pub dns_domains: Vec<String>,
    /// 게이트웨이가 DNS 서버를 주지 않을 때 쓸 서버.
    #[serde(default)]
    pub dns_servers: Vec<Ipv4Addr>,
}

fn yes() -> bool {
    true
}

impl Default for RouteOptions {
    fn default() -> Self {
        Self { use_gateway_routes: true, routes: vec![], dns_domains: vec![], dns_servers: vec![] }
    }
}

impl RouteOptions {
    /// 저장하기 전 검사. 도메인은 소문자로 고친다.
    pub fn normalize(&mut self) -> Result<(), FortiError> {
        for r in &mut self.routes {
            *r = r.trunc();
            if r.prefix_len() <= 1 {
                return Err(FortiError::Config(format!("{r}: 0/0(과 /1 쪼개기)은 넣을 수 없습니다")));
            }
        }
        self.routes.dedup();
        let mut doms = vec![];
        for d in &self.dns_domains {
            let d = d.trim().trim_matches('.').to_ascii_lowercase();
            if d.is_empty() || !d.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.') {
                return Err(FortiError::Config(format!("DNS 도메인이 올바르지 않습니다: {d:?}")));
            }
            if !doms.contains(&d) {
                doms.push(d);
            }
        }
        self.dns_domains = doms;
        Ok(())
    }
}

/// 터널 하나가 OS·규칙표에 낼 것.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TunnelPlan {
    pub address: Ipv4Addr,
    /// 규칙표에 낼 접두사(이 순서대로).
    pub routes: Vec<IpNet>,
    pub dns_servers: Vec<Ipv4Addr>,
    pub dns_domains: Vec<String>,
    pub warnings: Vec<String>,
}

impl TunnelPlan {
    pub fn split_dns(&self) -> SplitDns {
        if self.dns_servers.is_empty() {
            return SplitDns::default();
        }
        let ns: Vec<IpAddr> = self.dns_servers.iter().map(|a| IpAddr::V4(*a)).collect();
        SplitDns { domains: self.dns_domains.iter().map(|d| DnsDomain { domain: d.clone(), nameservers: ns.clone() }).collect() }
    }
}

pub fn plan(tc: &TunnelConfig, address: Ipv4Addr, opts: &RouteOptions) -> Result<TunnelPlan, FortiError> {
    let mut warnings = vec![];
    let mut routes: Vec<Ipv4Net> = vec![];
    if opts.use_gateway_routes {
        if tc.split_exclude {
            warnings.push("게이트웨이가 제외 목록(split-exclude) 방식이라 0/0이 필요합니다. 0/0은 설치하지 않고 프로필의 routes만 보냅니다".into());
        } else if tc.routes.is_empty() {
            warnings.push("게이트웨이가 전체 터널(0/0)을 요구합니다. 0/0은 설치하지 않고 프로필의 routes만 보냅니다".into());
        } else {
            for r in &tc.routes {
                if r.prefix_len() <= 1 {
                    warnings.push(format!("게이트웨이 경로 {r}는 0/0에 가까워 넣지 않습니다"));
                } else if !routes.contains(r) {
                    routes.push(*r);
                }
            }
        }
    }
    for r in &opts.routes {
        let r = r.trunc();
        if r.prefix_len() > 1 && !routes.contains(&r) {
            routes.push(r);
        }
    }
    if routes.is_empty() {
        return Err(FortiError::Config("터널로 보낼 접두사가 없습니다. 프로필 routes에 사내 대역을 적으세요(0/0은 넣지 않습니다)".into()));
    }
    let dns_servers = if tc.dns.is_empty() { opts.dns_servers.clone() } else { tc.dns.clone() };
    let mut dns_domains = tc.dns_domains.clone();
    for d in &opts.dns_domains {
        if !dns_domains.contains(d) {
            dns_domains.push(d.clone());
        }
    }
    if !dns_servers.is_empty() {
        if dns_domains.is_empty() {
            warnings.push("DNS 도메인이 없어 전역 DNS는 바꾸지 않습니다(프로필 dns_domains에 적으면 그 도메인만 게이트웨이 DNS로 보냅니다)".into());
        } else {
            for s in &dns_servers {
                if !routes.iter().any(|r| r.contains(s)) {
                    routes.push(Ipv4Net::new(*s, 32).expect("/32"));
                }
            }
        }
    }
    Ok(TunnelPlan { address, routes: routes.into_iter().map(IpNet::V4).collect(), dns_servers, dns_domains, warnings })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> Ipv4Net {
        s.parse().unwrap()
    }
    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    #[test]
    fn split_routes_and_dns() {
        let tc = TunnelConfig {
            routes: vec![n("10.10.0.0/16"), n("0.0.0.0/1"), n("192.168.7.0/24")],
            dns: vec![ip("10.10.0.53"), ip("172.20.0.53")],
            dns_domains: vec!["corp.example".into()],
            ppp: true,
            ..Default::default()
        };
        let opts = RouteOptions { routes: vec![n("172.30.0.0/16"), n("10.10.0.0/16")], dns_domains: vec!["lab.example".into()], ..Default::default() };
        let p = plan(&tc, ip("10.212.134.7"), &opts).unwrap();
        let r: Vec<String> = p.routes.iter().map(|x| x.to_string()).collect();
        assert_eq!(r, vec!["10.10.0.0/16", "192.168.7.0/24", "172.30.0.0/16", "172.20.0.53/32"]);
        assert_eq!(p.dns_domains, vec!["corp.example", "lab.example"]);
        assert_eq!(p.warnings.len(), 1, "{:?}", p.warnings);
        let dns = p.split_dns();
        assert_eq!(dns.domains.len(), 2);
        assert_eq!(dns.domains[1].nameservers, vec![IpAddr::V4(ip("10.10.0.53")), IpAddr::V4(ip("172.20.0.53"))]);
    }

    #[test]
    fn full_tunnel_needs_user_routes() {
        let full = TunnelConfig { ppp: true, dns: vec![ip("10.0.0.53")], ..Default::default() };
        assert!(matches!(plan(&full, ip("10.1.1.1"), &RouteOptions::default()), Err(FortiError::Config(_))));
        let p = plan(&full, ip("10.1.1.1"), &RouteOptions { routes: vec![n("10.0.0.0/8")], ..Default::default() }).unwrap();
        assert_eq!(p.routes, vec!["10.0.0.0/8".parse::<IpNet>().unwrap()]);
        // 도메인이 없으면 전역 DNS는 그대로(경고 두 개: 전체 터널, DNS).
        assert_eq!(p.warnings.len(), 2);
        assert!(p.split_dns().domains.is_empty());
        // 제외 목록도 0/0이 필요하므로 같다.
        let ex = TunnelConfig { ppp: true, split_exclude: true, routes: vec![n("10.0.0.0/8")], ..Default::default() };
        assert!(plan(&ex, ip("10.1.1.1"), &RouteOptions::default()).is_err());
        // 게이트웨이 경로를 끄면 사용자 경로만.
        let tc = TunnelConfig { ppp: true, routes: vec![n("10.0.0.0/8")], ..Default::default() };
        let p = plan(&tc, ip("10.1.1.1"), &RouteOptions { use_gateway_routes: false, routes: vec![n("10.5.0.0/16")], ..Default::default() }).unwrap();
        assert_eq!(p.routes, vec!["10.5.0.0/16".parse::<IpNet>().unwrap()]);
        // 게이트웨이 DNS가 없으면 프로필 서버를 쓴다.
        let p = plan(&tc, ip("10.1.1.1"), &RouteOptions { dns_servers: vec![ip("10.0.0.2")], dns_domains: vec!["x.example".into()], ..Default::default() }).unwrap();
        assert_eq!(p.dns_servers, vec![ip("10.0.0.2")]);
        assert_eq!(p.routes.len(), 1, "DNS 서버가 이미 경로 안에 있다");
    }

    #[test]
    fn normalize_options() {
        let mut o = RouteOptions { routes: vec![n("10.1.2.3/16")], dns_domains: vec![" Corp.Example. ".into(), "corp.example".into()], ..Default::default() };
        o.normalize().unwrap();
        assert_eq!(o.routes, vec![n("10.1.0.0/16")]);
        assert_eq!(o.dns_domains, vec!["corp.example"]);
        assert!(RouteOptions { routes: vec![n("128.0.0.0/1")], ..Default::default() }.normalize().is_err());
        assert!(RouteOptions { dns_domains: vec!["a b".into()], ..Default::default() }.normalize().is_err());
        let d: RouteOptions = serde_json::from_str("{}").unwrap();
        assert!(d.use_gateway_routes);
    }
}
