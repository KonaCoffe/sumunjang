//! 게이트웨이가 준 경로·DNS를 규칙표에 낼 것으로 바꾼다(순수 함수).
//!
//! - 분할 경로(`Split-Include`)가 있으면 그것만 가져간다. `Split-Exclude`와 **게이트웨이 자신의 주소(/32)**는 뺀다
//!   (게이트웨이로 가는 TLS가 터널 안으로 빨려 들어가는 고리를 막는다).
//! - 분할 경로가 없으면(게이트웨이가 "전부"를 원함, 또는 `/0`·`/1`만 줌) **0/0을 설치하지 않는다.**
//!   프로필에 사용자가 고른 접두사(`routes`)가 있으면 그것만 보내고, 없으면 연결을 거절한다.
//!   표준 WireGuard의 0/0 처리(`docs/client-agent.md` 8.2)와 같은 원칙이다.
//! - DNS는 도메인 단위 split DNS만 한다. 도메인은 `Split-DNS` → `Default-Domain` → 프로필 `dns_domains` 순으로 고른다.
//!   도메인이 없으면 DNS를 바꾸지 않는다(전역 DNS를 가로채지 않는다).

use crate::cstp::TunnelConfig;
use crate::AcError;
use engine_mesh::egress::subtract;
use ipnet::{IpNet, Ipv4Net};
use platform::{DnsDomain, SplitDns};
use std::net::IpAddr;

/// 엔진이 규칙표·OS에 낼 것.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// 터널 주소(/32).
    pub address: IpNet,
    /// 규칙표에 낼 접두사(서로 겹치지 않음).
    pub routes: Vec<IpNet>,
    /// 뺀 것(Split-Exclude, 게이트웨이 주소).
    pub excluded: Vec<IpNet>,
    pub dns: SplitDns,
    /// 게이트웨이가 전체 터널을 원했고 사용자 접두사로 대신했는가.
    pub tunnel_all: bool,
    pub warnings: Vec<String>,
}

/// 사용자 엔진이 낼 수 없는 접두사(0/0과 그것을 반으로 쪼갠 /1).
pub fn too_wide(p: &IpNet) -> bool {
    p.prefix_len() <= 1
}

pub fn build(tc: &TunnelConfig, gateway: IpAddr, user_routes: &[IpNet], user_dns_domains: &[String]) -> Result<Plan, AcError> {
    let mut warnings: Vec<String> = tc.ignored.iter().map(|x| format!("쓰지 않은 게이트웨이 값: {x}")).collect();
    let includes: Vec<IpNet> = tc.include.iter().filter(|p| p.prefix_len() > 1).map(|p| IpNet::V4(*p)).collect();
    let tunnel_all = includes.is_empty();
    let base: Vec<IpNet> = if tunnel_all {
        let chosen: Vec<IpNet> = user_routes.iter().copied().filter(|p| !too_wide(p)).collect();
        if chosen.is_empty() {
            return Err(AcError::Routes(
                "게이트웨이가 분할 경로 없이 모든 트래픽(0/0)을 요구합니다. 0/0은 설치하지 않으므로 프로필 routes에 이 터널로 보낼 접두사를 고르세요".into(),
            ));
        }
        warnings.push("게이트웨이가 전체 터널을 요구해 프로필 routes의 접두사만 보냅니다".into());
        chosen
    } else {
        if !user_routes.is_empty() {
            warnings.push("게이트웨이가 분할 경로를 줬으므로 프로필 routes는 쓰지 않습니다".into());
        }
        includes
    };
    let mut excluded: Vec<IpNet> = tc.exclude.iter().map(|p| IpNet::V4(*p)).collect();
    excluded.push(IpNet::from(gateway));
    let mut routes: Vec<IpNet> = vec![];
    for p in base {
        let p = p.trunc();
        for piece in subtract(p, &excluded) {
            // 앞에서 이미 덮인 조각은 버리고, 앞의 것과 겹치면 겹친 부분을 뺀다.
            for q in subtract(piece, &routes) {
                routes.push(q);
            }
        }
    }
    if routes.is_empty() {
        return Err(AcError::Routes("분할 경로에서 제외 대역과 게이트웨이 주소를 빼고 나니 보낼 대역이 없습니다".into()));
    }

    let servers: Vec<IpAddr> = tc.dns.iter().map(|a| IpAddr::V4(*a)).collect();
    let domains: Vec<String> = if !tc.split_dns.is_empty() {
        tc.split_dns.clone()
    } else if !tc.default_domains.is_empty() {
        tc.default_domains.clone()
    } else {
        user_dns_domains.to_vec()
    };
    let dns = if servers.is_empty() {
        if !domains.is_empty() {
            warnings.push("게이트웨이가 DNS 서버를 주지 않아 DNS는 바꾸지 않습니다".into());
        }
        SplitDns::default()
    } else if domains.is_empty() {
        warnings.push("DNS 도메인이 없어 DNS는 바꾸지 않습니다(프로필 dns_domains로 정할 수 있습니다)".into());
        SplitDns::default()
    } else {
        SplitDns { domains: domains.iter().map(|d| DnsDomain { domain: d.clone(), nameservers: servers.clone() }).collect() }
    };
    if tc.tunnel_all_dns {
        warnings.push("게이트웨이가 모든 DNS를 터널로 보내라 했지만 도메인 단위(split DNS)만 적용합니다".into());
    }
    Ok(Plan {
        address: IpNet::V4(Ipv4Net::new(tc.address, 32).expect("/32")),
        routes,
        excluded,
        dns,
        tunnel_all,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn tc(include: &[&str], exclude: &[&str]) -> TunnelConfig {
        TunnelConfig {
            address: Ipv4Addr::new(10, 20, 0, 9),
            netmask_bits: 24,
            dns: vec![Ipv4Addr::new(10, 20, 0, 53)],
            include: include.iter().map(|s| s.parse().unwrap()).collect(),
            exclude: exclude.iter().map(|s| s.parse().unwrap()).collect(),
            ..Default::default()
        }
    }

    fn covers(routes: &[IpNet], ip: &str) -> bool {
        let ip: IpAddr = ip.parse().unwrap();
        routes.iter().any(|r| r.contains(&ip))
    }

    #[test]
    fn split_include_minus_exclude_and_gateway() {
        let gw: IpAddr = "10.20.5.1".parse().unwrap();
        let mut t = tc(&["10.20.0.0/16", "10.20.1.0/24", "192.0.2.0/24"], &["10.20.9.0/24"]);
        t.split_dns = vec!["corp.example".into()];
        let p = build(&t, gw, &[net("172.16.0.0/12")], &[]).unwrap();
        assert_eq!(p.address, net("10.20.0.9/32"));
        assert!(!p.tunnel_all);
        assert!(covers(&p.routes, "10.20.1.5") && covers(&p.routes, "192.0.2.9"));
        assert!(!covers(&p.routes, "10.20.9.1"), "Split-Exclude는 빠진다");
        assert!(!covers(&p.routes, "10.20.5.1"), "게이트웨이 주소는 터널로 보내지 않는다");
        assert!(covers(&p.routes, "10.20.5.2"));
        assert!(!covers(&p.routes, "172.16.0.1"), "분할 경로가 있으면 사용자 routes는 쓰지 않는다");
        for (i, a) in p.routes.iter().enumerate() {
            for b in &p.routes[i + 1..] {
                assert!(!a.contains(&b.network()) && !b.contains(&a.network()), "{a} {b}");
            }
        }
        assert_eq!(p.dns.domains, vec![DnsDomain { domain: "corp.example".into(), nameservers: vec!["10.20.0.53".parse().unwrap()] }]);
        assert!(p.warnings.iter().any(|w| w.contains("routes는 쓰지 않습니다")));
    }

    #[test]
    fn tunnel_all_needs_user_routes_and_never_installs_default() {
        let gw: IpAddr = "198.51.100.1".parse().unwrap();
        for inc in [&[][..], &["0.0.0.0/0"][..], &["0.0.0.0/1", "128.0.0.0/1"][..]] {
            let e = build(&tc(inc, &[]), gw, &[], &[]).unwrap_err();
            assert!(matches!(e, AcError::Routes(_)) && e.is_fatal(), "{inc:?}");
            // 사용자 routes의 0/0·/1도 받지 않는다.
            assert!(build(&tc(inc, &[]), gw, &[net("0.0.0.0/0"), net("128.0.0.0/1")], &[]).is_err());
            let p = build(&tc(inc, &[]), gw, &[net("10.0.0.0/8"), net("0.0.0.0/0")], &[]).unwrap();
            assert!(p.tunnel_all);
            assert_eq!(p.routes, vec![net("10.0.0.0/8")]);
            assert!(!covers(&p.routes, "8.8.8.8"));
        }
        // 사용자 접두사 안에 게이트웨이가 있으면 그 /32는 빠진다.
        let p = build(&tc(&[], &[]), "10.1.2.3".parse().unwrap(), &[net("10.0.0.0/8")], &[]).unwrap();
        assert!(!covers(&p.routes, "10.1.2.3") && covers(&p.routes, "10.1.2.4"));
        // 모두 빠지면 거절.
        assert!(build(&tc(&["10.20.0.0/24"], &["10.20.0.0/16"]), gw, &[], &[]).is_err());
    }

    #[test]
    fn dns_choice() {
        let gw: IpAddr = "198.51.100.1".parse().unwrap();
        let mut t = tc(&["10.0.0.0/8"], &[]);
        // 도메인이 없으면 DNS를 바꾸지 않는다.
        let p = build(&t, gw, &[], &[]).unwrap();
        assert!(p.dns.domains.is_empty() && p.warnings.iter().any(|w| w.contains("DNS 도메인이 없어")));
        // 프로필 dns_domains.
        let p = build(&t, gw, &[], &["corp.example".into()]).unwrap();
        assert_eq!(p.dns.domains[0].domain, "corp.example");
        // Default-Domain이 프로필보다 앞.
        t.default_domains = vec!["office.example".into()];
        assert_eq!(build(&t, gw, &[], &["corp.example".into()]).unwrap().dns.domains[0].domain, "office.example");
        // DNS 서버가 없으면 도메인이 있어도 바꾸지 않는다.
        t.dns.clear();
        assert!(build(&t, gw, &[], &[]).unwrap().dns.domains.is_empty());
        t.tunnel_all_dns = true;
        assert!(build(&t, gw, &[], &[]).unwrap().warnings.iter().any(|w| w.contains("split DNS")));
    }
}
