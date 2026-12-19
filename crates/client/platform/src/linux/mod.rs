//! Linux 구현: `/dev/net/tun`, `ip`(iproute2), systemd-resolved(`resolvectl`), nftables.
//!
//! 목표는 exit-gw 같은 Linux 호스트가 `mesh-agent`로 메시에 붙어 태그 기기(예: `exit`)로서
//! 출구 노드 역할을 하는 것이다. 데스크톱 Linux 클라이언트는 설계 범위 밖이다(설계 1장).
//!
//! macOS 구현과 같은 방식으로, 명령 인자와 규칙 텍스트는 순수 함수([`ip_addr_args`], [`ip_route_args`],
//! [`nft_client_rules`], [`resolvectl_cmds`])로 만들어 시험하고 실제 실행은 [`Runner`] 뒤에 둔다.
//! 그래서 이 모듈은 TUN 장치([`tun`])를 빼고는 모든 OS에서 컴파일되고 시험된다.
//!
//! 출구 노드의 전달·SNAT 규칙(`DesiredOs::gateway`)은 이 층이 아니라 `mesh-gateway`의
//! `GatewayBackend`(nftables/iptables)가 적용한다. 이 층의 방화벽은 기기 자신이 밖으로 내보내는 방향
//! ([`FirewallRules`]: 어댑터로만, 차단)만 다룬다.

#[cfg(target_os = "linux")]
pub mod tun;

pub use crate::runner::{Runner, SystemRunner};
use crate::{FirewallRules, Platform, PlatformError, Result, Route, RouteKind, SplitDns, Tun, TunRequest};
use ipnet::IpNet;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

const IP: &str = "ip";
const NFT: &str = "nft";
const RESOLVECTL: &str = "resolvectl";

/// 이 프로그램이 기기 쪽 방화벽에 쓰는 nftables 테이블(`inet` 계열). 출구 노드용 `sumunjang_gateway`와 따로 둔다.
pub const NFT_CLIENT_TABLE: &str = "sumunjang_client";

fn s<T: ToString>(v: T) -> String {
    v.to_string()
}

/// Linux 인터페이스 이름 검사(IFNAMSIZ 16 - NUL). 명령 인자와 규칙 텍스트에 들어가므로 엄격하게 본다.
pub fn check_ifname(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 15
        && name != "."
        && name != ".."
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
    if ok {
        Ok(())
    } else {
        Err(PlatformError::InvalidInput(format!("인터페이스 이름으로 쓸 수 없습니다: {name:?}")))
    }
}

/// `ip addr add|del <주소> dev <if>` 인자.
pub fn ip_addr_args(ifname: &str, addr: &IpNet, add: bool) -> Vec<String> {
    vec![s("addr"), s(if add { "replace" } else { "del" }), s(addr), s("dev"), s(ifname)]
}

/// `ip route` 인자. `replace`(있어도 성공)와 `del`만 쓴다.
pub fn ip_route_args(ifname: &str, route: &Route, add: bool) -> Vec<String> {
    let mut a = vec![s("route"), s(if add { "replace" } else { "del" })];
    match route.kind {
        RouteKind::Tun => a.extend([s(route.prefix.trunc()), s("dev"), s(ifname)]),
        RouteKind::Blackhole => a.extend([s("blackhole"), s(route.prefix.trunc())]),
    }
    a
}

/// 기기 쪽 방화벽 규칙(`nft -f -` 입력). 테이블을 통째로 바꾼다. 비어 있으면 테이블을 지우는 입력.
pub fn nft_client_rules(ifname: &str, rules: &FirewallRules) -> Result<String> {
    check_ifname(ifname)?;
    let t = NFT_CLIENT_TABLE;
    let mut out = String::new();
    let _ = writeln!(out, "# sumunjang: mesh-agent가 관리합니다. 고치지 마세요.");
    let _ = writeln!(out, "table inet {t}");
    let _ = writeln!(out, "delete table inet {t}");
    if rules.is_empty() {
        return Ok(out);
    }
    let kw = |p: &IpNet| if matches!(p, IpNet::V4(_)) { "ip" } else { "ip6" };
    let _ = writeln!(out, "table inet {t} {{");
    let _ = writeln!(out, "  chain output {{");
    let _ = writeln!(out, "    type filter hook output priority filter; policy accept;");
    for p in &rules.block {
        let _ = writeln!(out, "    {} daddr {} counter drop", kw(p), p.trunc());
    }
    for p in &rules.tun_only {
        let _ = writeln!(out, "    oifname != \"{ifname}\" {} daddr {} counter drop", kw(p), p.trunc());
    }
    let _ = writeln!(out, "  }}");
    let _ = writeln!(out, "}}");
    Ok(out)
}

/// systemd-resolved split DNS 명령 목록(`resolvectl` 인자들).
///
/// resolved는 링크마다 DNS 서버 묶음을 하나만 둔다. 그래서 도메인마다 서버가 다르면 서버는 합집합이 된다
/// (메시 DNS는 보통 서버 하나라 문제가 없다). 도메인은 `~` 접두로 "이 도메인만 이 링크로"를 뜻한다.
/// 비어 있으면 링크 설정을 되돌린다(`revert`).
pub fn resolvectl_cmds(ifname: &str, dns: &SplitDns) -> Result<Vec<Vec<String>>> {
    check_ifname(ifname)?;
    let mut servers: Vec<IpAddr> = vec![];
    let mut domains: Vec<String> = vec![];
    for d in &dns.domains {
        if d.nameservers.is_empty() {
            continue;
        }
        domains.push(format!("~{}", crate::dns::normalize_domain(&d.domain)?));
        for ns in &d.nameservers {
            if !servers.contains(ns) {
                servers.push(*ns);
            }
        }
    }
    if domains.is_empty() {
        return Ok(vec![vec![s("revert"), s(ifname)]]);
    }
    let mut dns_cmd = vec![s("dns"), s(ifname)];
    dns_cmd.extend(servers.iter().map(s));
    let mut dom_cmd = vec![s("domain"), s(ifname)];
    dom_cmd.extend(domains);
    Ok(vec![dns_cmd, dom_cmd])
}

pub struct LinuxPlatform {
    runner: Box<dyn Runner>,
    addrs: Mutex<HashMap<String, Vec<IpNet>>>,
}

impl Default for LinuxPlatform {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxPlatform {
    pub fn new() -> Self {
        Self::with(Box::new(SystemRunner))
    }

    pub fn with(runner: Box<dyn Runner>) -> Self {
        Self { runner, addrs: Mutex::new(HashMap::new()) }
    }

    fn run(&self, program: &str, args: Vec<String>) -> Result<String> {
        tracing::debug!(program, ?args, "실행");
        self.runner.run(program, &args, None)
    }

    /// 프로그램이 없으면 `Unsupported`로 바꾼다(호출자가 경고로 다룬다).
    fn missing_tool(e: PlatformError, what: &'static str) -> PlatformError {
        match e {
            PlatformError::Io(ref io) if io.kind() == std::io::ErrorKind::NotFound => PlatformError::Unsupported(what),
            e => e,
        }
    }
}

impl Platform for LinuxPlatform {
    fn create_tun(&self, req: &TunRequest) -> Result<Arc<dyn Tun>> {
        check_ifname(&req.name)?;
        #[cfg(target_os = "linux")]
        {
            let t = tun::LinuxTun::open(&req.name)?;
            tracing::info!(name = t.name(), "TUN을 만들었습니다");
            Ok(Arc::new(t))
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(PlatformError::Unsupported("Linux TUN은 Linux에서만 만들 수 있습니다"))
        }
    }

    fn configure_interface(&self, ifname: &str, addrs: &[IpNet], mtu: u16) -> Result<()> {
        check_ifname(ifname)?;
        let old = self.addrs.lock().unwrap().get(ifname).cloned().unwrap_or_default();
        for a in old.iter().filter(|a| !addrs.contains(a)) {
            if let Err(e) = self.run(IP, ip_addr_args(ifname, a, false)) {
                tracing::warn!(%a, error = %e, "주소를 지우지 못했습니다");
            }
        }
        for a in addrs.iter().filter(|a| !old.contains(a)) {
            self.run(IP, ip_addr_args(ifname, a, true))?;
        }
        self.run(IP, vec![s("link"), s("set"), s("dev"), s(ifname), s("mtu"), s(mtu), s("up")])?;
        self.addrs.lock().unwrap().insert(ifname.into(), addrs.to_vec());
        Ok(())
    }

    fn add_route(&self, ifname: &str, route: &Route) -> Result<()> {
        route.validate()?;
        check_ifname(ifname)?;
        self.run(IP, ip_route_args(ifname, route, true)).map(|_| ())
    }

    fn remove_route(&self, ifname: &str, route: &Route) -> Result<()> {
        check_ifname(ifname)?;
        match self.run(IP, ip_route_args(ifname, route, false)) {
            // 이미 없다(어댑터가 사라지면 커널이 경로를 지운다).
            Err(PlatformError::Command { stderr, .. })
                if stderr.contains("No such process") || stderr.contains("Cannot find device") =>
            {
                Ok(())
            }
            r => r.map(|_| ()),
        }
    }

    fn set_dns(&self, ifname: &str, dns: &SplitDns) -> Result<()> {
        for args in resolvectl_cmds(ifname, dns)? {
            let revert = args.first().map(String::as_str) == Some("revert");
            match self.run(RESOLVECTL, args) {
                Ok(_) => {}
                Err(e) => {
                    let e = Self::missing_tool(e, "split DNS(systemd-resolved 없음)");
                    // 링크가 이미 없어졌으면 되돌릴 것도 없다.
                    if revert && matches!(&e, PlatformError::Command { stderr, .. } if stderr.contains("not found") || stderr.contains("No such")) {
                        continue;
                    }
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    fn set_firewall(&self, ifname: &str, rules: &FirewallRules) -> Result<()> {
        let text = nft_client_rules(ifname, rules)?;
        self.runner
            .run(NFT, &[s("-f"), s("-")], Some(&text))
            .map(|_| ())
            .map_err(|e| Self::missing_tool(e, "방화벽(nftables 없음)"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DnsDomain;

    #[derive(Default)]
    struct Record(Mutex<Vec<String>>);
    impl Runner for Arc<Record> {
        fn run(&self, program: &str, args: &[String], stdin: Option<&str>) -> Result<String> {
            let mut line = format!("{program} {}", args.join(" "));
            if let Some(t) = stdin {
                line.push_str(&format!(" <<{}", t.lines().count()));
            }
            self.0.lock().unwrap().push(line);
            Ok(String::new())
        }
    }

    fn net(v: &str) -> IpNet {
        v.parse().unwrap()
    }

    #[test]
    fn ifname_rules() {
        assert!(check_ifname("sumunjang0").is_ok());
        assert!(check_ifname("Sumunjang").is_ok());
        for bad in ["", "a b", "x\"y", "abcdefghijklmnop", "..", "a;b"] {
            assert!(check_ifname(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn route_and_addr_arguments() {
        let j = |v: Vec<String>| v.join(" ");
        assert_eq!(j(ip_route_args("sumunjang0", &Route::tun(net("10.20.0.0/16")), true)), "route replace 10.20.0.0/16 dev sumunjang0");
        assert_eq!(j(ip_route_args("sumunjang0", &Route::tun(net("10.20.1.9/16")), false)), "route del 10.20.0.0/16 dev sumunjang0");
        assert_eq!(j(ip_route_args("sumunjang0", &Route::blackhole(net("203.0.113.0/24")), true)), "route replace blackhole 203.0.113.0/24");
        assert_eq!(j(ip_route_args("sumunjang0", &Route::tun(net("fd7a::/48")), true)), "route replace fd7a::/48 dev sumunjang0");
        assert_eq!(j(ip_addr_args("sumunjang0", &net("100.64.0.1/32"), true)), "addr replace 100.64.0.1/32 dev sumunjang0");
        assert_eq!(j(ip_addr_args("sumunjang0", &net("fd7a::1/128"), false)), "addr del fd7a::1/128 dev sumunjang0");
    }

    #[test]
    fn firewall_text() {
        let r = FirewallRules { tun_only: vec![net("203.0.113.0/24"), net("fd00::/8")], block: vec![net("198.51.100.10/32")] };
        let t = nft_client_rules("sumunjang0", &r).unwrap();
        let lines: Vec<&str> = t.lines().skip(1).map(str::trim).collect();
        assert_eq!(
            lines,
            vec![
                "table inet sumunjang_client",
                "delete table inet sumunjang_client",
                "table inet sumunjang_client {",
                "chain output {",
                "type filter hook output priority filter; policy accept;",
                "ip daddr 198.51.100.10/32 counter drop",
                "oifname != \"sumunjang0\" ip daddr 203.0.113.0/24 counter drop",
                "oifname != \"sumunjang0\" ip6 daddr fd00::/8 counter drop",
                "}",
                "}",
            ]
        );
        // 비면 테이블만 지운다.
        let empty = nft_client_rules("sumunjang0", &FirewallRules::default()).unwrap();
        assert_eq!(empty.lines().skip(1).collect::<Vec<_>>(), vec!["table inet sumunjang_client", "delete table inet sumunjang_client"]);
        // 인터페이스 이름으로 규칙 텍스트를 깨뜨릴 수 없다.
        assert!(nft_client_rules("x\" accept", &r).is_err());
    }

    #[test]
    fn resolved_commands() {
        let ns = |v: &str| v.parse::<IpAddr>().unwrap();
        let dns = SplitDns {
            domains: vec![
                DnsDomain { domain: "Mesh.Sumunjang.Internal.".into(), nameservers: vec![ns("100.100.100.100")] },
                DnsDomain { domain: "corp.example".into(), nameservers: vec![ns("100.100.100.100"), ns("10.0.0.53")] },
                DnsDomain { domain: "empty.example".into(), nameservers: vec![] },
            ],
        };
        let j = |v: &Vec<String>| v.join(" ");
        let cmds = resolvectl_cmds("sumunjang0", &dns).unwrap();
        assert_eq!(cmds.iter().map(j).collect::<Vec<_>>(), vec![
            "dns sumunjang0 100.100.100.100 10.0.0.53",
            "domain sumunjang0 ~mesh.sumunjang.internal ~corp.example",
        ]);
        assert_eq!(resolvectl_cmds("sumunjang0", &SplitDns::default()).unwrap().iter().map(j).collect::<Vec<_>>(), vec!["revert sumunjang0"]);
        let bad = SplitDns { domains: vec![DnsDomain { domain: "../etc".into(), nameservers: vec![ns("1.1.1.1")] }] };
        assert!(resolvectl_cmds("sumunjang0", &bad).is_err());
    }

    #[test]
    fn platform_issues_commands() {
        let rec = Arc::new(Record::default());
        let p = LinuxPlatform::with(Box::new(rec.clone()));
        p.configure_interface("sumunjang0", &[net("100.64.0.1/32")], 1280).unwrap();
        p.configure_interface("sumunjang0", &[net("100.64.0.9/32")], 1280).unwrap();
        p.add_route("sumunjang0", &Route::tun(net("10.0.0.0/8"))).unwrap();
        assert!(p.add_route("sumunjang0", &Route::tun(net("0.0.0.0/0"))).is_err());
        p.remove_route("sumunjang0", &Route::tun(net("10.0.0.0/8"))).unwrap();
        p.set_firewall("sumunjang0", &FirewallRules { tun_only: vec![net("10.0.0.0/8")], block: vec![] }).unwrap();
        p.set_firewall("sumunjang0", &FirewallRules::default()).unwrap();
        p.set_dns("sumunjang0", &SplitDns::default()).unwrap();
        assert!(p.create_tun(&TunRequest { name: "bad name".into(), mtu: 1280 }).is_err());
        let log = rec.0.lock().unwrap().clone();
        assert_eq!(
            log,
            vec![
                "ip addr replace 100.64.0.1/32 dev sumunjang0",
                "ip link set dev sumunjang0 mtu 1280 up",
                "ip addr del 100.64.0.1/32 dev sumunjang0",
                "ip addr replace 100.64.0.9/32 dev sumunjang0",
                "ip link set dev sumunjang0 mtu 1280 up",
                "ip route replace 10.0.0.0/8 dev sumunjang0",
                "ip route del 10.0.0.0/8 dev sumunjang0",
                "nft -f - <<9",
                "nft -f - <<3",
                "resolvectl revert sumunjang0",
            ]
        );
    }
}
