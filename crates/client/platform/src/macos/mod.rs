//! macOS 구현: utun, `ifconfig`/`route`, `/etc/resolver/<domain>`, pf anchor.
//!
//! 경로와 주소는 시스템 도구(`/sbin/route`, `/sbin/ifconfig`)로 바꾼다. 둘 다 PF_ROUTE 소켓을 쓰는
//! 검증된 도구이고, 명령 인자를 순수 함수로 만들어 시험한다.
//! 실제 실행은 root가 필요하므로 자동 시험에서는 [`Runner`]를 바꿔 끼운다.

mod pf;
mod resolver;
pub mod utun;

use crate::{FirewallRules, Platform, PlatformError, Result, Route, RouteKind, SplitDns, Tun, TunRequest};
use ipnet::IpNet;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

pub use pf::{pf_rules, PF_ANCHOR};
pub use resolver::ResolverDir;

pub use crate::runner::{Runner, SystemRunner};

const IFCONFIG: &str = "/sbin/ifconfig";
const ROUTE: &str = "/sbin/route";
const PFCTL: &str = "/sbin/pfctl";

pub struct MacPlatform {
    runner: Box<dyn Runner>,
    resolver: ResolverDir,
    addrs: Mutex<HashMap<String, Vec<IpNet>>>,
    /// `pfctl -E`가 준 참조 토큰. 규칙을 모두 지울 때 `pfctl -X`로 돌려준다.
    pf_token: Mutex<Option<String>>,
}

impl Default for MacPlatform {
    fn default() -> Self {
        Self::new()
    }
}

impl MacPlatform {
    pub fn new() -> Self {
        Self::with(Box::new(SystemRunner), PathBuf::from("/etc/resolver"))
    }

    pub fn with(runner: Box<dyn Runner>, resolver_dir: PathBuf) -> Self {
        Self {
            runner,
            resolver: ResolverDir::new(resolver_dir),
            addrs: Mutex::new(HashMap::new()),
            pf_token: Mutex::new(None),
        }
    }

    fn run(&self, program: &str, args: Vec<String>) -> Result<String> {
        tracing::debug!(program, ?args, "실행");
        self.runner.run(program, &args, None)
    }
}

fn s<T: ToString>(v: T) -> String {
    v.to_string()
}

/// 주소 하나를 더하는(`add = true`) 또는 지우는 `ifconfig` 인자.
pub fn ifconfig_addr_args(ifname: &str, addr: &IpNet, add: bool) -> Vec<String> {
    match addr {
        IpNet::V4(n) => {
            let mut a = vec![s(ifname), s("inet"), s(n.addr())];
            if add {
                // utun은 점대점 장치라 상대 주소가 필요하다. 자기 주소를 그대로 쓴다.
                a.extend([s(n.addr()), s("netmask"), s(n.netmask()), s("alias")]);
            } else {
                a.push(s("-alias"));
            }
            a
        }
        IpNet::V6(n) => {
            let mut a = vec![s(ifname), s("inet6"), s(n.addr())];
            if add {
                a.extend([s("prefixlen"), s(n.prefix_len()), s("alias")]);
            } else {
                a.push(s("-alias"));
            }
            a
        }
    }
}

/// `route` 인자. `verb`는 `add` 또는 `delete`.
pub fn route_args(verb: &str, ifname: &str, route: &Route) -> Vec<String> {
    let p = route.prefix;
    let v6 = matches!(p, IpNet::V6(_));
    let host = p.prefix_len() == p.max_prefix_len();
    let mut a = vec![s("-n"), s(verb)];
    if v6 {
        a.push(s("-inet6"));
    }
    if host {
        a.extend([s("-host"), s(p.addr())]);
    } else {
        a.extend([s("-net"), s(p.trunc())]);
    }
    match route.kind {
        RouteKind::Tun => a.extend([s("-interface"), s(ifname)]),
        RouteKind::Blackhole => {
            a.push(s(if v6 { "::1" } else { "127.0.0.1" }));
            a.push(s("-blackhole"));
        }
    }
    a
}

impl Platform for MacPlatform {
    fn create_tun(&self, _req: &TunRequest) -> Result<Arc<dyn Tun>> {
        let t = utun::Utun::open()?;
        tracing::info!(name = t.name(), "utun을 만들었습니다");
        Ok(Arc::new(t))
    }

    fn configure_interface(&self, ifname: &str, addrs: &[IpNet], mtu: u16) -> Result<()> {
        let old = self.addrs.lock().unwrap().get(ifname).cloned().unwrap_or_default();
        for a in old.iter().filter(|a| !addrs.contains(a)) {
            if let Err(e) = self.run(IFCONFIG, ifconfig_addr_args(ifname, a, false)) {
                tracing::warn!(%a, error = %e, "주소를 지우지 못했습니다");
            }
        }
        for a in addrs.iter().filter(|a| !old.contains(a)) {
            self.run(IFCONFIG, ifconfig_addr_args(ifname, a, true))?;
        }
        self.run(IFCONFIG, vec![s(ifname), s("mtu"), s(mtu), s("up")])?;
        self.addrs.lock().unwrap().insert(ifname.into(), addrs.to_vec());
        Ok(())
    }

    fn add_route(&self, ifname: &str, route: &Route) -> Result<()> {
        route.validate()?;
        match self.run(ROUTE, route_args("add", ifname, route)) {
            Err(PlatformError::Command { stderr, .. }) if stderr.contains("File exists") => Ok(()),
            r => r.map(|_| ()),
        }
    }

    fn remove_route(&self, ifname: &str, route: &Route) -> Result<()> {
        match self.run(ROUTE, route_args("delete", ifname, route)) {
            Err(PlatformError::Command { stderr, .. }) if stderr.contains("not in table") => Ok(()),
            r => r.map(|_| ()),
        }
    }

    fn set_dns(&self, _ifname: &str, dns: &SplitDns) -> Result<()> {
        self.resolver.apply(dns)
    }

    fn set_firewall(&self, ifname: &str, rules: &FirewallRules) -> Result<()> {
        let mut token = self.pf_token.lock().unwrap();
        if rules.is_empty() {
            self.run(PFCTL, vec![s("-a"), s(PF_ANCHOR), s("-F"), s("all")])?;
            if let Some(t) = token.take() {
                let _ = self.run(PFCTL, vec![s("-X"), t]);
            }
            return Ok(());
        }
        let text = pf_rules(ifname, rules);
        self.runner.run(PFCTL, &[s("-a"), s(PF_ANCHOR), s("-f"), s("-")], Some(&text))?;
        if token.is_none() {
            // pf를 켜고 참조를 하나 잡는다. 다른 프로그램이 켠 pf를 끄지 않기 위해서다.
            let out = self.run(PFCTL, vec![s("-E")])?;
            *token = pf::parse_token(&out);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Record(Mutex<Vec<String>>);
    impl Runner for Arc<Record> {
        fn run(&self, program: &str, args: &[String], stdin: Option<&str>) -> Result<String> {
            let mut line = format!("{program} {}", args.join(" "));
            if let Some(t) = stdin {
                line.push_str(&format!(" <<{}", t.lines().count()));
            }
            self.0.lock().unwrap().push(line);
            Ok(if args == ["-E"] { "pf enabled\nToken : 1234\n".into() } else { String::new() })
        }
    }

    fn net(v: &str) -> IpNet {
        v.parse().unwrap()
    }

    #[test]
    fn route_arguments() {
        let j = |v: Vec<String>| v.join(" ");
        assert_eq!(j(route_args("add", "utun5", &Route::tun(net("10.20.0.0/16")))), "-n add -net 10.20.0.0/16 -interface utun5");
        assert_eq!(j(route_args("add", "utun5", &Route::tun(net("100.64.0.2/32")))), "-n add -host 100.64.0.2 -interface utun5");
        assert_eq!(
            j(route_args("delete", "utun5", &Route::blackhole(net("203.0.113.0/24")))),
            "-n delete -net 203.0.113.0/24 127.0.0.1 -blackhole"
        );
        assert_eq!(j(route_args("add", "utun5", &Route::tun(net("fd7a::/48")))), "-n add -inet6 -net fd7a::/48 -interface utun5");
    }

    #[test]
    fn ifconfig_arguments() {
        let j = |v: Vec<String>| v.join(" ");
        assert_eq!(
            j(ifconfig_addr_args("utun5", &net("100.64.0.1/32"), true)),
            "utun5 inet 100.64.0.1 100.64.0.1 netmask 255.255.255.255 alias"
        );
        assert_eq!(j(ifconfig_addr_args("utun5", &net("fd7a::1/128"), true)), "utun5 inet6 fd7a::1 prefixlen 128 alias");
        assert_eq!(j(ifconfig_addr_args("utun5", &net("100.64.0.1/32"), false)), "utun5 inet 100.64.0.1 -alias");
    }

    #[test]
    fn platform_issues_commands() {
        let rec = Arc::new(Record::default());
        let dir = tempfile::tempdir().unwrap();
        let p = MacPlatform::with(Box::new(rec.clone()), dir.path().to_path_buf());
        p.configure_interface("utun5", &[net("100.64.0.1/32")], 1280).unwrap();
        p.configure_interface("utun5", &[net("100.64.0.9/32")], 1280).unwrap();
        p.add_route("utun5", &Route::tun(net("10.0.0.0/8"))).unwrap();
        assert!(p.add_route("utun5", &Route::tun(net("0.0.0.0/0"))).is_err());
        p.set_firewall("utun5", &FirewallRules { tun_only: vec![net("10.0.0.0/8")], block: vec![] }).unwrap();
        p.set_firewall("utun5", &FirewallRules { tun_only: vec![net("10.0.0.0/8")], block: vec![] }).unwrap();
        p.set_firewall("utun5", &FirewallRules::default()).unwrap();
        let log = rec.0.lock().unwrap().clone();
        assert_eq!(
            log,
            vec![
                "/sbin/ifconfig utun5 inet 100.64.0.1 100.64.0.1 netmask 255.255.255.255 alias",
                "/sbin/ifconfig utun5 mtu 1280 up",
                "/sbin/ifconfig utun5 inet 100.64.0.1 -alias",
                "/sbin/ifconfig utun5 inet 100.64.0.9 100.64.0.9 netmask 255.255.255.255 alias",
                "/sbin/ifconfig utun5 mtu 1280 up",
                "/sbin/route -n add -net 10.0.0.0/8 -interface utun5",
                "/sbin/pfctl -a com.apple/250.Sumunjang -f - <<2",
                "/sbin/pfctl -E",
                "/sbin/pfctl -a com.apple/250.Sumunjang -f - <<2",
                "/sbin/pfctl -a com.apple/250.Sumunjang -F all",
                "/sbin/pfctl -X 1234",
            ]
        );
    }
}
