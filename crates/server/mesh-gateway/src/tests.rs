use super::*;
use std::sync::Mutex;

fn net(s: &str) -> IpNet {
    s.parse().unwrap()
}
fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn grant(rule: &str, src: &[&str], dst: &[&str], snat: bool) -> EgressGrant {
    EgressGrant { rule_id: rule.into(), src: src.iter().map(|s| net(s)).collect(), dst: dst.iter().map(|s| net(s)).collect(), snat }
}

/// 설계 3.5: exit-gw는 dev 그룹 기기(alice)의 203.0.113.0/24만 SNAT해 내보낸다.
fn example() -> Vec<EgressGrant> {
    vec![
        grant("r10", &["100.64.0.10/32", "fd7a:115c:a1e0::a/128"], &["203.0.113.0/24"], true),
        grant("r20", &["100.64.0.12/32"], &["10.20.0.0/16"], false),
    ]
}

#[test]
fn plan_allows_only_granted_pairs() {
    let plan = GatewayPlan::from_grants(&example());
    assert!(plan.allows(ip("100.64.0.10"), ip("203.0.113.7")));
    assert!(plan.snat(ip("100.64.0.10"), ip("203.0.113.7")));
    assert!(!plan.allows(ip("100.64.0.11"), ip("203.0.113.7")), "다른 기기");
    assert!(!plan.allows(ip("100.64.0.10"), ip("8.8.8.8")), "조합 밖 목적지");
    assert!(!plan.allows(ip("100.64.0.10"), ip("10.20.0.1")), "다른 규칙의 목적지");
    assert!(plan.allows(ip("100.64.0.12"), ip("10.20.0.1")));
    assert!(!plan.snat(ip("100.64.0.12"), ip("10.20.0.1")), "nat: false");
    // IPv6 출발지와 IPv4 목적지는 짝이 되지 않아 줄이 생기지 않는다.
    assert_eq!(plan.families(), BTreeSet::from([Family::V4]));
    assert!(GatewayPlan::from_grants(&[]).is_empty());
}

#[test]
fn default_route_is_never_granted() {
    let plan = GatewayPlan::from_grants(&[grant("bad", &["100.64.0.10/32"], &["0.0.0.0/0", "::/0"], true)]);
    assert!(plan.is_empty());
    assert!(!plan.allows(ip("100.64.0.10"), ip("1.1.1.1")));
}

#[test]
fn nft_ruleset_text() {
    let plan = GatewayPlan::from_grants(&example());
    let mut cfg = GatewayConfig::new("sumunjang0");
    let text = nft_ruleset(&plan, &cfg).unwrap();
    let expect = r#"table inet sumunjang_gateway
delete table inet sumunjang_gateway
table inet sumunjang_gateway {
  chain forward {
    type filter hook forward priority filter - 5; policy accept;
    iifname "sumunjang0" ip saddr { 100.64.0.10/32 } ip daddr { 203.0.113.0/24 } accept comment "sumunjang rule r10"
    iifname "sumunjang0" ip saddr { 100.64.0.12/32 } ip daddr { 10.20.0.0/16 } accept comment "sumunjang rule r20"
    iifname "sumunjang0" counter drop comment "sumunjang: deny outside grants"
    oifname "sumunjang0" ct state established,related accept
    oifname "sumunjang0" counter drop comment "sumunjang: deny new inbound to mesh"
  }
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    iifname "sumunjang0" oifname != "sumunjang0" ip saddr { 100.64.0.10/32 } ip daddr { 203.0.113.0/24 } masquerade comment "sumunjang rule r10"
  }
}
"#;
    assert!(text.ends_with(expect), "{text}");

    cfg.wan = Some("eth0".into());
    let text = nft_ruleset(&plan, &cfg).unwrap();
    assert!(text.contains(r#"iifname "sumunjang0" oifname "eth0" ip saddr"#));

    // 계획이 비어도 어댑터 쪽 전달은 막는다(기본 거부).
    let text = nft_ruleset(&GatewayPlan::default(), &cfg).unwrap();
    assert!(text.contains(r#"iifname "sumunjang0" counter drop"#) && !text.contains("accept comment"));
    assert_eq!(nft_delete(&cfg).unwrap(), "table inet sumunjang_gateway\ndelete table inet sumunjang_gateway\n");
}

#[test]
fn ipv6_rules_use_ip6() {
    let plan = GatewayPlan::from_grants(&[grant("v6", &["fd7a:115c:a1e0::a/128"], &["2001:db8::/32"], true)]);
    let text = nft_ruleset(&plan, &GatewayConfig::new("sumunjang0")).unwrap();
    assert!(text.contains("ip6 saddr { fd7a:115c:a1e0::a/128 } ip6 daddr { 2001:db8::/32 } accept"));
    let v6 = iptables_restore(&plan, &GatewayConfig::new("sumunjang0"), Family::V6).unwrap();
    assert!(v6.contains("-A SUMUNJANG-GW -i sumunjang0 -s fd7a:115c:a1e0::a/128 -d 2001:db8::/32 -j ACCEPT"));
    let v4 = iptables_restore(&plan, &GatewayConfig::new("sumunjang0"), Family::V4).unwrap();
    assert!(!v4.contains("ACCEPT\n-A SUMUNJANG-GW -i sumunjang0 -s"), "IPv4 쪽에는 허용 줄이 없다");
}

#[test]
fn iptables_text() {
    let plan = GatewayPlan::from_grants(&example());
    let text = iptables_restore(&plan, &GatewayConfig::new("sumunjang0"), Family::V4).unwrap();
    let expect = "*filter
:SUMUNJANG-GW - [0:0]
-F SUMUNJANG-GW
-A SUMUNJANG-GW -i sumunjang0 -s 100.64.0.10/32 -d 203.0.113.0/24 -j ACCEPT
-A SUMUNJANG-GW -i sumunjang0 -s 100.64.0.12/32 -d 10.20.0.0/16 -j ACCEPT
-A SUMUNJANG-GW -i sumunjang0 -j DROP
-A SUMUNJANG-GW -o sumunjang0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A SUMUNJANG-GW -o sumunjang0 -j DROP
COMMIT
*nat
:SUMUNJANG-GW-NAT - [0:0]
-F SUMUNJANG-GW-NAT
-A SUMUNJANG-GW-NAT -i sumunjang0 ! -o sumunjang0 -s 100.64.0.10/32 -d 203.0.113.0/24 -j MASQUERADE
COMMIT
";
    assert_eq!(text, expect);
}

#[test]
fn config_names_cannot_inject() {
    for bad in ["", "sumunjang0\" accept", "a b", "this-name-is-way-too-long"] {
        assert!(GatewayConfig::new(bad).validate().is_err(), "{bad:?}");
    }
    let mut c = GatewayConfig::new("sumunjang0");
    c.wan = Some("sumunjang0".into());
    assert!(c.validate().is_err(), "밖 인터페이스가 어댑터와 같으면 안 된다");
    c.wan = Some("eth0".into());
    c.table = "x; flush ruleset".into();
    assert!(nft_ruleset(&GatewayPlan::default(), &c).is_err());
    // 규칙 ID의 따옴표는 주석에서 빠진다.
    let plan = GatewayPlan::from_grants(&[grant("r\"; drop", &["100.64.0.1/32"], &["192.0.2.0/24"], false)]);
    let text = nft_ruleset(&plan, &GatewayConfig::new("sumunjang0")).unwrap();
    assert!(text.contains("comment \"sumunjang rule rdrop\""));
}

#[derive(Default)]
struct Recording {
    calls: Mutex<Vec<String>>,
    fail: Mutex<bool>,
}

impl GatewayBackend for Recording {
    fn apply(&self, plan: &GatewayPlan, cfg: &GatewayConfig) -> Result<()> {
        if *self.fail.lock().unwrap() {
            return Err(GatewayError::Command { cmd: "nft".into(), detail: "실패".into() });
        }
        self.calls.lock().unwrap().push(format!("apply {}", plan.forwards.len()));
        nft_ruleset(plan, cfg).map(|_| ())
    }
    fn clear(&self, _cfg: &GatewayConfig) -> Result<()> {
        self.calls.lock().unwrap().push("clear".into());
        Ok(())
    }
}

#[test]
fn exit_node_role_applies_only_on_change() {
    let mut role = ExitNodeRole::new(Recording::default(), GatewayConfig::new("sumunjang0")).unwrap();
    assert!(role.update(&example()).unwrap());
    assert!(!role.update(&example()).unwrap(), "같은 조합표면 다시 적용하지 않는다");
    let mut reordered = example();
    reordered.reverse();
    assert!(!role.update(&reordered).unwrap(), "순서만 바뀐 조합표도 같다");
    assert!(role.update(&example()[..1]).unwrap());
    assert!(role.update(&[]).unwrap(), "조합표가 비면 지운다");
    assert_eq!(*role.backend().calls.lock().unwrap(), ["apply 2", "apply 1", "clear"]);

    // 실패하면 다음 호출에서 다시 시도한다.
    *role.backend().fail.lock().unwrap() = true;
    assert!(role.update(&example()).is_err());
    *role.backend().fail.lock().unwrap() = false;
    assert!(role.update(&example()).unwrap());
    role.shutdown().unwrap();
    assert_eq!(role.backend().calls.lock().unwrap().last().unwrap(), "clear");
}

#[test]
fn native_backend_is_linux_only() {
    #[cfg(not(target_os = "linux"))]
    assert!(matches!(native(), Err(GatewayError::Unsupported(_))));
    #[cfg(target_os = "linux")]
    assert!(native().is_ok());
}

#[test]
fn iptables_steps() {
    let cfg = GatewayConfig::new("sumunjang0");
    let steps = iptables_apply_steps(&GatewayPlan::from_grants(&example()), &cfg).unwrap();
    assert_eq!(steps.len(), 6);
    let IptStep::Restore { program, input } = &steps[0] else { panic!("{steps:?}") };
    assert_eq!(*program, "iptables-restore");
    assert!(input.contains("-A SUMUNJANG-GW -i sumunjang0 -s 100.64.0.10/32 -d 203.0.113.0/24 -j ACCEPT"));
    assert_eq!(steps[1], IptStep::EnsureJump { program: "iptables", table: "filter", chain: "FORWARD", target: "SUMUNJANG-GW" });
    assert_eq!(steps[2], IptStep::EnsureJump { program: "iptables", table: "nat", chain: "POSTROUTING", target: "SUMUNJANG-GW-NAT" });
    // IPv6는 조합이 없어도 기본 거부 체인을 만든다.
    let IptStep::Restore { program, input } = &steps[3] else { panic!() };
    assert_eq!(*program, "ip6tables-restore");
    assert!(input.contains("-A SUMUNJANG-GW -i sumunjang0 -j DROP") && !input.contains("ACCEPT\n-A SUMUNJANG-GW -i sumunjang0 -s"));
    // 지울 때는 점프를 먼저 빼고 체인을 지운다.
    let clear = iptables_clear_steps();
    assert!(matches!(clear[0], IptStep::DeleteJump { chain: "FORWARD", .. }));
    assert!(matches!(clear[2], IptStep::DropChain { chain: "SUMUNJANG-GW", .. }));
    assert_eq!(clear.len(), 8);
    // 이름 검사는 그대로 적용된다.
    assert!(iptables_apply_steps(&GatewayPlan::default(), &GatewayConfig::new("bad name")).is_err());
}
