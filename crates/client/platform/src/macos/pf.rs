//! pf anchor 규칙. macOS 기본 `/etc/pf.conf`는 `anchor "com.apple/*"`를 불러오므로
//! 그 아래 이름을 쓰면 시스템 설정 파일을 고치지 않아도 규칙이 적용된다.

use crate::FirewallRules;
use ipnet::IpNet;

pub const PF_ANCHOR: &str = "com.apple/250.Sumunjang";

fn family(p: &IpNet) -> &'static str {
    match p {
        IpNet::V4(_) => "inet",
        IpNet::V6(_) => "inet6",
    }
}

/// anchor에 넣을 규칙 텍스트. 순수 함수.
pub fn pf_rules(ifname: &str, rules: &FirewallRules) -> String {
    let mut out = String::from("# sumunjang: mesh-agent가 관리합니다. 고치지 마세요.\n");
    for p in &rules.block {
        out.push_str(&format!("block drop out quick {} from any to {}\n", family(p), p.trunc()));
    }
    for p in &rules.tun_only {
        out.push_str(&format!("block drop out quick on ! {ifname} {} from any to {}\n", family(p), p.trunc()));
    }
    out
}

/// `pfctl -E` 출력에서 참조 토큰을 꺼낸다(`Token : 1234`).
pub(crate) fn parse_token(out: &str) -> Option<String> {
    out.lines()
        .find_map(|l| l.trim().strip_prefix("Token"))
        .and_then(|rest| rest.trim_start().strip_prefix(':'))
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_text() {
        let r = FirewallRules {
            tun_only: vec!["203.0.113.0/24".parse().unwrap(), "fd00::/8".parse().unwrap()],
            block: vec!["198.51.100.10/32".parse().unwrap()],
        };
        let t = pf_rules("utun5", &r);
        let lines: Vec<&str> = t.lines().skip(1).collect();
        assert_eq!(
            lines,
            vec![
                "block drop out quick inet from any to 198.51.100.10/32",
                "block drop out quick on ! utun5 inet from any to 203.0.113.0/24",
                "block drop out quick on ! utun5 inet6 from any to fd00::/8",
            ]
        );
    }

    #[test]
    fn token() {
        assert_eq!(parse_token("No ALTQ support in kernel\npf enabled\nToken : 1712\n"), Some("1712".into()));
        assert_eq!(parse_token("pf enabled\n"), None);
        assert_eq!(parse_token("Token : 12; rm -rf\n"), None);
    }
}
