//! 들어오는 패킷 필터(기본 거부)와 연결 추적.
//!
//! - 서버가 내려준 [`FilterRule`] 중 하나라도 맞으면 통과, 아니면 버린다. 규칙이 없으면 모두 버린다.
//! - 이 기기가 먼저 보낸 흐름의 응답은 규칙과 관계없이 통과한다([`ConnTrack`]).
//!   그렇지 않으면 상대 쪽 규칙만 열린 경우 응답이 막혀 연결이 안 된다.

use crate::packet::{PacketInfo, PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP};
use mesh_proto::policy::{FilterRule, Proto};
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Default)]
pub struct PacketFilter {
    rules: Vec<FilterRule>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// 규칙에 맞았다.
    AllowRule,
    /// 이 기기가 시작한 흐름의 응답이다.
    AllowReply,
    Drop,
}

impl Verdict {
    pub fn allowed(self) -> bool {
        !matches!(self, Verdict::Drop)
    }
}

fn proto_matches(rule: Proto, proto: u8) -> bool {
    match rule {
        Proto::Any => true,
        Proto::Tcp => proto == PROTO_TCP,
        Proto::Udp => proto == PROTO_UDP,
        Proto::Icmp => proto == PROTO_ICMP || proto == PROTO_ICMPV6,
    }
}

impl PacketFilter {
    pub fn new(rules: Vec<FilterRule>) -> Self {
        Self { rules }
    }

    pub fn rules(&self) -> &[FilterRule] {
        &self.rules
    }

    /// 규칙만으로 판정한다.
    pub fn matches(&self, p: &PacketInfo) -> bool {
        self.rules.iter().any(|r| {
            r.src.iter().any(|n| n.contains(&p.src))
                && r.dst.iter().any(|n| n.contains(&p.dst))
                && proto_matches(r.proto, p.proto)
                && match r.proto {
                    Proto::Tcp | Proto::Udp if !r.ports.is_empty() => {
                        // 포트를 알 수 없는 조각은 포트 조건 규칙에 맞지 않는다.
                        p.dst_port.is_some_and(|port| r.ports.iter().any(|pr| pr.contains(port)))
                    }
                    _ => true,
                }
        })
    }

    /// 연결 추적까지 포함한 판정.
    pub fn check(&self, p: &PacketInfo, ct: &mut ConnTrack, now: Instant) -> Verdict {
        if ct.is_reply(p, now) {
            Verdict::AllowReply
        } else if self.matches(p) {
            Verdict::AllowRule
        } else {
            Verdict::Drop
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    proto: u8,
    local: IpAddr,
    local_port: u16,
    remote: IpAddr,
    remote_port: u16,
}

/// 나가는 흐름을 기억해 그 응답을 들여보낸다.
#[derive(Debug)]
pub struct ConnTrack {
    flows: HashMap<FlowKey, Instant>,
    ttl: Duration,
    max: usize,
}

impl Default for ConnTrack {
    fn default() -> Self {
        Self::new(Duration::from_secs(120), 65_536)
    }
}

impl ConnTrack {
    pub fn new(ttl: Duration, max: usize) -> Self {
        Self { flows: HashMap::new(), ttl, max }
    }

    fn key_out(p: &PacketInfo) -> FlowKey {
        let icmp = p.proto == PROTO_ICMP || p.proto == PROTO_ICMPV6;
        FlowKey {
            proto: p.proto,
            local: p.src,
            local_port: if icmp { 0 } else { p.src_port.unwrap_or(0) },
            remote: p.dst,
            remote_port: if icmp { 0 } else { p.dst_port.unwrap_or(0) },
        }
    }

    fn key_in(p: &PacketInfo) -> FlowKey {
        let icmp = p.proto == PROTO_ICMP || p.proto == PROTO_ICMPV6;
        FlowKey {
            proto: p.proto,
            local: p.dst,
            local_port: if icmp { 0 } else { p.dst_port.unwrap_or(0) },
            remote: p.src,
            remote_port: if icmp { 0 } else { p.src_port.unwrap_or(0) },
        }
    }

    /// 나가는 패킷을 기록한다.
    pub fn record_outbound(&mut self, p: &PacketInfo, now: Instant) {
        if self.flows.len() >= self.max {
            self.purge(now);
            if self.flows.len() >= self.max {
                tracing::warn!("연결 추적 표가 가득 찼습니다");
                return;
            }
        }
        self.flows.insert(Self::key_out(p), now);
    }

    pub fn is_reply(&mut self, p: &PacketInfo, now: Instant) -> bool {
        let k = Self::key_in(p);
        match self.flows.get_mut(&k) {
            Some(t) if now.duration_since(*t) < self.ttl => {
                *t = now;
                true
            }
            _ => false,
        }
    }

    pub fn purge(&mut self, now: Instant) {
        let ttl = self.ttl;
        self.flows.retain(|_, t| now.duration_since(*t) < ttl);
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::build::*;
    use mesh_proto::policy::PortRange;

    fn info(p: Vec<u8>) -> PacketInfo {
        PacketInfo::parse(&p).unwrap()
    }

    fn rule(src: &str, dst: &str, proto: Proto, ports: Vec<PortRange>) -> FilterRule {
        FilterRule { src: vec![src.parse().unwrap()], dst: vec![dst.parse().unwrap()], proto, ports }
    }

    #[test]
    fn empty_rules_deny_everything() {
        let f = PacketFilter::new(vec![]);
        let mut ct = ConnTrack::default();
        assert_eq!(f.check(&info(icmp4("100.64.0.2", "100.64.0.1")), &mut ct, Instant::now()), Verdict::Drop);
    }

    #[test]
    fn rule_matching() {
        let f = PacketFilter::new(vec![
            rule("100.64.0.2/32", "100.64.0.1/32", Proto::Tcp, vec![PortRange::single(22), PortRange { first: 8000, last: 8100 }]),
            rule("100.64.0.0/24", "100.64.0.1/32", Proto::Icmp, vec![]),
        ]);
        assert!(f.matches(&info(tcp4("100.64.0.2", 5555, "100.64.0.1", 22))));
        assert!(f.matches(&info(tcp4("100.64.0.2", 5555, "100.64.0.1", 8050))));
        assert!(!f.matches(&info(tcp4("100.64.0.2", 5555, "100.64.0.1", 23))), "포트 밖");
        assert!(!f.matches(&info(udp4("100.64.0.2", 5555, "100.64.0.1", 22))), "프로토콜 다름");
        assert!(!f.matches(&info(tcp4("100.64.0.3", 5555, "100.64.0.1", 22))), "출발지 밖");
        assert!(!f.matches(&info(tcp4("100.64.0.2", 5555, "100.64.0.9", 22))), "목적지 밖");
        assert!(f.matches(&info(icmp4("100.64.0.77", "100.64.0.1"))));
    }

    #[test]
    fn any_proto_ignores_ports_and_fragments_need_portless_rule() {
        let f = PacketFilter::new(vec![rule("100.64.0.2/32", "100.64.0.1/32", Proto::Any, vec![PortRange::single(1)])]);
        assert!(f.matches(&info(udp4("100.64.0.2", 9, "100.64.0.1", 9999))));
        let f = PacketFilter::new(vec![rule("100.64.0.2/32", "100.64.0.1/32", Proto::Udp, vec![PortRange::single(53)])]);
        let mut frag = udp4("100.64.0.2", 9, "100.64.0.1", 53);
        frag[7] = 1;
        assert!(!f.matches(&info(frag)));
    }

    #[test]
    fn replies_to_own_flows_pass() {
        let f = PacketFilter::new(vec![]);
        let mut ct = ConnTrack::new(Duration::from_secs(10), 100);
        let t0 = Instant::now();
        ct.record_outbound(&info(tcp4("100.64.0.1", 40000, "100.64.0.2", 443)), t0);
        assert_eq!(f.check(&info(tcp4("100.64.0.2", 443, "100.64.0.1", 40000)), &mut ct, t0), Verdict::AllowReply);
        // 다른 포트로 오는 것은 응답이 아니다
        assert_eq!(f.check(&info(tcp4("100.64.0.2", 443, "100.64.0.1", 40001)), &mut ct, t0), Verdict::Drop);
        // 만료 후에는 막힌다
        assert_eq!(f.check(&info(tcp4("100.64.0.2", 443, "100.64.0.1", 40000)), &mut ct, t0 + Duration::from_secs(11)), Verdict::Drop);
        // ICMP 응답
        ct.record_outbound(&info(icmp4("100.64.0.1", "100.64.0.2")), t0);
        assert!(f.check(&info(icmp4("100.64.0.2", "100.64.0.1")), &mut ct, t0).allowed());
    }

    #[test]
    fn conntrack_is_bounded() {
        let mut ct = ConnTrack::new(Duration::from_secs(10), 2);
        let t0 = Instant::now();
        for port in 1..=3 {
            ct.record_outbound(&info(udp4("100.64.0.1", port, "100.64.0.2", 53)), t0);
        }
        assert_eq!(ct.len(), 2);
        ct.record_outbound(&info(udp4("100.64.0.1", 9, "100.64.0.2", 53)), t0 + Duration::from_secs(11));
        assert_eq!(ct.len(), 1);
    }
}
