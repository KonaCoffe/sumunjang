//! 출발지 주소 바꾸기(작은 SNAT).
//!
//! 사용자 VPN 엔진(AnyConnect·FortiGate·AXGate)이 함께 쓴다. 에이전트는 가상 어댑터 하나에 엔진들의 주소를 모두 붙인다(설계 4.2). OS는 어댑터로 가는 패킷의 출발지로
//! 어댑터의 다른 주소(예: sumunjang mesh 주소)를 고를 수 있는데, 게이트웨이는 자기가 준 주소가 아닌 출발지를 버린다.
//! 그래서 나가는 IPv4 패킷의 출발지가 게이트웨이가 준 주소가 아니면 그 주소로 바꾸고, 응답의 목적지를 원래 주소로 되돌린다.
//! 체크섬은 RFC 1624 방식으로 고친다(IPv4 머리말, TCP, UDP). 조각난 패킷의 뒤 조각은 TCP/UDP 체크섬이 없으니 머리말만 고친다.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

const TTL: Duration = Duration::from_secs(300);
const MAX: usize = 16_384;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    proto: u8,
    local_port: u16,
    remote: Ipv4Addr,
    remote_port: u16,
}

#[derive(Debug)]
pub struct Snat {
    pub addr: Ipv4Addr,
    map: HashMap<Key, (Ipv4Addr, Instant)>,
    pub rewritten: u64,
}

fn csum_fold(mut s: u32) -> u16 {
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    s as u16
}

/// RFC 1624: HC' = ~(~HC + ~m + m'). 32비트 주소를 16비트 둘로 바꾼다.
fn adjust(check: u16, old: Ipv4Addr, new: Ipv4Addr) -> u16 {
    let o = old.octets();
    let n = new.octets();
    let mut s: u32 = (!check) as u32;
    for (a, b) in [(u16::from_be_bytes([o[0], o[1]]), u16::from_be_bytes([n[0], n[1]])), (u16::from_be_bytes([o[2], o[3]]), u16::from_be_bytes([n[2], n[3]]))] {
        s += (!a) as u32;
        s += b as u32;
    }
    !csum_fold(s)
}

struct V4<'a> {
    p: &'a mut [u8],
    ihl: usize,
}

impl<'a> V4<'a> {
    fn new(p: &'a mut [u8]) -> Option<Self> {
        if p.len() < 20 || p[0] >> 4 != 4 {
            return None;
        }
        let ihl = ((p[0] & 0x0f) as usize) * 4;
        (ihl >= 20 && p.len() >= ihl).then_some(V4 { p, ihl })
    }
    fn src(&self) -> Ipv4Addr {
        Ipv4Addr::new(self.p[12], self.p[13], self.p[14], self.p[15])
    }
    fn dst(&self) -> Ipv4Addr {
        Ipv4Addr::new(self.p[16], self.p[17], self.p[18], self.p[19])
    }
    fn proto(&self) -> u8 {
        self.p[9]
    }
    fn first_fragment(&self) -> bool {
        u16::from_be_bytes([self.p[6], self.p[7]]) & 0x1fff == 0
    }
    fn ports(&self) -> Option<(u16, u16)> {
        if !matches!(self.proto(), 6 | 17) || !self.first_fragment() || self.p.len() < self.ihl + 4 {
            return None;
        }
        let l = &self.p[self.ihl..];
        Some((u16::from_be_bytes([l[0], l[1]]), u16::from_be_bytes([l[2], l[3]])))
    }
    /// 주소 한 칸(12=출발지, 16=목적지)을 바꾸고 체크섬을 고친다.
    fn set_addr(&mut self, at: usize, new: Ipv4Addr) {
        let old = Ipv4Addr::new(self.p[at], self.p[at + 1], self.p[at + 2], self.p[at + 3]);
        self.p[at..at + 4].copy_from_slice(&new.octets());
        let hc = u16::from_be_bytes([self.p[10], self.p[11]]);
        self.p[10..12].copy_from_slice(&adjust(hc, old, new).to_be_bytes());
        if !self.first_fragment() {
            return;
        }
        let off = match self.proto() {
            6 => 16,
            17 => 6,
            _ => return,
        };
        let i = self.ihl + off;
        if self.p.len() < i + 2 {
            return;
        }
        let c = u16::from_be_bytes([self.p[i], self.p[i + 1]]);
        // UDP 체크섬 0은 "없음"이다. 그대로 둔다.
        if self.proto() == 17 && c == 0 {
            return;
        }
        let mut nc = adjust(c, old, new);
        if self.proto() == 17 && nc == 0 {
            nc = 0xffff;
        }
        self.p[i..i + 2].copy_from_slice(&nc.to_be_bytes());
    }
}

impl Snat {
    pub fn new(addr: Ipv4Addr) -> Self {
        Self { addr, map: HashMap::new(), rewritten: 0 }
    }

    /// 나가는 패킷. 출발지가 터널 주소가 아니면 바꾼다.
    pub fn outbound(&mut self, pkt: &mut [u8], now: Instant) {
        let Some(mut v) = V4::new(pkt) else { return };
        let src = v.src();
        if src == self.addr {
            return;
        }
        let (sp, dp) = v.ports().unwrap_or((0, 0));
        if self.map.len() >= MAX {
            self.map.retain(|_, (_, t)| now.duration_since(*t) < TTL);
            if self.map.len() >= MAX {
                return;
            }
        }
        self.map.insert(Key { proto: v.proto(), local_port: sp, remote: v.dst(), remote_port: dp }, (src, now));
        v.set_addr(12, self.addr);
        self.rewritten += 1;
    }

    /// 들어오는 패킷. 바꿔 보낸 흐름의 응답이면 목적지를 원래 주소로 되돌린다.
    pub fn inbound(&mut self, pkt: &mut [u8], now: Instant) {
        if self.map.is_empty() {
            return;
        }
        let Some(mut v) = V4::new(pkt) else { return };
        if v.dst() != self.addr {
            return;
        }
        let (sp, dp) = v.ports().unwrap_or((0, 0));
        let k = Key { proto: v.proto(), local_port: dp, remote: v.src(), remote_port: sp };
        if let Some((orig, t)) = self.map.get_mut(&k) {
            *t = now;
            let o = *orig;
            v.set_addr(16, o);
        }
    }

    pub fn purge(&mut self, now: Instant) {
        self.map.retain(|_, (_, t)| now.duration_since(*t) < TTL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::build as tp;

    /// 처음부터 다시 계산한 인터넷 체크섬.
    fn sum(b: &[u8]) -> u32 {
        b.chunks(2).map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32).sum()
    }
    fn ip_ok(p: &[u8]) -> bool {
        csum_fold(sum(&p[..20])) == 0xffff
    }
    fn l4_ok(p: &[u8], proto: u8) -> bool {
        let mut s = sum(&p[12..20]) + proto as u32 + (p.len() - 20) as u32;
        s += sum(&p[20..]);
        csum_fold(s) == 0xffff
    }
    /// 체크섬을 바르게 채운 패킷.
    fn with_sums(mut p: Vec<u8>) -> Vec<u8> {
        p[10] = 0;
        p[11] = 0;
        let c = !csum_fold(sum(&p[..20]));
        p[10..12].copy_from_slice(&c.to_be_bytes());
        let proto = p[9];
        let off = if proto == 6 { 36 } else { 26 };
        if p.len() >= off + 2 {
            p[off] = 0;
            p[off + 1] = 0;
            let s = sum(&p[12..20]) + proto as u32 + (p.len() - 20) as u32 + sum(&p[20..]);
            let c = !csum_fold(s);
            p[off..off + 2].copy_from_slice(&c.to_be_bytes());
        }
        p
    }

    #[test]
    fn rewrites_source_and_restores_reply_with_valid_checksums() {
        let now = Instant::now();
        let mut n = Snat::new("10.20.0.9".parse().unwrap());
        for (mut out, proto) in [(with_sums(tp::tcp4("100.64.0.1", 40000, "10.20.1.5", 443)), 6u8), (with_sums(tp::udp4("100.64.0.1", 5353, "10.20.1.5", 53)), 17)] {
            let l4 = if proto == 6 { 20 } else { 8 };
            out.resize(20 + l4.max(out.len() - 20), 0);
            let mut out = with_sums(out);
            assert!(ip_ok(&out) && l4_ok(&out, proto));
            n.outbound(&mut out, now);
            assert_eq!(&out[12..16], &[10, 20, 0, 9]);
            assert!(ip_ok(&out), "IP 체크섬");
            assert!(l4_ok(&out, proto), "TCP/UDP 체크섬");
            // 응답: 출발지/목적지를 맞바꾼 것.
            let mut back = out.clone();
            back[12..16].copy_from_slice(&out[16..20]);
            back[16..20].copy_from_slice(&out[12..16]);
            let (a, b) = (back[20..22].to_vec(), back[22..24].to_vec());
            back[20..22].copy_from_slice(&b);
            back[22..24].copy_from_slice(&a);
            let mut back = with_sums(back);
            n.inbound(&mut back, now);
            assert_eq!(&back[16..20], &[100, 64, 0, 1], "응답은 원래 주소로");
            assert!(ip_ok(&back) && l4_ok(&back, proto));
        }
        assert_eq!(n.rewritten, 2);
        // 이미 터널 주소면 건드리지 않는다.
        let mut same = with_sums(tp::udp4("10.20.0.9", 1, "10.20.1.5", 2));
        let before = same.clone();
        n.outbound(&mut same, now);
        assert_eq!(same, before);
        // 모르는 흐름의 응답은 그대로 둔다(뒤의 필터가 버린다).
        let mut other = with_sums(tp::udp4("10.20.1.5", 9, "10.20.0.9", 9));
        let before = other.clone();
        n.inbound(&mut other, now);
        assert_eq!(other, before);
        n.purge(now + TTL + Duration::from_secs(1));
        assert!(n.map.is_empty());
    }

    #[test]
    fn adjust_matches_full_recompute() {
        let p = with_sums(tp::icmp4("192.168.1.10", "10.0.0.1"));
        let mut q = p.clone();
        q[12..16].copy_from_slice(&[10, 20, 0, 9]);
        let full = with_sums(q.clone());
        let mut v = p.clone();
        V4::new(&mut v).unwrap().set_addr(12, "10.20.0.9".parse().unwrap());
        assert_eq!(&v[10..12], &full[10..12]);
    }
}
