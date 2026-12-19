//! IP 머리말에서 필터와 경로 선택에 필요한 것만 읽는다.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;
pub const PROTO_ICMPV6: u8 = 58;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketInfo {
    pub src: IpAddr,
    pub dst: IpAddr,
    /// IPv4 protocol / IPv6 next header(확장 머리말은 따라가지 않는다).
    pub proto: u8,
    /// TCP/UDP이고 첫 조각일 때만 있다.
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
}

impl PacketInfo {
    pub fn parse(p: &[u8]) -> Option<PacketInfo> {
        match p.first()? >> 4 {
            4 => {
                if p.len() < 20 {
                    return None;
                }
                let ihl = ((p[0] & 0x0f) as usize) * 4;
                if ihl < 20 || p.len() < ihl {
                    return None;
                }
                let proto = p[9];
                let src = IpAddr::V4(Ipv4Addr::new(p[12], p[13], p[14], p[15]));
                let dst = IpAddr::V4(Ipv4Addr::new(p[16], p[17], p[18], p[19]));
                let frag_offset = u16::from_be_bytes([p[6], p[7]]) & 0x1fff;
                let (sp, dp) = if frag_offset == 0 { ports(proto, &p[ihl..]) } else { (None, None) };
                Some(PacketInfo { src, dst, proto, src_port: sp, dst_port: dp })
            }
            6 => {
                if p.len() < 40 {
                    return None;
                }
                let proto = p[6];
                let src = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&p[8..24]).ok()?));
                let dst = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&p[24..40]).ok()?));
                let (sp, dp) = ports(proto, &p[40..]);
                Some(PacketInfo { src, dst, proto, src_port: sp, dst_port: dp })
            }
            _ => None,
        }
    }
}

fn ports(proto: u8, l4: &[u8]) -> (Option<u16>, Option<u16>) {
    if (proto == PROTO_TCP || proto == PROTO_UDP) && l4.len() >= 4 {
        (Some(u16::from_be_bytes([l4[0], l4[1]])), Some(u16::from_be_bytes([l4[2], l4[3]])))
    } else {
        (None, None)
    }
}

/// 시험용 패킷 생성기(체크섬은 맞추지 않는다).
pub mod build {
    use super::*;

    pub fn ipv4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, payload: &[u8]) -> Vec<u8> {
        let total = 20 + payload.len();
        let mut p = vec![0u8; 20];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = proto;
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        p.extend_from_slice(payload);
        p
    }

    pub fn l4_ports(sport: u16, dport: u16) -> Vec<u8> {
        let mut v = sport.to_be_bytes().to_vec();
        v.extend_from_slice(&dport.to_be_bytes());
        v.extend_from_slice(&[0; 16]);
        v
    }

    pub fn tcp4(src: &str, sport: u16, dst: &str, dport: u16) -> Vec<u8> {
        ipv4(src.parse().unwrap(), dst.parse().unwrap(), PROTO_TCP, &l4_ports(sport, dport))
    }

    pub fn udp4(src: &str, sport: u16, dst: &str, dport: u16) -> Vec<u8> {
        ipv4(src.parse().unwrap(), dst.parse().unwrap(), PROTO_UDP, &l4_ports(sport, dport))
    }

    pub fn icmp4(src: &str, dst: &str) -> Vec<u8> {
        ipv4(src.parse().unwrap(), dst.parse().unwrap(), PROTO_ICMP, &[8, 0, 0, 0, 0, 1, 0, 1])
    }

    pub fn tcp6(src: &str, sport: u16, dst: &str, dport: u16) -> Vec<u8> {
        let l4 = l4_ports(sport, dport);
        let mut p = vec![0u8; 40];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&(l4.len() as u16).to_be_bytes());
        p[6] = PROTO_TCP;
        p[7] = 64;
        p[8..24].copy_from_slice(&src.parse::<Ipv6Addr>().unwrap().octets());
        p[24..40].copy_from_slice(&dst.parse::<Ipv6Addr>().unwrap().octets());
        p.extend_from_slice(&l4);
        p
    }
}

#[cfg(test)]
mod tests {
    use super::build::*;
    use super::*;

    #[test]
    fn parses_v4_v6() {
        let i = PacketInfo::parse(&tcp4("100.64.0.2", 5000, "100.64.0.1", 22)).unwrap();
        assert_eq!((i.proto, i.src_port, i.dst_port), (PROTO_TCP, Some(5000), Some(22)));
        assert_eq!(i.dst, "100.64.0.1".parse::<IpAddr>().unwrap());
        let i = PacketInfo::parse(&tcp6("fd7a::2", 1, "fd7a::1", 443)).unwrap();
        assert_eq!(i.dst_port, Some(443));
        let i = PacketInfo::parse(&icmp4("100.64.0.2", "100.64.0.1")).unwrap();
        assert_eq!((i.proto, i.dst_port), (PROTO_ICMP, None));
    }

    #[test]
    fn rejects_garbage_and_hides_ports_of_fragments() {
        assert!(PacketInfo::parse(&[]).is_none());
        assert!(PacketInfo::parse(&[0x45, 0, 0]).is_none());
        assert!(PacketInfo::parse(&[0x46; 20]).is_none()); // ihl 24 > len 20
        let mut p = udp4("1.1.1.1", 53, "100.64.0.1", 9999);
        p[7] = 1; // 조각 offset ≠ 0
        assert_eq!(PacketInfo::parse(&p).unwrap().dst_port, None);
    }
}
