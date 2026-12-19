//! 터널 안 DHCP(RFC 2131). AXGate 터널은 레이어 2라 주소를 터널 안에서 DHCP로 받는다(`discover/request/renew/release`).
//!
//! 분석 문서는 "DHCP로 받는다"까지만 말하고 패킷 세부(옵션, 브로드캐스트 여부)는 **미검증**이다. 여기서는 표준 DHCP 클라이언트처럼
//! 만들고, 서버가 줄 수 있는 옵션(마스크 1, 라우터 3, DNS 6, 도메인 15, 임대 51, 서버 ID 54, 클래스 없는 경로 121)을 읽는다.

use ipnet::Ipv4Net;
use std::net::Ipv4Addr;

pub const CLIENT_PORT: u16 = 68;
pub const SERVER_PORT: u16 = 67;
const MAGIC: [u8; 4] = [99, 130, 83, 99];
const FIXED: usize = 236;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MsgType {
    Discover = 1,
    Offer = 2,
    Request = 3,
    Decline = 4,
    Ack = 5,
    Nak = 6,
    Release = 7,
}

impl MsgType {
    fn from_u8(v: u8) -> Option<MsgType> {
        Some(match v {
            1 => MsgType::Discover,
            2 => MsgType::Offer,
            3 => MsgType::Request,
            4 => MsgType::Decline,
            5 => MsgType::Ack,
            6 => MsgType::Nak,
            7 => MsgType::Release,
            _ => return None,
        })
    }
}

/// BOOTP 메시지 하나.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub op: u8,
    pub xid: u32,
    pub flags: u16,
    pub ciaddr: Ipv4Addr,
    pub yiaddr: Ipv4Addr,
    pub siaddr: Ipv4Addr,
    pub chaddr: [u8; 6],
    pub options: Vec<(u8, Vec<u8>)>,
}

impl Message {
    fn client(xid: u32, mac: [u8; 6], kind: MsgType) -> Message {
        Message {
            op: 1,
            xid,
            // 브로드캐스트 응답을 청한다(아직 주소가 없으므로).
            flags: 0x8000,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            yiaddr: Ipv4Addr::UNSPECIFIED,
            siaddr: Ipv4Addr::UNSPECIFIED,
            chaddr: mac,
            options: vec![(53, vec![kind as u8]), (61, [&[1u8][..], &mac[..]].concat())],
        }
    }

    pub fn option(&self, code: u8) -> Option<&[u8]> {
        self.options.iter().find(|(c, _)| *c == code).map(|(_, v)| v.as_slice())
    }

    pub fn kind(&self) -> Option<MsgType> {
        MsgType::from_u8(*self.option(53)?.first()?)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut b = vec![0u8; FIXED];
        b[0] = self.op;
        b[1] = 1;
        b[2] = 6;
        b[4..8].copy_from_slice(&self.xid.to_be_bytes());
        b[10..12].copy_from_slice(&self.flags.to_be_bytes());
        b[12..16].copy_from_slice(&self.ciaddr.octets());
        b[16..20].copy_from_slice(&self.yiaddr.octets());
        b[20..24].copy_from_slice(&self.siaddr.octets());
        b[28..34].copy_from_slice(&self.chaddr);
        b.extend_from_slice(&MAGIC);
        for (c, v) in &self.options {
            b.push(*c);
            b.push(v.len().min(255) as u8);
            b.extend_from_slice(&v[..v.len().min(255)]);
        }
        b.push(255);
        b
    }

    pub fn decode(b: &[u8]) -> Option<Message> {
        if b.len() < FIXED + 4 || b[1] != 1 || b[2] != 6 || b[FIXED..FIXED + 4] != MAGIC {
            return None;
        }
        let ip = |i: usize| Ipv4Addr::new(b[i], b[i + 1], b[i + 2], b[i + 3]);
        let mut options = vec![];
        let mut i = FIXED + 4;
        while i < b.len() {
            match b[i] {
                0 => i += 1,
                255 => break,
                c => {
                    let len = *b.get(i + 1)? as usize;
                    let v = b.get(i + 2..i + 2 + len)?;
                    options.push((c, v.to_vec()));
                    i += 2 + len;
                }
            }
        }
        Some(Message {
            op: b[0],
            xid: u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
            flags: u16::from_be_bytes([b[10], b[11]]),
            ciaddr: ip(12),
            yiaddr: ip(16),
            siaddr: ip(20),
            chaddr: b[28..34].try_into().ok()?,
            options,
        })
    }
}

const PARAMS: [u8; 7] = [1, 3, 6, 15, 51, 58, 121];

pub fn discover(xid: u32, mac: [u8; 6]) -> Message {
    let mut m = Message::client(xid, mac, MsgType::Discover);
    m.options.push((55, PARAMS.to_vec()));
    m
}

/// OFFER를 받은 뒤의 REQUEST(SELECTING).
pub fn request(xid: u32, mac: [u8; 6], offered: Ipv4Addr, server_id: Ipv4Addr) -> Message {
    let mut m = Message::client(xid, mac, MsgType::Request);
    m.options.push((50, offered.octets().to_vec()));
    m.options.push((54, server_id.octets().to_vec()));
    m.options.push((55, PARAMS.to_vec()));
    m
}

/// 임대 갱신(RENEWING): ciaddr에 지금 주소, 서버 ID·요청 주소 없음.
pub fn renew(xid: u32, mac: [u8; 6], ciaddr: Ipv4Addr) -> Message {
    let mut m = Message::client(xid, mac, MsgType::Request);
    m.flags = 0;
    m.ciaddr = ciaddr;
    m.options.push((55, PARAMS.to_vec()));
    m
}

pub fn release(xid: u32, mac: [u8; 6], ciaddr: Ipv4Addr, server_id: Ipv4Addr) -> Message {
    let mut m = Message::client(xid, mac, MsgType::Release);
    m.flags = 0;
    m.ciaddr = ciaddr;
    m.options.push((54, server_id.octets().to_vec()));
    m
}

/// 서버가 준 임대.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    pub address: Ipv4Addr,
    pub prefix_len: u8,
    pub server_id: Ipv4Addr,
    pub router: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
    pub domain: Option<String>,
    /// 옵션 121(클래스 없는 정적 경로)의 대상들. 0/0은 뺀다.
    pub routes: Vec<Ipv4Net>,
    pub lease_secs: u32,
}

impl Lease {
    /// 같은 서브넷(on-link) 접두사. /0이면 없다.
    pub fn subnet(&self) -> Option<Ipv4Net> {
        (self.prefix_len > 0).then(|| Ipv4Net::new(self.address, self.prefix_len).ok().map(|n| n.trunc())).flatten()
    }
}

/// 응답을 읽는다. xid와 MAC이 맞지 않으면 남의 것이라 버린다.
pub fn parse_reply(payload: &[u8], xid: u32, mac: [u8; 6]) -> Option<(MsgType, Lease)> {
    let m = Message::decode(payload)?;
    if m.op != 2 || m.xid != xid || m.chaddr != mac {
        return None;
    }
    let kind = m.kind()?;
    let ip4 = |v: &[u8]| (v.len() >= 4).then(|| Ipv4Addr::new(v[0], v[1], v[2], v[3]));
    let prefix_len = m.option(1).and_then(ip4).map(|mask| u32::from(mask).leading_ones() as u8).unwrap_or(32);
    let server_id = m.option(54).and_then(ip4).unwrap_or(m.siaddr);
    let router = m.option(3).and_then(ip4);
    let dns = m.option(6).map(|v| v.chunks_exact(4).map(|c| Ipv4Addr::new(c[0], c[1], c[2], c[3])).collect()).unwrap_or_default();
    let domain = m
        .option(15)
        .map(|v| String::from_utf8_lossy(v).trim_end_matches('\0').trim().to_string())
        .filter(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.'));
    let routes = m.option(121).map(classless_routes).unwrap_or_default().into_iter().map(|(n, _)| n).filter(|n| n.prefix_len() > 0).collect();
    let lease_secs = m.option(51).filter(|v| v.len() == 4).map(|v| u32::from_be_bytes([v[0], v[1], v[2], v[3]])).unwrap_or(3600);
    Some((kind, Lease { address: m.yiaddr, prefix_len, server_id, router, dns, domain, routes, lease_secs }))
}

/// 옵션 121(RFC 3442): (대상, 다음 홉) 목록.
pub fn classless_routes(v: &[u8]) -> Vec<(Ipv4Net, Ipv4Addr)> {
    let mut out = vec![];
    let mut i = 0;
    while i < v.len() {
        let len = v[i];
        if len > 32 {
            break;
        }
        let sig = (len as usize).div_ceil(8);
        let Some(dst) = v.get(i + 1..i + 1 + sig) else { break };
        let Some(gw) = v.get(i + 1 + sig..i + 5 + sig) else { break };
        let mut o = [0u8; 4];
        o[..sig].copy_from_slice(dst);
        if let Ok(n) = Ipv4Net::new(Ipv4Addr::from(o), len) {
            out.push((n.trunc(), Ipv4Addr::new(gw[0], gw[1], gw[2], gw[3])));
        }
        i += 5 + sig;
    }
    out
}

pub fn encode_classless(routes: &[(Ipv4Net, Ipv4Addr)]) -> Vec<u8> {
    let mut v = vec![];
    for (n, gw) in routes {
        let sig = (n.prefix_len() as usize).div_ceil(8);
        v.push(n.prefix_len());
        v.extend_from_slice(&n.network().octets()[..sig]);
        v.extend_from_slice(&gw.octets());
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> Ipv4Net {
        s.parse().unwrap()
    }

    #[test]
    fn client_messages() {
        let mac = [0xca, 0xfe, 1, 2, 3, 4];
        let d = Message::decode(&discover(7, mac).encode()).unwrap();
        assert_eq!((d.op, d.xid, d.flags, d.chaddr), (1, 7, 0x8000, mac));
        assert_eq!(d.kind(), Some(MsgType::Discover));
        assert_eq!(d.option(61).unwrap(), &[1, 0xca, 0xfe, 1, 2, 3, 4]);
        let r = Message::decode(&request(7, mac, Ipv4Addr::new(10, 1, 0, 9), Ipv4Addr::new(10, 1, 0, 1)).encode()).unwrap();
        assert_eq!(r.kind(), Some(MsgType::Request));
        assert_eq!(r.option(50).unwrap(), &[10, 1, 0, 9]);
        assert_eq!(r.option(54).unwrap(), &[10, 1, 0, 1]);
        let n = Message::decode(&renew(8, mac, Ipv4Addr::new(10, 1, 0, 9)).encode()).unwrap();
        assert_eq!((n.ciaddr, n.flags, n.option(50)), (Ipv4Addr::new(10, 1, 0, 9), 0, None));
        let rel = Message::decode(&release(9, mac, Ipv4Addr::new(10, 1, 0, 9), Ipv4Addr::new(10, 1, 0, 1)).encode()).unwrap();
        assert_eq!(rel.kind(), Some(MsgType::Release));
        assert!(Message::decode(&[0u8; 100]).is_none());
    }

    #[test]
    fn reply_is_read_into_a_lease() {
        let mac = [0xca, 0xfe, 1, 2, 3, 4];
        let routes = [(net("10.20.0.0/16"), Ipv4Addr::new(10, 1, 0, 1)), (net("0.0.0.0/0"), Ipv4Addr::new(10, 1, 0, 1)), (net("192.168.7.0/24"), Ipv4Addr::new(10, 1, 0, 1))];
        let m = Message {
            op: 2,
            xid: 42,
            flags: 0,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            yiaddr: Ipv4Addr::new(10, 1, 0, 9),
            siaddr: Ipv4Addr::UNSPECIFIED,
            chaddr: mac,
            options: vec![
                (53, vec![5]),
                (1, vec![255, 255, 255, 0]),
                (3, vec![10, 1, 0, 1]),
                (6, vec![10, 1, 0, 53, 10, 1, 0, 54]),
                (15, b"corp.example\0".to_vec()),
                (51, 600u32.to_be_bytes().to_vec()),
                (54, vec![10, 1, 0, 1]),
                (121, encode_classless(&routes)),
            ],
        };
        let (kind, l) = parse_reply(&m.encode(), 42, mac).unwrap();
        assert_eq!(kind, MsgType::Ack);
        assert_eq!(l.address, Ipv4Addr::new(10, 1, 0, 9));
        assert_eq!(l.prefix_len, 24);
        assert_eq!(l.subnet(), Some(net("10.1.0.0/24")));
        assert_eq!(l.router, Some(Ipv4Addr::new(10, 1, 0, 1)));
        assert_eq!(l.dns, vec![Ipv4Addr::new(10, 1, 0, 53), Ipv4Addr::new(10, 1, 0, 54)]);
        assert_eq!(l.domain.as_deref(), Some("corp.example"));
        assert_eq!(l.routes, vec![net("10.20.0.0/16"), net("192.168.7.0/24")], "0/0은 빠진다");
        assert_eq!((l.lease_secs, l.server_id), (600, Ipv4Addr::new(10, 1, 0, 1)));
        assert!(parse_reply(&m.encode(), 43, mac).is_none(), "xid가 다르면 남의 것");
        assert!(parse_reply(&m.encode(), 42, [0; 6]).is_none(), "MAC이 다르면 남의 것");
    }

    #[test]
    fn classless_roundtrip() {
        let r = vec![(net("10.0.0.0/8"), Ipv4Addr::new(1, 1, 1, 1)), (net("172.16.5.128/25"), Ipv4Addr::new(2, 2, 2, 2)), (net("0.0.0.0/0"), Ipv4Addr::new(3, 3, 3, 3))];
        assert_eq!(classless_routes(&encode_classless(&r)), r);
        assert!(classless_routes(&[33, 1, 2]).is_empty());
        assert!(classless_routes(&[24, 10, 0]).is_empty(), "잘린 항목은 버린다");
    }
}
