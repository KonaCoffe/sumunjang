//! STUN(RFC 5389) Binding 요청·응답 중 필요한 부분만. WireGuard와 같은 UDP 소켓으로 보내서
//! NAT가 이 소켓에 붙인 공인 주소를 알아낸다.
//!
//! 같은 소켓에서 받는 WireGuard 패킷과는 첫 바이트(상위 두 비트 0)와 magic cookie로 가른다.
//! WireGuard 메시지는 4바이트 머리말이 `type(1..=4), 0, 0, 0`이라 4..8 바이트가 cookie일 일이 사실상 없다.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const MAGIC: u32 = 0x2112_A442;
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

pub type TxId = [u8; 12];

pub fn binding_request(tx: TxId) -> [u8; 20] {
    let mut b = [0u8; 20];
    b[0..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
    // 길이 0
    b[4..8].copy_from_slice(&MAGIC.to_be_bytes());
    b[8..20].copy_from_slice(&tx);
    b
}

pub fn is_stun(b: &[u8]) -> bool {
    b.len() >= 20 && b[0] & 0xC0 == 0 && b[4..8] == MAGIC.to_be_bytes()
}

/// 성공 응답에서 (거래 ID, 매핑 주소). XOR-MAPPED-ADDRESS를 먼저 본다.
pub fn parse_binding_response(b: &[u8]) -> Option<(TxId, SocketAddr)> {
    if !is_stun(b) || u16::from_be_bytes([b[0], b[1]]) != BINDING_SUCCESS {
        return None;
    }
    let len = u16::from_be_bytes([b[2], b[3]]) as usize;
    let body = b.get(20..20 + len)?;
    let tx: TxId = b[8..20].try_into().ok()?;
    let mut mapped = None;
    let mut xor = None;
    let mut i = 0;
    while i + 4 <= body.len() {
        let t = u16::from_be_bytes([body[i], body[i + 1]]);
        let l = u16::from_be_bytes([body[i + 2], body[i + 3]]) as usize;
        let v = body.get(i + 4..i + 4 + l)?;
        match t {
            ATTR_XOR_MAPPED_ADDRESS => xor = decode_addr(v, Some(&tx)),
            ATTR_MAPPED_ADDRESS => mapped = decode_addr(v, None),
            _ => {}
        }
        i += 4 + l.div_ceil(4) * 4;
    }
    xor.or(mapped).map(|a| (tx, a))
}

fn decode_addr(v: &[u8], xor_tx: Option<&TxId>) -> Option<SocketAddr> {
    if v.len() < 4 {
        return None;
    }
    let mut port = u16::from_be_bytes([v[2], v[3]]);
    let magic = MAGIC.to_be_bytes();
    if xor_tx.is_some() {
        port ^= (MAGIC >> 16) as u16;
    }
    let ip = match v[1] {
        1 if v.len() >= 8 => {
            let mut o = [v[4], v[5], v[6], v[7]];
            if xor_tx.is_some() {
                for (x, m) in o.iter_mut().zip(magic) {
                    *x ^= m;
                }
            }
            IpAddr::V4(Ipv4Addr::from(o))
        }
        2 if v.len() >= 20 => {
            let mut o: [u8; 16] = v[4..20].try_into().ok()?;
            if let Some(tx) = xor_tx {
                let key: Vec<u8> = magic.iter().chain(tx.iter()).copied().collect();
                for (x, m) in o.iter_mut().zip(key) {
                    *x ^= m;
                }
            }
            IpAddr::V6(Ipv6Addr::from(o))
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 서버 쪽 응답을 만든다(시험용).
    pub fn success_response(tx: TxId, addr: SocketAddr) -> Vec<u8> {
        let mut attr = vec![0u8, 0];
        let port = addr.port() ^ (MAGIC >> 16) as u16;
        let magic = MAGIC.to_be_bytes();
        match addr.ip() {
            IpAddr::V4(v4) => {
                attr[1] = 1;
                attr.extend_from_slice(&port.to_be_bytes());
                attr.extend(v4.octets().iter().zip(magic).map(|(a, m)| a ^ m));
            }
            IpAddr::V6(v6) => {
                attr[1] = 2;
                attr.extend_from_slice(&port.to_be_bytes());
                let key: Vec<u8> = magic.iter().chain(tx.iter()).copied().collect();
                attr.extend(v6.octets().iter().zip(key).map(|(a, m)| a ^ m));
            }
        }
        // 모르는 속성(SOFTWARE, 길이 3 → 4바이트 맞춤)을 앞에 둔다
        let mut body = vec![0x80, 0x22, 0, 3, b'a', b'b', b'c', 0];
        body.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
        body.extend_from_slice(&(attr.len() as u16).to_be_bytes());
        body.extend(attr);
        let mut b = vec![0x01, 0x01];
        b.extend_from_slice(&(body.len() as u16).to_be_bytes());
        b.extend_from_slice(&magic);
        b.extend_from_slice(&tx);
        b.extend(body);
        b
    }

    #[test]
    fn request_shape() {
        let r = binding_request([7; 12]);
        assert!(is_stun(&r));
        assert_eq!(&r[0..4], &[0, 1, 0, 0]);
        // WireGuard 핸드셰이크 머리말은 STUN이 아니다
        let mut wg = vec![1u8, 0, 0, 0];
        wg.extend([0u8; 144]);
        assert!(!is_stun(&wg));
    }

    #[test]
    fn parses_xor_mapped() {
        for addr in ["203.0.113.9:54321", "[2001:db8::5]:3478"] {
            let a: SocketAddr = addr.parse().unwrap();
            let (tx, got) = parse_binding_response(&success_response([3; 12], a)).unwrap();
            assert_eq!((tx, got), ([3; 12], a));
        }
        assert!(parse_binding_response(&binding_request([1; 12])).is_none(), "요청은 응답이 아니다");
        let mut truncated = success_response([3; 12], "1.2.3.4:5".parse().unwrap());
        truncated.truncate(30);
        assert!(parse_binding_response(&truncated).is_none());
    }
}
