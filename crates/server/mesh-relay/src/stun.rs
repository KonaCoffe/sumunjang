//! 최소 STUN(RFC 5389) 서버와 메시지 도우미.
//!
//! 서버는 Binding 요청에만 답하고(XOR-MAPPED-ADDRESS 하나), 나머지는 버린다.
//! 인증(MESSAGE-INTEGRITY)과 FINGERPRINT는 쓰지 않는다.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::net::UdpSocket;

pub const MAGIC_COOKIE: u32 = 0x2112_A442;
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const HEADER_LEN: usize = 20;

/// 트랜잭션 ID(12바이트).
pub type TxId = [u8; 12];

/// Binding 요청(속성 없음).
pub fn binding_request(txid: &TxId) -> [u8; HEADER_LEN] {
    let mut b = [0u8; HEADER_LEN];
    b[0..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
    b[4..8].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
    b[8..20].copy_from_slice(txid);
    b
}

/// 받은 패킷이 올바른 Binding 요청이면 응답을 만든다.
pub fn handle_packet(buf: &[u8], from: SocketAddr) -> Option<Vec<u8>> {
    let (ty, txid, _) = parse_header(buf)?;
    if ty != BINDING_REQUEST {
        return None;
    }
    Some(binding_response(&txid, from))
}

/// Binding 성공 응답(XOR-MAPPED-ADDRESS 하나).
pub fn binding_response(txid: &TxId, addr: SocketAddr) -> Vec<u8> {
    let addr = unmap(addr);
    let mut attr = Vec::with_capacity(20);
    attr.push(0);
    let xport = addr.port() ^ (MAGIC_COOKIE >> 16) as u16;
    match addr.ip() {
        IpAddr::V4(ip) => {
            attr.push(0x01);
            attr.extend_from_slice(&xport.to_be_bytes());
            attr.extend_from_slice(&(u32::from(ip) ^ MAGIC_COOKIE).to_be_bytes());
        }
        IpAddr::V6(ip) => {
            attr.push(0x02);
            attr.extend_from_slice(&xport.to_be_bytes());
            let mask = v6_mask(txid);
            attr.extend(ip.octets().iter().zip(mask).map(|(a, m)| a ^ m));
        }
    }
    let mut out = Vec::with_capacity(HEADER_LEN + 4 + attr.len());
    out.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
    out.extend_from_slice(&((4 + attr.len()) as u16).to_be_bytes());
    out.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    out.extend_from_slice(txid);
    out.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    out.extend_from_slice(&(attr.len() as u16).to_be_bytes());
    out.extend_from_slice(&attr);
    out
}

/// Binding 성공 응답에서 공인 주소를 꺼낸다. 트랜잭션 ID가 다르면 `None`.
/// XOR-MAPPED-ADDRESS를 우선하고, 없으면 MAPPED-ADDRESS를 본다.
pub fn parse_binding_response(buf: &[u8], txid: &TxId) -> Option<SocketAddr> {
    let (ty, got, attrs) = parse_header(buf)?;
    if ty != BINDING_SUCCESS || &got != txid {
        return None;
    }
    let mut mapped = None;
    let mut rest = attrs;
    while rest.len() >= 4 {
        let at = u16::from_be_bytes([rest[0], rest[1]]);
        let len = u16::from_be_bytes([rest[2], rest[3]]) as usize;
        let val = rest.get(4..4 + len)?;
        match at {
            ATTR_XOR_MAPPED_ADDRESS => return decode_addr(val, Some(txid)),
            ATTR_MAPPED_ADDRESS => mapped = decode_addr(val, None),
            _ => {}
        }
        let padded = (len + 3) & !3;
        rest = rest.get(4 + padded..).unwrap_or(&[]);
    }
    mapped
}

/// 소켓 하나로 STUN 서버를 돌린다. 소켓은 호출자가 묶어(bind) 넘긴다.
/// 일시적인 수신 오류는 무시하고, 소켓이 쓸 수 없게 되면 오류를 돌려준다.
pub async fn serve_stun(socket: UdpSocket) -> io::Result<()> {
    let mut buf = [0u8; 1500];
    loop {
        let (n, from) = match socket.recv_from(&mut buf).await {
            Ok(v) => v,
            // Windows는 이전 송신의 ICMP 도달 불가를 다음 수신에서 ConnectionReset으로 알린다.
            Err(e) if matches!(e.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::Interrupted) => continue,
            Err(e) => return Err(e),
        };
        if let Some(resp) = handle_packet(&buf[..n], from) {
            if let Err(e) = socket.send_to(&resp, from).await {
                tracing::debug!(%from, error = %e, "STUN 응답 송신 실패");
            }
        }
    }
}

fn parse_header(buf: &[u8]) -> Option<(u16, TxId, &[u8])> {
    if buf.len() < HEADER_LEN || buf[0] & 0xC0 != 0 {
        return None;
    }
    let ty = u16::from_be_bytes([buf[0], buf[1]]);
    let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    let cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if cookie != MAGIC_COOKIE || !len.is_multiple_of(4) || buf.len() != HEADER_LEN + len {
        return None;
    }
    let txid: TxId = buf[8..20].try_into().ok()?;
    Some((ty, txid, &buf[HEADER_LEN..]))
}

fn decode_addr(val: &[u8], xor_txid: Option<&TxId>) -> Option<SocketAddr> {
    if val.len() < 4 {
        return None;
    }
    let mut port = u16::from_be_bytes([val[2], val[3]]);
    if xor_txid.is_some() {
        port ^= (MAGIC_COOKIE >> 16) as u16;
    }
    let ip = match (val[1], val.len()) {
        (0x01, 8) => {
            let mut v = u32::from_be_bytes([val[4], val[5], val[6], val[7]]);
            if xor_txid.is_some() {
                v ^= MAGIC_COOKIE;
            }
            IpAddr::V4(Ipv4Addr::from(v))
        }
        (0x02, 20) => {
            let mut o: [u8; 16] = val[4..20].try_into().ok()?;
            if let Some(t) = xor_txid {
                for (b, m) in o.iter_mut().zip(v6_mask(t)) {
                    *b ^= m;
                }
            }
            IpAddr::V6(Ipv6Addr::from(o))
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

fn v6_mask(txid: &TxId) -> [u8; 16] {
    let mut m = [0u8; 16];
    m[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
    m[4..].copy_from_slice(txid);
    m
}

/// 이중 스택 소켓이 받은 IPv4-mapped 주소(::ffff:a.b.c.d)는 IPv4로 돌려준다.
fn unmap(addr: SocketAddr) -> SocketAddr {
    match addr.ip() {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), addr.port()),
            None => addr,
        },
        IpAddr::V4(_) => addr,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TX: TxId = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];

    #[test]
    fn v4_roundtrip() {
        let from: SocketAddr = "203.0.113.7:41641".parse().unwrap();
        let resp = handle_packet(&binding_request(&TX), from).unwrap();
        assert_eq!(parse_binding_response(&resp, &TX), Some(from));
        assert_eq!(parse_binding_response(&resp, &[0; 12]), None);
    }

    #[test]
    fn v6_and_mapped() {
        let from: SocketAddr = "[2001:db8::1]:3478".parse().unwrap();
        let resp = handle_packet(&binding_request(&TX), from).unwrap();
        assert_eq!(parse_binding_response(&resp, &TX), Some(from));
        let mapped: SocketAddr = "[::ffff:198.51.100.2]:5000".parse().unwrap();
        let resp = handle_packet(&binding_request(&TX), mapped).unwrap();
        assert_eq!(parse_binding_response(&resp, &TX), Some("198.51.100.2:5000".parse().unwrap()));
    }

    /// RFC 5769 2.2의 IPv4 응답 예(192.0.2.1:32853)에서 XOR-MAPPED-ADDRESS만 떼어 낸 것.
    #[test]
    fn rfc5769_xor_mapped_address() {
        let tx: TxId = [0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae];
        let mut msg = vec![0x01, 0x01, 0x00, 0x0c, 0x21, 0x12, 0xa4, 0x42];
        msg.extend_from_slice(&tx);
        msg.extend_from_slice(&[0x00, 0x20, 0x00, 0x08, 0x00, 0x01, 0xa1, 0x47, 0xe1, 0x12, 0xa6, 0x43]);
        assert_eq!(parse_binding_response(&msg, &tx), Some("192.0.2.1:32853".parse().unwrap()));
    }

    #[test]
    fn ignores_garbage() {
        let from: SocketAddr = "127.0.0.1:1".parse().unwrap();
        assert!(handle_packet(&[0; 19], from).is_none());
        let mut bad = binding_request(&TX);
        bad[4] = 0; // 쿠키 틀림
        assert!(handle_packet(&bad, from).is_none());
        let mut resp_type = binding_request(&TX);
        resp_type[1] = 0x01;
        resp_type[0] = 0x01; // 0x0101: 요청이 아님
        assert!(handle_packet(&resp_type, from).is_none());
        // WireGuard 패킷처럼 첫 두 비트가 0이 아닌 것
        let mut wg = binding_request(&TX);
        wg[0] = 0xC0;
        assert!(handle_packet(&wg, from).is_none());
    }

    #[tokio::test]
    async fn udp_server_answers() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let task = tokio::spawn(serve_stun(server));
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(&binding_request(&TX), addr).await.unwrap();
        let mut buf = [0u8; 512];
        let (n, _) = tokio::time::timeout(std::time::Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(parse_binding_response(&buf[..n], &TX), Some(client.local_addr().unwrap()));
        task.abort();
    }
}
