//! CSTP: 터널 응답의 `X-CSTP-*` 머리말과 프레임.
//!
//! 프레임 = `S T F 0x01` + 길이(16비트 big-endian, 머리말 뒤 바이트 수) + 종류 + `0x00` + 내용.
//! 값은 게이트웨이가 보낸 것이라 믿지 않는다. 읽을 수 없는 값은 버리고, 쓸지는 규칙표가 정한다.

use crate::http::Response;
use crate::AcError;
use ipnet::{IpNet, Ipv4Net};
use std::net::Ipv4Addr;
use std::time::Duration;

pub const DATA: u8 = 0x00;
pub const DPD_REQUEST: u8 = 0x03;
pub const DPD_RESPONSE: u8 = 0x04;
pub const DISCONNECT: u8 = 0x05;
pub const KEEPALIVE: u8 = 0x07;
pub const COMPRESSED: u8 = 0x08;
pub const TERMINATE: u8 = 0x09;

pub const HEADER_LEN: usize = 8;
const MAGIC: &[u8; 4] = b"STF\x01";

pub fn encode(typ: u8, payload: &[u8]) -> Vec<u8> {
    debug_assert!(payload.len() <= u16::MAX as usize);
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.push(typ);
    out.push(0);
    out.extend_from_slice(payload);
    out
}

/// 바이트 흐름을 프레임으로 자른다.
#[derive(Default)]
pub struct Decoder {
    buf: Vec<u8>,
}

impl Decoder {
    pub fn push(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }

    /// 다 온 프레임 하나. 아직 덜 왔으면 `None`. 프레임이 아니면 오류(연결을 끊는다).
    pub fn next_frame(&mut self) -> Result<Option<(u8, Vec<u8>)>, AcError> {
        if self.buf.len() < HEADER_LEN {
            if !MAGIC.starts_with(&self.buf[..self.buf.len().min(4)]) {
                return Err(AcError::Transient("터널에서 프레임이 아닌 것을 받았습니다".into()));
            }
            return Ok(None);
        }
        if &self.buf[..4] != MAGIC {
            return Err(AcError::Transient("터널에서 프레임이 아닌 것을 받았습니다".into()));
        }
        let n = u16::from_be_bytes([self.buf[4], self.buf[5]]) as usize;
        if self.buf.len() < HEADER_LEN + n {
            return Ok(None);
        }
        let typ = self.buf[6];
        let payload = self.buf[HEADER_LEN..HEADER_LEN + n].to_vec();
        self.buf.drain(..HEADER_LEN + n);
        Ok(Some((typ, payload)))
    }
}

/// 게이트웨이가 터널 응답 머리말로 알려 준 것.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelConfig {
    pub address: Ipv4Addr,
    pub netmask_bits: u8,
    pub dns: Vec<Ipv4Addr>,
    pub include: Vec<Ipv4Net>,
    pub exclude: Vec<Ipv4Net>,
    /// `X-CSTP-Split-DNS`(이 도메인만 터널 DNS로).
    pub split_dns: Vec<String>,
    /// `X-CSTP-Default-Domain`.
    pub default_domains: Vec<String>,
    /// `X-CSTP-Tunnel-All-DNS: true`.
    pub tunnel_all_dns: bool,
    pub mtu: Option<u16>,
    pub dpd: Option<Duration>,
    pub keepalive: Option<Duration>,
    /// 받았지만 쓰지 않는 것(IPv6 주소 등).
    pub ignored: Vec<String>,
}

impl Default for TunnelConfig {
    fn default() -> Self {
        Self {
            address: Ipv4Addr::UNSPECIFIED,
            netmask_bits: 32,
            dns: vec![],
            include: vec![],
            exclude: vec![],
            split_dns: vec![],
            default_domains: vec![],
            tunnel_all_dns: false,
            mtu: None,
            dpd: None,
            keepalive: None,
            ignored: vec![],
        }
    }
}

/// `10.20.1.0/255.255.255.0` 또는 `10.20.1.0/24`. 뒤에 붙는 필드는 무시한다.
pub fn split_prefix(v: &str) -> Option<Ipv4Net> {
    let mut parts = v.trim().split('/');
    let addr: Ipv4Addr = parts.next()?.trim().parse().ok()?;
    let m = parts.next()?.trim();
    let bits = if let Ok(mask) = m.parse::<Ipv4Addr>() {
        mask_bits(mask)?
    } else {
        let n: u8 = m.parse().ok()?;
        (n <= 32).then_some(n)?
    };
    Ipv4Net::new(addr, bits).ok().map(|n| n.trunc())
}

/// 넷마스크의 앞쪽 1 비트 수. 연속하지 않은 마스크는 받지 않는다.
pub fn mask_bits(m: Ipv4Addr) -> Option<u8> {
    let v = u32::from(m);
    let n = v.leading_ones();
    (v.checked_shl(n).unwrap_or(0) == 0).then_some(n as u8)
}

/// 도메인 이름 하나를 정리한다(소문자, 끝 점 제거). 이상한 것은 버린다.
pub fn clean_domain(d: &str) -> Option<String> {
    let d = d.trim().trim_end_matches('.').to_ascii_lowercase();
    let ok = !d.is_empty()
        && d.len() <= 253
        && !d.starts_with('.')
        && !d.contains("..")
        && d.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-'))
        && d.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    ok.then_some(d)
}

fn secs(v: Option<&str>) -> Option<Duration> {
    let n: u64 = v?.trim().parse().ok()?;
    (1..=86_400).contains(&n).then(|| Duration::from_secs(n))
}

pub fn parse_tunnel_config(r: &Response) -> Result<TunnelConfig, AcError> {
    let address: Ipv4Addr = r
        .header("X-CSTP-Address")
        .and_then(|v| v.trim().parse().ok())
        .ok_or_else(|| AcError::NotAnyConnect("게이트웨이가 터널 IPv4 주소(X-CSTP-Address)를 주지 않았습니다".into()))?;
    if address.is_unspecified() || address.is_broadcast() || address.is_multicast() || address.is_loopback() {
        return Err(AcError::NotAnyConnect(format!("쓸 수 없는 터널 주소 {address}")));
    }
    let mut tc = TunnelConfig { address, netmask_bits: 32, ..Default::default() };
    if let Some(b) = r.header("X-CSTP-Netmask").and_then(|v| v.trim().parse().ok()).and_then(mask_bits) {
        tc.netmask_bits = b;
    }
    for v in r.header_all("X-CSTP-DNS") {
        match v.trim().parse::<Ipv4Addr>() {
            Ok(a) if !a.is_unspecified() => tc.dns.push(a),
            _ => tc.ignored.push(format!("DNS {v}")),
        }
    }
    for v in r.header_all("X-CSTP-Split-Include") {
        match split_prefix(v) {
            Some(p) => tc.include.push(p),
            None => tc.ignored.push(format!("Split-Include {v}")),
        }
    }
    for v in r.header_all("X-CSTP-Split-Exclude") {
        match split_prefix(v) {
            Some(p) => tc.exclude.push(p),
            None => tc.ignored.push(format!("Split-Exclude {v}")),
        }
    }
    for v in r.header_all("X-CSTP-Split-DNS") {
        for d in v.split([',', ' ']).filter(|s| !s.is_empty()) {
            match clean_domain(d) {
                Some(d) if !tc.split_dns.contains(&d) => tc.split_dns.push(d),
                Some(_) => {}
                None => tc.ignored.push(format!("Split-DNS {d}")),
            }
        }
    }
    if let Some(v) = r.header("X-CSTP-Default-Domain") {
        for d in v.split([',', ' ']).filter(|s| !s.is_empty()) {
            if let Some(d) = clean_domain(d) {
                if !tc.default_domains.contains(&d) {
                    tc.default_domains.push(d);
                }
            }
        }
    }
    tc.tunnel_all_dns = r.header("X-CSTP-Tunnel-All-DNS").is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
    tc.mtu = r.header("X-CSTP-MTU").and_then(|v| v.trim().parse::<u16>().ok()).filter(|n| (576..=9000).contains(n));
    tc.dpd = secs(r.header("X-CSTP-DPD"));
    tc.keepalive = secs(r.header("X-CSTP-Keepalive"));
    if let Some(v) = r.header("X-CSTP-Address-IP6") {
        tc.ignored.push(format!("IPv6 주소 {v}(IPv4만 씁니다)"));
    }
    for (n, _) in r.headers.iter().filter(|(n, _)| n.to_ascii_lowercase().starts_with("x-dtls")) {
        if !tc.ignored.iter().any(|x| x == "DTLS") {
            tc.ignored.push("DTLS".into());
        }
        let _ = n;
    }
    if r.header("X-CSTP-Content-Encoding").is_some_and(|v| !v.trim().eq_ignore_ascii_case("identity")) {
        return Err(AcError::NotAnyConnect("게이트웨이가 압축을 쓰려 합니다(지원하지 않습니다)".into()));
    }
    Ok(tc)
}

/// `IpNet`으로.
pub fn nets(v: &[Ipv4Net]) -> Vec<IpNet> {
    v.iter().map(|n| IpNet::V4(*n)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::parse_head;

    fn resp(head: &str) -> Response {
        parse_head(format!("HTTP/1.1 200 OK\r\n{head}\r\n").as_bytes()).unwrap().unwrap().0
    }

    #[test]
    fn frames_round_trip_and_split_anywhere() {
        let f = encode(DATA, &[1, 2, 3]);
        assert_eq!(f, vec![b'S', b'T', b'F', 1, 0, 3, DATA, 0, 1, 2, 3]);
        let mut stream = f.clone();
        stream.extend(encode(DPD_REQUEST, &[]));
        stream.extend(encode(KEEPALIVE, &[]));
        // 한 바이트씩 넣어도 같은 프레임이 나온다.
        let mut d = Decoder::default();
        let mut got = vec![];
        for b in &stream {
            d.push(&[*b]);
            while let Some(fr) = d.next_frame().unwrap() {
                got.push(fr);
            }
        }
        assert_eq!(got, vec![(DATA, vec![1, 2, 3]), (DPD_REQUEST, vec![]), (KEEPALIVE, vec![])]);
        let big = vec![7u8; 65_535];
        let mut d = Decoder::default();
        d.push(&encode(DATA, &big));
        assert_eq!(d.next_frame().unwrap().unwrap().1.len(), 65_535);
        let mut d = Decoder::default();
        d.push(b"HTTP/1.1 404");
        assert!(d.next_frame().is_err(), "프레임이 아닌 것은 오류");
        let mut d = Decoder::default();
        d.push(b"ST");
        assert_eq!(d.next_frame().unwrap(), None);
        d.push(b"X");
        assert!(d.next_frame().is_err());
    }

    #[test]
    fn tunnel_headers() {
        let r = resp(
            "X-CSTP-Address: 10.20.0.248\r\nX-CSTP-Netmask: 255.255.255.0\r\nX-CSTP-DNS: 10.20.0.53\r\nX-CSTP-DNS: not-an-address\r\n\
             X-CSTP-Split-Include: 10.20.1.0/255.255.255.0\r\nX-CSTP-Split-Include: 192.0.2.77/32\r\nX-CSTP-Split-Include: junk\r\n\
             X-CSTP-Split-Exclude: 10.20.1.128/255.255.255.128\r\nX-CSTP-Split-DNS: Corp.Example.\r\nX-CSTP-Split-DNS: lab.example,corp.example\r\n\
             X-CSTP-Default-Domain: corp.example office.example\r\nX-CSTP-MTU: 1300\r\nX-CSTP-DPD: 90\r\nX-CSTP-Keepalive: 20\r\n\
             X-CSTP-Address-IP6: fd00::5/64\r\nX-DTLS-Session-ID: ab\r\nX-DTLS-Port: 443\r\n",
        );
        let tc = parse_tunnel_config(&r).unwrap();
        assert_eq!(tc.address, Ipv4Addr::new(10, 20, 0, 248));
        assert_eq!(tc.netmask_bits, 24);
        assert_eq!(tc.dns, vec![Ipv4Addr::new(10, 20, 0, 53)]);
        assert_eq!(tc.include, vec!["10.20.1.0/24".parse().unwrap(), "192.0.2.77/32".parse().unwrap()]);
        assert_eq!(tc.exclude, vec!["10.20.1.128/25".parse::<Ipv4Net>().unwrap()]);
        assert_eq!(tc.split_dns, vec!["corp.example", "lab.example"]);
        assert_eq!(tc.default_domains, vec!["corp.example", "office.example"]);
        assert_eq!((tc.mtu, tc.dpd, tc.keepalive), (Some(1300), Some(Duration::from_secs(90)), Some(Duration::from_secs(20))));
        assert_eq!(tc.ignored.len(), 4, "{:?}", tc.ignored);
        assert!(tc.ignored.iter().any(|x| x == "DTLS"));
        assert!(!tc.tunnel_all_dns);
    }

    #[test]
    fn bad_or_missing_values() {
        let tc = parse_tunnel_config(&resp("X-CSTP-Address: 10.0.0.5\r\nX-CSTP-MTU: 5\r\nX-CSTP-DPD: 0\r\nX-CSTP-Netmask: 255.0.255.0\r\nX-CSTP-Tunnel-All-DNS: true\r\n")).unwrap();
        assert_eq!((tc.mtu, tc.dpd, tc.netmask_bits), (None, None, 32));
        assert!(tc.include.is_empty() && tc.tunnel_all_dns);
        for bad in ["", "X-CSTP-Address: fd00::1\r\n", "X-CSTP-Address: x\r\n", "X-CSTP-Address: 0.0.0.0\r\n", "X-CSTP-Address: 127.0.0.1\r\n"] {
            assert!(parse_tunnel_config(&resp(bad)).is_err(), "{bad}");
        }
        assert!(parse_tunnel_config(&resp("X-CSTP-Address: 10.0.0.5\r\nX-CSTP-Content-Encoding: deflate\r\n")).is_err());
        assert_eq!(split_prefix("10.1.2.3/255.255.0.0/extra"), Some("10.1.0.0/16".parse().unwrap()));
        assert_eq!(split_prefix("10.1.2.3/33"), None);
        assert_eq!(split_prefix("10.1.2.3"), None);
        assert_eq!(mask_bits(Ipv4Addr::new(255, 255, 255, 255)), Some(32));
        assert_eq!(mask_bits(Ipv4Addr::new(0, 0, 0, 0)), Some(0));
        assert_eq!(mask_bits(Ipv4Addr::new(255, 0, 255, 0)), None);
        for bad in ["", ".", "a..b", "-a.b", "a b", "a/b", &"x".repeat(64)] {
            assert_eq!(clean_domain(bad), None, "{bad}");
        }
    }
}
