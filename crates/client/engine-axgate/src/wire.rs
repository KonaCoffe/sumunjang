//! Dcube 터널의 바이트 형식: 20바이트 헤더, 메시지 종류, 이더넷 프레임, ARP, IPv4 도우미.
//!
//! 근거는 공식 클라이언트 정적 분석(터널 프로토콜 부분)이다. **모두 정적 분석이고 실제 서버와 주고받은 적은 없다.**
//! 특히 아래는 미검증이다.
//! - 스트림에서 프레임 경계를 정하는 방법: 데이터(type 4)는 헤더의 크기 필드만큼 본문이 붙고, 그 밖의 메시지는 헤더만이라고 본다.
//! - 등록 외 메시지의 h2/h3/h4/h5: 등록과 같이 h2(가상 MAC 뒤 4바이트), h3(`convertKey`), h4/h5(0)을 채운다.
//! - 이더넷 FCS: 문서는 "CRC32를 비트 순서를 뒤집어 붙임"이라고만 한다. 표준 이더넷 FCS(반사 CRC32, 작은 끝)로 붙인다.

use crate::crypto::{evp_decrypt, evp_encrypt, TunnelCipher};
use std::io;
use std::net::Ipv4Addr;
use tokio::io::{AsyncRead, AsyncReadExt};

pub const HEADER_LEN: usize = 20;

/// 메시지 종류(헤더 0번 바이트의 상위 4비트).
pub const T_ENROLL: u8 = 0;
pub const T_LEAVE: u8 = 1;
pub const T_HEARTBEAT: u8 = 2;
pub const T_DATA: u8 = 4;
pub const T_PRECONNECT: u8 = 8;

/// 등록 subtype: 일반(버전 4), TLS 터널, 터널 버전 5.
pub const SUB_ENROLL_V4: u8 = 1;
pub const SUB_ENROLL_TLS: u8 = 3;
pub const SUB_ENROLL_V5: u8 = 5;
pub const SUB_LEAVE: u8 = 0;
pub const SUB_HEARTBEAT: u8 = 2;
pub const SUB_DATA: u8 = 8;
pub const SUB_PRECONNECT: u8 = 2;

/// 데이터 헤더의 크기 = IP 패킷 길이 + 18(이더넷 머리 14 + FCS 4).
pub const ETH_OVERHEAD: usize = 18;
/// 본문 최대 크기(헤더의 16비트 크기 필드).
pub const MAX_BODY: usize = u16::MAX as usize;

pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const BROADCAST: [u8; 6] = [0xff; 6];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Header {
    pub ty: u8,
    pub sub: u8,
    /// `tunnelMode + (icvlen << 3)`. GCM/CCM을 쓰지 않으면 0.
    pub mode: u8,
    /// 본문 크기(빅엔디언). 버전 5 등록에서는 난수 2바이트.
    pub size: u16,
    pub h2: [u8; 4],
    pub h3: [u8; 4],
    pub h45: [u8; 8],
}

impl Header {
    pub fn new(ty: u8, sub: u8, h2: [u8; 4], h3: u32) -> Header {
        Header { ty, sub, h2, h3: h3.to_be_bytes(), ..Default::default() }
    }

    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut b = [0u8; HEADER_LEN];
        b[0] = (self.ty << 4) | (self.sub & 0x0f);
        b[1] = self.mode;
        b[2..4].copy_from_slice(&self.size.to_be_bytes());
        b[4..8].copy_from_slice(&self.h2);
        b[8..12].copy_from_slice(&self.h3);
        b[12..20].copy_from_slice(&self.h45);
        b
    }

    pub fn decode(b: &[u8; HEADER_LEN]) -> Header {
        Header {
            ty: b[0] >> 4,
            sub: b[0] & 0x0f,
            mode: b[1],
            size: u16::from_be_bytes([b[2], b[3]]),
            h2: [b[4], b[5], b[6], b[7]],
            h3: [b[8], b[9], b[10], b[11]],
            h45: b[12..20].try_into().expect("8바이트"),
        }
    }

    /// 헤더 뒤에 붙는 본문 길이(**미검증**: 데이터만 본문이 있다고 본다).
    pub fn body_len(&self) -> usize {
        if self.ty == T_DATA {
            self.size as usize
        } else {
            0
        }
    }
}

/// 헤더·본문 보호. TLS 터널이면 둘 다 평문(`None`), 아니면 encryption·transport 두 겹(**미검증**).
#[derive(Clone, Default)]
pub struct Codec {
    pub layers: Option<(TunnelCipher, TunnelCipher)>,
}

impl Codec {
    pub fn plain() -> Codec {
        Codec { layers: None }
    }

    pub fn ciphered(encryption: TunnelCipher, transport: TunnelCipher) -> Codec {
        Codec { layers: Some((encryption, transport)) }
    }

    /// 헤더 4..20(16바이트)을 encryption으로 한 번, transport로 한 번.
    pub fn seal_header(&self, h: &mut [u8; HEADER_LEN]) {
        if let Some((e, t)) = &self.layers {
            evp_encrypt(e, &mut h[4..]);
            evp_encrypt(t, &mut h[4..]);
        }
    }

    pub fn open_header(&self, h: &mut [u8; HEADER_LEN]) {
        if let Some((e, t)) = &self.layers {
            evp_decrypt(t, &mut h[4..]);
            evp_decrypt(e, &mut h[4..]);
        }
    }

    /// 본문은 transport 암호로 "Evp" 변환.
    pub fn seal_body(&self, b: &mut [u8]) {
        if let Some((_, t)) = &self.layers {
            evp_encrypt(t, b);
        }
    }

    pub fn open_body(&self, b: &mut [u8]) {
        if let Some((_, t)) = &self.layers {
            evp_decrypt(t, b);
        }
    }

    /// 보낼 바이트(헤더 + 본문).
    pub fn encode(&self, h: &Header, body: &[u8]) -> Vec<u8> {
        let mut hb = h.encode();
        self.seal_header(&mut hb);
        let mut out = Vec::with_capacity(HEADER_LEN + body.len());
        out.extend_from_slice(&hb);
        let start = out.len();
        out.extend_from_slice(body);
        self.seal_body(&mut out[start..]);
        out
    }

    /// 스트림에서 프레임 하나를 읽는다.
    pub async fn read_frame<R: AsyncRead + Unpin>(&self, r: &mut R) -> io::Result<(Header, Vec<u8>)> {
        let mut hb = [0u8; HEADER_LEN];
        r.read_exact(&mut hb).await?;
        self.open_header(&mut hb);
        let h = Header::decode(&hb);
        let n = h.body_len();
        let mut body = vec![0u8; n];
        r.read_exact(&mut body).await?;
        self.open_body(&mut body);
        Ok((h, body))
    }
}

/// 이더넷 FCS(반사 CRC32, 작은 끝). **미검증**: 공식 클라이언트의 정확한 바이트 순서.
pub fn fcs(frame: &[u8]) -> [u8; 4] {
    crc32fast::hash(frame).to_le_bytes()
}

/// 이더넷 프레임(FCS 포함).
pub fn eth_frame(dst: [u8; 6], src: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(14 + payload.len() + 4);
    f.extend_from_slice(&dst);
    f.extend_from_slice(&src);
    f.extend_from_slice(&ethertype.to_be_bytes());
    f.extend_from_slice(payload);
    let c = fcs(&f);
    f.extend_from_slice(&c);
    f
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Eth<'a> {
    pub dst: [u8; 6],
    pub src: [u8; 6],
    pub ethertype: u16,
    /// 머리 14바이트 뒤 전부(FCS가 붙어 있을 수 있다. IP는 전체 길이로 자른다).
    pub payload: &'a [u8],
}

pub fn parse_eth(f: &[u8]) -> Option<Eth<'_>> {
    if f.len() < 14 {
        return None;
    }
    Some(Eth {
        dst: f[0..6].try_into().ok()?,
        src: f[6..12].try_into().ok()?,
        ethertype: u16::from_be_bytes([f[12], f[13]]),
        payload: &f[14..],
    })
}

/// 이더넷 본문에서 IPv4 패킷만 잘라 낸다(전체 길이 필드로. 뒤의 FCS·채움 바이트는 버린다).
pub fn ipv4_packet(payload: &[u8]) -> Option<&[u8]> {
    if payload.len() < 20 || payload[0] >> 4 != 4 {
        return None;
    }
    let total = u16::from_be_bytes([payload[2], payload[3]]) as usize;
    if total < 20 || total > payload.len() {
        return None;
    }
    Some(&payload[..total])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Arp {
    pub op: u16,
    pub sha: [u8; 6],
    pub spa: Ipv4Addr,
    pub tha: [u8; 6],
    pub tpa: Ipv4Addr,
}

pub const ARP_REQUEST: u16 = 1;
pub const ARP_REPLY: u16 = 2;

pub fn parse_arp(p: &[u8]) -> Option<Arp> {
    if p.len() < 28 || p[0..2] != [0, 1] || p[2..4] != [8, 0] || p[4] != 6 || p[5] != 4 {
        return None;
    }
    Some(Arp {
        op: u16::from_be_bytes([p[6], p[7]]),
        sha: p[8..14].try_into().ok()?,
        spa: Ipv4Addr::new(p[14], p[15], p[16], p[17]),
        tha: p[18..24].try_into().ok()?,
        tpa: Ipv4Addr::new(p[24], p[25], p[26], p[27]),
    })
}

pub fn encode_arp(a: &Arp) -> Vec<u8> {
    let mut p = vec![0, 1, 8, 0, 6, 4];
    p.extend_from_slice(&a.op.to_be_bytes());
    p.extend_from_slice(&a.sha);
    p.extend_from_slice(&a.spa.octets());
    p.extend_from_slice(&a.tha);
    p.extend_from_slice(&a.tpa.octets());
    p
}

/// 1의 보수 합(인터넷 체크섬).
pub fn checksum(chunks: &[&[u8]]) -> u16 {
    let mut sum: u32 = 0;
    for c in chunks {
        let mut it = c.chunks_exact(2);
        for w in &mut it {
            sum += u16::from_be_bytes([w[0], w[1]]) as u32;
        }
        if let [last] = it.remainder() {
            sum += (*last as u32) << 8;
        }
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// IPv4 + UDP 패킷(체크섬 둘 다 맞춘다).
pub fn udp4(src: Ipv4Addr, sport: u16, dst: Ipv4Addr, dport: u16, payload: &[u8]) -> Vec<u8> {
    let ulen = 8 + payload.len();
    let total = 20 + ulen;
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    let c = checksum(&[&p[..20]]);
    p[10..12].copy_from_slice(&c.to_be_bytes());
    p[20..22].copy_from_slice(&sport.to_be_bytes());
    p[22..24].copy_from_slice(&dport.to_be_bytes());
    p[24..26].copy_from_slice(&(ulen as u16).to_be_bytes());
    p[28..].copy_from_slice(payload);
    let mut pseudo = Vec::with_capacity(12);
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.extend_from_slice(&[0, 17]);
    pseudo.extend_from_slice(&(ulen as u16).to_be_bytes());
    let mut uc = checksum(&[&pseudo, &p[20..]]);
    if uc == 0 {
        uc = 0xffff;
    }
    p[26..28].copy_from_slice(&uc.to_be_bytes());
    p
}

/// IPv4 UDP 패킷의 (출발 포트, 도착 포트, 본문).
pub fn udp4_parts(ip: &[u8]) -> Option<(u16, u16, &[u8])> {
    if ip.len() < 20 || ip[9] != 17 {
        return None;
    }
    let ihl = ((ip[0] & 0x0f) as usize) * 4;
    let frag = u16::from_be_bytes([ip[6], ip[7]]) & 0x1fff;
    if frag != 0 || ip.len() < ihl + 8 {
        return None;
    }
    let u = &ip[ihl..];
    let ulen = (u16::from_be_bytes([u[4], u[5]]) as usize).clamp(8, u.len());
    Some((u16::from_be_bytes([u[0], u[1]]), u16::from_be_bytes([u[2], u[3]]), &u[8..ulen]))
}

pub fn ipv4_src(ip: &[u8]) -> Option<Ipv4Addr> {
    (ip.len() >= 20).then(|| Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]))
}

pub fn ipv4_dst(ip: &[u8]) -> Option<Ipv4Addr> {
    (ip.len() >= 20).then(|| Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]))
}

/// `CA:FE:00:00:00:01` 꼴을 읽는다.
pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.split([':', '-']).collect();
    if parts.len() != 6 {
        return None;
    }
    let mut m = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        if p.len() != 2 {
            return None;
        }
        m[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(m)
}

pub fn format_mac(m: &[u8; 6]) -> String {
    m.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

/// 등록 응답의 앞 4바이트로 만든 서버 MAC(`CA:FE` + 4바이트).
pub fn server_mac(h2: [u8; 4]) -> [u8; 6] {
    [0xca, 0xfe, h2[0], h2[1], h2[2], h2[3]]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_layout() {
        let mut h = Header::new(T_DATA, SUB_DATA, [1, 2, 3, 4], 0xdead_beef);
        h.size = 0x0102;
        let b = h.encode();
        assert_eq!(b[0], 0x48, "type 4, subtype 8");
        assert_eq!(b[1], 0);
        assert_eq!(&b[2..4], &[1, 2]);
        assert_eq!(&b[4..8], &[1, 2, 3, 4]);
        assert_eq!(&b[8..12], &[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(&b[12..], &[0; 8]);
        assert_eq!(Header::decode(&b), h);
        assert_eq!(h.body_len(), 0x0102);
        assert_eq!(Header::new(T_HEARTBEAT, SUB_HEARTBEAT, [0; 4], 0).encode()[0], 0x22);
        assert_eq!(Header::new(T_ENROLL, SUB_ENROLL_TLS, [0; 4], 0).encode()[0], 0x03);
        assert_eq!(Header::new(T_LEAVE, SUB_LEAVE, [0; 4], 0).encode()[0], 0x10);
        assert_eq!(Header::new(T_PRECONNECT, SUB_PRECONNECT, [0; 4], 0).encode()[0], 0x82);
        let mut e = Header::new(T_ENROLL, SUB_ENROLL_V5, [0; 4], 0);
        e.size = 0xffff;
        assert_eq!(e.body_len(), 0, "데이터가 아니면 크기 필드와 상관없이 본문이 없다");
    }

    #[tokio::test]
    async fn codec_roundtrip_plain_and_ciphered() {
        let e = TunnelCipher::aes(256, &[1u8; 32]).unwrap();
        let t = TunnelCipher::aes(128, &[2u8; 16]).unwrap();
        for codec in [Codec::plain(), Codec::ciphered(e, t)] {
            let body: Vec<u8> = (0..60u8).collect();
            let mut h = Header::new(T_DATA, SUB_DATA, [9, 9, 9, 9], 77);
            h.size = body.len() as u16;
            let mut stream = codec.encode(&h, &body);
            stream.extend(codec.encode(&Header::new(T_HEARTBEAT, SUB_HEARTBEAT, [9; 4], 77), &[]));
            if codec.layers.is_some() {
                assert_ne!(&stream[4..20], &h.encode()[4..20], "헤더 4..20은 암호화된다");
                assert_eq!(&stream[..4], &h.encode()[..4], "헤더 앞 4바이트는 평문");
                assert_ne!(&stream[20..80], &body[..]);
            } else {
                assert_eq!(&stream[20..80], &body[..]);
            }
            let mut r = &stream[..];
            let (h1, b1) = codec.read_frame(&mut r).await.unwrap();
            assert_eq!((h1, b1), (h, body));
            let (h2, b2) = codec.read_frame(&mut r).await.unwrap();
            assert_eq!(h2.ty, T_HEARTBEAT);
            assert!(b2.is_empty());
            assert!(codec.read_frame(&mut r).await.is_err());
        }
    }

    #[test]
    fn ethernet_arp_udp() {
        let ip = udp4(Ipv4Addr::new(10, 0, 0, 2), 1000, Ipv4Addr::new(10, 0, 0, 1), 53, b"hi");
        assert_eq!(checksum(&[&ip[..20]]), 0, "IP 체크섬이 맞다");
        assert_eq!(udp4_parts(&ip), Some((1000, 53, &b"hi"[..])));
        let f = eth_frame([1; 6], [2; 6], ETHERTYPE_IPV4, &ip);
        assert_eq!(f.len(), ip.len() + ETH_OVERHEAD);
        assert_eq!(&f[f.len() - 4..], &crc32fast::hash(&f[..f.len() - 4]).to_le_bytes());
        let e = parse_eth(&f).unwrap();
        assert_eq!((e.dst, e.src, e.ethertype), ([1; 6], [2; 6], ETHERTYPE_IPV4));
        assert_eq!(ipv4_packet(e.payload).unwrap(), &ip[..], "FCS를 떼고 IP만");
        assert!(ipv4_packet(&ip[..10]).is_none());

        let a = Arp { op: ARP_REQUEST, sha: [3; 6], spa: Ipv4Addr::new(10, 0, 0, 1), tha: [0; 6], tpa: Ipv4Addr::new(10, 0, 0, 2) };
        assert_eq!(parse_arp(&encode_arp(&a)), Some(a));
        assert!(parse_arp(&[0; 10]).is_none());
    }

    #[test]
    fn mac_text() {
        assert_eq!(parse_mac("CA:FE:00:00:00:01"), Some([0xca, 0xfe, 0, 0, 0, 1]));
        assert_eq!(parse_mac("ca-fe-00-00-00-0a"), Some([0xca, 0xfe, 0, 0, 0, 0x0a]));
        assert!(parse_mac("CAFE").is_none());
        assert!(parse_mac("CA:FE:00:00:00:0G").is_none());
        assert_eq!(format_mac(&[0xca, 0xfe, 0, 0, 0, 1]), "CA:FE:00:00:00:01");
        assert_eq!(server_mac([1, 2, 3, 4]), [0xca, 0xfe, 1, 2, 3, 4]);
    }
}
