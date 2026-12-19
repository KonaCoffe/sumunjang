//! TLS 터널 위의 PPP: 프레임 머리, HDLC 주소·제어 필드, LCP·IPCP 협상. 입출력을 하지 않는 순수 코드다.
//!
//! 터널의 프레임 하나 = 6바이트 머리(전체 길이 u16, `0x50 0x50`, PPP 길이 u16) + PPP 프레임.
//! 보내는 PPP 프레임은 HDLC 주소·제어 필드 `ff 03`으로 시작한다(실제 게이트웨이가 받아들인 형식).
//! 게이트웨이 프레임은 `ff 03` 없이 프로토콜부터 오기도 하므로 둘 다 받는다(RFC 1662 ACFC). 프로토콜 필드는
//! 1바이트로 줄어든 것(RFC 1661 PFC, 첫 바이트의 최하위 비트가 1)도 읽는다.
//! TLS가 경계를 지켜 주므로 RFC 1662의 바이트 채우기(0x7e/0x7d)와 FCS는 쓰지 않는다(pppd 같은 직렬 회선용이다).
//!
//! 근거: RFC 1661(PPP·LCP), RFC 1332(IPCP), RFC 1662(HDLC 틀).

use rand::RngCore;
use std::net::Ipv4Addr;

pub const PROTO_LCP: u16 = 0xc021;
pub const PROTO_IPCP: u16 = 0x8021;
pub const PROTO_IPV4: u16 = 0x0021;
pub const PROTO_IPV6: u16 = 0x0057;

pub const CONF_REQ: u8 = 1;
pub const CONF_ACK: u8 = 2;
pub const CONF_NAK: u8 = 3;
pub const CONF_REJ: u8 = 4;
pub const TERM_REQ: u8 = 5;
pub const TERM_ACK: u8 = 6;
pub const CODE_REJ: u8 = 7;
pub const PROTO_REJ: u8 = 8;
pub const ECHO_REQ: u8 = 9;
pub const ECHO_REP: u8 = 10;

pub const LCP_MRU: u8 = 1;
pub const LCP_MAGIC: u8 = 5;
pub const IPCP_ADDRESS: u8 = 3;

/// 알리는 MRU. 어댑터 MTU(기본 1280)보다 넉넉하다.
pub const DEFAULT_MRU: u16 = 1500;
/// 터널 머리의 마법 바이트.
pub const MAGIC: [u8; 2] = [0x50, 0x50];
pub const HEADER_LEN: usize = 6;
/// PPP 프레임 하나의 최대 길이(머리의 u16에 들어가야 한다).
pub const MAX_PPP: usize = u16::MAX as usize - HEADER_LEN;

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum FrameError {
    #[error("터널 프레임 마법 바이트가 틀립니다: {0:02x?}")]
    BadMagic([u8; 2]),
    #[error("터널 프레임 길이가 맞지 않습니다(전체 {total}, PPP {ppp})")]
    BadLength { total: usize, ppp: usize },
}

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum PppError {
    #[error("게이트웨이가 PPP 세션을 끝냈습니다")]
    Terminated,
    #[error("게이트웨이가 LCP 매직 번호를 거절했습니다")]
    MagicRejected,
    #[error("게이트웨이가 IP 주소 요청을 거절했습니다")]
    AddressRejected,
    #[error("게이트웨이가 줄 주소를 계속 바꿉니다")]
    AddressLoop,
}

/// PPP 프레임(프로토콜 + 내용)을 터널 프레임 하나로 싼다. 내용이 너무 크면 `None`.
pub fn encode_frame(proto: u16, payload: &[u8]) -> Option<Vec<u8>> {
    let ppp_len = 4 + payload.len();
    if ppp_len > MAX_PPP {
        return None;
    }
    let mut out = Vec::with_capacity(HEADER_LEN + ppp_len);
    out.extend_from_slice(&((ppp_len + HEADER_LEN) as u16).to_be_bytes());
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&(ppp_len as u16).to_be_bytes());
    out.extend_from_slice(&[0xff, 0x03]);
    out.extend_from_slice(&proto.to_be_bytes());
    out.extend_from_slice(payload);
    Some(out)
}

/// 바이트 흐름을 터널 프레임으로 자른다. 덜 온 프레임은 다음 [`FrameDecoder::push`]까지 들고 있는다.
#[derive(Debug, Default)]
pub struct FrameDecoder {
    buf: Vec<u8>,
}

impl FrameDecoder {
    /// 받은 바이트를 더하고 다 온 프레임들(머리를 뗀 PPP 바이트)을 돌려준다. 오류면 흐름을 더 믿을 수 없다.
    pub fn push(&mut self, data: &[u8]) -> Result<Vec<Vec<u8>>, FrameError> {
        self.buf.extend_from_slice(data);
        let mut out = vec![];
        let mut at = 0;
        while self.buf.len() - at >= HEADER_LEN {
            let h = &self.buf[at..at + HEADER_LEN];
            if h[2..4] != MAGIC {
                return Err(FrameError::BadMagic([h[2], h[3]]));
            }
            let total = u16::from_be_bytes([h[0], h[1]]) as usize;
            let ppp = u16::from_be_bytes([h[4], h[5]]) as usize;
            if total != ppp + HEADER_LEN {
                return Err(FrameError::BadLength { total, ppp });
            }
            if self.buf.len() - at < total {
                break;
            }
            out.push(self.buf[at + HEADER_LEN..at + total].to_vec());
            at += total;
        }
        self.buf.drain(..at);
        Ok(out)
    }

    /// 아직 프레임이 되지 못한 바이트 수.
    pub fn pending(&self) -> usize {
        self.buf.len()
    }
}

/// PPP 프레임에서 프로토콜과 내용을 꺼낸다. `ff 03`은 있어도 없어도 되고, 프로토콜은 1바이트(PFC)일 수 있다.
pub fn parse_ppp(f: &[u8]) -> Option<(u16, &[u8])> {
    let f = f.strip_prefix(&[0xff, 0x03]).unwrap_or(f);
    let first = *f.first()?;
    if first & 1 == 1 {
        // PFC: 상위 바이트 0이 빠진 1바이트 프로토콜.
        return Some((first as u16, &f[1..]));
    }
    if f.len() < 2 {
        return None;
    }
    Some((u16::from_be_bytes([f[0], f[1]]), &f[2..]))
}

/// LCP·IPCP 패킷(코드, 번호, 길이, 데이터).
pub fn ctrl_packet(code: u8, id: u8, data: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(4 + data.len());
    p.push(code);
    p.push(id);
    p.extend_from_slice(&((4 + data.len()) as u16).to_be_bytes());
    p.extend_from_slice(data);
    p
}

/// 제어 패킷을 읽는다. 길이 필드 뒤의 덧붙은 바이트는 버린다(RFC 1661 5장).
pub fn parse_ctrl(body: &[u8]) -> Option<(u8, u8, &[u8])> {
    if body.len() < 4 {
        return None;
    }
    let len = u16::from_be_bytes([body[2], body[3]]) as usize;
    if len < 4 || len > body.len() {
        return None;
    }
    Some((body[0], body[1], &body[4..len]))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opt {
    pub typ: u8,
    pub data: Vec<u8>,
}

/// 설정 선택지 목록. 망가진 꼬리는 버린다.
pub fn parse_options(mut b: &[u8]) -> Vec<Opt> {
    let mut out = vec![];
    while b.len() >= 2 {
        let l = b[1] as usize;
        if l < 2 || l > b.len() {
            break;
        }
        out.push(Opt { typ: b[0], data: b[2..l].to_vec() });
        b = &b[l..];
    }
    out
}

pub fn encode_options(opts: &[Opt]) -> Vec<u8> {
    let mut b = vec![];
    for o in opts {
        b.push(o.typ);
        b.push((2 + o.data.len()) as u8);
        b.extend_from_slice(&o.data);
    }
    b
}

/// 보낼 제어 패킷 하나(프로토콜, 패킷).
pub type Out = (u16, Vec<u8>);

/// LCP 다음 IPCP를 맺는다. 입출력은 하지 않는다: 받은 패킷은 [`Negotiator::handle`]로 넣고, 보낼 것은 돌려받는다.
#[derive(Debug)]
pub struct Negotiator {
    magic: [u8; 4],
    mru: u16,
    want_ip: Ipv4Addr,

    lcp_id: u8,
    lcp_sent: bool,
    lcp_acked: bool,
    lcp_peer_ok: bool,
    ipcp_id: u8,
    ipcp_sent: bool,
    ipcp_acked: bool,
    ipcp_peer_ok: bool,
    ipcp_naks: u32,
    lcp_naks: u32,
    ip: Option<Ipv4Addr>,
    peer_ip: Option<Ipv4Addr>,
    proto_rej_id: u8,
}

impl Negotiator {
    /// `want`은 게이트웨이가 설정 XML로 알려 준 주소. 없으면 0.0.0.0으로 게이트웨이가 고르게 한다.
    pub fn new(want: Option<Ipv4Addr>) -> Self {
        let mut magic = [0u8; 4];
        while magic == [0; 4] {
            rand::thread_rng().fill_bytes(&mut magic);
        }
        Self::with_magic(want, magic)
    }

    pub fn with_magic(want: Option<Ipv4Addr>, magic: [u8; 4]) -> Self {
        Self {
            magic,
            mru: DEFAULT_MRU,
            want_ip: want.unwrap_or(Ipv4Addr::UNSPECIFIED),
            lcp_id: 0,
            lcp_sent: false,
            lcp_acked: false,
            lcp_peer_ok: false,
            ipcp_id: 0,
            ipcp_sent: false,
            ipcp_acked: false,
            ipcp_peer_ok: false,
            ipcp_naks: 0,
            lcp_naks: 0,
            ip: None,
            peer_ip: None,
            proto_rej_id: 0,
        }
    }

    pub fn magic(&self) -> [u8; 4] {
        self.magic
    }

    fn lcp_request(&self) -> Vec<u8> {
        let mut opts = vec![];
        if self.mru != 0 {
            opts.push(Opt { typ: LCP_MRU, data: self.mru.to_be_bytes().to_vec() });
        }
        opts.push(Opt { typ: LCP_MAGIC, data: self.magic.to_vec() });
        ctrl_packet(CONF_REQ, self.lcp_id, &encode_options(&opts))
    }

    fn ipcp_request(&self) -> Vec<u8> {
        ctrl_packet(CONF_REQ, self.ipcp_id, &encode_options(&[Opt { typ: IPCP_ADDRESS, data: self.want_ip.octets().to_vec() }]))
    }

    /// 첫 LCP 요청.
    pub fn start(&mut self) -> Vec<Out> {
        self.lcp_id = 1;
        self.lcp_sent = true;
        vec![(PROTO_LCP, self.lcp_request())]
    }

    /// 답을 못 받은 요청을 다시 보낸다.
    pub fn retransmit(&self) -> Vec<Out> {
        let mut v = vec![];
        if self.lcp_sent && !self.lcp_acked {
            v.push((PROTO_LCP, self.lcp_request()));
        }
        if self.ipcp_sent && !self.ipcp_acked {
            v.push((PROTO_IPCP, self.ipcp_request()));
        }
        v
    }

    /// LCP와 IPCP 양쪽 방향이 모두 합의됐다.
    pub fn is_open(&self) -> bool {
        self.lcp_acked && self.lcp_peer_ok && self.ipcp_acked && self.ipcp_peer_ok
    }

    /// 게이트웨이가 동의한 이 쪽 주소([`Negotiator::is_open`] 뒤에 유효).
    pub fn ip(&self) -> Option<Ipv4Addr> {
        self.ip
    }

    pub fn peer_ip(&self) -> Option<Ipv4Addr> {
        self.peer_ip
    }

    pub fn mru(&self) -> u16 {
        self.mru
    }

    /// LCP·IPCP 패킷 하나를 처리한다. 다른 프로토콜은 [`Negotiator::protocol_reject`]로 거절한다.
    pub fn handle(&mut self, proto: u16, body: &[u8]) -> Result<Vec<Out>, PppError> {
        let Some((code, id, data)) = parse_ctrl(body) else { return Ok(vec![]) };
        match proto {
            PROTO_LCP => self.handle_lcp(code, id, data),
            PROTO_IPCP => self.handle_ipcp(code, id, data),
            _ => Ok(vec![]),
        }
    }

    /// 모르는 프로토콜(IPv6CP, CCP 등)을 LCP Protocol-Reject로 알린다(RFC 1661 5.7). LCP가 열린 뒤에만 보낸다.
    pub fn protocol_reject(&mut self, proto: u16, frame_body: &[u8]) -> Vec<Out> {
        if !(self.lcp_acked && self.lcp_peer_ok) {
            return vec![];
        }
        self.proto_rej_id = self.proto_rej_id.wrapping_add(1);
        let mut data = proto.to_be_bytes().to_vec();
        // 거절한 패킷을 MRU 안에서 돌려준다.
        let room = (self.mru.max(64) as usize).saturating_sub(8);
        data.extend_from_slice(&frame_body[..frame_body.len().min(room)]);
        vec![(PROTO_LCP, ctrl_packet(PROTO_REJ, self.proto_rej_id, &data))]
    }

    fn handle_lcp(&mut self, code: u8, id: u8, data: &[u8]) -> Result<Vec<Out>, PppError> {
        let mut out = vec![];
        match code {
            CONF_REQ => {
                // MRU와 매직 번호 말고는(압축, 인증, ACCM 등) 하지 않는다.
                let unknown: Vec<Opt> = parse_options(data).into_iter().filter(|o| o.typ != LCP_MRU && o.typ != LCP_MAGIC).collect();
                if !unknown.is_empty() {
                    out.push((PROTO_LCP, ctrl_packet(CONF_REJ, id, &encode_options(&unknown))));
                    return Ok(out);
                }
                out.push((PROTO_LCP, ctrl_packet(CONF_ACK, id, data)));
                self.lcp_peer_ok = true;
                out.extend(self.start_ipcp());
            }
            CONF_ACK if self.lcp_sent && id == self.lcp_id => {
                self.lcp_acked = true;
                out.extend(self.start_ipcp());
            }
            CONF_NAK if self.lcp_sent && id == self.lcp_id => {
                self.lcp_naks += 1;
                if self.lcp_naks > 10 {
                    self.mru = 0;
                }
                for o in parse_options(data) {
                    if o.typ == LCP_MRU && o.data.len() == 2 && self.mru != 0 {
                        self.mru = u16::from_be_bytes([o.data[0], o.data[1]]);
                    }
                }
                self.lcp_id = self.lcp_id.wrapping_add(1);
                out.push((PROTO_LCP, self.lcp_request()));
            }
            CONF_REJ if self.lcp_sent && id == self.lcp_id => {
                for o in parse_options(data) {
                    match o.typ {
                        LCP_MRU => self.mru = 0,
                        LCP_MAGIC => return Err(PppError::MagicRejected),
                        _ => {}
                    }
                }
                self.lcp_id = self.lcp_id.wrapping_add(1);
                out.push((PROTO_LCP, self.lcp_request()));
            }
            ECHO_REQ => out.push((PROTO_LCP, ctrl_packet(ECHO_REP, id, &self.magic))),
            TERM_REQ => {
                out.push((PROTO_LCP, ctrl_packet(TERM_ACK, id, &[])));
                return Err(PppError::Terminated);
            }
            _ => {}
        }
        Ok(out)
    }

    fn start_ipcp(&mut self) -> Vec<Out> {
        if self.ipcp_sent || !self.lcp_acked || !self.lcp_peer_ok {
            return vec![];
        }
        self.ipcp_sent = true;
        self.ipcp_id = 1;
        vec![(PROTO_IPCP, self.ipcp_request())]
    }

    fn handle_ipcp(&mut self, code: u8, id: u8, data: &[u8]) -> Result<Vec<Out>, PppError> {
        let mut out = vec![];
        match code {
            CONF_REQ => {
                let opts = parse_options(data);
                // 게이트웨이 자기 주소 말고는(압축 등) 거절한다.
                let unknown: Vec<Opt> = opts.iter().filter(|o| o.typ != IPCP_ADDRESS).cloned().collect();
                if !unknown.is_empty() {
                    out.push((PROTO_IPCP, ctrl_packet(CONF_REJ, id, &encode_options(&unknown))));
                    return Ok(out);
                }
                for o in opts {
                    if o.typ == IPCP_ADDRESS && o.data.len() == 4 {
                        self.peer_ip = Some(Ipv4Addr::new(o.data[0], o.data[1], o.data[2], o.data[3]));
                    }
                }
                out.push((PROTO_IPCP, ctrl_packet(CONF_ACK, id, data)));
                self.ipcp_peer_ok = true;
            }
            CONF_ACK if self.ipcp_sent && id == self.ipcp_id => {
                if self.want_ip.is_unspecified() {
                    // 0.0.0.0이 받아들여졌다: 게이트웨이가 주소를 주지 않았다.
                    return Err(PppError::AddressRejected);
                }
                self.ipcp_acked = true;
                self.ip = Some(self.want_ip);
            }
            CONF_NAK if self.ipcp_sent && id == self.ipcp_id => {
                for o in parse_options(data) {
                    if o.typ == IPCP_ADDRESS && o.data.len() == 4 {
                        self.ipcp_naks += 1;
                        if self.ipcp_naks > 3 {
                            return Err(PppError::AddressLoop);
                        }
                        self.want_ip = Ipv4Addr::new(o.data[0], o.data[1], o.data[2], o.data[3]);
                    }
                }
                self.ipcp_id = self.ipcp_id.wrapping_add(1);
                out.push((PROTO_IPCP, self.ipcp_request()));
            }
            CONF_REJ if self.ipcp_sent && id == self.ipcp_id => return Err(PppError::AddressRejected),
            TERM_REQ => {
                out.push((PROTO_IPCP, ctrl_packet(TERM_ACK, id, &[])));
                return Err(PppError::Terminated);
            }
            _ => {}
        }
        Ok(out)
    }

    /// 살아 있는지 묻는 LCP Echo-Request.
    pub fn echo_request(&self, id: u8) -> Vec<u8> {
        ctrl_packet(ECHO_REQ, id, &self.magic)
    }

    /// 끊을 때 보내는 LCP Terminate-Request.
    pub fn terminate(&self) -> Vec<u8> {
        ctrl_packet(TERM_REQ, 99, &[])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip_and_split_reads() {
        let f = encode_frame(PROTO_IPV4, &[0x45, 0, 0, 20]).unwrap();
        assert_eq!(f, vec![0, 14, 0x50, 0x50, 0, 8, 0xff, 0x03, 0x00, 0x21, 0x45, 0, 0, 20]);
        let g = encode_frame(PROTO_LCP, &ctrl_packet(ECHO_REQ, 7, &[1, 2, 3, 4])).unwrap();
        let mut stream = f.clone();
        stream.extend_from_slice(&g);
        // 한 바이트씩 넣어도 같은 프레임이 나온다.
        let mut d = FrameDecoder::default();
        let mut got = vec![];
        for b in &stream {
            got.extend(d.push(&[*b]).unwrap());
        }
        assert_eq!(got.len(), 2);
        assert_eq!(parse_ppp(&got[0]), Some((PROTO_IPV4, &[0x45, 0, 0, 20][..])));
        let (p, body) = parse_ppp(&got[1]).unwrap();
        assert_eq!(p, PROTO_LCP);
        assert_eq!(parse_ctrl(body), Some((ECHO_REQ, 7, &[1, 2, 3, 4][..])));
        assert_eq!(d.pending(), 0);
        // 한 번에 다 넣어도 같다. 덜 온 프레임은 남는다.
        let mut d = FrameDecoder::default();
        assert_eq!(d.push(&stream[..stream.len() - 3]).unwrap().len(), 1);
        assert_eq!(d.pending(), g.len() - 3);
        assert_eq!(d.push(&stream[stream.len() - 3..]).unwrap().len(), 1);
    }

    #[test]
    fn frame_errors() {
        let mut d = FrameDecoder::default();
        // 게이트웨이가 터널 대신 HTTP 오류로 답한 경우.
        assert_eq!(d.push(b"HTTP/1.1 403 Forbidden\r\n"), Err(FrameError::BadMagic([b'T', b'P'])));
        let mut d = FrameDecoder::default();
        assert_eq!(d.push(&[0, 10, 0x50, 0x50, 0, 3]), Err(FrameError::BadLength { total: 10, ppp: 3 }));
        assert!(encode_frame(PROTO_IPV4, &vec![0u8; MAX_PPP]).is_none());
        assert!(encode_frame(PROTO_IPV4, &vec![0u8; MAX_PPP - 4]).is_some());
    }

    #[test]
    fn hdlc_address_control_and_pfc() {
        // ff 03 있음 / 없음(ACFC) / 1바이트 프로토콜(PFC)
        assert_eq!(parse_ppp(&[0xff, 0x03, 0xc0, 0x21, 9]), Some((PROTO_LCP, &[9][..])));
        assert_eq!(parse_ppp(&[0xc0, 0x21, 9]), Some((PROTO_LCP, &[9][..])));
        assert_eq!(parse_ppp(&[0x21, 0x45, 0x00]), Some((PROTO_IPV4, &[0x45, 0x00][..])));
        assert_eq!(parse_ppp(&[0xff, 0x03, 0x21, 0x45]), Some((PROTO_IPV4, &[0x45][..])));
        assert_eq!(parse_ppp(&[0xff, 0x03]), None);
        assert_eq!(parse_ppp(&[0x80]), None);
        assert_eq!(parse_ppp(&[]), None);
    }

    #[test]
    fn control_packets_and_options() {
        let opts = vec![Opt { typ: LCP_MRU, data: vec![0x05, 0xdc] }, Opt { typ: LCP_MAGIC, data: vec![1, 2, 3, 4] }];
        let enc = encode_options(&opts);
        assert_eq!(enc, vec![1, 4, 0x05, 0xdc, 5, 6, 1, 2, 3, 4]);
        assert_eq!(parse_options(&enc), opts);
        // 망가진 꼬리(길이 0, 길이 초과)는 버린다.
        assert_eq!(parse_options(&[1, 4, 0, 1, 5, 0]).len(), 1);
        assert_eq!(parse_options(&[1, 9, 0]).len(), 0);
        let p = ctrl_packet(CONF_REQ, 3, &enc);
        assert_eq!(&p[..4], &[1, 3, 0, 14]);
        // 길이 뒤의 덧붙은 바이트는 버린다.
        let mut padded = p.clone();
        padded.extend_from_slice(&[0, 0]);
        assert_eq!(parse_ctrl(&padded), Some((CONF_REQ, 3, &enc[..])));
        assert_eq!(parse_ctrl(&[1, 1, 0, 9]), None);
        assert_eq!(parse_ctrl(&[1, 1, 0]), None);
    }

    /// 게이트웨이 역할: LCP 요청을 보내고, 우리 요청을 받고, IPCP에서 주소를 Nak로 고쳐 준다.
    #[test]
    fn negotiation_lcp_then_ipcp_with_nak() {
        let mut n = Negotiator::with_magic(None, [0xa, 0xb, 0xc, 0xd]);
        let out = n.start();
        assert_eq!(out.len(), 1);
        let (proto, req) = &out[0];
        assert_eq!(*proto, PROTO_LCP);
        let (code, id, data) = parse_ctrl(req).unwrap();
        assert_eq!((code, id), (CONF_REQ, 1));
        assert_eq!(parse_options(data), vec![Opt { typ: LCP_MRU, data: vec![0x05, 0xdc] }, Opt { typ: LCP_MAGIC, data: vec![0xa, 0xb, 0xc, 0xd] }]);

        // 게이트웨이의 LCP 요청: MRU + 매직 → Ack. 우리 요청은 아직 답이 없으므로 IPCP는 아직.
        let gw_req = ctrl_packet(CONF_REQ, 42, &encode_options(&[Opt { typ: LCP_MRU, data: vec![0x05, 0x78] }, Opt { typ: LCP_MAGIC, data: vec![9, 9, 9, 9] }]));
        let out = n.handle(PROTO_LCP, &gw_req).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(parse_ctrl(&out[0].1).unwrap().0, CONF_ACK);
        assert_eq!(parse_ctrl(&out[0].1).unwrap().1, 42);
        // 번호가 다른 Ack는 무시한다.
        assert!(n.handle(PROTO_LCP, &ctrl_packet(CONF_ACK, 7, data)).unwrap().is_empty());
        // 우리 요청이 Ack되면 IPCP 요청(0.0.0.0)이 나간다.
        let out = n.handle(PROTO_LCP, &ctrl_packet(CONF_ACK, 1, data)).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, PROTO_IPCP);
        let (code, id, d) = parse_ctrl(&out[0].1).unwrap();
        assert_eq!((code, id), (CONF_REQ, 1));
        assert_eq!(parse_options(d), vec![Opt { typ: IPCP_ADDRESS, data: vec![0, 0, 0, 0] }]);
        assert!(!n.is_open());

        // 게이트웨이 IPCP 요청(자기 주소) → Ack.
        let out = n.handle(PROTO_IPCP, &ctrl_packet(CONF_REQ, 5, &encode_options(&[Opt { typ: IPCP_ADDRESS, data: vec![10, 0, 0, 1] }]))).unwrap();
        assert_eq!(parse_ctrl(&out[0].1).unwrap().0, CONF_ACK);
        assert_eq!(n.peer_ip(), Some(Ipv4Addr::new(10, 0, 0, 1)));
        // Nak로 주소를 받는다 → 그 주소로 다시 요청.
        let out = n.handle(PROTO_IPCP, &ctrl_packet(CONF_NAK, 1, &encode_options(&[Opt { typ: IPCP_ADDRESS, data: vec![10, 212, 134, 7] }]))).unwrap();
        let (code, id, d) = parse_ctrl(&out[0].1).unwrap();
        assert_eq!((code, id), (CONF_REQ, 2));
        assert_eq!(parse_options(d)[0].data, vec![10, 212, 134, 7]);
        // 다시 보내기는 IPCP만(LCP는 Ack됨).
        assert_eq!(n.retransmit().iter().map(|o| o.0).collect::<Vec<_>>(), vec![PROTO_IPCP]);
        let out = n.handle(PROTO_IPCP, &ctrl_packet(CONF_ACK, 2, d)).unwrap();
        assert!(out.is_empty());
        assert!(n.is_open());
        assert_eq!(n.ip(), Some(Ipv4Addr::new(10, 212, 134, 7)));
        assert!(n.retransmit().is_empty());

        // Echo-Request에는 우리 매직으로 답한다.
        let out = n.handle(PROTO_LCP, &ctrl_packet(ECHO_REQ, 3, &[9, 9, 9, 9])).unwrap();
        assert_eq!(parse_ctrl(&out[0].1), Some((ECHO_REP, 3, &[0xa, 0xb, 0xc, 0xd][..])));
        // 모르는 프로토콜(IPv6CP)은 Protocol-Reject.
        let out = n.protocol_reject(0x8057, &[1, 1, 0, 4]);
        let (code, _, d) = parse_ctrl(&out[0].1).unwrap();
        assert_eq!(code, PROTO_REJ);
        assert_eq!(d, &[0x80, 0x57, 1, 1, 0, 4]);
        // Terminate-Request → Ack 후 끝.
        assert_eq!(n.handle(PROTO_LCP, &ctrl_packet(TERM_REQ, 8, &[])), Err(PppError::Terminated));
    }

    #[test]
    fn negotiation_rejects_and_naks() {
        // 게이트웨이가 압축·인증을 요청하면 그 선택지만 Reject.
        let mut n = Negotiator::with_magic(Some(Ipv4Addr::new(192, 168, 150, 3)), [1, 2, 3, 4]);
        n.start();
        let req = ctrl_packet(CONF_REQ, 1, &encode_options(&[Opt { typ: LCP_MAGIC, data: vec![5; 4] }, Opt { typ: 3, data: vec![0xc0, 0x23] }, Opt { typ: 7, data: vec![] }]));
        let out = n.handle(PROTO_LCP, &req).unwrap();
        let (code, id, d) = parse_ctrl(&out[0].1).unwrap();
        assert_eq!((code, id), (CONF_REJ, 1));
        assert_eq!(parse_options(d).iter().map(|o| o.typ).collect::<Vec<_>>(), vec![3, 7]);
        // MRU Nak → 그 값으로, MRU Reject → MRU 없이 다시 요청.
        let out = n.handle(PROTO_LCP, &ctrl_packet(CONF_NAK, 1, &encode_options(&[Opt { typ: LCP_MRU, data: vec![0x05, 0x00] }]))).unwrap();
        assert_eq!(n.mru(), 1280);
        let (_, id, _) = parse_ctrl(&out[0].1).unwrap();
        assert_eq!(id, 2);
        let out = n.handle(PROTO_LCP, &ctrl_packet(CONF_REJ, 2, &encode_options(&[Opt { typ: LCP_MRU, data: vec![0x05, 0x00] }]))).unwrap();
        let (_, id, d) = parse_ctrl(&out[0].1).unwrap();
        assert_eq!(id, 3);
        assert_eq!(parse_options(d).iter().map(|o| o.typ).collect::<Vec<_>>(), vec![LCP_MAGIC]);
        // 매직 번호 Reject는 끝.
        assert_eq!(n.handle(PROTO_LCP, &ctrl_packet(CONF_REJ, 3, &encode_options(&[Opt { typ: LCP_MAGIC, data: vec![1, 2, 3, 4] }]))), Err(PppError::MagicRejected));

        // IPCP: XML이 준 주소를 처음부터 요청한다. 게이트웨이의 압축 요청은 Reject, 주소 Nak가 계속되면 끝.
        let mut n = Negotiator::with_magic(Some(Ipv4Addr::new(192, 168, 150, 3)), [1, 2, 3, 4]);
        let lcp_req = n.start().remove(0).1;
        n.handle(PROTO_LCP, &ctrl_packet(CONF_REQ, 1, &[])).unwrap();
        let out = n.handle(PROTO_LCP, &ctrl_packet(CONF_ACK, 1, parse_ctrl(&lcp_req).unwrap().2)).unwrap();
        assert_eq!(parse_options(parse_ctrl(&out[0].1).unwrap().2)[0].data, vec![192, 168, 150, 3]);
        let out = n.handle(PROTO_IPCP, &ctrl_packet(CONF_REQ, 9, &encode_options(&[Opt { typ: 2, data: vec![0, 0x2d, 15, 1] }]))).unwrap();
        assert_eq!(parse_ctrl(&out[0].1).unwrap().0, CONF_REJ);
        for i in 1..=3u8 {
            n.handle(PROTO_IPCP, &ctrl_packet(CONF_NAK, i, &encode_options(&[Opt { typ: IPCP_ADDRESS, data: vec![10, 0, 0, i] }]))).unwrap();
        }
        assert_eq!(n.handle(PROTO_IPCP, &ctrl_packet(CONF_NAK, 4, &encode_options(&[Opt { typ: IPCP_ADDRESS, data: vec![10, 0, 0, 9] }]))), Err(PppError::AddressLoop));

        // IPCP Reject와 0.0.0.0 Ack는 주소를 못 받은 것이다.
        let mut n = Negotiator::with_magic(None, [1, 2, 3, 4]);
        let lcp_req = n.start().remove(0).1;
        n.handle(PROTO_LCP, &ctrl_packet(CONF_REQ, 1, &[])).unwrap();
        let out = n.handle(PROTO_LCP, &ctrl_packet(CONF_ACK, 1, parse_ctrl(&lcp_req).unwrap().2)).unwrap();
        let ipcp = parse_ctrl(&out[0].1).unwrap().2.to_vec();
        assert_eq!(n.handle(PROTO_IPCP, &ctrl_packet(CONF_ACK, 1, &ipcp)), Err(PppError::AddressRejected));
        assert_eq!(n.handle(PROTO_IPCP, &ctrl_packet(CONF_REJ, 1, &ipcp)), Err(PppError::AddressRejected));
        // LCP가 열리기 전에는 Protocol-Reject를 보내지 않는다.
        assert!(Negotiator::new(None).protocol_reject(0x8057, &[]).is_empty());
    }
}
