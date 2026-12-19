//! 중계 프레임. P2P(UDP 직접 연결)가 안 될 때 WireGuard 패킷을 서버가 대신 전달한다.
//!
//! 전송: TLS 위 WebSocket([`crate::paths::RELAY`]). WebSocket 바이너리 메시지 하나가 프레임 하나다.
//! 형식: 첫 바이트 = 종류, 나머지 = 본문. 중계 서버는 WireGuard 패킷 내용을 보지 않는다(이미 암호화됨).
//!
//! 순서
//! 1. 클라이언트 → [`Frame::ClientHello`](노드 키 + 기기 토큰)
//! 2. 서버 → [`Frame::ServerHello`] 또는 [`Frame::Error`] 후 종료
//! 3. 이후 [`Frame::Send`] / [`Frame::Recv`] / [`Frame::KeepAlive`] / [`Frame::PeerGone`]
//!
//! 서버는 정책상 서로 볼 수 있는 기기끼리만 전달한다(보낼 수 없으면 조용히 버림).

use crate::keys::NodeKey;

/// WireGuard 패킷 최대 크기(여유 포함).
pub const MAX_PACKET: usize = 65_535;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    ClientHello { node_key: NodeKey, device_token: String },
    ServerHello,
    Send { dst: NodeKey, packet: Vec<u8> },
    Recv { src: NodeKey, packet: Vec<u8> },
    KeepAlive,
    /// 상대가 중계에서 끊겼다.
    PeerGone { node_key: NodeKey },
    Error { message: String },
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FrameError {
    #[error("빈 프레임")]
    Empty,
    #[error("알 수 없는 프레임 종류 {0}")]
    UnknownType(u8),
    #[error("프레임 본문 길이가 맞지 않습니다")]
    Length,
    #[error("패킷이 너무 큽니다({0}바이트)")]
    TooLarge(usize),
    #[error("UTF-8이 아닙니다")]
    Utf8,
}

mod kind {
    pub const CLIENT_HELLO: u8 = 1;
    pub const SERVER_HELLO: u8 = 2;
    pub const SEND: u8 = 3;
    pub const RECV: u8 = 4;
    pub const KEEPALIVE: u8 = 5;
    pub const PEER_GONE: u8 = 6;
    pub const ERROR: u8 = 7;
}

impl Frame {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Frame::ClientHello { node_key, device_token } => {
                out.push(kind::CLIENT_HELLO);
                out.extend_from_slice(&node_key.0);
                out.extend_from_slice(device_token.as_bytes());
            }
            Frame::ServerHello => out.push(kind::SERVER_HELLO),
            Frame::Send { dst, packet } => {
                out.push(kind::SEND);
                out.extend_from_slice(&dst.0);
                out.extend_from_slice(packet);
            }
            Frame::Recv { src, packet } => {
                out.push(kind::RECV);
                out.extend_from_slice(&src.0);
                out.extend_from_slice(packet);
            }
            Frame::KeepAlive => out.push(kind::KEEPALIVE),
            Frame::PeerGone { node_key } => {
                out.push(kind::PEER_GONE);
                out.extend_from_slice(&node_key.0);
            }
            Frame::Error { message } => {
                out.push(kind::ERROR);
                out.extend_from_slice(message.as_bytes());
            }
        }
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, FrameError> {
        let (&t, body) = buf.split_first().ok_or(FrameError::Empty)?;
        let key = |b: &[u8]| -> Result<(NodeKey, Vec<u8>), FrameError> {
            if b.len() < 32 {
                return Err(FrameError::Length);
            }
            let (k, rest) = b.split_at(32);
            Ok((NodeKey(k.try_into().unwrap()), rest.to_vec()))
        };
        let text = |b: &[u8]| String::from_utf8(b.to_vec()).map_err(|_| FrameError::Utf8);
        match t {
            kind::CLIENT_HELLO => {
                let (node_key, rest) = key(body)?;
                Ok(Frame::ClientHello { node_key, device_token: text(&rest)? })
            }
            kind::SERVER_HELLO | kind::KEEPALIVE if !body.is_empty() => Err(FrameError::Length),
            kind::SERVER_HELLO => Ok(Frame::ServerHello),
            kind::KEEPALIVE => Ok(Frame::KeepAlive),
            kind::SEND | kind::RECV => {
                let (k, packet) = key(body)?;
                if packet.len() > MAX_PACKET {
                    return Err(FrameError::TooLarge(packet.len()));
                }
                Ok(if t == kind::SEND { Frame::Send { dst: k, packet } } else { Frame::Recv { src: k, packet } })
            }
            kind::PEER_GONE => {
                let (node_key, rest) = key(body)?;
                if !rest.is_empty() {
                    return Err(FrameError::Length);
                }
                Ok(Frame::PeerGone { node_key })
            }
            kind::ERROR => Ok(Frame::Error { message: text(body)? }),
            other => Err(FrameError::UnknownType(other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_all() {
        let k = NodeKey([9; 32]);
        for f in [
            Frame::ClientHello { node_key: k, device_token: "tok".into() },
            Frame::ServerHello,
            Frame::Send { dst: k, packet: vec![1, 2, 3] },
            Frame::Recv { src: k, packet: vec![] },
            Frame::KeepAlive,
            Frame::PeerGone { node_key: k },
            Frame::Error { message: "거부".into() },
        ] {
            assert_eq!(Frame::decode(&f.encode()).unwrap(), f);
        }
    }

    #[test]
    fn rejects_malformed() {
        assert_eq!(Frame::decode(&[]), Err(FrameError::Empty));
        assert_eq!(Frame::decode(&[99]), Err(FrameError::UnknownType(99)));
        assert_eq!(Frame::decode(&[3, 1, 2]), Err(FrameError::Length));
        assert_eq!(Frame::decode(&[2, 0]), Err(FrameError::Length));
        let mut big = vec![3];
        big.extend(vec![0; 32 + MAX_PACKET + 1]);
        assert_eq!(Frame::decode(&big), Err(FrameError::TooLarge(MAX_PACKET + 1)));
    }
}
