//! DERP 호환 중계(`GET /derp`, `Upgrade: DERP`). 공식 Tailscale 클라이언트가 붙는다.
//!
//! WebSocket 중계와 **같은 허브**([`Relay`]의 연결 표)를 쓴다. 그래서 DERP로 붙은 Tailscale 기기와
//! WebSocket으로 붙은 sumunjang 기기가 노드 키로 서로에게 패킷을 보낸다. 전달 허용은 똑같이
//! [`crate::RelayAuth::can_send`](정책상 피어인가)로 판단한다.
//!
//! 프로토콜(Tailscale `derp/derp.go`, BSD-3-Clause, Copyright (c) Tailscale Inc & AUTHORS의 규칙을 다시 씀):
//! - 프레임: `[종류 1][길이 u32 BE][본문]`.
//! - 서버 → `ServerKey`(매직 `DERP🔑` + 서버 공개키), 클라이언트 → `ClientInfo`(노드 공개키 + NaCl box(JSON)),
//!   서버 → `ServerInfo`(NaCl box(JSON)). NaCl box를 열 수 있다는 것이 노드 개인키를 가졌다는 증명이다.
//! - 그 뒤 `SendPacket`(목적지 키 + 패킷) ↔ `RecvPacket`(보낸 키 + 패킷), `KeepAlive`, `Ping`/`Pong`, `PeerGone`.

use crate::server::{Client, Conn};
use crate::Relay;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use crypto_box::aead::{Aead, AeadCore};
use crypto_box::{PublicKey, SalsaBox, SecretKey};
use hyper_util::rt::TokioIo;
use mesh_proto::keys::NodeKey;
use mesh_proto::relay::{Frame, MAX_PACKET};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

pub const MAGIC: &[u8; 8] = b"DERP\xf0\x9f\x94\x91";
pub const PROTOCOL_VERSION: u32 = 2;

pub const FRAME_SERVER_KEY: u8 = 0x01;
pub const FRAME_CLIENT_INFO: u8 = 0x02;
pub const FRAME_SERVER_INFO: u8 = 0x03;
pub const FRAME_SEND_PACKET: u8 = 0x04;
pub const FRAME_RECV_PACKET: u8 = 0x05;
pub const FRAME_KEEP_ALIVE: u8 = 0x06;
pub const FRAME_NOTE_PREFERRED: u8 = 0x07;
pub const FRAME_PEER_GONE: u8 = 0x08;
pub const FRAME_PING: u8 = 0x12;
pub const FRAME_PONG: u8 = 0x13;

/// 받는 프레임 본문 상한: SendPacket(키 32 + 패킷 64KiB).
const MAX_FRAME: usize = 32 + (64 << 10);
/// ClientInfo 상한(Tailscale 서버와 같다).
const MAX_CLIENT_INFO: usize = 256 << 10;

struct DerpState {
    relay: Arc<Relay>,
    secret: SecretKey,
    public: [u8; 32],
}

/// `/derp`(업그레이드)와 `/derp/probe`, `/derp/latency-check`(지연 측정용 200)를 단 Router.
/// `private_key`는 DERP 서버 키(Curve25519)다. 서버를 다시 띄워도 같은 키를 써야 한다.
pub fn derp_router(relay: Arc<Relay>, private_key: [u8; 32]) -> Router {
    let secret = SecretKey::from(private_key);
    let public = *secret.public_key().as_bytes();
    let st = Arc::new(DerpState { relay, secret, public });
    Router::new()
        .route("/derp", get(upgrade))
        .route("/derp/probe", get(probe))
        .route("/derp/latency-check", get(probe))
        .with_state(st)
}

async fn probe() -> Response {
    let mut r = StatusCode::OK.into_response();
    r.headers_mut().insert("access-control-allow-origin", HeaderValue::from_static("*"));
    r
}

async fn upgrade(State(st): State<Arc<DerpState>>, mut req: Request) -> Response {
    let up = req.headers().get(header::UPGRADE).and_then(|v| v.to_str().ok()).unwrap_or("").to_ascii_lowercase();
    if up != "derp" {
        // WebSocket DERP(브라우저용)는 지원하지 않는다.
        return (StatusCode::UPGRADE_REQUIRED, "DERP requires connection upgrade").into_response();
    }
    if req.headers().get("derp-fast-start").is_some_and(|v| v == "1") {
        // fast start는 HTTP 응답을 생략하는 방식이라 이 서버(HTTP 프레임워크 위)에서는 지원할 수 없다.
        // 클라이언트는 TLS 인증서에 DERP 서버 키가 박혀 있을 때만 쓰므로 보통 오지 않는다.
        return (StatusCode::BAD_REQUEST, "fast start not supported").into_response();
    }
    let on = hyper::upgrade::on(&mut req);
    let st2 = st.clone();
    tokio::spawn(async move {
        match on.await {
            Ok(u) => st2.serve(TokioIo::new(u)).await,
            Err(e) => tracing::debug!(error = %e, "DERP 업그레이드 실패"),
        }
    });
    let mut r = Response::new(Body::empty());
    *r.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    let h = r.headers_mut();
    h.insert(header::UPGRADE, HeaderValue::from_static("DERP"));
    h.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    h.insert("derp-version", HeaderValue::from(PROTOCOL_VERSION));
    h.insert("derp-public-key", HeaderValue::from_str(&hex(&st.public)).expect("hex는 헤더 값이 된다"));
    r
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn encode_frame(kind: u8, parts: &[&[u8]]) -> Vec<u8> {
    let len: usize = parts.iter().map(|p| p.len()).sum();
    let mut out = Vec::with_capacity(5 + len);
    out.push(kind);
    out.extend_from_slice(&(len as u32).to_be_bytes());
    for p in parts {
        out.extend_from_slice(p);
    }
    out
}

/// 프레임 하나를 읽는다. 본문이 `max`보다 크면 오류.
pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R, max: usize) -> std::io::Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 5];
    r.read_exact(&mut hdr).await?;
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    if len > max {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "DERP 프레임이 너무 큽니다"));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await?;
    Ok((hdr[0], body))
}

/// NaCl box(`nonce 24 + 암호문`)로 봉한다.
pub fn seal(own: &SecretKey, peer: &[u8; 32], msg: &[u8]) -> Vec<u8> {
    let b = SalsaBox::new(&PublicKey::from(*peer), own);
    let nonce = SalsaBox::generate_nonce(&mut crypto_box::aead::OsRng);
    let mut out = nonce.to_vec();
    out.extend(b.encrypt(&nonce, msg).expect("NaCl box 암호화는 실패하지 않는다"));
    out
}

pub fn open(own: &SecretKey, peer: &[u8; 32], boxed: &[u8]) -> Option<Vec<u8>> {
    if boxed.len() < 24 {
        return None;
    }
    let b = SalsaBox::new(&PublicKey::from(*peer), own);
    b.decrypt(boxed[..24].into(), &boxed[24..]).ok()
}

/// 허브가 넘겨준 중계 프레임(mesh 형식)을 DERP 프레임으로.
fn to_derp(buf: &[u8]) -> Option<Vec<u8>> {
    match Frame::decode(buf).ok()? {
        Frame::Recv { src, packet } => Some(encode_frame(FRAME_RECV_PACKET, &[&src.0, &packet])),
        Frame::PeerGone { node_key } => Some(encode_frame(FRAME_PEER_GONE, &[&node_key.0, &[0]])),
        Frame::KeepAlive => Some(encode_frame(FRAME_KEEP_ALIVE, &[])),
        _ => None,
    }
}

impl DerpState {
    async fn serve<IO: AsyncRead + AsyncWrite + Send + Unpin + 'static>(self: Arc<Self>, io: IO) {
        let relay = &self.relay;
        let (mut r, mut w) = tokio::io::split(io);
        let server_key = encode_frame(FRAME_SERVER_KEY, &[MAGIC, &self.public]);
        if w.write_all(&server_key).await.is_err() {
            return;
        }
        let hello = tokio::time::timeout(relay.cfg.hello_timeout, read_frame(&mut r, MAX_CLIENT_INFO)).await;
        let client_key = match hello {
            Ok(Ok((FRAME_CLIENT_INFO, body))) if body.len() >= 32 + 24 => {
                let key: [u8; 32] = body[..32].try_into().unwrap();
                // 노드 개인키를 가진 쪽만 이 상자를 열 수 있게 봉할 수 있다.
                if open(&self.secret, &key, &body[32..]).is_none() {
                    tracing::debug!("DERP: ClientInfo를 열 수 없음");
                    return;
                }
                key
            }
            _ => return,
        };
        let node_key = NodeKey(client_key);
        if !relay.auth.authenticate_key(&node_key) {
            tracing::info!(node = %node_key.short(), "DERP 인증 실패(등록되지 않았거나 만료된 노드)");
            return;
        }
        let info = seal(&self.secret, &client_key, format!("{{\"version\":{PROTOCOL_VERSION}}}").as_bytes());
        if w.write_all(&encode_frame(FRAME_SERVER_INFO, &[&info])).await.is_err() {
            return;
        }

        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(relay.cfg.queue_len.max(1));
        let (ctl_tx, mut ctl_rx) = mpsc::channel::<Vec<u8>>(8);
        let conn_id = relay.next_conn.fetch_add(1, Ordering::Relaxed);
        let senders = Arc::new(Mutex::new(HashSet::new()));
        if relay.clients.lock().unwrap().insert(node_key, Client { conn_id, tx, senders: senders.clone() }).is_some() {
            tracing::debug!(node = %node_key.short(), "같은 노드 키의 이전 중계 연결을 대체(DERP)");
        }
        let keepalive = relay.cfg.keepalive;
        let writer = tokio::spawn(async move {
            let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + keepalive, keepalive);
            loop {
                let out = tokio::select! {
                    m = rx.recv() => match m {
                        Some(buf) => match to_derp(&buf) { Some(f) => f, None => continue },
                        None => break,
                    },
                    Some(f) = ctl_rx.recv() => f,
                    _ = tick.tick() => encode_frame(FRAME_KEEP_ALIVE, &[]),
                };
                if w.write_all(&out).await.is_err() {
                    return;
                }
            }
            let _ = w.shutdown().await;
        });

        let mut conn = Conn { src: node_key, allow: HashMap::new(), sent_to: HashSet::new() };
        loop {
            let (kind, body) = match tokio::time::timeout(keepalive * 4, read_frame(&mut r, MAX_FRAME)).await {
                Ok(Ok(f)) => f,
                _ => break,
            };
            match kind {
                FRAME_SEND_PACKET if body.len() >= 32 => {
                    let dst = NodeKey(body[..32].try_into().unwrap());
                    if body.len() - 32 <= MAX_PACKET {
                        relay.forward(&mut conn, dst, body[32..].to_vec());
                    }
                }
                FRAME_PING if body.len() == 8 => {
                    let _ = ctl_tx.try_send(encode_frame(FRAME_PONG, &[&body]));
                }
                FRAME_NOTE_PREFERRED | FRAME_KEEP_ALIVE | FRAME_PONG => {}
                other => {
                    // 메시 사이 전달(ForwardPacket, WatchConns 등)은 지원하지 않는다.
                    tracing::debug!(node = %node_key.short(), kind = other, "DERP: 처리하지 않는 프레임");
                }
            }
        }
        writer.abort();
        relay.detach(node_key, conn_id, &senders);
    }
}

/// 시험·도구용 최소 DERP 클라이언트 핸드셰이크: 업그레이드가 끝난 스트림에서 ServerKey를 읽고 ClientInfo를 보낸다.
pub async fn client_handshake<IO: AsyncRead + AsyncWrite + Unpin>(io: &mut IO, node_secret: &[u8; 32]) -> std::io::Result<[u8; 32]> {
    let bad = |m: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, m.to_string());
    let (kind, body) = read_frame(io, 1024).await?;
    if kind != FRAME_SERVER_KEY || body.len() < 40 || &body[..8] != MAGIC {
        return Err(bad("ServerKey가 아닙니다"));
    }
    let server: [u8; 32] = body[8..40].try_into().unwrap();
    let own = SecretKey::from(*node_secret);
    let info = seal(&own, &server, br#"{"version":2,"CanAckPings":true}"#);
    io.write_all(&encode_frame(FRAME_CLIENT_INFO, &[own.public_key().as_bytes(), &info])).await?;
    let (kind, body) = read_frame(io, 1024).await?;
    if kind != FRAME_SERVER_INFO || open(&own, &server, &body).is_none() {
        return Err(bad("ServerInfo를 열 수 없습니다"));
    }
    Ok(server)
}

/// DERP 키 쌍에서 공개키(`x25519`).
pub fn public_key(secret: &[u8; 32]) -> [u8; 32] {
    *SecretKey::from(*secret).public_key().as_bytes()
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nacl_box_roundtrip_and_frame_encoding() {
        let a = SecretKey::from([1u8; 32]);
        let b = SecretKey::from([2u8; 32]);
        let boxed = seal(&a, b.public_key().as_bytes(), b"hello");
        assert_eq!(open(&b, a.public_key().as_bytes(), &boxed).as_deref(), Some(&b"hello"[..]));
        assert!(open(&b, &[9; 32], &boxed).is_none(), "다른 키로는 열리지 않는다");
        let f = encode_frame(FRAME_SEND_PACKET, &[&[7; 32], b"pkt"]);
        assert_eq!(&f[..5], &[4, 0, 0, 0, 35]);
        assert_eq!(MAGIC, "DERP🔑".as_bytes());
    }

    #[test]
    fn hub_frames_become_derp_frames() {
        let src = NodeKey([3; 32]);
        let f = to_derp(&Frame::Recv { src, packet: vec![1, 2] }.encode()).unwrap();
        assert_eq!(f[0], FRAME_RECV_PACKET);
        assert_eq!(&f[5..37], &[3; 32]);
        assert_eq!(&f[37..], &[1, 2]);
        let f = to_derp(&Frame::PeerGone { node_key: src }.encode()).unwrap();
        assert_eq!((f[0], f.len()), (FRAME_PEER_GONE, 5 + 33));
        assert_eq!(to_derp(&Frame::KeepAlive.encode()).unwrap(), vec![FRAME_KEEP_ALIVE, 0, 0, 0, 0]);
    }
}
