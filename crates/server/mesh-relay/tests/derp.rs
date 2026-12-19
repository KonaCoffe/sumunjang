//! DERP 호환 경로: 실제 TCP 리스너에 띄우고 DERP 클라이언트와 WebSocket 중계 클라이언트를 함께 붙인다.

use futures_util::{SinkExt, StreamExt};
use mesh_proto::keys::NodeKey;
use mesh_proto::relay::Frame;
use mesh_relay::derp::{self, client_handshake, encode_frame, read_frame};
use mesh_relay::{derp_router, router, Relay, RelayAuth, RelayConfig};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;

const SERVER_SECRET: [u8; 32] = [0x55; 32];
const D_SECRET: [u8; 32] = [0x11; 32];
const E_SECRET: [u8; 32] = [0x22; 32];
const STRANGER_SECRET: [u8; 32] = [0x33; 32];
const W: NodeKey = NodeKey([2; 32]);

fn key(secret: &[u8; 32]) -> NodeKey {
    NodeKey(derp::public_key(secret))
}

/// 등록된 키: D, E, W. 허용 쌍: D↔W, D↔E. W의 WebSocket 토큰은 "tok".
struct FakeAuth {
    known: HashSet<NodeKey>,
    pairs: HashSet<(NodeKey, NodeKey)>,
}

impl RelayAuth for FakeAuth {
    fn authenticate(&self, k: &NodeKey, token: &str) -> bool {
        *k == W && token == "tok"
    }
    fn can_send(&self, s: &NodeKey, d: &NodeKey) -> bool {
        self.pairs.contains(&(*s, *d)) || self.pairs.contains(&(*d, *s))
    }
    fn authenticate_key(&self, k: &NodeKey) -> bool {
        self.known.contains(k)
    }
}

async fn start() -> std::net::SocketAddr {
    let (d, e) = (key(&D_SECRET), key(&E_SECRET));
    let auth = FakeAuth { known: [d, e, W].into(), pairs: [(d, W), (d, e)].into() };
    let relay = Relay::new(Arc::new(auth), RelayConfig::default());
    let app = router(relay.clone()).merge(derp_router(relay, SERVER_SECRET));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

async fn upgrade(addr: std::net::SocketAddr) -> (TcpStream, String) {
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_all(b"GET /derp HTTP/1.1\r\nHost: derp\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n").await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(tcp.read_u8().await.unwrap());
    }
    (tcp, String::from_utf8(head).unwrap().to_ascii_lowercase())
}

async fn derp_client(addr: std::net::SocketAddr, secret: &[u8; 32]) -> TcpStream {
    let (mut tcp, head) = upgrade(addr).await;
    assert!(head.starts_with("http/1.1 101"), "{head}");
    assert!(head.contains("derp-version: 2"));
    let server = client_handshake(&mut tcp, secret).await.unwrap();
    assert!(head.contains(&format!("derp-public-key: {}", hex(&server))));
    tcp
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// KeepAlive는 건너뛰고 다음 프레임.
async fn next(tcp: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    loop {
        match tokio::time::timeout(Duration::from_millis(500), read_frame(tcp, 1 << 17)).await {
            Ok(Ok((derp::FRAME_KEEP_ALIVE, _))) => continue,
            Ok(Ok(f)) => return Some(f),
            _ => return None,
        }
    }
}

async fn ws_client(addr: std::net::SocketAddr) -> tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>> {
    let (mut ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}{}", mesh_proto::paths::RELAY)).await.unwrap();
    ws.send(Message::Binary(Frame::ClientHello { node_key: W, device_token: "tok".into() }.encode())).await.unwrap();
    match ws.next().await {
        Some(Ok(Message::Binary(b))) => assert_eq!(Frame::decode(&b).unwrap(), Frame::ServerHello),
        other => panic!("{other:?}"),
    }
    ws
}

async fn ws_recv(ws: &mut tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>) -> Option<Frame> {
    loop {
        match tokio::time::timeout(Duration::from_millis(500), ws.next()).await {
            Ok(Some(Ok(Message::Binary(b)))) => match Frame::decode(&b).unwrap() {
                Frame::KeepAlive => continue,
                f => return Some(f),
            },
            Ok(Some(Ok(_))) => continue,
            _ => return None,
        }
    }
}

#[tokio::test]
async fn derp_and_websocket_clients_share_the_hub() {
    let addr = start().await;
    let d = key(&D_SECRET);
    let mut dc = derp_client(addr, &D_SECRET).await;
    let mut ws = ws_client(addr).await;

    // DERP → WebSocket
    dc.write_all(&encode_frame(derp::FRAME_SEND_PACKET, &[&W.0, b"wg-1"])).await.unwrap();
    assert_eq!(ws_recv(&mut ws).await, Some(Frame::Recv { src: d, packet: b"wg-1".to_vec() }));

    // WebSocket → DERP
    ws.send(Message::Binary(Frame::Send { dst: d, packet: b"wg-2".to_vec() }.encode())).await.unwrap();
    let (kind, body) = next(&mut dc).await.unwrap();
    assert_eq!(kind, derp::FRAME_RECV_PACKET);
    assert_eq!((&body[..32], &body[32..]), (&W.0[..], &b"wg-2"[..]));

    // Ping → Pong
    dc.write_all(&encode_frame(derp::FRAME_PING, &[&[1, 2, 3, 4, 5, 6, 7, 8]])).await.unwrap();
    assert_eq!(next(&mut dc).await, Some((derp::FRAME_PONG, vec![1, 2, 3, 4, 5, 6, 7, 8])));

    // WebSocket 쪽이 끊기면 보낸 적 있는 DERP 쪽은 PeerGone을 받는다.
    drop(ws);
    let (kind, body) = next(&mut dc).await.unwrap();
    assert_eq!(kind, derp::FRAME_PEER_GONE);
    assert_eq!(&body[..32], &W.0);
}

#[tokio::test]
async fn derp_to_derp_respects_policy() {
    let addr = start().await;
    let (d, e) = (key(&D_SECRET), key(&E_SECRET));
    let mut dc = derp_client(addr, &D_SECRET).await;
    let mut ec = derp_client(addr, &E_SECRET).await;

    dc.write_all(&encode_frame(derp::FRAME_SEND_PACKET, &[&e.0, b"hi"])).await.unwrap();
    let (kind, body) = next(&mut ec).await.unwrap();
    assert_eq!((kind, &body[..32], &body[32..]), (derp::FRAME_RECV_PACKET, &d.0[..], &b"hi"[..]));

    // E → W는 허용되지 않는다(기본 거부). W가 없어도 E 쪽에는 아무것도 돌아오지 않는다.
    ec.write_all(&encode_frame(derp::FRAME_SEND_PACKET, &[&W.0, b"no"])).await.unwrap();
    assert_eq!(next(&mut ec).await, None);
}

#[tokio::test]
async fn unknown_key_is_refused() {
    let addr = start().await;
    let (mut tcp, head) = upgrade(addr).await;
    assert!(head.starts_with("http/1.1 101"));
    // 핸드셰이크 자체는 끝나지 않는다: ClientInfo 뒤에 ServerInfo 없이 연결이 닫힌다.
    let r = tokio::time::timeout(Duration::from_secs(2), client_handshake(&mut tcp, &STRANGER_SECRET)).await.unwrap();
    assert!(r.is_err());
}

#[tokio::test]
async fn probe_and_plain_get() {
    let addr = start().await;
    let r = reqwest_like(addr, "GET /derp/probe HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    let r = reqwest_like(addr, "GET /derp HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").await;
    assert!(r.starts_with("HTTP/1.1 426"), "{r}");
}

async fn reqwest_like(addr: std::net::SocketAddr, req: &str) -> String {
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    tcp.read_to_string(&mut out).await.unwrap();
    out
}
