//! 실제 TCP 리스너에 중계를 띄우고 WebSocket 클라이언트로 시험한다.

use futures_util::{SinkExt, StreamExt};
use mesh_proto::keys::NodeKey;
use mesh_proto::relay::Frame;
use mesh_relay::{router, Relay, RelayAuth, RelayConfig};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

const A: NodeKey = NodeKey([1; 32]);
const B: NodeKey = NodeKey([2; 32]);
const C: NodeKey = NodeKey([3; 32]);

/// 토큰은 "tok-<첫 바이트>". A↔B만 서로 보낼 수 있고 C는 아무에게도 못 보낸다.
struct FakeAuth;

impl RelayAuth for FakeAuth {
    fn authenticate(&self, k: &NodeKey, token: &str) -> bool {
        token == format!("tok-{}", k.0[0])
    }
    fn can_send(&self, src: &NodeKey, dst: &NodeKey) -> bool {
        matches!((src.0[0], dst.0[0]), (1, 2) | (2, 1))
    }
}

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

async fn start() -> (String, Arc<Relay>) {
    let relay = Relay::new(Arc::new(FakeAuth), RelayConfig::default());
    let app = router(relay.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("ws://{addr}{}", mesh_proto::paths::RELAY), relay)
}

async fn recv(ws: &mut Ws) -> Option<Frame> {
    loop {
        match tokio::time::timeout(Duration::from_millis(500), ws.next()).await {
            Ok(Some(Ok(Message::Binary(b)))) => match Frame::decode(&b).unwrap() {
                Frame::KeepAlive => continue,
                f => return Some(f),
            },
            Ok(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => continue,
            _ => return None,
        }
    }
}

async fn send(ws: &mut Ws, f: Frame) {
    ws.send(Message::Binary(f.encode())).await.unwrap();
}

async fn connect(url: &str, key: NodeKey, token: &str) -> (Ws, Option<Frame>) {
    let (mut ws, _) = tokio_tungstenite::connect_async(url).await.unwrap();
    send(&mut ws, Frame::ClientHello { node_key: key, device_token: token.into() }).await;
    let reply = recv(&mut ws).await;
    (ws, reply)
}

async fn hello(url: &str, key: NodeKey) -> Ws {
    let (ws, reply) = connect(url, key, &format!("tok-{}", key.0[0])).await;
    assert_eq!(reply, Some(Frame::ServerHello));
    ws
}

#[tokio::test]
async fn forwards_between_allowed_peers() {
    let (url, relay) = start().await;
    let mut a = hello(&url, A).await;
    let mut b = hello(&url, B).await;
    assert_eq!(relay.connected(), 2);

    send(&mut a, Frame::Send { dst: B, packet: vec![1, 2, 3] }).await;
    assert_eq!(recv(&mut b).await, Some(Frame::Recv { src: A, packet: vec![1, 2, 3] }));
    send(&mut b, Frame::Send { dst: A, packet: vec![9] }).await;
    assert_eq!(recv(&mut a).await, Some(Frame::Recv { src: B, packet: vec![9] }));
}

#[tokio::test]
async fn blocks_disallowed_pair() {
    let (url, relay) = start().await;
    let mut b = hello(&url, B).await;
    let mut c = hello(&url, C).await;
    send(&mut c, Frame::Send { dst: B, packet: vec![7] }).await;
    assert_eq!(recv(&mut b).await, None);
    assert_eq!(relay.stats.dropped_denied.load(std::sync::atomic::Ordering::Relaxed), 1);
    drop(c);
}

#[tokio::test]
async fn rejects_bad_token() {
    let (url, relay) = start().await;
    let (_ws, reply) = connect(&url, A, "tok-2").await;
    assert!(matches!(reply, Some(Frame::Error { .. })));
    assert_eq!(relay.connected(), 0);
}

#[tokio::test]
async fn peer_gone_after_disconnect() {
    let (url, relay) = start().await;
    let mut a = hello(&url, A).await;
    let mut b = hello(&url, B).await;
    // B가 A에게 보낸 적이 있어야 A가 끊길 때 B가 알림을 받는다.
    send(&mut b, Frame::Send { dst: A, packet: vec![1] }).await;
    assert!(recv(&mut a).await.is_some());
    a.close(None).await.unwrap();
    assert_eq!(recv(&mut b).await, Some(Frame::PeerGone { node_key: A }));
    assert!(!relay.is_connected(&A));
}

#[tokio::test]
async fn slow_receiver_drops_instead_of_buffering() {
    let relay = Relay::new(Arc::new(FakeAuth), RelayConfig { queue_len: 2, ..Default::default() });
    let app = router(relay.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let url = format!("ws://{addr}{}", mesh_proto::paths::RELAY);

    let mut a = hello(&url, A).await;
    let _b = hello(&url, B).await; // B는 읽지 않는다.
    let big = vec![0u8; 60_000];
    for _ in 0..400 {
        send(&mut a, Frame::Send { dst: B, packet: big.clone() }).await;
    }
    // 소켓 버퍼가 차면 큐가 가득 차고, 이후 패킷은 버려진다.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while relay.stats.dropped_queue_full.load(std::sync::atomic::Ordering::Relaxed) == 0 {
        assert!(tokio::time::Instant::now() < deadline, "큐가 가득 찬 뒤에도 버리지 않았다");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
