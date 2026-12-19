//! `mesh-relay` WebSocket 클라이언트. 바이너리 메시지 하나가 [`Frame`] 하나다.
//!
//! 끊기면 지수 백오프로 다시 붙는다. 끊긴 동안 보낼 프레임은 버린다(WireGuard가 재전송한다).

use crate::backoff::Backoff;
use futures_util::{SinkExt, StreamExt};
use mesh_proto::keys::NodeKey;
use mesh_proto::relay::Frame;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;

pub const KEEPALIVE: Duration = Duration::from_secs(25);
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayEvent {
    Recv { src: NodeKey, packet: Vec<u8> },
    PeerGone(NodeKey),
}

pub struct RelayHandle {
    pub url: String,
    tx: mpsc::UnboundedSender<Frame>,
    connected: Arc<AtomicBool>,
    task: JoinHandle<()>,
}

impl RelayHandle {
    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Relaxed)
    }

    pub fn send(&self, dst: NodeKey, packet: Vec<u8>) {
        if self.is_connected() {
            let _ = self.tx.send(Frame::Send { dst, packet });
        }
    }
}

impl Drop for RelayHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// 중계 연결을 띄운다. 들어오는 패킷은 `events`로 넘긴다.
pub fn spawn(url: String, node_key: NodeKey, device_token: String, events: mpsc::UnboundedSender<RelayEvent>) -> RelayHandle {
    let (tx, rx) = mpsc::unbounded_channel();
    let connected = Arc::new(AtomicBool::new(false));
    let task = tokio::spawn(run(url.clone(), node_key, device_token, events, rx, connected.clone()));
    RelayHandle { url, tx, connected, task }
}

async fn run(
    url: String,
    node_key: NodeKey,
    token: String,
    events: mpsc::UnboundedSender<RelayEvent>,
    mut out: mpsc::UnboundedReceiver<Frame>,
    connected: Arc<AtomicBool>,
) {
    let mut backoff = Backoff::new(Duration::from_secs(1), Duration::from_secs(30));
    loop {
        match session(&url, node_key, &token, &events, &mut out, &connected, &mut backoff).await {
            Ok(()) => tracing::info!(%url, "중계 연결이 닫혔습니다"),
            Err(e) => tracing::warn!(%url, error = %e, "중계 연결 실패"),
        }
        connected.store(false, Ordering::Relaxed);
        if events.is_closed() {
            return;
        }
        // 끊긴 동안 쌓인 프레임은 버린다.
        while out.try_recv().is_ok() {}
        tokio::time::sleep(backoff.next_delay()).await;
    }
}

async fn session(
    url: &str,
    node_key: NodeKey,
    token: &str,
    events: &mpsc::UnboundedSender<RelayEvent>,
    out: &mut mpsc::UnboundedReceiver<Frame>,
    connected: &AtomicBool,
    backoff: &mut Backoff,
) -> Result<(), String> {
    let (mut ws, _) = tokio_tungstenite::connect_async(url).await.map_err(|e| e.to_string())?;
    let hello = Frame::ClientHello { node_key, device_token: token.to_string() };
    ws.send(Message::Binary(hello.encode())).await.map_err(|e| e.to_string())?;
    let first = tokio::time::timeout(HELLO_TIMEOUT, ws.next())
        .await
        .map_err(|_| "ServerHello 대기 시간 초과".to_string())?
        .ok_or("ServerHello 전에 닫힘")?
        .map_err(|e| e.to_string())?;
    match first {
        Message::Binary(b) => match Frame::decode(&b) {
            Ok(Frame::ServerHello) => {}
            Ok(Frame::Error { message }) => return Err(format!("중계가 거절: {message}")),
            other => return Err(format!("뜻밖의 첫 프레임: {other:?}")),
        },
        other => return Err(format!("뜻밖의 메시지: {other:?}")),
    }
    tracing::info!(%url, "중계에 붙었습니다");
    connected.store(true, Ordering::Relaxed);
    backoff.reset();

    let mut keepalive = tokio::time::interval(KEEPALIVE);
    keepalive.tick().await;
    loop {
        tokio::select! {
            msg = ws.next() => {
                let Some(msg) = msg else { return Ok(()) };
                match msg.map_err(|e| e.to_string())? {
                    Message::Binary(b) => match Frame::decode(&b) {
                        Ok(Frame::Recv { src, packet }) => { let _ = events.send(RelayEvent::Recv { src, packet }); }
                        Ok(Frame::PeerGone { node_key }) => { let _ = events.send(RelayEvent::PeerGone(node_key)); }
                        Ok(Frame::KeepAlive) => {}
                        Ok(Frame::Error { message }) => return Err(format!("중계 오류: {message}")),
                        Ok(other) => tracing::debug!(?other, "무시하는 중계 프레임"),
                        Err(e) => tracing::debug!(error = %e, "잘못된 중계 프레임"),
                    },
                    Message::Close(_) => return Ok(()),
                    _ => {}
                }
            }
            f = out.recv() => {
                let Some(f) = f else { return Ok(()) };
                ws.send(Message::Binary(f.encode())).await.map_err(|e| e.to_string())?;
            }
            _ = keepalive.tick() => {
                ws.send(Message::Binary(Frame::KeepAlive.encode())).await.map_err(|e| e.to_string())?;
            }
        }
    }
}
