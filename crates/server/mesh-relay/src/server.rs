//! 중계 WebSocket 서버.
//!
//! 연결 하나 = 노드 키 하나. 같은 노드 키로 새 연결이 오면 이전 연결을 밀어낸다.
//! 수신자마다 보낼 큐(길이 [`RelayConfig::queue_len`])를 두고, 가득 차면 새 패킷을 버린다
//! (느린 수신자가 서버 메모리를 잡아먹지 않게 한다. WireGuard가 재전송을 맡는다).

use crate::RelayAuth;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use futures_util::stream::SplitSink;
use futures_util::{SinkExt, StreamExt};
use mesh_proto::keys::NodeKey;
use mesh_proto::relay::{Frame, MAX_PACKET};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// 프레임 최대 크기: 종류 1 + 키 32 + 패킷.
const MAX_FRAME: usize = 1 + 32 + MAX_PACKET;

#[derive(Debug, Clone)]
pub struct RelayConfig {
    /// 수신자별 보낼 큐 길이(프레임 수). 가득 차면 버린다.
    pub queue_len: usize,
    /// 연결 후 ClientHello를 기다리는 시간.
    pub hello_timeout: Duration,
    /// 서버가 KeepAlive 프레임을 보내는 간격.
    pub keepalive: Duration,
    /// `RelayAuth::can_send` 결과를 기억하는 시간.
    pub allow_cache_ttl: Duration,
    /// 연결마다 추적하는 상대 수 상한(허용 캐시, PeerGone 대상).
    pub max_tracked_peers: usize,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            queue_len: 32,
            hello_timeout: Duration::from_secs(10),
            keepalive: Duration::from_secs(30),
            allow_cache_ttl: Duration::from_secs(10),
            max_tracked_peers: 1024,
        }
    }
}

/// 운영 지표(누적).
#[derive(Debug, Default)]
pub struct RelayStats {
    pub forwarded: AtomicU64,
    /// 수신자 큐가 가득 차 버린 패킷.
    pub dropped_queue_full: AtomicU64,
    /// 정책상 허용되지 않아 버린 패킷.
    pub dropped_denied: AtomicU64,
    /// 수신자가 중계에 없어 버린 패킷.
    pub dropped_no_peer: AtomicU64,
}

pub(crate) struct Client {
    pub(crate) conn_id: u64,
    pub(crate) tx: mpsc::Sender<Vec<u8>>,
    /// 이 클라이언트에게 패킷을 보낸 적이 있는 노드 키. 끊길 때 PeerGone을 받는다.
    pub(crate) senders: Arc<Mutex<HashSet<NodeKey>>>,
}

pub struct Relay {
    pub(crate) auth: Arc<dyn RelayAuth>,
    pub(crate) cfg: RelayConfig,
    pub(crate) clients: Mutex<HashMap<NodeKey, Client>>,
    pub(crate) next_conn: AtomicU64,
    pub stats: RelayStats,
}

/// [`mesh_proto::paths::RELAY`]에 중계 WebSocket을 단 Router.
pub fn router(relay: Arc<Relay>) -> Router {
    Router::new().route(mesh_proto::paths::RELAY, get(ws_handler)).with_state(relay)
}

async fn ws_handler(State(relay): State<Arc<Relay>>, ws: WebSocketUpgrade) -> Response {
    ws.max_message_size(MAX_FRAME).max_frame_size(MAX_FRAME).on_upgrade(move |s| async move { relay.serve(s).await })
}

impl Relay {
    pub fn new(auth: Arc<dyn RelayAuth>, cfg: RelayConfig) -> Arc<Self> {
        Arc::new(Self {
            auth,
            cfg,
            clients: Mutex::new(HashMap::new()),
            next_conn: AtomicU64::new(1),
            stats: RelayStats::default(),
        })
    }

    /// 지금 중계에 붙어 있는 노드 수.
    pub fn connected(&self) -> usize {
        self.clients.lock().unwrap().len()
    }

    /// 이 노드가 지금 중계에 붙어 있는가.
    pub fn is_connected(&self, key: &NodeKey) -> bool {
        self.clients.lock().unwrap().contains_key(key)
    }

    async fn serve(self: Arc<Self>, mut socket: WebSocket) {
        let node_key = match tokio::time::timeout(self.cfg.hello_timeout, read_hello(&mut socket)).await {
            Ok(Some((key, token))) if self.auth.authenticate(&key, &token) => key,
            Ok(Some((key, _))) => {
                tracing::info!(node = %key.short(), "중계 인증 실패");
                let _ = send_frame(&mut socket, &Frame::Error { message: "인증 실패".into() }).await;
                let _ = socket.close().await;
                return;
            }
            _ => {
                let _ = send_frame(&mut socket, &Frame::Error { message: "ClientHello가 필요합니다".into() }).await;
                let _ = socket.close().await;
                return;
            }
        };
        if send_frame(&mut socket, &Frame::ServerHello).await.is_err() {
            return;
        }

        let (sink, mut stream) = socket.split();
        let (tx, rx) = mpsc::channel(self.cfg.queue_len.max(1));
        let conn_id = self.next_conn.fetch_add(1, Ordering::Relaxed);
        let senders = Arc::new(Mutex::new(HashSet::new()));
        let replaced = self
            .clients
            .lock()
            .unwrap()
            .insert(node_key, Client { conn_id, tx, senders: senders.clone() });
        if replaced.is_some() {
            tracing::debug!(node = %node_key.short(), "같은 노드 키의 이전 중계 연결을 대체");
        }
        let writer = tokio::spawn(write_loop(sink, rx, self.cfg.keepalive));

        let mut conn = Conn { src: node_key, allow: HashMap::new(), sent_to: HashSet::new() };
        while let Some(Ok(msg)) = stream.next().await {
            match msg {
                Message::Binary(buf) => match Frame::decode(&buf) {
                    Ok(Frame::Send { dst, packet }) => self.forward(&mut conn, dst, packet),
                    Ok(Frame::KeepAlive) => {}
                    Ok(other) => tracing::debug!(node = %node_key.short(), ?other, "중계: 클라이언트가 보낼 수 없는 프레임"),
                    Err(e) => {
                        tracing::debug!(node = %node_key.short(), error = %e, "중계: 잘못된 프레임, 연결 종료");
                        break;
                    }
                },
                Message::Close(_) => break,
                // Ping은 axum이 자동으로 Pong을 보낸다.
                _ => {}
            }
        }

        // 내가 여전히 이 노드 키의 연결일 때만 지우고 PeerGone을 알린다(대체된 연결이면 조용히 끝).
        let removed = {
            let mut clients = self.clients.lock().unwrap();
            match clients.get(&node_key) {
                Some(c) if c.conn_id == conn_id => clients.remove(&node_key),
                _ => None,
            }
        };
        writer.abort();
        if removed.is_some() {
            let notify: Vec<NodeKey> = senders.lock().unwrap().drain().collect();
            let gone = Frame::PeerGone { node_key }.encode();
            let clients = self.clients.lock().unwrap();
            for k in notify {
                if let Some(c) = clients.get(&k) {
                    let _ = c.tx.try_send(gone.clone());
                }
            }
        }
    }

    pub(crate) fn forward(&self, conn: &mut Conn, dst: NodeKey, packet: Vec<u8>) {
        if dst == conn.src {
            return;
        }
        if !self.allowed(conn, &dst) {
            self.stats.dropped_denied.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let frame = Frame::Recv { src: conn.src, packet }.encode();
        let clients = self.clients.lock().unwrap();
        let Some(c) = clients.get(&dst) else {
            self.stats.dropped_no_peer.fetch_add(1, Ordering::Relaxed);
            return;
        };
        match c.tx.try_send(frame) {
            Ok(()) => {
                self.stats.forwarded.fetch_add(1, Ordering::Relaxed);
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.stats.dropped_queue_full.fetch_add(1, Ordering::Relaxed);
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {}
        }
        if conn.sent_to.len() < self.cfg.max_tracked_peers && conn.sent_to.insert(dst) {
            let mut s = c.senders.lock().unwrap();
            if s.len() < self.cfg.max_tracked_peers {
                s.insert(conn.src);
            }
        }
    }

    fn allowed(&self, conn: &mut Conn, dst: &NodeKey) -> bool {
        let now = Instant::now();
        if let Some(&(ok, at)) = conn.allow.get(dst) {
            if now.duration_since(at) < self.cfg.allow_cache_ttl {
                return ok;
            }
        }
        let ok = self.auth.can_send(&conn.src, dst);
        if conn.allow.len() >= self.cfg.max_tracked_peers {
            conn.allow.clear();
        }
        conn.allow.insert(*dst, (ok, now));
        ok
    }

    /// 연결이 끝났을 때(DERP 경로): 내가 여전히 이 노드 키의 연결이면 지우고 보낸 적 있는 상대에게 PeerGone을 알린다.
    pub(crate) fn detach(&self, node_key: NodeKey, conn_id: u64, senders: &Mutex<HashSet<NodeKey>>) {
        let removed = {
            let mut clients = self.clients.lock().unwrap();
            match clients.get(&node_key) {
                Some(c) if c.conn_id == conn_id => clients.remove(&node_key),
                _ => None,
            }
        };
        if removed.is_some() {
            let notify: Vec<NodeKey> = senders.lock().unwrap().drain().collect();
            let gone = Frame::PeerGone { node_key }.encode();
            let clients = self.clients.lock().unwrap();
            for k in notify {
                if let Some(c) = clients.get(&k) {
                    let _ = c.tx.try_send(gone.clone());
                }
            }
        }
    }
}

/// 연결 하나의 읽기 쪽 상태(그 연결의 작업만 만진다).
pub(crate) struct Conn {
    pub(crate) src: NodeKey,
    pub(crate) allow: HashMap<NodeKey, (bool, Instant)>,
    pub(crate) sent_to: HashSet<NodeKey>,
}

async fn read_hello(socket: &mut WebSocket) -> Option<(NodeKey, String)> {
    loop {
        match socket.recv().await? {
            Ok(Message::Binary(buf)) => {
                return match Frame::decode(&buf) {
                    Ok(Frame::ClientHello { node_key, device_token }) => Some((node_key, device_token)),
                    _ => None,
                };
            }
            Ok(Message::Ping(_) | Message::Pong(_)) => continue,
            _ => return None,
        }
    }
}

async fn send_frame(socket: &mut WebSocket, f: &Frame) -> Result<(), axum::Error> {
    socket.send(Message::Binary(f.encode())).await
}

async fn write_loop(mut sink: SplitSink<WebSocket, Message>, mut rx: mpsc::Receiver<Vec<u8>>, keepalive: Duration) {
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + keepalive, keepalive);
    loop {
        let msg = tokio::select! {
            m = rx.recv() => match m {
                Some(buf) => buf,
                // 같은 노드 키의 새 연결이 이 연결을 대체했다.
                None => break,
            },
            _ = tick.tick() => Frame::KeepAlive.encode(),
        };
        if sink.send(Message::Binary(msg)).await.is_err() {
            return;
        }
    }
    let _ = sink.send(Message::Close(None)).await;
}
