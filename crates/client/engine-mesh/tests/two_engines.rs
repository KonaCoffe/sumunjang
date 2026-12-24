//! 두 엔진을 FakeTun으로 띄워 실제 boringtun 핸드셰이크와 패킷 전달을 확인한다.
//! 1) 루프백 UDP 직접 연결 2) 시험용 중계 서버(WebSocket) 경유.

use engine_mesh::engine::{generate_private_key, public_key};
use engine_mesh::packet::build;
use engine_mesh::{Engine, EngineConfig};
use futures_util::{SinkExt, StreamExt};
use ipnet::IpNet;
use mesh_proto::control::{DnsConfig, NetMap, Node, Peer, RelayNode};
use mesh_proto::keys::NodeKey;
use mesh_proto::policy::{FilterRule, Proto};
use mesh_proto::relay::Frame;
use platform::fake::{FakeTun, FakeTunHandle};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

fn net(s: &str) -> IpNet {
    s.parse().unwrap()
}

fn node(id: &str, key: NodeKey, ip: &str) -> Node {
    Node { device_id: id.into(), name: id.into(), node_key: key, addresses: vec![net(ip)], key_expiry: 0, user: None, tags: vec![] }
}

fn netmap(me: (&str, NodeKey, &str), other: (&str, NodeKey, &str), endpoint: Option<SocketAddr>, relay: Option<String>) -> NetMap {
    NetMap {
        version: 1,
        self_node: node(me.0, me.1, me.2),
        peers: vec![Peer {
            node: node(other.0, other.1, other.2),
            allowed_ips: vec![net(other.2)],
            endpoints: endpoint.into_iter().collect(),
            home_relay: Some(1),
            online: true,
            last_seen: None,
        }],
        // 상대 메시 주소에서 오는 것은 모두 허용
        packet_filter: vec![FilterRule { src: vec![net(other.2)], dst: vec![net(me.2)], proto: Proto::Any, ports: vec![] }],
        egress_routes: vec![],
        egress_grants: vec![],
        dns: DnsConfig::default(),
        relays: relay.map(|url| RelayNode { id: 1, name: "test".into(), url, stun: None }).into_iter().collect(),
        keepalive_secs: 0,
        update: None,
    }
}

struct Side {
    engine: Engine,
    tun: FakeTunHandle,
    key: NodeKey,
}

fn start(name: &str) -> Side {
    let pk = generate_private_key();
    let (tun, handle) = FakeTun::pair(name);
    let mut cfg = EngineConfig::new(pk, "token".into());
    cfg.bind_addr = "127.0.0.1".parse().unwrap();
    let engine = Engine::start(cfg, Arc::new(tun)).unwrap();
    Side { engine, tun: handle, key: public_key(&pk) }
}

async fn expect_packet(h: &FakeTunHandle, want: &[u8]) {
    let h = h.clone();
    let want = want.to_vec();
    let got = tokio::task::spawn_blocking(move || {
        // 첫 패킷은 핸드셰이크 동안 대기열에 있다가 나간다.
        h.take(Duration::from_secs(5))
    })
    .await
    .unwrap();
    assert_eq!(got.as_deref(), Some(want.as_slice()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direct_udp_between_two_engines() {
    let a = start("utun-a");
    let b = start("utun-b");
    let a_ep: SocketAddr = format!("127.0.0.1:{}", a.engine.listen_port()).parse().unwrap();
    let b_ep: SocketAddr = format!("127.0.0.1:{}", b.engine.listen_port()).parse().unwrap();
    a.engine.apply_netmap(&netmap(("a", a.key, "100.64.0.1/32"), ("b", b.key, "100.64.0.2/32"), Some(b_ep), None));
    b.engine.apply_netmap(&netmap(("b", b.key, "100.64.0.2/32"), ("a", a.key, "100.64.0.1/32"), Some(a_ep), None));

    let ping = build::icmp4("100.64.0.1", "100.64.0.2");
    a.tun.inject(ping.clone());
    expect_packet(&b.tun, &ping).await;
    let pong = build::icmp4("100.64.0.2", "100.64.0.1");
    b.tun.inject(pong.clone());
    expect_packet(&a.tun, &pong).await;

    let st = a.engine.status();
    assert!(st.peers[0].path.starts_with("direct 127.0.0.1:"), "{}", st.peers[0].path);
    assert!(st.peers[0].last_handshake_secs.is_some());
    a.engine.stop();
    b.engine.stop();
}

/// 시험용 중계: ClientHello를 받고 ServerHello, 이후 Send{dst}를 Recv{src}로 넘긴다.
async fn relay_server() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let clients: Arc<Mutex<HashMap<NodeKey, mpsc::UnboundedSender<Frame>>>> = Default::default();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let clients = clients.clone();
            tokio::spawn(async move {
                let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
                let Some(Ok(Message::Binary(b))) = ws.next().await else { return };
                let Ok(Frame::ClientHello { node_key, device_token }) = Frame::decode(&b) else { return };
                assert_eq!(device_token, "token");
                ws.send(Message::Binary(Frame::ServerHello.encode())).await.unwrap();
                let (tx, mut rx) = mpsc::unbounded_channel();
                clients.lock().unwrap().insert(node_key, tx);
                loop {
                    tokio::select! {
                        m = ws.next() => {
                            let Some(Ok(Message::Binary(b))) = m else { return };
                            if let Ok(Frame::Send { dst, packet }) = Frame::decode(&b) {
                                if let Some(t) = clients.lock().unwrap().get(&dst) {
                                    let _ = t.send(Frame::Recv { src: node_key, packet });
                                }
                            }
                        }
                        f = rx.recv() => {
                            let Some(f) = f else { return };
                            ws.send(Message::Binary(f.encode())).await.unwrap();
                        }
                    }
                }
            });
        }
    });
    format!("ws://{addr}/api/v1/mesh/relay")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_when_no_direct_path() {
    let url = relay_server().await;
    let a = start("utun-a");
    let b = start("utun-b");
    // 직접 후보가 없으므로 중계만 쓴다.
    a.engine.apply_netmap(&netmap(("a", a.key, "100.64.0.1/32"), ("b", b.key, "100.64.0.2/32"), None, Some(url.clone())));
    b.engine.apply_netmap(&netmap(("b", b.key, "100.64.0.2/32"), ("a", a.key, "100.64.0.1/32"), None, Some(url)));

    // 두 쪽이 중계에 붙을 때까지 기다린다.
    for _ in 0..50 {
        if a.engine.status().relay_connected && b.engine.status().relay_connected {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(a.engine.status().relay_connected && b.engine.status().relay_connected);

    let ping = build::icmp4("100.64.0.1", "100.64.0.2");
    a.tun.inject(ping.clone());
    expect_packet(&b.tun, &ping).await;
    let pong = build::icmp4("100.64.0.2", "100.64.0.1");
    b.tun.inject(pong.clone());
    expect_packet(&a.tun, &pong).await;
    assert_eq!(a.engine.status().peers[0].path, "relay");
    a.engine.stop();
    b.engine.stop();
}
