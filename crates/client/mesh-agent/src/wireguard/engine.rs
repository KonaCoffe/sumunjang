//! 표준 WireGuard 엔진 런타임: boringtun `Tunn`을 피어마다 하나 두고, 어댑터(규칙표가 나눠 준 몫)와 UDP 사이에서 옮긴다.
//!
//! - 나가는 방향: 목적지가 맞는 피어 AllowedIPs(최장 일치) → 암호화 → 그 피어 엔드포인트로 UDP.
//! - 들어오는 방향: 피어 식별(핸드셰이크 시작은 정적 키, 그 밖은 수신 인덱스) → 복호화 → 출발지가 그 피어 AllowedIPs 안,
//!   목적지가 이 터널 주소, 그리고 **이 기기가 먼저 보낸 흐름의 응답**일 때만 어댑터로 쓴다(기본 거부, 설계 원칙 4).
//!   사용자가 가져온 터널의 상대가 이 기기로 새 연결을 열 수는 없다.
//! - 인증된 패킷을 받은 주소로 엔드포인트를 옮긴다(WireGuard 로밍).
//! - 타이머 스레드(250ms)가 핸드셰이크·keepalive(PersistentKeepalive)를 돌린다.
//!
//! OS 경로·DNS는 이 엔진이 바꾸지 않는다. 에이전트가 규칙표와 [`VpnEngine::desired_os`]로 합쳐 적용한다.

use crate::engines::{Claim, VpnEngine};
use boringtun::noise::handshake::parse_handshake_anon;
use boringtun::noise::{Packet, Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use engine_mesh::filter::ConnTrack;
use engine_mesh::packet::PacketInfo;
use engine_mesh::DesiredOs;
use ipnet::IpNet;
use platform::{SplitDns, Tun};
use serde::Serialize;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;

const BUF: usize = 65_536 + 256;
const TICK: Duration = Duration::from_millis(250);
const READ_TIMEOUT: Duration = Duration::from_millis(500);

/// 엔진을 띄우는 데 필요한 것(비밀키 포함). 저장하지 않는다.
#[derive(Clone)]
pub struct WgRuntimeConfig {
    pub id: String,
    pub priority: u32,
    pub private_key: [u8; 32],
    pub listen_port: Option<u16>,
    /// UDP를 묶을 주소. 기본 0.0.0.0. 시험에서는 127.0.0.1.
    pub bind_v4: Ipv4Addr,
    pub addresses: Vec<IpNet>,
    pub dns: SplitDns,
    /// 규칙표에 낼 접두사(0/0 판단을 마친 것).
    pub routes: Vec<IpNet>,
    pub peers: Vec<WgPeerRuntime>,
}

#[derive(Clone)]
pub struct WgPeerRuntime {
    pub public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub allowed_ips: Vec<IpNet>,
    /// 이름은 미리 풀어 둔다.
    pub endpoint: Option<SocketAddr>,
    pub persistent_keepalive: Option<u16>,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct WgDrops {
    pub malformed: u64,
    pub no_peer: u64,
    pub no_endpoint: u64,
    pub unknown_peer: u64,
    pub bad_source: u64,
    pub not_for_me: u64,
    /// 이 기기가 먼저 연 흐름의 응답이 아니라서 버린 것.
    pub unsolicited: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct WgPeerStatus {
    pub public_key: String,
    pub endpoint: Option<SocketAddr>,
    pub allowed_ips: Vec<IpNet>,
    pub last_handshake_secs: Option<u64>,
    pub tx_bytes: usize,
    pub rx_bytes: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct WgStatus {
    pub id: String,
    pub tun: String,
    pub listen_port: u16,
    pub addresses: Vec<IpNet>,
    pub routes: Vec<IpNet>,
    pub peers: Vec<WgPeerStatus>,
    pub drops: WgDrops,
}

struct Slot {
    public: [u8; 32],
    tunn: Tunn,
    index: u32,
    allowed: Vec<IpNet>,
    endpoint: Option<SocketAddr>,
}

struct State {
    secret: StaticSecret,
    public: PublicKey,
    peers: Vec<Slot>,
    addresses: Vec<IpNet>,
    conntrack: ConnTrack,
    drops: WgDrops,
    last_purge: Instant,
}

type Outs = Vec<(SocketAddr, Vec<u8>)>;

impl State {
    fn new(cfg: &WgRuntimeConfig) -> State {
        let secret = StaticSecret::from(cfg.private_key);
        let public = PublicKey::from(&secret);
        let peers = cfg
            .peers
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let index = (i as u32) + 1;
                Slot {
                    public: p.public_key,
                    tunn: Tunn::new(secret.clone(), PublicKey::from(p.public_key), p.preshared_key, p.persistent_keepalive, index, None),
                    index,
                    allowed: p.allowed_ips.clone(),
                    endpoint: p.endpoint,
                }
            })
            .collect();
        State {
            secret,
            public,
            peers,
            addresses: cfg.addresses.clone(),
            conntrack: ConnTrack::default(),
            drops: WgDrops::default(),
            last_purge: Instant::now(),
        }
    }

    /// 목적지에 맞는 피어(AllowedIPs 최장 일치).
    fn peer_for(&self, ip: IpAddr) -> Option<usize> {
        self.peers
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.allowed.iter().filter(|n| n.contains(&ip)).map(|n| n.prefix_len()).max().map(|l| (l, i)))
            .max_by_key(|(l, i)| (*l, usize::MAX - *i))
            .map(|(_, i)| i)
    }

    fn on_tun_packet(&mut self, pkt: &[u8], now: Instant, buf: &mut [u8]) -> Outs {
        let Some(info) = PacketInfo::parse(pkt) else {
            self.drops.malformed += 1;
            return vec![];
        };
        let Some(i) = self.peer_for(info.dst) else {
            self.drops.no_peer += 1;
            return vec![];
        };
        self.conntrack.record_outbound(&info, now);
        let slot = &mut self.peers[i];
        match slot.tunn.encapsulate(pkt, buf) {
            TunnResult::WriteToNetwork(b) => match slot.endpoint {
                Some(ep) => vec![(ep, b.to_vec())],
                None => {
                    self.drops.no_endpoint += 1;
                    vec![]
                }
            },
            TunnResult::Err(e) => {
                tracing::debug!(?e, "암호화 실패");
                vec![]
            }
            _ => vec![],
        }
    }

    fn identify(&self, data: &[u8]) -> Option<usize> {
        match Tunn::parse_incoming_packet(data).ok()? {
            Packet::HandshakeInit(init) => {
                let half = parse_handshake_anon(&self.secret, &self.public, &init).ok()?;
                self.peers.iter().position(|s| s.public == half.peer_static_public)
            }
            Packet::HandshakeResponse(r) => self.by_index(r.receiver_idx),
            Packet::PacketCookieReply(c) => self.by_index(c.receiver_idx),
            Packet::PacketData(d) => self.by_index(d.receiver_idx),
        }
    }

    fn by_index(&self, receiver_idx: u32) -> Option<usize> {
        self.peers.iter().position(|s| s.index == receiver_idx >> 8)
    }

    fn is_mine(&self, ip: IpAddr) -> bool {
        self.addresses.iter().any(|a| a.addr() == ip)
    }

    /// 받은 UDP 패킷. (보낼 것, 어댑터에 쓸 것)
    fn on_network(&mut self, from: SocketAddr, data: &[u8], now: Instant, buf: &mut [u8]) -> (Outs, Vec<Vec<u8>>) {
        let mut outs = vec![];
        let mut to_tun = vec![];
        let Some(i) = self.identify(data) else {
            self.drops.unknown_peer += 1;
            return (outs, to_tun);
        };
        let mut inner: Vec<(Vec<u8>, IpAddr)> = vec![];
        let mut ok = false;
        {
            let slot = &mut self.peers[i];
            let mut first = true;
            loop {
                let r = if first { slot.tunn.decapsulate(Some(from.ip()), data, buf) } else { slot.tunn.decapsulate(None, &[], buf) };
                first = false;
                match r {
                    TunnResult::WriteToNetwork(b) => {
                        ok = true;
                        outs.push((from, b.to_vec()));
                    }
                    TunnResult::WriteToTunnelV4(p, a) => {
                        ok = true;
                        inner.push((p.to_vec(), IpAddr::V4(a)));
                        break;
                    }
                    TunnResult::WriteToTunnelV6(p, a) => {
                        ok = true;
                        inner.push((p.to_vec(), IpAddr::V6(a)));
                        break;
                    }
                    TunnResult::Done => break,
                    TunnResult::Err(e) => {
                        tracing::debug!(?e, "복호화 실패");
                        break;
                    }
                }
            }
            if ok && slot.endpoint != Some(from) {
                tracing::debug!(%from, "피어 엔드포인트가 바뀌었습니다");
                slot.endpoint = Some(from);
            }
        }
        for (pkt, src) in inner {
            if !self.peers[i].allowed.iter().any(|n| n.contains(&src)) {
                self.drops.bad_source += 1;
                continue;
            }
            let Some(info) = PacketInfo::parse(&pkt) else {
                self.drops.malformed += 1;
                continue;
            };
            if !self.is_mine(info.dst) {
                self.drops.not_for_me += 1;
                continue;
            }
            if self.conntrack.is_reply(&info, now) {
                to_tun.push(pkt);
            } else {
                self.drops.unsolicited += 1;
            }
        }
        (outs, to_tun)
    }

    fn on_tick(&mut self, now: Instant, buf: &mut [u8]) -> Outs {
        let mut outs = vec![];
        for s in &mut self.peers {
            match s.tunn.update_timers(buf) {
                TunnResult::WriteToNetwork(b) => {
                    if let Some(ep) = s.endpoint {
                        outs.push((ep, b.to_vec()));
                    }
                }
                TunnResult::Err(e) => tracing::trace!(?e, "타이머"),
                _ => {}
            }
        }
        if now.duration_since(self.last_purge) > Duration::from_secs(10) {
            self.conntrack.purge(now);
            self.last_purge = now;
        }
        outs
    }
}

struct Shared {
    tun: Arc<dyn Tun>,
    v4: UdpSocket,
    v6: Option<UdpSocket>,
    listen_port: u16,
    state: Mutex<State>,
    stop: AtomicBool,
}

impl Shared {
    fn send(&self, outs: Outs) {
        for (to, b) in outs {
            let sock = match to {
                SocketAddr::V4(_) => Some(&self.v4),
                SocketAddr::V6(_) => self.v6.as_ref(),
            };
            if let Some(s) = sock {
                if let Err(e) = s.send_to(&b, to) {
                    tracing::trace!(%to, error = %e, "UDP 보내기 실패");
                }
            }
        }
    }

    fn write_tun(&self, pkts: Vec<Vec<u8>>) {
        for p in pkts {
            if let Err(e) = self.tun.write(&p) {
                tracing::debug!(error = %e, "어댑터 쓰기 실패");
            }
        }
    }
}

/// 표준 WireGuard 엔진 하나(가져온 `.conf` 하나).
pub struct WgEngine {
    id: String,
    priority: u32,
    routes: Vec<IpNet>,
    dns: SplitDns,
    shared: Arc<Shared>,
    threads: Mutex<Vec<std::thread::JoinHandle<()>>>,
    _os_tx: watch::Sender<u64>,
    os_rx: watch::Receiver<u64>,
}

impl WgEngine {
    pub fn start(cfg: WgRuntimeConfig, tun: Arc<dyn Tun>) -> io::Result<WgEngine> {
        let port = cfg.listen_port.unwrap_or(0);
        let v4 = UdpSocket::bind(SocketAddr::new(IpAddr::V4(cfg.bind_v4), port))?;
        v4.set_read_timeout(Some(READ_TIMEOUT))?;
        let listen_port = v4.local_addr()?.port();
        // IPv6 엔드포인트가 있을 때만 연다(포트는 OS가 고른다. 같은 포트의 이중 스택 충돌을 피한다).
        let v6 = if cfg.peers.iter().any(|p| matches!(p.endpoint, Some(SocketAddr::V6(_)))) {
            let s = UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0))?;
            s.set_read_timeout(Some(READ_TIMEOUT))?;
            Some(s)
        } else {
            None
        };
        let shared = Arc::new(Shared { tun, v4, v6, listen_port, state: Mutex::new(State::new(&cfg)), stop: AtomicBool::new(false) });
        tracing::info!(id = %cfg.id, port = listen_port, peers = cfg.peers.len(), "WireGuard 엔진 시작");

        let mut threads = vec![];
        let s = shared.clone();
        threads.push(std::thread::Builder::new().name("wg-tun".into()).spawn(move || tun_loop(s))?);
        let s = shared.clone();
        threads.push(std::thread::Builder::new().name("wg-udp4".into()).spawn(move || udp_loop(s, false))?);
        if shared.v6.is_some() {
            let s = shared.clone();
            threads.push(std::thread::Builder::new().name("wg-udp6".into()).spawn(move || udp_loop(s, true))?);
        }
        let s = shared.clone();
        threads.push(std::thread::Builder::new().name("wg-timer".into()).spawn(move || timer_loop(s))?);
        let (os_tx, os_rx) = watch::channel(0);
        Ok(WgEngine {
            id: cfg.id,
            priority: cfg.priority,
            routes: cfg.routes,
            dns: cfg.dns,
            shared,
            threads: Mutex::new(threads),
            _os_tx: os_tx,
            os_rx,
        })
    }

    pub fn listen_port(&self) -> u16 {
        self.shared.listen_port
    }

    pub fn wg_status(&self) -> WgStatus {
        let st = self.shared.state.lock().unwrap();
        WgStatus {
            id: self.id.clone(),
            tun: self.shared.tun.name().to_string(),
            listen_port: self.shared.listen_port,
            addresses: st.addresses.clone(),
            routes: self.routes.clone(),
            peers: st
                .peers
                .iter()
                .map(|s| {
                    let (hs, tx, rx, _, _) = s.tunn.stats();
                    WgPeerStatus {
                        public_key: crate::wireguard::conf::encode_key(&s.public),
                        endpoint: s.endpoint,
                        allowed_ips: s.allowed.clone(),
                        last_handshake_secs: hs.map(|d| d.as_secs()),
                        tx_bytes: tx,
                        rx_bytes: rx,
                    }
                })
                .collect(),
            drops: st.drops.clone(),
        }
    }
}

impl VpnEngine for WgEngine {
    fn id(&self) -> &str {
        &self.id
    }
    fn locked(&self) -> bool {
        false
    }
    fn priority(&self) -> u32 {
        self.priority
    }
    fn claims(&self) -> Vec<Claim> {
        self.routes.iter().map(|p| Claim { prefix: *p, direct: false }).collect()
    }
    fn desired_os(&self) -> DesiredOs {
        DesiredOs { addresses: self.shared.state.lock().unwrap().addresses.clone(), dns: self.dns.clone(), ..Default::default() }
    }
    fn os_changes(&self) -> watch::Receiver<u64> {
        self.os_rx.clone()
    }
    fn status(&self) -> serde_json::Value {
        serde_json::to_value(self.wg_status()).unwrap_or_default()
    }
    fn stop(&self) {
        if self.shared.stop.swap(true, Ordering::Relaxed) {
            return;
        }
        self.shared.tun.close();
        let threads: Vec<_> = self.threads.lock().unwrap().drain(..).collect();
        for t in threads {
            let _ = t.join();
        }
        tracing::info!(id = %self.id, "WireGuard 엔진 정지");
    }
}

impl Drop for WgEngine {
    fn drop(&mut self) {
        self.stop();
    }
}

fn tun_loop(s: Arc<Shared>) {
    let mut pkt = vec![0u8; BUF];
    let mut buf = vec![0u8; BUF];
    while !s.stop.load(Ordering::Relaxed) {
        match s.tun.read(&mut pkt, READ_TIMEOUT) {
            Ok(Some(n)) => {
                let outs = s.state.lock().unwrap().on_tun_packet(&pkt[..n], Instant::now(), &mut buf);
                s.send(outs);
            }
            Ok(None) => {}
            Err(e) => {
                if !s.stop.load(Ordering::Relaxed) {
                    tracing::error!(error = %e, "어댑터 읽기 실패, 읽기를 멈춥니다");
                }
                return;
            }
        }
    }
}

fn udp_loop(s: Arc<Shared>, v6: bool) {
    let mut data = vec![0u8; BUF];
    let mut buf = vec![0u8; BUF];
    let sock = if v6 { s.v6.as_ref().expect("v6 소켓") } else { &s.v4 };
    while !s.stop.load(Ordering::Relaxed) {
        let (n, from) = match sock.recv_from(&mut data) {
            Ok(v) => v,
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted) => continue,
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
            Err(e) => {
                tracing::error!(error = %e, "UDP 받기 실패");
                std::thread::sleep(READ_TIMEOUT);
                continue;
            }
        };
        let (outs, to_tun) = s.state.lock().unwrap().on_network(from, &data[..n], Instant::now(), &mut buf);
        s.send(outs);
        s.write_tun(to_tun);
    }
}

fn timer_loop(s: Arc<Shared>) {
    let mut buf = vec![0u8; BUF];
    while !s.stop.load(Ordering::Relaxed) {
        let outs = s.state.lock().unwrap().on_tick(Instant::now(), &mut buf);
        s.send(outs);
        std::thread::sleep(TICK);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use engine_mesh::packet::build as tp;
    use platform::fake::FakeTun;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn keypair(seed: u8) -> ([u8; 32], [u8; 32]) {
        let sk = [seed; 32];
        let pk = PublicKey::from(&StaticSecret::from(sk)).to_bytes();
        (sk, pk)
    }

    fn cfg(id: &str, sk: [u8; 32], addr: &str, peer: [u8; 32], allowed: &[&str], ep: Option<SocketAddr>, psk: Option<[u8; 32]>) -> WgRuntimeConfig {
        WgRuntimeConfig {
            id: id.into(),
            priority: 0,
            private_key: sk,
            listen_port: None,
            bind_v4: Ipv4Addr::LOCALHOST,
            addresses: vec![net(addr)],
            dns: SplitDns::default(),
            routes: allowed.iter().map(|a| net(a)).collect(),
            peers: vec![WgPeerRuntime {
                public_key: peer,
                preshared_key: psk,
                allowed_ips: allowed.iter().map(|a| net(a)).collect(),
                endpoint: ep,
                persistent_keepalive: None,
            }],
        }
    }

    /// 두 엔진을 루프백 UDP로 붙여 실제 핸드셰이크와 데이터 왕복을 본다. 서버 쪽은 응답만 받는 기본 거부도 본다.
    #[test]
    fn two_engines_exchange_packets_and_drop_unsolicited() {
        let (a_sk, a_pk) = keypair(1);
        let (b_sk, b_pk) = keypair(2);
        let psk = [9u8; 32];
        // B(서버 역할)를 먼저 띄워 포트를 안다. B는 A의 엔드포인트를 모른다(로밍으로 배운다).
        let (b_tun, b_os) = FakeTun::pair("b");
        let b = WgEngine::start(cfg("wg:b", b_sk, "10.9.0.1/32", a_pk, &["10.9.0.2/32"], None, Some(psk)), Arc::new(b_tun)).unwrap();
        let b_ep = SocketAddr::from((Ipv4Addr::LOCALHOST, b.listen_port()));
        let (a_tun, a_os) = FakeTun::pair("a");
        let a = WgEngine::start(cfg("wg:a", a_sk, "10.9.0.2/32", b_pk, &["10.9.0.0/24"], Some(b_ep), Some(psk)), Arc::new(a_tun)).unwrap();

        let t = Duration::from_secs(5);
        // A → B: B는 새 연결이라 버린다(B 쪽에서 본 기본 거부). 대신 핸드셰이크는 맺어진다.
        a_os.inject(tp::udp4("10.9.0.2", 5000, "10.9.0.1", 53));
        std::thread::sleep(Duration::from_millis(300));
        // B → A: B가 먼저 보낸 흐름이 아니므로 A도 받은 응답만 들인다. 먼저 A가 보낸 흐름의 응답을 B가 보내게 한다.
        b_os.inject(tp::udp4("10.9.0.1", 53, "10.9.0.2", 5000));
        let got = a_os.take(t).expect("A가 응답을 받아야 한다");
        let info = PacketInfo::parse(&got).unwrap();
        assert_eq!((info.src, info.dst), ("10.9.0.1".parse().unwrap(), "10.9.0.2".parse().unwrap()));
        // B로 들어간 A의 첫 패킷은 B가 먼저 연 흐름이 아니므로 어댑터에 쓰이지 않았다.
        assert!(b_os.take(Duration::from_millis(200)).is_none());
        assert!(b.wg_status().drops.unsolicited >= 1);
        // A가 먼저 연 흐름이 아닌 것은 A도 버린다.
        b_os.inject(tp::udp4("10.9.0.1", 53, "10.9.0.2", 6000));
        assert!(a_os.take(Duration::from_millis(300)).is_none());
        assert!(a.wg_status().drops.unsolicited >= 1);
        // 상태: 핸드셰이크가 있고, B는 A의 엔드포인트를 배웠다.
        assert!(a.wg_status().peers[0].last_handshake_secs.is_some());
        assert!(b.wg_status().peers[0].endpoint.is_some());
        // 규칙 밖 목적지는 피어가 없어 버린다.
        a_os.inject(tp::udp4("10.9.0.2", 5000, "192.0.2.1", 53));
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(a.wg_status().drops.no_peer, 1);
        a.stop();
        b.stop();
        assert!(a_os.is_closed() && b_os.is_closed());
    }

    #[test]
    fn longest_allowed_match_picks_peer() {
        let (sk, _) = keypair(3);
        let (_, p1) = keypair(4);
        let (_, p2) = keypair(5);
        let mut c = cfg("wg:x", sk, "10.0.0.2/32", p1, &["10.0.0.0/8"], None, None);
        c.peers.push(WgPeerRuntime { public_key: p2, preshared_key: None, allowed_ips: vec![net("10.1.0.0/16")], endpoint: None, persistent_keepalive: Some(25) });
        let st = State::new(&c);
        assert_eq!(st.peer_for("10.1.2.3".parse().unwrap()), Some(1));
        assert_eq!(st.peer_for("10.2.0.1".parse().unwrap()), Some(0));
        assert_eq!(st.peer_for("192.0.2.1".parse().unwrap()), None);
    }
}
