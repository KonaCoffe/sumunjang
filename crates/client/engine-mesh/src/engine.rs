//! 엔진 런타임: boringtun `Tunn`을 피어마다 하나 두고, 어댑터·UDP·중계 사이에서 패킷을 옮긴다.
//!
//! 스레드/작업
//! - 어댑터 읽기 스레드: 어댑터 → 경로 선택 → 암호화 → UDP/중계
//! - UDP 읽기 스레드: UDP → (STUN 응답이면 기록) → 복호화 → AllowedIPs·패킷 필터 → 어댑터
//! - 중계 이벤트 작업: 중계 → 복호화 → 어댑터
//! - 타이머 작업(250ms): WireGuard 타이머, 경로 상태, 출구 피어 생존 판정, 출구 경로표 재계산
//! - STUN 작업(30초): 공인 엔드포인트를 알아내 [`Engine::endpoints`]로 알린다
//!
//! 상태는 [`State`] 하나에 두고 짧게 잠근다. 실제 보내기는 잠금을 푼 뒤에 한다.
//! OS 경로·DNS·방화벽은 엔진이 직접 바꾸지 않는다. 바뀌어야 하면 [`Engine::os_changes`] 값을 올리고,
//! 호출자(`mesh-agent`)가 [`Engine::desired_os`]를 읽어 `platform`으로 적용한다.

use crate::egress::{EgressPlan, ExitPeers};
use crate::filter::{ConnTrack, PacketFilter};
use crate::netmap::{peer_configs, split_dns, Destination, PeerConfig, Router};
use crate::packet::PacketInfo;
use crate::path::{Health, PathState, Target, HANDSHAKE_FRESH};
use crate::relay::{self, RelayEvent, RelayHandle};
use crate::stun;
use boringtun::noise::handshake::parse_handshake_anon;
use boringtun::noise::{Packet, Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use ipnet::IpNet;
use mesh_proto::control::{DeviceId, EndpointUpdate, NetMap, RelayNode};
use mesh_proto::keys::NodeKey;
use mesh_proto::policy::{EgressGrant, EgressRoute};
use platform::{FirewallRules, Route, SplitDns, Tun};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

const BUF: usize = 65_536 + 256;
const TICK: Duration = Duration::from_millis(250);
const STUN_INTERVAL: Duration = Duration::from_secs(30);
const EXIT_PROBE_INTERVAL: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Clone)]
pub struct EngineConfig {
    /// 노드 개인키(Curve25519). 비밀 저장소에서 읽어 넘긴다.
    pub private_key: [u8; 32],
    /// 중계 인증용 기기 토큰.
    pub device_token: String,
    /// WireGuard UDP 포트. 0이면 OS가 고른다.
    pub listen_port: u16,
    /// UDP를 묶을 주소. 기본 0.0.0.0. 시험에서는 127.0.0.1.
    pub bind_addr: IpAddr,
}

impl EngineConfig {
    pub fn new(private_key: [u8; 32], device_token: String) -> Self {
        Self { private_key, device_token, listen_port: 0, bind_addr: IpAddr::from([0, 0, 0, 0]) }
    }
}

/// 공개키 계산.
pub fn public_key(private_key: &[u8; 32]) -> NodeKey {
    NodeKey(PublicKey::from(&StaticSecret::from(*private_key)).to_bytes())
}

/// 새 노드 개인키.
pub fn generate_private_key() -> [u8; 32] {
    rand::random()
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct DropCounters {
    pub malformed: u64,
    pub no_route: u64,
    pub unknown_peer: u64,
    pub bad_source: u64,
    pub not_for_me: u64,
    pub filtered: u64,
    /// 버린 것이 아니라 출구·서브넷 노드로서 어댑터에 넘긴(전달한) 패킷 수.
    pub forwarded: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeerStatus {
    pub device_id: DeviceId,
    pub name: String,
    pub node_key: String,
    pub addresses: Vec<IpNet>,
    pub online: bool,
    pub up: bool,
    pub path: String,
    pub last_handshake_secs: Option<u64>,
    pub tx_bytes: usize,
    pub rx_bytes: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct EngineStatus {
    pub netmap_version: u64,
    pub tun: String,
    pub listen_port: u16,
    pub endpoints: Vec<SocketAddr>,
    pub relay: Option<String>,
    pub relay_connected: bool,
    pub peers: Vec<PeerStatus>,
    pub egress: EgressPlan,
    pub drops: DropCounters,
}

/// OS에 있어야 할 상태.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DesiredOs {
    pub addresses: Vec<IpNet>,
    pub routes: BTreeSet<Route>,
    pub dns: SplitDns,
    pub firewall: FirewallRules,
    /// 이 기기가 출구 노드일 때 OS에서 전달·SNAT를 허용할 (출발, 목적지) 조합.
    /// 적용은 출구 노드 역할 모듈(`mesh-gateway`)이 한다. 엔진은 같은 조합으로 어댑터에 넘길 패킷을 먼저 거른다.
    pub gateway: Vec<EgressGrant>,
}

struct PeerSlot {
    cfg: PeerConfig,
    tunn: Tunn,
    path: PathState,
    health: Health,
    last_probe: Option<Instant>,
}

impl PeerSlot {
    fn handshake_age(&self) -> Option<Duration> {
        self.tunn.time_since_last_handshake()
    }
}

#[derive(Debug, Clone, Copy)]
enum Source {
    Udp(SocketAddr),
    Relay(NodeKey),
}

enum Out {
    Udp(SocketAddr, Vec<u8>),
    Relay(NodeKey, Vec<u8>),
}

#[derive(Default)]
struct StunState {
    pending: HashMap<stun::TxId, Instant>,
    mapped: Option<SocketAddr>,
}

struct State {
    secret: StaticSecret,
    public: PublicKey,
    peers: HashMap<NodeKey, PeerSlot>,
    by_index: HashMap<u32, NodeKey>,
    next_index: u32,
    self_addrs: Vec<IpNet>,
    egress_routes: Vec<EgressRoute>,
    egress_grants: Vec<EgressGrant>,
    exit_up: BTreeMap<DeviceId, bool>,
    router: Router,
    filter: PacketFilter,
    conntrack: ConnTrack,
    dns: SplitDns,
    relays: Vec<RelayNode>,
    netmap_version: u64,
    stun: StunState,
    lan: Option<SocketAddr>,
    drops: DropCounters,
    last_purge: Option<Instant>,
}

fn targets_to_outs(targets: &[Target], key: NodeKey, bytes: &[u8], outs: &mut Vec<Out>) {
    for t in targets {
        outs.push(match t {
            Target::Udp(a) => Out::Udp(*a, bytes.to_vec()),
            Target::Relay => Out::Relay(key, bytes.to_vec()),
        });
    }
}

fn now_unix() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

impl State {
    fn new(private_key: [u8; 32]) -> Self {
        let secret = StaticSecret::from(private_key);
        let public = PublicKey::from(&secret);
        Self {
            secret,
            public,
            peers: HashMap::new(),
            by_index: HashMap::new(),
            next_index: 1,
            self_addrs: vec![],
            egress_routes: vec![],
            egress_grants: vec![],
            exit_up: BTreeMap::new(),
            router: Router::default(),
            filter: PacketFilter::default(),
            conntrack: ConnTrack::default(),
            dns: SplitDns::default(),
            relays: vec![],
            netmap_version: 0,
            stun: StunState::default(),
            lan: None,
            drops: DropCounters::default(),
            last_purge: None,
        }
    }

    fn new_tunn(&mut self, cfg: &PeerConfig) -> (Tunn, u32) {
        let index = self.next_index;
        self.next_index = (self.next_index + 1) & 0x00ff_ffff;
        if self.next_index == 0 {
            self.next_index = 1;
        }
        let tunn = Tunn::new(self.secret.clone(), PublicKey::from(cfg.key.0), None, cfg.keepalive, index, None);
        (tunn, index)
    }

    /// NetMap을 반영한다. OS 상태가 바뀌면 true.
    fn apply_netmap(&mut self, map: &NetMap, now: Instant) -> bool {
        let before = self.desired_os();
        let cfgs = peer_configs(map, now_unix());
        let wanted: BTreeSet<NodeKey> = cfgs.iter().map(|c| c.key).collect();
        self.peers.retain(|k, _| wanted.contains(k));
        self.by_index.retain(|_, k| wanted.contains(k));
        for cfg in cfgs {
            let recreate = match self.peers.get(&cfg.key) {
                None => true,
                Some(s) => s.cfg.keepalive != cfg.keepalive,
            };
            if recreate {
                let (tunn, index) = self.new_tunn(&cfg);
                self.by_index.retain(|_, k| *k != cfg.key);
                self.by_index.insert(index, cfg.key);
                let path = PathState::new(cfg.endpoints.clone(), now);
                self.peers.insert(cfg.key, PeerSlot { cfg, tunn, path, health: Health::default(), last_probe: None });
            } else if let Some(s) = self.peers.get_mut(&cfg.key) {
                s.path.set_endpoints(cfg.endpoints.clone(), now);
                s.cfg = cfg;
            }
        }
        self.self_addrs = map.self_node.addresses.clone();
        self.egress_routes = map.egress_routes.clone();
        self.egress_grants = map.egress_grants.clone();
        self.filter = PacketFilter::new(map.packet_filter.clone());
        self.dns = split_dns(&map.dns);
        self.relays = map.relays.clone();
        self.netmap_version = map.version;
        self.exit_up = self.compute_exit_up(now);
        self.rebuild_router();
        self.desired_os() != before
    }

    fn compute_exit_up(&mut self, now: Instant) -> BTreeMap<DeviceId, bool> {
        let candidates = EgressPlan::candidates(&self.egress_routes);
        let mut out = BTreeMap::new();
        for s in self.peers.values_mut() {
            if candidates.contains(&s.cfg.device_id) {
                let age = s.handshake_age();
                out.insert(s.cfg.device_id.clone(), s.health.is_up(s.cfg.online, age, now));
            }
        }
        out
    }

    fn rebuild_router(&mut self) {
        let peers: Vec<PeerConfig> = {
            let mut v: Vec<PeerConfig> = self.peers.values().map(|s| s.cfg.clone()).collect();
            v.sort_by(|a, b| a.device_id.cmp(&b.device_id));
            v
        };
        let exits: ExitPeers = self.exit_up.clone();
        let plan = EgressPlan::compute(&self.egress_routes, &exits);
        let egress_prefixes = self.egress_routes.iter().flat_map(|r| r.prefixes.iter().map(|p| p.trunc())).collect();
        self.router = Router::new(self.self_addrs.clone(), peers, egress_prefixes, plan);
    }

    fn desired_os(&self) -> DesiredOs {
        DesiredOs {
            addresses: self.self_addrs.clone(),
            routes: self.router.routes(),
            dns: self.dns.clone(),
            firewall: self.router.firewall(),
            gateway: self.egress_grants.clone(),
        }
    }

    fn on_tun_packet(&mut self, pkt: &[u8], now: Instant, relay_up: bool, buf: &mut [u8]) -> Vec<Out> {
        let mut outs = vec![];
        let Some(info) = PacketInfo::parse(pkt) else {
            self.drops.malformed += 1;
            return outs;
        };
        let Some(key) = self.router.peer_for(info.dst) else {
            self.drops.no_route += 1;
            return outs;
        };
        let Some(slot) = self.peers.get_mut(&key) else {
            self.drops.no_route += 1;
            return outs;
        };
        self.conntrack.record_outbound(&info, now);
        let age = slot.handshake_age();
        slot.health.on_tx(age, now);
        match slot.tunn.encapsulate(pkt, buf) {
            TunnResult::WriteToNetwork(b) => targets_to_outs(&slot.path.targets(relay_up), key, b, &mut outs),
            TunnResult::Err(e) => tracing::debug!(peer = %slot.cfg.name, ?e, "암호화 실패"),
            _ => {}
        }
        outs
    }

    fn identify(&self, src: Source, data: &[u8]) -> Option<NodeKey> {
        match src {
            Source::Relay(k) => self.peers.contains_key(&k).then_some(k),
            Source::Udp(_) => match Tunn::parse_incoming_packet(data).ok()? {
                Packet::HandshakeInit(init) => {
                    let half = parse_handshake_anon(&self.secret, &self.public, &init).ok()?;
                    let k = NodeKey(half.peer_static_public);
                    self.peers.contains_key(&k).then_some(k)
                }
                Packet::HandshakeResponse(r) => self.by_index.get(&(r.receiver_idx >> 8)).copied(),
                Packet::PacketCookieReply(c) => self.by_index.get(&(c.receiver_idx >> 8)).copied(),
                Packet::PacketData(d) => self.by_index.get(&(d.receiver_idx >> 8)).copied(),
            },
        }
    }

    /// 네트워크에서 받은 WireGuard 패킷. (보낼 것, 어댑터에 쓸 것)
    fn on_network(&mut self, src: Source, data: &[u8], now: Instant, buf: &mut [u8]) -> (Vec<Out>, Vec<Vec<u8>>) {
        let mut outs = vec![];
        let mut to_tun = vec![];
        let Some(key) = self.identify(src, data) else {
            self.drops.unknown_peer += 1;
            return (outs, to_tun);
        };
        let slot = self.peers.get_mut(&key).expect("identify는 있는 피어만 돌려준다");
        let src_ip = match src {
            Source::Udp(a) => Some(a.ip()),
            Source::Relay(_) => None,
        };
        let mut inner: Vec<(Vec<u8>, IpAddr)> = vec![];
        let mut ok = false;
        let mut first = true;
        loop {
            let r = if first { slot.tunn.decapsulate(src_ip, data, buf) } else { slot.tunn.decapsulate(None, &[], buf) };
            first = false;
            match r {
                TunnResult::WriteToNetwork(b) => {
                    ok = true;
                    // 응답과 대기열 패킷은 받은 길로 돌려보낸다.
                    outs.push(match src {
                        Source::Udp(a) => Out::Udp(a, b.to_vec()),
                        Source::Relay(k) => Out::Relay(k, b.to_vec()),
                    });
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
                TunnResult::Done => {
                    ok |= Tunn::parse_incoming_packet(data).is_ok();
                    break;
                }
                TunnResult::Err(e) => {
                    tracing::debug!(peer = %slot.cfg.name, ?e, "복호화 실패");
                    break;
                }
            }
        }
        if ok {
            if let Source::Udp(a) = src {
                slot.path.on_direct_rx(a, now);
            }
        }
        for (pkt, src_addr) in inner {
            if !self.router.accepts_from(&slot.cfg, src_addr) {
                self.drops.bad_source += 1;
                continue;
            }
            let Some(info) = PacketInfo::parse(&pkt) else {
                self.drops.malformed += 1;
                continue;
            };
            if !self.router.is_self(info.dst) {
                // 출구 노드 역할: 서버가 준 (출발 기기, 목적지) 조합만 어댑터로 넘긴다. 나머지 전달·SNAT는 OS가 한다.
                // 서브넷 라우터 역할: 접근 규칙이 이 기기 뒤의 서브넷을 목적지로 열어 둔 흐름만 넘긴다.
                // 출발지는 위에서 그 피어의 메시 주소로 확인했으므로 다른 기기를 흉내 낼 수 없다.
                let granted = EgressGrant::find(&self.egress_grants, info.src, info.dst).is_some();
                if granted || self.filter.matches(&info) {
                    self.drops.forwarded += 1;
                    to_tun.push(pkt);
                } else {
                    self.drops.not_for_me += 1;
                }
                continue;
            }
            if self.filter.check(&info, &mut self.conntrack, now).allowed() {
                to_tun.push(pkt);
            } else {
                self.drops.filtered += 1;
            }
        }
        (outs, to_tun)
    }

    /// 타이머. (보낼 것, OS 상태가 바뀌었나)
    fn on_tick(&mut self, now: Instant, relay_up: bool, buf: &mut [u8]) -> (Vec<Out>, bool) {
        let mut outs = vec![];
        let candidates = EgressPlan::candidates(&self.egress_routes);
        for (key, s) in self.peers.iter_mut() {
            s.path.tick(now);
            match s.tunn.update_timers(buf) {
                TunnResult::WriteToNetwork(b) => targets_to_outs(&s.path.targets(relay_up), *key, b, &mut outs),
                TunnResult::Err(e) => tracing::trace!(peer = %s.cfg.name, ?e, "타이머"),
                _ => {}
            }
            // 출구 후보는 쓰지 않을 때도 핸드셰이크로 살아 있는지 본다(장애 감지와 복구).
            let fresh = s.handshake_age().is_some_and(|a| a < HANDSHAKE_FRESH - Duration::from_secs(30));
            let due = s.last_probe.is_none_or(|t| now.duration_since(t) >= EXIT_PROBE_INTERVAL);
            if candidates.contains(&s.cfg.device_id) && s.cfg.online && !fresh && due {
                s.last_probe = Some(now);
                let age = s.handshake_age();
                s.health.on_tx(age, now);
                if let TunnResult::WriteToNetwork(b) = s.tunn.format_handshake_initiation(buf, false) {
                    targets_to_outs(&s.path.targets(relay_up), *key, b, &mut outs);
                }
            }
        }
        if self.last_purge.is_none_or(|t| now.duration_since(t) > Duration::from_secs(10)) {
            self.conntrack.purge(now);
            self.last_purge = Some(now);
        }
        let up = self.compute_exit_up(now);
        let mut changed = false;
        if up != self.exit_up {
            tracing::info!(?up, "출구 피어 상태가 바뀌었습니다");
            let before = self.desired_os();
            self.exit_up = up;
            self.rebuild_router();
            changed = self.desired_os() != before;
        }
        (outs, changed)
    }

    fn status(&self, tun: &str, listen_port: u16, relay: Option<(&str, bool)>) -> EngineStatus {
        let mut peers: Vec<PeerStatus> = self
            .peers
            .values()
            .map(|s| {
                let (_, tx, rx, _, _) = s.tunn.stats();
                PeerStatus {
                    device_id: s.cfg.device_id.clone(),
                    name: s.cfg.name.clone(),
                    node_key: s.cfg.key.to_base64(),
                    addresses: s.cfg.addresses.clone(),
                    online: s.cfg.online,
                    up: self.exit_up.get(&s.cfg.device_id).copied().unwrap_or(s.cfg.online),
                    path: s.path.describe(),
                    last_handshake_secs: s.handshake_age().map(|d| d.as_secs()),
                    tx_bytes: tx,
                    rx_bytes: rx,
                }
            })
            .collect();
        peers.sort_by(|a, b| a.name.cmp(&b.name));
        EngineStatus {
            netmap_version: self.netmap_version,
            tun: tun.to_string(),
            listen_port,
            endpoints: self.endpoints(listen_port),
            relay: relay.map(|(u, _)| u.to_string()),
            relay_connected: relay.is_some_and(|(_, c)| c),
            peers,
            egress: self.router.plan().clone(),
            drops: self.drops.clone(),
        }
    }

    fn endpoints(&self, _port: u16) -> Vec<SocketAddr> {
        let mut v: Vec<SocketAddr> = self.lan.into_iter().chain(self.stun.mapped).collect();
        v.dedup();
        v
    }
}

struct Shared {
    tun: Arc<dyn Tun>,
    udp: UdpSocket,
    listen_port: u16,
    node_key: NodeKey,
    device_token: String,
    state: Mutex<State>,
    relay: Mutex<Option<RelayHandle>>,
    relay_events: mpsc::UnboundedSender<RelayEvent>,
    stop: AtomicBool,
    os_gen: watch::Sender<u64>,
    endpoints_tx: watch::Sender<EndpointUpdate>,
}

impl Shared {
    fn relay_up(&self) -> bool {
        self.relay.lock().unwrap().as_ref().is_some_and(|r| r.is_connected())
    }

    fn send(&self, outs: Vec<Out>) {
        if outs.is_empty() {
            return;
        }
        let relay = self.relay.lock().unwrap();
        for o in outs {
            match o {
                Out::Udp(a, b) => {
                    if let Err(e) = self.udp.send_to(&b, a) {
                        tracing::trace!(%a, error = %e, "UDP 보내기 실패");
                    }
                }
                Out::Relay(k, b) => {
                    if let Some(r) = relay.as_ref() {
                        r.send(k, b);
                    }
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

    fn bump_os(&self) {
        self.os_gen.send_modify(|g| *g += 1);
    }

    fn publish_endpoints(&self) {
        let st = self.state.lock().unwrap();
        let upd = EndpointUpdate { endpoints: st.endpoints(self.listen_port), home_relay: st.relays.first().map(|r| r.id) };
        drop(st);
        self.endpoints_tx.send_if_modified(|cur| {
            if *cur != upd {
                *cur = upd;
                true
            } else {
                false
            }
        });
    }

    /// 중계 대상이 바뀌었으면 다시 붙는다(첫 중계 노드를 집 중계로 쓴다).
    fn sync_relay(&self) {
        let want = self.state.lock().unwrap().relays.first().map(|r| r.url.clone());
        let mut cur = self.relay.lock().unwrap();
        if cur.as_ref().map(|r| r.url.clone()) == want {
            return;
        }
        *cur = want.map(|url| relay::spawn(url, self.node_key, self.device_token.clone(), self.relay_events.clone()));
    }
}

pub struct Engine {
    shared: Arc<Shared>,
    threads: Mutex<Vec<std::thread::JoinHandle<()>>>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    os_rx: watch::Receiver<u64>,
    endpoints_rx: watch::Receiver<EndpointUpdate>,
}

impl Engine {
    /// 엔진을 띄운다. tokio 런타임 안에서 불러야 한다.
    pub fn start(cfg: EngineConfig, tun: Arc<dyn Tun>) -> io::Result<Engine> {
        let udp = UdpSocket::bind(SocketAddr::new(cfg.bind_addr, cfg.listen_port))?;
        udp.set_read_timeout(Some(READ_TIMEOUT))?;
        let listen_port = udp.local_addr()?.port();
        let (os_gen, os_rx) = watch::channel(0u64);
        let (endpoints_tx, endpoints_rx) = watch::channel(EndpointUpdate { endpoints: vec![], home_relay: None });
        let (relay_events, mut relay_rx) = mpsc::unbounded_channel();
        let shared = Arc::new(Shared {
            tun,
            udp,
            listen_port,
            node_key: public_key(&cfg.private_key),
            device_token: cfg.device_token,
            state: Mutex::new(State::new(cfg.private_key)),
            relay: Mutex::new(None),
            relay_events,
            stop: AtomicBool::new(false),
            os_gen,
            endpoints_tx,
        });
        tracing::info!(key = %shared.node_key.short(), port = listen_port, tun = shared.tun.name(), "엔진 시작");

        let mut threads = vec![];
        let s = shared.clone();
        threads.push(std::thread::Builder::new().name("mesh-tun".into()).spawn(move || tun_loop(s))?);
        let s = shared.clone();
        threads.push(std::thread::Builder::new().name("mesh-udp".into()).spawn(move || udp_loop(s))?);

        let mut tasks = vec![];
        let s = shared.clone();
        tasks.push(tokio::spawn(async move {
            let mut buf = vec![0u8; BUF];
            while let Some(ev) = relay_rx.recv().await {
                match ev {
                    RelayEvent::Recv { src, packet } => {
                        let (outs, to_tun) = s.state.lock().unwrap().on_network(Source::Relay(src), &packet, Instant::now(), &mut buf);
                        s.send(outs);
                        s.write_tun(to_tun);
                    }
                    RelayEvent::PeerGone(k) => tracing::debug!(peer = %k.short(), "중계에서 피어가 떠났습니다"),
                }
            }
        }));
        let s = shared.clone();
        tasks.push(tokio::spawn(async move {
            let mut buf = vec![0u8; BUF];
            let mut iv = tokio::time::interval(TICK);
            loop {
                iv.tick().await;
                let relay_up = s.relay_up();
                let (outs, changed) = s.state.lock().unwrap().on_tick(Instant::now(), relay_up, &mut buf);
                s.send(outs);
                if changed {
                    s.bump_os();
                }
            }
        }));
        let s = shared.clone();
        tasks.push(tokio::spawn(async move {
            let mut iv = tokio::time::interval(STUN_INTERVAL);
            loop {
                iv.tick().await;
                stun_round(&s).await;
            }
        }));
        Ok(Engine { shared, threads: Mutex::new(threads), tasks: Mutex::new(tasks), os_rx, endpoints_rx })
    }

    pub fn node_key(&self) -> NodeKey {
        self.shared.node_key
    }

    pub fn listen_port(&self) -> u16 {
        self.shared.listen_port
    }

    pub fn tun_name(&self) -> String {
        self.shared.tun.name().to_string()
    }

    /// NetMap을 반영한다. OS 상태가 바뀌면 [`Engine::os_changes`]가 올라간다.
    pub fn apply_netmap(&self, map: &NetMap) {
        let changed = self.shared.state.lock().unwrap().apply_netmap(map, Instant::now());
        self.shared.sync_relay();
        self.shared.publish_endpoints();
        if changed {
            self.shared.bump_os();
        }
    }

    pub fn desired_os(&self) -> DesiredOs {
        self.shared.state.lock().unwrap().desired_os()
    }

    /// OS 상태가 바뀔 때마다 올라가는 값.
    pub fn os_changes(&self) -> watch::Receiver<u64> {
        self.os_rx.clone()
    }

    /// 서버에 보고할 엔드포인트.
    pub fn endpoints(&self) -> watch::Receiver<EndpointUpdate> {
        self.endpoints_rx.clone()
    }

    pub fn status(&self) -> EngineStatus {
        let relay = self.shared.relay.lock().unwrap();
        let r = relay.as_ref().map(|r| (r.url.as_str(), r.is_connected()));
        self.shared.state.lock().unwrap().status(self.shared.tun.name(), self.shared.listen_port, r)
    }

    pub fn whereis(&self, ip: IpAddr) -> Destination {
        self.shared.state.lock().unwrap().router.lookup(ip)
    }

    /// 멈춘다. 어댑터를 닫으므로 OS가 어댑터와 그 경로를 지운다. 여러 번 불러도 된다.
    pub fn stop(&self) {
        if self.shared.stop.swap(true, Ordering::Relaxed) {
            return;
        }
        self.shared.tun.close();
        for t in self.tasks.lock().unwrap().drain(..) {
            t.abort();
        }
        *self.shared.relay.lock().unwrap() = None;
        let threads: Vec<_> = self.threads.lock().unwrap().drain(..).collect();
        for t in threads {
            let _ = t.join();
        }
        tracing::info!("엔진 정지");
    }
}

impl Drop for Engine {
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
                let relay_up = s.relay_up();
                let outs = s.state.lock().unwrap().on_tun_packet(&pkt[..n], Instant::now(), relay_up, &mut buf);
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

fn udp_loop(s: Arc<Shared>) {
    let mut data = vec![0u8; BUF];
    let mut buf = vec![0u8; BUF];
    while !s.stop.load(Ordering::Relaxed) {
        let (n, from) = match s.udp.recv_from(&mut data) {
            Ok(v) => v,
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted) => continue,
            // Windows는 앞서 보낸 곳이 닫혀 있으면 ConnectionReset을 돌려준다. 무시한다.
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
            Err(e) => {
                tracing::error!(error = %e, "UDP 받기 실패");
                std::thread::sleep(READ_TIMEOUT);
                continue;
            }
        };
        let d = &data[..n];
        if stun::is_stun(d) {
            on_stun(&s, d);
            continue;
        }
        let (outs, to_tun) = s.state.lock().unwrap().on_network(Source::Udp(from), d, Instant::now(), &mut buf);
        s.send(outs);
        s.write_tun(to_tun);
    }
}

fn on_stun(s: &Shared, d: &[u8]) {
    let Some((tx, addr)) = stun::parse_binding_response(d) else { return };
    {
        let mut st = s.state.lock().unwrap();
        if st.stun.pending.remove(&tx).is_none() {
            return;
        }
        if st.stun.mapped != Some(addr) {
            tracing::info!(%addr, "STUN으로 공인 엔드포인트를 알아냈습니다");
        }
        st.stun.mapped = Some(addr);
    }
    s.publish_endpoints();
}

/// 기본 경로 쪽 지역 주소(패킷은 보내지 않는다).
fn local_ip() -> Option<IpAddr> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("192.0.2.1:9").ok()?;
    let ip = sock.local_addr().ok()?.ip();
    (!ip.is_unspecified() && !ip.is_loopback()).then_some(ip)
}

async fn stun_round(s: &Arc<Shared>) {
    let (servers, now) = {
        let mut st = s.state.lock().unwrap();
        let now = Instant::now();
        st.stun.pending.retain(|_, t| now.duration_since(*t) < STUN_INTERVAL);
        let servers: Vec<String> = st.relays.iter().filter_map(|r| r.stun.clone()).collect();
        (servers, now)
    };
    let lan = local_ip().map(|ip| SocketAddr::new(ip, s.listen_port));
    s.state.lock().unwrap().lan = lan;
    for server in servers {
        let addrs = match tokio::net::lookup_host(server.as_str()).await {
            Ok(a) => a.filter(|a| a.is_ipv4()).collect::<Vec<_>>(),
            Err(e) => {
                tracing::debug!(%server, error = %e, "STUN 서버 이름 풀이 실패");
                continue;
            }
        };
        for a in addrs.into_iter().take(1) {
            let tx: stun::TxId = rand::random();
            s.state.lock().unwrap().stun.pending.insert(tx, now);
            let _ = s.udp.send_to(&stun::binding_request(tx), a);
        }
    }
    s.publish_endpoints();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netmap::tests::{map, net, peer};
    use crate::packet::build;

    fn state_with(key: u8, m: &NetMap) -> State {
        let mut st = State::new([key; 32]);
        st.apply_netmap(m, Instant::now());
        st
    }

    #[test]
    fn apply_netmap_reports_os_changes_and_keeps_sessions() {
        let m = map(vec![peer("a", 2, "100.64.0.2/32", &[])]);
        let mut st = State::new([1; 32]);
        assert!(st.apply_netmap(&m, Instant::now()), "처음에는 바뀜");
        let idx_before: Vec<u32> = st.by_index.keys().copied().collect();
        let mut m2 = m.clone();
        m2.version = 2;
        m2.peers[0].endpoints = vec!["203.0.113.1:41641".parse().unwrap()];
        assert!(!st.apply_netmap(&m2, Instant::now()), "엔드포인트만 바뀌면 OS 상태는 같다");
        assert_eq!(st.by_index.keys().copied().collect::<Vec<_>>(), idx_before, "피어 세션을 다시 만들지 않는다");
        m2.peers.clear();
        assert!(st.apply_netmap(&m2, Instant::now()));
        assert!(st.peers.is_empty() && st.by_index.is_empty());
    }

    #[test]
    fn outbound_without_route_is_dropped() {
        let mut st = state_with(1, &map(vec![peer("a", 2, "100.64.0.2/32", &[])]));
        let mut buf = vec![0u8; BUF];
        let outs = st.on_tun_packet(&build::icmp4("100.64.0.1", "8.8.8.8"), Instant::now(), true, &mut buf);
        assert!(outs.is_empty());
        assert_eq!(st.drops.no_route, 1);
        // 메시 피어로는 핸드셰이크가 나간다(엔드포인트가 없으니 중계로)
        let outs = st.on_tun_packet(&build::icmp4("100.64.0.1", "100.64.0.2"), Instant::now(), true, &mut buf);
        assert!(matches!(outs.as_slice(), [Out::Relay(k, b)] if *k == NodeKey([2; 32]) && b.len() == 148));
    }

    /// 두 상태 기계를 메모리로 이어 핸드셰이크와 필터까지 확인한다.
    #[test]
    fn two_states_handshake_and_filter() {
        let a_priv = [11u8; 32];
        let b_priv = [22u8; 32];
        let a_key = public_key(&a_priv);
        let b_key = public_key(&b_priv);
        let mk = |me: &str, my_key: NodeKey, my_ip: &str, other: &str, other_key: NodeKey, other_ip: &str| {
            let mut m = map(vec![]);
            m.self_node.device_id = me.into();
            m.self_node.node_key = my_key;
            m.self_node.addresses = vec![net(my_ip)];
            let mut p = peer(other, 0, other_ip, &[]);
            p.node.node_key = other_key;
            m.peers = vec![p];
            m
        };
        let ma = mk("a", a_key, "100.64.0.1/32", "b", b_key, "100.64.0.2/32");
        let mut mb = mk("b", b_key, "100.64.0.2/32", "a", a_key, "100.64.0.1/32");
        // b는 a에서 오는 TCP 22만 허용
        mb.packet_filter = vec![mesh_proto::policy::FilterRule {
            src: vec![net("100.64.0.1/32")],
            dst: vec![net("100.64.0.2/32")],
            proto: mesh_proto::policy::Proto::Tcp,
            ports: vec![mesh_proto::policy::PortRange::single(22)],
        }];
        let now = Instant::now();
        let mut a = State::new(a_priv);
        a.apply_netmap(&ma, now);
        let mut b = State::new(b_priv);
        b.apply_netmap(&mb, now);
        let mut buf = vec![0u8; BUF];

        // 메모리 중계: Out::Relay(dst, bytes)를 상대에게 Source::Relay(보낸 쪽)로 넘긴다.
        fn pump(from_key: NodeKey, outs: Vec<Out>, to: &mut State, buf: &mut [u8]) -> (Vec<Out>, Vec<Vec<u8>>) {
            let mut all_out = vec![];
            let mut all_tun = vec![];
            for o in outs {
                if let Out::Relay(_, bytes) = o {
                    let (o2, t2) = to.on_network(Source::Relay(from_key), &bytes, Instant::now(), buf);
                    all_out.extend(o2);
                    all_tun.extend(t2);
                }
            }
            (all_out, all_tun)
        }

        let ssh = build::tcp4("100.64.0.1", 50000, "100.64.0.2", 22);
        let init = a.on_tun_packet(&ssh, now, true, &mut buf);
        let (resp, t) = pump(a_key, init, &mut b, &mut buf);
        assert!(t.is_empty());
        let (queued, t) = pump(b_key, resp, &mut a, &mut buf); // a: 응답 처리 → 대기 패킷 전송
        assert!(t.is_empty());
        let (_, delivered) = pump(a_key, queued, &mut b, &mut buf);
        assert_eq!(delivered, vec![ssh.clone()], "허용된 SSH는 b의 어댑터에 도착");

        // 허용되지 않은 포트는 버린다
        let http = build::tcp4("100.64.0.1", 50001, "100.64.0.2", 80);
        let outs = a.on_tun_packet(&http, now, true, &mut buf);
        let (_, delivered) = pump(a_key, outs, &mut b, &mut buf);
        assert!(delivered.is_empty());
        assert_eq!(b.drops.filtered, 1);

        // b의 응답은 a의 필터가 비어 있어도(기본 거부) 연결 추적으로 통과
        let reply = build::tcp4("100.64.0.2", 22, "100.64.0.1", 50000);
        let outs = b.on_tun_packet(&reply, now, true, &mut buf);
        let (_, delivered) = pump(b_key, outs, &mut a, &mut buf);
        assert_eq!(delivered, vec![reply]);
        // b가 먼저 거는 연결은 a가 막는다
        let unsolicited = build::tcp4("100.64.0.2", 40000, "100.64.0.1", 22);
        let outs = b.on_tun_packet(&unsolicited, now, true, &mut buf);
        let (_, delivered) = pump(b_key, outs, &mut a, &mut buf);
        assert!(delivered.is_empty());

        // 출발지 위조: b가 자기 AllowedIPs 밖 주소로 보내면 a가 버린다
        let spoof = build::tcp4("100.64.0.9", 22, "100.64.0.1", 50000);
        let slot = b.peers.get_mut(&a_key).unwrap();
        let TunnResult::WriteToNetwork(bytes) = slot.tunn.encapsulate(&spoof, &mut buf) else { panic!() };
        let bytes = bytes.to_vec();
        let (_, delivered) = a.on_network(Source::Relay(b_key), &bytes, now, &mut buf);
        assert!(delivered.is_empty());
        assert_eq!(a.drops.bad_source, 1);
    }

    #[test]
    fn exit_failure_switches_plan_and_reports_os_change() {
        use mesh_proto::policy::OnFailure;
        let mut m = map(vec![peer("gw", 2, "100.64.0.2/32", &["203.0.113.0/24"])]);
        m.egress_routes = vec![EgressRoute {
            rule_id: "cust".into(),
            priority: 10,
            prefixes: vec![net("203.0.113.0/24")],
            via: vec!["gw".into()],
            on_failure: OnFailure::Block,
            locked: true,
        }];
        let t0 = Instant::now();
        let mut st = State::new([1; 32]);
        st.apply_netmap(&m, t0);
        assert!(st.desired_os().routes.contains(&Route::tun(net("203.0.113.0/24"))));
        let mut buf = vec![0u8; BUF];
        // 탐침 핸드셰이크를 보내지만 응답이 없다
        let (outs, changed) = st.on_tick(t0, true, &mut buf);
        assert!(!outs.is_empty() && !changed);
        let (_, changed) = st.on_tick(t0 + Duration::from_secs(16), true, &mut buf);
        assert!(changed, "핸드셰이크 실패 → block으로 전환");
        let os = st.desired_os();
        assert!(os.routes.contains(&Route::blackhole(net("203.0.113.0/24"))));
        assert_eq!(os.firewall.block, vec![net("203.0.113.0/24")]);
        let outs = st.on_tun_packet(&build::icmp4("100.64.0.1", "203.0.113.5"), t0, true, &mut buf);
        assert!(outs.is_empty(), "차단된 목적지는 어느 피어로도 보내지 않는다");

        // 서버가 오프라인이라고 알려도 같은 결과
        let mut st = State::new([1; 32]);
        m.peers[0].online = false;
        st.apply_netmap(&m, t0);
        assert!(st.desired_os().routes.contains(&Route::blackhole(net("203.0.113.0/24"))));
    }

    /// 출구 노드는 서버가 준 (출발 기기, 목적지) 조합만 어댑터로 넘기고 나머지는 버린다.
    #[test]
    fn exit_node_forwards_only_granted_pairs() {
        use mesh_proto::policy::OnFailure;
        let (a_priv, b_priv) = ([31u8; 32], [32u8; 32]);
        let (a_key, b_key) = (public_key(&a_priv), public_key(&b_priv));
        // a: 일반 기기. 203.0.113.0/24는 출구 b로.
        let mut ma = map(vec![]);
        ma.self_node.device_id = "a".into();
        ma.self_node.node_key = a_key;
        ma.self_node.addresses = vec![net("100.64.0.1/32")];
        let mut pb = peer("b", 0, "100.64.0.2/32", &["203.0.113.0/24"]);
        pb.node.node_key = b_key;
        ma.peers = vec![pb];
        ma.egress_routes = vec![EgressRoute {
            rule_id: "cust".into(),
            priority: 10,
            prefixes: vec![net("203.0.113.0/24")],
            via: vec!["b".into()],
            on_failure: OnFailure::Block,
            locked: true,
        }];
        // b: 출구 노드. a → 203.0.113.0/24만 허용.
        let mut mb = map(vec![]);
        mb.self_node.device_id = "b".into();
        mb.self_node.node_key = b_key;
        mb.self_node.addresses = vec![net("100.64.0.2/32")];
        let mut pa = peer("a", 0, "100.64.0.1/32", &[]);
        pa.node.node_key = a_key;
        mb.peers = vec![pa];
        mb.egress_grants = vec![EgressGrant {
            rule_id: "cust".into(),
            src: vec![net("100.64.0.1/32")],
            dst: vec![net("203.0.113.0/24")],
            snat: true,
        }];
        let now = Instant::now();
        let mut a = State::new(a_priv);
        a.apply_netmap(&ma, now);
        let mut b = State::new(b_priv);
        b.apply_netmap(&mb, now);
        assert_eq!(b.desired_os().gateway, mb.egress_grants, "OS 쪽 전달 규칙에 쓸 조합");
        let mut buf = vec![0u8; BUF];
        let pump = |outs: Vec<Out>, from: NodeKey, to: &mut State, buf: &mut [u8]| {
            let mut o = vec![];
            let mut t = vec![];
            for out in outs {
                if let Out::Relay(_, bytes) = out {
                    let (o2, t2) = to.on_network(Source::Relay(from), &bytes, Instant::now(), buf);
                    o.extend(o2);
                    t.extend(t2);
                }
            }
            (o, t)
        };
        let pkt = build::icmp4("100.64.0.1", "203.0.113.5");
        let init = a.on_tun_packet(&pkt, now, true, &mut buf);
        let (resp, _) = pump(init, a_key, &mut b, &mut buf);
        let (queued, _) = pump(resp, b_key, &mut a, &mut buf);
        let (_, delivered) = pump(queued, a_key, &mut b, &mut buf);
        assert_eq!(delivered, vec![pkt], "허용된 조합은 출구 노드의 어댑터로 넘어간다");
        assert_eq!(b.drops.forwarded, 1);

        // 허용 밖 목적지는 a가 억지로 보내도 b가 버린다(범용 프록시가 되지 않는다).
        let other = build::icmp4("100.64.0.1", "198.51.100.7");
        let slot = a.peers.get_mut(&b_key).unwrap();
        let TunnResult::WriteToNetwork(bytes) = slot.tunn.encapsulate(&other, &mut buf) else { panic!() };
        let bytes = bytes.to_vec();
        let (_, delivered) = b.on_network(Source::Relay(a_key), &bytes, now, &mut buf);
        assert!(delivered.is_empty());
        assert_eq!(b.drops.not_for_me, 1);
    }
}
