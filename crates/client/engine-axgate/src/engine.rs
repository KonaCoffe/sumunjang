//! AXGate 엔진 런타임.
//!
//! 순서: 로그인(HTTPS, Setup URL) → 터널 TCP(+TLS) → 등록(type 0) → 하트비트 → 터널 안 DHCP → 연결됨.
//! 연결된 뒤에는 어댑터 몫(`platform::Tun`)에서 읽은 IPv4 패킷을 이더넷 프레임으로 싸서 데이터(type 4)로 보내고,
//! 받은 프레임에서 IPv4를 꺼내 어댑터에 쓴다. ARP 요청(내 주소)에는 답하고, DHCP 응답은 임대 갱신에 쓴다.
//!
//! - **기본 거부**: 들어오는 패킷은 목적지가 내 주소이고 **이 기기가 먼저 연 흐름의 응답**일 때만 어댑터에 쓴다(연결 추적).
//! - **0/0을 내지 않는다**: 규칙표에는 프로필 경로, DHCP 경로(옵션 121), 같은 서브넷만 낸다. 0/0과 /1은 빠진다.
//! - **전역 DNS를 바꾸지 않는다**: 도메인이 있을 때만 split DNS.
//! - 로그인 거절은 다시 시도하지 않는다. 터널이 끊긴 것은 `reconnect_count`만큼 다시 시도한다.
//!
//! 미검증(실제 게이트웨이로 확인하지 않음): 등록·하트비트·탈퇴의 정확한 순서와 응답, 버전 5 키 재료,
//! 이더넷 목적지 MAC(DHCP는 브로드캐스트로 보낸다), 데이터 외 메시지의 본문 유무.

use crate::auth::{sign_in, AuthError};
use crate::crypto::{convert_key, svpn_key, TunnelCipher};
use crate::dhcp::{self, Lease, MsgType};
use crate::profile::Profile;
use crate::tls::{client_config, server_name, TlsPolicy};
use crate::wire::{self, Codec, Header};
use crate::Secret;
use engine_mesh::filter::ConnTrack;
use engine_mesh::packet::PacketInfo;
use engine_mesh::snat::Snat;
use ipnet::{IpNet, Ipv4Net};
use platform::{DnsDomain, SplitDns, Tun};
use serde::Serialize;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};

const STEP_TIMEOUT: Duration = Duration::from_secs(15);
const DHCP_RETRY: Duration = Duration::from_secs(4);
const DHCP_TRIES: u32 = 4;
const TUN_QUEUE: usize = 1024;
const READ_TIMEOUT: Duration = Duration::from_millis(300);
const BUF: usize = 65_536;
/// 임대 시간 상한(무기한 임대 0xffffffff도 시각 계산이 넘치지 않게).
const MAX_LEASE_SECS: u64 = 10 * 365 * 24 * 3600;

/// 엔진을 띄우는 데 필요한 것(비밀 포함). 저장하지 않는다.
pub struct AxgateRuntime {
    /// `axgate:<이름>`.
    pub id: String,
    pub priority: u32,
    pub profile: Profile,
    pub password: Secret,
    pub vpn_key: Secret,
    /// 비 TLS 터널의 고정 키(**미검증**). TLS 터널이면 쓰지 않는다.
    pub tunnel_key: Option<Vec<u8>>,
    pub tls: TlsPolicy,
}

impl Drop for AxgateRuntime {
    fn drop(&mut self) {
        if let Some(k) = &mut self.tunnel_key {
            k.fill(0);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    SigningIn,
    Tunneling,
    Dhcp,
    Connected,
    Reconnecting,
    Failed,
    Stopped,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct Drops {
    /// 주소를 받기 전에 어댑터에서 온 것.
    pub no_address: u64,
    /// IPv4가 아닌 것(터널은 이더타입 0800만 나른다).
    pub not_ipv4: u64,
    /// 나가는 패킷의 출발지가 내 주소가 아니고 바꿀 수도 없었던 것(SNAT 표가 가득 참).
    pub bad_source: u64,
    /// 목적지가 내 주소가 아닌 것.
    pub not_for_me: u64,
    /// 이 기기가 먼저 연 흐름의 응답이 아니라서 버린 것(기본 거부).
    pub unsolicited: u64,
    pub malformed: u64,
    pub unknown_message: u64,
    pub queue_full: u64,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct Counters {
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub heartbeats_sent: u64,
    pub heartbeats_received: u64,
    pub arp_replies: u64,
    pub reconnects: u64,
    /// 출발지를 터널 주소로 바꿔 보낸 패킷 수(OS가 다른 어댑터 주소를 고른 경우).
    pub snat_rewritten: u64,
    pub drops: Drops,
}

#[derive(Debug, Clone, Serialize)]
pub struct AxgateStatus {
    pub id: String,
    pub phase: Phase,
    pub last_error: Option<String>,
    pub server: String,
    pub tls_tunnel: bool,
    pub client_mac: String,
    pub server_mac: Option<String>,
    pub address: Option<Ipv4Net>,
    pub gateway: Option<Ipv4Addr>,
    pub dns_servers: Vec<IpAddr>,
    pub dns_domains: Vec<String>,
    /// 규칙표에 내는 접두사.
    pub routes: Vec<IpNet>,
    pub lease_remaining_secs: Option<u64>,
    pub connected_secs: Option<u64>,
    pub counters: Counters,
}

#[derive(Default)]
struct Net {
    address: Option<Ipv4Net>,
    gateway: Option<Ipv4Addr>,
    dns_servers: Vec<IpAddr>,
    dns_domains: Vec<String>,
    routes: Vec<IpNet>,
}

struct St {
    phase: Phase,
    last_error: Option<String>,
    server_mac: Option<[u8; 6]>,
    net: Net,
    lease_until: Option<Instant>,
    connected_at: Option<Instant>,
    counters: Counters,
    conntrack: ConnTrack,
    /// 출발지 바꾸기. 어댑터 하나에 메시 주소와 터널 주소가 함께 붙어 OS가 메시 주소를 출발지로 고를 수 있다.
    snat: Option<Snat>,
}

struct Shared {
    id: String,
    priority: u32,
    server: String,
    tls_tunnel: bool,
    client_mac: [u8; 6],
    tun: Arc<dyn Tun>,
    state: Mutex<St>,
    stop: AtomicBool,
    os_tx: watch::Sender<u64>,
}

impl Shared {
    fn bump_os(&self) {
        self.os_tx.send_modify(|v| *v += 1);
    }

    fn set_phase(&self, p: Phase) {
        self.state.lock().unwrap().phase = p;
    }

    fn clear_net(&self) {
        let had = {
            let mut st = self.state.lock().unwrap();
            let had = st.net.address.is_some();
            st.net = Net::default();
            st.lease_until = None;
            st.connected_at = None;
            st.server_mac = None;
            had
        };
        if had {
            self.bump_os();
        }
    }
}

/// AXGate 게이트웨이 하나에 붙는 엔진.
pub struct AxgateEngine {
    shared: Arc<Shared>,
    stop_tx: watch::Sender<bool>,
    done: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    tun_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
    os_rx: watch::Receiver<u64>,
}

impl AxgateEngine {
    /// 엔진을 띄운다(tokio 런타임 안에서 불러야 한다). 연결은 뒤에서 진행되고 [`AxgateEngine::status`]로 본다.
    pub fn start(rt: AxgateRuntime, tun: Arc<dyn Tun>) -> io::Result<AxgateEngine> {
        rt.profile.validate().map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let client_mac = rt.profile.mac().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "가상 MAC이 없습니다"))?;
        if !rt.profile.tls_tunnel && rt.tunnel_key.is_none() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "TLS가 아닌 터널은 터널 키가 필요합니다"));
        }
        let handle = tokio::runtime::Handle::try_current().map_err(io::Error::other)?;
        let (os_tx, os_rx) = watch::channel(0);
        let shared = Arc::new(Shared {
            id: rt.id.clone(),
            priority: rt.priority,
            server: format!("{}:{}", rt.profile.host, rt.profile.port),
            tls_tunnel: rt.profile.tls_tunnel,
            client_mac,
            tun,
            state: Mutex::new(St {
                phase: Phase::SigningIn,
                last_error: None,
                server_mac: None,
                net: Net::default(),
                lease_until: None,
                connected_at: None,
                counters: Counters::default(),
                conntrack: ConnTrack::default(),
                snat: None,
            }),
            stop: AtomicBool::new(false),
            os_tx,
        });
        let (tun_tx, tun_rx) = mpsc::channel(TUN_QUEUE);
        let s = shared.clone();
        let tun_thread = std::thread::Builder::new().name("axgate-tun".into()).spawn(move || tun_loop(s, tun_tx))?;
        let (stop_tx, stop_rx) = watch::channel(false);
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let s = shared.clone();
        handle.spawn(async move {
            run(s, rt, stop_rx, tun_rx).await;
            let _ = done_tx.send(());
        });
        tracing::info!(id = %shared.id, server = %shared.server, "AXGate 엔진 시작");
        Ok(AxgateEngine { shared, stop_tx, done: Mutex::new(Some(done_rx)), tun_thread: Mutex::new(Some(tun_thread)), os_rx })
    }

    pub fn id(&self) -> &str {
        &self.shared.id
    }

    pub fn priority(&self) -> u32 {
        self.shared.priority
    }

    /// 규칙표에 낼 접두사(연결됐을 때만).
    pub fn claims(&self) -> Vec<IpNet> {
        let st = self.shared.state.lock().unwrap();
        if st.net.address.is_some() {
            st.net.routes.clone()
        } else {
            vec![]
        }
    }

    /// 어댑터 주소(받은 주소 /32).
    pub fn addresses(&self) -> Vec<IpNet> {
        let st = self.shared.state.lock().unwrap();
        st.net.address.map(|a| IpNet::V4(Ipv4Net::new(a.addr(), 32).expect("/32"))).into_iter().collect()
    }

    /// 도메인이 있을 때만 그 도메인을 터널 DNS로 보낸다.
    pub fn split_dns(&self) -> SplitDns {
        let st = self.shared.state.lock().unwrap();
        if st.net.address.is_none() || st.net.dns_servers.is_empty() {
            return SplitDns::default();
        }
        SplitDns {
            domains: st.net.dns_domains.iter().map(|d| DnsDomain { domain: d.clone(), nameservers: st.net.dns_servers.clone() }).collect(),
        }
    }

    pub fn os_changes(&self) -> watch::Receiver<u64> {
        self.os_rx.clone()
    }

    pub fn phase(&self) -> Phase {
        self.shared.state.lock().unwrap().phase
    }

    pub fn status(&self) -> AxgateStatus {
        let st = self.shared.state.lock().unwrap();
        let now = Instant::now();
        AxgateStatus {
            id: self.shared.id.clone(),
            phase: st.phase,
            last_error: st.last_error.clone(),
            server: self.shared.server.clone(),
            tls_tunnel: self.shared.tls_tunnel,
            client_mac: wire::format_mac(&self.shared.client_mac),
            server_mac: st.server_mac.as_ref().map(wire::format_mac),
            address: st.net.address,
            gateway: st.net.gateway,
            dns_servers: st.net.dns_servers.clone(),
            dns_domains: st.net.dns_domains.clone(),
            routes: if st.net.address.is_some() { st.net.routes.clone() } else { vec![] },
            lease_remaining_secs: st.lease_until.map(|t| t.saturating_duration_since(now).as_secs()),
            connected_secs: st.connected_at.map(|t| now.duration_since(t).as_secs()),
            counters: st.counters.clone(),
        }
    }

    /// 멈춘다: DHCP release와 탈퇴(type 1)를 보내고 터널을 닫는다. 막히는 호출이다(최대 몇 초). 여러 번 불러도 된다.
    pub fn stop(&self) {
        if self.shared.stop.swap(true, Ordering::Relaxed) {
            return;
        }
        let _ = self.stop_tx.send(true);
        if let Some(rx) = self.done.lock().unwrap().take() {
            let _ = rx.recv_timeout(Duration::from_secs(5));
        }
        self.shared.tun.close();
        if let Some(t) = self.tun_thread.lock().unwrap().take() {
            let _ = t.join();
        }
        tracing::info!(id = %self.shared.id, "AXGate 엔진 정지");
    }
}

impl Drop for AxgateEngine {
    fn drop(&mut self) {
        // 런타임 스레드에서 버려질 수 있으므로 기다리지 않고 알리기만 한다.
        if !self.shared.stop.swap(true, Ordering::Relaxed) {
            let _ = self.stop_tx.send(true);
            self.shared.tun.close();
        }
    }
}

/// 어댑터가 닫힐 때까지 읽는다. 멈출 때는 [`AxgateEngine::stop`]이 세션 정리(release·탈퇴)를 기다린 뒤 어댑터를 닫는다.
fn tun_loop(s: Arc<Shared>, tx: mpsc::Sender<Vec<u8>>) {
    let mut buf = vec![0u8; BUF];
    loop {
        match s.tun.read(&mut buf, READ_TIMEOUT) {
            Ok(Some(n)) => match tx.try_send(buf[..n].to_vec()) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => s.state.lock().unwrap().counters.drops.queue_full += 1,
                Err(mpsc::error::TrySendError::Closed(_)) => return,
            },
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

/// 세션이 끝난 이유.
enum End {
    /// 멈추라는 요청.
    Stopped,
    /// 다시 시도하지 않는다(로그인 거절, 설정 오류).
    Fatal(String),
    /// 다시 시도할 수 있다(끊김, 시간 초과).
    Retry(String),
}

async fn run(sh: Arc<Shared>, rt: AxgateRuntime, mut stop: watch::Receiver<bool>, mut tun_rx: mpsc::Receiver<Vec<u8>>) {
    let mut tries = 0u32;
    loop {
        let r = session(&sh, &rt, &mut stop, &mut tun_rx).await;
        sh.clear_net();
        let msg = match r {
            End::Stopped => {
                sh.set_phase(Phase::Stopped);
                return;
            }
            End::Fatal(m) => {
                tracing::warn!(id = %sh.id, error = %m, "AXGate 연결 실패(다시 시도하지 않음)");
                let mut st = sh.state.lock().unwrap();
                st.phase = Phase::Failed;
                st.last_error = Some(m);
                return;
            }
            End::Retry(m) => m,
        };
        tracing::warn!(id = %sh.id, error = %msg, "AXGate 터널이 끊겼습니다");
        if tries >= rt.profile.reconnect_count {
            let mut st = sh.state.lock().unwrap();
            st.phase = Phase::Failed;
            st.last_error = Some(msg);
            return;
        }
        tries += 1;
        {
            let mut st = sh.state.lock().unwrap();
            st.phase = Phase::Reconnecting;
            st.last_error = Some(msg);
            st.counters.reconnects += 1;
        }
        let wait = Duration::from_secs(rt.profile.reconnect_secs.max(1) as u64);
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = stop.changed() => { sh.set_phase(Phase::Stopped); return; }
        }
    }
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// `fut`를 기다리되 멈춤 요청과 시간 제한을 함께 본다.
async fn step<T, E: std::fmt::Display>(stop: &mut watch::Receiver<bool>, what: &str, fut: impl std::future::Future<Output = Result<T, E>>) -> Result<T, End> {
    if *stop.borrow() {
        return Err(End::Stopped);
    }
    tokio::select! {
        r = tokio::time::timeout(STEP_TIMEOUT, fut) => match r {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(e)) => Err(End::Retry(format!("{what}: {e}"))),
            Err(_) => Err(End::Retry(format!("{what}: 시간 초과"))),
        },
        _ = stop.changed() => Err(End::Stopped),
    }
}

fn ciphers(rt: &AxgateRuntime, key: &[u8]) -> Result<Codec, End> {
    let p = &rt.profile;
    let e = TunnelCipher::aes(p.encryption.bits(), key).map_err(End::Fatal)?;
    let t = TunnelCipher::aes(p.transport.bits(), key).map_err(End::Fatal)?;
    Ok(Codec::ciphered(e, t))
}

async fn session(sh: &Arc<Shared>, rt: &AxgateRuntime, stop: &mut watch::Receiver<bool>, tun_rx: &mut mpsc::Receiver<Vec<u8>>) -> End {
    match session_inner(sh, rt, stop, tun_rx).await {
        Ok(()) => End::Stopped,
        Err(e) => e,
    }
}

async fn session_inner(sh: &Arc<Shared>, rt: &AxgateRuntime, stop: &mut watch::Receiver<bool>, tun_rx: &mut mpsc::Receiver<Vec<u8>>) -> Result<(), End> {
    let p = &rt.profile;
    // 1. 로그인. 거절은 다시 시도하지 않는다.
    sh.set_phase(Phase::SigningIn);
    let target = p.sign_in_target().map_err(End::Fatal)?;
    let signed = tokio::select! {
        r = sign_in(&target, &rt.tls, &p.username, &rt.password, STEP_TIMEOUT) => r,
        _ = stop.changed() => return Err(End::Stopped),
    };
    match signed {
        Ok(_sid) => tracing::info!(id = %sh.id, user = %p.username, "AXGate 로그인 성공"),
        Err(AuthError::Refused(r)) => return Err(End::Fatal(r.to_string())),
        Err(AuthError::Other(m)) => return Err(End::Retry(format!("로그인: {m}"))),
    }

    // 2. 터널 연결.
    sh.set_phase(Phase::Tunneling);
    let tcp = step(stop, "터널 TCP 연결", TcpStream::connect((p.host.as_str(), p.port))).await?;
    let _ = tcp.set_nodelay(true);
    let mut stream: Box<dyn Stream> = if p.tls_tunnel {
        let mut cfg = client_config(&rt.tls).map_err(End::Fatal)?;
        cfg.alpn_protocols.clear();
        let name = server_name(&p.host).map_err(End::Fatal)?;
        let tls = step(stop, "터널 TLS", tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(name, tcp)).await?;
        Box::new(tls)
    } else {
        Box::new(tcp)
    };
    let mut codec = if p.tls_tunnel {
        Codec::plain()
    } else {
        ciphers(rt, rt.tunnel_key.as_deref().ok_or_else(|| End::Fatal("터널 키가 없습니다".into()))?)?
    };

    // 3. 등록.
    let mac = sh.client_mac;
    let h2 = [mac[2], mac[3], mac[4], mac[5]];
    let h3 = convert_key(rt.vpn_key.expose());
    let sub = match (p.tls_tunnel, p.tunnel_version) {
        (true, _) => wire::SUB_ENROLL_TLS,
        (false, 5) => wire::SUB_ENROLL_V5,
        _ => wire::SUB_ENROLL_V4,
    };
    let mut enroll = Header::new(wire::T_ENROLL, sub, h2, h3);
    if p.tunnel_version == 5 {
        enroll.size = rand::random();
    }
    step(stop, "등록", stream.write_all(&codec.encode(&enroll, &[]))).await?;
    let (resp, _) = step(stop, "등록 응답", codec.read_frame(&mut stream)).await?;
    if resp.ty != wire::T_ENROLL {
        return Err(End::Retry(format!("등록 응답이 아닙니다(type {}, subtype {})", resp.ty, resp.sub)));
    }
    let server_mac = wire::server_mac(resp.h2);
    sh.state.lock().unwrap().server_mac = Some(server_mac);
    if p.tunnel_version == 5 && !p.tls_tunnel {
        // 미검증: 응답의 2..4(등록 난수 자리)와 12..16바이트를 SHA-256한 값이 세션 키 데이터라고 본다.
        let rb = resp.encode();
        let material = [&rb[2..4], &rb[12..16]].concat();
        codec = ciphers(rt, &svpn_key(&material))?;
    }
    tracing::info!(id = %sh.id, server_mac = %wire::format_mac(&server_mac), "AXGate 터널 등록");

    // 받기는 따로 돈다(프레임 읽기는 취소에 안전하지 않다).
    let (mut rd, mut wr) = tokio::io::split(stream);
    let (frame_tx, mut frame_rx) = mpsc::channel::<io::Result<(Header, Vec<u8>)>>(256);
    let rcodec = codec.clone();
    let reader = tokio::spawn(async move {
        loop {
            let r = rcodec.read_frame(&mut rd).await;
            let fail = r.is_err();
            if frame_tx.send(r).await.is_err() || fail {
                return;
            }
        }
    });
    let mut link = Link { sh: sh.clone(), codec, h2, h3, server_mac, wr: &mut wr, pending: vec![] };
    let r = link.main_loop(rt, stop, tun_rx, &mut frame_rx).await;
    reader.abort();
    let _ = wr.shutdown().await;
    r
}

/// DHCP 상태.
enum Dhcp {
    Selecting { xid: u32, sent: Instant, tries: u32 },
    Requesting { xid: u32, offer: Lease, sent: Instant, tries: u32 },
    Bound { lease: Lease, t1: Instant, expires: Instant },
    Renewing { xid: u32, lease: Lease, sent: Instant, expires: Instant },
}

impl Dhcp {
    fn bound(&self) -> Option<&Lease> {
        match self {
            Dhcp::Bound { lease, .. } | Dhcp::Renewing { lease, .. } => Some(lease),
            _ => None,
        }
    }
}

struct Link<'a, W: AsyncWrite + Unpin> {
    sh: Arc<Shared>,
    codec: Codec,
    h2: [u8; 4],
    h3: u32,
    server_mac: [u8; 6],
    wr: &'a mut W,
    /// 보낼 ARP 응답.
    pending: Vec<Vec<u8>>,
}

fn io_end(what: &str, e: io::Error) -> End {
    End::Retry(format!("{what}: {e}"))
}

impl<W: AsyncWrite + Unpin> Link<'_, W> {
    async fn send(&mut self, ty: u8, sub: u8, body: &[u8]) -> Result<(), End> {
        let mut h = Header::new(ty, sub, self.h2, self.h3);
        if ty == wire::T_DATA {
            h.size = body.len() as u16;
        }
        let bytes = self.codec.encode(&h, body);
        self.wr.write_all(&bytes).await.map_err(|e| io_end("보내기", e))
    }

    async fn heartbeat(&mut self) -> Result<(), End> {
        self.send(wire::T_HEARTBEAT, wire::SUB_HEARTBEAT, &[]).await?;
        self.sh.state.lock().unwrap().counters.heartbeats_sent += 1;
        Ok(())
    }

    /// 이더넷 프레임 하나를 데이터로 보낸다.
    async fn send_frame(&mut self, dst: [u8; 6], ethertype: u16, payload: &[u8]) -> Result<(), End> {
        let f = wire::eth_frame(dst, self.sh.client_mac, ethertype, payload);
        if f.len() > wire::MAX_BODY {
            self.sh.state.lock().unwrap().counters.drops.malformed += 1;
            return Ok(());
        }
        self.send(wire::T_DATA, wire::SUB_DATA, &f).await
    }

    /// 아직 주소가 없을 때의 DHCP(브로드캐스트).
    async fn send_dhcp_broadcast(&mut self, m: &dhcp::Message) -> Result<(), End> {
        let ip = wire::udp4(Ipv4Addr::UNSPECIFIED, dhcp::CLIENT_PORT, Ipv4Addr::BROADCAST, dhcp::SERVER_PORT, &m.encode());
        self.send_frame(wire::BROADCAST, wire::ETHERTYPE_IPV4, &ip).await
    }

    /// 주소가 있을 때의 DHCP(서버로 유니캐스트).
    async fn send_dhcp_unicast(&mut self, m: &dhcp::Message, me: Ipv4Addr, server: Ipv4Addr) -> Result<(), End> {
        let ip = wire::udp4(me, dhcp::CLIENT_PORT, server, dhcp::SERVER_PORT, &m.encode());
        let dst = self.server_mac;
        self.send_frame(dst, wire::ETHERTYPE_IPV4, &ip).await
    }

    fn apply_lease(&self, p: &Profile, lease: &Lease) {
        let addr = Ipv4Net::new(lease.address, lease.prefix_len.min(32)).unwrap_or_else(|_| Ipv4Net::from(lease.address));
        let mut routes: Vec<IpNet> = p.routes.iter().map(|r| r.trunc()).collect();
        if p.use_dhcp_routes {
            routes.extend(lease.routes.iter().map(|r| IpNet::V4(r.trunc())));
            if let Some(s) = lease.subnet() {
                routes.push(IpNet::V4(s));
            }
        }
        routes.retain(|r| r.prefix_len() > 1);
        let mut seen = std::collections::BTreeSet::new();
        routes.retain(|r| seen.insert(*r));
        let dns_servers: Vec<IpAddr> = if p.dns_servers.is_empty() { lease.dns.iter().map(|a| IpAddr::V4(*a)).collect() } else { p.dns_servers.clone() };
        let mut dns_domains = p.dns_domains.clone();
        if let Some(d) = &lease.domain {
            if !dns_domains.iter().any(|x| x.eq_ignore_ascii_case(d)) {
                dns_domains.push(d.clone());
            }
        }
        let net = Net { address: Some(addr), gateway: lease.router, dns_servers, dns_domains, routes };
        let changed = {
            let mut st = self.sh.state.lock().unwrap();
            let changed = st.net.address != net.address || st.net.routes != net.routes || st.net.dns_servers != net.dns_servers || st.net.dns_domains != net.dns_domains;
            st.net = net;
            st.lease_until = Some(Instant::now() + Duration::from_secs((lease.lease_secs as u64).min(MAX_LEASE_SECS)));
            if st.phase != Phase::Connected {
                st.phase = Phase::Connected;
                st.connected_at = Some(Instant::now());
                st.last_error = None;
            }
            changed
        };
        if changed {
            self.sh.bump_os();
        }
    }

    fn my_ip(&self) -> Option<Ipv4Addr> {
        self.sh.state.lock().unwrap().net.address.map(|a| a.addr())
    }

    async fn main_loop(
        &mut self,
        rt: &AxgateRuntime,
        stop: &mut watch::Receiver<bool>,
        tun_rx: &mut mpsc::Receiver<Vec<u8>>,
        frames: &mut mpsc::Receiver<io::Result<(Header, Vec<u8>)>>,
    ) -> Result<(), End> {
        let p = &rt.profile;
        let hb_every = Duration::from_secs(p.heartbeat_secs() as u64);
        let hb_timeout = Duration::from_secs(p.heartbeat_timeout_secs() as u64);
        let mac = self.sh.client_mac;
        self.heartbeat().await?;
        let mut last_hb = Instant::now();
        let mut last_rx = Instant::now();

        self.sh.set_phase(Phase::Dhcp);
        let mut dhcp = match p.static_address {
            Some(a) => {
                let lease = Lease {
                    address: a.addr(),
                    prefix_len: a.prefix_len(),
                    server_id: Ipv4Addr::UNSPECIFIED,
                    router: None,
                    dns: vec![],
                    domain: None,
                    routes: vec![],
                    lease_secs: u32::MAX,
                };
                self.apply_lease(p, &lease);
                let far = Instant::now() + Duration::from_secs(MAX_LEASE_SECS);
                Dhcp::Bound { lease, t1: far, expires: far }
            }
            None => {
                let xid = rand::random();
                self.send_dhcp_broadcast(&dhcp::discover(xid, mac)).await?;
                Dhcp::Selecting { xid, sent: Instant::now(), tries: 1 }
            }
        };
        let mut tick = tokio::time::interval(Duration::from_millis(500));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = stop.changed() => {
                    // 정리: 임대를 돌려주고 탈퇴를 알린다. 실패해도 그냥 닫는다.
                    if let (Some(lease), Some(me)) = (dhcp.bound().cloned(), self.my_ip()) {
                        if !lease.server_id.is_unspecified() {
                            let _ = self.send_dhcp_unicast(&dhcp::release(rand::random(), mac, me, lease.server_id), me, lease.server_id).await;
                        }
                    }
                    let _ = self.send(wire::T_LEAVE, wire::SUB_LEAVE, &[]).await;
                    let _ = self.wr.flush().await;
                    return Ok(());
                }
                pkt = tun_rx.recv() => {
                    let Some(mut pkt) = pkt else {
                        if *stop.borrow() {
                            continue;
                        }
                        return Err(End::Fatal("어댑터가 닫혔습니다".into()));
                    };
                    self.outbound(&mut pkt).await?;
                }
                f = frames.recv() => {
                    let (h, body) = match f {
                        Some(Ok(v)) => v,
                        Some(Err(e)) => return Err(io_end("서버 연결이 끊겼습니다", e)),
                        None => return Err(End::Retry("서버 연결이 끊겼습니다".into())),
                    };
                    last_rx = Instant::now();
                    match h.ty {
                        wire::T_DATA => {
                            let reply = self.inbound(&body, &dhcp);
                            self.flush_pending().await?;
                            if let Some(reply) = reply {
                                dhcp = self.on_dhcp(p, dhcp, reply).await?;
                            }
                        }
                        wire::T_HEARTBEAT => self.sh.state.lock().unwrap().counters.heartbeats_received += 1,
                        wire::T_LEAVE => return Err(End::Retry("서버가 터널을 닫았습니다(탈퇴 메시지)".into())),
                        wire::T_ENROLL => {}
                        _ => self.sh.state.lock().unwrap().counters.drops.unknown_message += 1,
                    }
                }
                _ = tick.tick() => {
                    let now = Instant::now();
                    if now.duration_since(last_rx) > hb_timeout {
                        return Err(End::Retry(format!("{}초 동안 서버 응답이 없습니다", hb_timeout.as_secs())));
                    }
                    if now.duration_since(last_hb) >= hb_every {
                        self.heartbeat().await?;
                        last_hb = now;
                    }
                    dhcp = self.dhcp_timers(dhcp, now).await?;
                    {
                        let mut st = self.sh.state.lock().unwrap();
                        st.conntrack.purge(now);
                        if let Some(n) = st.snat.as_mut() {
                            n.purge(now);
                        }
                    }
                }
            }
        }
    }

    async fn dhcp_timers(&mut self, d: Dhcp, now: Instant) -> Result<Dhcp, End> {
        let mac = self.sh.client_mac;
        Ok(match d {
            Dhcp::Selecting { xid, sent, tries } if now.duration_since(sent) >= DHCP_RETRY => {
                if tries >= DHCP_TRIES {
                    return Err(End::Retry("DHCP 서버가 주소를 주지 않습니다".into()));
                }
                self.send_dhcp_broadcast(&dhcp::discover(xid, mac)).await?;
                Dhcp::Selecting { xid, sent: now, tries: tries + 1 }
            }
            Dhcp::Requesting { xid, offer, sent, tries } if now.duration_since(sent) >= DHCP_RETRY => {
                if tries >= DHCP_TRIES {
                    return Err(End::Retry("DHCP 요청에 응답이 없습니다".into()));
                }
                self.send_dhcp_broadcast(&dhcp::request(xid, mac, offer.address, offer.server_id)).await?;
                Dhcp::Requesting { xid, offer, sent: now, tries: tries + 1 }
            }
            Dhcp::Bound { lease, t1, expires } if now >= t1 => {
                let xid = rand::random();
                let me = lease.address;
                self.send_dhcp_unicast(&dhcp::renew(xid, mac, me), me, lease.server_id).await?;
                Dhcp::Renewing { xid, lease, sent: now, expires }
            }
            Dhcp::Renewing { lease, expires, .. } if now >= expires => {
                let _ = lease;
                return Err(End::Retry("DHCP 임대가 끝났습니다".into()));
            }
            Dhcp::Renewing { xid, lease, sent, expires } if now.duration_since(sent) >= DHCP_RETRY * 4 => {
                let me = lease.address;
                self.send_dhcp_unicast(&dhcp::renew(xid, mac, me), me, lease.server_id).await?;
                Dhcp::Renewing { xid, lease, sent: now, expires }
            }
            other => other,
        })
    }

    async fn on_dhcp(&mut self, p: &Profile, d: Dhcp, (kind, lease): (MsgType, Lease)) -> Result<Dhcp, End> {
        let mac = self.sh.client_mac;
        let now = Instant::now();
        let bound = |lease: Lease| {
            let secs = (lease.lease_secs as u64).clamp(10, MAX_LEASE_SECS);
            Dhcp::Bound { t1: now + Duration::from_secs(secs / 2), expires: now + Duration::from_secs(secs), lease }
        };
        Ok(match (d, kind) {
            (Dhcp::Selecting { xid, .. }, MsgType::Offer) => {
                if lease.address.is_unspecified() || lease.server_id.is_unspecified() {
                    return Err(End::Retry("DHCP 제안이 올바르지 않습니다".into()));
                }
                self.send_dhcp_broadcast(&dhcp::request(xid, mac, lease.address, lease.server_id)).await?;
                Dhcp::Requesting { xid, offer: lease, sent: now, tries: 1 }
            }
            (Dhcp::Requesting { .. } | Dhcp::Renewing { .. }, MsgType::Ack) => {
                tracing::info!(id = %self.sh.id, address = %lease.address, prefix = lease.prefix_len, lease_secs = lease.lease_secs, "AXGate 주소를 받았습니다");
                self.apply_lease(p, &lease);
                bound(lease)
            }
            (Dhcp::Requesting { .. } | Dhcp::Renewing { .. }, MsgType::Nak) => return Err(End::Retry("DHCP 서버가 주소를 거절했습니다(NAK)".into())),
            (d, _) => d,
        })
    }

    /// 받은 데이터 프레임. DHCP 응답이면 돌려준다(처리는 부른 쪽이 한다).
    fn inbound(&mut self, frame: &[u8], d: &Dhcp) -> Option<(MsgType, Lease)> {
        let mac = self.sh.client_mac;
        let Some(eth) = wire::parse_eth(frame) else {
            self.sh.state.lock().unwrap().counters.drops.malformed += 1;
            return None;
        };
        if eth.dst != mac && eth.dst != wire::BROADCAST {
            self.sh.state.lock().unwrap().counters.drops.not_for_me += 1;
            return None;
        }
        let me = self.my_ip();
        match eth.ethertype {
            wire::ETHERTYPE_ARP => {
                let arp = wire::parse_arp(eth.payload)?;
                if arp.op == wire::ARP_REQUEST && Some(arp.tpa) == me {
                    let reply = wire::Arp { op: wire::ARP_REPLY, sha: mac, spa: arp.tpa, tha: arp.sha, tpa: arp.spa };
                    let f = wire::eth_frame(arp.sha, mac, wire::ETHERTYPE_ARP, &wire::encode_arp(&reply));
                    let mut h = Header::new(wire::T_DATA, wire::SUB_DATA, self.h2, self.h3);
                    h.size = f.len() as u16;
                    // 여기는 동기 함수라 쌓아 두고, 부른 쪽이 곧바로 보낸다.
                    self.pending_arp(self.codec.encode(&h, &f));
                }
                None
            }
            wire::ETHERTYPE_IPV4 => {
                let Some(ip) = wire::ipv4_packet(eth.payload) else {
                    self.sh.state.lock().unwrap().counters.drops.malformed += 1;
                    return None;
                };
                if let Some((67, 68, payload)) = wire::udp4_parts(ip) {
                    let xid = match d {
                        Dhcp::Selecting { xid, .. } | Dhcp::Requesting { xid, .. } | Dhcp::Renewing { xid, .. } => *xid,
                        Dhcp::Bound { .. } => return None,
                    };
                    return dhcp::parse_reply(payload, xid, mac);
                }
                let mut st = self.sh.state.lock().unwrap();
                let Some(info) = PacketInfo::parse(ip) else {
                    st.counters.drops.malformed += 1;
                    return None;
                };
                if me.map(IpAddr::V4) != Some(info.dst) {
                    st.counters.drops.not_for_me += 1;
                    return None;
                }
                if !st.conntrack.is_reply(&info, Instant::now()) {
                    st.counters.drops.unsolicited += 1;
                    return None;
                }
                st.counters.rx_packets += 1;
                st.counters.rx_bytes += ip.len() as u64;
                let mut ip = ip.to_vec();
                if let Some(n) = st.snat.as_mut() {
                    n.inbound(&mut ip, Instant::now());
                }
                drop(st);
                if let Err(e) = self.sh.tun.write(&ip) {
                    tracing::debug!(error = %e, "어댑터 쓰기 실패");
                }
                None
            }
            _ => {
                self.sh.state.lock().unwrap().counters.drops.not_ipv4 += 1;
                None
            }
        }
    }

    fn pending_arp(&mut self, bytes: Vec<u8>) {
        self.pending.push(bytes);
        self.sh.state.lock().unwrap().counters.arp_replies += 1;
    }

    async fn flush_pending(&mut self) -> Result<(), End> {
        for b in std::mem::take(&mut self.pending) {
            self.wr.write_all(&b).await.map_err(|e| io_end("보내기", e))?;
        }
        Ok(())
    }

    async fn outbound(&mut self, pkt: &mut [u8]) -> Result<(), End> {
        let Some(me) = self.my_ip() else {
            self.sh.state.lock().unwrap().counters.drops.no_address += 1;
            return Ok(());
        };
        {
            let mut st = self.sh.state.lock().unwrap();
            let n = st.snat.get_or_insert_with(|| Snat::new(me));
            if n.addr != me {
                *n = Snat::new(me);
            }
            let before = n.rewritten;
            n.outbound(pkt, Instant::now());
            let added = n.rewritten - before;
            st.counters.snat_rewritten += added;
        }
        let pkt = &*pkt;
        let Some(info) = PacketInfo::parse(pkt) else {
            self.sh.state.lock().unwrap().counters.drops.malformed += 1;
            return Ok(());
        };
        {
            let mut st = self.sh.state.lock().unwrap();
            if !matches!(info.src, IpAddr::V4(_)) {
                st.counters.drops.not_ipv4 += 1;
                return Ok(());
            }
            if info.src != IpAddr::V4(me) {
                st.counters.drops.bad_source += 1;
                return Ok(());
            }
            st.conntrack.record_outbound(&info, Instant::now());
            st.counters.tx_packets += 1;
            st.counters.tx_bytes += pkt.len() as u64;
        }
        let dst = self.server_mac;
        self.send_frame(dst, wire::ETHERTYPE_IPV4, pkt).await
    }
}

