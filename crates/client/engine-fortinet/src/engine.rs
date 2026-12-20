//! FortiGate 엔진 런타임.
//!
//! 1. [`FortiEngine::connect`]: 로그인 → 터널 설정 XML → 터널 열기 → LCP·IPCP 협상. 여기까지 성공해야 엔진이 생긴다
//!    (주소와 경로를 알아야 규칙표에 들어갈 수 있다).
//! 2. [`FortiEngine::start`]: 어댑터 몫(`Tun`)과 TLS 터널 사이에서 IPv4 패킷을 옮긴다.
//!    - 나가는 방향: 어댑터 → (출발지가 받은 주소인 IPv4만) → PPP 프레임 → TLS.
//!    - 들어오는 방향: TLS → PPP → 목적지가 받은 주소이고 **이 기기가 먼저 연 흐름의 응답**일 때만 어댑터로(기본 거부).
//!    - LCP Echo로 살아 있는지 본다. 끊기면 같은 쿠키로 터널만 다시 열고, 세션이 끝났으면 다시 로그인한다
//!      (2단계 토큰을 쓴 프로필은 다시 로그인할 수 없으므로 실패로 멈춘다). 다시 시도해도 안 되는 오류도 실패로 멈춘다.
//!    - 끊긴 동안에도 규칙표의 접두사는 그대로 이 엔진 몫이다. 그 패킷은 버린다(원래 인터넷으로 새지 않는다).
//!
//! OS 경로·DNS는 바꾸지 않는다. 에이전트가 [`FortiEngine::plan`]을 규칙표·DNS에 합쳐 적용한다.

use crate::error::FortiError;
use crate::gateway::{Credentials, Gateway, TunnelConfig};
use crate::plan::{plan, RouteOptions, TunnelPlan};
use crate::ppp::{self, FrameDecoder, FrameError, Negotiator, PROTO_IPCP, PROTO_IPV4, PROTO_LCP};
use crate::tls::{client_config, Trust};
use engine_mesh::filter::ConnTrack;
use engine_mesh::packet::PacketInfo;
use engine_mesh::snat::Snat;
use ipnet::IpNet;
use platform::{SplitDns, Tun};
use rand::Rng;
use serde::Serialize;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio_rustls::client::TlsStream;

const READ_TIMEOUT: Duration = Duration::from_millis(500);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const UPLINK_QUEUE: usize = 1024;
const BUF: usize = 65_536 + 256;

/// 시간 값(시험에서 줄인다).
#[derive(Debug, Clone)]
pub struct Timings {
    pub negotiation: Duration,
    pub retransmit: Duration,
    pub keepalive: Duration,
    pub backoff_base: Duration,
    pub backoff_max: Duration,
}

impl Default for Timings {
    fn default() -> Self {
        Self {
            negotiation: Duration::from_secs(15),
            retransmit: Duration::from_secs(3),
            keepalive: Duration::from_secs(30),
            backoff_base: Duration::from_secs(2),
            backoff_max: Duration::from_secs(300),
        }
    }
}

/// 엔진을 띄우는 데 필요한 것(비밀번호 포함). 저장하지 않는다.
#[derive(Debug, Clone)]
pub struct FortiParams {
    /// `forti:<이름>`
    pub id: String,
    pub priority: u32,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub realm: String,
    pub trust: Trust,
    pub creds: Credentials,
    pub routes: RouteOptions,
    pub timings: Timings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FortiPhase {
    Connected,
    Reconnecting,
    /// 다시 시도해도 안 되는 오류로 멈췄다(`last_error`). 끊고 다시 연결해야 한다.
    Failed,
    Stopped,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct FortiDrops {
    pub malformed: u64,
    /// IPv6 등 IPv4가 아닌 것(IPv6 터널은 아직 없다).
    pub not_ipv4: u64,
    /// 출발지가 게이트웨이가 준 주소가 아니고 바꿀 수도 없었다(SNAT 표가 가득 참).
    pub wrong_source: u64,
    pub not_for_me: u64,
    /// 이 기기가 먼저 연 흐름의 응답이 아니다.
    pub unsolicited: u64,
    /// 터널이 끊긴 동안 온 것.
    pub tunnel_down: u64,
    pub queue_full: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct FortiStatus {
    pub id: String,
    pub phase: FortiPhase,
    pub gateway: String,
    pub tun: String,
    pub plan: TunnelPlan,
    pub peer_address: Option<Ipv4Addr>,
    pub connected_secs: Option<u64>,
    pub reconnects: u64,
    pub last_error: Option<String>,
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub rx_bytes: u64,
    /// 출발지를 터널 주소로 바꿔 보낸 패킷 수(OS가 다른 어댑터 주소를 고른 경우).
    pub snat_rewritten: u64,
    pub drops: FortiDrops,
}

/// 협상까지 마친 터널.
struct Tunnel {
    stream: TlsStream<TcpStream>,
    dec: FrameDecoder,
    neg: Negotiator,
}

/// [`FortiEngine::connect`]의 결과. [`FortiEngine::start`]에 넘긴다. 넘기지 않고 버리면 세션은 게이트웨이에 남는다
/// ([`Established::abort`]로 로그아웃한다).
pub struct Established {
    params: FortiParams,
    gw: Gateway,
    cookie: String,
    tunnel: Tunnel,
    plan: TunnelPlan,
    peer: Option<Ipv4Addr>,
}

impl Established {
    pub fn plan(&self) -> &TunnelPlan {
        &self.plan
    }

    /// 쓰지 않기로 했을 때: 끊고 로그아웃한다.
    pub async fn abort(mut self) {
        if let Some(f) = ppp::encode_frame(PROTO_LCP, &self.tunnel.neg.terminate()) {
            let _ = tokio::time::timeout(Duration::from_secs(1), self.tunnel.stream.write_all(&f)).await;
        }
        let _ = tokio::time::timeout(Duration::from_secs(1), self.tunnel.stream.shutdown()).await;
        self.gw.logout(&self.cookie).await;
    }
}

#[derive(Default)]
struct Counters {
    tx_packets: AtomicU64,
    tx_bytes: AtomicU64,
    rx_packets: AtomicU64,
    rx_bytes: AtomicU64,
    malformed: AtomicU64,
    not_ipv4: AtomicU64,
    wrong_source: AtomicU64,
    not_for_me: AtomicU64,
    unsolicited: AtomicU64,
    tunnel_down: AtomicU64,
    queue_full: AtomicU64,
}

fn inc(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

struct State {
    phase: FortiPhase,
    plan: TunnelPlan,
    peer: Option<Ipv4Addr>,
    since: Option<Instant>,
    reconnects: u64,
    last_error: Option<String>,
}

struct Inner {
    id: String,
    gateway: String,
    tun: Arc<dyn Tun>,
    state: Mutex<State>,
    conntrack: Mutex<ConnTrack>,
    /// 출발지 바꾸기. 어댑터 하나에 메시 주소와 터널 주소가 함께 붙어 OS가 메시 주소를 출발지로 고를 수 있다.
    snat: Mutex<Snat>,
    /// 지금 주소(u32). 어댑터 읽기 스레드가 출발지를 본다.
    addr: AtomicU32,
    up: AtomicBool,
    stop: AtomicBool,
    counters: Counters,
    os_tx: watch::Sender<u64>,
}

impl Inner {
    fn set_phase(&self, p: FortiPhase, err: Option<String>) {
        let mut st = self.state.lock().unwrap();
        st.phase = p;
        if err.is_some() {
            st.last_error = err;
        }
        if p != FortiPhase::Connected {
            st.since = None;
        }
    }
}

/// FortiGate SSL VPN 터널 하나.
pub struct FortiEngine {
    id: String,
    priority: u32,
    inner: Arc<Inner>,
    stop_tx: watch::Sender<bool>,
    uplink: Mutex<Option<std::thread::JoinHandle<()>>>,
    done: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    os_rx: watch::Receiver<u64>,
}

impl FortiEngine {
    /// 로그인부터 PPP 협상까지. 실패하면 게이트웨이 세션을 정리하고 오류를 돌려준다.
    pub async fn connect(params: FortiParams) -> Result<Established, FortiError> {
        if params.host.is_empty() || params.username.is_empty() || params.creds.password.is_empty() {
            return Err(FortiError::Config("게이트웨이 주소, 아이디, 비밀번호가 필요합니다".into()));
        }
        let tls = client_config(&params.trust).map_err(FortiError::Config)?;
        let gw = Gateway::new(&params.host, params.port, tls);
        let cookie = gw.login(&params.username, &params.realm, &params.creds).await?;
        let (tc, tunnel) = match open_session(&gw, &cookie, &params.timings).await {
            Ok(v) => v,
            Err(e) => {
                gw.logout(&cookie).await;
                return Err(e);
            }
        };
        let addr = tunnel.neg.ip().expect("협상이 끝났으면 주소가 있다");
        let peer = tunnel.neg.peer_ip();
        let est = Established { plan: TunnelPlan { address: addr, routes: vec![], dns_servers: vec![], dns_domains: vec![], warnings: vec![] }, params, gw, cookie, tunnel, peer };
        match plan(&tc, addr, &est.params.routes) {
            Ok(p) => Ok(Established { plan: p, ..est }),
            Err(e) => {
                est.abort().await;
                Err(e)
            }
        }
    }

    /// 터널 위로 패킷을 옮기기 시작한다. tokio 런타임 안에서 불러야 한다.
    pub fn start(est: Established, tun: Arc<dyn Tun>) -> std::io::Result<FortiEngine> {
        let id = est.params.id.clone();
        let priority = est.params.priority;
        let (os_tx, os_rx) = watch::channel(0u64);
        let inner = Arc::new(Inner {
            id: id.clone(),
            gateway: est.gw.addr(),
            tun,
            state: Mutex::new(State { phase: FortiPhase::Connected, plan: est.plan.clone(), peer: est.peer, since: Some(Instant::now()), reconnects: 0, last_error: None }),
            conntrack: Mutex::new(ConnTrack::default()),
            snat: Mutex::new(Snat::new(est.plan.address)),
            addr: AtomicU32::new(u32::from(est.plan.address)),
            up: AtomicBool::new(true),
            stop: AtomicBool::new(false),
            counters: Counters::default(),
            os_tx,
        });
        let (tx, rx) = mpsc::channel::<Vec<u8>>(UPLINK_QUEUE);
        let i = inner.clone();
        let uplink = std::thread::Builder::new().name("forti-tun".into()).spawn(move || uplink_loop(i, tx))?;
        let (stop_tx, stop_rx) = watch::channel(false);
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let i = inner.clone();
        tokio::spawn(async move {
            run(i, est, rx, stop_rx).await;
            let _ = done_tx.send(());
        });
        tracing::info!(id = %id, gateway = %inner.gateway, "FortiGate 터널을 열었습니다");
        Ok(FortiEngine { id, priority, inner, stop_tx, uplink: Mutex::new(Some(uplink)), done: Mutex::new(Some(done_rx)), os_rx })
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn priority(&self) -> u32 {
        self.priority
    }

    /// 지금 터널 계획(주소, 경로, DNS).
    pub fn plan(&self) -> TunnelPlan {
        self.inner.state.lock().unwrap().plan.clone()
    }

    pub fn addresses(&self) -> Vec<IpNet> {
        vec![IpNet::V4(ipnet::Ipv4Net::new(self.plan().address, 32).expect("/32"))]
    }

    pub fn routes(&self) -> Vec<IpNet> {
        self.plan().routes
    }

    pub fn split_dns(&self) -> SplitDns {
        self.plan().split_dns()
    }

    /// 주소·경로·DNS가 바뀔 때마다 올라간다(다시 연결해서 다른 주소를 받았을 때).
    pub fn os_changes(&self) -> watch::Receiver<u64> {
        self.os_rx.clone()
    }

    pub fn phase(&self) -> FortiPhase {
        self.inner.state.lock().unwrap().phase
    }

    pub fn status(&self) -> FortiStatus {
        let st = self.inner.state.lock().unwrap();
        let c = &self.inner.counters;
        let l = |a: &AtomicU64| a.load(Ordering::Relaxed);
        FortiStatus {
            id: self.id.clone(),
            phase: st.phase,
            gateway: self.inner.gateway.clone(),
            tun: self.inner.tun.name().to_string(),
            plan: st.plan.clone(),
            peer_address: st.peer,
            connected_secs: st.since.map(|t| t.elapsed().as_secs()),
            reconnects: st.reconnects,
            last_error: st.last_error.clone(),
            tx_packets: l(&c.tx_packets),
            tx_bytes: l(&c.tx_bytes),
            rx_packets: l(&c.rx_packets),
            rx_bytes: l(&c.rx_bytes),
            snat_rewritten: self.inner.snat.lock().unwrap().rewritten,
            drops: FortiDrops {
                malformed: l(&c.malformed),
                not_ipv4: l(&c.not_ipv4),
                wrong_source: l(&c.wrong_source),
                not_for_me: l(&c.not_for_me),
                unsolicited: l(&c.unsolicited),
                tunnel_down: l(&c.tunnel_down),
                queue_full: l(&c.queue_full),
            },
        }
    }

    /// 멈춘다: LCP Terminate, 로그아웃, 어댑터 몫 닫기. 여러 번 불러도 된다. 오래 막지 않는다(최대 몇 초).
    pub fn stop(&self) {
        if self.inner.stop.swap(true, Ordering::SeqCst) {
            return;
        }
        let _ = self.stop_tx.send(true);
        self.inner.tun.close();
        if let Some(rx) = self.done.lock().unwrap().take() {
            let _ = rx.recv_timeout(Duration::from_secs(6));
        }
        if let Some(t) = self.uplink.lock().unwrap().take() {
            let _ = t.join();
        }
        self.inner.set_phase(FortiPhase::Stopped, None);
        tracing::info!(id = %self.id, "FortiGate 터널을 닫았습니다");
    }
}

impl Drop for FortiEngine {
    fn drop(&mut self) {
        self.stop();
    }
}

/// 설정 받기 → 터널 열기 → 협상.
async fn open_session(gw: &Gateway, cookie: &str, t: &Timings) -> Result<(TunnelConfig, Tunnel), FortiError> {
    let tc = gw.fetch_config(cookie).await?;
    let stream = gw.open_tunnel(cookie).await?;
    let tunnel = negotiate(stream, tc.addr, t).await?;
    Ok((tc, tunnel))
}

async fn write_outs<W: AsyncWrite + Unpin>(w: &mut W, outs: Vec<ppp::Out>) -> Result<(), FortiError> {
    for (proto, pkt) in outs {
        if let Some(f) = ppp::encode_frame(proto, &pkt) {
            write_frame(w, &f).await?;
        }
    }
    Ok(())
}

async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, f: &[u8]) -> Result<(), FortiError> {
    tokio::time::timeout(WRITE_TIMEOUT, async {
        w.write_all(f).await?;
        w.flush().await
    })
    .await
    .map_err(|_| FortiError::Timeout("터널 쓰기"))?
    .map_err(|e| FortiError::Io(format!("터널 쓰기: {e}")))
}

fn printable(b: &[u8]) -> String {
    b.iter().take(60).map(|&c| if (32..127).contains(&c) { c as char } else { '.' }).collect()
}

/// LCP·IPCP를 맺는다. 첫 바이트가 터널 프레임이 아니면 게이트웨이가 HTTP 오류로 거절한 것이다.
async fn negotiate(mut stream: TlsStream<TcpStream>, want: Option<Ipv4Addr>, t: &Timings) -> Result<Tunnel, FortiError> {
    let mut neg = Negotiator::new(want);
    let mut dec = FrameDecoder::default();
    write_outs(&mut stream, neg.start()).await?;
    let deadline = tokio::time::sleep(t.negotiation);
    tokio::pin!(deadline);
    let mut retransmit = tokio::time::interval(t.retransmit);
    retransmit.tick().await;
    let mut buf = vec![0u8; BUF];
    let mut first = true;
    loop {
        tokio::select! {
            r = stream.read(&mut buf) => {
                let n = r.map_err(|e| FortiError::Io(format!("터널 읽기: {e}")))?;
                if n == 0 {
                    return Err(FortiError::Io("게이트웨이가 협상 중에 터널을 닫았습니다".into()));
                }
                let frames = match dec.push(&buf[..n]) {
                    Ok(f) => f,
                    Err(FrameError::BadMagic(_)) if first => return Err(FortiError::TunnelRefused(printable(&buf[..n]))),
                    Err(e) => return Err(e.into()),
                };
                first = false;
                for f in frames {
                    let Some((proto, body)) = ppp::parse_ppp(&f) else { continue };
                    let outs = match proto {
                        PROTO_LCP | PROTO_IPCP => neg.handle(proto, body)?,
                        // 협상 전에 온 데이터는 버린다.
                        PROTO_IPV4 | ppp::PROTO_IPV6 => vec![],
                        other => neg.protocol_reject(other, body),
                    };
                    write_outs(&mut stream, outs).await?;
                }
                if neg.is_open() {
                    return Ok(Tunnel { stream, dec, neg });
                }
            }
            _ = retransmit.tick() => write_outs(&mut stream, neg.retransmit()).await?,
            _ = &mut deadline => return Err(FortiError::Timeout("PPP 협상")),
        }
    }
}

enum Ended {
    Stopped,
    Dropped(FortiError),
}

/// 터널 하나를 끝날 때까지 돌린다.
async fn run_tunnel(inner: &Inner, tunnel: Tunnel, rx: &mut mpsc::Receiver<Vec<u8>>, stop: &mut watch::Receiver<bool>, t: &Timings) -> Ended {
    let Tunnel { stream, mut dec, mut neg } = tunnel;
    let (mut rd, mut wr) = tokio::io::split(stream);
    let addr = IpAddr::V4(Ipv4Addr::from(inner.addr.load(Ordering::Relaxed)));
    let mut keepalive = tokio::time::interval(t.keepalive);
    keepalive.tick().await;
    let mut last_rx = Instant::now();
    let mut echo_id: u8 = 0;
    let mut buf = vec![0u8; BUF];
    let r: Result<(), FortiError> = async {
        loop {
            tokio::select! {
                // 멈춤 신호, 또는 어댑터 몫이 닫혀 대기열이 끝난 것(멈출 때 둘 중 어느 쪽이 먼저 올지 모른다).
                _ = stop.changed() => return Ok(()),
                r = rd.read(&mut buf) => {
                    let n = r.map_err(|e| FortiError::Io(format!("터널 읽기: {e}")))?;
                    if n == 0 {
                        return Err(FortiError::Io("게이트웨이가 터널을 닫았습니다".into()));
                    }
                    last_rx = Instant::now();
                    for f in dec.push(&buf[..n])? {
                        let Some((proto, body)) = ppp::parse_ppp(&f) else { inc(&inner.counters.malformed); continue };
                        match proto {
                            PROTO_IPV4 => downlink(inner, addr, body.to_vec()),
                            PROTO_LCP | PROTO_IPCP => {
                                let outs = neg.handle(proto, body)?;
                                write_outs(&mut wr, outs).await?;
                            }
                            ppp::PROTO_IPV6 => inc(&inner.counters.not_ipv4),
                            other => {
                                let outs = neg.protocol_reject(other, body);
                                write_outs(&mut wr, outs).await?;
                            }
                        }
                    }
                }
                p = rx.recv() => {
                    let Some(p) = p else { return Ok(()) };
                    if let Some(f) = ppp::encode_frame(PROTO_IPV4, &p) {
                        write_frame(&mut wr, &f).await?;
                        inner.counters.tx_packets.fetch_add(1, Ordering::Relaxed);
                        inner.counters.tx_bytes.fetch_add(p.len() as u64, Ordering::Relaxed);
                    }
                }
                _ = keepalive.tick() => {
                    if last_rx.elapsed() > t.keepalive * 3 {
                        return Err(FortiError::Timeout("게이트웨이가 응답하지 않습니다(LCP Echo)"));
                    }
                    echo_id = echo_id.wrapping_add(1);
                    if let Some(f) = ppp::encode_frame(PROTO_LCP, &neg.echo_request(echo_id)) {
                        write_frame(&mut wr, &f).await?;
                    }
                    inner.conntrack.lock().unwrap().purge(Instant::now());
                    inner.snat.lock().unwrap().purge(Instant::now());
                }
            }
        }
    }
    .await;
    if r.is_ok() {
        // 끊는다고 알린다(LCP Terminate-Request).
        if let Some(f) = ppp::encode_frame(PROTO_LCP, &neg.terminate()) {
            let _ = tokio::time::timeout(Duration::from_secs(1), async {
                wr.write_all(&f).await?;
                wr.flush().await?;
                wr.shutdown().await
            })
            .await;
        }
    }
    match r {
        Ok(()) => Ended::Stopped,
        Err(e) => Ended::Dropped(e),
    }
}

/// 들어온 IPv4 패킷: 이 주소로 온 것이고 이 기기가 먼저 연 흐름의 응답일 때만 어댑터에 쓴다.
/// 출발지를 바꿔 보낸 흐름의 응답이면 목적지를 원래 주소로 되돌린다.
fn downlink(inner: &Inner, addr: IpAddr, mut pkt: Vec<u8>) {
    let c = &inner.counters;
    let Some(info) = PacketInfo::parse(&pkt) else {
        inc(&c.malformed);
        return;
    };
    if info.dst != addr {
        inc(&c.not_for_me);
        return;
    }
    if !inner.conntrack.lock().unwrap().is_reply(&info, Instant::now()) {
        inc(&c.unsolicited);
        return;
    }
    inner.snat.lock().unwrap().inbound(&mut pkt, Instant::now());
    match inner.tun.write(&pkt) {
        Ok(()) => {
            c.rx_packets.fetch_add(1, Ordering::Relaxed);
            c.rx_bytes.fetch_add(pkt.len() as u64, Ordering::Relaxed);
        }
        Err(e) => tracing::debug!(error = %e, "어댑터 쓰기 실패"),
    }
}

fn backoff(t: &Timings, attempt: u32) -> Duration {
    let mut d = t.backoff_base;
    for _ in 0..attempt {
        if d >= t.backoff_max {
            break;
        }
        d *= 2;
    }
    let d = d.min(t.backoff_max);
    // ±20% 흔들기.
    let ms = d.as_millis() as u64;
    let j = ms / 5;
    Duration::from_millis(ms - j + rand::thread_rng().gen_range(0..=2 * j))
}

/// 끊긴 뒤: 같은 쿠키로 터널만 다시 열고, 세션이 끝났으면 다시 로그인한다.
async fn reconnect(p: &FortiParams, gw: &Gateway, cookie: &mut String) -> Result<(TunnelConfig, Tunnel), FortiError> {
    match open_session(gw, cookie, &p.timings).await {
        Err(FortiError::SessionExpired) => {}
        other => return other,
    }
    if p.creds.otp.is_some() {
        return Err(FortiError::NeedOtp("세션이 끝나 2단계 토큰이 다시 필요합니다. 다시 연결하세요".into()));
    }
    *cookie = gw.login(&p.username, &p.realm, &p.creds).await?;
    open_session(gw, cookie, &p.timings).await
}

async fn run(inner: Arc<Inner>, est: Established, mut rx: mpsc::Receiver<Vec<u8>>, mut stop: watch::Receiver<bool>) {
    let Established { params, gw, mut cookie, tunnel, .. } = est;
    let mut tunnel = Some(tunnel);
    loop {
        let Some(t) = tunnel.take() else { break };
        inner.up.store(true, Ordering::SeqCst);
        let end = run_tunnel(&inner, t, &mut rx, &mut stop, &params.timings).await;
        inner.up.store(false, Ordering::SeqCst);
        let err = match end {
            Ended::Stopped => break,
            Ended::Dropped(e) => e,
        };
        if *stop.borrow() {
            break;
        }
        tracing::warn!(id = %inner.id, error = %err, "FortiGate 터널이 끊겼습니다. 다시 연결합니다");
        inner.set_phase(FortiPhase::Reconnecting, Some(err.to_string()));
        let mut attempt = 0;
        loop {
            let wait = backoff(&params.timings, attempt);
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = stop.changed() => break,
            }
            if *stop.borrow() {
                break;
            }
            let r = tokio::select! {
                r = reconnect(&params, &gw, &mut cookie) => r,
                _ = stop.changed() => break,
            };
            match r.and_then(|(tc, t)| {
                let addr = t.neg.ip().expect("협상 끝");
                plan(&tc, addr, &params.routes).map(|p| (p, t))
            }) {
                Ok((p, t)) => {
                    let changed = {
                        let mut st = inner.state.lock().unwrap();
                        let changed = st.plan != p;
                        st.plan = p.clone();
                        st.peer = t.neg.peer_ip();
                        st.reconnects += 1;
                        st.phase = FortiPhase::Connected;
                        // 다시 연결됐으니 재연결 중에 쌓인 옛 오류는 지운다.
                        st.last_error = None;
                        st.since = Some(Instant::now());
                        changed
                    };
                    inner.addr.store(u32::from(p.address), Ordering::SeqCst);
                    if changed {
                        inner.os_tx.send_modify(|v| *v += 1);
                    }
                    tracing::info!(id = %inner.id, address = %p.address, "FortiGate 터널을 다시 열었습니다");
                    // 끊긴 동안 쌓인 옛 패킷은 버린다(첫 터널에서는 버리지 않는다).
                    while rx.try_recv().is_ok() {
                        inc(&inner.counters.tunnel_down);
                    }
                    tunnel = Some(t);
                    break;
                }
                Err(e) if e.is_fatal() => {
                    tracing::error!(id = %inner.id, error = %e, "FortiGate 다시 연결을 멈춥니다");
                    inner.set_phase(FortiPhase::Failed, Some(e.to_string()));
                    break;
                }
                Err(e) => {
                    tracing::warn!(id = %inner.id, error = %e, attempt, "FortiGate 다시 연결 실패");
                    inner.state.lock().unwrap().last_error = Some(e.to_string());
                    attempt += 1;
                }
            }
        }
        if tunnel.is_none() && inner.state.lock().unwrap().phase == FortiPhase::Failed {
            // 멈출 때까지 기다린다(규칙표 몫은 그대로라 패킷은 버려진다).
            while !*stop.borrow() {
                if stop.changed().await.is_err() {
                    break;
                }
            }
        }
    }
    gw.logout(&cookie).await;
}

/// 어댑터 몫을 읽어 터널로 보낸다(블로킹 스레드).
fn uplink_loop(inner: Arc<Inner>, tx: mpsc::Sender<Vec<u8>>) {
    let mut buf = vec![0u8; BUF];
    let c = &inner.counters;
    while !inner.stop.load(Ordering::Relaxed) {
        let n = match inner.tun.read(&mut buf, READ_TIMEOUT) {
            Ok(Some(n)) => n,
            Ok(None) => continue,
            Err(e) => {
                if !inner.stop.load(Ordering::Relaxed) {
                    tracing::error!(id = %inner.id, error = %e, "어댑터 읽기 실패, 읽기를 멈춥니다");
                }
                return;
            }
        };
        let pkt = &mut buf[..n];
        let cur = Ipv4Addr::from(inner.addr.load(Ordering::Relaxed));
        {
            let mut s = inner.snat.lock().unwrap();
            if s.addr != cur {
                *s = Snat::new(cur);
            }
            s.outbound(pkt, Instant::now());
        }
        let pkt = &*pkt;
        let Some(info) = PacketInfo::parse(pkt) else {
            inc(&c.malformed);
            continue;
        };
        let IpAddr::V4(src) = info.src else {
            inc(&c.not_ipv4);
            continue;
        };
        if u32::from(src) != inner.addr.load(Ordering::Relaxed) {
            inc(&c.wrong_source);
            continue;
        }
        if !inner.up.load(Ordering::Relaxed) {
            inc(&c.tunnel_down);
            continue;
        }
        inner.conntrack.lock().unwrap().record_outbound(&info, Instant::now());
        match tx.try_send(pkt.to_vec()) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => inc(&c.queue_full),
            Err(mpsc::error::TrySendError::Closed(_)) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_and_caps() {
        let t = Timings { backoff_base: Duration::from_millis(100), backoff_max: Duration::from_millis(1000), ..Default::default() };
        let b0 = backoff(&t, 0);
        assert!(b0 >= Duration::from_millis(80) && b0 <= Duration::from_millis(120), "{b0:?}");
        let b3 = backoff(&t, 3);
        assert!(b3 >= Duration::from_millis(640) && b3 <= Duration::from_millis(960), "{b3:?}");
        let b9 = backoff(&t, 9);
        assert!(b9 <= Duration::from_millis(1200), "{b9:?}");
    }

    #[test]
    fn fatal_errors() {
        assert!(FortiError::AuthRefused.is_fatal());
        assert!(FortiError::PinMismatch.is_fatal());
        assert!(FortiError::NeedOtp(String::new()).is_fatal());
        assert!(!FortiError::SessionExpired.is_fatal());
        assert!(!FortiError::Timeout("x").is_fatal());
    }
}

