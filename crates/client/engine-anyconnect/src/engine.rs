//! AnyConnect 엔진 런타임.
//!
//! - 엔진 스레드 하나가 자기 tokio 런타임(current_thread)에서 로그인 → `CONNECT /CSCOSSLC/tunnel` → 프레임 왕복을 돌린다.
//!   어댑터 읽기는 따로 스레드 하나(`platform::Tun`은 막히는 읽기다).
//! - 처음 연결이 실패하면 어떤 이유든 멈추고 [`AcEngine::wait_ready`]가 그 오류를 돌려준다.
//!   한 번 열린 뒤 끊기면 지수 백오프(2초~60초, ±20%)로 다시 연결한다. 세션 쿠키가 살아 있으면 로그인 없이 터널만 다시 연다.
//!   다시 로그인해야 하는데 거절되거나 2단계 토큰을 물으면(토큰은 한 번만 쓴다) `failed`로 멈춘다.
//! - 터널이 내려가 있는 동안에도 규칙표의 접두사는 그대로 둔다. 어댑터로 온 패킷은 버린다(새지 않는다, 기본 거부).
//! - DPD: 게이트웨이가 준 간격(없으면 30초) 동안 받은 것이 없으면 DPD 요청을 보내고, 2.5배 동안 없으면 끊고 다시 연결한다.
//!   게이트웨이의 DPD 요청에는 같은 내용으로 답한다. keepalive 간격 동안 보낸 것이 없으면 keepalive를 보낸다.
//! - 들어오는 패킷은 목적지가 터널 주소이고 **이 기기가 먼저 연 흐름의 응답**일 때만 어댑터로 쓴다(표준 WireGuard 엔진과 같다).

use crate::auth::{parse_doc, Credentials, LoginFlow, Next};
use crate::cstp::{self, Decoder, TunnelConfig};
use crate::http::{Client, Cookies, Server, Stream};
use crate::nat::Snat;
use crate::plan::{self, Plan};
use crate::tls::Trust;
use crate::AcError;
use engine_mesh::filter::ConnTrack;
use engine_mesh::packet::PacketInfo;
use ipnet::IpNet;
use platform::{SplitDns, Tun};
use rand::Rng;
use serde::Serialize;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch};

const READ_TIMEOUT: Duration = Duration::from_millis(500);
const DEFAULT_DPD: Duration = Duration::from_secs(30);
const UPLINK_QUEUE: usize = 512;

/// 엔진을 띄우는 데 필요한 것(비밀번호 포함). 저장하지 않는다.
#[derive(Clone)]
pub struct AcRuntimeConfig {
    pub id: String,
    pub priority: u32,
    pub server: Server,
    pub trust: Trust,
    pub group: Option<String>,
    pub username: String,
    pub password: String,
    /// 2단계 토큰. 처음 로그인에 한 번만 쓴다.
    pub token: Option<String>,
    /// 게이트웨이가 전체 터널을 원할 때 대신 보낼 접두사.
    pub user_routes: Vec<IpNet>,
    /// 게이트웨이가 DNS 도메인을 주지 않을 때 쓸 도메인.
    pub dns_domains: Vec<String>,
    /// 요청할 터널 MTU(에이전트 어댑터 MTU).
    pub mtu: u16,
    pub timeout: Duration,
    pub backoff_base: Duration,
    pub backoff_max: Duration,
}

impl std::fmt::Debug for AcRuntimeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcRuntimeConfig")
            .field("id", &self.id)
            .field("server", &self.server)
            .field("trust", &self.trust)
            .field("group", &self.group)
            .field("username", &self.username)
            .field("password", &"<숨김>")
            .field("token", &self.token.as_ref().map(|_| "<숨김>"))
            .field("user_routes", &self.user_routes)
            .finish()
    }
}

impl AcRuntimeConfig {
    pub fn new(id: String, server: Server, username: String, password: String) -> Self {
        Self {
            id,
            priority: 0,
            server,
            trust: Trust::System,
            group: None,
            username,
            password,
            token: None,
            user_routes: vec![],
            dns_domains: vec![],
            mtu: 1280,
            timeout: Duration::from_secs(20),
            backoff_base: Duration::from_secs(2),
            backoff_max: Duration::from_secs(60),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AcState {
    Connecting,
    Connected,
    Reconnecting,
    /// 다시 시도하지 않는 실패. 끊을 때까지 이 엔진의 대역은 막혀 있다.
    Failed,
    Stopped,
}

#[derive(Debug, Default)]
struct Counters {
    tx_packets: AtomicU64,
    tx_bytes: AtomicU64,
    rx_packets: AtomicU64,
    rx_bytes: AtomicU64,
    dpd_sent: AtomicU64,
    dpd_answered: AtomicU64,
    keepalive_sent: AtomicU64,
    drop_tunnel_down: AtomicU64,
    drop_queue_full: AtomicU64,
    drop_malformed: AtomicU64,
    drop_not_for_me: AtomicU64,
    drop_unsolicited: AtomicU64,
}

fn inc(a: &AtomicU64) {
    a.fetch_add(1, Ordering::Relaxed);
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct AcCounters {
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub dpd_sent: u64,
    pub dpd_answered: u64,
    pub keepalive_sent: u64,
    pub snat_rewritten: u64,
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct AcDrops {
    pub tunnel_down: u64,
    pub queue_full: u64,
    pub malformed: u64,
    pub not_for_me: u64,
    /// 이 기기가 먼저 연 흐름의 응답이 아니라서 버린 것.
    pub unsolicited: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct DnsView {
    pub domain: String,
    pub nameservers: Vec<IpAddr>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AcStatus {
    pub id: String,
    pub state: AcState,
    pub server: String,
    pub username: String,
    pub gateway: Option<SocketAddr>,
    pub address: Option<IpNet>,
    pub routes: Vec<IpNet>,
    pub excluded: Vec<IpNet>,
    pub dns: Vec<DnsView>,
    pub tunnel_all: bool,
    pub mtu: Option<u16>,
    pub dpd_secs: Option<u64>,
    pub keepalive_secs: Option<u64>,
    pub connected_secs: Option<u64>,
    pub reconnects: u32,
    pub last_error: Option<String>,
    pub warnings: Vec<String>,
    pub counters: AcCounters,
    pub drops: AcDrops,
}

#[derive(Default)]
struct Inner {
    state: Option<AcState>,
    last_error: Option<String>,
    plan: Option<Plan>,
    gateway: Option<SocketAddr>,
    tc: Option<TunnelConfig>,
    reconnects: u32,
    connected_at: Option<Instant>,
    ready: Option<Result<(), AcError>>,
}

struct Filter {
    addr: Option<Ipv4Addr>,
    conntrack: ConnTrack,
    snat: Option<Snat>,
    last_purge: Instant,
}

struct Shared {
    id: String,
    server: String,
    username: String,
    inner: Mutex<Inner>,
    ready_cv: Condvar,
    filter: Mutex<Filter>,
    tun: Mutex<Option<Arc<dyn Tun>>>,
    up: AtomicBool,
    stop: AtomicBool,
    counters: Counters,
    os_tx: watch::Sender<u64>,
    uplink: mpsc::Sender<Vec<u8>>,
}

impl Shared {
    fn set_state(&self, s: AcState, err: Option<String>) {
        let mut i = self.inner.lock().unwrap();
        i.state = Some(s);
        if err.is_some() {
            i.last_error = err;
        }
    }

    fn set_ready(&self, r: Result<(), AcError>) {
        let mut i = self.inner.lock().unwrap();
        if i.ready.is_none() {
            i.ready = Some(r);
            self.ready_cv.notify_all();
        }
    }

    /// 새 세션의 계획을 넣는다. 규칙표에 낼 것이 바뀌면 에이전트에 알린다.
    fn install(&self, plan: Plan, tc: TunnelConfig, gateway: SocketAddr) {
        let addr = tc.address;
        let changed = {
            let mut i = self.inner.lock().unwrap();
            let changed = i.plan.as_ref().map(|p| (&p.address, &p.routes, &p.dns)) != Some((&plan.address, &plan.routes, &plan.dns));
            i.plan = Some(plan);
            i.tc = Some(tc);
            i.gateway = Some(gateway);
            i.state = Some(AcState::Connected);
            i.connected_at = Some(Instant::now());
            changed
        };
        {
            let mut f = self.filter.lock().unwrap();
            if f.addr != Some(addr) {
                f.addr = Some(addr);
                f.conntrack = ConnTrack::default();
                f.snat = Some(Snat::new(addr));
            }
        }
        if changed {
            self.os_tx.send_modify(|v| *v += 1);
        }
    }

    /// 게이트웨이에서 온 IP 패킷.
    fn inbound(&self, mut pkt: Vec<u8>) {
        let c = &self.counters;
        inc(&c.rx_packets);
        c.rx_bytes.fetch_add(pkt.len() as u64, Ordering::Relaxed);
        let now = Instant::now();
        {
            let mut f = self.filter.lock().unwrap();
            let Some(info) = PacketInfo::parse(&pkt) else {
                inc(&c.drop_malformed);
                return;
            };
            if f.addr.map(IpAddr::V4) != Some(info.dst) {
                inc(&c.drop_not_for_me);
                return;
            }
            if !f.conntrack.is_reply(&info, now) {
                inc(&c.drop_unsolicited);
                return;
            }
            if let Some(s) = f.snat.as_mut() {
                s.inbound(&mut pkt, now);
            }
        }
        let tun = self.tun.lock().unwrap().clone();
        if let Some(t) = tun {
            if let Err(e) = t.write(&pkt) {
                tracing::debug!(error = %e, "어댑터 쓰기 실패");
            }
        }
    }

    /// 어댑터에서 온 IP 패킷 → 프레임.
    fn outbound(&self, pkt: &mut [u8]) {
        let c = &self.counters;
        if !self.up.load(Ordering::Relaxed) {
            inc(&c.drop_tunnel_down);
            return;
        }
        let now = Instant::now();
        {
            let mut f = self.filter.lock().unwrap();
            if let Some(s) = f.snat.as_mut() {
                s.outbound(pkt, now);
            }
            let Some(info) = PacketInfo::parse(pkt) else {
                inc(&c.drop_malformed);
                return;
            };
            f.conntrack.record_outbound(&info, now);
            if now.duration_since(f.last_purge) > Duration::from_secs(10) {
                f.conntrack.purge(now);
                if let Some(s) = f.snat.as_mut() {
                    s.purge(now);
                }
                f.last_purge = now;
            }
        }
        if pkt.len() > u16::MAX as usize {
            inc(&c.drop_malformed);
            return;
        }
        match self.uplink.try_send(cstp::encode(cstp::DATA, pkt)) {
            Ok(()) => {
                inc(&c.tx_packets);
                c.tx_bytes.fetch_add(pkt.len() as u64, Ordering::Relaxed);
            }
            Err(mpsc::error::TrySendError::Full(_)) => inc(&c.drop_queue_full),
            Err(mpsc::error::TrySendError::Closed(_)) => inc(&c.drop_tunnel_down),
        }
    }
}

/// AnyConnect 연결 하나.
pub struct AcEngine {
    id: String,
    priority: u32,
    shared: Arc<Shared>,
    stop_tx: watch::Sender<bool>,
    os_rx: watch::Receiver<u64>,
    engine_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
    tun_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl AcEngine {
    /// 엔진 스레드를 띄우고 바로 돌아온다. 연결 결과는 [`AcEngine::wait_ready`]로 본다.
    pub fn start(cfg: AcRuntimeConfig) -> std::io::Result<AcEngine> {
        let (os_tx, os_rx) = watch::channel(0u64);
        let (stop_tx, stop_rx) = watch::channel(false);
        let (up_tx, up_rx) = mpsc::channel(UPLINK_QUEUE);
        let shared = Arc::new(Shared {
            id: cfg.id.clone(),
            server: cfg.server.url(),
            username: cfg.username.clone(),
            inner: Mutex::new(Inner { state: Some(AcState::Connecting), ..Default::default() }),
            ready_cv: Condvar::new(),
            filter: Mutex::new(Filter { addr: None, conntrack: ConnTrack::default(), snat: None, last_purge: Instant::now() }),
            tun: Mutex::new(None),
            up: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            counters: Counters::default(),
            os_tx,
            uplink: up_tx,
        });
        let (id, priority) = (cfg.id.clone(), cfg.priority);
        let s = shared.clone();
        let t = std::thread::Builder::new().name("anyconnect".into()).spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                Ok(rt) => rt,
                Err(e) => {
                    s.set_state(AcState::Failed, Some(e.to_string()));
                    s.set_ready(Err(AcError::Config(e.to_string())));
                    return;
                }
            };
            rt.block_on(main_loop(s.clone(), cfg, up_rx, stop_rx));
            s.up.store(false, Ordering::Relaxed);
        })?;
        tracing::info!(id = %id, "AnyConnect 엔진 시작");
        Ok(AcEngine { id, priority, shared, stop_tx, os_rx, engine_thread: Mutex::new(Some(t)), tun_thread: Mutex::new(None) })
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn priority(&self) -> u32 {
        self.priority
    }

    /// 첫 터널이 열리거나 실패할 때까지 기다린다.
    pub fn wait_ready(&self, timeout: Duration) -> Result<(), AcError> {
        let g = self.shared.inner.lock().unwrap();
        let (g, _) = self.shared.ready_cv.wait_timeout_while(g, timeout, |i| i.ready.is_none()).unwrap();
        g.ready.clone().unwrap_or_else(|| Err(AcError::Transient("게이트웨이 연결을 기다리다 시간이 다 됐습니다".into())))
    }

    /// 어댑터(규칙표가 나눠 준 몫)를 붙인다. 한 번만 부른다.
    pub fn attach(&self, tun: Arc<dyn Tun>) -> std::io::Result<()> {
        *self.shared.tun.lock().unwrap() = Some(tun.clone());
        let s = self.shared.clone();
        let t = std::thread::Builder::new().name("anyconnect-tun".into()).spawn(move || {
            let mut buf = vec![0u8; 65_536 + 256];
            while !s.stop.load(Ordering::Relaxed) {
                match tun.read(&mut buf, READ_TIMEOUT) {
                    Ok(Some(n)) => s.outbound(&mut buf[..n]),
                    Ok(None) => {}
                    Err(e) => {
                        if !s.stop.load(Ordering::Relaxed) {
                            tracing::error!(error = %e, "어댑터 읽기 실패, 읽기를 멈춥니다");
                        }
                        return;
                    }
                }
            }
        })?;
        *self.tun_thread.lock().unwrap() = Some(t);
        Ok(())
    }

    /// 규칙표에 낼 접두사. 터널이 내려가 있어도 마지막 계획을 낸다(새지 않게).
    pub fn routes(&self) -> Vec<IpNet> {
        self.shared.inner.lock().unwrap().plan.as_ref().map(|p| p.routes.clone()).unwrap_or_default()
    }

    pub fn addresses(&self) -> Vec<IpNet> {
        self.shared.inner.lock().unwrap().plan.as_ref().map(|p| vec![p.address]).unwrap_or_default()
    }

    pub fn dns(&self) -> SplitDns {
        self.shared.inner.lock().unwrap().plan.as_ref().map(|p| p.dns.clone()).unwrap_or_default()
    }

    pub fn os_changes(&self) -> watch::Receiver<u64> {
        self.os_rx.clone()
    }

    pub fn state(&self) -> AcState {
        self.shared.inner.lock().unwrap().state.unwrap_or(AcState::Connecting)
    }

    pub fn ac_status(&self) -> AcStatus {
        let s = &self.shared;
        let c = &s.counters;
        let l = |a: &AtomicU64| a.load(Ordering::Relaxed);
        let snat = s.filter.lock().unwrap().snat.as_ref().map(|n| n.rewritten).unwrap_or(0);
        let i = s.inner.lock().unwrap();
        let state = i.state.unwrap_or(AcState::Connecting);
        AcStatus {
            id: s.id.clone(),
            state,
            server: s.server.clone(),
            username: s.username.clone(),
            gateway: i.gateway,
            address: i.plan.as_ref().map(|p| p.address),
            routes: i.plan.as_ref().map(|p| p.routes.clone()).unwrap_or_default(),
            excluded: i.plan.as_ref().map(|p| p.excluded.clone()).unwrap_or_default(),
            dns: i
                .plan
                .as_ref()
                .map(|p| p.dns.domains.iter().map(|d| DnsView { domain: d.domain.clone(), nameservers: d.nameservers.clone() }).collect())
                .unwrap_or_default(),
            tunnel_all: i.plan.as_ref().is_some_and(|p| p.tunnel_all),
            mtu: i.tc.as_ref().and_then(|t| t.mtu),
            dpd_secs: i.tc.as_ref().and_then(|t| t.dpd).map(|d| d.as_secs()),
            keepalive_secs: i.tc.as_ref().and_then(|t| t.keepalive).map(|d| d.as_secs()),
            connected_secs: i.connected_at.filter(|_| state == AcState::Connected).map(|t| t.elapsed().as_secs()),
            reconnects: i.reconnects,
            last_error: i.last_error.clone(),
            warnings: i.plan.as_ref().map(|p| p.warnings.clone()).unwrap_or_default(),
            counters: AcCounters {
                tx_packets: l(&c.tx_packets),
                tx_bytes: l(&c.tx_bytes),
                rx_packets: l(&c.rx_packets),
                rx_bytes: l(&c.rx_bytes),
                dpd_sent: l(&c.dpd_sent),
                dpd_answered: l(&c.dpd_answered),
                keepalive_sent: l(&c.keepalive_sent),
                snat_rewritten: snat,
            },
            drops: AcDrops {
                tunnel_down: l(&c.drop_tunnel_down),
                queue_full: l(&c.drop_queue_full),
                malformed: l(&c.drop_malformed),
                not_for_me: l(&c.drop_not_for_me),
                unsolicited: l(&c.drop_unsolicited),
            },
        }
    }

    /// 멈춘다(게이트웨이에 끊기를 알린다). 여러 번 불러도 된다.
    pub fn stop(&self) {
        if self.shared.stop.swap(true, Ordering::Relaxed) {
            return;
        }
        let _ = self.stop_tx.send(true);
        if let Some(t) = self.engine_thread.lock().unwrap().take() {
            let _ = t.join();
        }
        self.shared.up.store(false, Ordering::Relaxed);
        if let Some(t) = self.shared.tun.lock().unwrap().take() {
            t.close();
        }
        if let Some(t) = self.tun_thread.lock().unwrap().take() {
            let _ = t.join();
        }
        self.shared.set_state(AcState::Stopped, None);
        tracing::info!(id = %self.id, "AnyConnect 엔진 정지");
    }
}

impl Drop for AcEngine {
    fn drop(&mut self) {
        self.stop();
    }
}

fn backoff(attempt: u32, base: Duration, max: Duration) -> Duration {
    let mut d = base;
    for _ in 0..attempt {
        if d >= max {
            break;
        }
        d *= 2;
    }
    let d = d.min(max);
    let fifth = d / 5;
    let jitter = rand::thread_rng().gen_range(0..=fifth.as_millis() as u64 * 2);
    d - fifth + Duration::from_millis(jitter)
}

/// 멈추라는 신호가 올 때까지(보내는 쪽이 사라져도 멈춘다).
async fn stopped(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

enum End {
    Stopped,
    /// 열렸다가 끊겼다. `drop_cookie`면 게이트웨이가 세션을 끝냈다.
    Dropped { reason: String, drop_cookie: bool },
}

struct Session {
    cookie: Option<String>,
    token: Option<String>,
}

async fn main_loop(shared: Arc<Shared>, cfg: AcRuntimeConfig, mut uplink: mpsc::Receiver<Vec<u8>>, mut stop_rx: watch::Receiver<bool>) {
    let client = Client { server: cfg.server.clone(), trust: cfg.trust.clone(), timeout: cfg.timeout };
    let mut sess = Session { cookie: None, token: cfg.token.clone() };
    let mut opened_once = false;
    let mut attempt = 0u32;
    loop {
        let r = run_session(&shared, &cfg, &client, &mut sess, &mut uplink, &mut stop_rx).await;
        shared.up.store(false, Ordering::Relaxed);
        match r {
            Ok(End::Stopped) => return,
            Ok(End::Dropped { reason, drop_cookie }) => {
                opened_once = true;
                attempt = 0;
                if drop_cookie {
                    sess.cookie = None;
                }
                tracing::warn!(id = %shared.id, %reason, "AnyConnect 터널이 끊겼습니다. 다시 연결합니다");
                let mut i = shared.inner.lock().unwrap();
                i.state = Some(AcState::Reconnecting);
                i.last_error = Some(reason);
                i.reconnects += 1;
            }
            Err(e) if !opened_once || e.is_fatal() => {
                tracing::warn!(id = %shared.id, error = %e, "AnyConnect 연결 실패. 다시 시도하지 않습니다");
                shared.set_state(AcState::Failed, Some(e.to_string()));
                shared.set_ready(Err(e));
                return;
            }
            Err(e) => {
                tracing::warn!(id = %shared.id, error = %e, "AnyConnect 다시 연결 실패");
                shared.set_state(AcState::Reconnecting, Some(e.to_string()));
            }
        }
        let wait = backoff(attempt, cfg.backoff_base, cfg.backoff_max);
        attempt = attempt.saturating_add(1);
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = stopped(&mut stop_rx) => return,
        }
    }
}

/// XML 로그인. 세션 쿠키(또는 세션 토큰)를 돌려준다.
async fn login(cfg: &AcRuntimeConfig, client: &Client, token: Option<String>) -> Result<String, AcError> {
    let mut flow = LoginFlow::new(Credentials {
        group_access: cfg.server.url(),
        group: cfg.group.clone(),
        username: cfg.username.clone(),
        password: cfg.password.clone(),
        token,
    });
    let mut cookies = Cookies::default();
    let mut path = cfg.server.path.clone();
    let mut body = flow.init_body();
    loop {
        let r = client.post_xml(&path, &body, &cookies).await?;
        cookies.absorb(&r);
        match r.status {
            200 => {}
            401 | 403 => return Err(AcError::AuthRefused(format!(" (HTTP {})", r.status))),
            n => return Err(AcError::NotAnyConnect(format!("로그인 응답 HTTP {n}"))),
        }
        let text = String::from_utf8_lossy(&r.body);
        let doc = parse_doc(&text)?;
        match flow.next(&doc)? {
            Next::Done { session_token } => {
                let c = session_token.or_else(|| cookies.get("webvpn").map(str::to_string)).ok_or_else(|| AcError::NotAnyConnect("로그인은 끝났지만 세션을 주지 않았습니다".into()))?;
                // 머리말에 그대로 넣으므로 줄바꿈 같은 것이 든 값은 받지 않는다.
                if c.is_empty() || c.len() > 4096 || !c.bytes().all(|b| b.is_ascii_graphic() && b != b';') {
                    return Err(AcError::NotAnyConnect("세션 값이 올바르지 않습니다".into()));
                }
                return Ok(c);
            }
            Next::Post { action, body: b } => {
                path = cfg.server.resolve_action(&action)?;
                body = b;
            }
        }
    }
}

async fn establish(cfg: &AcRuntimeConfig, client: &Client, sess: &mut Session) -> Result<(Stream, SocketAddr, crate::http::Response, Vec<u8>), AcError> {
    if let Some(c) = sess.cookie.clone() {
        match client.open_tunnel(&c, cfg.mtu).await {
            Ok(x) => return Ok(x),
            Err(AcError::SessionExpired(m)) => {
                tracing::info!(reason = %m, "세션이 끝나 다시 로그인합니다");
                sess.cookie = None;
            }
            Err(e) => return Err(e),
        }
    }
    let c = login(cfg, client, sess.token.take()).await?;
    sess.cookie = Some(c.clone());
    client.open_tunnel(&c, cfg.mtu).await.map_err(|e| match e {
        AcError::SessionExpired(m) => AcError::NotAnyConnect(format!("방금 받은 세션으로 터널을 열지 못했습니다: {m}")),
        e => e,
    })
}

async fn run_session(
    shared: &Arc<Shared>,
    cfg: &AcRuntimeConfig,
    client: &Client,
    sess: &mut Session,
    uplink: &mut mpsc::Receiver<Vec<u8>>,
    stop_rx: &mut watch::Receiver<bool>,
) -> Result<End, AcError> {
    let (mut stream, peer, resp, rest) = tokio::select! {
        r = establish(cfg, client, sess) => r?,
        _ = stopped(stop_rx) => return Ok(End::Stopped),
    };
    let bye = |mut s: Stream| async move {
        let _ = s.write_all(&cstp::encode(cstp::DISCONNECT, &[])).await;
        let _ = s.shutdown().await;
    };
    let tc = match cstp::parse_tunnel_config(&resp) {
        Ok(tc) => tc,
        Err(e) => {
            bye(stream).await;
            return Err(e);
        }
    };
    let plan = match plan::build(&tc, peer.ip(), &cfg.user_routes, &cfg.dns_domains) {
        Ok(p) => p,
        Err(e) => {
            bye(stream).await;
            return Err(e);
        }
    };
    for w in &plan.warnings {
        tracing::info!(id = %shared.id, "{w}");
    }
    tracing::info!(id = %shared.id, address = %tc.address, routes = plan.routes.len(), gateway = %peer, "AnyConnect 터널을 열었습니다");
    let dpd = tc.dpd.unwrap_or(DEFAULT_DPD);
    let keepalive = tc.keepalive;
    shared.install(plan, tc, peer);
    // 끊긴 동안 쌓인 옛 패킷은 버린다.
    while uplink.try_recv().is_ok() {}
    shared.up.store(true, Ordering::Relaxed);
    shared.set_ready(Ok(()));

    let mut dec = Decoder::default();
    dec.push(&rest);
    let mut buf = vec![0u8; 64 * 1024];
    let tick_every = (dpd / 4).clamp(Duration::from_millis(100), Duration::from_secs(1));
    let mut tick = tokio::time::interval(tick_every);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let (mut last_rx, mut last_tx) = (Instant::now(), Instant::now());
    let mut probing = false;
    let dropped = |reason: String, drop_cookie: bool| Ok(End::Dropped { reason, drop_cookie });
    loop {
        // 받은 프레임을 먼저 처리한다.
        loop {
            let fr = match dec.next_frame() {
                Ok(f) => f,
                Err(e) => {
                    bye(stream).await;
                    return dropped(e.to_string(), false);
                }
            };
            let Some((typ, payload)) = fr else { break };
            match typ {
                cstp::DATA => shared.inbound(payload),
                cstp::DPD_REQUEST => {
                    if stream.write_all(&cstp::encode(cstp::DPD_RESPONSE, &payload)).await.is_err() {
                        return dropped("게이트웨이에 쓰지 못했습니다".into(), false);
                    }
                    inc(&shared.counters.dpd_answered);
                    last_tx = Instant::now();
                }
                cstp::DPD_RESPONSE | cstp::KEEPALIVE => {}
                cstp::DISCONNECT | cstp::TERMINATE => return dropped("게이트웨이가 세션을 끝냈습니다".into(), true),
                cstp::COMPRESSED => {
                    bye(stream).await;
                    return dropped("게이트웨이가 압축 프레임을 보냈습니다(지원하지 않습니다)".into(), false);
                }
                other => tracing::debug!(typ = other, "모르는 CSTP 프레임"),
            }
        }
        tokio::select! {
            r = stream.read(&mut buf) => match r {
                Ok(0) => return dropped("게이트웨이가 연결을 닫았습니다".into(), false),
                Ok(n) => {
                    dec.push(&buf[..n]);
                    last_rx = Instant::now();
                    probing = false;
                }
                Err(e) => return dropped(format!("터널 읽기 실패: {e}"), false),
            },
            Some(frame) = uplink.recv() => {
                if let Err(e) = stream.write_all(&frame).await {
                    return dropped(format!("터널 쓰기 실패: {e}"), false);
                }
                last_tx = Instant::now();
            }
            _ = tick.tick() => {
                let idle = last_rx.elapsed();
                if idle > dpd * 5 / 2 {
                    bye(stream).await;
                    return dropped("게이트웨이가 응답하지 않습니다(DPD)".into(), false);
                }
                if idle > dpd && !probing {
                    probing = true;
                    inc(&shared.counters.dpd_sent);
                    if stream.write_all(&cstp::encode(cstp::DPD_REQUEST, &[])).await.is_err() {
                        return dropped("게이트웨이에 쓰지 못했습니다".into(), false);
                    }
                    last_tx = Instant::now();
                } else if keepalive.is_some_and(|k| last_tx.elapsed() > k) {
                    inc(&shared.counters.keepalive_sent);
                    if stream.write_all(&cstp::encode(cstp::KEEPALIVE, &[])).await.is_err() {
                        return dropped("게이트웨이에 쓰지 못했습니다".into(), false);
                    }
                    last_tx = Instant::now();
                }
            }
            _ = stopped(stop_rx) => {
                bye(stream).await;
                return Ok(End::Stopped);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_and_caps_with_jitter() {
        let (b, m) = (Duration::from_secs(2), Duration::from_secs(60));
        for _ in 0..50 {
            let d0 = backoff(0, b, m);
            assert!(d0 >= Duration::from_millis(1600) && d0 <= Duration::from_millis(2400), "{d0:?}");
            let d10 = backoff(10, b, m);
            assert!(d10 >= Duration::from_secs(48) && d10 <= Duration::from_secs(72), "{d10:?}");
        }
    }

    #[test]
    fn secrets_are_hidden_in_debug() {
        let mut c = AcRuntimeConfig::new("ac:x".into(), Server::parse("vpn.example").unwrap(), "u".into(), "hunter2".into());
        c.token = Some("424242".into());
        let s = format!("{c:?}");
        assert!(!s.contains("hunter2") && !s.contains("424242"), "{s}");
    }
}
