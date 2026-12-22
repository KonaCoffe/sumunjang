//! Tailscale 엔진. tsnet 보조 프로그램(`sumunjang-tailscale`, `helper/`의 Go 코드)을 띄워 tailnet에 붙는다.
//!
//! - 보조 프로그램은 OS 어댑터·경로·DNS를 건드리지 않는다. 패킷과 상태는 표준 입출력 틀([`frame`])로 오가고,
//!   어댑터와 규칙표는 agent가 맡는다(다른 사용자 엔진과 같다).
//! - 받을 대역은 보조 프로그램이 알린 것(피어 주소 /32, 피어가 알린 서브넷 경로). 연결 중(`running`)일 때만 낸다.
//! - 처음 붙을 때는 로그인 링크(`auth_url`)를 상태에 낸다. 로그인한 뒤에는 상태 폴더의 노드 키로 알아서 다시 붙는다.
//! - 보조 프로그램이 죽으면 기다렸다가 다시 띄운다(1초부터 30초까지 늘려 가며).
//! - 기본 거부: tailnet 쪽이 먼저 여는 연결은 버리고, 이 기기가 연 흐름의 응답만 들인다.
//! - OS가 다른 어댑터 주소(예: 메시 주소)를 출발지로 고르면 tailnet 주소로 바꿔 보낸다(SNAT, Tailscale은 제 주소가
//!   아닌 출발지를 버린다).

pub mod fake;
pub mod frame;

use engine_mesh::filter::ConnTrack;
use engine_mesh::packet::PacketInfo;
use engine_mesh::snat::Snat;
use frame::{read_frame, write_frame, KIND_JSON, KIND_PACKET, MAX_FRAME};
use ipnet::{IpNet, Ipv4Net};
use platform::Tun;
use serde::{Deserialize, Serialize};
use std::io::{self, BufRead, Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// 어댑터 읽기 대기. 멈춤 신호를 이 간격으로 본다.
const READ_TIMEOUT: Duration = Duration::from_millis(500);
/// 끊을 때 보조 프로그램이 스스로 끝나기를 기다리는 시간.
const STOP_WAIT: Duration = Duration::from_secs(5);
const MAX_BACKOFF: Duration = Duration::from_secs(30);

/// 엔진 하나의 설정.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TsParams {
    /// 프로필 이름. 엔진 ID는 `ts:<이름>`.
    pub name: String,
    pub priority: u32,
    /// tailnet에 보일 이름.
    pub hostname: String,
    /// 제어 서버. 비우면 Tailscale.
    pub control_url: Option<String>,
    /// 다른 기기가 알린 서브넷 경로를 쓴다.
    pub accept_routes: bool,
    /// tsnet 상태 폴더(노드 키가 들어간다. root/SYSTEM만 읽는 곳에 둔다).
    pub state_dir: PathBuf,
    /// 보조 프로그램 실행 파일.
    pub helper: PathBuf,
}

pub fn engine_id(name: &str) -> String {
    format!("ts:{name}")
}

/// 띄운 보조 프로그램 하나.
pub struct HelperIo {
    pub stdin: Box<dyn Write + Send>,
    pub stdout: Box<dyn Read + Send>,
    pub child: Box<dyn HelperChild>,
}

pub trait HelperChild: Send {
    /// 끝났으면 true. `timeout` 동안 기다린다.
    fn wait_timeout(&mut self, timeout: Duration) -> bool;
    fn kill(&mut self);
}

/// 보조 프로그램을 띄우는 쪽. 시험은 [`fake`]를 쓴다.
pub trait Spawner: Send + Sync {
    /// `expect_key`면 보조 프로그램이 첫 틀로 인증 키를 기다리게 띄운다([`send_auth_key`]).
    fn spawn(&self, expect_key: bool) -> io::Result<HelperIo>;
}

/// 사전 인증 키를 첫 틀로 넘긴다. 명령줄·환경 변수에는 남기지 않는다.
fn send_auth_key(w: &mut dyn Write, key: &str) -> io::Result<()> {
    write_frame(w, KIND_JSON, serde_json::json!({ "cmd": "auth_key", "key": key }).to_string().as_bytes())
}

/// 실제 실행 파일을 띄운다. 표준 오류는 agent 기록으로 옮긴다.
pub struct ProcessSpawner {
    pub params: TsParams,
}

impl Spawner for ProcessSpawner {
    fn spawn(&self, expect_key: bool) -> io::Result<HelperIo> {
        let p = &self.params;
        let mut cmd = Command::new(&p.helper);
        cmd.arg("--state-dir").arg(&p.state_dir).arg("--hostname").arg(&p.hostname);
        cmd.arg(format!("--accept-routes={}", p.accept_routes));
        if let Some(u) = p.control_url.as_deref().filter(|u| !u.is_empty()) {
            cmd.arg("--control-url").arg(u);
        }
        if expect_key {
            cmd.arg("--auth-key-stdin");
        }
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let mut child = cmd.spawn().map_err(|e| io::Error::new(e.kind(), format!("{}를 띄우지 못했습니다: {e}", p.helper.display())))?;
        let stdin = child.stdin.take().ok_or_else(|| io::Error::other("표준 입력 없음"))?;
        let stdout = child.stdout.take().ok_or_else(|| io::Error::other("표준 출력 없음"))?;
        if let Some(err) = child.stderr.take() {
            let id = engine_id(&p.name);
            std::thread::Builder::new().name("ts-helper-log".into()).spawn(move || {
                for line in io::BufReader::new(err).lines().map_while(Result::ok) {
                    tracing::info!(id = %id, "{line}");
                }
            })?;
        }
        Ok(HelperIo { stdin: Box::new(stdin), stdout: Box::new(stdout), child: Box::new(ProcessChild(child)) })
    }
}

struct ProcessChild(Child);

impl HelperChild for ProcessChild {
    fn wait_timeout(&mut self, timeout: Duration) -> bool {
        let until = Instant::now() + timeout;
        loop {
            match self.0.try_wait() {
                Ok(Some(_)) | Err(_) => return true,
                Ok(None) if Instant::now() >= until => return false,
                Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            }
        }
    }
    fn kill(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// 보조 프로그램이 알리는 상태(`helper/main.go`의 `Status`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperStatus {
    #[serde(default)]
    pub phase: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_url: Option<String>,
    #[serde(default, rename = "self", skip_serializing_if = "Option::is_none")]
    pub self_name: Option<String>,
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(default)]
    pub routes: Vec<String>,
    #[serde(default)]
    pub peers: Vec<Peer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Peer {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(default)]
    pub online: bool,
    #[serde(default)]
    pub routes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TsPhase {
    Starting,
    NeedsLogin,
    Connecting,
    Running,
    /// 보조 프로그램이 끝나서 다시 띄우려고 기다리는 중.
    Restarting,
    Stopped,
}

impl TsPhase {
    fn from_helper(s: &str) -> TsPhase {
        match s {
            "running" => TsPhase::Running,
            "needs_login" => TsPhase::NeedsLogin,
            "connecting" => TsPhase::Connecting,
            "stopped" => TsPhase::Restarting,
            _ => TsPhase::Starting,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Drops {
    /// tailnet 쪽이 먼저 연 연결(기본 거부).
    pub unsolicited: u64,
    /// 출발지가 tailnet 주소가 아니고 바꿀 수도 없었다.
    pub wrong_source: u64,
    pub not_ipv4: u64,
    pub malformed: u64,
    /// 아직 연결되지 않았다.
    pub not_running: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TsStatus {
    pub phase: TsPhase,
    /// 로그인이 필요할 때 열 링크.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub self_name: Option<String>,
    pub addresses: Vec<String>,
    /// 이 tailnet으로 보낼 대역(규칙표에 들어가는 것).
    pub routes: Vec<String>,
    pub peers: Vec<Peer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub restarts: u64,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub snat_rewritten: u64,
    pub drops: Drops,
}

#[derive(Default)]
struct Counters {
    tx: AtomicU64,
    rx: AtomicU64,
    unsolicited: AtomicU64,
    wrong_source: AtomicU64,
    not_ipv4: AtomicU64,
    malformed: AtomicU64,
    not_running: AtomicU64,
}

fn inc(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

struct State {
    phase: TsPhase,
    helper: HelperStatus,
    addresses: Vec<IpNet>,
    routes: Vec<IpNet>,
    restarts: u64,
    last_error: Option<String>,
}

struct Inner {
    id: String,
    priority: u32,
    tun: Arc<dyn Tun>,
    stop: AtomicBool,
    st: Mutex<State>,
    stdin: Mutex<Option<Box<dyn Write + Send>>>,
    child: Mutex<Option<Box<dyn HelperChild>>>,
    os_tx: watch::Sender<u64>,
    /// tailnet 주소(IPv4). 0이면 아직 없다.
    addr: AtomicU32,
    snat: Mutex<Snat>,
    snat_rewritten: AtomicU64,
    conntrack: Mutex<ConnTrack>,
    c: Counters,
}

pub struct TsEngine {
    inner: Arc<Inner>,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

impl TsEngine {
    /// 보조 프로그램을 띄우고 패킷을 나르기 시작한다. 처음 띄우기에 실패하면(실행 파일이 없는 등) 바로 오류를 낸다.
    /// `auth_key`는 처음 띄울 때 한 번만 넘기고 들고 있지 않는다(다시 띄울 때는 상태 폴더의 노드 키로 붙는다).
    pub fn start(id: String, priority: u32, spawner: Arc<dyn Spawner>, tun: Arc<dyn Tun>, auth_key: Option<&str>) -> io::Result<TsEngine> {
        let mut first = spawner.spawn(auth_key.is_some())?;
        if let Some(k) = auth_key {
            if let Err(e) = send_auth_key(first.stdin.as_mut(), k) {
                first.child.kill();
                return Err(e);
            }
        }
        let (os_tx, _) = watch::channel(0u64);
        let inner = Arc::new(Inner {
            id,
            priority,
            tun,
            stop: AtomicBool::new(false),
            st: Mutex::new(State { phase: TsPhase::Starting, helper: HelperStatus::default(), addresses: vec![], routes: vec![], restarts: 0, last_error: None }),
            stdin: Mutex::new(None),
            child: Mutex::new(None),
            os_tx,
            addr: AtomicU32::new(0),
            snat: Mutex::new(Snat::new(Ipv4Addr::UNSPECIFIED)),
            snat_rewritten: AtomicU64::new(0),
            conntrack: Mutex::new(ConnTrack::default()),
            c: Counters::default(),
        });
        let i2 = inner.clone();
        let sup = std::thread::Builder::new().name("ts-helper".into()).spawn(move || supervise(i2, spawner, first))?;
        let i3 = inner.clone();
        let up = std::thread::Builder::new().name("ts-tun".into()).spawn(move || uplink_loop(i3))?;
        Ok(TsEngine { inner, threads: Mutex::new(vec![sup, up]) })
    }

    pub fn id(&self) -> &str {
        &self.inner.id
    }

    pub fn priority(&self) -> u32 {
        self.inner.priority
    }

    pub fn phase(&self) -> TsPhase {
        self.inner.st.lock().unwrap().phase
    }

    /// 규칙표에 낼 대역. 연결 중일 때만.
    pub fn claims(&self) -> Vec<IpNet> {
        let st = self.inner.st.lock().unwrap();
        if st.phase == TsPhase::Running {
            st.routes.clone()
        } else {
            vec![]
        }
    }

    /// 어댑터에 붙일 tailnet 주소. 연결 중일 때만.
    pub fn addresses(&self) -> Vec<IpNet> {
        let st = self.inner.st.lock().unwrap();
        if st.phase == TsPhase::Running {
            st.addresses.clone()
        } else {
            vec![]
        }
    }

    pub fn os_changes(&self) -> watch::Receiver<u64> {
        self.inner.os_tx.subscribe()
    }

    pub fn status(&self) -> TsStatus {
        let i = &self.inner;
        let st = i.st.lock().unwrap();
        let ld = |c: &AtomicU64| c.load(Ordering::Relaxed);
        TsStatus {
            phase: st.phase,
            auth_url: if st.phase == TsPhase::NeedsLogin { st.helper.auth_url.clone().filter(|u| !u.is_empty()) } else { None },
            self_name: st.helper.self_name.clone().filter(|s| !s.is_empty()),
            addresses: st.addresses.iter().map(|a| a.to_string()).collect(),
            routes: st.routes.iter().map(|a| a.to_string()).collect(),
            peers: st.helper.peers.clone(),
            last_error: st.last_error.clone(),
            restarts: st.restarts,
            tx_packets: ld(&i.c.tx),
            rx_packets: ld(&i.c.rx),
            snat_rewritten: ld(&i.snat_rewritten),
            drops: Drops {
                unsolicited: ld(&i.c.unsolicited),
                wrong_source: ld(&i.c.wrong_source),
                not_ipv4: ld(&i.c.not_ipv4),
                malformed: ld(&i.c.malformed),
                not_running: ld(&i.c.not_running),
            },
        }
    }

    /// 로그인 링크를 새로 받는다(링크가 만료됐을 때).
    pub fn login(&self) -> io::Result<()> {
        self.inner.command("login")
    }

    /// 이 기기를 tailnet에서 로그아웃한다. 다음 연결에는 다시 로그인해야 한다.
    pub fn logout(&self) -> io::Result<()> {
        self.inner.command("logout")
    }

    /// 보조 프로그램을 끝내고 어댑터 몫을 닫는다. 여러 번 불러도 된다(블로킹).
    pub fn stop(&self) {
        let i = &self.inner;
        if i.stop.swap(true, Ordering::SeqCst) {
            return;
        }
        // 표준 입력을 닫으면 보조 프로그램이 정리하고 끝난다. 끝나지 않으면 죽인다.
        // 보조 프로그램이 멈춰 쓰기가 막혀 있으면 표준 입력 잠금을 못 얻으니, 그때는 먼저 죽여 쓰기를 풀어 준다.
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            if let Ok(mut g) = i.stdin.try_lock() {
                drop(g.take());
                break;
            }
            if Instant::now() >= deadline {
                if let Some(mut c) = i.child.lock().unwrap().take() {
                    c.kill();
                }
                drop(i.stdin.lock().unwrap().take());
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        if let Some(mut c) = i.child.lock().unwrap().take() {
            if !c.wait_timeout(STOP_WAIT) {
                tracing::warn!(id = %i.id, "보조 프로그램이 끝나지 않아 죽입니다");
            }
            c.kill();
        }
        i.tun.close();
        for t in self.threads.lock().unwrap().drain(..) {
            let _ = t.join();
        }
        let mut st = i.st.lock().unwrap();
        st.phase = TsPhase::Stopped;
        st.routes.clear();
        st.addresses.clear();
    }
}

impl Drop for TsEngine {
    fn drop(&mut self) {
        self.stop();
    }
}

impl Inner {
    fn command(&self, cmd: &str) -> io::Result<()> {
        let body = serde_json::json!({ "cmd": cmd }).to_string();
        match self.stdin.lock().unwrap().as_mut() {
            Some(w) => write_frame(w.as_mut(), KIND_JSON, body.as_bytes()),
            None => Err(io::Error::new(io::ErrorKind::NotConnected, "보조 프로그램이 떠 있지 않습니다")),
        }
    }

    fn bump(&self) {
        self.os_tx.send_modify(|v| *v += 1);
    }

    /// 보조 프로그램 상태를 받아 들인다. 규칙표·주소가 바뀌면 agent에 알린다.
    fn apply_status(&self, h: HelperStatus) {
        let phase = TsPhase::from_helper(&h.phase);
        let addresses: Vec<IpNet> = h.addresses.iter().filter_map(|a| a.parse::<Ipv4Net>().ok()).filter(|a| a.prefix_len() == 32).map(IpNet::V4).collect();
        let routes: Vec<IpNet> = h.routes.iter().filter_map(|r| r.parse::<Ipv4Net>().ok()).filter(|r| r.prefix_len() > 1).map(|r| IpNet::V4(r.trunc())).collect();
        let addr = addresses.first().map(|a| match a.addr() {
            IpAddr::V4(v) => u32::from(v),
            IpAddr::V6(_) => 0,
        });
        let changed = {
            let mut st = self.st.lock().unwrap();
            let was_running = st.phase == TsPhase::Running;
            let changed = was_running != (phase == TsPhase::Running) || st.addresses != addresses || st.routes != routes;
            if phase == TsPhase::Running {
                st.last_error = None;
            } else if let Some(e) = h.error.clone().filter(|e| !e.is_empty()) {
                st.last_error = Some(e);
            }
            st.phase = phase;
            st.addresses = addresses;
            st.routes = routes;
            st.helper = h;
            changed
        };
        self.addr.store(if phase == TsPhase::Running { addr.unwrap_or(0) } else { 0 }, Ordering::Relaxed);
        if changed {
            tracing::info!(id = %self.id, phase = ?phase, "Tailscale 상태가 바뀌었습니다");
            self.bump();
        }
    }

    /// 보조 프로그램이 끝났다: 규칙표에서 빼고 다시 띄울 준비를 한다.
    fn helper_gone(&self, why: Option<String>) {
        drop(self.stdin.lock().unwrap().take());
        if let Some(mut c) = self.child.lock().unwrap().take() {
            if !c.wait_timeout(Duration::from_secs(1)) {
                c.kill();
            }
        }
        self.addr.store(0, Ordering::Relaxed);
        let mut st = self.st.lock().unwrap();
        let had = st.phase == TsPhase::Running || !st.routes.is_empty() || !st.addresses.is_empty();
        if !self.stop.load(Ordering::SeqCst) {
            st.phase = TsPhase::Restarting;
            st.restarts += 1;
            if let Some(w) = why {
                st.last_error = Some(w);
            }
        }
        st.routes.clear();
        st.addresses.clear();
        drop(st);
        if had {
            self.bump();
        }
    }

    /// 멈춤 신호를 보며 잔다. 멈추라면 false.
    fn sleep(&self, d: Duration) -> bool {
        let until = Instant::now() + d;
        while Instant::now() < until {
            if self.stop.load(Ordering::SeqCst) {
                return false;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        !self.stop.load(Ordering::SeqCst)
    }
}

/// 보조 프로그램을 돌보는 스레드: 표준 출력을 읽고, 끝나면 기다렸다가 다시 띄운다.
fn supervise(inner: Arc<Inner>, spawner: Arc<dyn Spawner>, first: HelperIo) {
    let mut next = Some(first);
    let mut attempt: u32 = 0;
    while !inner.stop.load(Ordering::SeqCst) {
        let io = match next.take() {
            Some(io) => io,
            None => match spawner.spawn(false) {
                Ok(io) => io,
                Err(e) => {
                    tracing::warn!(id = %inner.id, error = %e, "보조 프로그램을 다시 띄우지 못했습니다");
                    inner.st.lock().unwrap().last_error = Some(e.to_string());
                    attempt = attempt.saturating_add(1);
                    if !inner.sleep(backoff(attempt)) {
                        break;
                    }
                    continue;
                }
            },
        };
        *inner.stdin.lock().unwrap() = Some(io.stdin);
        *inner.child.lock().unwrap() = Some(io.child);
        // 멈추는 사이에 들어왔으면 바로 정리한다.
        if inner.stop.load(Ordering::SeqCst) {
            drop(inner.stdin.lock().unwrap().take());
            if let Some(mut c) = inner.child.lock().unwrap().take() {
                if !c.wait_timeout(STOP_WAIT) {
                    c.kill();
                }
            }
            break;
        }
        let began = Instant::now();
        let why = downlink(&inner, io.stdout);
        if inner.stop.load(Ordering::SeqCst) {
            break;
        }
        tracing::warn!(id = %inner.id, reason = ?why, "보조 프로그램이 끝났습니다. 다시 띄웁니다");
        inner.helper_gone(why);
        attempt = if began.elapsed() > MAX_BACKOFF { 1 } else { attempt.saturating_add(1) };
        if !inner.sleep(backoff(attempt)) {
            break;
        }
    }
}

fn backoff(attempt: u32) -> Duration {
    let secs = 1u64 << attempt.saturating_sub(1).min(5);
    Duration::from_secs(secs).min(MAX_BACKOFF)
}

/// 보조 프로그램 → agent. 끝나면 이유를 돌려준다.
fn downlink(inner: &Inner, mut stdout: Box<dyn Read + Send>) -> Option<String> {
    let mut buf = vec![0u8; MAX_FRAME];
    let mut last_purge = Instant::now();
    loop {
        let (kind, n) = match read_frame(stdout.as_mut(), &mut buf) {
            Ok(v) => v,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return None,
            Err(e) => return Some(format!("보조 프로그램 출력을 읽지 못했습니다: {e}")),
        };
        match kind {
            KIND_PACKET => {
                let now = Instant::now();
                if now.duration_since(last_purge) > Duration::from_secs(10) {
                    last_purge = now;
                    inner.conntrack.lock().unwrap().purge(now);
                    inner.snat.lock().unwrap().purge(now);
                }
                deliver(inner, &mut buf[..n], now);
            }
            KIND_JSON => match serde_json::from_slice::<HelperStatus>(&buf[..n]) {
                Ok(h) => inner.apply_status(h),
                Err(e) => tracing::warn!(id = %inner.id, error = %e, "보조 프로그램 상태를 읽지 못했습니다"),
            },
            k => tracing::warn!(id = %inner.id, kind = k, "모르는 틀"),
        }
    }
}

/// tailnet에서 온 패킷을 어댑터로. 이 기기가 연 흐름의 응답만 들인다.
fn deliver(inner: &Inner, pkt: &mut [u8], now: Instant) {
    let c = &inner.c;
    let Some(info) = PacketInfo::parse(pkt) else {
        inc(&c.malformed);
        return;
    };
    if !matches!(info.dst, IpAddr::V4(_)) {
        inc(&c.not_ipv4);
        return;
    }
    if !inner.conntrack.lock().unwrap().is_reply(&info, now) {
        inc(&c.unsolicited);
        return;
    }
    inner.snat.lock().unwrap().inbound(pkt, now);
    inc(&c.rx);
    if let Err(e) = inner.tun.write(pkt) {
        tracing::debug!(id = %inner.id, error = %e, "어댑터 쓰기 실패");
    }
}

/// 어댑터 몫 → 보조 프로그램(블로킹 스레드).
fn uplink_loop(inner: Arc<Inner>) {
    let mut buf = vec![0u8; MAX_FRAME];
    let c = &inner.c;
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
        let cur = inner.addr.load(Ordering::Relaxed);
        if cur == 0 {
            inc(&c.not_running);
            continue;
        }
        let pkt = &mut buf[..n];
        let now = Instant::now();
        let before = PacketInfo::parse(pkt).map(|i| i.src);
        {
            let mut s = inner.snat.lock().unwrap();
            if s.addr != Ipv4Addr::from(cur) {
                *s = Snat::new(Ipv4Addr::from(cur));
            }
            s.outbound(pkt, now);
        }
        let Some(info) = PacketInfo::parse(pkt) else {
            inc(&c.malformed);
            continue;
        };
        let IpAddr::V4(src) = info.src else {
            inc(&c.not_ipv4);
            continue;
        };
        if u32::from(src) != cur {
            inc(&c.wrong_source);
            continue;
        }
        if before.is_some_and(|b| b != info.src) {
            inc(&inner.snat_rewritten);
        }
        inner.conntrack.lock().unwrap().record_outbound(&info, now);
        let mut guard = inner.stdin.lock().unwrap();
        let Some(w) = guard.as_mut() else {
            inc(&c.not_running);
            continue;
        };
        match write_frame(w.as_mut(), KIND_PACKET, pkt) {
            Ok(()) => inc(&c.tx),
            Err(e) => tracing::debug!(id = %inner.id, error = %e, "보조 프로그램에 쓰지 못했습니다"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_to_cap() {
        let v: Vec<u64> = (1..=8).map(|a| backoff(a).as_secs()).collect();
        assert_eq!(v, vec![1, 2, 4, 8, 16, 30, 30, 30]);
    }

    #[test]
    fn helper_phase_names() {
        assert_eq!(TsPhase::from_helper("running"), TsPhase::Running);
        assert_eq!(TsPhase::from_helper("needs_login"), TsPhase::NeedsLogin);
        assert_eq!(TsPhase::from_helper("???"), TsPhase::Starting);
    }
}
