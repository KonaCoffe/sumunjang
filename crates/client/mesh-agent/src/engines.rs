//! 엔진 여러 개를 가상 어댑터 하나에 붙이는 층(설계 4.2).
//!
//! - **어댑터는 하나**: 에이전트가 TUN을 하나 만들고, [`TunMux`]가 읽은 패킷을 규칙표대로 엔진에 나눠 준다.
//!   엔진은 [`TunMux::port`]가 주는 `platform::Tun`을 자기 어댑터처럼 쓴다(쓰기는 실제 어댑터로 바로 간다).
//!   그래서 `engine-mesh`는 고치지 않고 그대로 붙는다.
//! - **규칙표는 하나**: [`RuleTable::build`]가 엔진들의 접두사를 한 줄로 세운다. 서버가 내린 잠긴 규칙(sumunjang mesh:
//!   피어, 서브넷, 출구)이 맨 앞이고, 그 뒤에 사용자 엔진(표준 WireGuard 등)의 규칙이 우선순위대로 온다.
//! - **먼저 맞는 규칙이 이긴다**: 앞줄이 덮는 부분은 뒷줄에서 뺀다(`engine_mesh::egress::subtract`).
//!   결과는 서로 겹치지 않으므로 OS의 최장 일치 경로와 첫 일치가 같다. 사용자 엔진은 서버 규칙을 덮어쓸 수 없다.
//! - **OS 상태도 하나**: [`merge_desired`]가 엔진별 원하는 상태를 합친다. 출구 노드 조합표(`gateway`)는
//!   잠긴 엔진(서버)에서만 받는다. 사용자 엔진은 이 기기를 출구 노드로 만들 수 없다.

use engine_mesh::egress::{subtract, EgressAction};
use engine_mesh::DesiredOs;
use ipnet::IpNet;
use platform::{Route, Tun};
use serde::Serialize;
use std::collections::{BTreeSet, HashMap};
use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::sync::watch;

/// sumunjang mesh 엔진의 ID. 서버 규칙(잠김)을 낸다.
pub const MESH_ENGINE: &str = "mesh";

/// 엔진이 규칙표에 내는 한 줄.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Claim {
    pub prefix: IpNet,
    /// true면 이 엔진이 받지 않고 "직접"(원래 인터넷)으로 둔다. 서버 출구 규칙의 `direct`를 뒤 규칙이 덮지 못하게 한다.
    pub direct: bool,
}

/// 엔진 하나. sumunjang mesh와 표준 WireGuard가 구현한다.
pub trait VpnEngine: Send + Sync {
    /// `mesh`, `wg:<이름>`.
    fn id(&self) -> &str;
    /// 서버가 내린 잠긴 규칙인가. 잠긴 엔진의 규칙은 사용자 엔진보다 앞에 온다.
    fn locked(&self) -> bool;
    /// 규칙표 안에서의 순서(작을수록 앞). 잠긴 엔진끼리, 사용자 엔진끼리 비교한다.
    fn priority(&self) -> u32;
    /// 이 엔진이 가져갈 접두사(엔진 안의 순서대로).
    fn claims(&self) -> Vec<Claim>;
    /// 이 엔진이 OS에 원하는 상태. 사용자 엔진의 경로는 규칙표에서 다시 계산하므로 주소·DNS만 쓴다.
    fn desired_os(&self) -> DesiredOs;
    /// OS 상태가 바뀔 때마다 올라가는 값.
    fn os_changes(&self) -> watch::Receiver<u64>;
    fn status(&self) -> serde_json::Value;
    /// 멈춘다. 여러 번 불러도 된다.
    fn stop(&self);
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Rule {
    pub prefix: IpNet,
    /// 받을 엔진. `direct`면 비어 있다.
    pub engine: String,
    pub locked: bool,
    pub direct: bool,
    /// 사용자가 앱에서 정한 규칙([`UserRoute`])에서 왔다.
    #[serde(default)]
    pub custom: bool,
}

/// 사용자 규칙의 `via`: 엔진에 넣지 않고 원래 인터넷으로 둔다.
pub const VIA_DIRECT: &str = "direct";

/// 사용자가 앱에서 정한 라우팅 규칙. `via`는 사용자 엔진 ID(`forti:이름`, `ac:이름`, `axgate:이름`, `wg:이름`,
/// `ts:이름`) 또는 [`VIA_DIRECT`]. 서버 규칙(잠김) 뒤, 엔진이 스스로 낸 규칙 앞에 온다.
/// 그 엔진이 붙어 있을 때만 쓴다(끊긴 엔진으로 가는 규칙은 없는 것처럼 둔다).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct UserRoute {
    pub prefix: IpNet,
    pub via: String,
    /// 이 기기에서 쓰는가. 환경에 따라 끄고 켠다. 끈 규칙은 규칙표에 넣지 않는다.
    /// 기기마다 다른 값이라 서버와 맞추지 않는다(앱의 개인 설정 맞추기는 이 값을 보내지 않고, 합친 결과를 넣을 때 이 기기 값을 그대로 둔다).
    #[serde(default = "enabled_default")]
    pub enabled: bool,
}

fn enabled_default() -> bool {
    true
}

/// 합친 규칙표. 줄은 서로 겹치지 않고, 앞줄이 우선이다.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RuleTable {
    pub rules: Vec<Rule>,
}

/// 규칙표 입력 한 묶음(엔진 하나).
#[derive(Debug, Clone)]
pub struct EngineClaims {
    pub engine: String,
    pub locked: bool,
    pub priority: u32,
    pub claims: Vec<Claim>,
}

impl RuleTable {
    /// 잠긴 엔진 먼저, 같은 쪽에서는 `priority`, 같으면 들어온 순서. 엔진 안에서는 엔진이 준 순서.
    /// 사용자 엔진의 0/0(과 /1 쪼개기)은 버린다(설계: 0/0을 설치하지 않는다).
    pub fn build(input: Vec<EngineClaims>) -> RuleTable {
        Self::build_with(input, &[], &[])
    }

    /// [`build`](Self::build)에 사용자 규칙을 더한다: 잠긴 엔진 다음, 사용자 엔진의 규칙 앞.
    /// `via` 엔진이 `input`에 없거나 잠긴 엔진이면 그 규칙은 건너뛴다. /0·/1은 쓰지 않는다.
    /// `off`는 사용자가 끈 대역이다. 잠기지 않은 엔진이 낸 같은 대역의 줄은 규칙표에 넣지 않는다.
    pub fn build_with(mut input: Vec<EngineClaims>, user: &[UserRoute], off: &[IpNet]) -> RuleTable {
        input.sort_by_key(|e| (!e.locked, e.priority));
        let unlocked: BTreeSet<String> = input.iter().filter(|e| !e.locked).map(|e| e.engine.clone()).collect();
        let mut rules: Vec<Rule> = vec![];
        let mut user_done = false;
        let push = |rules: &mut Vec<Rule>, prefix: IpNet, engine: &str, locked: bool, direct: bool, custom: bool| {
            let holes: Vec<IpNet> = rules.iter().map(|r| r.prefix).collect();
            for piece in subtract(prefix, &holes) {
                rules.push(Rule { prefix: piece, engine: if direct { String::new() } else { engine.to_string() }, locked, direct, custom });
            }
        };
        let add_user = |rules: &mut Vec<Rule>| {
            for u in user.iter().filter(|u| u.enabled) {
                let p = u.prefix.trunc();
                if p.prefix_len() <= 1 {
                    continue;
                }
                let direct = u.via == VIA_DIRECT;
                if direct || unlocked.contains(&u.via) {
                    push(rules, p, &u.via, false, direct, true);
                }
            }
        };
        for e in input {
            if !e.locked && !user_done {
                add_user(&mut rules);
                user_done = true;
            }
            for c in e.claims {
                let p = c.prefix.trunc();
                if p.prefix_len() == 0 || (!e.locked && p.prefix_len() <= 1) {
                    continue;
                }
                // 사용자가 끈 대역(사용자 엔진이 스스로 낸 규칙만 끌 수 있다. 서버 규칙은 잠겨 있다).
                if !e.locked && off.contains(&p) {
                    continue;
                }
                push(&mut rules, p, &e.engine, e.locked, c.direct, false);
            }
        }
        if !user_done {
            add_user(&mut rules);
        }
        RuleTable { rules }
    }

    /// 첫 일치(줄이 겹치지 않으므로 유일한 일치).
    pub fn lookup(&self, ip: IpAddr) -> Option<&Rule> {
        self.rules.iter().find(|r| r.prefix.contains(&ip))
    }

    /// 이 엔진이 받는 접두사들(겹친 부분을 뺀 뒤).
    pub fn prefixes_of<'a>(&'a self, engine: &'a str) -> impl Iterator<Item = IpNet> + 'a {
        self.rules.iter().filter(move |r| !r.direct && r.engine == engine).map(|r| r.prefix)
    }
}

/// sumunjang mesh 엔진의 규칙: 설치할 경로 전부(피어, 서브넷, 출구 Via/Block) 다음에 출구 `direct` 접두사.
pub fn mesh_claims(desired: &DesiredOs, egress: &engine_mesh::egress::EgressPlan) -> Vec<Claim> {
    let mut v: Vec<Claim> = desired.routes.iter().map(|r| Claim { prefix: r.prefix, direct: false }).collect();
    v.extend(egress.entries.iter().filter(|e| e.action == EgressAction::Direct).map(|e| Claim { prefix: e.prefix, direct: true }));
    v
}

/// 엔진별 원하는 상태를 합친다. `parts`는 (엔진 ID, 잠김, 원하는 상태).
///
/// - 주소: 순서대로 합집합.
/// - 경로: 잠긴 엔진은 원하는 경로 그대로(경로 종류 Tun/Blackhole을 지킨다), 사용자 엔진은 규칙표에서 그 엔진이 받는
///   접두사만 어댑터 경로로. 그래서 사용자 엔진 경로는 서버 규칙과 겹치지 않는다.
/// - DNS: 도메인 단위로 합치고 같은 도메인은 앞(잠긴 엔진)이 이긴다.
/// - 방화벽·출구 노드 조합표: 잠긴 엔진 것만.
pub fn merge_desired(parts: &[(String, bool, DesiredOs)], table: &RuleTable) -> DesiredOs {
    let mut out = DesiredOs::default();
    let mut ordered: Vec<&(String, bool, DesiredOs)> = parts.iter().collect();
    ordered.sort_by_key(|(_, locked, _)| !*locked);
    let mut routes: BTreeSet<Route> = BTreeSet::new();
    for (id, locked, d) in ordered {
        for a in &d.addresses {
            if !out.addresses.contains(a) {
                out.addresses.push(*a);
            }
        }
        if *locked {
            routes.extend(d.routes.iter().copied());
            out.firewall.tun_only.extend(d.firewall.tun_only.iter().copied());
            out.firewall.block.extend(d.firewall.block.iter().copied());
            out.gateway.extend(d.gateway.iter().cloned());
        } else {
            routes.extend(table.prefixes_of(id).map(Route::tun));
        }
        for dom in &d.dns.domains {
            if !out.dns.domains.iter().any(|x| x.domain == dom.domain) {
                out.dns.domains.push(dom.clone());
            }
        }
    }
    out.routes = routes;
    out
}

/// sumunjang mesh 엔진(`engine-mesh`)을 [`VpnEngine`]으로 본다. 서버 규칙이라 잠겨 있다.
pub struct MeshEngine(pub Arc<engine_mesh::Engine>);

impl VpnEngine for MeshEngine {
    fn id(&self) -> &str {
        MESH_ENGINE
    }
    fn locked(&self) -> bool {
        true
    }
    fn priority(&self) -> u32 {
        0
    }
    fn claims(&self) -> Vec<Claim> {
        mesh_claims(&self.0.desired_os(), &self.0.status().egress)
    }
    fn desired_os(&self) -> DesiredOs {
        self.0.desired_os()
    }
    fn os_changes(&self) -> watch::Receiver<u64> {
        self.0.os_changes()
    }
    fn status(&self) -> serde_json::Value {
        serde_json::to_value(self.0.status()).unwrap_or_default()
    }
    fn stop(&self) {
        self.0.stop()
    }
}

/// IP 패킷의 목적지 주소.
pub fn packet_dst(p: &[u8]) -> Option<IpAddr> {
    match p.first()? >> 4 {
        4 if p.len() >= 20 => Some(IpAddr::from(<[u8; 4]>::try_from(&p[16..20]).ok()?)),
        6 if p.len() >= 40 => Some(IpAddr::from(<[u8; 16]>::try_from(&p[24..40]).ok()?)),
        _ => None,
    }
}

const PORT_QUEUE: usize = 1024;
const READ_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Debug, Default, Serialize)]
pub struct MuxCounters {
    pub dispatched: u64,
    pub no_rule: u64,
    pub direct: u64,
    pub queue_full: u64,
}

/// (세대, 대기열)
type PortSlot = (u64, SyncSender<Vec<u8>>);

struct MuxShared {
    real: Arc<dyn Tun>,
    table: RwLock<RuleTable>,
    /// 엔진 ID → (세대, 대기열). 세대는 같은 ID의 새 포트와 옛 포트를 가른다.
    ports: Mutex<HashMap<String, PortSlot>>,
    next_gen: AtomicU64,
    stop: AtomicBool,
    dispatched: AtomicU64,
    no_rule: AtomicU64,
    direct: AtomicU64,
    queue_full: AtomicU64,
}

/// 실제 어댑터 하나를 엔진들이 나눠 쓰게 한다. 읽기 스레드 하나가 규칙표로 패킷을 나눈다.
pub struct TunMux {
    shared: Arc<MuxShared>,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl TunMux {
    pub fn start(real: Arc<dyn Tun>) -> io::Result<Arc<TunMux>> {
        let shared = Arc::new(MuxShared {
            real,
            table: RwLock::new(RuleTable::default()),
            ports: Mutex::new(HashMap::new()),
            next_gen: AtomicU64::new(1),
            stop: AtomicBool::new(false),
            dispatched: AtomicU64::new(0),
            no_rule: AtomicU64::new(0),
            direct: AtomicU64::new(0),
            queue_full: AtomicU64::new(0),
        });
        let s = shared.clone();
        let t = std::thread::Builder::new().name("sumunjang-tun-mux".into()).spawn(move || mux_loop(s))?;
        Ok(Arc::new(TunMux { shared, thread: Mutex::new(Some(t)) }))
    }

    pub fn name(&self) -> &str {
        self.shared.real.name()
    }

    pub fn set_table(&self, t: RuleTable) {
        *self.shared.table.write().unwrap() = t;
    }

    pub fn table(&self) -> RuleTable {
        self.shared.table.read().unwrap().clone()
    }

    /// 엔진 하나가 쓸 어댑터. 같은 ID로 다시 부르면 앞의 것은 끊긴다.
    pub fn port(&self, engine: &str) -> Arc<dyn Tun> {
        let (tx, rx) = sync_channel(PORT_QUEUE);
        let gen = self.shared.next_gen.fetch_add(1, Ordering::Relaxed);
        self.shared.ports.lock().unwrap().insert(engine.to_string(), (gen, tx));
        Arc::new(MuxPort { engine: engine.to_string(), gen, shared: self.shared.clone(), rx: Mutex::new(rx), closed: AtomicBool::new(false) })
    }

    pub fn counters(&self) -> MuxCounters {
        let s = &self.shared;
        MuxCounters {
            dispatched: s.dispatched.load(Ordering::Relaxed),
            no_rule: s.no_rule.load(Ordering::Relaxed),
            direct: s.direct.load(Ordering::Relaxed),
            queue_full: s.queue_full.load(Ordering::Relaxed),
        }
    }

    /// 읽기를 멈추고 실제 어댑터를 닫는다(OS가 어댑터와 그 경로를 지운다).
    pub fn stop(&self) {
        if self.shared.stop.swap(true, Ordering::Relaxed) {
            return;
        }
        self.shared.real.close();
        self.shared.ports.lock().unwrap().clear();
        if let Some(t) = self.thread.lock().unwrap().take() {
            let _ = t.join();
        }
    }
}

impl Drop for TunMux {
    fn drop(&mut self) {
        self.stop();
    }
}

fn mux_loop(s: Arc<MuxShared>) {
    let mut buf = vec![0u8; 65_536 + 256];
    while !s.stop.load(Ordering::Relaxed) {
        let n = match s.real.read(&mut buf, READ_TIMEOUT) {
            Ok(Some(n)) => n,
            Ok(None) => continue,
            Err(e) => {
                if !s.stop.load(Ordering::Relaxed) {
                    tracing::error!(error = %e, "어댑터 읽기 실패, 읽기를 멈춥니다");
                }
                return;
            }
        };
        let pkt = &buf[..n];
        let target = packet_dst(pkt).and_then(|ip| s.table.read().unwrap().lookup(ip).map(|r| (r.direct, r.engine.clone())));
        match target {
            None => {
                s.no_rule.fetch_add(1, Ordering::Relaxed);
            }
            Some((true, _)) => {
                s.direct.fetch_add(1, Ordering::Relaxed);
            }
            Some((false, engine)) => {
                let tx = s.ports.lock().unwrap().get(&engine).map(|(_, tx)| tx.clone());
                match tx.map(|tx| tx.try_send(pkt.to_vec())) {
                    Some(Ok(())) => {
                        s.dispatched.fetch_add(1, Ordering::Relaxed);
                    }
                    Some(Err(TrySendError::Full(_))) => {
                        s.queue_full.fetch_add(1, Ordering::Relaxed);
                    }
                    Some(Err(TrySendError::Disconnected(_))) | None => {
                        s.no_rule.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
    }
}

/// 엔진 하나가 보는 어댑터. 읽기는 자기 몫의 대기열에서, 쓰기는 실제 어댑터로.
struct MuxPort {
    engine: String,
    gen: u64,
    shared: Arc<MuxShared>,
    rx: Mutex<Receiver<Vec<u8>>>,
    closed: AtomicBool,
}

fn closed_err() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "어댑터가 닫혔습니다")
}

impl Tun for MuxPort {
    fn name(&self) -> &str {
        self.shared.real.name()
    }

    fn read(&self, buf: &mut [u8], timeout: Duration) -> io::Result<Option<usize>> {
        if self.closed.load(Ordering::Relaxed) || self.shared.stop.load(Ordering::Relaxed) {
            return Err(closed_err());
        }
        match self.rx.lock().unwrap().recv_timeout(timeout) {
            Ok(p) => {
                let n = p.len().min(buf.len());
                buf[..n].copy_from_slice(&p[..n]);
                Ok(Some(n))
            }
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(RecvTimeoutError::Disconnected) => Err(closed_err()),
        }
    }

    fn write(&self, packet: &[u8]) -> io::Result<()> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(closed_err());
        }
        self.shared.real.write(packet)
    }

    /// 이 엔진 몫만 닫는다. 실제 어댑터는 [`TunMux::stop`]이 닫는다.
    fn close(&self) {
        if self.closed.swap(true, Ordering::Relaxed) {
            return;
        }
        let mut ports = self.shared.ports.lock().unwrap();
        // 같은 ID로 새 포트가 생겼으면 그것은 두고 간다.
        if ports.get(&self.engine).is_some_and(|(g, _)| *g == self.gen) {
            ports.remove(&self.engine);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use platform::fake::FakeTun;
    use platform::{DnsDomain, FirewallRules, RouteKind, SplitDns};

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }
    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }
    fn claims(engine: &str, locked: bool, priority: u32, v: &[(&str, bool)]) -> EngineClaims {
        EngineClaims {
            engine: engine.into(),
            locked,
            priority,
            claims: v.iter().map(|(p, d)| Claim { prefix: net(p), direct: *d }).collect(),
        }
    }

    #[test]
    fn locked_rules_come_first_and_win() {
        // 사용자 엔진이 먼저 들어와도 서버(잠긴) 규칙이 앞이다.
        let t = RuleTable::build(vec![
            claims("wg:office", false, 0, &[("10.0.0.0/8", false)]),
            claims(MESH_ENGINE, true, 0, &[("10.20.0.0/16", false), ("100.64.0.2/32", false), ("10.30.0.0/16", true)]),
        ]);
        assert_eq!(t.rules[0].engine, MESH_ENGINE);
        assert!(t.rules[0].locked);
        assert_eq!(t.lookup(ip("10.20.1.1")).unwrap().engine, MESH_ENGINE, "서버 출구 규칙이 사용자 규칙을 이긴다");
        assert!(t.lookup(ip("10.30.1.1")).unwrap().direct, "서버의 direct도 사용자 규칙에 덮이지 않는다");
        assert_eq!(t.lookup(ip("10.99.0.1")).unwrap().engine, "wg:office");
        assert_eq!(t.lookup(ip("100.64.0.2")).unwrap().engine, MESH_ENGINE);
        assert!(t.lookup(ip("8.8.8.8")).is_none());
        // 줄은 겹치지 않는다: 사용자 10/8에서 서버의 두 /16이 빠졌다.
        let wg: Vec<IpNet> = t.prefixes_of("wg:office").collect();
        assert!(!wg.iter().any(|p| p.contains(&ip("10.20.0.1")) || p.contains(&ip("10.30.0.1"))));
        assert!(wg.iter().any(|p| p.contains(&ip("10.21.0.1"))));
        for (i, a) in t.rules.iter().enumerate() {
            for b in &t.rules[i + 1..] {
                assert!(!a.prefix.contains(&b.prefix.network()) && !b.prefix.contains(&a.prefix.network()), "{a:?} {b:?}");
            }
        }
    }

    #[test]
    fn user_engines_follow_priority_first_match_wins() {
        let t = RuleTable::build(vec![
            claims("wg:b", false, 2, &[("192.168.0.0/16", false)]),
            claims("wg:a", false, 1, &[("192.168.10.0/24", false), ("0.0.0.0/0", false), ("128.0.0.0/1", false)]),
        ]);
        assert_eq!(t.lookup(ip("192.168.10.5")).unwrap().engine, "wg:a");
        assert_eq!(t.lookup(ip("192.168.20.5")).unwrap().engine, "wg:b");
        assert!(t.lookup(ip("8.8.8.8")).is_none(), "사용자 엔진의 0/0·/1은 규칙표에 들어가지 않는다");
        assert!(t.lookup(ip("200.0.0.1")).is_none());
        // 같은 접두사면 우선순위가 앞선 엔진만 남는다.
        let t = RuleTable::build(vec![claims("wg:b", false, 2, &[("10.0.0.0/8", false)]), claims("wg:a", false, 1, &[("10.0.0.0/8", false)])]);
        assert_eq!(t.rules.len(), 1);
        assert_eq!(t.rules[0].engine, "wg:a");
    }

    #[test]
    fn merged_os_state() {
        let mut mesh = DesiredOs { addresses: vec![net("100.64.0.1/32")], ..Default::default() };
        mesh.routes.insert(Route::tun(net("100.64.0.2/32")));
        mesh.routes.insert(Route::blackhole(net("203.0.113.0/24")));
        mesh.firewall = FirewallRules { tun_only: vec![], block: vec![net("203.0.113.0/24")] };
        mesh.dns = SplitDns { domains: vec![DnsDomain { domain: "corp.example".into(), nameservers: vec![ip("100.100.100.100")] }] };
        let mut wg = DesiredOs { addresses: vec![net("10.192.122.3/32")], ..Default::default() };
        wg.dns = SplitDns {
            domains: vec![
                DnsDomain { domain: "corp.example".into(), nameservers: vec![ip("10.0.0.53")] },
                DnsDomain { domain: "office.example".into(), nameservers: vec![ip("10.0.0.53")] },
            ],
        };
        // 사용자 엔진이 원한다고 적어도 경로·방화벽·조합표는 규칙표에서만 온다.
        wg.routes.insert(Route::tun(net("203.0.113.0/24")));
        wg.gateway.push(mesh_proto::policy::EgressGrant { rule_id: "x".into(), src: vec![], dst: vec![], snat: true });

        let table = RuleTable::build(vec![
            claims(MESH_ENGINE, true, 0, &[("100.64.0.2/32", false), ("203.0.113.0/24", false)]),
            claims("wg:office", false, 0, &[("10.192.122.0/24", false), ("203.0.113.0/24", false)]),
        ]);
        let m = merge_desired(&[("wg:office".into(), false, wg), (MESH_ENGINE.into(), true, mesh)], &table);
        assert_eq!(m.addresses, vec![net("100.64.0.1/32"), net("10.192.122.3/32")]);
        let routes: Vec<(String, RouteKind)> = m.routes.iter().map(|r| (r.prefix.to_string(), r.kind)).collect();
        assert_eq!(
            routes,
            vec![
                ("10.192.122.0/24".to_string(), RouteKind::Tun),
                ("100.64.0.2/32".to_string(), RouteKind::Tun),
                ("203.0.113.0/24".to_string(), RouteKind::Blackhole),
            ]
        );
        assert_eq!(m.firewall.block, vec![net("203.0.113.0/24")]);
        assert!(m.gateway.is_empty(), "사용자 엔진은 출구 노드 조합표를 낼 수 없다");
        assert_eq!(m.dns.domains.len(), 2);
        assert_eq!(m.dns.domains[0].nameservers, vec![ip("100.100.100.100")], "같은 도메인은 서버 쪽이 이긴다");
    }

    fn v4(dst: [u8; 4]) -> Vec<u8> {
        let mut p = vec![0u8; 20];
        p[0] = 0x45;
        p[16..20].copy_from_slice(&dst);
        p
    }

    #[test]
    fn mux_dispatches_by_table() {
        let (tun, os) = FakeTun::pair("sumunjang0");
        let mux = TunMux::start(Arc::new(tun)).unwrap();
        let mesh = mux.port(MESH_ENGINE);
        let wg = mux.port("wg:office");
        mux.set_table(RuleTable::build(vec![
            claims(MESH_ENGINE, true, 0, &[("100.64.0.0/10", false), ("10.30.0.0/16", true)]),
            claims("wg:office", false, 0, &[("10.0.0.0/8", false)]),
        ]));
        os.inject(v4([100, 64, 0, 2]));
        os.inject(v4([10, 1, 2, 3]));
        os.inject(v4([10, 30, 0, 1])); // direct: 아무 엔진도 받지 않는다
        os.inject(v4([8, 8, 8, 8])); // 규칙 없음
        os.inject(vec![0x00]); // IP 아님
        let mut buf = [0u8; 64];
        let t = Duration::from_millis(500);
        assert_eq!(mesh.read(&mut buf, t).unwrap(), Some(20));
        assert_eq!(&buf[16..20], &[100, 64, 0, 2]);
        assert_eq!(wg.read(&mut buf, t).unwrap(), Some(20));
        assert_eq!(&buf[16..20], &[10, 1, 2, 3]);
        assert_eq!(mesh.read(&mut buf, Duration::from_millis(100)).unwrap(), None);
        assert_eq!(wg.read(&mut buf, Duration::from_millis(100)).unwrap(), None);
        // 쓰기는 실제 어댑터로 간다.
        wg.write(&v4([10, 192, 122, 3])).unwrap();
        assert_eq!(os.take(t).unwrap()[16..20], [10, 192, 122, 3]);
        let c = mux.counters();
        assert_eq!((c.dispatched, c.direct, c.no_rule), (2, 1, 2));
        // 포트를 닫아도 실제 어댑터는 열려 있다.
        wg.close();
        assert!(wg.read(&mut buf, t).is_err());
        assert!(!os.is_closed());
        mesh.write(&v4([100, 64, 0, 1])).unwrap();
        mux.stop();
        assert!(os.is_closed());
        assert!(mesh.read(&mut buf, t).is_err());
    }

    #[test]
    fn dst_parse() {
        assert_eq!(packet_dst(&v4([1, 2, 3, 4])), Some(ip("1.2.3.4")));
        let mut p6 = vec![0u8; 40];
        p6[0] = 0x60;
        p6[24..40].copy_from_slice(&"fd00::1".parse::<std::net::Ipv6Addr>().unwrap().octets());
        assert_eq!(packet_dst(&p6), Some(ip("fd00::1")));
        assert_eq!(packet_dst(&[0x45, 0, 0]), None);
        assert_eq!(packet_dst(&[]), None);
    }
}
