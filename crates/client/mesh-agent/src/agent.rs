//! 에이전트 핵심: 등록(login), 연결(connect)·끊기, MAP long-poll 루프, OS 상태 반영, IPC 처리.
//!
//! OS 네트워크 설정을 바꾸는 곳은 [`reconcile`] 하나다. 엔진이 원하는 상태([`DesiredOs`])와
//! 지금까지 적용한 상태([`AppliedOs`])의 차이만 `platform`으로 적용한다.
//!
//! 엔진은 여러 개일 수 있다(설계 4.2): sumunjang mesh(서버 규칙, 잠김)와 가져온 표준 WireGuard(사용자 규칙).
//! 가상 어댑터는 하나이고([`crate::engines::TunMux`]), 규칙표도 하나다([`crate::engines::RuleTable`]).
//! 어댑터는 첫 엔진이 붙을 때 열리고 마지막 엔진이 떨어질 때 닫힌다.

use crate::config::{AgentConfig, AgentState};
use crate::control::{ControlApi, ControlError};
use crate::ipc::{Handler, Request, Response};
use crate::engines::{merge_desired, EngineClaims, MeshEngine, RuleTable, TunMux, UserRoute, VpnEngine, MESH_ENGINE};
use crate::secrets::{SecretStore, DEVICE_TOKEN, NODE_PRIVATE_KEY};
use crate::wireguard::{ImportOptions, WgEngine, WgStore};
use async_trait::async_trait;
use engine_mesh::backoff::Backoff;
use engine_mesh::engine::{generate_private_key, public_key};
use engine_mesh::netmap::diff_routes;
use engine_mesh::{DesiredOs, Engine, EngineConfig, EngineStatus};
use ipnet::IpNet;
use mesh_gateway::{ExitNodeRole, GatewayBackend, GatewayConfig, GatewayPlan};
use mesh_proto::update::{UpdateOrder, UpdateReport};
use mesh_proto::control::{error_codes, Os, RegisterRequest, RegisterResponse};
use platform::{FirewallRules, Platform, PlatformError, Route, RouteKind, SplitDns, TunRequest};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::task::JoinHandle;

mod forti;
pub mod anyconnect;
pub mod axgate;
pub mod tailscale;
pub mod remote_host;
pub mod sso;
pub mod user_routes;
pub mod vpn_auto;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// 등록 전(기기 토큰 없음).
    LoggedOut,
    Disconnected,
    /// 엔진은 떴고 첫 NetMap을 기다리는 중.
    Connecting,
    Connected,
    /// 서버가 토큰·키를 거절했다. 다시 SSO 로그인해야 한다.
    NeedsLogin,
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentStatus {
    /// agent 실행 파일 판(앱 화면의 "서비스" 상태에 보인다).
    pub version: &'static str,
    /// agent 프로세스 ID.
    pub pid: u32,
    pub phase: Phase,
    pub server_url: String,
    pub device_id: String,
    pub name: String,
    pub addresses: Vec<IpNet>,
    pub last_error: Option<String>,
    /// `last_error`가 생긴 때(Unix 초). 같은 오류가 이어지면 처음 난 때를 그대로 둔다.
    pub last_error_at: Option<i64>,
    /// 이 기기를 등록한 사용자의 SSO `sub`. 맵을 받기 전이거나 태그 기기면 없다.
    pub owner_sub: Option<String>,
    /// 지금 비밀번호 없이 이 PC 화면에 접속 중인 내 장비.
    pub remote_sessions: Vec<sso::Active>,
    pub engine: Option<EngineStatus>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RouteView {
    pub prefix: IpNet,
    pub kind: &'static str,
}

fn route_view(r: &Route) -> RouteView {
    RouteView { prefix: r.prefix, kind: if r.kind == RouteKind::Tun { "tun" } else { "blackhole" } }
}

/// 적용을 마친 OS 상태.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppliedOs {
    pub addresses: Vec<IpNet>,
    pub routes: BTreeSet<Route>,
    pub dns: SplitDns,
    pub firewall: FirewallRules,
}

/// 원하는 상태로 OS를 맞춘다. 실패한 항목은 적용하지 않은 것으로 남겨 다음에 다시 시도한다.
pub fn reconcile(platform: &dyn Platform, ifname: &str, mtu: u16, want: &DesiredOs, applied: &mut AppliedOs) -> Vec<String> {
    let mut errors = vec![];
    if want.addresses != applied.addresses {
        match platform.configure_interface(ifname, &want.addresses, mtu) {
            Ok(()) => applied.addresses = want.addresses.clone(),
            Err(e) => errors.push(format!("주소: {e}")),
        }
    }
    let (remove, add) = diff_routes(&applied.routes, &want.routes);
    for r in remove {
        match platform.remove_route(ifname, &r) {
            Ok(()) => {
                applied.routes.remove(&r);
            }
            Err(e) => errors.push(format!("경로 삭제 {}: {e}", r.prefix)),
        }
    }
    for r in add {
        match platform.add_route(ifname, &r) {
            Ok(()) => {
                applied.routes.insert(r);
            }
            Err(e) => errors.push(format!("경로 추가 {}: {e}", r.prefix)),
        }
    }
    if want.dns != applied.dns {
        match platform.set_dns(ifname, &want.dns) {
            Ok(()) => applied.dns = want.dns.clone(),
            Err(PlatformError::Unsupported(what)) => {
                // 예: systemd-resolved가 없는 Linux 출구 노드. 경로·전달은 DNS와 무관하게 동작한다.
                tracing::warn!(what, "split DNS를 적용하지 못했습니다");
                applied.dns = want.dns.clone();
            }
            Err(e) => errors.push(format!("DNS: {e}")),
        }
    }
    if want.firewall != applied.firewall {
        match platform.set_firewall(ifname, &want.firewall) {
            Ok(()) => applied.firewall = want.firewall.clone(),
            Err(PlatformError::Unsupported(what)) => {
                // 엔진이 이미 차단 접두사를 버리므로 방화벽은 추가 방어선이다. 경고만 남긴다.
                tracing::warn!(what, "방화벽 규칙을 적용하지 못했습니다(엔진 차단만 동작)");
                applied.firewall = want.firewall.clone();
            }
            Err(e) => errors.push(format!("방화벽: {e}")),
        }
    }
    for e in &errors {
        tracing::warn!("{e}");
    }
    errors
}

/// sumunjang mesh 연결. 엔진은 어댑터의 공용 엔진 목록에도 들어 있다.
struct MeshConn {
    engine: Arc<Engine>,
    tasks: Vec<JoinHandle<()>>,
}

/// 가상 어댑터 하나와 그 위의 엔진들. 엔진이 하나라도 있을 때만 있다.
struct Adapter {
    ctx: OsCtx,
    kick: Arc<tokio::sync::Notify>,
    os_task: JoinHandle<()>,
    /// 엔진 ID → 그 엔진의 OS 상태 변화를 반영 작업에 알리는 작업.
    watchers: HashMap<String, JoinHandle<()>>,
}

#[derive(Default)]
struct Runtime {
    adapter: Option<Adapter>,
    mesh: Option<MeshConn>,
    wg: BTreeMap<String, Arc<WgEngine>>,
    forti: BTreeMap<String, Arc<crate::fortinet::FortiVpn>>,
    axgate: BTreeMap<String, Arc<engine_axgate::AxgateEngine>>,
    tailscale: BTreeMap<String, Arc<engine_tailscale::TsEngine>>,
}

#[derive(Debug, Clone)]
struct Shared {
    phase: Phase,
    last_error: Option<String>,
    last_error_at: Option<i64>,
}

impl Shared {
    fn new(phase: Phase, last_error: Option<String>) -> Shared {
        let last_error_at = last_error.as_ref().map(|_| now_unix());
        Shared { phase, last_error, last_error_at }
    }

    /// 오류를 남긴다. 같은 오류가 다시 나면 처음 난 시각을 지킨다.
    fn set_error(&mut self, e: String) {
        if self.last_error.as_deref() != Some(e.as_str()) {
            self.last_error_at = Some(now_unix());
        }
        self.last_error = Some(e);
    }

    fn clear_error(&mut self) {
        self.last_error = None;
        self.last_error_at = None;
    }
}

/// `mesh-gateway`의 백엔드를 `ExitNodeRole`에 넣기 위한 감싸개.
pub struct DynGateway(pub Arc<dyn GatewayBackend>);

impl GatewayBackend for DynGateway {
    fn apply(&self, plan: &GatewayPlan, cfg: &GatewayConfig) -> mesh_gateway::Result<()> {
        self.0.apply(plan, cfg)
    }
    fn clear(&self, cfg: &GatewayConfig) -> mesh_gateway::Result<()> {
        self.0.clear(cfg)
    }
}

/// OS 반영에 필요한 것(어댑터마다 하나). 반영 작업과 즉시 반영이 함께 쓴다.
#[derive(Clone)]
struct OsCtx {
    platform: Arc<dyn Platform>,
    engines: Arc<Mutex<Vec<Arc<dyn VpnEngine>>>>,
    mux: Arc<TunMux>,
    ifname: String,
    mtu: u16,
    applied: Arc<Mutex<AppliedOs>>,
    gateway: Option<Arc<Mutex<ExitNodeRole<DynGateway>>>>,
    shared: Arc<Mutex<Shared>>,
    warned_gateway: Arc<AtomicBool>,
    /// [`OsCtx::clear`] 뒤에는 늦게 도착한 반영이 다시 설치하지 않게 막는다.
    closed: Arc<AtomicBool>,
    /// 사용자 라우팅 규칙(에이전트와 함께 쓴다).
    user_routes: Arc<RwLock<Vec<UserRoute>>>,
    /// 사용자가 끈 엔진 대역(에이전트와 함께 쓴다).
    off_claims: Arc<RwLock<Vec<ipnet::IpNet>>>,
}

/// 엔진들의 규칙표와 합친 원하는 상태.
pub fn compute_os(engines: &[Arc<dyn VpnEngine>], user: &[UserRoute], off: &[ipnet::IpNet]) -> (RuleTable, DesiredOs) {
    let table = RuleTable::build_with(
        engines
            .iter()
            .map(|e| EngineClaims { engine: e.id().to_string(), locked: e.locked(), priority: e.priority(), claims: e.claims() })
            .collect(),
        user,
        off,
    );
    let parts: Vec<(String, bool, DesiredOs)> = engines.iter().map(|e| (e.id().to_string(), e.locked(), e.desired_os())).collect();
    let want = merge_desired(&parts, &table);
    (table, want)
}

impl OsCtx {
    /// 규칙표를 분배기에 넣고 OS를 맞춘다. 막히는 호출이다.
    fn apply(&self) {
        // `applied`를 잡은 채로 계산·적용해 `clear`와 겹치지 않게 한다.
        let mut applied = self.applied.lock().unwrap();
        if self.closed.load(Ordering::Relaxed) {
            return;
        }
        let engines: Vec<Arc<dyn VpnEngine>> = self.engines.lock().unwrap().clone();
        let user = self.user_routes.read().unwrap().clone();
        let off = self.off_claims.read().unwrap().clone();
        let (table, want) = compute_os(&engines, &user, &off);
        self.mux.set_table(table);
        let mut errors = reconcile(self.platform.as_ref(), &self.ifname, self.mtu, &want, &mut applied);
        match &self.gateway {
            Some(role) => {
                if let Err(e) = role.lock().unwrap().update(&want.gateway) {
                    errors.push(format!("출구 노드 규칙: {e}"));
                    tracing::warn!(error = %e, "출구 노드 규칙을 적용하지 못했습니다");
                }
            }
            None if !want.gateway.is_empty() && !self.warned_gateway.swap(true, Ordering::Relaxed) => {
                tracing::warn!("서버가 출구 노드 조합표를 주었지만 이 OS에서는 전달 규칙을 적용하지 않습니다(엔진 거르기만 동작)");
            }
            None => {}
        }
        drop(applied);
        if let Some(e) = errors.first() {
            self.shared.lock().unwrap().set_error(e.clone());
        }
    }

    /// 끝낼 때: 이 프로그램이 넣은 경로·DNS·방화벽·출구 노드 규칙을 지운다(주소는 어댑터와 함께 사라진다).
    fn clear(&self) {
        let mut a = self.applied.lock().unwrap();
        self.closed.store(true, Ordering::Relaxed);
        self.mux.set_table(RuleTable::default());
        let want = DesiredOs { addresses: a.addresses.clone(), ..Default::default() };
        reconcile(self.platform.as_ref(), &self.ifname, self.mtu, &want, &mut a);
        if let Some(role) = &self.gateway {
            if let Err(e) = role.lock().unwrap().shutdown() {
                tracing::warn!(error = %e, "출구 노드 규칙을 지우지 못했습니다");
            }
        }
    }
}

pub struct Agent {
    cfg: AgentConfig,
    platform: Arc<dyn Platform>,
    control: Arc<dyn ControlApi>,
    secrets: Arc<dyn SecretStore>,
    wg_store: Arc<WgStore>,
    /// 출구 노드 역할(서버가 이 기기에 `egress_grants`를 줄 때). Linux에서 `run`이 넣는다.
    gateway: Mutex<Option<Arc<dyn GatewayBackend>>>,
    rt: tokio::sync::Mutex<Runtime>,
    shared: Arc<Mutex<Shared>>,
    /// 시험이 넣는 가짜 Tailscale 보조 프로그램. 없으면 실행 파일을 띄운다.
    ts_spawner: Mutex<Option<Arc<dyn engine_tailscale::Spawner>>>,
    update_signal: tokio::sync::watch::Sender<Option<UpdateOrder>>,
    /// 비밀번호 없는 원격 로그인의 판정.
    sso: sso::Gate,
    /// 아직 붙지 않은 SSL VPN 자동 연결(엔진 ID별).
    vpn_auto: Mutex<HashMap<String, vpn_auto::Pending>>,
    /// 사용자 라우팅 규칙과 그 파일.
    user_routes: Arc<RwLock<Vec<UserRoute>>>,
    off_claims: Arc<RwLock<Vec<ipnet::IpNet>>>,
    route_store: user_routes::UserRouteStore,
}

fn now_unix() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

pub fn hostname() -> String {
    #[cfg(unix)]
    {
        let mut buf = [0u8; 256];
        // SAFETY: buf 크기를 넘기지 않는다.
        if unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len()) } == 0 {
            let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            let h = String::from_utf8_lossy(&buf[..end]).into_owned();
            return h.trim_end_matches(".local").to_string();
        }
        "unknown".into()
    }
    #[cfg(windows)]
    {
        std::env::var("COMPUTERNAME").unwrap_or_else(|_| "unknown".into())
    }
}

fn this_os() -> Os {
    if cfg!(target_os = "macos") {
        Os::Macos
    } else if cfg!(windows) {
        Os::Windows
    } else if cfg!(target_os = "linux") {
        Os::Linux
    } else {
        Os::Other
    }
}

impl Agent {
    pub fn new(cfg: AgentConfig, platform: Arc<dyn Platform>, control: Arc<dyn ControlApi>, secrets: Arc<dyn SecretStore>) -> Arc<Self> {
        // 저장된 기기 토큰을 읽지 못하면(예: macOS 키체인이 다른 서명의 실행 파일을 막음) 등록 안 된 것으로 보되,
        // 이유를 상태에 남긴다. 다시 등록하면 새로 쓴다.
        let (registered, last_error) = match secrets.get(DEVICE_TOKEN) {
            Ok(v) => (v.is_some(), None),
            Err(e) => {
                tracing::warn!(error = %e, "저장된 기기 토큰을 읽지 못했습니다");
                (false, Some(format!("저장된 기기 정보를 읽지 못했습니다. 다시 로그인해 등록하세요({e})")))
            }
        };
        let phase = if registered { Phase::Disconnected } else { Phase::LoggedOut };
        let wg_store = Arc::new(WgStore::new(&cfg.state_dir, secrets.clone()));
        let route_store = user_routes::UserRouteStore::new(&cfg.state_dir);
        let user_routes = Arc::new(RwLock::new(route_store.load()));
        let off_claims = Arc::new(RwLock::new(route_store.load_off()));
        Arc::new(Self {
            user_routes,
            off_claims,
            route_store,
            cfg,
            platform,
            control,
            sso: sso::Gate::new(secrets.clone()),
            secrets,
            wg_store,
            gateway: Mutex::new(None),
            rt: tokio::sync::Mutex::new(Runtime::default()),
            shared: Arc::new(Mutex::new(Shared::new(phase, last_error))),
            ts_spawner: Mutex::new(None),
            update_signal: tokio::sync::watch::channel(None).0,
            vpn_auto: Mutex::new(HashMap::new()),
        })
    }

    pub fn config(&self) -> &AgentConfig {
        &self.cfg
    }

    /// 맵으로 온 중앙 배포 신호. 바뀔 때마다 깨어난다.
    pub fn update_signal(&self) -> tokio::sync::watch::Receiver<Option<UpdateOrder>> {
        self.update_signal.subscribe()
    }

    pub(crate) async fn report_update(&self, r: &UpdateReport) -> anyhow::Result<Option<UpdateOrder>> {
        let token = self.secret_string(DEVICE_TOKEN)?.ok_or_else(|| anyhow::anyhow!("등록되지 않았습니다"))?;
        Ok(self.control.report_update(&token, r).await?.order)
    }

    /// 이 기기에서 접속할 수 있는 원격 대상(서버의 `/api/v1/me/desk`). 기기 토큰은 앱에 주지 않는다.
    async fn desk(&self) -> anyhow::Result<serde_json::Value> {
        let token = self.secret_string(DEVICE_TOKEN)?.ok_or_else(|| anyhow::anyhow!("등록되지 않았습니다"))?;
        Ok(serde_json::to_value(self.control.desk(&token).await?)?)
    }

    /// 출구 노드 OS 규칙 적용기(`mesh_gateway::native()`)를 넣는다. 다음에 어댑터를 만들 때부터 쓴다.
    pub fn set_gateway_backend(&self, b: Arc<dyn GatewayBackend>) {
        *self.gateway.lock().unwrap() = Some(b);
    }

    fn set_phase(&self, p: Phase) {
        self.shared.lock().unwrap().phase = p;
    }

    fn secret_string(&self, name: &str) -> anyhow::Result<Option<String>> {
        Ok(self.secrets.get(name)?.map(|b| String::from_utf8_lossy(&b).into_owned()))
    }

    fn private_key(&self) -> anyhow::Result<Option<[u8; 32]>> {
        Ok(match self.secrets.get(NODE_PRIVATE_KEY)? {
            Some(b) => Some(b.as_slice().try_into().map_err(|_| anyhow::anyhow!("저장된 노드 키 길이가 잘못됐습니다"))?),
            None => None,
        })
    }

    pub fn is_registered(&self) -> bool {
        self.secrets.get(DEVICE_TOKEN).ok().flatten().is_some()
    }

    /// SSO access token으로 등록한다. 등록되면 연결한다.
    pub async fn login(self: &Arc<Self>, sso_token: &str) -> anyhow::Result<AgentStatus> {
        self.login_named(sso_token, None).await
    }

    /// [`login`](Self::login)과 같고, `name`이 있으면 OS 호스트 이름 대신 그 이름으로 등록을 요청한다.
    pub async fn login_named(self: &Arc<Self>, sso_token: &str, name: Option<&str>) -> anyhow::Result<AgentStatus> {
        if sso_token.trim().is_empty() {
            anyhow::bail!("토큰이 비어 있습니다");
        }
        self.disconnect().await;
        let state = AgentState::load(&self.cfg.state_dir).unwrap_or_default();
        let existing = self.private_key()?;
        let expired = state.key_expiry != 0 && state.key_expiry <= now_unix();
        let server_changed = !state.server_url.is_empty() && state.server_url != self.cfg.server_url;
        // 키가 만료됐거나 다른 서버면 새 키를 만든다(이전 키는 old_node_key로 알린다).
        let (key, old) = match existing {
            Some(k) if !expired && !server_changed => (k, None),
            Some(k) if !server_changed => (generate_private_key(), Some(public_key(&k))),
            _ => (generate_private_key(), None),
        };
        let req = RegisterRequest {
            protocol_version: mesh_proto::PROTOCOL_VERSION,
            node_key: public_key(&key),
            old_node_key: old,
            hostname: name.map(str::trim).filter(|n| !n.is_empty()).map(str::to_owned).unwrap_or_else(hostname),
            os: this_os(),
            os_version: String::new(),
            agent_version: env!("CARGO_PKG_VERSION").into(),
            requested_tags: self.cfg.requested_tags.clone(),
        };
        let (key, resp, moved) = match self.register(sso_token, key, req).await {
            Ok(r) => r,
            Err(e) => {
                self.shared.lock().unwrap().set_error(e.to_string());
                return Err(e.into());
            }
        };
        let old_token = if moved { self.secret_string(DEVICE_TOKEN).unwrap_or_default() } else { None };
        self.secrets.set(NODE_PRIVATE_KEY, &key)?;
        self.secrets.set(DEVICE_TOKEN, resp.device_token.as_bytes())?;
        AgentState {
            server_url: self.cfg.server_url.clone(),
            device_id: resp.device_id.clone(),
            name: resp.name.clone(),
            addresses: resp.addresses.clone(),
            key_expiry: resp.key_expiry,
        }
        .save(&self.cfg.state_dir)?;
        tracing::info!(device = %resp.device_id, name = %resp.name, "등록했습니다");
        // 예전 계정의 등록은 새 등록이 끝난 뒤에 푼다. 못 풀어도 이 기기는 그 토큰을 더 쓰지 않는다.
        if let Some(t) = old_token {
            if let Err(e) = self.control.logout(&t).await {
                tracing::warn!(error = %e, "예전 계정의 기기 등록을 풀지 못했습니다");
            }
        }
        {
            let mut sh = self.shared.lock().unwrap();
            sh.phase = Phase::Disconnected;
            sh.clear_error();
        }
        self.connect().await?;
        Ok(self.status().await)
    }

    /// 서버에 등록한다. 기기 키가 다른 계정의 것이라 거절되면 새 키로 한 번 더 등록한다(셋째 값이 `true`).
    async fn register(&self, sso_token: &str, key: [u8; 32], mut req: RegisterRequest) -> Result<([u8; 32], RegisterResponse, bool), ControlError> {
        let rejected = match self.control.register(sso_token, &req).await {
            Ok(r) => return Ok((key, r, false)),
            Err(e) => e,
        };
        let other_owner = match &rejected {
            ControlError::Api { code, .. } if code == error_codes::KEY_IN_USE => true,
            // 만료된 키를 바꾸려는데 그 키가 다른 계정의 것이다.
            ControlError::Api { status: 403, code, .. } => code == error_codes::FORBIDDEN && req.old_node_key.is_some(),
            _ => false,
        };
        if !other_owner {
            return Err(rejected);
        }
        tracing::info!("기기 키가 다른 계정으로 등록돼 있어 새 키로 등록합니다");
        let key = generate_private_key();
        req.node_key = public_key(&key);
        req.old_node_key = None;
        self.control.register(sso_token, &req).await.map(|r| (key, r, true))
    }

    pub async fn logout(self: &Arc<Self>) -> anyhow::Result<()> {
        self.disconnect().await;
        if let Some(t) = self.secret_string(DEVICE_TOKEN)? {
            if let Err(e) = self.control.logout(&t).await {
                tracing::warn!(error = %e, "서버 로그아웃 실패(로컬 토큰은 지웁니다)");
            }
        }
        self.secrets.delete(DEVICE_TOKEN)?;
        self.secrets.delete(NODE_PRIVATE_KEY)?;
        AgentState::remove(&self.cfg.state_dir);
        self.set_phase(Phase::LoggedOut);
        Ok(())
    }

    /// 어댑터가 없으면 만든다(TUN, 분배기, OS 반영 작업, 출구 노드 역할).
    async fn ensure_adapter(&self, rt: &mut Runtime) -> anyhow::Result<()> {
        if rt.adapter.is_some() {
            return Ok(());
        }
        let platform = self.platform.clone();
        let req = TunRequest { name: self.cfg.tun_name.clone(), mtu: self.cfg.mtu };
        let tun = tokio::task::spawn_blocking(move || platform.create_tun(&req)).await??;
        let ifname = tun.name().to_string();
        let mux = match TunMux::start(tun.clone()) {
            Ok(m) => m,
            Err(e) => {
                tun.close();
                return Err(e.into());
            }
        };
        let gateway = self.gateway.lock().unwrap().clone().and_then(|b| {
            let mut gcfg = GatewayConfig::new(ifname.clone());
            gcfg.wan = self.cfg.gateway_wan.clone();
            match ExitNodeRole::new(DynGateway(b), gcfg) {
                Ok(r) => Some(Arc::new(Mutex::new(r))),
                Err(e) => {
                    tracing::warn!(error = %e, "출구 노드 역할을 만들 수 없습니다");
                    None
                }
            }
        });
        let ctx = OsCtx {
            platform: self.platform.clone(),
            engines: Arc::new(Mutex::new(vec![])),
            mux,
            ifname,
            mtu: self.cfg.mtu,
            applied: Arc::new(Mutex::new(AppliedOs::default())),
            gateway,
            shared: self.shared.clone(),
            warned_gateway: Arc::new(AtomicBool::new(false)),
            closed: Arc::new(AtomicBool::new(false)),
            user_routes: self.user_routes.clone(),
            off_claims: self.off_claims.clone(),
        };
        let kick = Arc::new(tokio::sync::Notify::new());
        let os_task = tokio::spawn(os_loop(ctx.clone(), kick.clone()));
        tracing::info!(ifname = %ctx.ifname, "가상 어댑터를 열었습니다");
        rt.adapter = Some(Adapter { ctx, kick, os_task, watchers: HashMap::new() });
        Ok(())
    }

    /// 엔진을 어댑터에 붙이고 바로 OS에 반영한다.
    async fn add_engine(&self, rt: &mut Runtime, engine: Arc<dyn VpnEngine>) {
        let Some(ad) = rt.adapter.as_mut() else { return };
        let id = engine.id().to_string();
        {
            let mut v = ad.ctx.engines.lock().unwrap();
            v.retain(|e| e.id() != id);
            v.push(engine.clone());
        }
        let kick = ad.kick.clone();
        let mut rx = engine.os_changes();
        let w = tokio::spawn(async move {
            while rx.changed().await.is_ok() {
                kick.notify_one();
            }
        });
        if let Some(old) = ad.watchers.insert(id, w) {
            old.abort();
        }
        let ctx = ad.ctx.clone();
        let _ = tokio::task::spawn_blocking(move || ctx.apply()).await;
    }

    /// 붙어 있는 엔진 ID들.
    pub(crate) async fn engine_ids(&self) -> std::collections::BTreeSet<String> {
        let rt = self.rt.lock().await;
        rt.adapter.as_ref().map(|ad| ad.ctx.engines.lock().unwrap().iter().map(|e| e.id().to_string()).collect()).unwrap_or_default()
    }

    /// 사용자 규칙이 바뀌었을 때 바로 OS에 반영한다(어댑터가 없으면 할 일이 없다).
    pub(crate) async fn reapply_os(&self) {
        let ctx = {
            let rt = self.rt.lock().await;
            match rt.adapter.as_ref() {
                Some(ad) => ad.ctx.clone(),
                None => return,
            }
        };
        let _ = tokio::task::spawn_blocking(move || ctx.apply()).await;
    }

    /// 엔진을 떼고 멈춘다. 남은 엔진이 없으면 OS 설정을 지우고 어댑터를 닫는다.
    async fn remove_engine(&self, rt: &mut Runtime, id: &str) {
        let Some(ad) = rt.adapter.as_mut() else { return };
        let removed: Vec<Arc<dyn VpnEngine>> = {
            let mut v = ad.ctx.engines.lock().unwrap();
            let (gone, keep): (Vec<_>, Vec<_>) = v.drain(..).partition(|e| e.id() == id);
            *v = keep;
            gone
        };
        if let Some(w) = ad.watchers.remove(id) {
            w.abort();
        }
        let last = ad.ctx.engines.lock().unwrap().is_empty();
        if last {
            let ad = rt.adapter.take().expect("위에서 확인");
            ad.os_task.abort();
            for (_, w) in ad.watchers {
                w.abort();
            }
            let ctx = ad.ctx;
            let _ = tokio::task::spawn_blocking(move || {
                ctx.clear();
                for e in removed {
                    e.stop();
                }
                ctx.mux.stop();
            })
            .await;
            tracing::info!("가상 어댑터를 닫았습니다");
        } else {
            let ctx = ad.ctx.clone();
            let _ = tokio::task::spawn_blocking(move || {
                ctx.apply();
                for e in removed {
                    e.stop();
                }
            })
            .await;
        }
    }

    /// sumunjang mesh에 연결한다. 시작하지 못하면 이유를 상태에도 남긴다(서비스가 시작될 때의 자동 연결은 응답을 받을 앱이 없다).
    /// 남긴 이유는 다음에 연결되어 서버 맵을 받으면 지워진다.
    pub async fn connect(self: &Arc<Self>) -> anyhow::Result<()> {
        // 등록 전이면 남기지 않는다: 기기 정보를 읽지 못한 이유([`Agent::new`])를 덮지 않게 한다.
        let token = self.secret_string(DEVICE_TOKEN)?.ok_or_else(|| anyhow::anyhow!("등록되지 않았습니다. 먼저 login 하세요"))?;
        let r = self.start_mesh(token).await;
        if let Err(e) = &r {
            self.shared.lock().unwrap().set_error(e.to_string());
        }
        r
    }

    async fn start_mesh(self: &Arc<Self>, token: String) -> anyhow::Result<()> {
        let mut rt = self.rt.lock().await;
        if rt.mesh.is_some() {
            return Ok(());
        }
        let key = self.private_key()?.ok_or_else(|| anyhow::anyhow!("노드 키가 없습니다. 다시 login 하세요"))?;

        self.ensure_adapter(&mut rt).await?;
        let mux = rt.adapter.as_ref().expect("방금 만듦").ctx.mux.clone();
        let mut ecfg = EngineConfig::new(key, token.clone());
        ecfg.listen_port = self.cfg.listen_port;
        let started = match Engine::start(ecfg.clone(), mux.port(MESH_ENGINE)) {
            Ok(e) => Ok(e),
            Err(e) if ecfg.listen_port != 0 => {
                tracing::warn!(port = ecfg.listen_port, error = %e, "포트를 쓸 수 없어 OS가 고른 포트를 씁니다");
                ecfg.listen_port = 0;
                Engine::start(ecfg, mux.port(MESH_ENGINE))
            }
            Err(e) => Err(e),
        };
        let engine = match started {
            Ok(e) => Arc::new(e),
            Err(e) => {
                // 목록에 없는 ID를 떼면, 다른 엔진이 없을 때 방금 연 어댑터가 닫힌다.
                self.remove_engine(&mut rt, MESH_ENGINE).await;
                return Err(e.into());
            }
        };
        self.set_phase(Phase::Connecting);
        self.add_engine(&mut rt, Arc::new(MeshEngine(engine.clone()))).await;
        let tasks = vec![
            tokio::spawn(map_loop(self.clone(), token.clone(), engine.clone())),
            tokio::spawn(endpoint_loop(self.control.clone(), token, engine.clone())),
        ];
        rt.mesh = Some(MeshConn { engine, tasks });
        tracing::info!("연결을 시작했습니다");
        Ok(())
    }

    /// sumunjang mesh 연결을 끊는다. 이 연결로 넣은 경로·DNS·방화벽을 지우고, 다른 엔진이 없으면 어댑터를 닫는다.
    pub async fn disconnect(&self) {
        let mut rt = self.rt.lock().await;
        let Some(m) = rt.mesh.take() else { return };
        for t in &m.tasks {
            t.abort();
        }
        self.sso.set_map(None);
        self.remove_engine(&mut rt, MESH_ENGINE).await;
        // 어댑터 목록에 없었더라도(시작 도중 실패 등) 엔진은 멈춘다.
        let engine = m.engine.clone();
        let _ = tokio::task::spawn_blocking(move || engine.stop()).await;
        drop(rt);
        let mut sh = self.shared.lock().unwrap();
        if sh.phase != Phase::NeedsLogin {
            sh.phase = if self.is_registered() { Phase::Disconnected } else { Phase::LoggedOut };
        }
        tracing::info!("연결을 끊었습니다");
    }

    pub async fn status(&self) -> AgentStatus {
        let st = AgentState::load(&self.cfg.state_dir).unwrap_or_default();
        let sh = self.shared.lock().unwrap().clone();
        let engine = self.rt.lock().await.mesh.as_ref().map(|c| c.engine.status());
        AgentStatus {
            version: env!("CARGO_PKG_VERSION"),
            pid: std::process::id(),
            phase: sh.phase,
            server_url: self.cfg.server_url.clone(),
            device_id: st.device_id,
            name: st.name,
            addresses: st.addresses,
            last_error: sh.last_error,
            last_error_at: sh.last_error_at,
            owner_sub: self.sso.my_sub(),
            remote_sessions: self.sso.status().active,
            engine,
        }
    }

    pub async fn routes(&self) -> anyhow::Result<serde_json::Value> {
        let rt = self.rt.lock().await;
        let ad = rt.adapter.as_ref().ok_or_else(|| anyhow::anyhow!("연결되지 않았습니다"))?;
        let engines: Vec<Arc<dyn VpnEngine>> = ad.ctx.engines.lock().unwrap().clone();
        let (table, want) = compute_os(&engines, &self.user_routes.read().unwrap().clone(), &self.off_claims.read().unwrap().clone());
        let applied = ad.ctx.applied.lock().unwrap().clone();
        Ok(serde_json::json!({
            "interface": ad.ctx.ifname,
            "routes": want.routes.iter().map(route_view).collect::<Vec<_>>(),
            "pending": want.routes.difference(&applied.routes).map(route_view).collect::<Vec<_>>(),
            "egress": rt.mesh.as_ref().map(|m| m.engine.status().egress),
            "rules": self.rule_rows(&engines, &table),
            "mux": ad.ctx.mux.counters(),
        }))
    }

    /// 앱에 보이는 규칙표 줄. 쓰이는 줄(`enabled: true`) 다음에, 사용자가 끈 줄(`enabled: false`)을 붙인다.
    /// 끈 줄은 켜 볼 수 있게 남긴다(규칙표에는 들어가지 않는다).
    fn rule_rows(&self, engines: &[Arc<dyn VpnEngine>], table: &RuleTable) -> Vec<serde_json::Value> {
        let mut rows: Vec<serde_json::Value> = table
            .rules
            .iter()
            .map(|r| {
                let mut v = serde_json::to_value(r).unwrap_or_default();
                v["enabled"] = serde_json::json!(true);
                // 끌 때 쓰는 원래 대역: 앞줄이 일부를 덮어 줄이 쪼개져 있어도 엔진이 낸 대역 하나로 되돌린다.
                if !r.locked && !r.custom && !r.direct {
                    let claim = engines.iter().filter(|e| e.id() == r.engine).flat_map(|e| e.claims()).find(|c| c.prefix.trunc().contains(&r.prefix));
                    if let Some(c) = claim {
                        v["claim"] = serde_json::json!(c.prefix.trunc());
                    }
                }
                v
            })
            .collect();
        let off = self.off_claims.read().unwrap().clone();
        for e in engines.iter().filter(|e| !e.locked()) {
            for c in e.claims() {
                let p = c.prefix.trunc();
                let id = e.id();
                let shown = rows.iter().any(|r| r["prefix"] == p.to_string() && r["engine"] == id);
                if off.contains(&p) && !shown {
                    rows.push(serde_json::json!({ "prefix": p, "engine": id, "locked": false, "direct": c.direct, "custom": false, "enabled": false, "claim": p }));
                }
            }
        }
        for u in self.user_routes.read().unwrap().iter().filter(|u| !u.enabled) {
            let direct = u.via == crate::engines::VIA_DIRECT;
            rows.push(serde_json::json!({ "prefix": u.prefix, "engine": if direct { "" } else { u.via.as_str() }, "locked": false, "direct": direct, "custom": true, "enabled": false }));
        }
        rows
    }

    pub async fn whereis(&self, ip: IpAddr) -> anyhow::Result<serde_json::Value> {
        let rt = self.rt.lock().await;
        let ad = rt.adapter.as_ref().ok_or_else(|| anyhow::anyhow!("연결되지 않았습니다"))?;
        let engines: Vec<Arc<dyn VpnEngine>> = ad.ctx.engines.lock().unwrap().clone();
        let (table, want) = compute_os(&engines, &self.user_routes.read().unwrap().clone(), &self.off_claims.read().unwrap().clone());
        let rule = table.lookup(ip).cloned();
        // 서버 규칙(sumunjang mesh)이 받는 주소면 mesh가 자세히 답한다. 사용자 엔진이 받으면 그 엔진 이름을 준다.
        let destination = match (&rule, rt.mesh.as_ref()) {
            (Some(r), _) if !r.direct && r.engine != MESH_ENGINE => serde_json::json!({ "kind": "engine", "engine": r.engine }),
            (_, Some(m)) => serde_json::to_value(m.engine.whereis(ip)).unwrap_or_default(),
            (_, None) => serde_json::json!({ "kind": "direct" }),
        };
        let os_route = want.routes.iter().filter(|r| r.prefix.contains(&ip)).max_by_key(|r| r.prefix.prefix_len()).map(route_view);
        Ok(serde_json::json!({ "ip": ip, "destination": destination, "os_route": os_route, "rule": rule }))
    }

    /// 가져온 WireGuard 설정 목록(연결 중이면 상태 포함).
    pub async fn wg_list(&self) -> anyhow::Result<serde_json::Value> {
        let rt = self.rt.lock().await;
        let items: Vec<serde_json::Value> = self
            .wg_store
            .list()
            .into_iter()
            .map(|p| {
                let running = rt.wg.get(&p.name);
                serde_json::json!({
                    "profile": p,
                    "connected": running.is_some(),
                    "status": running.map(|e| e.wg_status()),
                })
            })
            .collect();
        Ok(serde_json::json!({ "items": items }))
    }

    /// `.conf`를 가져온다. 같은 이름이 연결 중이면 새 설정으로 다시 연결한다.
    pub async fn wg_import(&self, name: &str, conf_text: &str, opts: ImportOptions) -> anyhow::Result<serde_json::Value> {
        let (store, n, t) = (self.wg_store.clone(), name.to_string(), conf_text.to_string());
        let profile = tokio::task::spawn_blocking(move || store.import(&n, &t, &opts)).await??;
        let was_running = self.rt.lock().await.wg.contains_key(name);
        if was_running {
            self.wg_disconnect(name).await?;
            self.wg_connect(name).await?;
        }
        Ok(serde_json::json!({ "profile": profile, "connected": was_running }))
    }

    pub async fn wg_connect(&self, name: &str) -> anyhow::Result<serde_json::Value> {
        let profile = self.wg_store.get(name)?;
        let mut rt = self.rt.lock().await;
        if let Some(e) = rt.wg.get(name) {
            return Ok(serde_json::to_value(e.wg_status())?);
        }
        let store = self.wg_store.clone();
        let p = profile.clone();
        let cfg = tokio::task::spawn_blocking(move || store.runtime_config(&p)).await??;
        self.ensure_adapter(&mut rt).await?;
        let port = rt.adapter.as_ref().expect("방금 만듦").ctx.mux.port(&profile.engine_id());
        let engine = match WgEngine::start(cfg, port.clone()) {
            Ok(e) => Arc::new(e),
            Err(e) => {
                port.close();
                self.remove_engine(&mut rt, &profile.engine_id()).await;
                return Err(e.into());
            }
        };
        self.add_engine(&mut rt, engine.clone()).await;
        rt.wg.insert(name.to_string(), engine.clone());
        tracing::info!(name, "WireGuard 연결을 시작했습니다");
        Ok(serde_json::to_value(engine.wg_status())?)
    }

    pub async fn wg_disconnect(&self, name: &str) -> anyhow::Result<()> {
        let mut rt = self.rt.lock().await;
        let Some(engine) = rt.wg.remove(name) else { anyhow::bail!("연결되지 않은 WireGuard 설정입니다: {name}") };
        let id = engine.id().to_string();
        self.remove_engine(&mut rt, &id).await;
        let _ = tokio::task::spawn_blocking(move || engine.stop()).await;
        tracing::info!(name, "WireGuard 연결을 끊었습니다");
        Ok(())
    }

    /// 가져온 설정과 그 비밀을 지운다(연결 중이면 먼저 끊는다).
    pub async fn wg_remove(&self, name: &str) -> anyhow::Result<()> {
        if self.rt.lock().await.wg.contains_key(name) {
            self.wg_disconnect(name).await?;
        }
        let store = self.wg_store.clone();
        let n = name.to_string();
        tokio::task::spawn_blocking(move || store.remove(&n)).await?
    }

    /// 서비스를 끝낼 때: 모든 엔진을 끊는다.
    pub async fn shutdown(&self) {
        self.auto_cancel_all();
        self.disconnect().await;
        let names: Vec<String> = self.rt.lock().await.wg.keys().cloned().collect();
        for n in names {
            let _ = self.wg_disconnect(&n).await;
        }
        self.forti_shutdown().await;
        self.ac_shutdown().await;
        self.axgate_shutdown().await;
        self.tailscale_shutdown().await;
    }
}

async fn map_loop(agent: Arc<Agent>, token: String, engine: Arc<Engine>) {
    let cfg = &agent.cfg;
    let mut backoff = Backoff::new(Duration::from_millis(cfg.retry_base_ms), Duration::from_millis(cfg.retry_max_ms));
    let mut since = 0u64;
    loop {
        match agent.control.map(&token, since, cfg.long_poll_secs).await {
            Ok(Some(map)) => {
                if map.version < since {
                    tracing::warn!(got = map.version, since, "서버 맵 버전이 줄었습니다(서버 재시작?)");
                }
                since = map.version;
                engine.apply_netmap(&map);
                agent.sso.set_map(Some(&map));
                agent.update_signal.send_if_modified(|v| {
                    let changed = *v != map.update;
                    v.clone_from(&map.update);
                    changed
                });
                backoff.reset();
                let mut sh = agent.shared.lock().unwrap();
                sh.phase = Phase::Connected;
                sh.clear_error();
            }
            // 바뀐 것이 없다는 답도 서버와 다시 이어졌다는 뜻이다: 지난 실패를 화면에 남겨 두지 않는다.
            Ok(None) => {
                backoff.reset();
                agent.shared.lock().unwrap().clear_error();
            }
            Err(e) if e.needs_login() => {
                tracing::warn!(error = %e, "서버가 기기를 거절했습니다. 다시 로그인해야 합니다");
                agent.sso.set_map(None);
                let mut sh = agent.shared.lock().unwrap();
                sh.phase = Phase::NeedsLogin;
                sh.set_error(e.to_string());
                return;
            }
            Err(e) => {
                let wait = backoff.next_delay();
                tracing::warn!(error = %e, retry_in = ?wait, "MAP 요청 실패");
                agent.shared.lock().unwrap().set_error(e.to_string());
                tokio::time::sleep(wait).await;
            }
        }
    }
}

async fn os_loop(ctx: OsCtx, kick: Arc<tokio::sync::Notify>) {
    let mut retry = tokio::time::interval(Duration::from_secs(30));
    retry.tick().await;
    loop {
        tokio::select! {
            _ = kick.notified() => {}
            // 실패한 항목을 주기적으로 다시 맞춘다.
            _ = retry.tick() => {}
        }
        let c = ctx.clone();
        let _ = tokio::task::spawn_blocking(move || c.apply()).await;
    }
}

async fn endpoint_loop(control: Arc<dyn ControlApi>, token: String, engine: Arc<Engine>) {
    let mut rx = engine.endpoints();
    loop {
        if rx.changed().await.is_err() {
            return;
        }
        let upd = rx.borrow_and_update().clone();
        if upd.endpoints.is_empty() && upd.home_relay.is_none() {
            continue;
        }
        let mut backoff = Backoff::new(Duration::from_secs(1), Duration::from_secs(60));
        loop {
            match control.endpoints(&token, &upd).await {
                Ok(()) => break,
                Err(ControlError::NeedLogin(_)) => return,
                Err(e) => {
                    tracing::debug!(error = %e, "엔드포인트 보고 실패");
                    tokio::select! {
                        _ = tokio::time::sleep(backoff.next_delay()) => {}
                        r = rx.changed() => { if r.is_err() { return } break }
                    }
                }
            }
        }
    }
}

#[async_trait]
impl Handler for Arc<Agent> {
    async fn handle(&self, req: Request) -> Response {
        let r: anyhow::Result<serde_json::Value> = match req {
            Request::Status => Ok(serde_json::to_value(self.status().await).unwrap_or_default()),
            Request::Connect => self.connect().await.map(|_| serde_json::json!({})),
            Request::Disconnect => {
                self.disconnect().await;
                Ok(serde_json::json!({}))
            }
            Request::Login { token, hostname } => self.login_named(&token, hostname.as_deref()).await.map(|s| serde_json::to_value(s).unwrap_or_default()),
            Request::Logout => self.logout().await.map(|_| serde_json::json!({})),
            Request::Routes => self.routes().await,
            Request::Whereis { ip } => self.whereis(ip).await,
            Request::WgList => self.wg_list().await,
            Request::WgImport { name, conf, options } => self.wg_import(&name, &conf, options).await,
            Request::WgConnect { name } => self.wg_connect(&name).await,
            Request::WgDisconnect { name } => self.wg_disconnect(&name).await.map(|_| serde_json::json!({})),
            Request::WgRemove { name } => self.wg_remove(&name).await.map(|_| serde_json::json!({})),
            r @ (Request::FortiList | Request::FortiImport { .. } | Request::FortiConnect { .. } | Request::FortiDisconnect { .. } | Request::FortiRemove { .. } | Request::FortiSetAuto { .. }) => self.forti_handle(r).await,
            Request::AnyConnect(r) => self.anyconnect(r).await,
            Request::Axgate { op } => self.axgate(op).await,
            Request::Tailscale { op } => self.tailscale(op).await,
            Request::UserRoutes { op } => self.user_routes(op).await,
            Request::RemoteHost { op } => self.remote_host(op).await,
            Request::Desk => self.desk().await,
        };
        match r {
            Ok(v) => Response::ok(v),
            Err(e) => Response::err(e.to_string()),
        }
    }
}
