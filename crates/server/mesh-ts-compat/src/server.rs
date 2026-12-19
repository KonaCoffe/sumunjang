//! HTTP 처리: `/key`, `/ts2021` 업그레이드와 그 안쪽 HTTP/2, 대화형 로그인.

use crate::convert::{self, Ctx, TAGGED_USER_ID};
use crate::noise;
use crate::store::NodeRecord;
use crate::tailcfg::{self, Login, MachineKey, MapRequest, MapResponse, OverTlsPublicKeyResponse, RegisterResponse, User};
use crate::TsCompat;
use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::service::TowerToHyperService;
use mesh_proto::control::{EndpointUpdate, NetMap, Os};
use mesh_proto::keys::NodeKey;
use rand::RngCore;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, watch};
use tracing::{debug, info, warn};

pub const UPGRADE_PROTOCOL: &str = "tailscale-control-protocol";
pub const HANDSHAKE_HEADER: &str = "x-tailscale-handshake";
const LOGIN_PATH: &str = "/ts/login/";
const CALLBACK_PATH: &str = "/ts/oidc/callback";
/// 동시에 열어 둘 수 있는 로그인 대기 수(남용 방지).
const MAX_PENDING: usize = 1024;

pub fn router(s: Arc<TsCompat>) -> Router {
    Router::new()
        .route("/key", get(key))
        .route("/ts2021", post(ts2021).get(ts2021))
        .route("/ts/login/:id", get(login_page))
        .route(CALLBACK_PATH, get(oidc_callback))
        .with_state(s)
}

/// Noise로 증명된 연결 정보. 안쪽 HTTP/2 요청마다 붙는다.
#[derive(Clone, Copy)]
struct NoiseCtx {
    machine_key: [u8; 32],
}

fn random_token(n: usize) -> String {
    let mut b = vec![0u8; n];
    rand::rngs::OsRng.fill_bytes(&mut b);
    URL_SAFE_NO_PAD.encode(b)
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

async fn key(State(s): State<Arc<TsCompat>>) -> Json<OverTlsPublicKeyResponse> {
    // 옛 NaCl 방식 제어(legacy)는 지원하지 않는다. 0 키를 주면 클라이언트는 ts2021만 쓴다.
    Json(OverTlsPublicKeyResponse { legacy_public_key: MachineKey::default(), public_key: MachineKey(s.noise_pub) })
}

fn bad(status: StatusCode, msg: &str) -> Response {
    (status, msg.to_string()).into_response()
}

/// `POST /ts2021`: HTTP/1.1 업그레이드 → Noise 응답 → 그 위에서 HTTP/2 서버.
async fn ts2021(State(s): State<Arc<TsCompat>>, mut req: Request) -> Response {
    let upgrade = req.headers().get(header::UPGRADE).and_then(|v| v.to_str().ok()).unwrap_or("").to_ascii_lowercase();
    if upgrade != UPGRADE_PROTOCOL {
        // WebSocket(브라우저용 js 클라이언트)은 지원하지 않는다.
        return bad(StatusCode::BAD_REQUEST, "unknown next protocol");
    }
    let Some(init) = req
        .headers()
        .get(HANDSHAKE_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| STANDARD.decode(v.trim()).ok())
    else {
        return bad(StatusCode::BAD_REQUEST, "invalid tailscale handshake header");
    };
    let acc = match noise::server_handshake(&s.noise_key, &init) {
        Ok(a) => a,
        Err(e) => {
            debug!(error = %e, "ts2021 핸드셰이크 실패");
            return bad(StatusCode::BAD_REQUEST, "noise handshake failed");
        }
    };
    let on_upgrade = hyper::upgrade::on(&mut req);
    let ctx = NoiseCtx { machine_key: acc.machine_key };
    debug!(machine = %MachineKey(acc.machine_key).to_text(), capver = acc.version, "ts2021 연결");
    tokio::spawn(async move {
        let upgraded = match on_upgrade.await {
            Ok(u) => u,
            Err(e) => {
                debug!(error = %e, "ts2021 업그레이드 실패");
                return;
            }
        };
        let mut io = TokioIo::new(upgraded);
        if io.write_all(&acc.response).await.is_err() {
            return;
        }
        let stream = noise::spawn_transport(io, acc.tx, acc.rx);
        let svc = TowerToHyperService::new(inner_router(s).layer(Extension(ctx)));
        let mut h2 = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
        h2.max_concurrent_streams(64);
        if let Err(e) = h2.serve_connection(TokioIo::new(stream), svc).await {
            debug!(error = %e, "ts2021 HTTP/2 연결 종료");
        }
    });
    let mut resp = Response::new(Body::empty());
    *resp.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    resp.headers_mut().insert(header::UPGRADE, HeaderValue::from_static(UPGRADE_PROTOCOL));
    resp.headers_mut().insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    resp
}

/// Noise 안쪽 경로. 나머지(`/machine/set-dns` 등)는 404다.
fn inner_router(s: Arc<TsCompat>) -> Router {
    Router::new()
        .route("/machine/register", post(register))
        .route("/machine/map", post(map))
        .with_state(s)
}

// ---------------------------------------------------------------- 등록

#[derive(Debug, Clone)]
pub(crate) struct Authorized {
    user_id: i64,
    login: String,
    display_name: String,
}

pub(crate) struct Pending {
    machine_key: [u8; 32],
    node_key: [u8; 32],
    old_node_key: Option<[u8; 32]>,
    capver: u32,
    hostinfo: tailcfg::Hostinfo,
    created: Instant,
    /// (OIDC state, PKCE verifier). 로그인 링크를 열 때 만든다.
    oidc: Option<(String, String)>,
    result: watch::Sender<Option<Result<Authorized, String>>>,
}

#[derive(Default)]
pub(crate) struct Logins {
    by_id: HashMap<String, Pending>,
    by_state: HashMap<String, String>,
}

impl Logins {
    fn prune(&mut self, ttl: Duration) {
        let by_state = &mut self.by_state;
        self.by_id.retain(|_, p| {
            let keep = p.created.elapsed() < ttl;
            if !keep {
                if let Some((st, _)) = &p.oidc {
                    by_state.remove(st);
                }
            }
            keep
        });
    }
}

fn reg_error(msg: impl Into<String>) -> RegisterResponse {
    RegisterResponse { error: msg.into(), ..Default::default() }
}

fn authorized(a: &Authorized) -> RegisterResponse {
    RegisterResponse {
        user: User { id: a.user_id, display_name: a.display_name.clone() },
        login: Login { id: a.user_id, provider: "sumunjang".into(), login_name: a.login.clone(), display_name: a.display_name.clone() },
        machine_authorized: true,
        ..Default::default()
    }
}

fn authorized_from(rec: &NodeRecord) -> Authorized {
    Authorized {
        user_id: if rec.user_sub.is_empty() { TAGGED_USER_ID } else { convert::user_id(&rec.user_sub) },
        login: if rec.user_login.is_empty() { "tagged-devices".into() } else { rec.user_login.clone() },
        display_name: if rec.user_name.is_empty() { rec.user_login.clone() } else { rec.user_name.clone() },
    }
}

/// `Expiry`가 0 시각이 아닌 과거면 로그아웃 요청이다.
fn is_logout(expiry: Option<&str>) -> bool {
    let Some(e) = expiry else { return false };
    match chrono::DateTime::parse_from_rfc3339(e) {
        Ok(t) => t.timestamp() > 0 && t.timestamp() < now(),
        Err(_) => false,
    }
}

fn os_of(h: &tailcfg::Hostinfo) -> Os {
    match h.os.to_ascii_lowercase().as_str() {
        "windows" => Os::Windows,
        "macos" | "darwin" => Os::Macos,
        "linux" => Os::Linux,
        _ => Os::Other,
    }
}

impl TsCompat {
    fn check_capver(&self, v: u32) -> Result<(), String> {
        if v < self.cfg.min_capver {
            return Err(format!(
                "이 서버는 Tailscale capability version {} 이상만 받습니다(받은 값 {v}). 클라이언트를 올려 주세요",
                self.cfg.min_capver
            ));
        }
        if v > self.cfg.max_capver {
            if !self.cfg.allow_newer {
                return Err(format!("이 서버가 확인한 Tailscale capability version은 {}까지입니다(받은 값 {v})", self.cfg.max_capver));
            }
            warn!(capver = v, max = self.cfg.max_capver, "확인하지 않은 새 Tailscale 클라이언트");
        }
        Ok(())
    }

    async fn handle_register(&self, ctx: NoiseCtx, req: tailcfg::RegisterRequest) -> RegisterResponse {
        if let Err(e) = self.check_capver(req.version) {
            return reg_error(e);
        }
        if req.auth.as_ref().is_some_and(|a| !a.auth_key.is_empty()) {
            return reg_error("사전 인증 키(auth key)는 지원하지 않습니다. 대화형 로그인을 쓰세요");
        }
        if req.node_key.is_zero() {
            return reg_error("노드 키가 없습니다");
        }
        let nk = req.node_key.0;
        let existing = self.store.lock().unwrap().get(&nk).cloned();
        if let Some(rec) = &existing {
            if rec.machine_key != ctx.machine_key {
                warn!(node = %req.node_key.to_text(), "다른 기기 키로 온 노드 키 등록 요청 거부");
                return reg_error("다른 기기가 쓰는 노드 키입니다");
            }
        }

        if is_logout(req.expiry.as_deref()) {
            if let Some(mut rec) = existing.filter(|r| !r.logged_out) {
                if let Err(e) = self.backend.logout(&rec.device_id) {
                    warn!(error = %e, "로그아웃 전달 실패");
                }
                rec.logged_out = true;
                let _ = self.store.lock().unwrap().put(rec);
                info!(node = %req.node_key.to_text(), "Tailscale 기기 로그아웃");
            }
            return RegisterResponse { node_key_expired: true, ..Default::default() };
        }

        if !req.followup.is_empty() {
            return self.wait_login(ctx, &req).await;
        }

        if let Some(mut rec) = existing.filter(|r| !r.logged_out) {
            if self.backend.authenticate_node(&NodeKey(nk)).is_ok() {
                if let Some(h) = &req.hostinfo {
                    if rec.hostinfo != *h || rec.capver != req.version {
                        rec.hostinfo = h.clone();
                        rec.capver = req.version;
                        let _ = self.store.lock().unwrap().put(rec.clone());
                    }
                }
                return authorized(&authorized_from(&rec));
            }
        }
        self.start_login(ctx, &req)
    }

    fn start_login(&self, ctx: NoiseCtx, req: &tailcfg::RegisterRequest) -> RegisterResponse {
        let old = (!req.old_node_key.is_zero())
            .then_some(req.old_node_key.0)
            .filter(|k| self.store.lock().unwrap().get(k).is_some_and(|r| r.machine_key == ctx.machine_key));
        let id = random_token(18);
        let mut logins = self.logins.lock().unwrap();
        logins.prune(Duration::from_secs(self.cfg.login_ttl_secs));
        if logins.by_id.len() >= MAX_PENDING {
            return reg_error("로그인 대기가 너무 많습니다. 잠시 후 다시 시도하세요");
        }
        logins.by_id.insert(
            id.clone(),
            Pending {
                machine_key: ctx.machine_key,
                node_key: req.node_key.0,
                old_node_key: old,
                capver: req.version,
                hostinfo: req.hostinfo.clone().unwrap_or_default(),
                created: Instant::now(),
                oidc: None,
                result: watch::channel(None).0,
            },
        );
        RegisterResponse { auth_url: format!("{}{LOGIN_PATH}{id}", self.public_url), ..Default::default() }
    }

    async fn wait_login(&self, ctx: NoiseCtx, req: &tailcfg::RegisterRequest) -> RegisterResponse {
        let id = req.followup.strip_prefix(&format!("{}{LOGIN_PATH}", self.public_url)).unwrap_or("");
        let rx = {
            let mut logins = self.logins.lock().unwrap();
            logins.prune(Duration::from_secs(self.cfg.login_ttl_secs));
            match logins.by_id.get(id) {
                Some(p) if p.machine_key == ctx.machine_key && p.node_key == req.node_key.0 => Some(p.result.subscribe()),
                _ => None,
            }
        };
        // 모르는(만료된) 로그인이면 새로 시작한다.
        let Some(mut rx) = rx else { return self.start_login(ctx, req) };
        let wait = Duration::from_secs(self.cfg.login_wait_secs.max(1));
        let res = tokio::time::timeout(wait, rx.wait_for(|r| r.is_some())).await;
        match res {
            Ok(Ok(r)) => {
                let r = r.clone().expect("wait_for가 Some을 기다렸다");
                self.logins.lock().unwrap().by_id.remove(id);
                match r {
                    Ok(a) => authorized(&a),
                    Err(e) => reg_error(e),
                }
            }
            _ => RegisterResponse { auth_url: req.followup.clone(), ..Default::default() },
        }
    }

    /// OIDC 콜백에서: access token으로 제어 서버에 등록하고 Tailscale 기기 기록을 만든다.
    async fn complete_login(&self, p: PendingView, access_token: &str) -> Result<Authorized, String> {
        let h = &p.hostinfo;
        let req = mesh_proto::control::RegisterRequest {
            protocol_version: mesh_proto::PROTOCOL_VERSION,
            node_key: NodeKey(p.node_key),
            old_node_key: p.old_node_key.map(NodeKey),
            hostname: if h.hostname.is_empty() { "tailscale".into() } else { h.hostname.clone() },
            os: os_of(h),
            os_version: h.os_version.clone(),
            agent_version: format!("tailscale/{}", h.ipn_version),
            requested_tags: h.request_tags.clone(),
        };
        let reg = self.backend.register(access_token, req).await.map_err(|e| e.message)?;
        // 사용자 표시 정보는 제어 서버 맵의 자기 노드에서 얻는다(토큰은 제어 서버만 해석한다).
        let nm = self.backend.poll_map(&reg.device_id, 0, 5).await.map_err(|e| e.message)?;
        let (sub, login, name) = match nm.as_ref().and_then(|m| m.self_node.user.clone()) {
            Some(u) if nm.as_ref().is_some_and(|m| m.self_node.tags.is_empty()) => (u.sub, u.login, u.display_name),
            _ => (String::new(), String::new(), String::new()),
        };
        let rec = NodeRecord {
            node_key: p.node_key,
            machine_key: p.machine_key,
            device_id: reg.device_id.clone(),
            disco_key: [0; 32],
            capver: p.capver,
            hostinfo: p.hostinfo.clone(),
            user_sub: sub,
            user_login: login,
            user_name: name,
            created_at: now(),
            logged_out: false,
        };
        {
            let mut st = self.store.lock().unwrap();
            if let Some(old) = p.old_node_key.filter(|o| *o != p.node_key) {
                let _ = st.remove(&old);
            }
            st.put(rec.clone()).map_err(|e| format!("저장 실패: {e}"))?;
        }
        self.ts_changed.send_modify(|v| *v += 1);
        info!(device = %reg.device_id, name = %reg.name, "Tailscale 기기 등록");
        Ok(authorized_from(&rec))
    }
}

/// 잠금 밖으로 꺼낸 로그인 대기 정보.
struct PendingView {
    machine_key: [u8; 32],
    node_key: [u8; 32],
    old_node_key: Option<[u8; 32]>,
    capver: u32,
    hostinfo: tailcfg::Hostinfo,
}

async fn register(State(s): State<Arc<TsCompat>>, Extension(ctx): Extension<NoiseCtx>, body: Bytes) -> Response {
    let req: tailcfg::RegisterRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return bad(StatusCode::BAD_REQUEST, &format!("잘못된 RegisterRequest: {e}")),
    };
    Json(s.handle_register(ctx, req).await).into_response()
}

// ---------------------------------------------------------------- 맵

/// 맵 메시지 하나: `[길이 u32 LE][zstd 또는 JSON]`.
fn frame(resp: &MapResponse, zstd: bool) -> Bytes {
    let json = serde_json::to_vec(resp).expect("MapResponse는 JSON으로 바뀐다");
    let body = if zstd { zstd::bulk::compress(&json, 3).expect("zstd 압축") } else { json };
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    out.into()
}

impl TsCompat {
    fn convert(&self, nm: &NetMap, prev: &[i64]) -> MapResponse {
        let nodes = self.ts_nodes();
        let ctx = Ctx { domain: convert::domain_of(&nm.dns, &self.cfg.base_domain), ts_nodes: &nodes, now: now() };
        convert::map_response(nm, &ctx, prev)
    }
}

async fn map(State(s): State<Arc<TsCompat>>, Extension(ctx): Extension<NoiseCtx>, body: Bytes) -> Response {
    let req: MapRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return bad(StatusCode::BAD_REQUEST, &format!("잘못된 MapRequest: {e}")),
    };
    if let Err(e) = s.check_capver(req.version) {
        return bad(StatusCode::BAD_REQUEST, &e);
    }
    let nk = req.node_key.0;
    let rec = s.store.lock().unwrap().get(&nk).cloned();
    // 노드 키는 공개값이다. Noise로 증명된 기기 키와 등록 때 묶은 기기 키가 같아야 한다.
    let Some(mut rec) = rec.filter(|r| r.machine_key == ctx.machine_key && !r.logged_out) else {
        return bad(StatusCode::UNAUTHORIZED, "등록되지 않은 노드입니다. 다시 로그인하세요");
    };
    let device = match s.backend.authenticate_node(&NodeKey(nk)) {
        Ok(d) if d == rec.device_id => d,
        Ok(_) => return bad(StatusCode::UNAUTHORIZED, "기기 기록이 맞지 않습니다. 다시 로그인하세요"),
        Err(e) => return bad(StatusCode::UNAUTHORIZED, &e.message),
    };

    let mut changed = false;
    let mut disco_changed = false;
    if !req.disco_key.is_zero() && req.disco_key.0 != rec.disco_key {
        rec.disco_key = req.disco_key.0;
        changed = true;
        disco_changed = true;
    }
    if rec.capver != req.version {
        rec.capver = req.version;
        changed = true;
    }
    if let Some(h) = &req.hostinfo {
        if *h != rec.hostinfo {
            rec.hostinfo = h.clone();
            changed = true;
        }
    }
    let home_relay = rec
        .hostinfo
        .net_info
        .as_ref()
        .and_then(|n| u16::try_from(n.preferred_derp).ok())
        .filter(|r| *r > 0);
    if changed {
        let _ = s.store.lock().unwrap().put(rec);
    }
    if disco_changed {
        s.ts_changed.send_modify(|v| *v += 1);
    }
    if !req.read_only {
        let endpoints: Vec<SocketAddr> = req.endpoints.iter().filter_map(|e| e.parse().ok()).collect();
        if let Err(e) = s.backend.update_endpoints(&device, EndpointUpdate { endpoints, home_relay }) {
            warn!(error = %e, "엔드포인트 반영 실패");
        }
    }
    if req.omit_peers && !req.stream {
        // 엔드포인트만 알리는 가벼운 요청. 클라이언트는 본문을 버린다.
        return StatusCode::OK.into_response();
    }

    let zstd = req.compress == "zstd";
    let (tx, mut rx) = mpsc::channel::<Bytes>(4);
    tokio::spawn(stream_maps(s.clone(), device, req.stream, zstd, tx));
    let body = futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx).map(|o| o.map(Ok::<_, Infallible>)));
    let mut resp = Response::new(Body::from_stream(body));
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    resp
}

async fn stream_maps(s: Arc<TsCompat>, device: String, stream: bool, zstd: bool, tx: mpsc::Sender<Bytes>) {
    let mut since = 0u64;
    let mut last: Option<NetMap> = None;
    let mut prev: Vec<i64> = vec![];
    let mut ts_rx = s.ts_changed.subscribe();
    ts_rx.borrow_and_update();
    loop {
        let resp = tokio::select! {
            r = s.backend.poll_map(&device, since, s.cfg.keepalive_secs) => match r {
                Ok(Some(nm)) => {
                    since = nm.version;
                    let resp = s.convert(&nm, &prev);
                    last = Some(nm);
                    resp
                }
                Ok(None) => MapResponse { keep_alive: true, ..Default::default() },
                Err(e) => {
                    debug!(device = %device, error = %e, "맵 스트림 종료");
                    break;
                }
            },
            Ok(()) = ts_rx.changed(), if last.is_some() => s.convert(last.as_ref().expect("조건에서 확인"), &prev),
            _ = tx.closed() => break,
        };
        if !resp.keep_alive {
            prev = convert::peer_ids(&resp);
        }
        if tx.send(frame(&resp, zstd)).await.is_err() || !stream {
            break;
        }
    }
}

// ---------------------------------------------------------------- 로그인(브라우저)

fn html_page(status: StatusCode, title: &str, msg: &str) -> Response {
    let esc = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;");
    let body = format!(
        "<!doctype html><html lang=\"ko\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\">\
         <title>{t}</title><body style=\"font-family:system-ui;max-width:32rem;margin:3rem auto;padding:0 1rem\">\
         <h1 style=\"font-size:1.25rem\">{t}</h1><p>{m}</p></body></html>",
        t = esc(title),
        m = esc(msg)
    );
    let mut r = (status, Html(body)).into_response();
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn redirect_uri(s: &TsCompat) -> String {
    format!("{}{CALLBACK_PATH}", s.public_url)
}

/// 로그인 링크: PKCE를 만들고 `mesh-identity` 인가 화면으로 보낸다.
async fn login_page(State(s): State<Arc<TsCompat>>, Path(id): Path<String>) -> Response {
    let verifier = random_token(32);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let state = random_token(24);
    {
        let mut guard = s.logins.lock().unwrap();
        let logins = &mut *guard;
        logins.prune(Duration::from_secs(s.cfg.login_ttl_secs));
        let Some(p) = logins.by_id.get_mut(&id) else {
            return html_page(StatusCode::NOT_FOUND, "로그인 링크가 만료되었습니다", "Tailscale 앱에서 다시 로그인을 시작하세요.");
        };
        if let Some((old, _)) = p.oidc.replace((state.clone(), verifier)) {
            logins.by_state.remove(&old);
        }
        logins.by_state.insert(state.clone(), id);
    }
    let url = s.oidc().authorize_url(&redirect_uri(&s), &state, &challenge);
    let mut r = Redirect::to(&url).into_response();
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

#[derive(Deserialize)]
struct CallbackQuery {
    #[serde(default)]
    code: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    error: String,
}

async fn oidc_callback(State(s): State<Arc<TsCompat>>, Query(q): Query<CallbackQuery>, _h: HeaderMap) -> Response {
    // state는 한 번만 쓴다.
    let found = {
        let mut guard = s.logins.lock().unwrap();
        let logins = &mut *guard;
        logins.prune(Duration::from_secs(s.cfg.login_ttl_secs));
        let id = logins.by_state.remove(&q.state);
        id.and_then(|id| {
            let p = logins.by_id.get_mut(&id)?;
            let (_, verifier) = p.oidc.take()?;
            Some((
                PendingView {
                    machine_key: p.machine_key,
                    node_key: p.node_key,
                    old_node_key: p.old_node_key,
                    capver: p.capver,
                    hostinfo: p.hostinfo.clone(),
                },
                verifier,
                p.result.clone(),
            ))
        })
    };
    let Some((pending, verifier, result)) = found else {
        return html_page(StatusCode::BAD_REQUEST, "로그인을 마칠 수 없습니다", "링크가 만료되었거나 이미 사용되었습니다. Tailscale 앱에서 다시 시작하세요.");
    };
    if !q.error.is_empty() || q.code.is_empty() {
        result.send_replace(Some(Err("로그인이 취소되었거나 거부되었습니다".into())));
        return html_page(StatusCode::FORBIDDEN, "로그인하지 못했습니다", "로그인이 취소되었거나 거부되었습니다.");
    }
    let token = match s.oidc().exchange(&q.code, &verifier, &redirect_uri(&s)).await {
        Ok(t) => t,
        Err(e) => {
            warn!(error = %e, "Tailscale 로그인: 토큰 교환 실패");
            result.send_replace(Some(Err("로그인 확인에 실패했습니다".into())));
            return html_page(StatusCode::BAD_GATEWAY, "로그인하지 못했습니다", "로그인 확인에 실패했습니다. 다시 시도하세요.");
        }
    };
    match s.complete_login(pending, &token).await {
        Ok(a) => {
            result.send_replace(Some(Ok(a)));
            html_page(StatusCode::OK, "로그인했습니다", "기기를 등록했습니다. 이 창을 닫고 Tailscale 앱으로 돌아가세요.")
        }
        Err(e) => {
            warn!(error = %e, "Tailscale 로그인: 기기 등록 실패");
            result.send_replace(Some(Err(format!("기기 등록 실패: {e}"))));
            html_page(StatusCode::FORBIDDEN, "기기를 등록하지 못했습니다", &e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logout_detection() {
        assert!(!is_logout(None));
        assert!(!is_logout(Some("0001-01-01T00:00:00Z")), "Go 0 시각은 로그아웃이 아니다");
        assert!(is_logout(Some("1970-01-01T00:02:03Z")), "Go 클라이언트는 로그아웃 때 time.Unix(123,0)을 보낸다");
        assert!(!is_logout(Some("2999-01-01T00:00:00Z")));
    }

    #[test]
    fn frame_is_le_length_prefixed_zstd() {
        let r = MapResponse { keep_alive: true, ..Default::default() };
        let f = frame(&r, true);
        let n = u32::from_le_bytes(f[..4].try_into().unwrap()) as usize;
        assert_eq!(n, f.len() - 4);
        assert_eq!(zstd::bulk::decompress(&f[4..], 1 << 20).unwrap(), br#"{"KeepAlive":true}"#);
        let f = frame(&r, false);
        assert_eq!(&f[4..], br#"{"KeepAlive":true}"#);
    }

    #[test]
    fn os_mapping() {
        let h = |os: &str| tailcfg::Hostinfo { os: os.into(), ..Default::default() };
        assert_eq!(os_of(&h("iOS")), Os::Other);
        assert_eq!(os_of(&h("macOS")), Os::Macos);
        assert_eq!(os_of(&h("windows")), Os::Windows);
    }
}
