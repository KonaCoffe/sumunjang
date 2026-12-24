//! 화면이 부르는 Tauri 명령. 여기 있는 이름만 `build.rs`의 앱 매니페스트와 capability에 올린다.
//! 오류는 화면에 바로 보일 한국어 문장으로 돌려준다.

use crate::agent_link::{LinkError, Request};
use crate::settings::{self, Settings};
use crate::sso::{self, SsoError};
use crate::term::{FileEntry, Opened, Sink, TreeView};
use crate::AppState;
use term_session::{Creds, Size};
use mesh_proto::prefs::{KIND_ROUTES, KIND_TERM_CONNECTIONS, KIND_VPN_PROFILES};
use serde::Serialize;
use std::sync::Arc;
use std::time::Duration;
use tauri::ipc::{Channel, InvokeResponseBody};
use tauri::{AppHandle, Emitter, Manager, State};

type CmdResult<T> = Result<T, String>;

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

pub fn handler() -> impl Fn(tauri::ipc::Invoke) -> bool + Send + Sync + 'static {
    tauri::generate_handler![
        app_info,
        save_prefs,
        set_server,
        sso_login,
        sso_cancel,
        register_device,
        sign_out,
        agent_status,
        agent_connect,
        agent_disconnect,
        agent_routes,
        agent_install,
        agent_service,
        agent_logs,
        open_window,
        term_tree,
        term_schema,
        term_add,
        term_update,
        term_move,
        term_remove,
        term_copy,
        term_saved,
        term_forget,
        term_open,
        term_write,
        term_resize,
        term_close,
        fs_open,
        fs_list,
        fs_download,
        fs_upload,
        fs_stage,
        term_open_companion,
        drag_out,
        fs_close,
        fs_reveal,
        refresh_catalog,
        rdp_open,
        rdp_input,
        rdp_resize,
        sumunjang_open,
        sumunjang_open_own,
        sumunjang_input,
        sumunjang_resize,
        sumunjang_close,
        sumunjang_send_files,
        sumunjang_select_monitor,
        rdp_close,
        vpn_call,
        probe_server_cert,
        ts_open_login,
        prefs_sync,
        autostart_get,
        autostart_set,
        remote_host_get,
        remote_host_set,
        remote_host_sso,
        remote_host_forget,
        vpn_import_synced,
        vpn_set_secrets,
        vpn_dismiss_synced,
    ]
}

#[derive(Serialize)]
pub struct AppInfo {
    settings: Settings,
    signed_in: bool,
    user: String,
    /// 앱에 로그인한 사용자의 SSO `sub`. 기기를 등록한 사용자(agent 상태의 `owner_sub`)와 견준다.
    user_sub: String,
    os: &'static str,
    device_name_suggestion: String,
    vault_error: Option<String>,
    fake_agent: bool,
    /// 서비스(agent) 설치 정보. 가짜 agent로 띄우면 설치하지 않는다.
    service: crate::agent_setup::ServiceSetup,
    rdp_builtin: bool,
    version: &'static str,
}

#[tauri::command]
async fn app_info(state: State<'_, AppState>) -> CmdResult<AppInfo> {
    let settings = state.settings.read().unwrap().clone();
    let (signed_in, user, user_sub) = match state.vault() {
        Ok(v) => match mesh_vault::load_json::<sso::SsoSession>(v, sso::VAULT_KEY) {
            Ok(Some(s)) if s.server_url == settings.server_url => {
                let sub = s.user["sub"].as_str().unwrap_or_default().to_owned();
                (true, s.display_name(), sub)
            }
            _ => (false, String::new(), String::new()),
        },
        Err(_) => (false, String::new(), String::new()),
    };
    Ok(AppInfo {
        settings,
        signed_in,
        user,
        user_sub,
        os: crate::os::os_name(),
        device_name_suggestion: settings::suggest_device_name(&crate::os::hostname()),
        vault_error: state.vault().err(),
        fake_agent: state.fake_agent,
        service: if state.fake_agent {
            crate::agent_setup::ServiceSetup {
                installable: false,
                installed: true,
                bundled_version: env!("CARGO_PKG_VERSION"),
                controllable: false,
                autostart: None,
                removable: false,
            }
        } else {
            crate::agent_setup::setup_info()
        },
        rdp_builtin: cfg!(feature = "rdp"),
        version: env!("CARGO_PKG_VERSION"),
    })
}

#[tauri::command]
fn save_prefs(state: State<'_, AppState>, theme: String, locale: String, terminal_font_size: u16, keep_in_tray: bool) -> CmdResult<Settings> {
    if !matches!(theme.as_str(), "auto" | "light" | "dark") || !matches!(locale.as_str(), "ko" | "en") || !(8..=32).contains(&terminal_font_size) {
        return Err("설정 값이 올바르지 않습니다".into());
    }
    let mut s = state.settings.write().unwrap();
    s.theme = theme;
    s.locale = locale;
    s.terminal_font_size = terminal_font_size;
    s.keep_in_tray = keep_in_tray;
    settings::save(&state.dir, &s).map_err(err)?;
    Ok(s.clone())
}

/// 첫 실행: 브라우저 SSO(빌드에 들어 있는 게이트웨이). 로그인한 사용자 이름을 돌려준다.
#[tauri::command]
async fn sso_login(app: AppHandle, state: State<'_, AppState>) -> CmdResult<String> {
    let (server, client_id, port) = {
        let s = state.settings.read().unwrap();
        (s.server_url.clone(), s.client_id.clone(), s.redirect_port)
    };
    if server.is_empty() {
        return Err("이 앱에는 게이트웨이 주소가 들어 있지 않습니다. 회사 로그인 화면에서 받은 설치 파일로 다시 설치하세요".into());
    }
    let vault = state.vault()?;
    let srv = sso::CallbackServer::bind(port).await.map_err(err)?;
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    if let Some(old) = state.login_cancel.lock().unwrap().replace(tx) {
        let _ = old.send(());
    }
    let pkce = sso::Pkce::new();
    let st = sso::random_state();
    let redirect = sso::redirect_uri(srv.port());
    let url = sso::authorize_url(&server, &client_id, &redirect, &st, &pkce);
    crate::os::open_in_browser(&url).map_err(|e| format!("브라우저를 열지 못했습니다: {e}"))?;
    let code = srv
        .wait(&st, sso::LOGIN_TIMEOUT, async {
            let _ = rx.await;
        })
        .await
        .map_err(err)?;
    let session = sso::TokenClient::new(&server, &client_id).exchange_code(&code, &pkce, &redirect).await.map_err(err)?;
    mesh_vault::save_json(vault, sso::VAULT_KEY, &session).map_err(err)?;
    state.refresh_account();
    spawn_sync(&app, crate::prefs_sync::ALL_KINDS);
    Ok(session.display_name())
}

#[tauri::command]
fn sso_cancel(state: State<'_, AppState>) {
    if let Some(tx) = state.login_cancel.lock().unwrap().take() {
        let _ = tx.send(());
    }
}

async fn access_token(state: &AppState) -> CmdResult<String> {
    let vault = state.vault()?;
    match sso::fresh_session(vault, &state.token_client()).await {
        Ok(s) => Ok(s.access_token),
        // 문구를 바꾸면 web/app/src/lib/logic.ts `NEED_LOGIN_ERROR`도 바꾼다(화면이 이 문구로 로그인을 다시 묻는다).
        Err(SsoError::NeedLogin) => Err("다시 로그인해야 합니다".into()),
        Err(e) => Err(err(e)),
    }
}

fn link_err(e: LinkError) -> String {
    e.to_string()
}

/// 첫 실행: 기기 이름(로그인 뒤 자동 제안)으로 agent에 등록을 부탁한다(agent가 서버에 등록하고 연결한다).
#[tauri::command]
async fn register_device(app: AppHandle, state: State<'_, AppState>, name: String) -> CmdResult<serde_json::Value> {
    let name = settings::normalize_device_name(&name).map_err(err)?;
    let token = access_token(&state).await?;
    // agent가 쓰는 서버와 앱의 서버가 다르면 등록이 엉뚱한 곳으로 간다. 미리 막는다.
    if let Ok(st) = state.agent.call(Request::Status).await {
        let agent_server = st.get("server_url").and_then(|v| v.as_str()).unwrap_or("");
        let mine = state.settings.read().unwrap().server_url.clone();
        if !agent_server.is_empty() && agent_server.trim_end_matches('/') != mine {
            return Err(format!("Sumunjang 서비스는 다른 서버({agent_server})로 설정돼 있습니다. 관리자에게 문의하세요"));
        }
    }
    let status = state.agent.call(Request::Login { token, hostname: Some(name.clone()) }).await.map_err(link_err)?;
    {
        let mut s = state.settings.write().unwrap();
        s.device_name = name;
        s.onboarded = true;
        settings::save(&state.dir, &s).map_err(err)?;
    }
    let _ = app.emit("agent-status", StatusEvent::from(Ok(status.clone())));
    let app2 = app.clone();
    tauri::async_runtime::spawn(async move {
        let st = app2.state::<AppState>();
        let _ = load_catalog(&st).await;
    });
    Ok(status)
}

/// 앱에서 로그아웃한다. `forget_device`면 agent도 로그아웃시켜 기기 등록을 지운다.
#[tauri::command]
async fn sign_out(state: State<'_, AppState>, forget_device: bool) -> CmdResult<()> {
    if let Ok(v) = state.vault() {
        if let Ok(Some(s)) = mesh_vault::load_json::<sso::SsoSession>(v, sso::VAULT_KEY) {
            state.token_client().revoke(&s).await;
        }
        v.delete(sso::VAULT_KEY).map_err(err)?;
    }
    if forget_device {
        state.agent.call(Request::Logout).await.map_err(link_err)?;
    }
    state.term.set_managed(None, None);
    state.forget_last_account();
    state.refresh_account();
    let mut s = state.settings.write().unwrap();
    s.onboarded = false;
    settings::save(&state.dir, &s).map_err(err)
}

#[derive(Clone, Serialize)]
pub struct StatusEvent {
    ok: bool,
    data: Option<serde_json::Value>,
    error: Option<String>,
}

impl From<Result<serde_json::Value, LinkError>> for StatusEvent {
    fn from(r: Result<serde_json::Value, LinkError>) -> Self {
        match r {
            Ok(v) => Self { ok: true, data: Some(v), error: None },
            Err(e) => Self { ok: false, data: None, error: Some(e.to_string()) },
        }
    }
}

#[tauri::command]
async fn agent_status(state: State<'_, AppState>) -> CmdResult<StatusEvent> {
    Ok(state.agent.call(Request::Status).await.into())
}

async fn push_status(app: &AppHandle) -> StatusEvent {
    let st = app.state::<AppState>();
    let ev: StatusEvent = st.agent.call(Request::Status).await.into();
    crate::tray::update(app, &ev.data, ev.error.as_deref());
    let _ = app.emit("agent-status", ev.clone());
    ev
}

#[tauri::command]
async fn agent_connect(app: AppHandle, state: State<'_, AppState>) -> CmdResult<StatusEvent> {
    state.agent.call(Request::Connect).await.map_err(link_err)?;
    Ok(push_status(&app).await)
}

#[tauri::command]
async fn agent_disconnect(app: AppHandle, state: State<'_, AppState>) -> CmdResult<StatusEvent> {
    state.agent.call(Request::Disconnect).await.map_err(link_err)?;
    Ok(push_status(&app).await)
}

/// 출구 경로표(홈의 "출구 경로" 자리). 계산은 agent·서버가 하고 앱은 보여 주기만 한다.
#[tauri::command]
async fn agent_routes(state: State<'_, AppState>) -> CmdResult<serde_json::Value> {
    state.agent.call(Request::Routes).await.map_err(link_err)
}

/// 서버 주소·업데이트 채널을 정한다(빌드에 주소가 없는 배포판의 첫 실행 화면).
/// 관리자 승인을 받아 agent 설정 파일에 쓰고 서비스를 다시 시작한 뒤, 앱 설정을 그 값으로 다시 읽는다.
#[tauri::command]
async fn set_server(app: AppHandle, state: State<'_, AppState>, server_url: String, update_channel: String) -> CmdResult<Settings> {
    if state.settings.read().unwrap().server_locked {
        return Err("이 앱은 서버 주소가 정해진 배포판이라 바꿀 수 없습니다".into());
    }
    if state.fake_agent {
        return Err("가짜 agent로 실행 중입니다".into());
    }
    let channel = update_channel.trim().to_string();
    tauri::async_runtime::spawn_blocking(move || crate::agent_setup::configure(&server_url, &channel)).await.map_err(err)?.map_err(err)?;
    let s = state.reload_server()?;
    if s.server_url.is_empty() {
        return Err("서버 주소를 저장했지만 읽지 못했습니다. 앱을 다시 켜 보세요".into());
    }
    // 서비스가 설치돼 있으면 다시 응답할 때까지 잠깐 기다린다.
    if crate::agent_setup::setup_info().installed {
        for _ in 0..20 {
            if state.agent.call(Request::Status).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
    let _ = push_status(&app).await;
    Ok(s)
}

/// 서비스(agent)를 설치·시작한다. OS 관리자 승인 창이 뜨고, 승인되면 서비스가 응답할 때까지 기다린다.
#[tauri::command]
async fn agent_install(app: AppHandle, state: State<'_, AppState>) -> CmdResult<StatusEvent> {
    if state.fake_agent {
        return Err("가짜 agent로 실행 중입니다".into());
    }
    let url = state.settings.read().unwrap().server_url.clone();
    tauri::async_runtime::spawn_blocking(move || crate::agent_setup::install(&url)).await.map_err(err)?.map_err(err)?;
    // launchd가 데몬을 띄우고 소켓을 열 때까지 잠깐 기다린다.
    for _ in 0..30 {
        if state.agent.call(Request::Status).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    Ok(push_status(&app).await)
}

/// 서비스 시작·중지·재시작·자동 시작·제거(서비스 화면). OS 관리자 승인 창이 뜬다.
/// 시작·재시작이면 서비스가 응답할 때까지 기다린다. 돌려주는 상태로 화면을 바로 고친다.
#[tauri::command]
async fn agent_service(app: AppHandle, state: State<'_, AppState>, action: crate::agent_setup::ServiceAction) -> CmdResult<StatusEvent> {
    if state.fake_agent {
        return Err("가짜 agent로 실행 중입니다".into());
    }
    tauri::async_runtime::spawn_blocking(move || crate::agent_setup::control(action)).await.map_err(err)?.map_err(err)?;
    if action.expects_running() {
        for _ in 0..30 {
            if state.agent.call(Request::Status).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
    Ok(push_status(&app).await)
}

/// 서비스 로그의 끝부분(서비스 화면). 최대 2000줄.
#[tauri::command]
async fn agent_logs(lines: Option<usize>) -> CmdResult<String> {
    let n = lines.unwrap_or(300).clamp(1, 2000);
    tauri::async_runtime::spawn_blocking(move || crate::agent_setup::read_log(n)).await.map_err(err)?
}

#[tauri::command]
fn open_window(app: AppHandle) {
    crate::show_main_window(&app);
}

/// 트레이 아이콘과 화면에 agent 상태를 주기적으로 알린다.
pub fn spawn_status_loop(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        loop {
            push_status(&app).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });
}

pub async fn toggle_connection(app: &AppHandle) {
    let st = app.state::<AppState>();
    let connected = matches!(st.agent.call(Request::Status).await, Ok(v) if v["phase"] == "connected" || v["phase"] == "connecting");
    let r = st.agent.call(if connected { Request::Disconnect } else { Request::Connect }).await;
    if let Err(e) = r {
        tracing::warn!(error = %e, "연결 전환 실패");
    }
    push_status(app).await;
}

// ---------- 원격접속 ----------

#[tauri::command]
fn term_tree(state: State<'_, AppState>) -> TreeView {
    state.term.tree()
}

#[tauri::command]
fn term_schema() -> &'static [term_model::ProtocolInfo] {
    term_model::describe()
}

#[tauri::command]
fn term_add(app: AppHandle, state: State<'_, AppState>, parent_id: String, node: term_model::Node) -> CmdResult<term_model::Node> {
    let n = state.term.add(&parent_id, node).map_err(err)?;
    spawn_sync(&app, &[KIND_TERM_CONNECTIONS]);
    Ok(n)
}

/// 개인 연결을 끌어다 놓아 옮긴다: 폴더 `parent_id` 아래 `index` 자리로(없으면 맨 끝).
#[tauri::command]
fn term_move(app: AppHandle, state: State<'_, AppState>, id: String, parent_id: String, index: Option<usize>) -> CmdResult<()> {
    state.term.move_node(&id, &parent_id, index).map_err(err)?;
    spawn_sync(&app, &[KIND_TERM_CONNECTIONS]);
    Ok(())
}

#[tauri::command]
fn term_update(app: AppHandle, state: State<'_, AppState>, node: term_model::Node) -> CmdResult<term_model::Node> {
    let n = state.term.update(node).map_err(err)?;
    spawn_sync(&app, &[KIND_TERM_CONNECTIONS]);
    Ok(n)
}

#[tauri::command]
fn term_remove(app: AppHandle, state: State<'_, AppState>, id: String) -> CmdResult<()> {
    state.term.remove(&id).map_err(err)?;
    if let (Ok(v), Some(a)) = (state.vault(), state.account()) {
        let _ = crate::term_creds::forget(v, &state.dir, &a, &id);
    }
    spawn_sync(&app, &[KIND_TERM_CONNECTIONS]);
    Ok(())
}

/// 비밀번호가 저장된 연결 id(지금 계정). 로그인하지 않았으면 비어 있다.
#[tauri::command]
fn term_saved(state: State<'_, AppState>) -> Vec<String> {
    match (state.vault(), state.account()) {
        (Ok(v), Some(a)) => crate::term_creds::saved_ids(v, &state.dir, &a),
        _ => Vec::new(),
    }
}

/// 저장된 비밀번호를 지운다.
#[tauri::command]
fn term_forget(state: State<'_, AppState>, id: String) -> CmdResult<()> {
    let (v, a) = cred_scope(&state)?;
    crate::term_creds::forget(v, &state.dir, &a, &id).map_err(err)
}

fn cred_scope(state: &AppState) -> CmdResult<(&dyn mesh_vault::Vault, String)> {
    let v = state.vault()?;
    let a = state.account().ok_or("로그인해야 비밀번호를 저장할 수 있습니다")?;
    Ok((v, a))
}

/// 접속에 쓸 자격 증명을 정한다. `use_saved`면 저장된 것을 꺼낸다(없으면 오류: 화면이 다시 묻는다).
fn resolve_creds(state: &AppState, node_id: &str, password: Option<String>, passphrase: Option<String>, use_saved: bool) -> CmdResult<Creds> {
    if use_saved {
        let (v, a) = cred_scope(state)?;
        let c = crate::term_creds::load(v, &a, node_id).map_err(err)?.ok_or(NO_SAVED)?;
        return Ok(Creds { password: c.password, passphrase: c.passphrase });
    }
    Ok(Creds { password: password.unwrap_or_default(), passphrase: passphrase.unwrap_or_default() })
}

/// 저장된 비밀번호가 없을 때의 오류. 화면이 이 문구로 비밀번호 창을 다시 띄운다.
const NO_SAVED: &str = "저장된 비밀번호가 없습니다";

/// 접속에 성공한 뒤 자격 증명을 저장하거나(`save`) 저장된 것을 지운다(직접 입력했고 저장하지 않기로 했을 때).
fn remember_creds(state: &AppState, node_id: &str, creds: &Creds, use_saved: bool, save: bool) {
    if use_saved {
        return;
    }
    let Ok((v, a)) = cred_scope(state) else { return };
    let r = if save && !(creds.password.is_empty() && creds.passphrase.is_empty()) {
        crate::term_creds::save(v, &state.dir, &a, node_id, &crate::term_creds::SavedCred { password: creds.password.clone(), passphrase: creds.passphrase.clone() }).map(|_| ())
    } else {
        crate::term_creds::forget(v, &state.dir, &a, node_id)
    };
    if let Err(e) = r {
        tracing::warn!(error = %e, "연결 비밀번호를 저장하지 못했습니다");
    }
}

#[tauri::command]
fn term_copy(app: AppHandle, state: State<'_, AppState>, id: String) -> CmdResult<term_model::Node> {
    let n = state.term.copy_to_personal(&id).map_err(err)?;
    spawn_sync(&app, &[KIND_TERM_CONNECTIONS]);
    Ok(n)
}

/// Sumunjang Remote 화면 옆의 SSH 터미널: 같은 노드·같은 자격 증명으로 SSH 세션을 하나 더 연다.
/// 저장된 비밀번호는 건드리지 않는다(저장·삭제는 Sumunjang Remote를 연 쪽이 한다).
#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn term_open_companion(
    state: State<'_, AppState>,
    node_id: String,
    password: Option<String>,
    passphrase: Option<String>,
    use_saved: Option<bool>,
    cols: u32,
    rows: u32,
    on_data: Channel<InvokeResponseBody>,
    on_event: Channel<SessionEvent>,
) -> CmdResult<Opened> {
    let creds = resolve_creds(&state, &node_id, password, passphrase, use_saved.unwrap_or(false))?;
    let sink: Arc<dyn Sink> = Arc::new(ChannelSink { data: on_data, events: on_event });
    state.term.open_companion_ssh(&node_id, creds, Size { cols, rows }, sink).await.map_err(err)
}

/// 세션 이벤트(데이터 외). 데이터는 별도 channel로 날 바이트를 보낸다.
#[derive(Clone, Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum SessionEvent {
    Closed { reason: Option<String> },
    /// 사용자에게 보일 짧은 알림.
    Notice { text: String },
    /// Sumunjang Remote: 원격의 모니터들과 지금 보이는 모니터의 이름(`name`).
    Monitors { list: Vec<MonitorInfo>, current: String },
}

/// 원격 모니터 하나. 좌표는 원격 바탕화면 기준(주 모니터의 왼쪽 위가 0,0).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MonitorInfo {
    pub name: String,
    pub x: i32,
    pub y: i32,
    pub w: u32,
    pub h: u32,
    pub primary: bool,
}

struct ChannelSink {
    data: Channel<InvokeResponseBody>,
    events: Channel<SessionEvent>,
}

impl Sink for ChannelSink {
    fn data(&self, bytes: Vec<u8>) {
        let _ = self.data.send(InvokeResponseBody::Raw(bytes));
    }
    fn closed(&self, reason: Option<String>) {
        let _ = self.events.send(SessionEvent::Closed { reason });
    }
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn term_open(
    state: State<'_, AppState>,
    node_id: String,
    password: Option<String>,
    passphrase: Option<String>,
    use_saved: Option<bool>,
    save: Option<bool>,
    cols: u32,
    rows: u32,
    on_data: Channel<InvokeResponseBody>,
    on_event: Channel<SessionEvent>,
) -> CmdResult<Opened> {
    let use_saved = use_saved.unwrap_or(false);
    let creds = resolve_creds(&state, &node_id, password, passphrase, use_saved)?;
    let keep = Creds { password: creds.password.clone(), passphrase: creds.passphrase.clone() };
    let sink: Arc<dyn Sink> = Arc::new(ChannelSink { data: on_data, events: on_event });
    let opened = state.term.open_session(&node_id, creds, Size { cols, rows }, sink).await.map_err(err)?;
    // 터미널은 여기까지 왔으면 인증에 성공했다. 외부 뷰어는 인증 결과를 모르므로 입력한 대로 따른다.
    remember_creds(&state, &node_id, &keep, use_saved, save.unwrap_or(false));
    Ok(opened)
}

#[tauri::command]
async fn term_write(state: State<'_, AppState>, sid: u64, data: String) -> CmdResult<()> {
    state.term.write(sid, data.as_bytes()).await.map_err(err)
}

#[tauri::command]
async fn term_resize(state: State<'_, AppState>, sid: u64, cols: u32, rows: u32) -> CmdResult<()> {
    state.term.resize(sid, Size { cols, rows }).await.map_err(err)
}

#[tauri::command]
async fn term_close(state: State<'_, AppState>, sid: u64) -> CmdResult<()> {
    state.term.close(sid).await;
    Ok(())
}

/// SFTP 전송 진행: 지금 파일, 옮긴 바이트, 전체 바이트.
#[derive(Clone, Serialize)]
struct FsProgress {
    file: String,
    done: u64,
    total: u64,
}

/// 진행을 화면에 보낸다. 너무 자주 보내지 않도록 0.1초마다, 그리고 끝났을 때만.
fn progress_report(ch: Channel<FsProgress>) -> term_fsops::Report {
    let last = std::sync::Mutex::new(std::time::Instant::now() - Duration::from_secs(1));
    Arc::new(move |file: &str, done: u64, total: u64| {
        let mut l = last.lock().unwrap();
        if done < total && l.elapsed() < Duration::from_millis(100) {
            return;
        }
        *l = std::time::Instant::now();
        let _ = ch.send(FsProgress { file: file.to_owned(), done, total });
    })
}

/// `dir` 안에 `name`이 이미 있으면 `이름 (1).확장자`처럼 비어 있는 이름을 고른다.
fn free_path(dir: &std::path::Path, name: &str) -> std::path::PathBuf {
    let first = dir.join(name);
    if !first.exists() {
        return first;
    }
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, ""),
    };
    (1..).map(|n| dir.join(format!("{stem} ({n}){ext}"))).find(|p| !p.exists()).unwrap()
}

/// SSH 세션 옆 SFTP를 연다. 돌려주는 값: 원격 홈 폴더.
#[tauri::command]
async fn fs_open(state: State<'_, AppState>, sid: u64) -> CmdResult<String> {
    state.term.fs_open(sid).await.map_err(|e| format!("SFTP를 열지 못했습니다: {e}"))
}

#[tauri::command]
async fn fs_list(state: State<'_, AppState>, sid: u64, path: String) -> CmdResult<Vec<FileEntry>> {
    state.term.fs_list(sid, &path).await.map_err(err)
}

/// 원격 파일이나 폴더를 이 컴퓨터의 다운로드 폴더로 받는다. 돌려주는 값: 받은 경로.
#[tauri::command]
async fn fs_download(app: AppHandle, state: State<'_, AppState>, sid: u64, remote: String, on_progress: Channel<FsProgress>) -> CmdResult<String> {
    let dir = app.path().download_dir().map_err(|e| format!("다운로드 폴더를 찾지 못했습니다: {e}"))?;
    let name = remote.trim_end_matches('/').rsplit('/').next().filter(|n| !n.is_empty()).unwrap_or("download");
    let local = free_path(&dir, name);
    state.term.fs_download(sid, &remote, &local, Some(progress_report(on_progress))).await.map_err(err)?;
    Ok(local.to_string_lossy().into_owned())
}

/// 이 컴퓨터의 파일이나 폴더를 원격 폴더 `remote_dir` 안에 올린다.
#[tauri::command]
async fn fs_upload(state: State<'_, AppState>, sid: u64, local: String, remote_dir: String, on_progress: Channel<FsProgress>) -> CmdResult<String> {
    state.term.fs_upload(sid, std::path::Path::new(&local), &remote_dir, Some(progress_report(on_progress))).await.map_err(err)
}

/// 끌어내기용 임시 폴더(세션마다 하나).
fn stage_dir(sid: u64) -> std::path::PathBuf {
    std::env::temp_dir().join("sumunjang-sftp-drag").join(sid.to_string())
}

/// 끌어내기용: 원격 파일이나 폴더를 임시 폴더에 받아 둔다. 탐색기 등으로 끌어 놓을 때 이 경로를 쓴다.
/// 돌려주는 값: 받은 경로. 세션을 닫으면 지운다.
#[tauri::command]
async fn fs_stage(state: State<'_, AppState>, sid: u64, remote: String, on_progress: Channel<FsProgress>) -> CmdResult<String> {
    let name = remote.trim_end_matches('/').rsplit('/').next().unwrap_or("");
    // 서버가 정한 이름이다: 경로 구분자·드라이브 표시·상위 폴더가 섞이면 임시 폴더 밖에 쓰게 되므로 거절한다.
    let plain = !name.is_empty() && name != "." && name != ".." && !name.chars().any(|c| matches!(c, '\\' | ':' | '/') || c.is_control());
    if !plain {
        return Err("끌어낼 수 없는 파일 이름입니다".into());
    }
    let dir = stage_dir(sid);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let local = dir.join(name);
    if local.is_dir() {
        let _ = std::fs::remove_dir_all(&local);
    } else if local.exists() {
        let _ = std::fs::remove_file(&local);
    }
    state.term.fs_download(sid, &remote, &local, Some(progress_report(on_progress))).await.map_err(err)?;
    Ok(local.to_string_lossy().into_owned())
}

/// `fs_stage`로 받아 둔 파일을 이 창 밖(탐색기·바탕화면)으로 끌어낸다. 임시 폴더 안의 경로만 받는다.
/// 마우스를 놓을 때까지 메인 스레드에서 끌기가 이어지므로 이 명령은 바로 돌아온다.
#[tauri::command]
fn drag_out(app: AppHandle, paths: Vec<std::path::PathBuf>) -> CmdResult<()> {
    let root = std::env::temp_dir().join("sumunjang-sftp-drag");
    // 화면이 아무 경로나 넘겨 파일을 끌어내지 못하게, 받아 둔 폴더 안의 것만 받는다.
    if paths.is_empty() || !paths.iter().all(|p| p.starts_with(&root) && !p.components().any(|c| matches!(c, std::path::Component::ParentDir))) {
        return Err("끌어낼 수 없는 경로입니다".into());
    }
    app.run_on_main_thread(move || {
        if let Err(e) = crate::ole_drag::start(&paths) {
            tracing::warn!(error = %e, "파일 끌어내기에 실패했습니다");
        }
    })
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn fs_close(state: State<'_, AppState>, sid: u64) -> CmdResult<()> {
    state.term.fs_close(sid).await;
    let _ = std::fs::remove_dir_all(stage_dir(sid));
    Ok(())
}

/// 받은 파일을 Finder(Windows는 탐색기)에서 골라 보인다.
#[tauri::command]
fn fs_reveal(path: String) -> CmdResult<()> {
    #[cfg(target_os = "macos")]
    let r = std::process::Command::new("open").arg("-R").arg(&path).spawn();
    #[cfg(windows)]
    let r = {
        use std::os::windows::process::CommandExt;
        // explorer는 따옴표 친 `/select,"경로"`만 알아듣는다.
        std::process::Command::new("explorer").raw_arg(format!("/select,\"{path}\"")).spawn()
    };
    #[cfg(not(any(target_os = "macos", windows)))]
    let r = std::process::Command::new("xdg-open").arg(std::path::Path::new(&path).parent().unwrap_or(std::path::Path::new("/"))).spawn();
    r.map(|_| ()).map_err(|e| format!("폴더를 열지 못했습니다: {e}"))
}

/// 이 기기에서 접속할 수 있는 원격 대상을 다시 받는다. 기기 토큰은 agent만 가지므로 agent가 받아 준다.
async fn load_catalog(state: &AppState) -> TreeView {
    match state.agent.call(Request::Desk).await.map_err(link_err).and_then(|v| serde_json::from_value(v).map_err(|e| format!("목록 형식 오류: {e}"))) {
        Ok(c) => state.term.set_catalog(c),
        Err(e) => state.term.set_managed(None, Some(format!("목록을 받지 못했습니다: {e}"))),
    }
    state.term.tree()
}

#[tauri::command]
async fn refresh_catalog(state: State<'_, AppState>) -> CmdResult<TreeView> {
    Ok(load_catalog(&state).await)
}

// ---------- Sumunjang Remote ----------

#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn sumunjang_open(
    state: State<'_, AppState>,
    node_id: String,
    password: Option<String>,
    passphrase: Option<String>,
    use_saved: Option<bool>,
    save: Option<bool>,
    width: u32,
    height: u32,
    on_frame: Channel<InvokeResponseBody>,
    on_event: Channel<SessionEvent>,
) -> CmdResult<Opened> {
    let use_saved = use_saved.unwrap_or(false);
    let creds = resolve_creds(&state, &node_id, password, passphrase, use_saved)?;
    let keep = Creds { password: creds.password.clone(), passphrase: creds.passphrase.clone() };
    let (stream, title) = state.term.open_remote(&node_id, creds).await.map_err(err)?;
    // SSH 인증이 끝났으므로 저장한다.
    remember_creds(&state, &node_id, &keep, use_saved, save.unwrap_or(false));
    let sink = crate::desktop::ChannelFrames { frames: on_frame, events: on_event };
    let sid = state.sumunjang.start(stream, width, height, Box::new(sink));
    Ok(Opened { sid, kind: crate::term::OpenKind::Terminal, title })
}

/// 내 PC에 SSO 로그인으로 접속한다(비밀번호 없음). `password`는 이 장비로 처음 접속할 때 한 번만 쓰고 저장하지 않는다.
#[tauri::command]
async fn sumunjang_open_own(
    state: State<'_, AppState>,
    node_id: String,
    password: Option<String>,
    width: u32,
    height: u32,
    on_frame: Channel<InvokeResponseBody>,
    on_event: Channel<SessionEvent>,
) -> CmdResult<Opened> {
    let (to, title) = state.term.own_pc(&node_id).ok_or("비밀번호 없이 접속할 수 있는 내 PC가 아닙니다. 목록을 새로 받으세요")?;
    let token = access_token(&state).await?;
    let status = state.agent.call(Request::Status).await.map_err(link_err)?;
    let from = status["device_id"].as_str().filter(|d| !d.is_empty()).ok_or("이 기기가 등록되지 않았습니다")?.to_owned();
    let server = state.settings.read().unwrap().server_url.clone();
    let stream = crate::own_pc::open(state.term.remote(), &server, &token, from, to, &password.unwrap_or_default()).await?;
    let sink = crate::desktop::ChannelFrames { frames: on_frame, events: on_event };
    let sid = state.sumunjang.start(stream, width, height, Box::new(sink));
    Ok(Opened { sid, kind: crate::term::OpenKind::Terminal, title })
}

#[tauri::command]
fn sumunjang_input(state: State<'_, AppState>, sid: u64, events: Vec<crate::desktop::InputEvent>) -> CmdResult<()> {
    state.sumunjang.input(sid, events).map_err(err)
}

#[tauri::command]
fn sumunjang_resize(state: State<'_, AppState>, sid: u64, width: u32, height: u32) -> CmdResult<()> {
    state.sumunjang.resize(sid, width, height).map_err(err)
}

#[tauri::command]
fn sumunjang_close(state: State<'_, AppState>, sid: u64) {
    state.sumunjang.close(sid);
}

/// Sumunjang Remote: 이 이름의 원격 모니터를 보인다.
#[tauri::command]
fn sumunjang_select_monitor(state: State<'_, AppState>, sid: u64, name: String) -> CmdResult<()> {
    state.sumunjang.select_monitor(sid, name).map_err(err)
}

/// 화면에 끌어다 놓은 파일을 원격 클립보드로 보낸다.
#[tauri::command]
fn sumunjang_send_files(state: State<'_, AppState>, sid: u64, paths: Vec<std::path::PathBuf>) -> CmdResult<()> {
    state.sumunjang.send_files(sid, paths).map_err(err)
}

// ---------- RDP (IronRDP 시제품) ----------

#[cfg(feature = "rdp")]
#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn rdp_open(
    state: State<'_, AppState>,
    node_id: String,
    password: Option<String>,
    use_saved: Option<bool>,
    save: Option<bool>,
    width: u16,
    height: u16,
    on_frame: Channel<InvokeResponseBody>,
    on_event: Channel<SessionEvent>,
) -> CmdResult<Opened> {
    let use_saved = use_saved.unwrap_or(false);
    let creds = resolve_creds(&state, &node_id, password, None, use_saved)?;
    let node = state.term.node(&node_id).map_err(err)?;
    let conn = node.conn.clone().ok_or("폴더에는 접속할 수 없습니다")?;
    if conn.protocol != term_model::Protocol::Rdp {
        return Err("RDP 연결이 아닙니다".into());
    }
    let sink = crate::rdp::ChannelFrames { frames: on_frame, events: on_event };
    let sid = state.rdp.open(&conn, creds.password.clone(), width, height, Box::new(sink)).map_err(err)?;
    // RDP 인증은 연결 뒤에 끝나므로 여기서는 입력한 대로 저장한다(틀렸으면 다음 접속에서 다시 묻는다).
    remember_creds(&state, &node_id, &creds, use_saved, save.unwrap_or(false));
    Ok(Opened { sid, kind: crate::term::OpenKind::Terminal, title: node.name })
}

#[cfg(not(feature = "rdp"))]
#[tauri::command]
async fn rdp_open() -> CmdResult<()> {
    Err("이 빌드에는 내장 RDP가 없습니다".into())
}

#[cfg(feature = "rdp")]
#[tauri::command]
fn rdp_input(state: State<'_, AppState>, sid: u64, events: Vec<crate::rdp::InputEvent>) -> CmdResult<()> {
    state.rdp.input(sid, events).map_err(err)
}

#[cfg(not(feature = "rdp"))]
#[tauri::command]
fn rdp_input() -> CmdResult<()> {
    Err("이 빌드에는 내장 RDP가 없습니다".into())
}

#[cfg(feature = "rdp")]
#[tauri::command]
fn rdp_resize(state: State<'_, AppState>, sid: u64, width: u16, height: u16) -> CmdResult<()> {
    state.rdp.resize(sid, width, height).map_err(err)
}

#[cfg(not(feature = "rdp"))]
#[tauri::command]
fn rdp_resize() -> CmdResult<()> {
    Err("이 빌드에는 내장 RDP가 없습니다".into())
}

#[cfg(feature = "rdp")]
#[tauri::command]
fn rdp_close(state: State<'_, AppState>, sid: u64) {
    state.rdp.close(sid);
}

#[cfg(not(feature = "rdp"))]
#[tauri::command]
fn rdp_close() {}

/// 네트워크 화면의 VPN 요청(가져온 VPN 프로필과 규칙표)을 agent에 그대로 넘긴다.
/// 형식은 `mesh_agent::ipc::Request`이고, VPN 프로필·경로 요청만 받는다(로그인·등록·연결 같은 요청은 각자의 명령으로만).
#[tauri::command]
async fn vpn_call(app: AppHandle, state: State<'_, AppState>, request: serde_json::Value) -> CmdResult<serde_json::Value> {
    let req: Request = serde_json::from_value(request).map_err(|e| format!("요청 형식이 올바르지 않습니다: {e}"))?;
    if !vpn_request_allowed(&req) {
        return Err("네트워크 화면에서 보낼 수 없는 요청입니다".into());
    }
    let kind = sync_kind_after(&req);
    let r = state.agent.call(req).await.map_err(link_err)?;
    if let Some(kinds) = kind {
        spawn_sync(&app, kinds);
    }
    Ok(r)
}

/// 이 요청이 바꾸는 개인 설정 종류(바꾼 뒤 서버와 맞춘다).
fn sync_kind_after(req: &Request) -> Option<&'static [&'static str]> {
    use mesh_agent::agent::{axgate::AxgateOp, tailscale::TsOp, user_routes::UrOp};
    match req {
        Request::UserRoutes { op } if !matches!(op, UrOp::List) => Some(&[KIND_ROUTES]),
        Request::FortiImport { .. } | Request::FortiRemove { .. } => Some(&[KIND_VPN_PROFILES]),
        Request::Axgate { op: AxgateOp::Import { .. } | AxgateOp::Remove { .. } } => Some(&[KIND_VPN_PROFILES]),
        Request::Tailscale { op: TsOp::Add { .. } | TsOp::Remove { .. } } => Some(&[KIND_VPN_PROFILES]),
        Request::AnyConnect(r) if matches!(r.name(), "ac_import" | "ac_remove") => Some(&[KIND_VPN_PROFILES]),
        _ => None,
    }
}

/// 개인 설정을 서버와 맞추는 일을 뒤에서 돌린다. 이 기기가 바뀌면 `prefs-synced`로 화면에 알린다.
pub fn spawn_sync(app: &AppHandle, kinds: &'static [&'static str]) {
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let _ = run_sync(&app, kinds, &crate::prefs_sync::Tweaks::default()).await;
    });
}

async fn run_sync(app: &AppHandle, kinds: &[&str], tweaks: &crate::prefs_sync::Tweaks) -> CmdResult<crate::prefs_sync::SyncReport> {
    let st = app.state::<AppState>();
    if st.fake_agent {
        // 화면 개발용 가짜 agent에서는 서버와 맞추지 않는다.
        return Ok(Default::default());
    }
    let token = access_token(&st).await?;
    let report = crate::prefs_sync::sync(&st, token, kinds, tweaks).await;
    if !report.changed.is_empty() {
        let _ = app.emit("prefs-synced", &report);
    }
    Ok(report)
}

fn parse_kinds(kinds: Option<Vec<String>>) -> Vec<&'static str> {
    match kinds {
        None => crate::prefs_sync::ALL_KINDS.to_vec(),
        Some(v) => crate::prefs_sync::ALL_KINDS.iter().copied().filter(|k| v.iter().any(|x| x == k)).collect(),
    }
}

/// 로그인할 때 앱을 실행하는가(OS 설정을 읽는다).
#[tauri::command]
fn autostart_get() -> CmdResult<bool> {
    crate::autostart::is_enabled()
}

#[tauri::command]
fn autostart_set(enabled: bool) -> CmdResult<bool> {
    crate::autostart::set(enabled)?;
    crate::autostart::is_enabled()
}

/// 이 PC를 Sumunjang Remote로 원격 접속할 수 있게 했는가(Windows만. 다른 OS는 `state: "unsupported"`).
#[tauri::command]
async fn remote_host_get(state: State<'_, AppState>) -> CmdResult<serde_json::Value> {
    use mesh_agent::agent::remote_host::RhOp;
    state.agent.call(Request::RemoteHost { op: RhOp::Status }).await.map(with_default_owner).map_err(link_err)
}

/// 원격 호스트를 켜고(켜져 있으면 설정을 바꾸고) 끈다. `owner`를 비우면 앱을 쓰는 이 Windows 사용자다.
/// 전용 비밀번호는 agent로만 넘기고 앱이 저장하지 않는다. agent가 관리자 연결에만 허락한다.
#[tauri::command]
async fn remote_host_set(
    state: State<'_, AppState>,
    enabled: bool,
    port: Option<u16>,
    owner: Option<String>,
    password: Option<String>,
    windows_password: Option<bool>,
) -> CmdResult<serde_json::Value> {
    use mesh_agent::agent::remote_host::RhOp;
    let op = if enabled {
        let owner = owner.map(|o| o.trim().to_string()).filter(|o| !o.is_empty()).or_else(default_owner);
        RhOp::Enable {
            owner: owner.ok_or_else(|| "Windows 사용자 이름을 알 수 없습니다".to_string())?,
            port,
            password: password.filter(|p| !p.is_empty()).map(mesh_agent::fortinet::Secret),
            windows_password: windows_password.unwrap_or(false),
        }
    } else {
        RhOp::Disable
    };
    state.agent.call(Request::RemoteHost { op }).await.map(with_default_owner).map_err(link_err)
}

/// 내 다른 장비가 비밀번호 없이 이 PC에 접속하는 것을 허용하거나 막는다. agent가 관리자 연결에만 허락한다.
#[tauri::command]
async fn remote_host_sso(state: State<'_, AppState>, enabled: bool) -> CmdResult<serde_json::Value> {
    use mesh_agent::agent::remote_host::RhOp;
    state.agent.call(Request::RemoteHost { op: RhOp::SetSso { enabled } }).await.map(with_default_owner).map_err(link_err)
}

/// 비밀번호 없이 들어오던 장비를 뺀다.
#[tauri::command]
async fn remote_host_forget(state: State<'_, AppState>, node_key: String) -> CmdResult<serde_json::Value> {
    use mesh_agent::agent::remote_host::RhOp;
    state.agent.call(Request::RemoteHost { op: RhOp::Forget { node_key } }).await.map(with_default_owner).map_err(link_err)
}

/// 앱을 쓰는 이 Windows 사용자. 이름만 넘기면 로컬 계정(`.\name`)으로 보아 도메인 계정이 로그인하지 못하므로 `DOMAIN\name`으로 쓴다.
fn default_owner() -> Option<String> {
    let name = std::env::var("USERNAME").ok().filter(|n| !n.is_empty())?;
    Some(match std::env::var("USERDOMAIN") {
        Ok(domain) if !domain.is_empty() => format!("{domain}\\{name}"),
        _ => name,
    })
}

/// 화면이 계정 칸에 채울 기본값을 더한다(agent는 LocalSystem이라 앱 사용자를 모른다).
fn with_default_owner(mut v: serde_json::Value) -> serde_json::Value {
    v["default_owner"] = serde_json::json!(default_owner());
    v
}

/// 개인 설정(원격접속 연결, VPN 프로필, 라우팅 규칙)을 지금 서버와 맞춘다. 화면을 열 때 부른다.
#[tauri::command]
async fn prefs_sync(app: AppHandle, kinds: Option<Vec<String>>) -> CmdResult<crate::prefs_sync::SyncReport> {
    run_sync(&app, &parse_kinds(kinds), &Default::default()).await
}

/// 다른 기기에서 쓰는 VPN 프로필을 이 기기로 가져온다. 설정은 마지막으로 받은 서버 값에서 읽고, 비밀번호 등은
/// 사용자가 이 기기에서 넣는다(agent가 OS 비밀 저장소에 둔다).
#[tauri::command]
async fn vpn_import_synced(app: AppHandle, state: State<'_, AppState>, key: String, secrets: crate::prefs_sync::VpnSecrets) -> CmdResult<serde_json::Value> {
    let item = crate::prefs_sync::cached_remote_vpn(&state, &key).ok_or_else(|| "가져올 프로필을 찾지 못했습니다. 화면을 새로 고치세요".to_string())?;
    let req = crate::prefs_sync::vpn_import_request(&item, &secrets, None).ok_or_else(|| "가져올 수 없는 프로필입니다".to_string())?;
    let req: Request = serde_json::from_value(req).map_err(|e| format!("프로필 형식이 올바르지 않습니다: {e}"))?;
    let r = state.agent.call(req).await.map_err(link_err)?;
    spawn_sync(&app, &[KIND_VPN_PROFILES]);
    Ok(r)
}

/// 이 기기에 있는 VPN 프로필의 비밀번호(AXGate는 VPN Key도)를 다시 넣는다. 설정은 그대로 두고 비밀만 바꾼다.
/// 저장된 비밀이 사라졌거나(OS 비밀 저장소) 비밀번호가 바뀌었을 때 쓴다.
#[tauri::command]
async fn vpn_set_secrets(state: State<'_, AppState>, key: String, secrets: crate::prefs_sync::VpnSecrets) -> CmdResult<serde_json::Value> {
    if secrets.password.as_deref().unwrap_or("").is_empty() {
        return Err("비밀번호를 넣으세요".into());
    }
    let item = crate::prefs_sync::local_vpn_item(&state, &key).await?.ok_or_else(|| "프로필을 찾지 못했습니다. 화면을 새로 고치세요".to_string())?;
    let req = crate::prefs_sync::vpn_import_request(&item, &secrets, None).ok_or_else(|| "비밀번호를 넣을 수 없는 프로필입니다".to_string())?;
    let req: Request = serde_json::from_value(req).map_err(|e| format!("프로필 형식이 올바르지 않습니다: {e}"))?;
    state.agent.call(req).await.map_err(link_err)
}

/// 가져오지 않을 프로필을 서버 목록에서 뺀다(다른 기기에서도 사라진다).
#[tauri::command]
async fn vpn_dismiss_synced(app: AppHandle, key: String) -> CmdResult<crate::prefs_sync::SyncReport> {
    run_sync(&app, &[KIND_VPN_PROFILES], &crate::prefs_sync::Tweaks { drop_keys: vec![key] }).await
}

/// 게이트웨이가 내놓는 서버 인증서를 읽어 보인다(사용자가 지문을 확인하고 프로필에 고정하려고). 핸드셰이크만 하고 끊으며
/// 어떤 계정 정보도 보내지 않는다. OS가 이미 믿는 인증서면 `trusted`로 알린다.
#[tauri::command]
async fn probe_server_cert(host: String, port: u16) -> CmdResult<engine_fortinet::ProbedCert> {
    let host = host.trim();
    if host.is_empty() || host.len() > 253 || !host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':')) {
        return Err("게이트웨이 주소가 올바르지 않습니다".into());
    }
    if port == 0 {
        return Err("포트가 올바르지 않습니다".into());
    }
    engine_fortinet::probe_server_cert(host, port, std::time::Duration::from_secs(8)).await
}

fn vpn_request_allowed(req: &Request) -> bool {
    !matches!(
        req,
        Request::Status | Request::Connect | Request::Disconnect | Request::Login { .. } | Request::Logout | Request::RemoteHost { .. }
    )
}

/// Tailscale 로그인 링크를 기본 브라우저로 연다. 링크는 화면이 아니라 agent 상태에서 직접 읽는다(화면이 임의 주소를
/// 열게 하지 않는다). https 링크와, 프로필에 정한 제어 서버(Headscale)와 같은 곳의 http 링크만 연다.
#[tauri::command]
async fn ts_open_login(state: State<'_, AppState>, name: String) -> CmdResult<()> {
    let list = state.agent.call(Request::Tailscale { op: mesh_agent::agent::tailscale::TsOp::List }).await.map_err(link_err)?;
    let url = ts_login_url(&list, &name).ok_or_else(|| "로그인 링크가 아직 없습니다. 잠시 뒤 다시 누르세요".to_string())?;
    crate::os::open_in_browser(&url).map_err(|e| format!("브라우저를 열지 못했습니다: {e}"))
}

fn ts_login_url(list: &serde_json::Value, name: &str) -> Option<String> {
    let items = list["items"].as_array()?;
    let it = items.iter().find(|i| i["profile"]["name"] == name)?;
    let url = it["status"]["auth_url"].as_str()?;
    let same_server = || {
        let (a, b) = (reqwest::Url::parse(url).ok()?, reqwest::Url::parse(it["profile"]["control_url"].as_str()?).ok()?);
        Some(a.scheme() == "http" && a.origin() == b.origin())
    };
    (url.starts_with("https://") || same_server() == Some(true)).then(|| url.to_string())
}


#[cfg(test)]
mod vpn_tests {
    use super::*;

    #[test]
    fn vpn_call_only_takes_vpn_requests() {
        let ok = |v: serde_json::Value| vpn_request_allowed(&serde_json::from_value(v).unwrap());
        assert!(ok(serde_json::json!({"cmd": "routes"})));
        assert!(ok(serde_json::json!({"cmd": "forti_list"})));
        assert!(ok(serde_json::json!({"cmd": "ac_list"})));
        assert!(ok(serde_json::json!({"cmd": "axgate", "op": "list"})));
        assert!(ok(serde_json::json!({"cmd": "whereis", "ip": "10.0.0.1"})));
        assert!(!ok(serde_json::json!({"cmd": "logout"})));
        assert!(!ok(serde_json::json!({"cmd": "login", "token": "t"})));
        assert!(!ok(serde_json::json!({"cmd": "disconnect"})));
        assert!(ok(serde_json::json!({"cmd": "tailscale", "op": "connect", "name": "home"})));
        assert!(ok(serde_json::json!({"cmd": "user_routes", "op": "put", "prefix": "10.1.0.0/16", "via": "ts:home"})));
        assert!(ok(serde_json::json!({"cmd": "user_routes", "op": "list"})));
        // 원격 호스트는 계정을 앱이 정하는 전용 명령으로만 켠다.
        assert!(!ok(serde_json::json!({"cmd": "remote_host", "op": "enable", "owner": "someone"})));
    }

    #[test]
    fn ts_login_url_from_agent_status_only_https() {
        let list = |u: &str| serde_json::json!({"items": [{"profile": {"name": "home"}, "status": {"auth_url": u}}]});
        assert_eq!(ts_login_url(&list("https://login.tailscale.com/a/x"), "home").as_deref(), Some("https://login.tailscale.com/a/x"));
        assert_eq!(ts_login_url(&list("https://login.tailscale.com/a/x"), "other"), None);
        assert_eq!(ts_login_url(&list("http://evil/a"), "home"), None);
        assert_eq!(ts_login_url(&list("file:///etc/passwd"), "home"), None);
        // 자체 제어 서버가 http면 그 서버의 링크만 연다.
        let hs = |u: &str| serde_json::json!({"items": [{"profile": {"name": "home", "control_url": "http://hs.lan:8080"}, "status": {"auth_url": u}}]});
        assert!(ts_login_url(&hs("http://hs.lan:8080/register/x"), "home").is_some());
        assert_eq!(ts_login_url(&hs("http://hs.lan/register/x"), "home"), None);
        assert_eq!(ts_login_url(&hs("http://evil/a"), "home"), None);
        assert_eq!(ts_login_url(&hs("file:///etc/passwd"), "home"), None);
    }
}
