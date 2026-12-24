//! `sumunjang-app`: Sumunjang 클라이언트의 사용자 권한 프로세스(Tauri 2).
//!
//! - 창과 트레이(메뉴 막대). 창을 닫으면 트레이에 남고, 열린 세션이 없으면 WebView를 해제한다.
//! - 첫 실행: 서버 주소 → 브라우저 SSO(PKCE) → 기기 이름 → agent에 등록 요청.
//! - 원격접속: 원격접속 core(`crates/term`, SSH 등)와 IronRDP(시제품)를 라이브러리로 쓴다.
//!
//! 특권 작업(어댑터, 경로, DNS, 방화벽, 기기 키)은 하지 않는다. 모두 [`agent_link`]로 `mesh-agent`에 맡긴다.

pub mod agent_link;
pub mod agent_setup;
pub mod autostart;
mod commands;
pub mod desktop;
pub mod clipboard;
pub mod sumunjang;
pub mod ole_drag;
pub mod os;
pub mod own_pc;
pub mod prefs_sync;
#[cfg(feature = "rdp")]
pub mod rdp;
pub mod remote_cli;
pub mod settings;
pub mod sso;
pub mod term;
pub mod term_creds;
mod tray;

use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use tauri::{Emitter, Manager, RunEvent, WindowEvent};

/// 게이트웨이 주소. 사내 배포판은 빌드 때 넣는다(`SUMUNJANG_PRESET_SERVER=https://… tauri build`).
/// 넣지 않은 공개 배포판은 설치 프로그램·첫 실행 화면이 정한 `agent.json`의 주소를 쓴다([`settings::ServerSource`]).
const PRESET_SERVER: Option<&str> = option_env!("SUMUNJANG_PRESET_SERVER");

/// 빌드에 들어간 게이트웨이 주소. 디버그 빌드만 실행 때의 `SUMUNJANG_PRESET_SERVER`로 덮을 수 있다(개발용 로컬 서버).
fn preset_server() -> Option<String> {
    #[cfg(debug_assertions)]
    if let Some(v) = std::env::var("SUMUNJANG_PRESET_SERVER").ok().filter(|v| !v.trim().is_empty()) {
        return Some(v);
    }
    PRESET_SERVER.map(str::to_string)
}

pub struct AppState {
    pub dir: PathBuf,
    pub settings: RwLock<settings::Settings>,
    pub agent: Arc<dyn agent_link::AgentLink>,
    pub fake_agent: bool,
    vault: Result<Arc<dyn mesh_vault::Vault>, String>,
    pub term: Arc<term::TermService>,
    /// 지금 로그인한 계정 키(`term_creds::account_key`). 개인 연결 목록과 저장된 비밀번호를 계정마다 나눈다.
    account: RwLock<Option<String>>,
    /// 시작할 때 로그인 정보를 읽었는지. 못 읽었으면 [`retry_account_until_readable`]이 다시 읽는다.
    account_settled: bool,
    term_dir: PathBuf,
    #[cfg(feature = "rdp")]
    pub rdp: Arc<rdp::RdpService>,
    pub sumunjang: sumunjang::SumunjangService,
    login_cancel: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    /// 개인 설정 맞추기가 겹치지 않게 한다.
    pub sync_lock: tokio::sync::Mutex<()>,
}

impl AppState {
    pub fn new(dir: PathBuf, agent: Arc<dyn agent_link::AgentLink>, fake_agent: bool, vault: Result<Arc<dyn mesh_vault::Vault>, String>) -> anyhow::Result<Self> {
        std::fs::create_dir_all(&dir)?;
        let settings = settings::load(&dir, &settings::ServerSource::read(preset_server()));
        let term_dir = term::TermService::data_dir(&dir);
        let term = Arc::new(term::TermService::open(&term::TermService::account_dir(&term_dir, None))?);
        let mut me = Self {
            #[cfg(feature = "rdp")]
            rdp: Arc::new(rdp::RdpService::new(term_dir.join("rdp_pins"))),
            sumunjang: sumunjang::SumunjangService::default(),
            dir,
            settings: RwLock::new(settings),
            agent,
            fake_agent,
            vault,
            term,
            account: RwLock::new(None),
            account_settled: false,
            term_dir,
            login_cancel: Mutex::new(None),
            sync_lock: tokio::sync::Mutex::new(()),
        };
        me.account_settled = me.refresh_account();
        Ok(me)
    }

    /// agent 설정 파일을 다시 읽어 서버 주소·업데이트 채널을 고친다(첫 실행 화면에서 서버를 정한 뒤).
    /// 주소가 바뀌면 설정을 저장하고 계정을 다시 정한다.
    pub fn reload_server(&self) -> Result<settings::Settings, String> {
        let next = settings::load(&self.dir, &settings::ServerSource::read(preset_server()));
        let changed = {
            let mut cur = self.settings.write().unwrap();
            let changed = cur.server_url != next.server_url;
            cur.server_url = next.server_url.clone();
            cur.server_locked = next.server_locked;
            cur.update_channel = next.update_channel.clone();
            if changed {
                cur.onboarded = false;
            }
            settings::save(&self.dir, &cur).map_err(|e| e.to_string())?;
            changed
        };
        if changed {
            self.refresh_account();
        }
        Ok(self.settings.read().unwrap().clone())
    }

    /// 금고의 SSO 세션으로 지금 계정을 다시 정하고, 개인 연결 목록을 그 계정 것으로 바꾼다.
    /// 로그인·로그아웃 뒤에 부른다. 금고를 읽지 못했으면(키체인 확인 창을 아직 허용하지 않음 등) `false`를 돌려준다:
    /// 그때는 로그인하지 않은 것으로 보지만, 확정된 것이 아니니 부른 쪽이 다시 시도해야 한다.
    pub fn refresh_account(&self) -> bool {
        let session = self.vault().and_then(|v| mesh_vault::load_json::<sso::SsoSession>(v, sso::VAULT_KEY).map_err(|e| e.to_string()));
        let settled = session.is_ok();
        if let Err(e) = &session {
            tracing::warn!(error = %e, "로그인 정보를 읽지 못했습니다. 잠시 뒤 다시 읽습니다");
        }
        let signed_in = session.ok().flatten().and_then(|s| {
            // 토큰 응답의 사용자 정보. sub가 없으면 username으로 가른다.
            let sub = ["sub", "username"].iter().find_map(|k| s.user.get(*k).and_then(|x| x.as_str()).filter(|x| !x.is_empty()))?.to_string();
            Some(term_creds::account_key(&s.server_url, &sub))
        });
        let last = self.term_dir.join("accounts").join(LAST_ACCOUNT_FILE);
        // 파일 내용: "<서버 주소>\n<계정 키>". 서버를 바꾸면 예전 서버의 계정 목록은 쓰지 않는다.
        let server = self.settings.read().unwrap().server_url.trim_end_matches('/').to_string();
        let account = match signed_in {
            Some(key) => {
                let line = format!("{server}\n{key}");
                if std::fs::read_to_string(&last).ok().as_deref() != Some(line.as_str()) {
                    let _ = std::fs::create_dir_all(self.term_dir.join("accounts"));
                    let _ = std::fs::write(&last, line);
                }
                Some(key)
            }
            // 로그인이 풀렸을 뿐이면(서버 재시작으로 갱신 실패, 키체인을 못 읽음) 마지막 계정의 목록을 그대로 쓴다.
            // 직접 로그아웃하면 `forget_last_account`가 이 기록을 지운다.
            None => std::fs::read_to_string(&last).ok().and_then(|text| {
                let (s, key) = text.trim().split_once('\n')?;
                (s == server && term_creds::is_account_key(key)).then(|| key.to_string())
            }),
        };
        if let Err(e) = self.term.use_account(&self.term_dir, account.as_deref()) {
            tracing::warn!(error = %e, "계정의 연결 목록을 열지 못했습니다");
        }
        *self.account.write().unwrap() = account;
        settled
    }

    /// 직접 로그아웃할 때: 다음부터는 로그인하지 않은 목록을 보인다.
    pub fn forget_last_account(&self) {
        let _ = std::fs::remove_file(self.term_dir.join("accounts").join(LAST_ACCOUNT_FILE));
    }

    pub fn account(&self) -> Option<String> {
        self.account.read().unwrap().clone()
    }

    pub fn vault(&self) -> Result<&dyn mesh_vault::Vault, String> {
        self.vault.as_ref().map(|v| v.as_ref()).map_err(|e| e.clone())
    }

    pub fn token_client(&self) -> sso::TokenClient {
        let s = self.settings.read().unwrap();
        sso::TokenClient::new(&s.server_url, &s.client_id)
    }

    fn active_sessions(&self) -> usize {
        #[cfg(feature = "rdp")]
        let rdp = self.rdp.active_count();
        #[cfg(not(feature = "rdp"))]
        let rdp = 0;
        self.term.active_count() + rdp
    }
}

/// 마지막으로 로그인했던 계정 키를 적어 두는 파일(`<term>/accounts/` 안).
const LAST_ACCOUNT_FILE: &str = "last-account";

/// 시작할 때 로그인 정보를 읽지 못했으면(다시 빌드한 앱이 키체인 확인 창에 막힌 경우 등) 읽힐 때까지 다시 시도한다.
/// 읽히면 그 계정의 연결 목록으로 바꾸고 `account-changed`로 화면에 알린다. 그러지 않으면 확인 창을 허용한 뒤에도
/// 로그인하지 않은 빈 연결 목록이 남는다.
fn retry_account_until_readable(app: tauri::AppHandle) {
    let first = { app.state::<AppState>().account.read().unwrap().clone() };
    if app.state::<AppState>().account_settled {
        return;
    }
    std::thread::spawn(move || {
        let state = app.state::<AppState>();
        for _ in 0..300 {
            std::thread::sleep(std::time::Duration::from_secs(2));
            if state.refresh_account() {
                if state.account() != first {
                    tracing::info!("로그인 정보를 다시 읽어 연결 목록을 바꿨습니다");
                    let _ = app.emit("account-changed", ());
                }
                return;
            }
        }
    });
}

/// 메인 창을 보이거나, 해제돼 있으면 설정대로 다시 만든다.
pub fn show_main_window(app: &tauri::AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
        return;
    }
    if let Some(cfg) = app.config().app.windows.iter().find(|w| w.label == "main") {
        match tauri::WebviewWindowBuilder::from_config(app, cfg).and_then(|b| b.build()) {
            Ok(w) => {
                // 설정의 창은 처음에 숨겨 둔다(로그인 때 실행이면 트레이로만 뜬다). 열 때는 보인다.
                let _ = w.show();
                let _ = w.set_focus();
            }
            Err(e) => tracing::error!(error = %e, "창을 만들지 못했습니다"),
        }
    }
}

/// 마지막 `remote ...` 명령의 결과를 남기는 파일(보낸 쪽 프로세스는 이미 끝나 있으므로).
pub fn remote_result_path() -> std::path::PathBuf {
    std::env::temp_dir().join("sumunjang-remote-last.txt")
}

fn remote_command(app: &tauri::AppHandle, cmd: Result<remote_cli::Command, String>) {
    let r = cmd.and_then(|c| remote_cli::run(&app.state::<AppState>().sumunjang, c));
    let line = match &r {
        Ok(()) => "ok".to_string(),
        Err(e) => format!("error: {e}"),
    };
    if let Err(e) = &r {
        tracing::warn!(error = %e, "remote 명령을 처리하지 못했습니다");
    }
    let _ = std::fs::write(remote_result_path(), line + "\n");
}

pub fn run() {
    // `remote ...`면 창을 띄우지 않고 떠 있는 앱에 넘기고 끝낸다(Dock에 아이콘이 생기지 않는다).
    #[cfg(unix)]
    if let Some(code) = remote_cli::forward_to_running_app(&std::env::args().collect::<Vec<_>>()) {
        std::process::exit(code);
    }
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_env("SUMUNJANG_LOG").unwrap_or_else(|_| "sumunjang_app=info".into()))
        .try_init();

    let app = tauri::Builder::default()
        // 맨 먼저 둔다: 이미 떠 있으면 그 창을 보이고 이 실행은 끝낸다.
        // `remote ...` 인자면 창을 보이지 않고 열린 Sumunjang Remote 세션에 보낸다(remote_cli).
        .plugin(tauri_plugin_single_instance::init(|app, args, cwd| match remote_cli::parse(&args, std::path::Path::new(&cwd)) {
            Some(cmd) => remote_command(app, cmd),
            None => show_main_window(app),
        }))
        .setup(|app| {
            // 앱이 떠 있지 않은데 `remote ...`로 실행됐다: 보낼 세션이 없으니 알리고 끝낸다.
            let args: Vec<String> = std::env::args().collect();
            if remote_cli::parse(&args, std::path::Path::new(".")).is_some() {
                eprintln!("sumunjang-app이 떠 있지 않습니다. 앱에서 Sumunjang Remote에 접속한 뒤 다시 실행하세요");
                std::process::exit(2);
            }
            let dir = app.path().app_config_dir()?;
            let fake = std::env::var("SUMUNJANG_FAKE_AGENT").is_ok_and(|v| v == "1");
            let agent: Arc<dyn agent_link::AgentLink> =
                if fake { Arc::new(agent_link::FakeLink::default()) } else { Arc::new(agent_link::NativeLink::new()) };
            let vault = mesh_vault::native(sso::VAULT_SERVICE).map(Arc::from).map_err(|e| e.to_string());
            if let Err(e) = &vault {
                tracing::warn!(error = %e, "금고를 열지 못했습니다. 로그인 상태를 저장하지 않습니다");
            }
            app.manage(AppState::new(dir, agent, fake, vault)?);
            retry_account_until_readable(app.handle().clone());
            tray::install(app.handle())?;
            commands::spawn_status_loop(app.handle().clone());
            // 창은 처음에 숨겨 둔다(tauri.conf.json). 로그인 때 실행됐고 트레이에 두는 설정이면 그대로 둔다.
            let from_login = std::env::args().any(|a| a == autostart::ARG);
            let (tray_ok, onboarded) = {
                let st = app.state::<AppState>();
                let s = st.settings.read().unwrap();
                (s.keep_in_tray, s.onboarded)
            };
            if !(from_login && tray_ok && onboarded) {
                if let Some(w) = app.get_webview_window("main") {
                    let _ = w.show();
                    let _ = w.set_focus();
                }
            }
            autostart::refresh();
            // 로그인돼 있으면 개인 설정을 서버와 맞춘다(아니면 조용히 넘어간다).
            commands::spawn_sync(app.handle(), prefs_sync::ALL_KINDS);
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                if window.label() != "main" {
                    return;
                }
                let app = window.app_handle();
                let st = app.state::<AppState>();
                if !st.settings.read().unwrap().keep_in_tray {
                    app.exit(0);
                    return;
                }
                // 열린 세션이 있으면 숨기기만 한다(세션 화면을 살려 둔다). 없으면 창을 닫아 WebView를 해제한다.
                if st.active_sessions() > 0 {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(commands::handler())
        .build(tauri::generate_context!())
        .expect("Tauri 앱을 만들지 못했습니다");

    app.run(|app, event| {
        if let RunEvent::ExitRequested { code: None, api, .. } = &event {
            // 마지막 창이 닫혀도 트레이로 계속 돈다(종료는 트레이 메뉴의 "종료").
            if app.state::<AppState>().settings.read().unwrap().keep_in_tray {
                api.prevent_exit();
            }
        }
        #[cfg(target_os = "macos")]
        if let RunEvent::Reopen { has_visible_windows: false, .. } = &event {
            show_main_window(app);
        }
    });
}
