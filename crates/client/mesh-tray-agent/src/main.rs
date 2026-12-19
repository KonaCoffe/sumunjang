mod bridge;
mod dpapi;

use bridge::{run_local_bridge_server, run_sse_tunnel_worker, TraySessionManager};
use mesh_common::{
    DEFAULT_AUTH_SERVER_URL, DEFAULT_SAMPLE_WEB_URL, DEFAULT_TRAY_BRIDGE_PORT,
};
use std::sync::Arc;
use tracing::{error, info};

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "mesh_tray_agent=info".into()),
        )
        .init();

    let args: Vec<String> = std::env::args().collect();
    let headless = args.iter().any(|a| a == "--headless");

    let mut auto_login_creds: Option<(String, String)> = None;
    for i in 0..args.len() {
        if args[i] == "--auto-login" && i + 1 < args.len() {
            if let Some((u, p)) = args[i + 1].split_once(':') {
                auto_login_creds = Some((u.to_string(), p.to_string()));
            }
        }
    }

    let auth_server_url =
        std::env::var("AUTH_SERVER_URL").unwrap_or_else(|_| DEFAULT_AUTH_SERVER_URL.to_string());
    let sample_web_url =
        std::env::var("SAMPLE_WEB_URL").unwrap_or_else(|_| DEFAULT_SAMPLE_WEB_URL.to_string());
    let bridge_port = std::env::var("TRAY_BRIDGE_PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(DEFAULT_TRAY_BRIDGE_PORT);

    let rt = Arc::new(tokio::runtime::Builder::new_multi_thread().enable_all().build()?);

    let mgr = TraySessionManager::new(
        auth_server_url,
        bridge_port,
        sample_web_url,
        Some(Box::new(|| {
            #[cfg(windows)]
            win32_tray::notify_tray_tooltip_update();
        })),
    );

    // If --auto-login was passed or session was restored from DPAPI, initialize session first
    {
        let mgr_init = mgr.clone();
        rt.block_on(async move {
            if let Some((u, p)) = auto_login_creds {
                match mgr_init.login(&u, &p).await {
                    Ok(s) => info!("✅ Auto-login succeeded for {}", s.user.name),
                    Err(e) => error!("❌ Auto-login failed: {}", e),
                }
            } else if mgr_init.current_session().is_some() {
                let _ = mgr_init.refresh_session().await;
            }
        });
    }

    // Spawn Localhost OIDC Bridge Server (127.0.0.1:19876)
    {
        let mgr_bridge = mgr.clone();
        rt.spawn(async move {
            if let Err(e) = run_local_bridge_server(mgr_bridge).await {
                error!("Bridge server error: {}", e);
            }
        });
    }

    // Spawn SSE + HTTP Tunnel Worker to Auth Server
    {
        let mgr_tunnel = mgr.clone();
        rt.spawn(async move {
            run_sse_tunnel_worker(mgr_tunnel).await;
        });
    }

    if headless {
        info!("🤖 Running Sumunjang Tray Agent in headless mode (127.0.0.1:{})", bridge_port);
        rt.block_on(async {
            tokio::signal::ctrl_c().await.ok();
        });
        return Ok(());
    }

    #[cfg(windows)]
    {
        win32_tray::run_win32_tray_loop(mgr, rt)?;
    }

    #[cfg(not(windows))]
    {
        rt.block_on(async {
            tokio::signal::ctrl_c().await.ok();
        });
    }

    Ok(())
}

#[cfg(windows)]
mod win32_tray {
    use super::*;
    use mesh_common::CreateSsoCodeRequest;
    use std::{
        ffi::OsStr,
        mem::zeroed,
        os::windows::ffi::OsStrExt,
        process::Command,
        ptr::{null, null_mut},
        sync::OnceLock,
    };
    use windows_sys::Win32::{
        Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM},
        System::LibraryLoader::GetModuleHandleW,
        UI::{
            Shell::{
                Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY,
                NOTIFYICONDATAW,
            },
            WindowsAndMessaging::{
                AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu,
                DestroyWindow, DispatchMessageW, GetCursorPos, LoadIconW, PostMessageW,
                PostQuitMessage, RegisterClassW, SetForegroundWindow, TrackPopupMenu,
                TranslateMessage, CW_USEDEFAULT, IDI_SHIELD, MF_GRAYED, MF_SEPARATOR, MF_STRING,
                MSG, TPM_BOTTOMALIGN, TPM_LEFTALIGN, WM_APP, WM_COMMAND, WM_DESTROY,
                WM_LBUTTONDBLCLK, WM_RBUTTONUP, WNDCLASSW, WS_OVERLAPPEDWINDOW,
            },
        },
    };

    const WM_TRAYICON: u32 = WM_APP + 1;
    const WM_UPDATE_TOOLTIP: u32 = WM_APP + 2;

    const IDM_OPEN_DASHBOARD: usize = 1001;
    const IDM_LOGIN_GILDONG: usize = 1002;
    const IDM_LOGIN_ADMIN: usize = 1003;
    const IDM_LOGIN_DEV: usize = 1004;
    const IDM_OPEN_WEB_SILENT: usize = 1005;
    const IDM_OPEN_WEB_PUSH: usize = 1006;
    const IDM_RUN_NATIVE_PULL: usize = 1007;
    const IDM_RUN_NATIVE_PUSH: usize = 1008;
    const IDM_LOGOUT: usize = 1009;
    const IDM_EXIT: usize = 1010;

    static GLOBAL_HWND: OnceLock<isize> = OnceLock::new();
    static GLOBAL_MGR: OnceLock<Arc<TraySessionManager>> = OnceLock::new();
    static GLOBAL_RT: OnceLock<Arc<tokio::runtime::Runtime>> = OnceLock::new();

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    fn copy_wide_to_buf(s: &str, buf: &mut [u16]) {
        let wide: Vec<u16> = OsStr::new(s).encode_wide().collect();
        let len = wide.len().min(buf.len().saturating_sub(1));
        buf[..len].copy_from_slice(&wide[..len]);
        buf[len] = 0;
    }

    pub fn notify_tray_tooltip_update() {
        if let Some(&hwnd_val) = GLOBAL_HWND.get() {
            unsafe {
                PostMessageW(hwnd_val as HWND, WM_UPDATE_TOOLTIP, 0, 0);
            }
        }
    }

    pub fn run_win32_tray_loop(
        mgr: Arc<TraySessionManager>,
        rt: Arc<tokio::runtime::Runtime>,
    ) -> anyhow::Result<()> {
        let _ = GLOBAL_MGR.set(mgr.clone());
        let _ = GLOBAL_RT.set(rt);

        unsafe {
            let hinstance = GetModuleHandleW(null());
            let class_name = to_wide("SumunjangTrayWindowClass");

            let wc = WNDCLASSW {
                style: 0,
                lpfnWndProc: Some(wnd_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: hinstance,
                hIcon: LoadIconW(null_mut(), IDI_SHIELD),
                hCursor: null_mut(),
                hbrBackground: null_mut(),
                lpszMenuName: null(),
                lpszClassName: class_name.as_ptr(),
            };
            RegisterClassW(&wc);

            let window_title = to_wide("Sumunjang SSO Tray Agent");
            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                window_title.as_ptr(),
                WS_OVERLAPPEDWINDOW,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                null_mut(),
                null_mut(),
                hinstance,
                null(),
            );

            let _ = GLOBAL_HWND.set(hwnd as isize);

            add_or_update_tray_icon(hwnd, &mgr, true);
            info!("🦀 Win32 System Tray Icon active. Right-click the Shield icon in the system tray.");

            let mut msg: MSG = zeroed();
            while windows_sys::Win32::UI::WindowsAndMessaging::GetMessageW(&mut msg, null_mut(), 0, 0)
                > 0
            {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }

            remove_tray_icon(hwnd);
        }

        Ok(())
    }

    unsafe fn add_or_update_tray_icon(hwnd: HWND, mgr: &TraySessionManager, is_add: bool) {
        let mut nid: NOTIFYICONDATAW = zeroed();
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = 1;
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_TRAYICON;
        nid.hIcon = LoadIconW(null_mut(), IDI_SHIELD);

        let tip = match mgr.current_session() {
            Some(s) => format!("Sumunjang SSO: {} ({})", s.user.name, s.user.department),
            None => "Sumunjang SSO: 미로그인 (우클릭하여 로그인)".to_string(),
        };
        copy_wide_to_buf(&tip, &mut nid.szTip);

        Shell_NotifyIconW(if is_add { NIM_ADD } else { NIM_MODIFY }, &nid);
    }

    unsafe fn remove_tray_icon(hwnd: HWND) {
        let mut nid: NOTIFYICONDATAW = zeroed();
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = 1;
        Shell_NotifyIconW(NIM_DELETE, &nid);
    }

    unsafe fn show_context_menu(hwnd: HWND) {
        let mgr = match GLOBAL_MGR.get() {
            Some(m) => m,
            None => return,
        };

        let hmenu = CreatePopupMenu();
        let status_label = match mgr.current_session() {
            Some(s) => format!("🟢 SSO 로그인됨: {} ({})", s.user.name, s.user.department),
            None => "⚪ SSO 미로그인 상태".to_string(),
        };

        AppendMenuW(hmenu, MF_STRING | MF_GRAYED, 0, to_wide(&status_label).as_ptr());
        AppendMenuW(hmenu, MF_SEPARATOR, 0, null());

        AppendMenuW(
            hmenu,
            MF_STRING,
            IDM_OPEN_DASHBOARD,
            to_wide("🔑 Tray 로그인 / 상태 관리 창 열기...").as_ptr(),
        );
        AppendMenuW(
            hmenu,
            MF_STRING,
            IDM_LOGIN_GILDONG,
            to_wide("⚡ 원클릭 로그인: 홍길동 (gildong)").as_ptr(),
        );
        AppendMenuW(
            hmenu,
            MF_STRING,
            IDM_LOGIN_ADMIN,
            to_wide("⚡ 원클릭 로그인: 관리자 (admin)").as_ptr(),
        );
        AppendMenuW(
            hmenu,
            MF_STRING,
            IDM_LOGIN_DEV,
            to_wide("⚡ 원클릭 로그인: 김개발 (dev)").as_ptr(),
        );

        AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
        AppendMenuW(
            hmenu,
            MF_STRING,
            IDM_OPEN_WEB_SILENT,
            to_wide("🌐 사내 웹 포털 열기 (Silent Pull SSO)").as_ptr(),
        );
        AppendMenuW(
            hmenu,
            MF_STRING,
            IDM_OPEN_WEB_PUSH,
            to_wide("🚀 사내 웹 포털 열기 (일회용 티켓 Push SSO)").as_ptr(),
        );
        AppendMenuW(
            hmenu,
            MF_STRING,
            IDM_RUN_NATIVE_PULL,
            to_wide("🖥️ 샘플 Native 앱 실행 (PKCE Pull SSO)").as_ptr(),
        );
        AppendMenuW(
            hmenu,
            MF_STRING,
            IDM_RUN_NATIVE_PUSH,
            to_wide("🚀 샘플 Native 앱 실행 (일회용 티켓 Push SSO)").as_ptr(),
        );

        AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
        AppendMenuW(hmenu, MF_STRING, IDM_LOGOUT, to_wide("🚪 로그아웃").as_ptr());
        AppendMenuW(hmenu, MF_STRING, IDM_EXIT, to_wide("❌ 종료").as_ptr());

        let mut pt = POINT { x: 0, y: 0 };
        GetCursorPos(&mut pt);
        SetForegroundWindow(hwnd);
        TrackPopupMenu(
            hmenu,
            TPM_LEFTALIGN | TPM_BOTTOMALIGN,
            pt.x,
            pt.y,
            0,
            hwnd,
            null(),
        );
        DestroyMenu(hmenu);
    }

    pub unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_TRAYICON => {
                let event = lparam as u32;
                if event == WM_RBUTTONUP {
                    show_context_menu(hwnd);
                } else if event == WM_LBUTTONDBLCLK {
                    if let Some(mgr) = GLOBAL_MGR.get() {
                        open_url(&format!("http://127.0.0.1:{}", mgr.bridge_port));
                    }
                }
                0
            }
            WM_UPDATE_TOOLTIP => {
                if let Some(mgr) = GLOBAL_MGR.get() {
                    add_or_update_tray_icon(hwnd, mgr, false);
                }
                0
            }
            WM_COMMAND => {
                let cmd_id = wparam & 0xffff;
                handle_menu_command(hwnd, cmd_id);
                0
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    unsafe fn handle_menu_command(hwnd: HWND, cmd_id: usize) {
        let (Some(mgr), Some(rt)) = (GLOBAL_MGR.get().cloned(), GLOBAL_RT.get().cloned()) else {
            return;
        };

        match cmd_id {
            IDM_OPEN_DASHBOARD => {
                open_url(&format!("http://127.0.0.1:{}", mgr.bridge_port));
            }
            IDM_LOGIN_GILDONG => {
                rt.spawn(async move {
                    let _ = mgr.login("gildong", "pass1234").await;
                });
            }
            IDM_LOGIN_ADMIN => {
                rt.spawn(async move {
                    let _ = mgr.login("admin", "admin1234").await;
                });
            }
            IDM_LOGIN_DEV => {
                rt.spawn(async move {
                    let _ = mgr.login("dev", "dev1234").await;
                });
            }
            IDM_OPEN_WEB_SILENT => {
                open_url(&mgr.sample_web_url);
            }
            IDM_OPEN_WEB_PUSH => {
                rt.spawn(async move {
                    let req = CreateSsoCodeRequest {
                        client_id: "sumunjang-web-portal".to_string(),
                        code_challenge: None,
                        code_challenge_method: None,
                        nonce: None,
                        target_origin: Some(mgr.sample_web_url.clone()),
                    };
                    match mgr.request_sso_code(&req).await {
                        Ok((code_resp, _)) => {
                            let url = format!(
                                "{}/sso/callback?code={}",
                                mgr.sample_web_url.trim_end_matches('/'),
                                code_resp.code
                            );
                            open_url(&url);
                        }
                        Err(_) => {
                            open_url(&format!("http://127.0.0.1:{}", mgr.bridge_port));
                        }
                    }
                });
            }
            IDM_RUN_NATIVE_PULL => {
                launch_native_sample(None);
            }
            IDM_RUN_NATIVE_PUSH => {
                rt.spawn(async move {
                    let req = CreateSsoCodeRequest {
                        client_id: "sumunjang-native-erp".to_string(),
                        code_challenge: None,
                        code_challenge_method: None,
                        nonce: None,
                        target_origin: None,
                    };
                    if let Ok((code_resp, _)) = mgr.request_sso_code(&req).await {
                        launch_native_sample(Some(&code_resp.code));
                    }
                });
            }
            IDM_LOGOUT => {
                rt.spawn(async move {
                    let _ = mgr.logout().await;
                });
            }
            IDM_EXIT => {
                DestroyWindow(hwnd);
            }
            _ => {}
        }
    }

    fn open_url(url: &str) {
        let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn();
    }

    fn launch_native_sample(push_code: Option<&str>) {
        if let Ok(current_exe) = std::env::current_exe() {
            if let Some(dir) = current_exe.parent() {
                let native_exe = dir.join("sumunjang-sample-native.exe");
                if native_exe.exists() {
                    let mut cmd = Command::new(native_exe);
                    cmd.arg("--gui");
                    if let Some(code) = push_code {
                        cmd.args(["--sso-code", code]);
                    }
                    let _ = cmd.spawn();
                }
            }
        }
    }
}
