//! 트레이(Windows 알림 영역) / 메뉴 막대(macOS). 창을 열지 않고 할 수 있는 일만 둔다(frontend-design.md 4.9).
//!
//! 아이콘은 연결·끊김·경고 세 가지. macOS는 템플릿 이미지라 메뉴 막대 밝기를 따른다.

use crate::AppState;
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, Wry};

const ICON_CONNECTED: &[u8] = include_bytes!("../icons/tray-connected.png");
const ICON_DISCONNECTED: &[u8] = include_bytes!("../icons/tray-disconnected.png");
const ICON_WARN: &[u8] = include_bytes!("../icons/tray-warn.png");

pub struct TrayHandles {
    status: MenuItem<Wry>,
    toggle: MenuItem<Wry>,
    egress: MenuItem<Wry>,
    last: std::sync::Mutex<Option<TrayState>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Icon {
    Connected,
    Disconnected,
    Warn,
}

/// 메뉴와 아이콘에 보일 상태. agent 상태 JSON에서 만든다(순수 함수라 시험한다).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayState {
    pub icon: Icon,
    pub status: String,
    pub toggle: String,
    pub toggle_enabled: bool,
    pub egress: String,
}

pub fn tray_state(data: &Option<serde_json::Value>, error: Option<&str>) -> TrayState {
    let Some(v) = data else {
        let _ = error;
        return TrayState {
            icon: Icon::Warn,
            status: "▲ Sumunjang 서비스에 연결할 수 없음".into(),
            toggle: "연결".into(),
            toggle_enabled: false,
            egress: "출구: 알 수 없음".into(),
        };
    };
    let phase = v["phase"].as_str().unwrap_or("");
    let addr = v["addresses"].get(0).and_then(|a| a.as_str()).map(|a| a.split('/').next().unwrap_or(a).to_string()).unwrap_or_default();
    let (icon, status) = match phase {
        "connected" => (Icon::Connected, format!("● 연결됨 · {addr}")),
        "connecting" => (Icon::Disconnected, "◌ 연결하는 중…".into()),
        "disconnected" => (Icon::Disconnected, "○ 끊김".into()),
        "needs_login" => (Icon::Warn, "▲ 다시 로그인해야 함".into()),
        "logged_out" => (Icon::Warn, "▲ 이 기기가 등록되지 않음".into()),
        _ => (Icon::Warn, "▲ 상태를 알 수 없음".into()),
    };
    let on = matches!(phase, "connected" | "connecting");
    // engine.egress.entries: 접두사 조각 단위. 규칙 ID로 묶어 센다(degraded = 장애로 넘김).
    let entries = v["engine"]["egress"]["entries"].as_array().cloned().unwrap_or_default();
    let ids = |pred: &dyn Fn(&serde_json::Value) -> bool| {
        entries.iter().filter(|e| pred(e)).filter_map(|e| e["rule_id"].as_str()).collect::<std::collections::BTreeSet<_>>().len()
    };
    let rules = ids(&|_| true);
    let failover = ids(&|e| e["degraded"].as_bool().unwrap_or(false));
    let egress = if rules == 0 {
        "출구: 규칙 없음".to_string()
    } else if failover > 0 {
        format!("출구: {rules}개 규칙 ({failover}개 넘김 중)")
    } else {
        format!("출구: {rules}개 규칙")
    };
    // 이 PC 화면에 누가 들어와 있으면 창을 닫아 두었어도 알 수 있게 아이콘 설명과 첫 줄에 보인다.
    let who: Vec<&str> = v["remote_sessions"].as_array().into_iter().flatten().filter_map(|s| s["name"].as_str()).collect();
    let status = if who.is_empty() { status } else { format!("{status} · 원격 접속 중: {}", who.join(", ")) };
    TrayState {
        icon,
        status,
        toggle: if on { "연결 끊기".into() } else { "연결".into() },
        toggle_enabled: matches!(phase, "connected" | "connecting" | "disconnected"),
        egress,
    }
}

pub fn install(app: &AppHandle) -> tauri::Result<()> {
    let status = MenuItem::with_id(app, "status", "Sumunjang", false, None::<&str>)?;
    let toggle = MenuItem::with_id(app, "toggle", "연결", false, None::<&str>)?;
    let egress = MenuItem::with_id(app, "egress", "출구: -", false, None::<&str>)?;
    let open = MenuItem::with_id(app, "open", "창 열기", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "종료", true, None::<&str>)?;
    let sep1 = PredefinedMenuItem::separator(app)?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let sep3 = PredefinedMenuItem::separator(app)?;
    let menu = Menu::with_items(app, &[&status, &sep1, &toggle, &sep2, &egress, &sep3, &open, &quit])?;

    let builder = TrayIconBuilder::with_id("main")
        .icon_templated(Image::from_bytes(ICON_WARN)?)
        .tooltip("Sumunjang")
        .menu(&menu)
        // macOS: 클릭하면 메뉴. Windows: 왼쪽 클릭은 창, 오른쪽 클릭은 메뉴(frontend-design.md 7장).
        .show_menu_on_left_click(cfg!(target_os = "macos"))
        .on_menu_event(|app, ev| match ev.id().as_ref() {
            "toggle" => {
                let app = app.clone();
                tauri::async_runtime::spawn(async move { crate::commands::toggle_connection(&app).await });
            }
            "open" => crate::show_main_window(app),
            "quit" => {
                let app2 = app.clone();
                tauri::async_runtime::spawn(async move {
                    let st = app2.state::<AppState>();
                    st.term.close_all().await;
                    app2.exit(0);
                });
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, ev| {
            if cfg!(windows) {
                if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = ev {
                    crate::show_main_window(tray.app_handle());
                }
            }
        });
    builder.build(app)?;
    app.manage(TrayHandles { status, toggle, egress, last: std::sync::Mutex::new(None) });
    Ok(())
}

/// 상태가 바뀌었을 때만 메뉴와 아이콘을 고친다.
pub fn update(app: &AppHandle, data: &Option<serde_json::Value>, error: Option<&str>) {
    let Some(h) = app.try_state::<TrayHandles>() else { return };
    let next = tray_state(data, error);
    let mut last = h.last.lock().unwrap();
    if last.as_ref() == Some(&next) {
        return;
    }
    let _ = h.status.set_text(&next.status);
    let _ = h.toggle.set_text(&next.toggle);
    let _ = h.toggle.set_enabled(next.toggle_enabled);
    let _ = h.egress.set_text(&next.egress);
    if let Some(tray) = app.tray_by_id("main") {
        let bytes = match next.icon {
            Icon::Connected => ICON_CONNECTED,
            Icon::Disconnected => ICON_DISCONNECTED,
            Icon::Warn => ICON_WARN,
        };
        if let Ok(img) = Image::from_bytes(bytes) {
            let _ = tray.set_icon_templated(Some(img));
        }
        let _ = tray.set_tooltip(Some(format!("Sumunjang — {}", next.status.trim_start_matches(['●', '○', '▲', '◌', ' ']))));
    }
    *last = Some(next);
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn states() {
        let s = tray_state(&None, Some("x"));
        assert_eq!((s.icon, s.toggle_enabled), (Icon::Warn, false));

        let s = tray_state(&Some(json!({"phase": "connected", "addresses": ["100.64.0.12/32"], "engine": {"egress": {"entries": [
            {"rule_id": "r1"}, {"rule_id": "r2", "degraded": true}, {"rule_id": "r2", "degraded": true}, {"rule_id": "r3"}]}}})), None);
        assert_eq!(s.icon, Icon::Connected);
        assert_eq!(s.status, "● 연결됨 · 100.64.0.12");
        assert_eq!(s.toggle, "연결 끊기");
        assert_eq!(s.egress, "출구: 3개 규칙 (1개 넘김 중)");

        let s = tray_state(&Some(json!({"phase": "disconnected", "addresses": []})), None);
        assert_eq!((s.icon, s.toggle.as_str(), s.toggle_enabled), (Icon::Disconnected, "연결", true));
        assert_eq!(s.egress, "출구: 규칙 없음");

        let s = tray_state(&Some(json!({"phase": "connected", "addresses": [], "remote_sessions": [{"name": "han-mac", "since": 1}]})), None);
        assert!(s.status.ends_with("원격 접속 중: han-mac"), "{}", s.status);

        let s = tray_state(&Some(json!({"phase": "logged_out"})), None);
        assert_eq!((s.icon, s.toggle_enabled), (Icon::Warn, false));
    }
}
