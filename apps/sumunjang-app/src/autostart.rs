//! 로그인할 때 앱 실행. 설정은 OS에만 둔다(앱 설정 파일에 따로 두지 않는다).
//!
//! - Windows: `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`의 `Sumunjang` 값. 예전 설치 파일이 만든
//!   시작프로그램 바로가기(`Startup\Sumunjang.lnk`)도 켜짐으로 보고, 바꿀 때 지운다.
//! - macOS: 사용자 LaunchAgent(`~/Library/LaunchAgents/com.konnacoffe.sumunjang.plist`, `RunAtLoad`).
//!
//! 어느 쪽이든 [`ARG`]를 붙여 띄운다. 앱은 이 인자로 시작하면 창 없이 트레이로 올라온다.
//! 관리자 권한은 쓰지 않는다(이 사용자에게만 적용).

/// 로그인 때 띄웠다는 표시.
pub const ARG: &str = "--autostart";

#[cfg(any(target_os = "macos", test))]
const LABEL: &str = "com.konnacoffe.sumunjang";

/// 지금 켜져 있는가.
pub fn is_enabled() -> Result<bool, String> {
    imp::is_enabled()
}

/// 켜거나 끈다.
pub fn set(enabled: bool) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("실행 파일 위치를 알 수 없습니다: {e}"))?;
    imp::set(enabled, &exe)
}

/// 켜져 있으면 지금 실행 파일 위치로 다시 쓴다(앱을 옮기거나 새로 설치한 뒤).
pub fn refresh() {
    if matches!(is_enabled(), Ok(true)) {
        if let Err(e) = set(true) {
            tracing::warn!(error = %e, "로그인 때 실행 설정을 고치지 못했습니다");
        }
    }
}

/// macOS LaunchAgent 내용.
#[cfg(any(target_os = "macos", test))]
fn launch_agent_plist(exe: &std::path::Path) -> String {
    let esc = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;");
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{}</string>
    <string>{ARG}</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>ProcessType</key><string>Interactive</string>
</dict>
</plist>
"#,
        esc(&exe.to_string_lossy())
    )
}

/// Windows Run 값: 경로를 따옴표로 감싼다(공백이 있는 경로).
#[cfg(any(windows, test))]
fn run_value(exe: &std::path::Path) -> String {
    format!("\"{}\" {ARG}", exe.display())
}

#[cfg(target_os = "macos")]
mod imp {
    use std::path::{Path, PathBuf};

    /// 0.1.0 이전 식별자(`dev.sumunjang.app`)로 만든 LaunchAgent. 켜짐으로 보고, 바꿀 때 지운다.
    const LEGACY_LABEL: &str = "dev.sumunjang.app";

    fn agent_path(label: &str) -> Result<PathBuf, String> {
        let home = std::env::var_os("HOME").ok_or("HOME을 알 수 없습니다")?;
        Ok(PathBuf::from(home).join("Library/LaunchAgents").join(format!("{label}.plist")))
    }

    fn plist_path() -> Result<PathBuf, String> {
        agent_path(super::LABEL)
    }

    pub fn is_enabled() -> Result<bool, String> {
        Ok(plist_path()?.is_file() || agent_path(LEGACY_LABEL)?.is_file())
    }

    pub fn set(enabled: bool, exe: &Path) -> Result<(), String> {
        let path = plist_path()?;
        // 예전 식별자의 LaunchAgent가 남아 있으면 앱이 두 번 뜨므로 먼저 지운다.
        if let Err(e) = std::fs::remove_file(agent_path(LEGACY_LABEL)?) {
            if e.kind() != std::io::ErrorKind::NotFound {
                return Err(format!("예전 로그인 때 실행 설정을 지우지 못했습니다: {e}"));
            }
        }
        if !enabled {
            return match std::fs::remove_file(&path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(format!("로그인 때 실행 설정을 지우지 못했습니다: {e}")),
            };
        }
        let body = super::launch_agent_plist(exe);
        if std::fs::read_to_string(&path).is_ok_and(|old| old == body) {
            return Ok(());
        }
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        // 다음 로그인부터 launchd가 읽는다. 지금 불러오면 앱이 하나 더 뜨므로 launchctl은 부르지 않는다.
        std::fs::write(&path, body).map_err(|e| format!("로그인 때 실행 설정을 쓰지 못했습니다: {e}"))
    }
}

#[cfg(windows)]
mod imp {
    use std::path::{Path, PathBuf};
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE};
    use winreg::RegKey;

    const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const VALUE: &str = "Sumunjang";

    /// 예전 설치 파일이 만든 시작프로그램 바로가기.
    fn legacy_shortcut() -> Option<PathBuf> {
        let appdata = std::env::var_os("APPDATA")?;
        Some(PathBuf::from(appdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup\Sumunjang.lnk"))
    }

    fn run_value_now() -> Option<String> {
        let key = RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(RUN, KEY_READ).ok()?;
        key.get_value::<String, _>(VALUE).ok()
    }

    pub fn is_enabled() -> Result<bool, String> {
        Ok(run_value_now().is_some() || legacy_shortcut().is_some_and(|p| p.is_file()))
    }

    pub fn set(enabled: bool, exe: &Path) -> Result<(), String> {
        if let Some(p) = legacy_shortcut().filter(|p| p.is_file()) {
            if let Err(e) = std::fs::remove_file(&p) {
                tracing::warn!(error = %e, "예전 시작프로그램 바로가기를 지우지 못했습니다");
            }
        }
        let (key, _) = RegKey::predef(HKEY_CURRENT_USER)
            .create_subkey_with_flags(RUN, KEY_SET_VALUE | KEY_READ)
            .map_err(|e| format!("시작 프로그램 설정을 열지 못했습니다: {e}"))?;
        if enabled {
            let v = super::run_value(exe);
            if run_value_now().as_deref() == Some(v.as_str()) {
                return Ok(());
            }
            key.set_value(VALUE, &v).map_err(|e| format!("시작 프로그램에 넣지 못했습니다: {e}"))
        } else {
            match key.delete_value(VALUE) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(format!("시작 프로그램에서 빼지 못했습니다: {e}")),
            }
        }
    }
}

#[cfg(not(any(target_os = "macos", windows)))]
mod imp {
    pub fn is_enabled() -> Result<bool, String> {
        Ok(false)
    }

    pub fn set(_enabled: bool, _exe: &std::path::Path) -> Result<(), String> {
        Err("이 OS에서는 로그인 때 실행을 지원하지 않습니다".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn plist_and_run_value() {
        let p = launch_agent_plist(Path::new("/Applications/Sumunjang & Co.app/Contents/MacOS/sumunjang-app"));
        assert!(p.contains("<string>/Applications/Sumunjang &amp; Co.app/Contents/MacOS/sumunjang-app</string>"));
        assert!(p.contains("<string>--autostart</string>") && p.contains("<key>RunAtLoad</key><true/>"));
        assert!(p.contains("<string>com.konnacoffe.sumunjang</string>"));
        assert_eq!(run_value(Path::new(r"C:\Users\a b\Sumunjang.exe")), r#""C:\Users\a b\Sumunjang.exe" --autostart"#);
    }
}
