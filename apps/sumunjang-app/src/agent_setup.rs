//! 앱이 `mesh-agent` 서비스(특권 데몬)를 설치·시작한다. 관리자 승인은 OS 표준 창으로 받는다.
//!
//! - macOS: 앱 번들 `Contents/Resources/agent`에 agent 실행 파일, launchd 정의, 설치 스크립트가 들어 있다
//!   (`installer/macos/embed-agent.sh`). `osascript … with administrator privileges`로 시스템 비밀번호 창을 띄우고,
//!   승인되면 스크립트가 root로 `/Library/Sumunjang`에 복사해 launchd 데몬으로 올린다. 앱 자신은 계속 사용자 권한이다.
//! - Windows: 설치 프로그램이 서비스를 등록한다. 앱에서는 설치하지 않는다.
//!
//! 설치한 뒤에는 서비스 화면에서 시작·중지·재시작, 부팅 시 자동 시작, 제거를 한다([`control`]).
//! 모두 관리자 권한이 필요해 같은 방식으로 OS 승인 창을 띄운다(macOS: 번들의 `service.sh`, Windows: UAC로 `sc.exe`).
//! 비밀번호는 앱이 보지 않는다(OS 창이 받는다).

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[cfg(target_os = "macos")]
const LABEL: &str = "com.konnacoffe.sumunjang.agent";
#[cfg(target_os = "macos")]
const LOG_PATH: &str = "/Library/Logs/Sumunjang/mesh-agent.log";
/// Windows 서비스 이름(`mesh-agent`의 `service::SERVICE_NAME`과 같아야 한다).
#[cfg(windows)]
const WIN_SERVICE: &str = "Sumunjang";

/// 화면에 보일 서비스 설치 정보.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ServiceSetup {
    /// 이 앱이 서비스를 설치할 수 있는지(번들에 설치 파일이 있고 지원하는 OS).
    pub installable: bool,
    /// 서비스가 이 컴퓨터에 설치돼 있는지(실행 여부와 별개).
    pub installed: bool,
    /// 번들에 든 agent 판(앱 판과 같다).
    pub bundled_version: &'static str,
    /// 이 앱에서 서비스를 시작·중지·재시작할 수 있는지(설치돼 있고 제어 수단이 있다).
    pub controllable: bool,
    /// 부팅할 때 자동으로 시작하는지. 알 수 없으면 `None`.
    pub autostart: Option<bool>,
    /// 이 앱에서 서비스를 제거할 수 있는지(macOS만. Windows는 설치 프로그램으로 제거한다).
    pub removable: bool,
}

pub fn setup_info() -> ServiceSetup {
    let installed = installed();
    ServiceSetup {
        installable: bundled_agent_dir().is_some(),
        installed,
        bundled_version: env!("CARGO_PKG_VERSION"),
        controllable: installed && control_available(),
        autostart: if installed { autostart() } else { None },
        removable: installed && cfg!(target_os = "macos") && control_available(),
    }
}

/// 번들 안 설치 파일 폴더. 필요한 파일이 모두 있을 때만 돌려준다.
pub fn bundled_agent_dir() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        // <앱>.app/Contents/MacOS/<실행 파일> → <앱>.app/Contents/Resources/agent
        let exe = std::env::current_exe().ok()?;
        let dir = exe.parent()?.parent()?.join("Resources").join("agent");
        let complete = ["mesh-agent", "install.sh", "com.konnacoffe.sumunjang.agent.plist"].iter().all(|f| dir.join(f).is_file());
        complete.then_some(dir)
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

fn installed() -> bool {
    #[cfg(target_os = "macos")]
    {
        std::path::Path::new("/Library/LaunchDaemons/com.konnacoffe.sumunjang.agent.plist").is_file()
            && std::path::Path::new("/Library/Sumunjang/mesh-agent").is_file()
    }
    #[cfg(windows)]
    {
        quiet("sc.exe", &["query", WIN_SERVICE]).is_some_and(|o| o.status.success())
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        false
    }
}

/// 서비스 제어에 쓸 수단이 있는지(macOS: 번들의 service.sh, Windows: 늘 있다).
fn control_available() -> bool {
    #[cfg(target_os = "macos")]
    {
        bundled_agent_dir().is_some_and(|d| d.join("service.sh").is_file())
    }
    #[cfg(windows)]
    {
        true
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        false
    }
}

#[cfg(any(target_os = "macos", windows))]
fn quiet(cmd: &str, args: &[&str]) -> Option<std::process::Output> {
    let mut c = std::process::Command::new(cmd);
    c.args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    c.output().ok()
}

/// 부팅할 때 자동으로 시작하는지.
fn autostart() -> Option<bool> {
    #[cfg(target_os = "macos")]
    {
        // `launchctl print-disabled system`은 관리자 권한 없이 읽힌다. 항목이 없으면 plist(RunAtLoad)대로 켜진다.
        let out = quiet("/bin/launchctl", &["print-disabled", "system"])?;
        Some(parse_launchd_disabled(&String::from_utf8_lossy(&out.stdout), LABEL).map(|disabled| !disabled).unwrap_or(true))
    }
    #[cfg(windows)]
    {
        let out = quiet("sc.exe", &["qc", WIN_SERVICE])?;
        let text = String::from_utf8_lossy(&out.stdout);
        out.status.success().then(|| text.contains("AUTO_START"))
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        None
    }
}

/// `launchctl print-disabled` 출력에서 `"<label>" => disabled|enabled|true|false`를 찾는다. 사용 중지면 `Some(true)`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn parse_launchd_disabled(text: &str, label: &str) -> Option<bool> {
    let quoted = format!("\"{label}\"");
    text.lines().find_map(|l| {
        let (k, v) = l.trim().split_once("=>")?;
        (k.trim() == quoted).then(|| matches!(v.trim(), "disabled" | "true"))
    })
}

/// 서비스 화면의 동작. 고정된 값만 받아 스크립트·명령 인자로 넘긴다.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ServiceAction {
    Start,
    Stop,
    Restart,
    Enable,
    Disable,
    Uninstall,
}

impl ServiceAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
            Self::Enable => "enable",
            Self::Disable => "disable",
            Self::Uninstall => "uninstall",
        }
    }

    /// 끝난 뒤 서비스가 다시 응답할 때까지 기다려야 하는 동작인지.
    pub fn expects_running(self) -> bool {
        matches!(self, Self::Start | Self::Restart)
    }

    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    fn prompt(self) -> &'static str {
        match self {
            Self::Start => "Sumunjang 서비스(mesh-agent)를 시작합니다.",
            Self::Stop => "Sumunjang 서비스(mesh-agent)를 중지합니다.",
            Self::Restart => "Sumunjang 서비스(mesh-agent)를 다시 시작합니다.",
            Self::Enable => "Sumunjang 서비스가 부팅할 때 자동으로 시작하도록 합니다.",
            Self::Disable => "Sumunjang 서비스가 부팅할 때 시작하지 않도록 합니다.",
            Self::Uninstall => "Sumunjang 서비스(mesh-agent)를 이 컴퓨터에서 제거합니다.",
        }
    }
}

/// 관리자 승인 창을 띄우고 서비스를 제어한다. 끝날 때까지 막으므로 `spawn_blocking`에서 부른다.
pub fn control(action: ServiceAction) -> Result<(), SetupError> {
    #[cfg(target_os = "macos")]
    {
        let dir = bundled_agent_dir().ok_or(SetupError::Unsupported)?;
        let script = dir.join("service.sh");
        if !script.is_file() {
            return Err(SetupError::Unsupported);
        }
        let src = format!(
            r#"on run argv
do shell script "/bin/bash " & quoted form of (item 1 of argv) & " " & quoted form of (item 2 of argv) with prompt "{}" with administrator privileges
end run"#,
            action.prompt()
        );
        run_osascript(&src, &[script.as_os_str(), std::ffi::OsStr::new(action.as_str())])
    }
    #[cfg(windows)]
    {
        // 고정 문자열만 쓴다(사용자 입력이 명령에 들어가지 않는다).
        let inner = match action {
            ServiceAction::Start => format!("sc.exe start {WIN_SERVICE}; exit $LASTEXITCODE"),
            ServiceAction::Stop => format!("sc.exe stop {WIN_SERVICE}; exit $LASTEXITCODE"),
            ServiceAction::Restart => {
                format!("sc.exe stop {WIN_SERVICE} | Out-Null; Start-Sleep -Seconds 3; sc.exe start {WIN_SERVICE}; exit $LASTEXITCODE")
            }
            ServiceAction::Enable => format!("sc.exe config {WIN_SERVICE} start= auto; exit $LASTEXITCODE"),
            ServiceAction::Disable => format!("sc.exe config {WIN_SERVICE} start= demand; exit $LASTEXITCODE"),
            ServiceAction::Uninstall => return Err(SetupError::Unsupported),
        };
        let outer = format!(
            "$p = Start-Process -FilePath powershell.exe -Verb RunAs -Wait -PassThru -WindowStyle Hidden -ArgumentList '-NoProfile','-Command','{inner}'; exit $p.ExitCode"
        );
        let out = quiet("powershell.exe", &["-NoProfile", "-NonInteractive", "-Command", &outer])
            .ok_or_else(|| SetupError::Failed("powershell을 실행하지 못했습니다".into()))?;
        if out.status.success() {
            return Ok(());
        }
        let err = String::from_utf8_lossy(&out.stderr);
        if err.contains("canceled by the user") || err.contains("취소") {
            return Err(SetupError::Cancelled);
        }
        Err(SetupError::Failed(format!("sc.exe 종료 코드 {}", out.status.code().unwrap_or(-1))))
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = action;
        Err(SetupError::Unsupported)
    }
}

/// 관리자 승인을 받아 agent 설정 파일(`agent.json`)에 서버 주소·업데이트 채널을 쓰고 서비스를 다시 시작한다.
/// 빌드에 주소가 없는 배포판의 첫 실행 화면이 부른다. 끝날 때까지 막으므로 `spawn_blocking`에서 부른다.
/// 값은 여기서 검사·정규화한 뒤에만 명령에 넘긴다(따옴표·공백이 들어갈 수 없다).
pub fn configure(server_url: &str, channel: &str) -> Result<(), SetupError> {
    let url = mesh_agent::config::normalize_server_url(server_url).map_err(|e| SetupError::Invalid(e.to_string()))?;
    if !url.starts_with("https://") {
        return Err(SetupError::Invalid("https 주소만 쓸 수 있습니다".into()));
    }
    if !mesh_proto::update::is_channel_name(channel) {
        return Err(SetupError::Invalid("업데이트 채널 이름이 올바르지 않습니다".into()));
    }
    configure_os(&url, channel)
}

#[cfg(target_os = "macos")]
fn configure_os(url: &str, channel: &str) -> Result<(), SetupError> {
    let dir = bundled_agent_dir().ok_or(SetupError::Unsupported)?;
    let script = dir.join("service.sh");
    if !script.is_file() {
        return Err(SetupError::Unsupported);
    }
    let src = r#"on run argv
do shell script "/bin/bash " & quoted form of (item 1 of argv) & " configure " & quoted form of (item 2 of argv) & " " & quoted form of (item 3 of argv) with prompt "Sumunjang 서버 주소를 이 컴퓨터에 저장합니다." with administrator privileges
end run"#;
    run_osascript(src, &[script.as_os_str(), std::ffi::OsStr::new(url), std::ffi::OsStr::new(channel)])
}

#[cfg(windows)]
fn configure_os(url: &str, channel: &str) -> Result<(), SetupError> {
    // 관리자 권한으로 돌 명령. 값은 검사를 마친 것(작은따옴표가 없다)이라 작은따옴표로 감싸면 그대로 인자가 된다.
    // 바깥 명령에 다시 끼우지 않도록 -EncodedCommand(UTF-16LE base64)로 넘긴다.
    let inner = format!(
        "$exe = Join-Path $env:ProgramFiles 'Sumunjang\\mesh-agent.exe'; \
         & $exe configure --server-url '{url}' --update-channel '{channel}'; if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}; \
         sc.exe stop {WIN_SERVICE} | Out-Null; Start-Sleep -Seconds 3; sc.exe start {WIN_SERVICE} | Out-Null; exit 0"
    );
    let encoded = powershell_encode(&inner);
    let outer = format!(
        "$p = Start-Process -FilePath powershell.exe -Verb RunAs -Wait -PassThru -WindowStyle Hidden -ArgumentList '-NoProfile','-EncodedCommand','{encoded}'; exit $p.ExitCode"
    );
    let out = quiet("powershell.exe", &["-NoProfile", "-NonInteractive", "-Command", &outer])
        .ok_or_else(|| SetupError::Failed("powershell을 실행하지 못했습니다".into()))?;
    if out.status.success() {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&out.stderr);
    if err.contains("canceled by the user") || err.contains("취소") {
        return Err(SetupError::Cancelled);
    }
    Err(SetupError::Failed(format!("서버 주소를 저장하지 못했습니다(종료 코드 {})", out.status.code().unwrap_or(-1))))
}

#[cfg(not(any(target_os = "macos", windows)))]
fn configure_os(_url: &str, _channel: &str) -> Result<(), SetupError> {
    Err(SetupError::Unsupported)
}

/// PowerShell `-EncodedCommand` 값: UTF-16LE 바이트의 base64.
#[cfg_attr(not(windows), allow(dead_code))]
fn powershell_encode(cmd: &str) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes: Vec<u8> = cmd.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for c in bytes.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                out.push(T[(n >> (18 - 6 * i)) as usize & 63] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// 서비스 로그의 끝 `max_lines`줄(색 제어 문자는 지운다).
pub fn read_log(max_lines: usize) -> Result<String, String> {
    #[cfg(target_os = "macos")]
    {
        use std::io::{Read, Seek, SeekFrom};
        let mut f = std::fs::File::open(LOG_PATH).map_err(|e| format!("로그 파일을 열지 못했습니다({LOG_PATH}): {e}"))?;
        let len = f.metadata().map(|m| m.len()).unwrap_or(0);
        const MAX_BYTES: u64 = 512 * 1024;
        f.seek(SeekFrom::Start(len.saturating_sub(MAX_BYTES))).map_err(|e| e.to_string())?;
        let mut buf = Vec::new();
        f.read_to_end(&mut buf).map_err(|e| e.to_string())?;
        Ok(tail_lines(&strip_ansi(&String::from_utf8_lossy(&buf)), max_lines))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = max_lines;
        Err("이 OS에서는 아직 앱에서 서비스 로그를 볼 수 없습니다".into())
    }
}

/// ESC `[` … 문자로 된 색·서식 제어(SGR 등)를 지운다.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\u{1b}' && it.peek() == Some(&'[') {
            it.next();
            for d in it.by_ref() {
                if d.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn tail_lines(s: &str, n: usize) -> String {
    let lines: Vec<&str> = s.lines().collect();
    lines[lines.len().saturating_sub(n)..].join("\n")
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SetupError {
    #[error("이 앱에서는 서비스를 설치할 수 없습니다. 설치 프로그램으로 설치하세요")]
    Unsupported,
    #[error("관리자 승인을 취소했습니다")]
    Cancelled,
    #[error("서비스 설치에 실패했습니다: {0}")]
    Failed(String),
    #[error("{0}")]
    Invalid(String),
}

/// 관리자 승인 창을 띄우고 서비스를 설치·시작한다. 끝날 때까지 막으므로 `spawn_blocking`에서 부른다.
/// `server_url`은 https일 때만 넘긴다(agent 설정 파일이 없을 때만 쓰인다).
pub fn install(server_url: &str) -> Result<(), SetupError> {
    let dir = bundled_agent_dir().ok_or(SetupError::Unsupported)?;
    let url = if server_url.starts_with("https://") { server_url } else { "" };
    install_from(&dir, url)
}

#[cfg(target_os = "macos")]
fn install_from(dir: &std::path::Path, url: &str) -> Result<(), SetupError> {
    // 경로와 주소는 AppleScript 소스에 끼우지 않고 argv로 넘겨 `quoted form of`로 감싼다.
    let script = r#"on run argv
do shell script "/bin/bash " & quoted form of (item 1 of argv) & " " & quoted form of (item 2 of argv) & " " & quoted form of (item 3 of argv) with prompt "Sumunjang 서비스(mesh-agent)를 설치하고 시작합니다." with administrator privileges
end run"#;
    let install = dir.join("install.sh");
    run_osascript(script, &[install.as_os_str(), dir.as_os_str(), std::ffi::OsStr::new(url)])
}

/// AppleScript를 돌린다. 경로·값은 소스에 끼우지 않고 argv로 넘긴다.
#[cfg(target_os = "macos")]
fn run_osascript(src: &str, args: &[&std::ffi::OsStr]) -> Result<(), SetupError> {
    let out = std::process::Command::new("/usr/bin/osascript")
        .arg("-e")
        .arg(src)
        .args(args)
        .output()
        .map_err(|e| SetupError::Failed(e.to_string()))?;
    if out.status.success() {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
    Err(classify_osascript_error(&err))
}

#[cfg(not(target_os = "macos"))]
fn install_from(_dir: &std::path::Path, _url: &str) -> Result<(), SetupError> {
    Err(SetupError::Unsupported)
}

/// osascript 오류 문구를 나눈다. 사용자가 창을 닫으면 -128(User canceled)이다.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn classify_osascript_error(stderr: &str) -> SetupError {
    if stderr.contains("(-128)") || stderr.contains("User canceled") {
        SetupError::Cancelled
    } else {
        // "execution error: mesh-agent 설치 실패: … (1)" 형태에서 앞뒤 군더더기를 덜어 낸다.
        let msg = stderr.split("execution error: ").nth(1).unwrap_or(stderr);
        let msg = msg.trim_end().trim_end_matches(|c: char| c == ')' || c.is_ascii_digit() || c == '-').trim_end_matches('(').trim();
        SetupError::Failed(if msg.is_empty() { "알 수 없는 오류".into() } else { msg.to_string() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn osascript_errors() {
        assert_eq!(classify_osascript_error("0:123: execution error: User canceled. (-128)"), SetupError::Cancelled);
        assert_eq!(
            classify_osascript_error("0:180: execution error: mesh-agent 설치 실패: 데몬을 시작하지 못했습니다 (1)"),
            SetupError::Failed("mesh-agent 설치 실패: 데몬을 시작하지 못했습니다".into())
        );
        assert_eq!(classify_osascript_error(""), SetupError::Failed("알 수 없는 오류".into()));
    }

    #[test]
    fn launchd_disabled_list() {
        let text = "disabled services = {\n\t\"com.apple.ftpd\" => disabled\n\t\"com.konnacoffe.sumunjang.agent\" => enabled\n}\n";
        assert_eq!(parse_launchd_disabled(text, "com.konnacoffe.sumunjang.agent"), Some(false));
        assert_eq!(parse_launchd_disabled(text, "com.apple.ftpd"), Some(true));
        assert_eq!(parse_launchd_disabled(text, "com.konnacoffe.sumunjang.mesh"), None, "이름 전체가 같아야 한다");
    }

    #[test]
    fn log_cleanup() {
        assert_eq!(strip_ansi("\u{1b}[2m2026\u{1b}[0m \u{1b}[32m INFO\u{1b}[0m 시작"), "2026  INFO 시작");
        assert_eq!(tail_lines("a\nb\nc", 2), "b\nc");
        assert_eq!(tail_lines("a", 5), "a");
    }

    #[test]
    fn actions_are_fixed_words() {
        let a: ServiceAction = serde_json::from_str("\"restart\"").unwrap();
        assert_eq!(a.as_str(), "restart");
        assert!(serde_json::from_str::<ServiceAction>("\"rm -rf\"").is_err());
    }

    #[test]
    fn powershell_encoded_command_is_utf16le_base64() {
        // [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('dir'))
        assert_eq!(powershell_encode("dir"), "ZABpAHIA");
        assert_eq!(powershell_encode("ab"), "YQBiAA==");
    }

    #[test]
    fn configure_checks_values_before_asking() {
        assert!(matches!(configure("http://mesh.example.com", "stable"), Err(SetupError::Invalid(_))));
        assert!(matches!(configure("http://localhost:8080", "stable"), Err(SetupError::Invalid(_))), "앱에서는 https만");
        assert!(matches!(configure("https://mesh.example.com", "../x"), Err(SetupError::Invalid(_))));
        assert!(matches!(configure("https://a'b.example", "stable"), Err(SetupError::Invalid(_))));
    }

    #[test]
    fn dev_build_has_no_bundled_agent() {
        // cargo test는 앱 번들 밖에서 돈다.
        assert!(bundled_agent_dir().is_none());
        assert!(!setup_info().installable);
    }
}
