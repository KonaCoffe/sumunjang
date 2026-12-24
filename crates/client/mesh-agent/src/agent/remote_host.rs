//! 이 PC를 Sumunjang Remote로 원격 접속할 수 있게 하기(`{"cmd":"remote_host","op":"status|enable|disable"}`).
//!
//! 실제 일은 agent 옆의 `term-cli.exe service ...`가 한다(설치 프로그램의 `remotehost` 작업과 같은 명령).
//! 켜면 SCM 서비스 `SumunjangTermSshd`(LocalSystem, 자동 시작)를 등록하고 방화벽에 고른 포트를 연다.
//! 켜져 있을 때 다시 켜면 포트·계정·비밀번호를 바꾼다.
//! 로그인하는 계정은 이 PC의 Windows 계정 하나다(셸·파일이 그 계정으로 돈다). 비밀번호는 그 계정의 Windows 비밀번호거나
//! 원격 접속에만 쓰는 전용 비밀번호다. 전용 비밀번호는 term-cli의 표준 입력으로만 넘기고, term-cli이 해시만 저장한다.
//! 비밀번호 없는 접속(`set_sso`·`forget`)과 term-cli 서비스가 묻는 `sso_*`의 판정은 [`super::sso`]에 있다.
//! 끄면 서비스와 방화벽 규칙을 지운다. 자동 시작 서비스라 멈추기만 하면 재부팅 뒤 다시 살아난다.
//! macOS용 Sumunjang Remote 호스트는 없다(설계 4.8).

use super::Agent;
use crate::fortinet::Secret;
use crate::ipc::Role;
use mesh_proto::remote::RemoteHostReport;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

/// 포트를 정하지 않았을 때의 포트(설치 프로그램과 같다).
pub const DEFAULT_PORT: u16 = 22;
/// 아직 켜지 않았을 때 권할 포트. 앞에서부터 비어 있는 것을 고른다(Windows OpenSSH 서버가 22를 쓰는 PC가 있다).
const CANDIDATE_PORTS: [u16; 4] = [DEFAULT_PORT, 2222, 2223, 2224];
/// 전용 비밀번호의 가장 짧은 길이(term-sshd와 같다).
pub const MIN_PASSWORD: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum RhOp {
    Status,
    /// 켜거나, 켜져 있으면 설정을 바꾼다.
    Enable {
        /// 로그인할 수 있는 Windows 계정 하나(`name` 또는 `DOMAIN\name`).
        owner: String,
        /// 없으면 앞서 정한 포트, 처음이면 22.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        port: Option<u16>,
        /// 원격 접속 전용 비밀번호. 없으면 앞서 정한 것을 그대로 둔다.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<Secret>,
        /// 전용 비밀번호를 지우고 Windows 비밀번호로 로그인한다.
        #[serde(default)]
        windows_password: bool,
    },
    Disable,
    /// 같은 SSO 사용자의 장비가 비밀번호 없이 화면에 접속하는 것을 허용하거나 막는다.
    SetSso { enabled: bool },
    /// 비밀번호 없이 들어오던 장비를 뺀다. 다음에는 비밀번호를 다시 묻는다.
    Forget { node_key: String },
    /// 원격 호스트가 묻는다: 이 키로 온 연결을 받아도 되나. 서버의 허가를 써 버린다.
    SsoCheck { public_key: String, from: IpAddr, to: IpAddr },
    /// 원격 호스트가 비밀번호를 확인했다.
    SsoTrust { ticket: String },
    /// 원격 호스트가 접속 중인 세션을 계속 두어도 되는지 묻는다.
    SsoAlive { from: IpAddr, device: String },
}

impl RhOp {
    pub fn required_role(&self) -> Role {
        match self {
            RhOp::Status => Role::Viewer,
            // LocalSystem 서비스를 등록하고 방화벽을 연다. 설치 프로그램처럼 관리자만.
            RhOp::Enable { .. } | RhOp::Disable | RhOp::SetSso { .. } | RhOp::Forget { .. } => Role::Admin,
            // term-cli 서비스(SYSTEM)가 부른다.
            RhOp::SsoCheck { .. } | RhOp::SsoTrust { .. } | RhOp::SsoAlive { .. } => Role::Admin,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            RhOp::Status => "remote_host_status",
            RhOp::Enable { .. } => "remote_host_enable",
            RhOp::Disable => "remote_host_disable",
            RhOp::SetSso { .. } => "remote_host_set_sso",
            RhOp::Forget { .. } => "remote_host_forget",
            RhOp::SsoCheck { .. } => "remote_host_sso_check",
            RhOp::SsoTrust { .. } => "remote_host_sso_trust",
            RhOp::SsoAlive { .. } => "remote_host_sso_alive",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HostState {
    /// 이 OS에는 원격 호스트가 없다.
    Unsupported,
    NotInstalled,
    Stopped,
    Running,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostStatus {
    pub state: HostState,
    /// 켜져 있으면 쓰는 포트, 꺼져 있으면 권하는 빈 포트.
    pub port: u16,
    /// 로그인할 수 있는 계정(켜져 있을 때).
    pub owner: Option<String>,
    /// 전용 비밀번호를 정해 두었다.
    pub has_password: bool,
    /// 비밀번호 없는 접속(켜져 있을 때만).
    pub sso: Option<super::sso::SsoStatus>,
}

/// `term-cli service config`가 주는 등록된 설정.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct HostConfig {
    pub owner: String,
    pub port: u16,
    pub has_password: bool,
    /// SSH 공개 호스트 키. 서비스가 처음 뜨기 전이거나 예전 term-cli이면 비어 있다.
    #[serde(default)]
    pub host_key: String,
}

/// `term-cli service status`의 종료 코드: running 0, not-installed 1, stopped 2.
pub fn state_from_exit(code: Option<i32>) -> Option<HostState> {
    match code {
        Some(0) => Some(HostState::Running),
        Some(1) => Some(HostState::NotInstalled),
        Some(2) => Some(HostState::Stopped),
        _ => None,
    }
}

/// term-cli과 같은 규칙: 비어 있지 않고 256자 이하, 제어 문자 없음.
pub fn check_owner(owner: &str) -> anyhow::Result<&str> {
    let o = owner.trim();
    if o.is_empty() || o.len() > 256 || o.chars().any(char::is_control) {
        anyhow::bail!("Windows 계정 이름이 올바르지 않습니다");
    }
    Ok(o)
}

pub fn check_password(p: &str) -> anyhow::Result<()> {
    if p.chars().count() < MIN_PASSWORD || p.len() > 1024 {
        anyhow::bail!("전용 비밀번호는 {MIN_PASSWORD}자 이상이어야 합니다");
    }
    if p.chars().any(char::is_control) {
        anyhow::bail!("전용 비밀번호에 쓸 수 없는 글자가 있습니다");
    }
    Ok(())
}

/// 같은 Windows 계정인가(대소문자를 가리지 않는다. `.\\name`은 `name`과 같다).
pub fn same_owner(a: &str, b: &str) -> bool {
    let bare = |s: &str| s.trim().trim_start_matches(".\\").to_lowercase();
    bare(a) == bare(b)
}

/// `password`는 표준 입력으로 따로 넘긴다. 명령줄에는 값이 없다.
pub fn install_args(owner: &str, port: u16, password: bool, windows_password: bool) -> Vec<String> {
    let mut v = ["service", "install", "--owner", owner, "--port", &port.to_string()].map(String::from).to_vec();
    if password {
        v.push("--password-stdin".into());
    } else if windows_password {
        v.push("--windows-password".into());
    }
    v
}

fn port_free(port: u16) -> bool {
    std::net::TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, port)).is_ok()
}

impl Agent {
    pub async fn remote_host(&self, op: RhOp) -> anyhow::Result<serde_json::Value> {
        match op {
            RhOp::Status => {}
            RhOp::Enable { owner, port, password, windows_password } => {
                let owner = check_owner(&owner)?;
                let password = password.map(|p| p.0).filter(|p| !p.is_empty());
                if let Some(p) = &password {
                    anyhow::ensure!(!windows_password, "전용 비밀번호와 Windows 비밀번호 가운데 하나만 고르세요");
                    check_password(p)?;
                }
                imp::check_account(owner)?;
                let old = match imp::state().await? {
                    HostState::Running | HostState::Stopped => imp::config().await.ok(),
                    _ => None,
                };
                let port = port.or(old.as_ref().map(|c| c.port)).unwrap_or(DEFAULT_PORT);
                anyhow::ensure!(port != 0, "포트는 1~65535 사이여야 합니다");
                if old.as_ref().is_none_or(|c| c.port != port) && !port_free(port) {
                    anyhow::bail!("포트 {port}은(는) 다른 프로그램이 쓰고 있습니다. 다른 포트를 고르세요(예: 2222)");
                }
                // 앞 계정에 알려 준 전용 비밀번호로 새 계정에 들어올 수 있으면 안 된다.
                if password.is_none() && !windows_password && old.as_ref().is_some_and(|c| c.has_password && !same_owner(&c.owner, owner)) {
                    anyhow::bail!("접속 계정을 바꾸면 전용 비밀번호도 새로 정해야 합니다");
                }
                imp::run(&install_args(owner, port, password.is_some(), windows_password), password.as_deref()).await?;
                tracing::info!(owner, port, "원격 호스트를 켰습니다");
                self.sso.changed.notify_one();
            }
            RhOp::Disable => {
                imp::run(&["service".into(), "uninstall".into()], None).await?;
                self.sso.set(false)?;
                tracing::info!("원격 호스트를 껐습니다");
            }
            RhOp::SetSso { enabled } => {
                if enabled {
                    let on = matches!(imp::state().await?, HostState::Running | HostState::Stopped);
                    anyhow::ensure!(on, "먼저 이 PC의 원격 접속을 켜세요");
                }
                self.sso.set(enabled)?;
                tracing::info!(enabled, "비밀번호 없는 원격 접속 설정");
            }
            RhOp::Forget { node_key } => self.sso.forget(&node_key)?,
            RhOp::SsoCheck { public_key, from, to } => {
                let token = self.secret_string(crate::secrets::DEVICE_TOKEN)?.ok_or_else(|| anyhow::anyhow!("등록되지 않았습니다"))?;
                let r = self.sso.check(self.control.as_ref(), &token, &public_key, from, to).await;
                match &r {
                    Ok(v) => tracing::info!(%from, verdict = ?std::mem::discriminant(v), "원격 로그인 확인"),
                    Err(e) => tracing::warn!(%from, error = %e, "원격 로그인을 거절했습니다"),
                }
                return Ok(serde_json::to_value(r?)?);
            }
            RhOp::SsoTrust { ticket } => {
                self.sso.trust(&ticket)?;
                return Ok(json!({}));
            }
            RhOp::SsoAlive { from, device } => return Ok(json!({ "alive": self.sso.alive(from, &device)? })),
        }
        let state = imp::state().await?;
        let st = match state {
            HostState::Running | HostState::Stopped => {
                let c = imp::config().await?;
                HostStatus { state, port: c.port, owner: Some(c.owner), has_password: c.has_password, sso: Some(self.sso.status()) }
            }
            HostState::NotInstalled => {
                let port = CANDIDATE_PORTS.into_iter().find(|p| port_free(*p)).unwrap_or(DEFAULT_PORT);
                HostStatus { state, port, owner: None, has_password: false, sso: None }
            }
            HostState::Unsupported => HostStatus { state, port: DEFAULT_PORT, owner: None, has_password: false, sso: None },
        };
        Ok(serde_json::to_value(st)?)
    }
}

/// 원격 호스트 상태를 서버에 다시 알리는 간격.
const REPORT_EVERY: Duration = Duration::from_secs(30 * 60);
/// 실패했을 때, 또는 서비스가 아직 호스트 키를 만들지 않았을 때.
const RETRY_EVERY: Duration = Duration::from_secs(30);

/// 원격 호스트 상태를 서버에 보고한다: 메시에 이어졌을 때, 설정이 바뀌었을 때, 그리고 30분마다.
pub async fn report_loop(agent: Arc<Agent>) {
    let mut last: Option<(RemoteHostReport, tokio::time::Instant)> = None;
    loop {
        let wait = if agent.sso.has_map() {
            match agent.report_remote_host(&mut last).await {
                Ok(done) => if done { REPORT_EVERY } else { RETRY_EVERY },
                Err(e) => {
                    tracing::debug!(error = %e, "원격 호스트 보고 실패");
                    RETRY_EVERY
                }
            }
        } else {
            // 맵이 오면 깨어난다. 다음 연결은 다른 등록일 수 있으니 그때 다시 보고한다.
            last = None;
            REPORT_EVERY
        };
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = agent.sso.changed.notified() => {}
        }
    }
}

impl Agent {
    /// 보고할 것이 더 없으면 true, 호스트 키를 기다려야 하면 false.
    async fn report_remote_host(&self, last: &mut Option<(RemoteHostReport, tokio::time::Instant)>) -> anyhow::Result<bool> {
        let report = match imp::state().await? {
            HostState::Unsupported => return Ok(true),
            HostState::NotInstalled => RemoteHostReport::default(),
            // 부팅 중에는 서비스가 agent보다 늦게 뜬다. 등록되어 있으면 켜진 것으로 본다.
            HostState::Running | HostState::Stopped => {
                let c = imp::config().await?;
                RemoteHostReport { enabled: true, port: c.port, sso: self.sso.enabled() && !c.host_key.is_empty(), host_key: c.host_key }
            }
        };
        let done = !report.enabled || !report.host_key.is_empty();
        if last.as_ref().is_some_and(|(r, at)| *r == report && at.elapsed() < REPORT_EVERY) {
            return Ok(done);
        }
        let token = self.secret_string(crate::secrets::DEVICE_TOKEN)?.ok_or_else(|| anyhow::anyhow!("등록되지 않았습니다"))?;
        self.control.report_remote_host(&token, &report).await?;
        *last = Some((report, tokio::time::Instant::now()));
        Ok(done)
    }
}

#[cfg(windows)]
mod imp {
    use super::{state_from_exit, HostConfig, HostState};
    use std::path::PathBuf;
    use std::process::{Output, Stdio};
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    fn exe() -> anyhow::Result<PathBuf> {
        let path = std::env::current_exe()?.with_file_name("term-cli.exe");
        if !path.is_file() {
            anyhow::bail!("원격 호스트 프로그램이 없습니다: {}", path.display());
        }
        Ok(path)
    }

    /// `line`이 있으면 표준 입력으로 한 줄 넘긴다.
    async fn output(args: &[String], line: Option<&str>) -> anyhow::Result<Output> {
        let mut cmd = tokio::process::Command::new(exe()?);
        cmd.args(args).creation_flags(CREATE_NO_WINDOW).kill_on_drop(true);
        cmd.stdin(if line.is_some() { Stdio::piped() } else { Stdio::null() }).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = cmd.spawn()?;
        if let (Some(mut w), Some(l)) = (child.stdin.take(), line) {
            w.write_all(format!("{l}\n").as_bytes()).await?;
        }
        match tokio::time::timeout(Duration::from_secs(60), child.wait_with_output()).await {
            Ok(r) => Ok(r?),
            Err(_) => anyhow::bail!("원격 호스트 명령이 응답하지 않습니다"),
        }
    }

    pub async fn config() -> anyhow::Result<HostConfig> {
        let out = output(&["service".into(), "config".into()], None).await?;
        if !out.status.success() {
            anyhow::bail!("원격 호스트 설정을 읽지 못했습니다: {}", String::from_utf8_lossy(&out.stderr).trim());
        }
        Ok(serde_json::from_slice(&out.stdout)?)
    }

    /// 이 PC에서 알 수 없는 계정이면 막는다. 도메인 컨트롤러에 닿지 않는 등 확인할 수 없을 때는 넘어간다.
    pub fn check_account(owner: &str) -> anyhow::Result<()> {
        use windows_sys::Win32::Foundation::{GetLastError, ERROR_INSUFFICIENT_BUFFER, ERROR_NONE_MAPPED};
        use windows_sys::Win32::Security::{LookupAccountNameW, SidTypeUser};
        let name: Vec<u16> = owner.trim_start_matches(".\\").encode_utf16().chain([0]).collect();
        let (mut sid, mut sid_len) = ([0u8; 128], 128u32);
        let (mut domain, mut domain_len) = ([0u16; 512], 512u32);
        let mut kind = 0;
        // SAFETY: 이름은 NUL로 끝나고, 버퍼 길이는 실제 크기와 같다.
        let ok = unsafe { LookupAccountNameW(std::ptr::null(), name.as_ptr(), sid.as_mut_ptr().cast(), &mut sid_len, domain.as_mut_ptr(), &mut domain_len, &mut kind) } != 0;
        if ok {
            anyhow::ensure!(kind == SidTypeUser, "Windows 사용자 계정이 아닙니다: {owner}");
            return Ok(());
        }
        // SAFETY: 바로 앞 호출의 오류 번호를 읽는다.
        match unsafe { GetLastError() } {
            ERROR_NONE_MAPPED => anyhow::bail!("이 PC에 없는 Windows 계정입니다: {owner}"),
            ERROR_INSUFFICIENT_BUFFER => Ok(()),
            e => {
                tracing::warn!(owner, code = e, "Windows 계정을 확인하지 못했습니다");
                Ok(())
            }
        }
    }

    pub async fn run(args: &[String], line: Option<&str>) -> anyhow::Result<()> {
        let out = output(args, line).await?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            anyhow::bail!("원격 호스트 설정에 실패했습니다: {}", err.trim());
        }
        Ok(())
    }

    pub async fn state() -> anyhow::Result<HostState> {
        let out = output(&["service".into(), "status".into()], None).await?;
        state_from_exit(out.status.code()).ok_or_else(|| {
            anyhow::anyhow!("원격 호스트 상태를 읽지 못했습니다: {}", String::from_utf8_lossy(&out.stderr).trim())
        })
    }
}

#[cfg(not(windows))]
mod imp {
    use super::{HostConfig, HostState};

    pub async fn config() -> anyhow::Result<HostConfig> {
        anyhow::bail!("이 OS에는 원격 호스트가 없습니다")
    }

    pub fn check_account(_: &str) -> anyhow::Result<()> {
        Ok(())
    }

    pub async fn run(_: &[String], _: Option<&str>) -> anyhow::Result<()> {
        anyhow::bail!("이 OS에서는 원격 호스트를 켤 수 없습니다(Windows만)")
    }

    pub async fn state() -> anyhow::Result<HostState> {
        Ok(HostState::Unsupported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_exit_codes() {
        assert_eq!(state_from_exit(Some(0)), Some(HostState::Running));
        assert_eq!(state_from_exit(Some(1)), Some(HostState::NotInstalled));
        assert_eq!(state_from_exit(Some(2)), Some(HostState::Stopped));
        assert_eq!(state_from_exit(Some(3)), None);
        assert_eq!(state_from_exit(None), None);
    }

    #[test]
    fn owner_is_checked() {
        assert_eq!(check_owner("  PC\\me ").unwrap(), "PC\\me");
        assert!(check_owner(" ").is_err());
        assert!(check_owner("me\n--port").is_err());
        assert!(check_owner(&"a".repeat(257)).is_err());
        assert!(same_owner("PC\\Me", "pc\\me") && same_owner(".\\me", "me") && !same_owner("CORP\\me", "me"));
    }

    #[test]
    fn install_arguments_never_hold_the_password() {
        assert_eq!(install_args("me", 22, false, false), ["service", "install", "--owner", "me", "--port", "22"]);
        assert_eq!(install_args("me", 2222, true, false).last().unwrap(), "--password-stdin");
        assert_eq!(install_args("me", 2222, false, true).last().unwrap(), "--windows-password");
        assert!(check_password("1234567").is_err() && check_password("12345678").is_ok());
        assert!(check_password("12345678\nx").is_err());
    }

    #[test]
    fn enable_request_shape() {
        // 예전 앱이 보내는 모양도 받는다.
        let old: RhOp = serde_json::from_value(serde_json::json!({"op": "enable", "owner": "me"})).unwrap();
        assert_eq!(old, RhOp::Enable { owner: "me".into(), port: None, password: None, windows_password: false });
        let new: RhOp = serde_json::from_value(serde_json::json!({"op": "enable", "owner": "me", "port": 2222, "password": "s3cret-pw"})).unwrap();
        assert!(!format!("{new:?}").contains("s3cret-pw"), "Debug에 비밀번호가 없다");
        assert_eq!(new.required_role(), Role::Admin);
    }

    #[test]
    fn a_taken_port_is_seen() {
        let l = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let port = l.local_addr().unwrap().port();
        assert!(!port_free(port));
        drop(l);
        assert!(port_free(port));
    }

    #[cfg(windows)]
    #[test]
    fn unknown_accounts_are_refused() {
        assert!(imp::check_account("sumunjang-no-such-user-1").is_err());
        assert!(imp::check_account("Administrators").is_err(), "그룹은 계정이 아니다");
        assert!(imp::check_account(&std::env::var("USERNAME").unwrap()).is_ok());
    }
}
