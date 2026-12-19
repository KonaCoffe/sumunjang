//! 이 PC를 Sumunjang Remote로 원격 접속할 수 있게 하기(`{"cmd":"remote_host","op":"status|enable|disable"}`).
//!
//! 실제 일은 agent 옆의 `term-cli.exe service ...`가 한다(설치 프로그램의 `remotehost` 작업과 같은 명령).
//! 켜면 SCM 서비스 `SumunjangTermSshd`(LocalSystem, 자동 시작)를 등록하고 방화벽에 TCP 22를 연다.
//! 끄면 서비스와 방화벽 규칙을 지운다. 자동 시작 서비스라 멈추기만 하면 재부팅 뒤 다시 살아난다.
//! macOS용 Sumunjang Remote 호스트는 없다(설계 4.8).

use super::Agent;
use crate::ipc::Role;
use serde::{Deserialize, Serialize};

/// 원격 호스트가 받는 포트(설치 프로그램과 같다).
pub const PORT: u16 = 22;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum RhOp {
    Status,
    /// `owner`: 로그인할 수 있는 Windows 계정 하나(`name` 또는 `DOMAIN\name`).
    Enable { owner: String },
    Disable,
}

impl RhOp {
    pub fn required_role(&self) -> Role {
        match self {
            RhOp::Status => Role::Viewer,
            // LocalSystem 서비스를 등록하고 방화벽을 연다. 설치 프로그램처럼 관리자만.
            RhOp::Enable { .. } | RhOp::Disable => Role::Admin,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            RhOp::Status => "remote_host_status",
            RhOp::Enable { .. } => "remote_host_enable",
            RhOp::Disable => "remote_host_disable",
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
    pub port: u16,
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

pub fn install_args(owner: &str) -> Vec<String> {
    ["service", "install", "--owner", owner, "--port", &PORT.to_string()].map(String::from).to_vec()
}

impl Agent {
    pub async fn remote_host(&self, op: RhOp) -> anyhow::Result<serde_json::Value> {
        match op {
            RhOp::Status => {}
            RhOp::Enable { owner } => {
                let owner = check_owner(&owner)?;
                imp::run(&install_args(owner)).await?;
                tracing::info!(owner, port = PORT, "원격 호스트를 켰습니다");
            }
            RhOp::Disable => {
                imp::run(&["service".into(), "uninstall".into()]).await?;
                tracing::info!("원격 호스트를 껐습니다");
            }
        }
        Ok(serde_json::to_value(HostStatus { state: imp::state().await?, port: PORT })?)
    }
}

#[cfg(windows)]
mod imp {
    use super::{state_from_exit, HostState};
    use std::path::PathBuf;
    use std::process::Output;
    use std::time::Duration;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    fn exe() -> anyhow::Result<PathBuf> {
        let path = std::env::current_exe()?.with_file_name("term-cli.exe");
        if !path.is_file() {
            anyhow::bail!("원격 호스트 프로그램이 없습니다: {}", path.display());
        }
        Ok(path)
    }

    async fn output(args: &[String]) -> anyhow::Result<Output> {
        let mut cmd = tokio::process::Command::new(exe()?);
        cmd.args(args).creation_flags(CREATE_NO_WINDOW).kill_on_drop(true);
        match tokio::time::timeout(Duration::from_secs(60), cmd.output()).await {
            Ok(r) => Ok(r?),
            Err(_) => anyhow::bail!("원격 호스트 명령이 응답하지 않습니다"),
        }
    }

    pub async fn run(args: &[String]) -> anyhow::Result<()> {
        let out = output(args).await?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            anyhow::bail!("원격 호스트 설정에 실패했습니다: {}", err.trim());
        }
        Ok(())
    }

    pub async fn state() -> anyhow::Result<HostState> {
        let out = output(&["service".into(), "status".into()]).await?;
        state_from_exit(out.status.code()).ok_or_else(|| {
            anyhow::anyhow!("원격 호스트 상태를 읽지 못했습니다: {}", String::from_utf8_lossy(&out.stderr).trim())
        })
    }
}

#[cfg(not(windows))]
mod imp {
    use super::HostState;

    pub async fn run(_: &[String]) -> anyhow::Result<()> {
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
        assert_eq!(install_args("me"), ["service", "install", "--owner", "me", "--port", "22"]);
    }
}
