//! 서비스 본체: 설정을 읽고 에이전트와 IPC를 띄운 뒤 `shutdown`이 끝날 때까지 돈다.
//! launchd(`run`)와 Windows 서비스(`service`)가 함께 쓴다.

use crate::agent::Agent;
use crate::config::AgentConfig;
use crate::control::{ControlApi, ControlError, HttpControl};
use crate::ipc::Handler;
use async_trait::async_trait;
use mesh_proto::control::{EndpointUpdate, NetMap, RegisterRequest, RegisterResponse};
use std::future::Future;
use std::sync::Arc;

/// 서버 주소가 설정되지 않았을 때 쓰는 자리 채움.
struct NoServer;

#[async_trait]
impl ControlApi for NoServer {
    async fn register(&self, _: &str, _: &RegisterRequest) -> Result<RegisterResponse, ControlError> {
        Err(ControlError::Config("server_url이 설정되지 않았습니다".into()))
    }
    async fn map(&self, _: &str, _: u64, _: u32) -> Result<Option<NetMap>, ControlError> {
        Err(ControlError::Config("server_url이 설정되지 않았습니다".into()))
    }
    async fn endpoints(&self, _: &str, _: &EndpointUpdate) -> Result<(), ControlError> {
        Err(ControlError::Config("server_url이 설정되지 않았습니다".into()))
    }
    async fn logout(&self, _: &str) -> Result<(), ControlError> {
        Ok(())
    }
}

pub async fn run_until(shutdown: impl Future<Output = ()>) -> anyhow::Result<()> {
    let path = AgentConfig::path();
    let cfg = AgentConfig::load(&path)?;
    tracing::info!(config = %path.display(), server = %cfg.server_url, "mesh-agent 시작");

    let platform = platform::native()?;
    let secrets: Arc<dyn crate::secrets::SecretStore> = Arc::from(crate::secrets::native()?);
    let control: Arc<dyn ControlApi> = if cfg.server_url.is_empty() {
        tracing::warn!("server_url이 비어 있습니다. 설정 파일을 채우기 전에는 로그인할 수 없습니다");
        Arc::new(NoServer)
    } else {
        Arc::new(HttpControl::new(&cfg.server_url)?)
    };
    let auto = cfg.auto_connect;
    let agent = Agent::new(cfg, platform, control, secrets);
    // 출구 노드 역할: 서버가 이 기기에 조합표를 주면 OS 전달·SNAT 규칙을 적용한다(Linux nftables/iptables).
    #[cfg(target_os = "linux")]
    agent.set_gateway_backend(Arc::from(mesh_gateway::native()?));
    let handler: Arc<dyn Handler> = Arc::new(agent.clone());

    #[cfg(unix)]
    let ipc = {
        let l = crate::ipc::unix::listen(crate::ipc::SOCKET_PATH)?;
        tokio::spawn(crate::ipc::unix::serve(l, handler))
    };
    #[cfg(windows)]
    let ipc = tokio::spawn(async move {
        if let Err(e) = crate::ipc::pipe::serve(handler).await {
            tracing::error!(error = %e, "IPC 파이프 실패");
        }
    });

    if auto && agent.is_registered() {
        if let Err(e) = agent.connect().await {
            tracing::warn!(error = %e, "자동 연결 실패");
        }
    }
    // 연결해 두었던 Tailscale 프로필(로그인은 노드 상태에 남아 있다).
    agent.tailscale_autostart().await;
    // 자동 연결을 켠 SSL VPN 프로필. 뒤에서 연결한다.
    agent.vpn_autostart().await;

    let updater = crate::updater::default_dir()
        .and_then(|dir| crate::updater::Updater::new(agent.clone(), crate::updater::native(), mesh_update::release_keys(), env!("CARGO_PKG_VERSION"), dir))
        .map(|u| tokio::spawn(u.run()));
    if let Err(e) = &updater {
        tracing::warn!(error = %e, "자동 업데이트를 시작하지 못했습니다");
    }
    let remote_host = tokio::spawn(crate::agent::remote_host::report_loop(agent.clone()));
    #[cfg(windows)]
    let user_app = tokio::spawn(crate::user_app::watch());

    shutdown.await;
    tracing::info!("종료합니다");
    if let Ok(t) = updater {
        t.abort();
    }
    remote_host.abort();
    #[cfg(windows)]
    user_app.abort();
    ipc.abort();
    agent.shutdown().await;
    #[cfg(unix)]
    let _ = std::fs::remove_file(crate::ipc::SOCKET_PATH);
    Ok(())
}

/// SIGTERM(launchd, systemd) 또는 Ctrl-C.
pub async fn signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).expect("SIGTERM 처리기");
        tokio::select! {
            _ = term.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
