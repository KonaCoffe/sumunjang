use sumunjang_server::{config::ServerConfig, Server};
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use tracing::{info, warn};

#[cfg(windows)]
mod win_service;

const USAGE: &str = "sumunjang-server [--config <mesh-server.json>] [--listen <IP:PORT>] [--data-dir <DIR>] [--public-url <URL>] [--log-file <FILE>] [--check-config]
  --init-admin <아이디>  첫 관리자(SUPER_ADMIN)를 만들고 끝낸다. 비밀번호는 표준 입력 첫 줄에서 읽는다(설치 프로그램용).
  --has-admin           관리자가 이미 있으면 종료 코드 0, 없으면 3(설치 프로그램용).
  --service             Windows 서비스(SCM)로 실행한다(Windows 전용, 서비스 등록 때만 쓴다).";

fn arg(args: &[String], name: &str) -> Option<String> {
    let eq = format!("{name}=");
    args.iter().enumerate().find_map(|(i, a)| {
        if a == name {
            args.get(i + 1).cloned()
        } else {
            a.strip_prefix(&eq).map(str::to_string)
        }
    })
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--help") {
        println!("{USAGE}");
        return Ok(());
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("sumunjang-server {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let _ = rustls::crypto::ring::default_provider().install_default();
    init_logging(arg(&args, "--log-file"))?;

    let config = load_config(&args)?;

    // 배포 전 확인용: 설정을 읽고 검사만 한 뒤 끝낸다(파일·포트는 건드리지 않는다).
    if args.iter().any(|a| a == "--check-config") {
        config.validate()?;
        println!("설정 정상");
        return Ok(());
    }
    if args.iter().any(|a| a == "--has-admin") {
        let id_dir = config.identity_dir();
        let yes = mesh_identity::has_admin(id_dir.join("sso-config.json"), id_dir.join("sso.db").to_string_lossy().into_owned())?;
        println!("{}", if yes { "관리자 있음" } else { "관리자 없음" });
        std::process::exit(if yes { 0 } else { 3 });
    }
    if let Some(user) = arg(&args, "--init-admin") {
        return init_admin(&config, &user);
    }
    if args.iter().any(|a| a == "--service") {
        #[cfg(windows)]
        return win_service::run(config);
        #[cfg(not(windows))]
        anyhow::bail!("--service는 Windows에서만 씁니다");
    }

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(serve(config, shutdown_signal()))
}

/// 로그: 기본은 표준 출력. `--log-file`이면 그 파일에 이어 쓴다(Windows 서비스처럼 표준 출력이 없을 때).
fn init_logging(log_file: Option<String>) -> anyhow::Result<()> {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        "sumunjang_server=info,mesh_identity=info,sumunjang_auth_server=info,tower_http=info".into()
    });
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    match log_file {
        Some(path) => {
            let path = PathBuf::from(path);
            if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
                std::fs::create_dir_all(dir)?;
            }
            let file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .map_err(|e| anyhow::anyhow!("로그 파일 {}: {e}", path.display()))?;
            builder.with_ansi(false).with_writer(std::sync::Mutex::new(file)).init();
        }
        None => builder.init(),
    }
    Ok(())
}

fn load_config(args: &[String]) -> anyhow::Result<ServerConfig> {
    let mut config = match arg(args, "--config") {
        Some(p) => ServerConfig::load(&PathBuf::from(p))?,
        None => ServerConfig::default(),
    };
    if let Some(v) = arg(args, "--listen") {
        config.listen = v.parse().map_err(|e| anyhow::anyhow!("--listen {v}: {e}"))?;
    }
    if let Some(v) = arg(args, "--data-dir") {
        config.data_dir = v.into();
    }
    if let Some(v) = arg(args, "--public-url") {
        config.public_url = Some(v);
    }
    Ok(config)
}

/// 설치 프로그램이 받은 아이디·비밀번호로 첫 관리자를 만든다. 비밀번호는 명령줄·환경 변수가 아니라 표준 입력으로 받는다
/// (프로세스 목록·셸 기록에 남지 않게). 서버를 멈춘 상태에서, 서비스와 같은 계정으로 실행한다(파일 소유자를 맞추려고).
fn init_admin(config: &ServerConfig, user: &str) -> anyhow::Result<()> {
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    // Windows PowerShell 5.1(.NET Framework)은 표준 입력을 리디렉션하면 콘솔 입력 인코딩의 프리앰블을 먼저 쓴다.
    // 콘솔 코드 페이지가 UTF-8(65001)이면 비밀번호 앞에 BOM이 붙어 그대로 해시되므로 뗀다.
    let password = line.trim_start_matches('\u{feff}').trim_end_matches(['\r', '\n']);
    anyhow::ensure!(!password.is_empty(), "비밀번호를 표준 입력으로 주세요");
    let id_dir = config.identity_dir();
    std::fs::create_dir_all(&id_dir)?;
    match mesh_identity::install_admin(
        id_dir.join("sso-config.json"),
        id_dir.join("sso.db").to_string_lossy().into_owned(),
        user,
        password,
    )? {
        mesh_identity::InstallAdmin::Created(u) => println!("관리자 '{u}'를 만들었습니다"),
        mesh_identity::InstallAdmin::AlreadyExists(ids) => {
            println!("관리자가 이미 있어 바꾸지 않았습니다: {}", ids.join(", "))
        }
    }
    Ok(())
}

/// 서버를 띄우고 `shutdown`이 끝나면 연결을 정리하고 돌아온다.
pub(crate) async fn serve(config: ServerConfig, shutdown: impl Future<Output = ()> + Send + 'static) -> anyhow::Result<()> {
    let server = Server::build(config).await?;
    let addr = server.config.listen;

    // 내장 HTTPS: 공개 리스너에는 공개 경로만, tailnet 리스너에는 전부.
    let edge = match server.config.edge.clone() {
        Some(cfg) => {
            let edge = mesh_edge::Edge::new(cfg, &server.config.data_dir).await?;
            let handle = edge
                .start(mesh_edge::EdgeRouters { public: server.public_router(), tailnet: Some(server.router()) })
                .await?;
            info!("HTTPS 공개 리스너: https://{}", handle.public_addr());
            if let Some(t) = handle.tailnet_addr() {
                info!("HTTPS tailnet 리스너: https://{t}");
            }
            Some(handle)
        }
        None => None,
    };

    info!("sumunjang-server {} 시작: http://{addr}", env!("CARGO_PKG_VERSION"));
    if !mesh_console::is_built() {
        warn!("웹 콘솔이 빌드되지 않은 상태로 들어갔습니다(안내 페이지만 나옵니다). `cd web && npm ci && npm run build` 후 다시 빌드하세요.");
    }
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, server.router().into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(shutdown)
        .await?;
    if let Some(h) = edge {
        h.shutdown().await;
    }
    server.shutdown();
    info!("sumunjang-server 종료");
    Ok(())
}

/// Ctrl+C(SIGINT) 또는 SIGTERM(systemd·launchd 중지)을 기다린다.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(e) => {
                warn!("SIGTERM 처리기를 걸지 못했습니다: {e}");
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
