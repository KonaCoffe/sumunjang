use sumunjang_server::{config::ServerConfig, Server};
use std::net::SocketAddr;
use std::path::PathBuf;
use tracing::{info, warn};

const USAGE: &str = "sumunjang-server [--config <mesh-server.json>] [--listen <IP:PORT>] [--data-dir <DIR>] [--public-url <URL>] [--check-config]";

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

#[tokio::main]
async fn main() -> anyhow::Result<()> {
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
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                "sumunjang_server=info,mesh_identity=info,sumunjang_auth_server=info,tower_http=info".into()
            }),
        )
        .init();

    let mut config = match arg(&args, "--config") {
        Some(p) => ServerConfig::load(&PathBuf::from(p))?,
        None => ServerConfig::default(),
    };
    if let Some(v) = arg(&args, "--listen") {
        config.listen = v.parse().map_err(|e| anyhow::anyhow!("--listen {v}: {e}"))?;
    }
    if let Some(v) = arg(&args, "--data-dir") {
        config.data_dir = v.into();
    }
    if let Some(v) = arg(&args, "--public-url") {
        config.public_url = Some(v);
    }

    // 배포 전 확인용: 설정을 읽고 검사만 한 뒤 끝낸다(파일·포트는 건드리지 않는다).
    if args.iter().any(|a| a == "--check-config") {
        config.validate()?;
        println!("설정 정상");
        return Ok(());
    }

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
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    if let Some(h) = edge {
        h.shutdown().await;
    }
    server.shutdown();
    info!("sumunjang-server 종료");
    Ok(())
}

/// Ctrl+C(SIGINT) 또는 SIGTERM(systemd 중지)을 기다린다.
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
