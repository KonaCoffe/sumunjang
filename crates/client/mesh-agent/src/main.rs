//! mesh-agent 실행 파일.
//!
//! ```text
//! mesh-agent run                 서비스 본체(launchd가 실행, 개발 때는 sudo로 직접)
//! mesh-agent service             Windows SCM 진입점
//! mesh-agent install|uninstall   Windows 서비스 등록·삭제
//! mesh-agent configure [--server-url URL] [--update-channel 이름] [--keep-server]
//!                                설정 파일(agent.json)의 서버 주소·업데이트 채널을 바꾼다(관리자 권한).
//!                                설치 프로그램과 앱의 첫 실행 화면이 부른다. 서비스는 다시 시작해야 새 값을 쓴다
//! mesh-agent ctl <명령>          실행 중인 서비스에 IPC 요청
//!     status | connect | disconnect | logout | routes
//!     login <SSO access token | ->    ('-'이면 표준 입력에서 읽는다)
//!     whereis <ip>
//!     wg list
//!     wg import <이름> <.conf 경로 | -> [--allow-default-route] [--route <CIDR>]...
//!     wg connect|disconnect|remove <이름>
//!     forti list | import <이름> --host <h> --user <u> [...] [--password-stdin] | connect <이름> [--otp <토큰>|-] | disconnect|remove <이름>
//!     ac list | ac import <이름> --server <URL> --user <아이디> ... | ac connect <이름> [--otp -] | ac disconnect|remove <이름>
//!     axgate list | axgate import <이름> <JSON 경로 | -> | axgate connect|disconnect|status|remove <이름>
//!     tailscale list | tailscale add <이름> [--hostname H] [--control-url URL] [--no-accept-routes] | tailscale connect|disconnect|login|logout|remove <이름>
//! ```

use mesh_agent::ipc::{self, Request};
use std::io::Read;

fn usage() -> ! {
    eprintln!(
        "사용법: mesh-agent run | configure [--server-url URL] [--update-channel 이름] [--keep-server] | ctl <status|connect|disconnect|logout|routes|login <token|->|whereis <ip>|wg <list|import|connect|disconnect|remove> ...|forti <list|import|connect|disconnect|remove> ...|tailscale <list|add|connect|disconnect|login|logout|remove> ...>{}",
        if cfg!(windows) { " | service | install | uninstall" } else { "" }
    );
    std::process::exit(2)
}

fn init_tracing() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_env("SUMUNJANG_LOG").unwrap_or_else(|_| "info".into()))
        .with_writer(std::io::stderr)
        .init();
}

fn parse_ctl(args: &[String]) -> anyhow::Result<Request> {
    Ok(match args.first().map(String::as_str) {
        Some("status") => Request::Status,
        Some("connect") => Request::Connect,
        Some("disconnect") => Request::Disconnect,
        Some("logout") => Request::Logout,
        Some("routes") => Request::Routes,
        Some("login") => {
            let token = match args.get(1).map(String::as_str) {
                Some("-") | None => {
                    let mut s = String::new();
                    std::io::stdin().read_to_string(&mut s)?;
                    s.trim().to_string()
                }
                Some(t) => t.to_string(),
            };
            Request::Login { token, hostname: None }
        }
        Some("whereis") => Request::Whereis { ip: args.get(1).ok_or_else(|| anyhow::anyhow!("주소가 필요합니다"))?.parse()? },
        Some("wg") => parse_wg(&args[1..])?,
        Some("forti") => mesh_agent::fortinet::cli::parse(&args[1..])?,
        Some("ac") => mesh_agent::agent::anyconnect::parse_ctl(&args[1..])?,
        Some("axgate") => Request::Axgate { op: mesh_agent::agent::axgate::parse_ctl(&args[1..])? },
        Some("tailscale") => Request::Tailscale { op: mesh_agent::agent::tailscale::parse_ctl(&args[1..])? },
        _ => usage(),
    })
}

fn parse_wg(args: &[String]) -> anyhow::Result<Request> {
    let name = || args.get(1).cloned().ok_or_else(|| anyhow::anyhow!("이름이 필요합니다"));
    Ok(match args.first().map(String::as_str) {
        Some("list") => Request::WgList,
        Some("connect") => Request::WgConnect { name: name()? },
        Some("disconnect") => Request::WgDisconnect { name: name()? },
        Some("remove") => Request::WgRemove { name: name()? },
        Some("import") => {
            let name = name()?;
            let conf = match args.get(2).map(String::as_str) {
                Some("-") | None => {
                    let mut s = String::new();
                    std::io::stdin().read_to_string(&mut s)?;
                    s
                }
                Some(path) => std::fs::read_to_string(path)?,
            };
            let mut options = mesh_agent::wireguard::ImportOptions::default();
            let mut rest = args.iter().skip(3);
            while let Some(a) = rest.next() {
                match a.as_str() {
                    "--allow-default-route" => options.allow_default_route = true,
                    "--route" => options.routes.push(rest.next().ok_or_else(|| anyhow::anyhow!("--route 뒤에 CIDR이 필요합니다"))?.parse()?),
                    other => anyhow::bail!("모르는 선택: {other}"),
                }
            }
            Request::WgImport { name, conf, options }
        }
        _ => usage(),
    })
}

fn configure(args: &[String]) -> anyhow::Result<()> {
    let mut change = mesh_agent::config::ConfigChange::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = |name: &str| it.next().cloned().ok_or_else(|| anyhow::anyhow!("{name} 뒤에 값이 필요합니다"));
        match a.as_str() {
            "--server-url" => change.server_url = Some(value("--server-url")?),
            "--update-channel" => change.update_channel = Some(value("--update-channel")?),
            "--keep-server" => change.keep_server = true,
            other => anyhow::bail!("모르는 선택: {other}"),
        }
    }
    anyhow::ensure!(change.server_url.is_some() || change.update_channel.is_some(), "--server-url이나 --update-channel이 필요합니다");
    let path = mesh_agent::config::AgentConfig::path();
    let cfg = mesh_agent::config::configure(&path, &change)?;
    println!("{}: server_url={} update_channel={}", path.display(), cfg.server_url, cfg.update_channel);
    Ok(())
}

async fn ctl(args: &[String]) -> anyhow::Result<()> {
    let req = parse_ctl(args)?;
    #[cfg(unix)]
    let stream = ipc::unix::connect(ipc::SOCKET_PATH)
        .await
        .map_err(|e| anyhow::anyhow!("서비스에 연결할 수 없습니다({}): {e}", ipc::SOCKET_PATH))?;
    #[cfg(windows)]
    let stream = ipc::pipe::connect().await.map_err(|e| anyhow::anyhow!("서비스에 연결할 수 없습니다({}): {e}", ipc::PIPE_NAME))?;
    let resp = ipc::call(stream, &req).await?;
    println!("{}", serde_json::to_string_pretty(&resp)?);
    if !resp.ok {
        std::process::exit(1);
    }
    Ok(())
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or_else(|| usage());
    match cmd {
        "run" => {
            init_tracing();
            tokio::runtime::Runtime::new()?.block_on(mesh_agent::run::run_until(mesh_agent::run::signal()))
        }
        "ctl" => tokio::runtime::Runtime::new()?.block_on(ctl(&args[1..])),
        "configure" => configure(&args[1..]),
        #[cfg(windows)]
        "service" => {
            init_tracing();
            mesh_agent::service::run_dispatcher()
        }
        #[cfg(windows)]
        "install" => mesh_agent::service::install(),
        // 서비스가 로그인한 사용자의 권한으로 부른다(user_app.rs).
        #[cfg(windows)]
        "apply-user-app" => mesh_agent::user_app::apply(),
        #[cfg(windows)]
        "uninstall" => mesh_agent::service::uninstall(),
        _ => usage(),
    }
}
