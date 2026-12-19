//! # mesh-edge
//!
//! `sumunjang-server`의 HTTPS 앞단. Caddy를 대체한다(설계 3.9).
//!
//! - rustls 0.23(ring)로 TLS를 받고 hyper-util `auto`로 HTTP/1.1과 h2를 서비스한다.
//!   HTTP/1.1 업그레이드(WebSocket)를 유지한다. 브라우저는 서버가 RFC 8441을 알리지 않으므로
//!   WebSocket을 HTTP/1.1 연결로 연다.
//! - 인증서 출처: ACME(TLS-ALPN-01, [`acme`]), PEM 파일(변경 감지 재로드), 개발용 자체 서명.
//!   인증서·키·ACME 계정은 `data_dir/edge/`에 0600으로 저장한다.
//! - 리스너 분리: 공개 리스너와 tailnet 전용 리스너에 서로 다른 [`axum::Router`]를 건다.
//!   공개 Router에는 관리 경로를 등록하지 않는 것이 원칙이고, [`PathFilter`]로 한 번 더 막을 수 있다.
//! - (선택) HTTP → HTTPS 308 리다이렉트, HSTS, 기본 보안 헤더.
//!
//! ## 통합 서버에 붙이는 방법
//!
//! `ServerConfig`에 `#[serde(default)] pub edge: mesh_edge::EdgeConfig`를 더하고 `main`에서:
//!
//! ```no_run
//! # async fn run(public_router: axum::Router, console_router: axum::Router, data_dir: std::path::PathBuf,
//! #              edge_cfg: mesh_edge::EdgeConfig) -> anyhow::Result<()> {
//! use mesh_edge::{Edge, EdgeRouters, PathFilter};
//!
//! let edge = Edge::new(edge_cfg, &data_dir).await?;
//! // 공개 리스너에는 공개 경로만. 합친 Router의 마지막에 필터를 씌운다.
//! let public = PathFilter::new(["/.well-known/", "/oauth2/", "/login", "/api/client/", "/relay"])
//!     .apply(public_router);
//! let handle = edge.start(EdgeRouters { public, tailnet: Some(console_router) }).await?;
//! tracing::info!(addr = %handle.public_addr(), "HTTPS 리스너");
//!
//! tokio::signal::ctrl_c().await?;
//! handle.shutdown().await;
//! # Ok(()) }
//! ```
//!
//! `anyhow`로 받으려면 [`EdgeError`]가 `std::error::Error`를 구현하므로 `?`가 그대로 된다.
//! 테스트나 특수 배치에서는 [`serve_tls`]와 [`tls_server_config`]를 직접 써서 이미 바인드한
//! `TcpListener`에 걸 수도 있다.

pub mod acme;
pub mod cert;
pub mod config;
pub mod filter;
pub mod headers;
pub mod serve;
pub mod storage;

pub use cert::CertResolver;
pub use config::{AcmeConfig, AcmeDirectory, CertConfig, CertMode, EdgeConfig, FilesConfig, HstsConfig, SelfSignedConfig};
pub use filter::PathFilter;
pub use headers::{redirect_router, SecurityHeaders};
pub use serve::{serve_plain, serve_tls, tls_server_config, ServeOptions};

use axum::Router;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

#[derive(Debug, thiserror::Error)]
pub enum EdgeError {
    #[error("mesh-edge 설정: {0}")]
    Config(String),
    #[error("인증서: {0}")]
    Cert(String),
    #[error("ACME: {0}")]
    Acme(String),
    #[error("{what} {addr} 바인드 실패: {source}")]
    Bind { what: &'static str, addr: SocketAddr, source: std::io::Error },
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// 리스너별 Router.
pub struct EdgeRouters {
    /// 공개 리스너(`public_bind`). SSO 공개 경로, 제어·중계 API.
    pub public: Router,
    /// tailnet 전용 리스너(`tailnet_bind`). 콘솔·관리 API. `tailnet_bind`가 없으면 무시한다.
    pub tailnet: Option<Router>,
}

/// 인증서를 준비한 상태. [`Edge::start`]로 리스너를 연다.
pub struct Edge {
    config: EdgeConfig,
    edge_dir: PathBuf,
    resolver: Arc<CertResolver>,
    self_signed_pem: Option<String>,
}

impl Edge {
    /// 설정에 따라 인증서를 준비한다. `data_dir/edge/`를 만든다(0700).
    ///
    /// - `self_signed`: 저장된 것을 쓰거나 새로 만든다.
    /// - `files`: 한 번 읽는다. 실패하면 오류(잘못된 경로로 조용히 뜨지 않게).
    /// - `acme`: 저장된 인증서가 있으면 건다. 없으면 인증서 없이 시작하고 `start` 뒤 발급한다
    ///   (그동안 일반 TLS 핸드셰이크는 실패한다).
    pub async fn new(config: EdgeConfig, data_dir: &Path) -> Result<Self, EdgeError> {
        let edge_dir = storage::edge_dir(data_dir)?;
        let resolver = Arc::new(CertResolver::new());
        let mut self_signed_pem = None;
        match config.cert.mode {
            CertMode::SelfSigned => {
                let (ck, pem) = cert::load_or_create_self_signed(&edge_dir, &config.cert.self_signed)?;
                resolver.set(ck);
                self_signed_pem = Some(pem);
                tracing::warn!("개발용 자체 서명 인증서로 동작한다. 운영에서는 acme나 files를 쓴다");
            }
            CertMode::Files => resolver.set(cert::load_files(&config.cert.files)?),
            CertMode::Acme => {
                if !acme::load_stored(&edge_dir, &config.cert.acme, &resolver) {
                    tracing::info!("저장된 ACME 인증서가 없다. 리스너를 연 뒤 발급한다");
                }
            }
        }
        Ok(Self { config, edge_dir, resolver, self_signed_pem })
    }

    pub fn config(&self) -> &EdgeConfig {
        &self.config
    }

    /// 공용 인증서 저장소(상태 표시나 수동 교체용).
    pub fn resolver(&self) -> Arc<CertResolver> {
        self.resolver.clone()
    }

    /// 자체 서명 모드일 때 인증서 PEM(클라이언트에 신뢰시키는 용도).
    pub fn self_signed_cert_pem(&self) -> Option<&str> {
        self.self_signed_pem.as_deref()
    }

    /// 리스너를 바인드하고 백그라운드로 돌린다. 공개 리스너와 리다이렉트 리스너 바인드 실패는 오류다.
    /// tailnet 리스너는 주소가 아직 없을 수 있어(인터페이스가 나중에 올라옴) 5초마다 다시 시도한다.
    pub async fn start(self, routers: EdgeRouters) -> Result<EdgeHandle, EdgeError> {
        let cfg = &self.config;
        let tls = tls_server_config(self.resolver.clone(), cfg.http2);
        let opts = ServeOptions {
            handshake_timeout: Duration::from_secs(cfg.handshake_timeout_secs.max(1)),
            header_read_timeout: Duration::from_secs(cfg.header_read_timeout_secs.max(1)),
            ..ServeOptions::default()
        };
        let headers = SecurityHeaders::from_config(cfg);
        let (stop_tx, stop_rx) = watch::channel(false);
        let mut tasks = Vec::new();
        let mut background = Vec::new();

        let public = bind("공개 HTTPS", cfg.public_bind).await?;
        let public_addr = public.local_addr()?;
        let redirect = match cfg.http_redirect_bind {
            Some(a) => Some(bind("HTTP 리다이렉트", a).await?),
            None => None,
        };
        let redirect_addr = redirect.as_ref().map(|l| l.local_addr()).transpose()?;

        tracing::info!(%public_addr, "공개 HTTPS 리스너");
        tasks.push(tokio::spawn(run_logged(
            "공개 HTTPS",
            serve_tls(public, tls.clone(), headers.clone().apply(routers.public), opts, stopped(stop_rx.clone())),
        )));

        if let Some(listener) = redirect {
            let https_port = cfg.https_port.unwrap_or(public_addr.port());
            let router = headers.clone().apply(redirect_router(https_port));
            tracing::info!(addr = ?redirect_addr, "HTTP → HTTPS 리다이렉트 리스너");
            tasks.push(tokio::spawn(run_logged("HTTP 리다이렉트", serve_plain(listener, router, opts, stopped(stop_rx.clone())))));
        }

        let tailnet_addr = Arc::new(Mutex::new(None));
        match (cfg.tailnet_bind, routers.tailnet) {
            (Some(addr), Some(router)) => {
                let router = headers.clone().apply(router);
                let slot = tailnet_addr.clone();
                let tls = tls.clone();
                let rx = stop_rx.clone();
                // 첫 시도는 바로 해서, 주소가 있으면 start가 돌아올 때 이미 열려 있게 한다.
                let first = TcpListener::bind(addr).await;
                tasks.push(tokio::spawn(async move {
                    let listener = match first {
                        Ok(l) => l,
                        Err(e) => match bind_retry(addr, e, rx.clone()).await {
                            Some(l) => l,
                            None => return,
                        },
                    };
                    let local = listener.local_addr().ok();
                    *slot.lock().unwrap_or_else(|e| e.into_inner()) = local;
                    tracing::info!(addr = ?local, "tailnet 전용 HTTPS 리스너");
                    run_logged("tailnet HTTPS", serve_tls(listener, tls, router, opts, stopped(rx))).await;
                }));
                // 첫 바인드 결과가 슬롯에 들어갈 때까지 잠깐 양보한다.
                tokio::task::yield_now().await;
            }
            (None, Some(_)) => tracing::warn!("tailnet Router가 있지만 tailnet_bind가 없어 열지 않는다"),
            _ => {}
        }

        match cfg.cert.mode {
            CertMode::Acme => background.push(acme::spawn(cfg.cert.acme.clone(), self.edge_dir.clone(), self.resolver.clone())),
            CertMode::Files => {
                if let Some(h) = cert::spawn_file_reloader(cfg.cert.files.clone(), self.resolver.clone()) {
                    background.push(h);
                }
            }
            CertMode::SelfSigned => {}
        }

        Ok(EdgeHandle { public_addr, redirect_addr, tailnet_addr, resolver: self.resolver, stop_tx, listeners: tasks, background })
    }
}

async fn bind(what: &'static str, addr: SocketAddr) -> Result<TcpListener, EdgeError> {
    TcpListener::bind(addr).await.map_err(|source| EdgeError::Bind { what, addr, source })
}

async fn bind_retry(addr: SocketAddr, first: std::io::Error, mut stop: watch::Receiver<bool>) -> Option<TcpListener> {
    tracing::warn!(%addr, "tailnet 리스너 바인드 실패, 5초마다 다시 시도한다: {first}");
    loop {
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(5)) => {}
            _ = stop.wait_for(|v| *v) => return None,
        }
        match TcpListener::bind(addr).await {
            Ok(l) => return Some(l),
            Err(e) => tracing::debug!(%addr, "tailnet 리스너 바인드 재시도 실패: {e}"),
        }
    }
}

async fn stopped(mut rx: watch::Receiver<bool>) {
    let _ = rx.wait_for(|v| *v).await;
}

async fn run_logged(what: &'static str, fut: impl std::future::Future<Output = std::io::Result<()>>) {
    if let Err(e) = fut.await {
        tracing::error!("{what} 리스너 종료: {e}");
    }
}

/// 돌고 있는 리스너들.
pub struct EdgeHandle {
    public_addr: SocketAddr,
    redirect_addr: Option<SocketAddr>,
    tailnet_addr: Arc<Mutex<Option<SocketAddr>>>,
    resolver: Arc<CertResolver>,
    stop_tx: watch::Sender<bool>,
    listeners: Vec<JoinHandle<()>>,
    background: Vec<JoinHandle<()>>,
}

impl EdgeHandle {
    /// 실제로 바인드된 공개 주소(포트 0을 줬으면 배정된 포트).
    pub fn public_addr(&self) -> SocketAddr {
        self.public_addr
    }

    pub fn redirect_addr(&self) -> Option<SocketAddr> {
        self.redirect_addr
    }

    /// tailnet 리스너 주소. 아직 바인드 전이면 `None`.
    pub fn tailnet_addr(&self) -> Option<SocketAddr> {
        *self.tailnet_addr.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn resolver(&self) -> Arc<CertResolver> {
        self.resolver.clone()
    }

    /// 새 연결을 그만 받고 열린 연결을 정리한 뒤 돌아온다. 갱신·재로드 작업도 멈춘다.
    pub async fn shutdown(self) {
        let _ = self.stop_tx.send(true);
        for t in &self.background {
            t.abort();
        }
        for t in self.listeners {
            // 리스너는 연결 정리(최대 drain_timeout) 뒤 스스로 끝난다.
            let _ = t.await;
        }
    }
}
