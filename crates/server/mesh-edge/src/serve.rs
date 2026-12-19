//! TLS 리스너와 HTTP 리스너의 accept 루프. hyper-util `auto`로 HTTP/1.1과 h2를 함께 받고,
//! HTTP/1.1 업그레이드(WebSocket)를 유지한다.

use crate::cert::{CertResolver, ACME_TLS_ALPN};
use axum::extract::ConnectInfo;
use axum::Router;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use hyper_util::server::graceful::GracefulShutdown;
use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tower::Service;

/// 연결 처리 옵션.
#[derive(Debug, Clone, Copy)]
pub struct ServeOptions {
    pub handshake_timeout: Duration,
    pub header_read_timeout: Duration,
    /// 종료 신호 뒤 열린 연결이 끝나기를 기다리는 최대 시간.
    pub drain_timeout: Duration,
}

impl Default for ServeOptions {
    fn default() -> Self {
        Self {
            handshake_timeout: Duration::from_secs(10),
            header_read_timeout: Duration::from_secs(30),
            drain_timeout: Duration::from_secs(10),
        }
    }
}

/// rustls 서버 설정(ring provider, TLS 1.2/1.3). ALPN은 h2(선택), http/1.1, acme-tls/1 순서.
pub fn tls_server_config(resolver: Arc<CertResolver>, http2: bool) -> Arc<rustls::ServerConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("ring provider는 기본 프로토콜 버전을 지원한다")
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    let mut alpn = Vec::new();
    if http2 {
        alpn.push(b"h2".to_vec());
    }
    alpn.push(b"http/1.1".to_vec());
    alpn.push(ACME_TLS_ALPN.to_vec());
    cfg.alpn_protocols = alpn;
    Arc::new(cfg)
}

fn http_builder(opts: &ServeOptions) -> auto::Builder<TokioExecutor> {
    let mut b = auto::Builder::new(TokioExecutor::new());
    b.http1().timer(TokioTimer::new()).header_read_timeout(opts.header_read_timeout);
    b.http2().timer(TokioTimer::new());
    b
}

/// TLS 리스너를 돌린다. `shutdown`이 끝나면 새 연결을 그만 받고, 열린 연결을 `drain_timeout`까지 기다린다.
pub async fn serve_tls<F>(
    listener: TcpListener,
    tls: Arc<rustls::ServerConfig>,
    router: Router,
    opts: ServeOptions,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send,
{
    let acceptor = TlsAcceptor::from(tls);
    accept_loop(listener, router, opts, shutdown, move |tcp| {
        let acceptor = acceptor.clone();
        let hs = opts.handshake_timeout;
        async move {
            let stream = tokio::time::timeout(hs, acceptor.accept(tcp)).await.ok()?.ok()?;
            if stream.get_ref().1.alpn_protocol() == Some(ACME_TLS_ALPN) {
                // TLS-ALPN-01 검증은 핸드셰이크로 끝난다. HTTP를 받지 않고 닫는다.
                return None;
            }
            Some(stream)
        }
    })
    .await
}

/// 평문 HTTP 리스너(리다이렉트용).
pub async fn serve_plain<F>(listener: TcpListener, router: Router, opts: ServeOptions, shutdown: F) -> io::Result<()>
where
    F: Future<Output = ()> + Send,
{
    accept_loop(listener, router, opts, shutdown, |tcp| async move { Some(tcp) }).await
}

async fn accept_loop<F, W, WF, S>(
    listener: TcpListener,
    router: Router,
    opts: ServeOptions,
    shutdown: F,
    wrap: W,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send,
    W: Fn(TcpStream) -> WF + Send + Sync + 'static,
    WF: Future<Output = Option<S>> + Send + 'static,
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let graceful = GracefulShutdown::new();
    let builder = http_builder(&opts);
    tokio::pin!(shutdown);
    loop {
        let (tcp, remote) = tokio::select! {
            res = listener.accept() => match res {
                Ok(v) => v,
                Err(e) => {
                    // 파일 디스크립터 고갈 등. 바쁜 루프를 피하려고 잠깐 쉰다.
                    tracing::warn!("accept 실패: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            _ = &mut shutdown => break,
        };
        let _ = tcp.set_nodelay(true);
        let stream_fut = wrap(tcp);
        let router = router.clone();
        let builder = builder.clone();
        let watcher = graceful.watcher();
        tokio::spawn(async move {
            let Some(stream) = stream_fut.await else { return };
            let svc = hyper::service::service_fn(move |mut req: hyper::Request<Incoming>| {
                // axum `ConnectInfo<SocketAddr>` 추출기가 동작하도록 원격 주소를 넣는다.
                req.extensions_mut().insert(ConnectInfo(remote));
                router.clone().call(req)
            });
            let conn = builder.serve_connection_with_upgrades(TokioIo::new(stream), svc);
            if let Err(e) = watcher.watch(conn).await {
                tracing::debug!(%remote, "연결 종료: {e}");
            }
        });
    }
    drop(listener);
    if tokio::time::timeout(opts.drain_timeout, graceful.shutdown()).await.is_err() {
        tracing::warn!("종료 대기 시간 초과, 남은 연결을 끊는다");
    }
    Ok(())
}

