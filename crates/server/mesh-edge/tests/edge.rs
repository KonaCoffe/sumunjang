//! 실제 TCP·TLS로 리스너를 열어 확인한다(외부 네트워크 없음, 127.0.0.1만).

use axum::extract::ws::{Message as AxMessage, WebSocket, WebSocketUpgrade};
use axum::extract::ConnectInfo;
use axum::routing::get;
use axum::Router;
use futures_util::{SinkExt, StreamExt};
use mesh_edge::{CertMode, Edge, EdgeConfig, EdgeRouters, FilesConfig, PathFilter, SelfSignedConfig};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let d = std::env::temp_dir().join(format!("mesh-edge-it-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn local0() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn app() -> Router {
    Router::new()
        .route("/hello", get(|| async { "hi" }))
        .route("/peer", get(|ConnectInfo(peer): ConnectInfo<SocketAddr>| async move { peer.ip().to_string() }))
        .route("/admin", get(|| async { "admin" }))
        .route("/ws", get(|ws: WebSocketUpgrade| async move { ws.on_upgrade(echo) }))
}

async fn echo(mut socket: WebSocket) {
    while let Some(Ok(msg)) = socket.recv().await {
        if let AxMessage::Text(t) = msg {
            if socket.send(AxMessage::Text(format!("echo:{t}"))).await.is_err() {
                break;
            }
        }
    }
}

fn self_signed_cfg() -> EdgeConfig {
    EdgeConfig {
        public_bind: local0(),
        cert: mesh_edge::CertConfig {
            mode: CertMode::SelfSigned,
            self_signed: SelfSignedConfig { names: vec!["localhost".into()] },
            ..Default::default()
        },
        ..Default::default()
    }
}

fn https_client(root_pem: &str, addr: SocketAddr) -> reqwest::Client {
    reqwest::Client::builder()
        .use_rustls_tls()
        .add_root_certificate(reqwest::Certificate::from_pem(root_pem.as_bytes()).unwrap())
        .resolve("localhost", addr)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

fn roots(pems: &[&str]) -> rustls::RootCertStore {
    let mut store = rustls::RootCertStore::empty();
    for pem in pems {
        for c in rustls_pemfile_certs(pem) {
            store.add(c).unwrap();
        }
    }
    store
}

fn rustls_pemfile_certs(pem: &str) -> Vec<CertificateDer<'static>> {
    use rustls::pki_types::pem::PemObject;
    CertificateDer::pem_slice_iter(pem.as_bytes()).map(|c| c.unwrap()).collect()
}

fn client_config(store: rustls::RootCertStore, alpn: &[&[u8]]) -> Arc<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(store)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    Arc::new(cfg)
}

async fn tls_connect(
    addr: SocketAddr,
    cfg: Arc<rustls::ClientConfig>,
) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let tcp = TcpStream::connect(addr).await?;
    TlsConnector::from(cfg).connect(ServerName::try_from("localhost").unwrap(), tcp).await
}

#[tokio::test]
async fn https_with_self_signed_cert() {
    let dir = temp_dir("https");
    let edge = Edge::new(self_signed_cfg(), &dir).await.unwrap();
    let pem = edge.self_signed_cert_pem().unwrap().to_string();
    let h = edge.start(EdgeRouters { public: app(), tailnet: None }).await.unwrap();
    let addr = h.public_addr();

    let c = https_client(&pem, addr);
    let res = c.get(format!("https://localhost:{}/hello", addr.port())).send().await.unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(res.headers()["x-content-type-options"], "nosniff");
    assert_eq!(res.headers()["x-frame-options"], "DENY");
    assert!(res.headers().get("strict-transport-security").is_none(), "HSTS 기본 꺼짐");
    assert_eq!(res.text().await.unwrap(), "hi");

    // ConnectInfo가 들어간다.
    let peer = c.get(format!("https://localhost:{}/peer", addr.port())).send().await.unwrap().text().await.unwrap();
    assert_eq!(peer, "127.0.0.1");

    // ALPN h2 협상.
    let s = tls_connect(addr, client_config(roots(&[&pem]), &[b"h2", b"http/1.1"])).await.unwrap();
    assert_eq!(s.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));

    h.shutdown().await;
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn hsts_when_enabled() {
    let dir = temp_dir("hsts");
    let mut cfg = self_signed_cfg();
    cfg.hsts.enabled = true;
    cfg.hsts.max_age_secs = 600;
    let edge = Edge::new(cfg, &dir).await.unwrap();
    let pem = edge.self_signed_cert_pem().unwrap().to_string();
    let h = edge.start(EdgeRouters { public: app(), tailnet: None }).await.unwrap();
    let c = https_client(&pem, h.public_addr());
    let res = c.get(format!("https://localhost:{}/hello", h.public_addr().port())).send().await.unwrap();
    assert_eq!(res.headers()["strict-transport-security"], "max-age=600");
    h.shutdown().await;
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn websocket_upgrade_over_tls() {
    let dir = temp_dir("ws");
    let edge = Edge::new(self_signed_cfg(), &dir).await.unwrap();
    let pem = edge.self_signed_cert_pem().unwrap().to_string();
    let h = edge.start(EdgeRouters { public: app(), tailnet: None }).await.unwrap();
    let addr = h.public_addr();

    let tls = tls_connect(addr, client_config(roots(&[&pem]), &[b"http/1.1"])).await.unwrap();
    let url = format!("wss://localhost:{}/ws", addr.port());
    let (mut ws, resp) = tokio_tungstenite::client_async(url, tls).await.unwrap();
    assert_eq!(resp.status(), 101);
    ws.send(tokio_tungstenite::tungstenite::Message::Text("ping".into())).await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(5), ws.next()).await.unwrap().unwrap().unwrap();
    assert_eq!(got.into_text().unwrap(), "echo:ping");
    ws.close(None).await.ok();

    h.shutdown().await;
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn public_and_tailnet_listeners_with_path_filter() {
    let dir = temp_dir("split");
    let mut cfg = self_signed_cfg();
    cfg.tailnet_bind = Some(local0());
    let edge = Edge::new(cfg, &dir).await.unwrap();
    let pem = edge.self_signed_cert_pem().unwrap().to_string();
    let public = PathFilter::new(["/hello", "/ws"]).apply(app());
    let h = edge.start(EdgeRouters { public, tailnet: Some(app()) }).await.unwrap();
    let tailnet = h.tailnet_addr().expect("tailnet 리스너가 바로 열린다");
    assert_ne!(tailnet, h.public_addr());

    let pc = https_client(&pem, h.public_addr());
    let pp = h.public_addr().port();
    assert_eq!(pc.get(format!("https://localhost:{pp}/hello")).send().await.unwrap().status(), 200);
    let blocked = pc.get(format!("https://localhost:{pp}/admin")).send().await.unwrap();
    assert_eq!(blocked.status(), 404);
    assert_eq!(blocked.headers()["x-content-type-options"], "nosniff", "막힌 응답에도 보안 헤더");
    assert_eq!(pc.get(format!("https://localhost:{pp}/hello/../admin")).send().await.unwrap().status(), 404);
    assert_eq!(pc.get(format!("https://localhost:{pp}/nothing")).send().await.unwrap().status(), 404);

    let tc = https_client(&pem, tailnet);
    let res = tc.get(format!("https://localhost:{}/admin", tailnet.port())).send().await.unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(res.text().await.unwrap(), "admin");

    h.shutdown().await;
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn http_redirects_to_https() {
    let dir = temp_dir("redirect");
    let mut cfg = self_signed_cfg();
    cfg.http_redirect_bind = Some(local0());
    let edge = Edge::new(cfg, &dir).await.unwrap();
    let h = edge.start(EdgeRouters { public: app(), tailnet: None }).await.unwrap();
    let r = h.redirect_addr().unwrap();
    let c = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();
    let res = c
        .get(format!("http://127.0.0.1:{}/a/b?x=1", r.port()))
        .header("host", "Mesh.Example.com")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 308);
    assert_eq!(
        res.headers()["location"],
        format!("https://mesh.example.com:{}/a/b?x=1", h.public_addr().port()).as_str()
    );
    // 이상한 Host는 리다이렉트하지 않는다.
    let bad = c
        .get(format!("http://127.0.0.1:{}/", r.port()))
        .header("host", "evil.com/@x")
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), 400);
    h.shutdown().await;
    std::fs::remove_dir_all(dir).ok();
}

async fn served_leaf(addr: SocketAddr, cfg: Arc<rustls::ClientConfig>) -> Vec<u8> {
    let s = tls_connect(addr, cfg).await.unwrap();
    s.get_ref().1.peer_certificates().unwrap()[0].as_ref().to_vec()
}

#[tokio::test]
async fn file_certs_reload_on_change() {
    let dir = temp_dir("files");
    let (cert_a, key_a) = mesh_edge::cert::generate_self_signed(&["localhost".into()]).unwrap();
    let (cert_b, key_b) = mesh_edge::cert::generate_self_signed(&["localhost".into()]).unwrap();
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, &cert_a).unwrap();
    std::fs::write(&key_path, &key_a).unwrap();

    let mut cfg = self_signed_cfg();
    cfg.cert.mode = CertMode::Files;
    cfg.cert.files = FilesConfig { cert_path: cert_path.clone(), key_path: key_path.clone(), reload_interval_secs: 1 };
    let edge = Edge::new(cfg, &dir).await.unwrap();
    let h = edge.start(EdgeRouters { public: app(), tailnet: None }).await.unwrap();
    let client = client_config(roots(&[&cert_a, &cert_b]), &[b"http/1.1"]);
    let der_a = rustls_pemfile_certs(&cert_a)[0].as_ref().to_vec();
    let der_b = rustls_pemfile_certs(&cert_b)[0].as_ref().to_vec();
    assert_eq!(served_leaf(h.public_addr(), client.clone()).await, der_a);

    // 짝이 안 맞는 중간 상태(인증서만 바뀜)는 무시하고 이전 인증서를 유지한다.
    std::fs::write(&cert_path, &cert_b).unwrap();
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(served_leaf(h.public_addr(), client.clone()).await, der_a);

    // 키까지 바뀌면 교체된다.
    std::fs::write(&key_path, &key_b).unwrap();
    let mut swapped = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        if served_leaf(h.public_addr(), client.clone()).await == der_b {
            swapped = true;
            break;
        }
    }
    assert!(swapped, "파일 교체 뒤 새 인증서를 내야 한다");
    h.shutdown().await;
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn missing_cert_files_fail_fast() {
    let dir = temp_dir("nofiles");
    let mut cfg = self_signed_cfg();
    cfg.cert.mode = CertMode::Files;
    cfg.cert.files.cert_path = dir.join("nope.pem");
    assert!(Edge::new(cfg, &dir).await.is_err());
    std::fs::remove_dir_all(dir).ok();
}

/// TLS-ALPN-01 검증 연결만 받아들이는 시험용 검증기(검증용 인증서는 자체 서명).
#[derive(Debug)]
struct AcceptAny(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    // 실제 ACME CA처럼 acmeIdentifier(critical) 확장이 있는 인증서를 받아야 하므로 webpki 해석을 건너뛴다.
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    // 실제 ACME CA처럼 acmeIdentifier(critical) 확장이 있는 인증서를 받아야 하므로 webpki 해석을 건너뛴다.
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[tokio::test]
async fn acme_tls_alpn_challenge_is_served_only_on_acme_alpn() {
    let dir = temp_dir("alpn");
    let edge = Edge::new(self_signed_cfg(), &dir).await.unwrap();
    let pem = edge.self_signed_cert_pem().unwrap().to_string();
    let resolver = edge.resolver();
    let h = edge.start(EdgeRouters { public: app(), tailnet: None }).await.unwrap();

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut acme_cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
        .with_no_client_auth();
    acme_cfg.alpn_protocols = vec![b"acme-tls/1".to_vec()];
    let acme_cfg = Arc::new(acme_cfg);

    // 검증용 인증서가 없으면 acme-tls/1 핸드셰이크는 실패한다(일반 인증서를 내주지 않는다).
    assert!(tls_connect(h.public_addr(), acme_cfg.clone()).await.is_err());

    // 검증용 인증서를 걸면 그것을 내준다.
    let ck = mesh_edge::acme::challenge_cert("localhost", &[9u8; 32]).unwrap();
    let expected = ck.cert[0].as_ref().to_vec();
    resolver.set_challenge("localhost", ck);
    let leaf = served_leaf(h.public_addr(), acme_cfg).await;
    assert_eq!(leaf, expected);

    // 일반 연결은 여전히 평소 인증서.
    let normal = served_leaf(h.public_addr(), client_config(roots(&[&pem]), &[b"http/1.1"])).await;
    assert_eq!(normal, rustls_pemfile_certs(&pem)[0].as_ref().to_vec());

    resolver.clear_challenge("localhost");
    h.shutdown().await;
    std::fs::remove_dir_all(dir).ok();
}
