//! 네트워크 없이 ACME 발급 흐름 전체를 확인한다.
//!
//! 같은 프로세스에 아주 작은 가짜 ACME CA(RFC 8555의 필요한 부분만)를 HTTPS로 띄우고, `mesh-edge`를
//! `cert.mode = acme` + `directory = { custom = ... }` + `directory_ca_pem`으로 붙인다.
//! 가짜 CA는 실제 CA처럼 TLS-ALPN-01(RFC 8737)로 `mesh-edge` 공개 리스너에 `acme-tls/1`로 접속해
//! acmeIdentifier 확장 값(= SHA-256(key authorization))을 확인한 뒤에만 인증서를 내준다.
//! JWS 서명 검증은 하지 않는다(클라이언트 쪽 흐름을 보는 시험이다).

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use mesh_edge::{AcmeConfig, AcmeDirectory, CertConfig, CertMode, CertResolver, Edge, EdgeConfig, EdgeRouters, ServeOptions};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use x509_parser::prelude::FromDer;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

const DOMAIN: &str = "mesh.test";
/// id-pe-acmeIdentifier (RFC 8737)
const ACME_ID_OID: &str = "1.3.6.1.5.5.7.1.31";

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let d = std::env::temp_dir().join(format!("mesh-edge-acme-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// 시험용 CA. ACME 서버 자신의 TLS 인증서와 발급 인증서를 모두 이 CA로 서명한다.
struct TestCa {
    cert: rcgen::Certificate,
    key: rcgen::KeyPair,
}

impl TestCa {
    fn new() -> Self {
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        p.distinguished_name.push(rcgen::DnType::CommonName, "sumunjang test ACME CA");
        p.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign, rcgen::KeyUsagePurpose::DigitalSignature];
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = p.self_signed(&key).unwrap();
        Self { cert, key }
    }

    /// 다른 키(CSR의 공개키)에 대한 leaf 인증서.
    fn sign_leaf(&self, names: Vec<String>, public_key: &impl rcgen::PublicKeyData) -> rcgen::Certificate {
        let mut p = rcgen::CertificateParams::new(names).unwrap();
        p.distinguished_name = rcgen::DistinguishedName::new();
        p.signed_by(public_key, &self.cert, &self.key).unwrap()
    }
}

/// CSR에서 꺼낸 공개키. mesh-edge는 rcgen 기본(ECDSA P-256) 키를 만든다.
struct CsrKey(Vec<u8>);

impl rcgen::PublicKeyData for CsrKey {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }
    fn algorithm(&self) -> &rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

#[derive(Default)]
struct Fake {
    base: String,
    /// 계정 키 thumbprint(RFC 7638)
    thumb: Option<String>,
    token: String,
    identifiers: Vec<String>,
    authz_valid: bool,
    cert_pem: Option<String>,
    /// TLS-ALPN-01로 접속할 곳(mesh-edge 공개 리스너)
    edge: Option<SocketAddr>,
    validations: u32,
    nonce: u64,
    ca: Option<Arc<TestCa>>,
}

type Shared = Arc<Mutex<Fake>>;

fn nonce(st: &Shared) -> HeaderValue {
    let mut g = st.lock().unwrap();
    g.nonce += 1;
    HeaderValue::from_str(&format!("nonce-{}", g.nonce)).unwrap()
}

fn reply(st: &Shared, status: StatusCode, location: Option<String>, body: Value) -> Response {
    let mut h = HeaderMap::new();
    h.insert("replay-nonce", nonce(st));
    if let Some(l) = location {
        h.insert("location", HeaderValue::from_str(&l).unwrap());
    }
    (status, h, Json(body)).into_response()
}

/// JWS(flattened JSON)에서 protected 헤더와 payload를 꺼낸다. 서명은 보지 않는다.
fn jws(body: &Bytes) -> (Value, Option<Value>) {
    let v: Value = serde_json::from_slice(body).unwrap();
    let protected: Value = serde_json::from_slice(&B64.decode(v["protected"].as_str().unwrap()).unwrap()).unwrap();
    let payload = v["payload"].as_str().unwrap();
    let payload = if payload.is_empty() { None } else { Some(serde_json::from_slice(&B64.decode(payload).unwrap()).unwrap()) };
    (protected, payload)
}

fn thumbprint(jwk: &Value) -> String {
    // EC 키의 필수 멤버만 사전 순으로(RFC 7638 3.2).
    let canon = format!(
        r#"{{"crv":"{}","kty":"{}","x":"{}","y":"{}"}}"#,
        jwk["crv"].as_str().unwrap(),
        jwk["kty"].as_str().unwrap(),
        jwk["x"].as_str().unwrap(),
        jwk["y"].as_str().unwrap()
    );
    B64.encode(Sha256::digest(canon.as_bytes()))
}

fn order_body(g: &Fake) -> Value {
    let status = if g.cert_pem.is_some() {
        "valid"
    } else if g.authz_valid {
        "ready"
    } else {
        "pending"
    };
    let mut o = json!({
        "status": status,
        "identifiers": g.identifiers.iter().map(|d| json!({"type": "dns", "value": d})).collect::<Vec<_>>(),
        "authorizations": [format!("{}/authz/1", g.base)],
        "finalize": format!("{}/finalize/1", g.base),
    });
    if g.cert_pem.is_some() {
        o["certificate"] = json!(format!("{}/cert/1", g.base));
    }
    o
}

fn authz_body(g: &Fake) -> Value {
    let st = if g.authz_valid { "valid" } else { "pending" };
    json!({
        "identifier": {"type": "dns", "value": g.identifiers.first().cloned().unwrap_or_default()},
        "status": st,
        "challenges": [
            {"type": "http-01", "url": format!("{}/chall/http", g.base), "token": "unused", "status": "pending"},
            {"type": "tls-alpn-01", "url": format!("{}/chall/1", g.base), "token": g.token, "status": st},
        ],
    })
}

async fn directory(State(st): State<Shared>) -> Json<Value> {
    let b = st.lock().unwrap().base.clone();
    Json(json!({
        "newNonce": format!("{b}/nonce"),
        "newAccount": format!("{b}/account"),
        "newOrder": format!("{b}/order"),
        "revokeCert": format!("{b}/revoke"),
        "keyChange": format!("{b}/key-change"),
    }))
}

async fn new_nonce(State(st): State<Shared>) -> Response {
    let mut h = HeaderMap::new();
    h.insert("replay-nonce", nonce(&st));
    (StatusCode::OK, h).into_response()
}

async fn new_account(State(st): State<Shared>, body: Bytes) -> Response {
    let (protected, payload) = jws(&body);
    assert_eq!(payload.unwrap()["termsOfServiceAgreed"], true, "약관 동의 없이 계정을 만들면 안 된다");
    let base = {
        let mut g = st.lock().unwrap();
        g.thumb = Some(thumbprint(&protected["jwk"]));
        g.base.clone()
    };
    reply(&st, StatusCode::CREATED, Some(format!("{base}/acct/1")), json!({"status": "valid", "contact": []}))
}

async fn new_order(State(st): State<Shared>, body: Bytes) -> Response {
    let (_, payload) = jws(&body);
    let ids: Vec<String> = payload.unwrap()["identifiers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["value"].as_str().unwrap().to_string())
        .collect();
    let (base, o) = {
        let mut g = st.lock().unwrap();
        g.identifiers = ids;
        g.token = B64.encode(rand_bytes());
        (g.base.clone(), order_body(&g))
    };
    reply(&st, StatusCode::CREATED, Some(format!("{base}/order/1")), o)
}

fn rand_bytes() -> [u8; 16] {
    let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    n.to_le_bytes()
}

async fn get_order(State(st): State<Shared>) -> Response {
    let o = order_body(&st.lock().unwrap());
    reply(&st, StatusCode::OK, None, o)
}

async fn get_authz(State(st): State<Shared>) -> Response {
    let a = authz_body(&st.lock().unwrap());
    reply(&st, StatusCode::OK, None, a)
}

/// 준비 알림을 받으면 실제 CA처럼 TLS-ALPN-01 검증을 한다.
async fn challenge(State(st): State<Shared>, Path(id): Path<String>) -> Response {
    assert_eq!(id, "1", "tls-alpn-01만 골라야 한다");
    let (domain, key_auth) = {
        let g = st.lock().unwrap();
        (g.identifiers[0].clone(), format!("{}.{}", g.token, g.thumb.clone().expect("계정 먼저")))
    };
    let mut edge = None;
    for _ in 0..100 {
        edge = st.lock().unwrap().edge;
        if edge.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let leaf = alpn_leaf(edge.expect("edge 주소"), &domain).await;
    let (_, cert) = x509_parser::parse_x509_certificate(&leaf).unwrap();
    let ext = cert
        .extensions()
        .iter()
        .find(|e| e.oid.to_id_string() == ACME_ID_OID)
        .expect("acmeIdentifier 확장");
    assert!(ext.critical, "acmeIdentifier는 critical이어야 한다");
    let digest = Sha256::digest(key_auth.as_bytes());
    // 값은 DER OCTET STRING(0x04, 0x20, 32바이트)이다.
    assert_eq!(&ext.value[..2], &[0x04, 0x20]);
    assert_eq!(&ext.value[2..], &digest[..], "key authorization 다이제스트가 맞아야 한다");
    let a = {
        let mut g = st.lock().unwrap();
        g.authz_valid = true;
        g.validations += 1;
        authz_body(&g)["challenges"][1].clone()
    };
    reply(&st, StatusCode::OK, None, a)
}

async fn finalize(State(st): State<Shared>, body: Bytes) -> Response {
    let (_, payload) = jws(&body);
    let csr_der = B64.decode(payload.unwrap()["csr"].as_str().unwrap()).unwrap();
    let (_, csr) = x509_parser::certification_request::X509CertificationRequest::from_der(&csr_der).unwrap();
    let spki = &csr.certification_request_info.subject_pki;
    let (names, ca) = {
        let g = st.lock().unwrap();
        assert!(g.authz_valid, "검증 전에는 발급하지 않는다");
        (g.identifiers.clone(), g.ca.clone().expect("CA"))
    };
    let leaf = ca.sign_leaf(names, &CsrKey(spki.subject_public_key.data.to_vec()));
    let o = {
        let mut g = st.lock().unwrap();
        g.cert_pem = Some(format!("{}{}", leaf.pem(), ca.cert.pem()));
        order_body(&g)
    };
    reply(&st, StatusCode::OK, None, o)
}

async fn certificate(State(st): State<Shared>) -> Response {
    let pem = st.lock().unwrap().cert_pem.clone().expect("발급 전");
    let mut h = HeaderMap::new();
    h.insert("replay-nonce", nonce(&st));
    h.insert("content-type", HeaderValue::from_static("application/pem-certificate-chain"));
    (StatusCode::OK, h, pem).into_response()
}

/// TLS-ALPN-01 검증용 연결. 실제 CA도 이 인증서를 신뢰 체인으로 검사하지 않는다(자체 서명).
async fn alpn_leaf(addr: SocketAddr, domain: &str) -> Vec<u8> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"acme-tls/1".to_vec()];
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from(domain.to_string()).unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"acme-tls/1"[..]));
    tls.get_ref().1.peer_certificates().unwrap()[0].as_ref().to_vec()
}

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
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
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

/// 가짜 ACME 서버를 띄운다. 돌려주는 값: 디렉터리 URL, 상태, CA 루트 PEM.
async fn start_fake_acme(ca: Arc<TestCa>) -> (String, Shared, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("https://127.0.0.1:{}", addr.port());
    let st: Shared = Arc::new(Mutex::new(Fake { base: base.clone(), ca: Some(ca.clone()), ..Default::default() }));

    let server_key = rcgen::KeyPair::generate().unwrap();
    let mut p = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string(), "localhost".to_string()]).unwrap();
    p.distinguished_name = rcgen::DistinguishedName::new();
    let server_cert = p.signed_by(&server_key, &ca.cert, &ca.key).unwrap();
    let chain = format!("{}{}", server_cert.pem(), ca.cert.pem());
    let resolver = Arc::new(CertResolver::new());
    resolver.set(mesh_edge::cert::certified_key_from_pem(chain.as_bytes(), server_key.serialize_pem().as_bytes()).unwrap());

    let router = Router::new()
        .route("/dir", get(directory))
        .route("/nonce", get(new_nonce).head(new_nonce))
        .route("/account", post(new_account))
        .route("/order", post(new_order))
        .route("/order/1", post(get_order))
        .route("/authz/1", post(get_authz))
        .route("/chall/:id", post(challenge))
        .route("/finalize/1", post(finalize))
        .route("/cert/1", post(certificate))
        .with_state(st.clone());
    let tls = mesh_edge::tls_server_config(resolver, false);
    tokio::spawn(mesh_edge::serve_tls(listener, tls, router, ServeOptions::default(), std::future::pending::<()>()));
    (format!("{base}/dir"), st, ca.cert.pem())
}

#[tokio::test]
async fn acme_issues_through_fake_ca_without_network() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let ca = Arc::new(TestCa::new());
    let (dir_url, st, ca_pem) = start_fake_acme(ca).await;

    let dir = temp_dir("issue");
    let ca_path = dir.join("test-ca.pem");
    std::fs::write(&ca_path, &ca_pem).unwrap();
    let cfg = EdgeConfig {
        public_bind: "127.0.0.1:0".parse().unwrap(),
        cert: CertConfig {
            mode: CertMode::Acme,
            acme: AcmeConfig {
                domains: vec![DOMAIN.into()],
                contact: vec![],
                directory: AcmeDirectory::Custom(dir_url),
                accept_tos: true,
                directory_ca_pem: Some(ca_path),
                retry_initial_secs: 1,
                retry_max_secs: 2,
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };
    let edge = Edge::new(cfg.clone(), &dir).await.unwrap();
    let resolver = edge.resolver();
    assert!(resolver.current().is_none(), "처음에는 인증서가 없다");
    let app = Router::new().route("/health", get(|| async { "ok" }));
    let h = edge.start(EdgeRouters { public: app.clone(), tailnet: None }).await.unwrap();
    st.lock().unwrap().edge = Some(h.public_addr());

    // 발급을 기다린다(가짜 CA라 보통 1초 안).
    let mut waited = 0;
    while resolver.current().is_none() {
        tokio::time::sleep(Duration::from_millis(50)).await;
        waited += 1;
        assert!(waited < 400, "ACME 발급이 20초 안에 끝나야 한다");
    }
    assert_eq!(st.lock().unwrap().validations, 1);

    // 받은 인증서로 일반 HTTPS가 된다(시험 CA를 신뢰하는 클라이언트).
    let client = reqwest::Client::builder()
        .use_rustls_tls()
        .add_root_certificate(reqwest::Certificate::from_pem(ca_pem.as_bytes()).unwrap())
        .resolve(DOMAIN, h.public_addr())
        .build()
        .unwrap();
    let res = client.get(format!("https://{DOMAIN}:{}/health", h.public_addr().port())).send().await.unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(res.text().await.unwrap(), "ok");

    // 인증서·키·계정은 0600으로 저장된다.
    let edge_dir = dir.join("edge");
    for f in ["acme-cert.pem", "acme-key.pem", "acme-account.json", "acme-domains.txt"] {
        let p = edge_dir.join(f);
        assert!(p.exists(), "{f} 저장");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600, "{f} 권한");
        }
    }
    h.shutdown().await;

    // 다시 시작하면 저장된 인증서를 바로 건다(CA에 다시 묻지 않는다).
    let edge = Edge::new(cfg, &dir).await.unwrap();
    assert!(edge.resolver().current().is_some(), "저장된 인증서를 불러온다");
    let h = edge.start(EdgeRouters { public: app, tailnet: None }).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(st.lock().unwrap().validations, 1, "유효한 인증서가 있으면 다시 발급하지 않는다");
    h.shutdown().await;
    std::fs::remove_dir_all(dir).ok();
}
