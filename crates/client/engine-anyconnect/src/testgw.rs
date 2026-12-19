//! 시험용 가짜 AnyConnect 게이트웨이(로컬 TLS, 자체 서명 인증서). `fake-gateway` 기능을 켜야 들어온다.
//!
//! 그룹 선택 + 아이디·비밀번호(+ 2단계 토큰) 로그인, `CONNECT /CSCOSSLC/tunnel`, CSTP 프레임을 흉내 낸다.
//! 시험 코드는 [`Gw::wait_for`]로 게이트웨이가 본 사건을 기다리고 [`Gw::send`]로 터널에 프레임을 넣는다.
//! 실제 게이트웨이·계정과는 관계없는 값만 쓴다.

use crate::cstp;
use crate::http::Server;
use crate::tls::{fingerprint, Trust};
use crate::AcRuntimeConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;

pub const USER: &str = "alice";
pub const PASSWORD: &str = "correct horse";
pub const TOKEN: &str = "424242";
pub const SESSION: &str = "SESSION-abc123";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ev {
    PasswordTried { ok: bool },
    TokenTried { ok: bool },
    Group(String),
    TunnelOpened,
    Frame(u8, Vec<u8>),
    TunnelClosed,
}

pub enum Cmd {
    Frame(u8, Vec<u8>),
    /// TCP를 그냥 닫는다(프레임 없이).
    Close,
}

pub struct GwOpts {
    pub two_factor: bool,
    pub split: bool,
    pub dpd_secs: u32,
}

pub struct Gw {
    pub addr: SocketAddr,
    /// 자체 서명 인증서의 SHA-256 지문.
    pub pin: [u8; 32],
    events: Mutex<mpsc::UnboundedReceiver<Ev>>,
    cmd: Arc<Mutex<Option<mpsc::UnboundedSender<Cmd>>>>,
    /// 켜면 터널에서 아무것도 보내지 않는다(DPD에도 답하지 않는다).
    pub silent: Arc<AtomicBool>,
    /// 끝까지 간 로그인 수.
    pub logins: Arc<AtomicU32>,
    /// 연 터널 수.
    pub tunnels: Arc<AtomicU32>,
}

impl Gw {
    pub async fn start(opts: GwOpts) -> Gw {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
        let der = ck.cert.der().to_vec();
        let pin = fingerprint(&der);
        let cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(der)], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der())))
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (ev_tx, ev_rx) = mpsc::unbounded_channel();
        let cmd: Arc<Mutex<Option<mpsc::UnboundedSender<Cmd>>>> = Arc::new(Mutex::new(None));
        let silent = Arc::new(AtomicBool::new(false));
        let logins = Arc::new(AtomicU32::new(0));
        let tunnels = Arc::new(AtomicU32::new(0));
        let opts = Arc::new(opts);
        let (c, s, l, t) = (cmd.clone(), silent.clone(), logins.clone(), tunnels.clone());
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else { return };
                let (acc, ev, c, s, l, t, o) = (acceptor.clone(), ev_tx.clone(), c.clone(), s.clone(), l.clone(), t.clone(), opts.clone());
                tokio::spawn(async move {
                    // 인증서를 거절한 클라이언트는 여기서 실패한다.
                    let Ok(tls) = acc.accept(tcp).await else { return };
                    serve(tls, o, ev, c, s, l, t).await;
                });
            }
        });
        Gw { addr, pin, events: Mutex::new(ev_rx), cmd, silent, logins, tunnels }
    }

    pub fn send(&self, c: Cmd) {
        self.cmd.lock().unwrap().as_ref().expect("열린 터널이 없습니다").send(c).ok();
    }

    /// 조건에 맞는 사건이 올 때까지 기다린다(그 사이 사건은 버린다).
    pub fn wait_for(&self, what: &str, f: impl Fn(&Ev) -> bool) -> Ev {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut rx = self.events.lock().unwrap();
        while Instant::now() < deadline {
            match rx.try_recv() {
                Ok(e) if f(&e) => return e,
                Ok(_) => {}
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
            }
        }
        panic!("기다린 사건이 오지 않았습니다: {what}");
    }

    pub fn drain(&self) -> Vec<Ev> {
        let mut rx = self.events.lock().unwrap();
        let mut v = vec![];
        while let Ok(e) = rx.try_recv() {
            v.push(e);
        }
        v
    }

    pub fn config(&self, trust: Trust, password: &str, token: Option<&str>) -> AcRuntimeConfig {
        let mut c = AcRuntimeConfig::new("ac:test".into(), Server::parse(&format!("127.0.0.1:{}", self.addr.port())).unwrap(), USER.into(), password.into());
        c.trust = trust;
        c.group = Some("Staff".into());
        c.token = token.map(str::to_string);
        c.timeout = Duration::from_secs(5);
        c.backoff_base = Duration::from_millis(50);
        c.backoff_max = Duration::from_millis(200);
        c
    }
}

fn xml_field(body: &str, name: &str) -> Option<String> {
    let doc = roxmltree::Document::parse(body).ok()?;
    let v = doc.descendants().find(|n| n.has_tag_name(name)).map(|n| n.text().unwrap_or("").to_string());
    v
}

const MAIN_FORM: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request" aggregate-auth-version="2">
<opaque is-for="sg"><tunnel-group>Staff</tunnel-group></opaque>
<auth id="main"><title>Login</title><message>Please enter your username and password.</message>{ERROR}
<form method="post" action="/auth">
<input type="text" name="username" label="Username:"/>
<input type="password" name="password" label="Password:"/>
<select name="group_list" label="GROUP:"><option>Staff</option><option>Partners</option></select>
<input type="hidden" name="csrf" value="c1"/>
</form></auth></config-auth>"#;

const CHALLENGE: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request"><auth id="challenge"><message>Enter the code from your token</message>
<form method="post" action="/auth"><input type="password" name="answer" label="Code:"/></form></auth></config-auth>"#;

async fn read_request<S: tokio::io::AsyncRead + Unpin>(s: &mut S) -> Option<(String, String, Vec<(String, String)>, String, Vec<u8>)> {
    let mut buf = vec![];
    let mut chunk = [0u8; 4096];
    loop {
        let n = s.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        let mut hs = [httparse::EMPTY_HEADER; 64];
        let mut req = httparse::Request::new(&mut hs);
        if let Ok(httparse::Status::Complete(off)) = req.parse(&buf) {
            let headers: Vec<(String, String)> = req.headers.iter().map(|h| (h.name.to_ascii_lowercase(), String::from_utf8_lossy(h.value).to_string())).collect();
            let len: usize = headers.iter().find(|(n, _)| n == "content-length").and_then(|(_, v)| v.parse().ok()).unwrap_or(0);
            let (method, path) = (req.method?.to_string(), req.path?.to_string());
            let mut rest = buf[off..].to_vec();
            while rest.len() < len {
                let n = s.read(&mut chunk).await.ok()?;
                if n == 0 {
                    return None;
                }
                rest.extend_from_slice(&chunk[..n]);
            }
            let body = String::from_utf8_lossy(&rest[..len.min(rest.len())]).to_string();
            let leftover = rest[len.min(rest.len())..].to_vec();
            return Some((method, path, headers, body, leftover));
        }
    }
}

async fn reply<S: tokio::io::AsyncWrite + Unpin>(s: &mut S, status: &str, extra: &str, body: &str) {
    let r = format!("HTTP/1.1 {status}\r\nContent-Type: text/xml\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n{body}", body.len());
    let _ = s.write_all(r.as_bytes()).await;
    let _ = s.shutdown().await;
}

async fn serve<S>(
    mut s: S,
    o: Arc<GwOpts>,
    ev: mpsc::UnboundedSender<Ev>,
    cmd_slot: Arc<Mutex<Option<mpsc::UnboundedSender<Cmd>>>>,
    silent: Arc<AtomicBool>,
    logins: Arc<AtomicU32>,
    tunnels: Arc<AtomicU32>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let Some((method, path, headers, body, leftover)) = read_request(&mut s).await else { return };
    let cookie = headers.iter().find(|(n, _)| n == "cookie").map(|(_, v)| v.clone()).unwrap_or_default();
    match (method.as_str(), path.as_str()) {
        ("POST", "/") => {
            assert_eq!(xml_field(&body, "group-access").as_deref().map(|u| u.starts_with("https://127.0.0.1:")), Some(true), "{body}");
            reply(&mut s, "200 OK", "Set-Cookie: webvpncontext=ctx1; path=/; Secure\r\n", &MAIN_FORM.replace("{ERROR}", "")).await;
        }
        ("POST", "/auth") => {
            assert!(cookie.contains("webvpncontext=ctx1"), "쿠키를 다시 보내야 한다: {cookie}");
            if let Some(answer) = xml_field(&body, "answer") {
                let ok = answer == TOKEN;
                ev.send(Ev::TokenTried { ok }).ok();
                if ok {
                    logins.fetch_add(1, Ordering::SeqCst);
                    reply(&mut s, "200 OK", "", &format!(r#"<config-auth type="complete"><auth id="success"/><session-token>{SESSION}</session-token></config-auth>"#)).await;
                } else {
                    reply(&mut s, "200 OK", "", &CHALLENGE.replace("<message>", "<error>Bad code</error><message>")).await;
                }
                return;
            }
            assert_eq!(xml_field(&body, "csrf").as_deref(), Some("c1"), "숨은 칸을 돌려보내야 한다");
            assert!(body.contains("<tunnel-group>Staff</tunnel-group>"), "opaque를 돌려보내야 한다");
            if let Some(g) = xml_field(&body, "group_list") {
                ev.send(Ev::Group(g)).ok();
            }
            let ok = xml_field(&body, "username").as_deref() == Some(USER) && xml_field(&body, "password").as_deref() == Some(PASSWORD);
            ev.send(Ev::PasswordTried { ok }).ok();
            if !ok {
                reply(&mut s, "200 OK", "", &MAIN_FORM.replace("{ERROR}", "<error>Login failed.</error>")).await;
            } else if o.two_factor {
                reply(&mut s, "200 OK", "", CHALLENGE).await;
            } else {
                logins.fetch_add(1, Ordering::SeqCst);
                reply(&mut s, "200 OK", &format!("Set-Cookie: webvpn={SESSION}; path=/; Secure\r\n"), r#"<config-auth type="complete"><auth id="success"/></config-auth>"#).await;
            }
        }
        ("CONNECT", "/CSCOSSLC/tunnel") => {
            if !cookie.contains(&format!("webvpn={SESSION}")) {
                reply(&mut s, "401 Unauthorized", "", "").await;
                return;
            }
            assert!(headers.iter().any(|(n, v)| n == "x-cstp-version" && v == "1"));
            tunnels.fetch_add(1, Ordering::SeqCst);
            let split = if o.split {
                "X-CSTP-Split-Include: 10.20.0.0/255.255.0.0\r\nX-CSTP-Split-Include: 127.0.0.0/8\r\nX-CSTP-Split-Exclude: 10.20.9.0/24\r\n"
            } else {
                ""
            };
            let head = format!(
                "HTTP/1.1 200 CONNECTED\r\nX-CSTP-Version: 1\r\nX-CSTP-Address: 10.20.0.9\r\nX-CSTP-Netmask: 255.255.255.0\r\nX-CSTP-DNS: 10.20.0.53\r\n{split}X-CSTP-Split-DNS: corp.example\r\nX-CSTP-MTU: 1300\r\nX-CSTP-DPD: {}\r\nX-CSTP-Keepalive: 1\r\nX-DTLS-Port: 443\r\n\r\n",
                o.dpd_secs
            );
            // 머리말 바로 뒤에 프레임을 붙여 보낸다(남은 바이트 처리를 본다).
            let mut first = head.into_bytes();
            first.extend(cstp::encode(cstp::KEEPALIVE, &[]));
            if s.write_all(&first).await.is_err() {
                return;
            }
            ev.send(Ev::TunnelOpened).ok();
            let (tx, mut rx) = mpsc::unbounded_channel();
            *cmd_slot.lock().unwrap() = Some(tx);
            let mut dec = cstp::Decoder::default();
            dec.push(&leftover);
            let mut buf = vec![0u8; 65_536];
            loop {
                while let Ok(Some((typ, payload))) = dec.next_frame() {
                    if typ == cstp::DPD_REQUEST && !silent.load(Ordering::SeqCst) {
                        let _ = s.write_all(&cstp::encode(cstp::DPD_RESPONSE, &payload)).await;
                    }
                    ev.send(Ev::Frame(typ, payload)).ok();
                }
                tokio::select! {
                    r = s.read(&mut buf) => match r {
                        Ok(0) | Err(_) => break,
                        Ok(n) => dec.push(&buf[..n]),
                    },
                    c = rx.recv() => match c {
                        Some(Cmd::Frame(t, p)) => { let _ = s.write_all(&cstp::encode(t, &p)).await; }
                        Some(Cmd::Close) | None => break,
                    },
                }
            }
            ev.send(Ev::TunnelClosed).ok();
        }
        _ => reply(&mut s, "404 Not Found", "", "").await,
    }
}

