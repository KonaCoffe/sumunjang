//! 시험용 가짜 AXGate 서버(로컬 TLS). **실제 게이트웨이의 동작이 아니라 이 crate가 이해한 프로토콜을 흉내 낸다.**
//! 그래서 이 서버와의 시험은 "이해한 대로 구현했는가"를 확인할 뿐, 실제 장비와 맞는지는 확인하지 못한다.
//!
//! - 인증 서버(HTTPS): `/key.cgi`, `/user_v3.cgi`(비밀번호를 풀어 맞춰 본다, 거절 쿠키)
//! - 터널(TLS 또는 평문 TCP + 터널 암호): 등록 응답, 하트비트 응답, DHCP 서버, ARP, 데이터 반사(출발·목적지를 바꿔 돌려준다)
//! - 시험이 끼워 넣을 수 있는 것: 아무 IP 패킷(먼저 열지 않은 흐름 시험), ARP 요청

use crate::crypto::{decrypt_param, session_key, TunnelCipher};
use crate::dhcp::{self, Message, MsgType};
use crate::wire::{self, Codec, Header};
use ipnet::Ipv4Net;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

pub const SERVER_KEY: &str = "33f1172030636a34e9d1fa5f1c8f0862";
pub const SID: &str = "fake-sid-0001";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    KeyRequested,
    SignIn { username: String, ok: bool },
    Enroll { sub: u8, h2: [u8; 4], h3: [u8; 4] },
    Heartbeat,
    Dhcp(MsgType),
    /// 클라이언트가 보낸 IP 패킷.
    Ip(Vec<u8>),
    ArpReply { spa: Ipv4Addr },
    Leave,
    Closed,
}

#[derive(Clone)]
pub struct FakeConfig {
    pub username: String,
    pub password: String,
    /// true면 로그인을 언제나 거절한다(잠금 쿠키와 함께).
    pub refuse: bool,
    pub tls_tunnel: bool,
    /// 비 TLS 터널의 키와 키 크기.
    pub tunnel_key: Vec<u8>,
    pub key_bits: u16,
    pub server_mac_tail: [u8; 4],
    pub lease: Ipv4Net,
    pub router: Ipv4Addr,
    pub dns: Vec<Ipv4Addr>,
    pub domain: Option<String>,
    pub routes: Vec<Ipv4Net>,
    pub lease_secs: u32,
    /// 받은 데이터를 돌려준다.
    pub echo: bool,
    /// 하트비트에 답한다.
    pub answer_heartbeat: bool,
}

impl Default for FakeConfig {
    fn default() -> Self {
        Self {
            username: "me".into(),
            password: "test-password".into(),
            refuse: false,
            tls_tunnel: true,
            tunnel_key: vec![0x11; 32],
            key_bits: 128,
            server_mac_tail: [0x0a, 0x0b, 0x0c, 0x0d],
            lease: "10.77.0.9/24".parse().unwrap(),
            router: Ipv4Addr::new(10, 77, 0, 1),
            dns: vec![Ipv4Addr::new(10, 77, 0, 53)],
            domain: Some("corp.example".into()),
            routes: vec!["10.88.0.0/16".parse().unwrap()],
            lease_secs: 3600,
            echo: true,
            answer_heartbeat: true,
        }
    }
}

pub struct FakeAxgate {
    pub auth_addr: SocketAddr,
    pub tunnel_addr: SocketAddr,
    pub cert: CertificateDer<'static>,
    events: Arc<Mutex<Vec<Event>>>,
    inject: Arc<Mutex<Option<mpsc::UnboundedSender<Vec<u8>>>>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for FakeAxgate {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

impl FakeAxgate {
    pub async fn start(cfg: FakeConfig) -> FakeAxgate {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()]).expect("자체 서명");
        let cert = CertificateDer::from(ck.cert.der().to_vec());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der()));
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let scfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(scfg));
        let auth = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tunnel = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (auth_addr, tunnel_addr) = (auth.local_addr().unwrap(), tunnel.local_addr().unwrap());
        let events = Arc::new(Mutex::new(vec![]));
        let inject = Arc::new(Mutex::new(None));
        let mut tasks = vec![];
        {
            let (acc, ev, cfg) = (acceptor.clone(), events.clone(), cfg.clone());
            tasks.push(tokio::spawn(async move {
                while let Ok((s, _)) = auth.accept().await {
                    let (acc, ev, cfg) = (acc.clone(), ev.clone(), cfg.clone());
                    tokio::spawn(async move {
                        if let Ok(tls) = acc.accept(s).await {
                            let _ = serve_http(tls, &cfg, &ev).await;
                        }
                    });
                }
            }));
        }
        {
            let (acc, ev, inj, cfg) = (acceptor, events.clone(), inject.clone(), cfg);
            tasks.push(tokio::spawn(async move {
                while let Ok((s, _)) = tunnel.accept().await {
                    let (acc, ev, inj, cfg) = (acc.clone(), ev.clone(), inj.clone(), cfg.clone());
                    tokio::spawn(async move {
                        let stream: Box<dyn Io> = if cfg.tls_tunnel {
                            match acc.accept(s).await {
                                Ok(t) => Box::new(t),
                                Err(_) => return,
                            }
                        } else {
                            Box::new(s)
                        };
                        let _ = serve_tunnel(stream, &cfg, &ev, &inj).await;
                        ev.lock().unwrap().push(Event::Closed);
                    });
                }
            }));
        }
        FakeAxgate { auth_addr, tunnel_addr, cert, events, inject, tasks }
    }

    /// 서버 인증서의 SHA-256 지문(`AB:CD:…`).
    pub fn pin(&self) -> String {
        crate::tls::format_pin(&crate::crypto::sha256(self.cert.as_ref()))
    }

    pub fn events(&self) -> Vec<Event> {
        self.events.lock().unwrap().clone()
    }

    /// 조건이 맞을 때까지 기다린다.
    pub async fn wait_for(&self, what: &str, timeout: Duration, f: impl Fn(&[Event]) -> bool) {
        let end = tokio::time::Instant::now() + timeout;
        loop {
            if f(&self.events.lock().unwrap()) {
                return;
            }
            if tokio::time::Instant::now() > end {
                panic!("가짜 서버: {what}을(를) 기다리다 시간 초과. 사건: {:?}", self.events());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// 지금 붙은 클라이언트에게 이더넷 프레임 하나를 보낸다.
    pub fn inject_frame(&self, frame: Vec<u8>) -> bool {
        self.inject.lock().unwrap().as_ref().is_some_and(|tx| tx.send(frame).is_ok())
    }
}

async fn serve_http<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, cfg: &FakeConfig, ev: &Mutex<Vec<Event>>) -> std::io::Result<()> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        let n = s.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let len = head
        .lines()
        .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0)))
        .unwrap_or(0);
    while buf.len() < head_end + len {
        let n = s.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = String::from_utf8_lossy(&buf[head_end..]).to_string();
    let path = head.split_whitespace().nth(1).unwrap_or("");
    let (status, cookies, text): (&str, Vec<String>, String) = match path {
        "/key.cgi" => {
            ev.lock().unwrap().push(Event::KeyRequested);
            ("200 OK", vec![], format!("{SERVER_KEY}\n"))
        }
        "/user_v3.cgi" => {
            let form: Vec<(String, String)> = body
                .split('&')
                .filter_map(|kv| kv.split_once('='))
                .map(|(k, v)| (k.to_string(), url_decode(v)))
                .collect();
            let get = |k: &str| form.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone()).unwrap_or_default();
            let user = get("username");
            let pw = decrypt_param(&get("password"), &session_key(SERVER_KEY)).unwrap_or_default();
            let ok = !cfg.refuse && user == cfg.username && pw == cfg.password.as_bytes() && get("authtype") == "2" && get("purpose") == "3";
            ev.lock().unwrap().push(Event::SignIn { username: user, ok });
            if ok {
                ("200 OK", vec![format!("sid={SID}; Path=/; HttpOnly")], "<html>ok</html>".into())
            } else {
                (
                    "400 Bad Request",
                    vec!["login_failcnt=3; Path=/".into(), "blockremain=120; Path=/".into(), "failreason=error; Path=/".into()],
                    "<html><body>Failed to login</body></html>".into(),
                )
            }
        }
        _ => ("404 Not Found", vec![], String::new()),
    };
    let mut resp = format!("HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n", text.len());
    for c in cookies {
        resp.push_str(&format!("Set-Cookie: {c}\r\n"));
    }
    resp.push_str("\r\n");
    resp.push_str(&text);
    s.write_all(resp.as_bytes()).await?;
    s.shutdown().await
}

fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = vec![];
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap_or(b'?'));
                i += 2;
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn serve_tunnel(stream: Box<dyn Io>, cfg: &FakeConfig, ev: &Mutex<Vec<Event>>, inj: &Mutex<Option<mpsc::UnboundedSender<Vec<u8>>>>) -> std::io::Result<()> {
    let codec = if cfg.tls_tunnel {
        Codec::plain()
    } else {
        let e = TunnelCipher::aes(cfg.key_bits, &cfg.tunnel_key).unwrap();
        let t = TunnelCipher::aes(cfg.key_bits, &cfg.tunnel_key).unwrap();
        Codec::ciphered(e, t)
    };
    let (mut rd, mut wr) = tokio::io::split(stream);
    let (h, _) = codec.read_frame(&mut rd).await?;
    if h.ty != wire::T_ENROLL {
        return Ok(());
    }
    ev.lock().unwrap().push(Event::Enroll { sub: h.sub, h2: h.h2, h3: h.h3 });
    let client_mac = [0xca, 0xfe, h.h2[0], h.h2[1], h.h2[2], h.h2[3]];
    let server_mac = wire::server_mac(cfg.server_mac_tail);
    wr.write_all(&codec.encode(&Header { ty: wire::T_ENROLL, sub: h.sub, h2: cfg.server_mac_tail, ..Default::default() }, &[])).await?;

    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
    *inj.lock().unwrap() = Some(tx.clone());
    let data = |frame: &[u8]| {
        let mut h = Header::new(wire::T_DATA, wire::SUB_DATA, cfg.server_mac_tail, 0);
        h.size = frame.len() as u16;
        codec.encode(&h, frame)
    };
    let me = cfg.lease.addr();
    let server_ip = cfg.router;
    loop {
        tokio::select! {
            f = rx.recv() => {
                let Some(f) = f else { return Ok(()) };
                wr.write_all(&data(&f)).await?;
            }
            r = codec.read_frame(&mut rd) => {
                let (h, body) = r?;
                match h.ty {
                    wire::T_HEARTBEAT => {
                        ev.lock().unwrap().push(Event::Heartbeat);
                        if cfg.answer_heartbeat {
                            wr.write_all(&codec.encode(&Header::new(wire::T_HEARTBEAT, wire::SUB_HEARTBEAT, cfg.server_mac_tail, 0), &[])).await?;
                        }
                    }
                    wire::T_LEAVE => {
                        ev.lock().unwrap().push(Event::Leave);
                        return Ok(());
                    }
                    wire::T_DATA => {
                        let Some(eth) = wire::parse_eth(&body) else { continue };
                        if eth.ethertype == wire::ETHERTYPE_ARP {
                            if let Some(a) = wire::parse_arp(eth.payload) {
                                if a.op == wire::ARP_REPLY {
                                    ev.lock().unwrap().push(Event::ArpReply { spa: a.spa });
                                }
                            }
                            continue;
                        }
                        let Some(ip) = wire::ipv4_packet(eth.payload) else { continue };
                        if let Some((68, 67, payload)) = wire::udp4_parts(ip) {
                            let Some(m) = Message::decode(payload) else { continue };
                            let Some(kind) = m.kind() else { continue };
                            ev.lock().unwrap().push(Event::Dhcp(kind));
                            let reply_kind = match kind {
                                MsgType::Discover => MsgType::Offer,
                                MsgType::Request => MsgType::Ack,
                                _ => continue,
                            };
                            let mut opts = vec![
                                (53, vec![reply_kind as u8]),
                                (1, Ipv4Addr::from(u32::MAX.checked_shl(32 - cfg.lease.prefix_len() as u32).unwrap_or(0)).octets().to_vec()),
                                (3, cfg.router.octets().to_vec()),
                                (6, cfg.dns.iter().flat_map(|d| d.octets()).collect()),
                                (51, cfg.lease_secs.to_be_bytes().to_vec()),
                                (54, server_ip.octets().to_vec()),
                            ];
                            if let Some(d) = &cfg.domain {
                                opts.push((15, d.as_bytes().to_vec()));
                            }
                            let mut routes: Vec<(Ipv4Net, Ipv4Addr)> = cfg.routes.iter().map(|r| (*r, cfg.router)).collect();
                            routes.push(("0.0.0.0/0".parse().unwrap(), cfg.router));
                            opts.push((121, dhcp::encode_classless(&routes)));
                            let reply = Message { op: 2, xid: m.xid, flags: m.flags, ciaddr: m.ciaddr, yiaddr: me, siaddr: server_ip, chaddr: m.chaddr, options: opts };
                            let ip = wire::udp4(server_ip, 67, Ipv4Addr::BROADCAST, 68, &reply.encode());
                            wr.write_all(&data(&wire::eth_frame(client_mac, server_mac, wire::ETHERTYPE_IPV4, &ip))).await?;
                            continue;
                        }
                        ev.lock().unwrap().push(Event::Ip(ip.to_vec()));
                        if cfg.echo {
                            let back = swap(ip);
                            wr.write_all(&data(&wire::eth_frame(client_mac, server_mac, wire::ETHERTYPE_IPV4, &back))).await?;
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

/// 출발·목적지 주소와 포트를 바꾼 응답 패킷(체크섬은 맞추지 않는다).
pub fn swap(ip: &[u8]) -> Vec<u8> {
    let mut b = ip.to_vec();
    let (src, dst) = (ip[12..16].to_vec(), ip[16..20].to_vec());
    b[12..16].copy_from_slice(&dst);
    b[16..20].copy_from_slice(&src);
    let ihl = ((ip[0] & 0x0f) as usize) * 4;
    if (ip[9] == 6 || ip[9] == 17) && ip.len() >= ihl + 4 {
        let (sp, dp) = (ip[ihl..ihl + 2].to_vec(), ip[ihl + 2..ihl + 4].to_vec());
        b[ihl..ihl + 2].copy_from_slice(&dp);
        b[ihl + 2..ihl + 4].copy_from_slice(&sp);
    }
    b
}
