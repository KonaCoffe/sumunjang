//! 시험용 가짜 FortiGate(로컬 TLS). `platform::fake`처럼 시험 코드에서만 쓴다. 실제 게이트웨이를 흉내 내는 범위:
//! 폼 로그인(+ 2단계 토큰), 세션 쿠키, chunked 터널 설정 XML, 클라이언트가 먼저 말할 때까지 조용한 PPP 터널,
//! LCP·IPCP(주소를 Nak로 고쳐 줌), LCP Echo, UDP 53 응답, 로그아웃.

use crate::ppp::{self, ctrl_packet, encode_options, parse_ctrl, parse_options, FrameDecoder, Opt};
use crate::{CertPin, Credentials, FortiParams, RouteOptions, Timings, Trust};
use engine_mesh::packet::build as tp;
use engine_mesh::packet::PacketInfo;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;

pub const USER: &str = "alice";
pub const PASS: &str = "test-only-password";
pub const OTP: &str = "123456";
pub const ASSIGNED: Ipv4Addr = Ipv4Addr::new(10, 212, 134, 7);
pub const GW_PEER: Ipv4Addr = Ipv4Addr::new(10, 212, 134, 1);

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Normal,
    TwoFactor,
}

/// 가짜 게이트웨이. 세는 값과 손잡이는 시험이 직접 본다.
pub struct Fake {
    pub port: u16,
    pub cert_der: Vec<u8>,
    pub mode: Mutex<Mode>,
    pub cookies: Mutex<HashSet<String>>,
    next_cookie: AtomicU32,
    pub logins: AtomicU32,
    pub logouts: AtomicU32,
    pub tunnels: AtomicU32,
    pub terms: AtomicU32,
    pub kill: tokio::sync::watch::Sender<u32>,
    inject: Mutex<Option<mpsc::UnboundedSender<Vec<u8>>>>,
    pub got: Mutex<Vec<Vec<u8>>>,
}

impl Fake {
    /// 127.0.0.1의 빈 포트에서 듣는다. `cert_der`·`key_pkcs8`은 시험이 만든 자체 서명 인증서.
    pub async fn start(mode: Mode, cert_der: Vec<u8>, key_pkcs8: Vec<u8>) -> Arc<Fake> {
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pkcs8));
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(cert_der.clone())], key)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fake = Arc::new(Fake {
            port: listener.local_addr().unwrap().port(),
            cert_der,
            mode: Mutex::new(mode),
            cookies: Mutex::new(HashSet::new()),
            next_cookie: AtomicU32::new(1),
            logins: AtomicU32::new(0),
            logouts: AtomicU32::new(0),
            tunnels: AtomicU32::new(0),
            terms: AtomicU32::new(0),
            kill: tokio::sync::watch::channel(0).0,
            inject: Mutex::new(None),
            got: Mutex::new(vec![]),
        });
        let f = fake.clone();
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else { return };
                let (f, acc) = (f.clone(), acceptor.clone());
                tokio::spawn(async move {
                    if let Ok(tls) = acc.accept(tcp).await {
                        f.serve(tls).await;
                    }
                });
            }
        });
        fake
    }

    pub fn pin(&self) -> CertPin {
        CertPin::of_der(&self.cert_der)
    }

    /// 이 게이트웨이에 붙는 값(시간은 짧게).
    pub fn params(&self, trust: Trust, password: &str, otp: Option<&str>) -> FortiParams {
        FortiParams {
            id: "forti:office".into(),
            priority: 1,
            host: "127.0.0.1".into(),
            port: self.port,
            username: USER.into(),
            realm: String::new(),
            trust,
            creds: Credentials { password: password.into(), otp: otp.map(Into::into) },
            routes: RouteOptions { dns_domains: vec!["lab.example".into()], ..Default::default() },
            timings: Timings {
                negotiation: Duration::from_secs(5),
                retransmit: Duration::from_millis(500),
                keepalive: Duration::from_millis(400),
                backoff_base: Duration::from_millis(50),
                backoff_max: Duration::from_millis(200),
            },
        }
    }

    fn valid(&self, cookie: Option<&str>) -> bool {
        cookie.is_some_and(|c| self.cookies.lock().unwrap().contains(c))
    }

    fn new_cookie(&self) -> String {
        let c = format!("sess-{}", self.next_cookie.fetch_add(1, Ordering::SeqCst));
        self.cookies.lock().unwrap().insert(c.clone());
        c
    }

    async fn serve<S: AsyncRead + AsyncWrite + Unpin>(self: Arc<Self>, mut s: S) {
        let Some((line, headers, body)) = read_request(&mut s).await else { return };
        let cookie = headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("cookie"))
            .flat_map(|(_, v)| v.split(';'))
            .find_map(|c| c.trim().strip_prefix("SVPNCOOKIE=").map(str::to_string));
        let path = line.split(' ').nth(1).unwrap_or("").to_string();
        let resp = |status: &str, extra: &str, body: &str| format!("HTTP/1.1 {status}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        let out = match path.split('?').next().unwrap() {
            "/remote/logincheck" => {
                self.logins.fetch_add(1, Ordering::SeqCst);
                let form: std::collections::HashMap<String, String> = form_urlencoded::parse(&body).into_owned().collect();
                let mode = *self.mode.lock().unwrap();
                let first_ok = form.get("ajax").map(String::as_str) == Some("1") && form.get("username").map(String::as_str) == Some(USER) && form.get("credential").map(String::as_str) == Some(PASS);
                let ok = match mode {
                    Mode::Normal => first_ok,
                    Mode::TwoFactor if first_ok => {
                        s.write_all(resp("200 OK", "", "ret=2,reqid=777,polid=1-1-9,grp=vpn,magic=1-xyz,tokeninfo=,chal_msg=Enter, FortiToken code").as_bytes()).await.ok();
                        return;
                    }
                    Mode::TwoFactor => {
                        form.get("reqid").map(String::as_str) == Some("777")
                            && form.get("magic").map(String::as_str) == Some("1-xyz")
                            && form.get("code").map(String::as_str) == Some(OTP)
                            && form.get("username").map(String::as_str) == Some(USER)
                    }
                };
                if ok {
                    let c = self.new_cookie();
                    resp("200 OK", &format!("Set-Cookie: SVPNCOOKIE={c}; path=/; secure; httponly\r\n"), "<html><script>document.location='/sslvpn/portal.html';</script></html>")
                } else {
                    resp("200 OK", "Set-Cookie: SVPNCOOKIE=; path=/\r\n", "ret=0,redir=/remote/login")
                }
            }
            "/remote/fortisslvpn" if self.valid(cookie.as_deref()) => resp("200 OK", "", "<html></html>"),
            "/remote/fortisslvpn_xml" if self.valid(cookie.as_deref()) => {
                let xml = format!(
                    "<?xml version='1.0' encoding='utf-8'?><sslvpn-tunnel ver='2' dtls='1' patch='1'><dtls-config ver='2'/>\
                     <tunnel-method value='ppp'/><tunnel-method value='tun'/><ipv4><dns ip='10.10.0.53'/><dns-suffix>corp.example</dns-suffix>\
                     <assigned-addr ipv4='{ASSIGNED}'/><split-tunnel-info><addr ip='10.10.0.0' mask='255.255.0.0'/><addr ip='192.168.7.0' mask='255.255.255.0'/>\
                     </split-tunnel-info></ipv4><idle-timeout val='3600'/></sslvpn-tunnel>"
                );
                // 실제 게이트웨이처럼 chunked로 보낸다.
                format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{xml}\r\n0\r\n\r\n", xml.len())
            }
            "/remote/logout" => {
                self.logouts.fetch_add(1, Ordering::SeqCst);
                if let Some(c) = cookie {
                    self.cookies.lock().unwrap().remove(&c);
                }
                resp("200 OK", "", "")
            }
            "/remote/sslvpn-tunnel" if self.valid(cookie.as_deref()) => {
                self.tunnels.fetch_add(1, Ordering::SeqCst);
                // 요청 머리와 같은 읽기에 들어온 첫 PPP 바이트를 넘긴다.
                self.ppp(s, &body).await;
                return;
            }
            _ => resp("403 Forbidden", "", "no"),
        };
        let _ = s.write_all(out.as_bytes()).await;
        let _ = s.shutdown().await;
    }

    /// 게이트웨이 쪽 PPP: 클라이언트가 먼저 말할 때까지 조용하다. LCP → IPCP(주소 Nak로 고쳐 주기) → 데이터.
    /// UDP 53으로 온 것은 응답을 돌려준다.
    async fn ppp<S: AsyncRead + AsyncWrite + Unpin>(&self, s: S, early: &[u8]) {
        let (rd, mut wr) = tokio::io::split(s);
        let mut rd = std::io::Cursor::new(early.to_vec()).chain(rd);
        let (itx, mut irx) = mpsc::unbounded_channel();
        *self.inject.lock().unwrap() = Some(itx);
        let mut dec = FrameDecoder::default();
        let mut buf = vec![0u8; 65_536];
        let mut sent_lcp = false;
        let mut sent_ipcp = false;
        let mut kill = self.kill.subscribe();
        let send = |proto: u16, pkt: Vec<u8>| ppp::encode_frame(proto, &pkt).unwrap();
        loop {
            let mut out: Vec<Vec<u8>> = vec![];
            tokio::select! {
                _ = kill.changed() => return,
                p = irx.recv() => {
                    let Some(p) = p else { return };
                    out.push(send(ppp::PROTO_IPV4, p));
                }
                r = rd.read(&mut buf) => {
                    let n = match r { Ok(0) | Err(_) => return, Ok(n) => n };
                    for f in dec.push(&buf[..n]).unwrap() {
                        let (proto, body) = ppp::parse_ppp(&f).unwrap();
                        match proto {
                            ppp::PROTO_LCP => {
                                let (code, id, data) = parse_ctrl(body).unwrap();
                                match code {
                                    ppp::CONF_REQ => {
                                        if !sent_lcp {
                                            sent_lcp = true;
                                            let o = encode_options(&[Opt { typ: ppp::LCP_MRU, data: vec![0x05, 0xdc] }, Opt { typ: ppp::LCP_MAGIC, data: vec![0x11, 0x22, 0x33, 0x44] }]);
                                            out.push(send(ppp::PROTO_LCP, ctrl_packet(ppp::CONF_REQ, 1, &o)));
                                        }
                                        out.push(send(ppp::PROTO_LCP, ctrl_packet(ppp::CONF_ACK, id, data)));
                                    }
                                    ppp::ECHO_REQ => out.push(send(ppp::PROTO_LCP, ctrl_packet(ppp::ECHO_REP, id, &[0x11, 0x22, 0x33, 0x44]))),
                                    ppp::TERM_REQ => {
                                        self.terms.fetch_add(1, Ordering::SeqCst);
                                        let _ = wr.write_all(&send(ppp::PROTO_LCP, ctrl_packet(ppp::TERM_ACK, id, &[]))).await;
                                        return;
                                    }
                                    _ => {}
                                }
                            }
                            ppp::PROTO_IPCP => {
                                let (code, id, data) = parse_ctrl(body).unwrap();
                                if code == ppp::CONF_REQ {
                                    let addr = parse_options(data).into_iter().find(|o| o.typ == ppp::IPCP_ADDRESS).map(|o| o.data).unwrap_or_default();
                                    if addr == ASSIGNED.octets() {
                                        out.push(send(ppp::PROTO_IPCP, ctrl_packet(ppp::CONF_ACK, id, data)));
                                        if !sent_ipcp {
                                            sent_ipcp = true;
                                            let o = encode_options(&[Opt { typ: ppp::IPCP_ADDRESS, data: GW_PEER.octets().to_vec() }]);
                                            out.push(send(ppp::PROTO_IPCP, ctrl_packet(ppp::CONF_REQ, 1, &o)));
                                        }
                                    } else {
                                        let o = encode_options(&[Opt { typ: ppp::IPCP_ADDRESS, data: ASSIGNED.octets().to_vec() }]);
                                        out.push(send(ppp::PROTO_IPCP, ctrl_packet(ppp::CONF_NAK, id, &o)));
                                    }
                                }
                            }
                            ppp::PROTO_IPV4 => {
                                self.got.lock().unwrap().push(body.to_vec());
                                let info = PacketInfo::parse(body).unwrap();
                                if info.dst_port == Some(53) {
                                    let reply = tp::udp4(&info.dst.to_string(), 53, &info.src.to_string(), info.src_port.unwrap());
                                    out.push(send(ppp::PROTO_IPV4, reply));
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            for f in out {
                if wr.write_all(&f).await.is_err() {
                    return;
                }
            }
        }
    }

    /// 게이트웨이 쪽에서 터널로 패킷을 보낸다.
    pub fn inject(&self, p: Vec<u8>) {
        if let Some(tx) = self.inject.lock().unwrap().as_ref() {
            let _ = tx.send(p);
        }
    }
    /// 터널을 끊는다(게이트웨이 쪽 장애).
    pub fn kill_tunnels(&self) {
        self.kill.send_modify(|v| *v += 1);
    }

    /// 세션을 모두 없앤다(쿠키 무효).
    pub fn expire_sessions(&self) {
        self.cookies.lock().unwrap().clear();
    }

    pub fn count(c: &AtomicU32) -> u32 {
        c.load(Ordering::SeqCst)
    }
}


async fn read_request<S: AsyncRead + Unpin>(s: &mut S) -> Option<(String, Vec<(String, String)>, Vec<u8>)> {
    let mut raw = vec![];
    let mut b = [0u8; 4096];
    let end = loop {
        let n = s.read(&mut b).await.ok()?;
        if n == 0 {
            return None;
        }
        raw.extend_from_slice(&b[..n]);
        if let Some(p) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
    };
    let head = String::from_utf8(raw[..end].to_vec()).ok()?;
    let mut lines = head.split("\r\n");
    let line = lines.next()?.to_string();
    let headers: Vec<(String, String)> = lines.filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_string(), v.trim().to_string())).collect();
    let len = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("content-length")).and_then(|(_, v)| v.parse::<usize>().ok()).unwrap_or(0);
    let mut body = raw[end + 4..].to_vec();
    while body.len() < len {
        let n = s.read(&mut b).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&b[..n]);
    }
    Some((line, headers, body))
}
