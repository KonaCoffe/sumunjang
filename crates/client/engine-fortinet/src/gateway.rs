//! FortiGate와 HTTPS로 하는 일: 로그인(비밀번호, 필요하면 2단계 토큰), 터널 설정 XML 받기, 터널 열기, 로그아웃.
//!
//! HTTP는 요청마다 새 TLS 연결 하나로 HTTP/1.1을 직접 쓴다(`Connection: close`). 터널도 같은 검증기의 TLS 연결 위에서
//! `GET /remote/sslvpn-tunnel` 뒤 바로 PPP가 오가므로, 인증서 검증 경로를 하나로 두려고 HTTP 라이브러리를 쓰지 않았다.
//!
//! 경로와 형식의 근거: 실제 FortiGate에서 확인한 로그인 흐름과
//! 공개 문서(openconnect의 Fortinet 프로토콜 설명). 2단계 토큰 응답 필드(`reqid`, `polid`, `grp`, `magic`, `code`)는
//! 공개 문서를 따랐고 실제 장비로는 확인하지 못했다.

use crate::error::FortiError;
use crate::tls::PIN_MISMATCH;
use ipnet::Ipv4Net;
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

pub const USER_AGENT: &str = "Mozilla/5.0 SV1";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_BODY: usize = 1 << 20;
const COOKIE: &str = "SVPNCOOKIE";

/// 비밀번호와 2단계 토큰. `Debug`에 값을 내지 않는다.
#[derive(Clone, Default)]
pub struct Credentials {
    pub password: String,
    pub otp: Option<String>,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials").field("password", &"***").field("otp", &self.otp.as_ref().map(|_| "***")).finish()
    }
}

/// 게이트웨이가 알려 준 터널 설정.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TunnelConfig {
    pub addr: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
    pub dns_domains: Vec<String>,
    pub routes: Vec<Ipv4Net>,
    /// `split-tunnel-info negate='1'`: 경로가 "포함"이 아니라 "제외" 목록이다(그 밖 전부 = 0/0).
    pub split_exclude: bool,
    pub ppp: bool,
}

/// 응답 하나.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header_values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.headers.iter().filter(move |(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    /// 세션이 없어져 게이트웨이가 로그인 화면으로 돌려보낸 응답인가(`302 → /remote/login`).
    pub fn is_login_redirect(&self) -> bool {
        matches!(self.status, 301 | 302 | 303 | 307 | 308)
            && self.header_values("location").next().is_some_and(|l| l.split(['?', '#']).next().unwrap_or("").contains("/remote/login"))
    }

    /// 리다이렉트 응답이 가리키는 곳을 오류 문구에 덧붙일 꼬리말로(`" → /remote/login"`). 없으면 빈 문자열.
    /// 쿼리 문자열과 조각은 토큰이 섞일 수 있어 버리고, 길이도 자른다.
    pub fn location_note(&self) -> String {
        let Some(loc) = self.header_values("location").next() else { return String::new() };
        let loc = loc.split(['?', '#']).next().unwrap_or("");
        let loc: String = loc.chars().take(200).collect();
        if loc.is_empty() { String::new() } else { format!(" → Location: {loc}") }
    }

    /// `Set-Cookie`에서 이름이 같은 쿠키 값(빈 값은 지우기이므로 없는 것으로 본다).
    pub fn cookie(&self, name: &str) -> Option<String> {
        self.header_values("set-cookie").find_map(|v| {
            let first = v.split(';').next()?.trim();
            let (k, val) = first.split_once('=')?;
            (k.trim() == name && !val.trim().is_empty()).then(|| val.trim().to_string())
        })
    }
}

/// 게이트웨이 하나.
pub struct Gateway {
    host: String,
    port: u16,
    tls: Arc<ClientConfig>,
}

impl Gateway {
    pub fn new(host: &str, port: u16, tls: Arc<ClientConfig>) -> Gateway {
        Gateway { host: host.to_string(), port, tls }
    }

    pub fn addr(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    fn host_header(&self) -> String {
        let h = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        if self.port == 443 {
            h
        } else {
            format!("{h}:{}", self.port)
        }
    }

    /// 새 TLS 연결.
    pub async fn connect(&self) -> Result<TlsStream<TcpStream>, FortiError> {
        let name = ServerName::try_from(self.host.clone()).map_err(|_| FortiError::Config(format!("게이트웨이 주소가 올바르지 않습니다: {}", self.host)))?;
        let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((self.host.as_str(), self.port)))
            .await
            .map_err(|_| FortiError::Timeout("게이트웨이 TCP 연결"))?
            .map_err(|e| FortiError::Io(format!("게이트웨이 {}에 연결하지 못했습니다: {e}", self.addr())))?;
        let _ = tcp.set_nodelay(true);
        let tls = tokio::time::timeout(CONNECT_TIMEOUT, TlsConnector::from(self.tls.clone()).connect(name, tcp))
            .await
            .map_err(|_| FortiError::Timeout("TLS 핸드셰이크"))?
            .map_err(tls_error)?;
        Ok(tls)
    }

    /// 요청 하나를 새 연결로 보내고 응답을 끝까지 읽는다.
    pub async fn request(&self, method: &str, path: &str, form: Option<&str>, cookie: Option<&str>) -> Result<HttpResponse, FortiError> {
        let mut s = self.connect().await?;
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {USER_AGENT}\r\nAccept: */*\r\nConnection: close\r\n", self.host_header());
        if let Some(c) = cookie {
            req.push_str(&format!("Cookie: {COOKIE}={}\r\n", check_cookie(c)?));
        }
        if let Some(b) = form {
            req.push_str(&format!("Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{b}", b.len()));
        } else {
            req.push_str("\r\n");
        }
        let io = async {
            s.write_all(req.as_bytes()).await?;
            s.flush().await?;
            let mut raw = vec![];
            let mut chunk = [0u8; 16 * 1024];
            loop {
                match s.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(n) => {
                        raw.extend_from_slice(&chunk[..n]);
                        if raw.len() > MAX_BODY + 64 * 1024 {
                            return Err(std::io::Error::other("응답이 너무 큽니다"));
                        }
                        if response_complete(&raw) {
                            break;
                        }
                    }
                    // close_notify 없이 닫는 서버가 많다. 받은 데이터가 있으면 끝으로 본다.
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !raw.is_empty() => break,
                    Err(e) => return Err(e),
                }
            }
            Ok(raw)
        };
        let raw = tokio::time::timeout(HTTP_TIMEOUT, io)
            .await
            .map_err(|_| FortiError::Timeout("게이트웨이 HTTP 응답"))?
            .map_err(|e| FortiError::Io(format!("{path}: {e}")))?;
        parse_response(&raw).ok_or_else(|| FortiError::Http(format!("{path}: HTTP 응답을 읽지 못했습니다")))
    }

    /// 로그인해서 세션 쿠키를 받는다. 다시 시도하지 않는다(거절된 로그인을 되풀이하면 계정이 잠길 수 있다).
    pub async fn login(&self, username: &str, realm: &str, creds: &Credentials) -> Result<String, FortiError> {
        let form = form_urlencoded::Serializer::new(String::new())
            .append_pair("ajax", "1")
            .append_pair("username", username)
            .append_pair("realm", realm)
            .append_pair("credential", &creds.password)
            .finish();
        let r = self.request("POST", "/remote/logincheck", Some(&form), None).await?;
        if let Some(c) = r.cookie(COOKIE) {
            return Ok(c);
        }
        let body = String::from_utf8_lossy(&r.body).to_string();
        let kv = parse_login_reply(&body);
        let wants_token = kv.get("ret").map(String::as_str) == Some("2") || kv.contains_key("tokeninfo");
        if !wants_token {
            return Err(login_refused(r.status));
        }
        let Some(otp) = creds.otp.as_deref().filter(|s| !s.is_empty()) else {
            let msg = kv.get("chal_msg").cloned().unwrap_or_default();
            return Err(FortiError::NeedOtp(msg));
        };
        // 2단계: 받은 세션 값과 토큰을 다시 보낸다.
        let form = {
            let mut ser = form_urlencoded::Serializer::new(String::new());
            ser.append_pair("ajax", "1").append_pair("username", username).append_pair("realm", realm);
            for k in ["reqid", "polid", "grp", "portal", "magic"] {
                if let Some(v) = kv.get(k) {
                    ser.append_pair(k, v);
                }
            }
            ser.append_pair("code", otp).append_pair("code2", "");
            ser.finish()
        };
        let r = self.request("POST", "/remote/logincheck", Some(&form), None).await?;
        match r.cookie(COOKIE) {
            Some(c) => Ok(c),
            None if matches!(r.status, 200 | 401 | 403) => Err(FortiError::OtpRefused),
            None => Err(FortiError::Http(format!("2단계 로그인: HTTP {}", r.status))),
        }
    }

    /// 세션을 등록하고 터널 설정 XML을 받는다. 401·403은 세션이 없어진 것이다([`FortiError::SessionExpired`]).
    pub async fn fetch_config(&self, cookie: &str) -> Result<TunnelConfig, FortiError> {
        // 첫 요청이 세션을 등록한다. 게이트웨이는 XML 전에 이것을 기대한다.
        let r = self.request("GET", "/remote/fortisslvpn", None, Some(cookie)).await?;
        if matches!(r.status, 401 | 403) || r.is_login_redirect() {
            return Err(FortiError::SessionExpired);
        }
        if r.status != 200 {
            tracing::warn!(status = r.status, "fortisslvpn(세션 등록)이 200이 아닌 응답을 줬습니다{}", r.location_note());
        }
        let r = self.request("GET", "/remote/fortisslvpn_xml?dual_stack=1", None, Some(cookie)).await?;
        match r.status {
            200 => {}
            401 | 403 => return Err(FortiError::SessionExpired),
            _ if r.is_login_redirect() => return Err(FortiError::SessionExpired),
            s => return Err(FortiError::Http(format!("fortisslvpn_xml: HTTP {s}{}", r.location_note()))),
        }
        let tc = parse_tunnel_config(&String::from_utf8_lossy(&r.body))?;
        if !tc.ppp {
            return Err(FortiError::NoPpp);
        }
        Ok(tc)
    }

    /// 터널을 연다. 요청 줄 뒤에는 클라이언트가 말할 때까지 게이트웨이는 아무것도 보내지 않는다.
    pub async fn open_tunnel(&self, cookie: &str) -> Result<TlsStream<TcpStream>, FortiError> {
        let mut s = self.connect().await?;
        let req = format!(
            "GET /remote/sslvpn-tunnel HTTP/1.1\r\nHost: {}\r\nUser-Agent: {USER_AGENT}\r\nAccept: */*\r\nPragma: no-cache\r\nCache-Control: no-store, no-cache\r\nCookie: {COOKIE}={}\r\n\r\n",
            self.host_header(),
            check_cookie(cookie)?
        );
        s.write_all(req.as_bytes()).await.map_err(|e| FortiError::Io(format!("터널 요청: {e}")))?;
        s.flush().await.map_err(|e| FortiError::Io(format!("터널 요청: {e}")))?;
        Ok(s)
    }

    /// 세션을 끝낸다(실패해도 무시, 짧게 기다린다).
    pub async fn logout(&self, cookie: &str) {
        let _ = tokio::time::timeout(Duration::from_secs(3), self.request("GET", "/remote/logout", None, Some(cookie))).await;
    }
}

fn tls_error(e: std::io::Error) -> FortiError {
    let s = e.to_string();
    if s.contains(PIN_MISMATCH) {
        FortiError::PinMismatch
    } else {
        FortiError::Tls(s)
    }
}

fn login_refused(status: u16) -> FortiError {
    if matches!(status, 200 | 401 | 403) {
        FortiError::AuthRefused
    } else {
        FortiError::Http(format!("로그인: HTTP {status}"))
    }
}

/// 쿠키 값을 헤더에 넣기 전에 본다(줄바꿈·구분자 주입 방지).
fn check_cookie(c: &str) -> Result<&str, FortiError> {
    if !c.is_empty() && c.bytes().all(|b| (0x21..=0x7e).contains(&b) && b != b';' && b != b',') {
        Ok(c)
    } else {
        Err(FortiError::Http("게이트웨이가 준 세션 쿠키 형식이 이상합니다".into()))
    }
}

/// `ret=2,reqid=..,polid=..,chal_msg=..` 형식. `chal_msg`는 마지막이고 쉼표를 담을 수 있어 나머지를 통째로 읽는다.
pub fn parse_login_reply(body: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let mut rest = body.trim();
    while !rest.is_empty() {
        let (item, next) = if rest.starts_with("chal_msg=") { (rest, "") } else { rest.split_once(',').unwrap_or((rest, "")) };
        if let Some((k, v)) = item.split_once('=') {
            let k = k.trim();
            if !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                out.insert(k.to_string(), v.trim().to_string());
            }
        }
        rest = next;
    }
    out
}

/// 헤더와 본문이 다 왔는가(Content-Length 또는 chunked 끝). 둘 다 없으면 연결이 닫힐 때까지 읽는다.
fn response_complete(raw: &[u8]) -> bool {
    let Some(end) = find(raw, b"\r\n\r\n") else { return false };
    let head = String::from_utf8_lossy(&raw[..end]).to_ascii_lowercase();
    let body = &raw[end + 4..];
    if head.lines().any(|l| l.starts_with("transfer-encoding:") && l.contains("chunked")) {
        return decode_chunked(body).is_some();
    }
    if let Some(n) = head.lines().find_map(|l| l.strip_prefix("content-length:").and_then(|v| v.trim().parse::<usize>().ok())) {
        return body.len() >= n;
    }
    false
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

/// chunked 본문 전체. 끝(0 크기 조각)이 아직 안 왔으면 `None`.
fn decode_chunked(mut b: &[u8]) -> Option<Vec<u8>> {
    let mut out = vec![];
    loop {
        let line_end = find(b, b"\r\n")?;
        let size_str = std::str::from_utf8(&b[..line_end]).ok()?;
        let size = usize::from_str_radix(size_str.split(';').next()?.trim(), 16).ok()?;
        b = &b[line_end + 2..];
        if size == 0 {
            return Some(out);
        }
        if b.len() < size + 2 {
            return None;
        }
        out.extend_from_slice(&b[..size]);
        b = &b[size + 2..];
    }
}

/// HTTP/1.x 응답을 읽는다.
pub fn parse_response(raw: &[u8]) -> Option<HttpResponse> {
    let end = find(raw, b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..end]).ok()?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next()?;
    let mut parts = status_line.splitn(3, ' ');
    if !parts.next()?.starts_with("HTTP/1.") {
        return None;
    }
    let status: u16 = parts.next()?.parse().ok()?;
    let headers: Vec<(String, String)> = lines.filter_map(|l| l.split_once(':').map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))).collect();
    let rest = &raw[end + 4..];
    let chunked = headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked"));
    let len = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("content-length")).and_then(|(_, v)| v.parse::<usize>().ok());
    let mut body = if chunked {
        decode_chunked(rest)?
    } else if let Some(n) = len {
        rest.get(..n)?.to_vec()
    } else {
        rest.to_vec()
    };
    body.truncate(MAX_BODY);
    Some(HttpResponse { status, headers, body })
}

/// 점 표기 넷마스크를 접두사 길이로. 1이 이어지지 않으면 접두사가 아니다.
pub fn mask_bits(mask: &str) -> Option<u8> {
    let m: Ipv4Addr = mask.trim().parse().ok()?;
    let v = u32::from(m);
    let ones = v.leading_ones();
    (v.checked_shl(ones).unwrap_or(0) == 0).then_some(ones as u8)
}

/// `/remote/fortisslvpn_xml` 응답.
pub fn parse_tunnel_config(xml: &str) -> Result<TunnelConfig, FortiError> {
    let doc = roxmltree::Document::parse(xml.trim_start_matches('\u{feff}')).map_err(|e| FortiError::Http(format!("터널 설정 XML을 읽지 못했습니다: {e}")))?;
    let mut tc = TunnelConfig::default();
    for n in doc.descendants().filter(|n| n.has_tag_name("tunnel-method")) {
        if n.attribute("value") == Some("ppp") {
            tc.ppp = true;
        }
    }
    let Some(v4) = doc.descendants().find(|n| n.has_tag_name("ipv4")) else { return Ok(tc) };
    for n in v4.descendants() {
        match n.tag_name().name() {
            "assigned-addr" => {
                if let Some(a) = n.attribute("ipv4") {
                    let ip: Ipv4Addr = a.trim().parse().map_err(|_| FortiError::Http(format!("게이트웨이가 준 주소 {a:?}가 IPv4가 아닙니다")))?;
                    tc.addr = Some(ip);
                }
            }
            "dns" => {
                if let Some(ip) = n.attribute("ip").and_then(|s| s.trim().parse::<Ipv4Addr>().ok()) {
                    if !tc.dns.contains(&ip) {
                        tc.dns.push(ip);
                    }
                }
                if let Some(d) = n.attribute("domain") {
                    push_domains(&mut tc.dns_domains, d);
                }
            }
            "dns-suffix" => {
                if let Some(d) = n.attribute("domain").or(n.text()) {
                    push_domains(&mut tc.dns_domains, d);
                }
            }
            "split-tunnel-info" => {
                if matches!(n.attribute("negate"), Some("1") | Some("true")) {
                    tc.split_exclude = true;
                }
            }
            "addr" if n.parent().is_some_and(|p| p.has_tag_name("split-tunnel-info")) => {
                let ip = n.attribute("ip").and_then(|s| s.trim().parse::<Ipv4Addr>().ok());
                let bits = n.attribute("mask").and_then(mask_bits);
                if let (Some(ip), Some(bits)) = (ip, bits) {
                    if let Ok(net) = Ipv4Net::new(ip, bits) {
                        let net = net.trunc();
                        if !tc.routes.contains(&net) {
                            tc.routes.push(net);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(tc)
}

/// 도메인 목록(`;`, `,`, 공백으로 나뉨). 소문자, 앞뒤 점 없이.
fn push_domains(out: &mut Vec<String>, s: &str) {
    for d in s.split([';', ',', ' ']) {
        let d = d.trim().trim_matches('.').to_ascii_lowercase();
        if !d.is_empty() && d.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.') && !out.contains(&d) {
            out.push(d);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_redirect_means_session_expired() {
        let r = parse_response(b"HTTP/1.1 302 Found\r\nLocation: /remote/login?lang=en\r\nContent-Length: 0\r\n\r\n").unwrap();
        assert!(r.is_login_redirect());
        let r = parse_response(b"HTTP/1.1 302 Found\r\nLocation: /other\r\nContent-Length: 0\r\n\r\n").unwrap();
        assert!(!r.is_login_redirect());
        let r = parse_response(b"HTTP/1.1 200 OK\r\nLocation: /remote/login\r\nContent-Length: 0\r\n\r\n").unwrap();
        assert!(!r.is_login_redirect());
    }

    #[test]
    fn location_note_drops_query_and_handles_missing() {
        let r = parse_response(b"HTTP/1.1 302 Found\r\nLocation: /remote/login?lang=en&token=abc#x\r\nContent-Length: 0\r\n\r\n").unwrap();
        assert_eq!(r.location_note(), " → Location: /remote/login");
        let r = parse_response(b"HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n").unwrap();
        assert_eq!(r.location_note(), "");
    }

    #[test]
    fn tunnel_config_xml() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<sslvpn-tunnel ver="2" dtls="1" patch="1">
  <dtls-config ver="2" heartbeat-interval="10" heartbeat-fail-count="10" heartbeat-idle-timeout="10" client-hello-timeout="10"/>
  <tunnel-method value="ppp"/><tunnel-method value="tun"/>
  <fos platform="FGT" major="7" minor="2" patch="5" build="1517" branch="1517"/>
  <client-config save-password="off" keep-alive="on" auto-connect="off"/>
  <ipv4>
    <dns ip="10.10.0.53"/><dns ip="10.10.0.54" domain="corp.example"/><dns ip="10.10.0.53"/>
    <dns-suffix>Corp.Example;lab.example.</dns-suffix>
    <assigned-addr ipv4="10.212.134.7"/>
    <split-tunnel-info>
      <addr ip="10.10.0.0" mask="255.255.0.0"/>
      <addr ip="192.168.7.9" mask="255.255.255.0"/>
      <addr ip="172.16.0.0" mask="255.0.255.0"/>
      <addr ip="bogus" mask="255.255.255.0"/>
    </split-tunnel-info>
  </ipv4>
  <ipv6><assigned-addr ipv6="fdff:ffff::1" prefix-len="120"/></ipv6>
  <idle-timeout val="3600"/><auth-timeout val="28800"/>
</sslvpn-tunnel>"#;
        let tc = parse_tunnel_config(xml).unwrap();
        assert!(tc.ppp);
        assert_eq!(tc.addr, Some(Ipv4Addr::new(10, 212, 134, 7)));
        assert_eq!(tc.dns, vec![Ipv4Addr::new(10, 10, 0, 53), Ipv4Addr::new(10, 10, 0, 54)]);
        assert_eq!(tc.dns_domains, vec!["corp.example".to_string(), "lab.example".to_string()]);
        assert_eq!(tc.routes, vec!["10.10.0.0/16".parse::<Ipv4Net>().unwrap(), "192.168.7.0/24".parse().unwrap()]);
        assert!(!tc.split_exclude);

        // 터널 방식에 ppp가 없거나 split이 "제외" 목록인 경우.
        let tc = parse_tunnel_config("<sslvpn-tunnel><tunnel-method value='tun'/><ipv4><split-tunnel-info negate='1'><addr ip='10.0.0.0' mask='255.0.0.0'/></split-tunnel-info></ipv4></sslvpn-tunnel>").unwrap();
        assert!(!tc.ppp);
        assert!(tc.split_exclude);
        assert!(parse_tunnel_config("<not xml").is_err());
        assert!(parse_tunnel_config("<a><ipv4><assigned-addr ipv4='fd00::1'/></ipv4></a>").is_err());
    }

    #[test]
    fn masks() {
        assert_eq!(mask_bits("255.255.255.0"), Some(24));
        assert_eq!(mask_bits("255.255.255.255"), Some(32));
        assert_eq!(mask_bits("0.0.0.0"), Some(0));
        assert_eq!(mask_bits("255.254.0.0"), Some(15));
        assert_eq!(mask_bits("255.0.255.0"), None);
        assert_eq!(mask_bits("nope"), None);
    }

    #[test]
    fn login_reply() {
        let kv = parse_login_reply("ret=2,reqid=12345,polid=1-1-9,grp=vpn,portal=full,magic=1-abc,tokeninfo=ftm_push,chal_msg=Please enter, your code");
        assert_eq!(kv["ret"], "2");
        assert_eq!(kv["reqid"], "12345");
        assert_eq!(kv["tokeninfo"], "ftm_push");
        assert_eq!(kv["chal_msg"], "Please enter, your code");
        assert!(parse_login_reply("<html>").is_empty());
        assert_eq!(parse_login_reply("ret=0")["ret"], "0");
    }

    #[test]
    fn http_parse() {
        let r = parse_response(b"HTTP/1.1 200 OK\r\nSet-Cookie: SVPNCOOKIE=abc123; path=/; secure; httponly\r\nSet-Cookie: other=1\r\nContent-Length: 5\r\n\r\nhelloEXTRA").unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"hello");
        assert_eq!(r.cookie("SVPNCOOKIE").as_deref(), Some("abc123"));
        assert_eq!(r.cookie("nope"), None);
        // 빈 쿠키는 지우기다.
        let r = parse_response(b"HTTP/1.1 200 OK\r\nSet-Cookie: SVPNCOOKIE=; path=/\r\n\r\nret=0").unwrap();
        assert_eq!(r.cookie("SVPNCOOKIE"), None);
        assert_eq!(r.body, b"ret=0");
        let raw = b"HTTP/1.1 403 Forbidden\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x=1\r\nde\r\n0\r\n\r\n";
        assert!(response_complete(raw));
        assert!(!response_complete(&raw[..raw.len() - 7]));
        let r = parse_response(raw).unwrap();
        assert_eq!((r.status, r.body.as_slice()), (403, &b"abcde"[..]));
        assert!(parse_response(b"garbage\r\n\r\n").is_none());
        assert!(response_complete(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"));
        assert!(!response_complete(b"HTTP/1.1 200 OK\r\n\r\nbody until close"));
        assert!(check_cookie("ab\r\nX: 1").is_err());
        assert!(check_cookie("a;b").is_err());
        assert!(check_cookie("Zm9v+/=").is_ok());
    }

    #[test]
    fn credentials_debug_hides_values() {
        let c = Credentials { password: "hunter2".into(), otp: Some("123456".into()) };
        let s = format!("{c:?}");
        assert!(!s.contains("hunter2") && !s.contains("123456"));
    }
}
