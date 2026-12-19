//! 로그인과 터널 요청에 쓰는 최소 HTTP/1.1 클라이언트(TLS 위).
//!
//! - 로그인 POST는 요청마다 TLS 연결을 새로 열고 `Connection: close`로 닫는다(연결 재사용 없음).
//! - 응답 본문은 `Content-Length`, `chunked`, 닫힐 때까지 세 방식을 읽고, 1MiB로 자른다.
//! - `CONNECT /CSCOSSLC/tunnel`은 머리말 뒤에 남은 바이트를 CSTP 스트림의 시작으로 돌려준다.
//! - 쿠키는 이름=값만 기억한다(속성 무시, 같은 게이트웨이에만 보낸다).

use crate::tls::{classify_io, client_config, Trust};
use crate::AcError;
use rustls::pki_types::ServerName;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

const MAX_HEAD: usize = 64 * 1024;
const MAX_BODY: usize = 1 << 20;

/// 게이트웨이 주소.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    pub host: String,
    pub port: u16,
    /// `/`로 시작하는 경로(그룹 URL). 보통 `/`.
    pub path: String,
}

impl Server {
    /// `https://host[:port][/path]` 또는 `host[:port][/path]`. `http://`는 받지 않는다.
    pub fn parse(s: &str) -> Result<Server, AcError> {
        let s = s.trim();
        let rest = if let Some(r) = s.strip_prefix("https://") {
            r
        } else if s.contains("://") {
            return Err(AcError::Config("게이트웨이 주소는 https만 씁니다".into()));
        } else {
            s
        };
        let (hostport, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let (host, port) = if let Some(r) = hostport.strip_prefix('[') {
            let end = r.find(']').ok_or_else(|| AcError::Config("IPv6 주소의 ']'가 없습니다".into()))?;
            let port = r[end + 1..].strip_prefix(':').map(|p| p.parse::<u16>()).transpose().map_err(|_| AcError::Config("포트가 올바르지 않습니다".into()))?;
            (r[..end].to_string(), port)
        } else {
            match hostport.rsplit_once(':') {
                Some((h, p)) => (h.to_string(), Some(p.parse::<u16>().map_err(|_| AcError::Config("포트가 올바르지 않습니다".into()))?)),
                None => (hostport.to_string(), None),
            }
        };
        let host_ok = !host.is_empty() && host.len() <= 253 && host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'_'));
        if !host_ok {
            return Err(AcError::Config(format!("게이트웨이 이름이 올바르지 않습니다: {host:?}")));
        }
        let path_ok = path.len() <= 256 && !path.contains("..") && path.bytes().all(|b| b.is_ascii_graphic() && !matches!(b, b'?' | b'#' | b'"' | b'<' | b'>' | b'\\'));
        if !path_ok {
            return Err(AcError::Config(format!("게이트웨이 경로가 올바르지 않습니다: {path:?}")));
        }
        Ok(Server { host: host.to_ascii_lowercase(), port: port.unwrap_or(443), path: path.to_string() })
    }

    fn host_header(&self) -> String {
        let h = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        if self.port == 443 {
            h
        } else {
            format!("{h}:{}", self.port)
        }
    }

    /// 로그인 시작 주소(XML의 `group-access`).
    pub fn url(&self) -> String {
        format!("https://{}{}", self.host_header(), self.path)
    }

    /// 양식 `action`을 이 게이트웨이의 경로로 푼다. 다른 호스트로 가는 주소는 받지 않는다.
    pub fn resolve_action(&self, action: &str) -> Result<String, AcError> {
        let a = action.trim();
        if a.is_empty() {
            return Ok(self.path.clone());
        }
        let path = if let Some(rest) = a.strip_prefix("https://") {
            let (hp, p) = match rest.find('/') {
                Some(i) => (&rest[..i], &rest[i..]),
                None => (rest, "/"),
            };
            if !hp.eq_ignore_ascii_case(&self.host_header()) && !hp.eq_ignore_ascii_case(&format!("{}:{}", self.host, self.port)) {
                return Err(AcError::NotAnyConnect(format!("다른 호스트로 보내는 양식입니다: {hp}")));
            }
            p.to_string()
        } else if a.starts_with('/') {
            a.to_string()
        } else if a.contains("://") {
            return Err(AcError::NotAnyConnect("https가 아닌 양식 주소입니다".into()));
        } else {
            let base = &self.path[..self.path.rfind('/').map(|i| i + 1).unwrap_or(0)];
            format!("{base}{a}")
        };
        if path.bytes().any(|b| !b.is_ascii_graphic()) {
            return Err(AcError::NotAnyConnect("양식 주소가 올바르지 않습니다".into()));
        }
        Ok(path)
    }
}

/// 받은 응답.
#[derive(Clone)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
    pub fn header_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.headers.iter().filter(move |(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

/// 이름=값 쿠키 모음.
#[derive(Clone, Default)]
pub struct Cookies(Vec<(String, String)>);

impl std::fmt::Debug for Cookies {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.0.iter().map(|(n, _)| n)).finish()
    }
}

impl Cookies {
    pub fn absorb(&mut self, r: &Response) {
        for v in r.header_all("set-cookie") {
            let first = v.split(';').next().unwrap_or("");
            let Some((n, val)) = first.split_once('=') else { continue };
            let (n, val) = (n.trim(), val.trim());
            if n.is_empty() || !n.bytes().all(|b| b.is_ascii_graphic()) || !val.bytes().all(|b| b.is_ascii_graphic()) {
                continue;
            }
            self.0.retain(|(x, _)| x != n);
            // 빈 값은 지우기다.
            if !val.is_empty() {
                self.0.push((n.to_string(), val.to_string()));
            }
        }
    }
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }
    pub fn header(&self) -> Option<String> {
        (!self.0.is_empty()).then(|| self.0.iter().map(|(n, v)| format!("{n}={v}")).collect::<Vec<_>>().join("; "))
    }
}

/// 연결 정보.
#[derive(Clone)]
pub struct Client {
    pub server: Server,
    pub trust: Trust,
    pub timeout: Duration,
}

pub type Stream = TlsStream<TcpStream>;

impl Client {
    /// TLS 연결을 연다. 연결한 게이트웨이 주소도 돌려준다(규칙표에서 그 주소를 뺀다).
    pub async fn connect(&self) -> Result<(Stream, SocketAddr), AcError> {
        let cfg = client_config(&self.trust)?;
        let name = ServerName::try_from(self.server.host.clone()).map_err(|_| AcError::Config(format!("게이트웨이 이름이 올바르지 않습니다: {}", self.server.host)))?;
        let fut = async {
            let tcp = TcpStream::connect((self.server.host.as_str(), self.server.port)).await.map_err(|e| AcError::Transient(format!("{}:{} 연결 실패: {e}", self.server.host, self.server.port)))?;
            let _ = tcp.set_nodelay(true);
            let peer = tcp.peer_addr().map_err(|e| AcError::Transient(e.to_string()))?;
            let tls = TlsConnector::from(cfg).connect(name, tcp).await.map_err(|e| classify_io(e, &self.trust))?;
            Ok((tls, peer))
        };
        tokio::time::timeout(self.timeout, fut).await.map_err(|_| AcError::Transient("게이트웨이 연결 시간 초과".into()))?
    }

    /// XML 로그인 POST 하나.
    pub async fn post_xml(&self, path: &str, body: &str, cookies: &Cookies) -> Result<Response, AcError> {
        let fut = async {
            let (mut s, _) = self.connect().await?;
            let mut req = format!(
                "POST {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nContent-Type: application/xml; charset=utf-8\r\nX-Transcend-Version: 1\r\nX-Aggregate-Auth: 1\r\nX-AnyConnect-Platform: {}\r\nConnection: close\r\nContent-Length: {}\r\n",
                self.server.host_header(),
                crate::auth::USER_AGENT,
                platform_name(),
                body.len()
            );
            if let Some(c) = cookies.header() {
                req.push_str(&format!("Cookie: {c}\r\n"));
            }
            req.push_str("\r\n");
            req.push_str(body);
            s.write_all(req.as_bytes()).await.map_err(io_err)?;
            s.flush().await.map_err(io_err)?;
            let (resp, rest) = read_head(&mut s).await?;
            let body = read_body(&mut s, &resp, rest).await?;
            let _ = s.shutdown().await;
            Ok(Response { body, ..resp })
        };
        tokio::time::timeout(self.timeout * 2, fut).await.map_err(|_| AcError::Transient("로그인 응답 시간 초과".into()))?
    }

    /// `CONNECT /CSCOSSLC/tunnel`. 성공하면 (연결, 게이트웨이 주소, 응답 머리말, 머리말 뒤에 이미 받은 바이트).
    pub async fn open_tunnel(&self, cookie: &str, mtu: u16) -> Result<(Stream, SocketAddr, Response, Vec<u8>), AcError> {
        let fut = async {
            let (mut s, peer) = self.connect().await?;
            let req = format!(
                "CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nCookie: webvpn={cookie}\r\nX-CSTP-Version: 1\r\nX-CSTP-Hostname: sumunjang\r\nX-CSTP-MTU: {mtu}\r\nX-CSTP-Base-MTU: {}\r\nX-CSTP-Address-Type: IPv4\r\nX-CSTP-Protocol: Copyright (c) 2004 Cisco Systems, Inc.\r\n\r\n",
                self.server.host_header(),
                crate::auth::USER_AGENT,
                mtu.max(1280).saturating_add(100).min(1500),
            );
            s.write_all(req.as_bytes()).await.map_err(io_err)?;
            s.flush().await.map_err(io_err)?;
            let (resp, rest) = read_head(&mut s).await?;
            match resp.status {
                200 => Ok((s, peer, resp, rest)),
                401 | 403 => Err(AcError::SessionExpired(format!("게이트웨이가 터널을 거절했습니다(HTTP {})", resp.status))),
                n => Err(AcError::Transient(format!("게이트웨이가 터널을 거절했습니다(HTTP {n})"))),
            }
        };
        tokio::time::timeout(self.timeout * 2, fut).await.map_err(|_| AcError::Transient("터널 응답 시간 초과".into()))?
    }
}

fn platform_name() -> &'static str {
    if cfg!(windows) {
        "win"
    } else if cfg!(target_os = "macos") {
        "mac-intel"
    } else {
        "linux-64"
    }
}

fn io_err(e: std::io::Error) -> AcError {
    AcError::Transient(format!("게이트웨이와 주고받기 실패: {e}"))
}

/// 머리말을 읽는다. (머리말만 든 응답, 머리말 뒤에 이미 읽은 바이트)
pub async fn read_head<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> Result<(Response, Vec<u8>), AcError> {
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    loop {
        let n = r.read(&mut chunk).await.map_err(io_err)?;
        if n == 0 {
            return Err(AcError::Transient("게이트웨이가 응답 중에 연결을 닫았습니다".into()));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(parsed) = parse_head(&buf)? {
            return Ok(parsed);
        }
        if buf.len() > MAX_HEAD {
            return Err(AcError::NotAnyConnect("응답 머리말이 너무 깁니다".into()));
        }
    }
}

/// 머리말 해석(순수). 아직 다 오지 않았으면 `None`.
pub fn parse_head(buf: &[u8]) -> Result<Option<(Response, Vec<u8>)>, AcError> {
    let mut hs = [httparse::EMPTY_HEADER; 96];
    let mut resp = httparse::Response::new(&mut hs);
    match resp.parse(buf) {
        Ok(httparse::Status::Complete(n)) => {
            let headers = resp
                .headers
                .iter()
                .map(|h| (h.name.to_string(), String::from_utf8_lossy(h.value).trim().to_string()))
                .collect();
            Ok(Some((Response { status: resp.code.unwrap_or(0), headers, body: vec![] }, buf[n..].to_vec())))
        }
        Ok(httparse::Status::Partial) => Ok(None),
        Err(e) => Err(AcError::NotAnyConnect(format!("HTTP 응답이 아닙니다({e})"))),
    }
}

async fn read_body<R: tokio::io::AsyncRead + Unpin>(r: &mut R, head: &Response, mut have: Vec<u8>) -> Result<Vec<u8>, AcError> {
    let chunked = head.header("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let length = head.header("content-length").and_then(|v| v.parse::<usize>().ok());
    if let Some(n) = length.filter(|_| !chunked) {
        if n > MAX_BODY {
            return Err(AcError::NotAnyConnect("응답이 너무 깁니다".into()));
        }
        while have.len() < n {
            let mut c = vec![0u8; (n - have.len()).min(16 * 1024)];
            let k = r.read(&mut c).await.map_err(io_err)?;
            if k == 0 {
                return Err(AcError::Transient("응답 본문이 잘렸습니다".into()));
            }
            have.extend_from_slice(&c[..k]);
        }
        have.truncate(n);
        return Ok(have);
    }
    // chunked이거나 길이가 없으면 닫힐 때까지 읽는다(Connection: close를 보냈다).
    let mut c = [0u8; 16 * 1024];
    loop {
        let k = match r.read(&mut c).await {
            Ok(k) => k,
            // 일부 서버는 close_notify 없이 닫는다. 받은 데까지 쓴다.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => 0,
            Err(e) => return Err(io_err(e)),
        };
        if k == 0 {
            break;
        }
        have.extend_from_slice(&c[..k]);
        if have.len() > MAX_BODY * 2 {
            return Err(AcError::NotAnyConnect("응답이 너무 깁니다".into()));
        }
    }
    if chunked {
        decode_chunked(&have)
    } else {
        have.truncate(MAX_BODY);
        Ok(have)
    }
}

/// `chunked` 본문 풀기(순수).
pub fn decode_chunked(mut b: &[u8]) -> Result<Vec<u8>, AcError> {
    let bad = || AcError::NotAnyConnect("chunked 본문이 올바르지 않습니다".into());
    let mut out = vec![];
    loop {
        let line_end = b.windows(2).position(|w| w == b"\r\n").ok_or_else(bad)?;
        let size_s = std::str::from_utf8(&b[..line_end]).map_err(|_| bad())?;
        let size = usize::from_str_radix(size_s.split(';').next().unwrap_or("").trim(), 16).map_err(|_| bad())?;
        b = &b[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        if b.len() < size + 2 || out.len() + size > MAX_BODY {
            return Err(bad());
        }
        out.extend_from_slice(&b[..size]);
        b = &b[size + 2..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_addresses() {
        let s = Server::parse("https://VPN.example.com").unwrap();
        assert_eq!(s, Server { host: "vpn.example.com".into(), port: 443, path: "/".into() });
        assert_eq!(s.url(), "https://vpn.example.com/");
        let s = Server::parse("vpn.example.com:8443/staff").unwrap();
        assert_eq!((s.port, s.path.as_str()), (8443, "/staff"));
        assert_eq!(s.url(), "https://vpn.example.com:8443/staff");
        let s = Server::parse("[fd00::1]:4443").unwrap();
        assert_eq!((s.host.as_str(), s.port), ("fd00::1", 4443));
        assert_eq!(s.url(), "https://[fd00::1]:4443/");
        for bad in ["http://vpn.example.com", "ftp://x", "", "vpn example", "vpn:abc", "x/../etc", "x/a?b", "[fd00::1"] {
            assert!(Server::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn form_actions_stay_on_the_gateway() {
        let s = Server::parse("vpn.example.com/staff/login").unwrap();
        assert_eq!(s.resolve_action("").unwrap(), "/staff/login");
        assert_eq!(s.resolve_action("/auth").unwrap(), "/auth");
        assert_eq!(s.resolve_action("next").unwrap(), "/staff/next");
        assert_eq!(s.resolve_action("https://vpn.example.com/a").unwrap(), "/a");
        assert_eq!(s.resolve_action("https://vpn.example.com:443/a").unwrap(), "/a");
        assert!(s.resolve_action("https://evil.example/a").is_err());
        assert!(s.resolve_action("http://vpn.example.com/a").is_err());
    }

    #[test]
    fn heads_bodies_and_cookies() {
        let raw = b"HTTP/1.1 200 OK\r\nX-CSTP-DNS: 10.0.0.53\r\nx-cstp-dns: 10.0.0.54\r\nSet-Cookie: webvpn=ABC; path=/; Secure\r\nSet-Cookie: webvpnc=; expires=Thu\r\n\r\nSTF\x01";
        let (r, rest) = parse_head(raw).unwrap().unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.header_all("X-Cstp-Dns").collect::<Vec<_>>(), vec!["10.0.0.53", "10.0.0.54"]);
        assert_eq!(rest, b"STF\x01");
        assert!(parse_head(b"HTTP/1.1 200 OK\r\nA: b\r\n").unwrap().is_none());
        assert!(parse_head(b"\x00\x01garbage\r\n\r\n").is_err());
        let mut c = Cookies::default();
        c.absorb(&r);
        assert_eq!(c.get("webvpn"), Some("ABC"));
        assert_eq!(c.header().unwrap(), "webvpn=ABC");
        assert!(!format!("{c:?}").contains("ABC"), "쿠키 값은 로그에 남기지 않는다");
        assert_eq!(decode_chunked(b"5\r\nhello\r\n6;x=1\r\n world\r\n0\r\n\r\n").unwrap(), b"hello world");
        assert!(decode_chunked(b"zz\r\n").is_err());
        assert!(decode_chunked(b"10\r\nshort\r\n").is_err());
    }
}
