//! 브라우저 SSO 로그인(OAuth 2.0 authorization code + PKCE S256, RFC 7636 / RFC 8252 루프백).
//!
//! 1. [`Pkce::new`]로 verifier/challenge, [`random_state`]로 state를 만든다.
//! 2. `127.0.0.1:<redirect_port>`에 [`CallbackServer`]를 띄우고 [`authorize_url`]을 기본 브라우저로 연다.
//! 3. 콜백의 `state`가 같을 때만 `code`를 받는다. 다른 경로·다른 state는 거절한다.
//! 4. [`TokenClient::exchange_code`]로 토큰을 받고 [`SsoSession`]을 금고에 둔다(평문 파일 없음).
//!
//! 앱이 쥐는 것은 사용자 SSO 세션뿐이다. 기기 등록은 access token을 `mesh-agent`에 넘겨 agent가 한다.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// 금고 서비스 이름과 키.
pub const VAULT_SERVICE: &str = "com.konnacoffe.sumunjang";
pub const VAULT_KEY: &str = "sso_session";
/// 브라우저 로그인을 기다리는 최대 시간.
pub const LOGIN_TIMEOUT: Duration = Duration::from_secs(300);
/// 만료까지 이만큼 남으면 미리 갱신한다.
const REFRESH_MARGIN_SECS: u64 = 60;

#[derive(Debug, thiserror::Error)]
pub enum SsoError {
    #[error("로그인 콜백 포트 {0}을(를) 열 수 없습니다: {1}")]
    Bind(u16, String),
    #[error("로그인 시간이 지났습니다")]
    Timeout,
    #[error("로그인을 취소했습니다")]
    Canceled,
    #[error("서버가 로그인을 거절했습니다: {0}")]
    Denied(String),
    #[error("로그인 응답이 올바르지 않습니다: {0}")]
    BadCallback(String),
    #[error("토큰 요청 실패: {0}")]
    Token(String),
    #[error("다시 로그인해야 합니다")]
    NeedLogin,
    #[error("서버에 연결할 수 없습니다: {0}")]
    Network(String),
    #[error(transparent)]
    Vault(#[from] mesh_vault::VaultError),
}

fn b64(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    rand::thread_rng().fill_bytes(&mut b);
    b
}

/// PKCE 쌍. verifier는 32바이트 난수(base64url 43자), challenge = BASE64URL(SHA256(verifier)).
#[derive(Clone)]
pub struct Pkce {
    pub verifier: String,
    pub challenge: String,
}

impl Pkce {
    pub fn new() -> Self {
        Self::from_verifier(b64(&random_bytes::<32>()))
    }
    pub fn from_verifier(verifier: String) -> Self {
        let challenge = b64(&Sha256::digest(verifier.as_bytes()));
        Self { verifier, challenge }
    }
}

impl Default for Pkce {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for Pkce {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pkce").field("challenge", &self.challenge).finish_non_exhaustive()
    }
}

pub fn random_state() -> String {
    b64(&random_bytes::<16>())
}

pub fn redirect_uri(port: u16) -> String {
    format!("http://127.0.0.1:{port}/callback")
}

fn enc(s: &str) -> String {
    // RFC 3986 unreserved 밖은 모두 %XX.
    let mut o = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

pub fn authorize_url(server: &str, client_id: &str, redirect_uri: &str, state: &str, pkce: &Pkce) -> String {
    format!(
        "{server}/oauth2/v1/authorize?response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&code_challenge={}&code_challenge_method=S256",
        enc(client_id),
        enc(redirect_uri),
        enc("openid profile email offline_access"),
        enc(state),
        enc(&pkce.challenge),
    )
}

fn pct_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let h = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
                out.push(u8::from_str_radix(h, 16).ok()?);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

/// 콜백 요청 줄(`GET /callback?code=..&state=.. HTTP/1.1`)을 해석한다.
/// `Ok(None)`: 콜백이 아닌 요청(파비콘 등) — 무시하고 계속 기다린다.
pub fn parse_callback(request_line: &str, expected_state: &str) -> Result<Option<String>, SsoError> {
    let mut parts = request_line.split_whitespace();
    let (Some("GET"), Some(target)) = (parts.next(), parts.next()) else {
        return Ok(None);
    };
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if path != "/callback" {
        return Ok(None);
    }
    let mut code = None;
    let mut state = None;
    let mut error = None;
    let mut error_desc = None;
    for kv in query.split('&').filter(|s| !s.is_empty()) {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        let v = pct_decode(v).ok_or_else(|| SsoError::BadCallback("인코딩".into()))?;
        match k {
            "code" => code = Some(v),
            "state" => state = Some(v),
            "error" => error = Some(v),
            "error_description" => error_desc = Some(v),
            _ => {}
        }
    }
    // state가 맞지 않으면 오류 응답이라도 믿지 않는다(CSRF·다른 탭의 응답).
    if state.as_deref() != Some(expected_state) {
        return Err(SsoError::BadCallback("state가 일치하지 않습니다".into()));
    }
    if let Some(e) = error {
        return Err(SsoError::Denied(error_desc.map(|d| format!("{e}: {d}")).unwrap_or(e)));
    }
    match code {
        Some(c) if !c.is_empty() => Ok(Some(c)),
        _ => Err(SsoError::BadCallback("code가 없습니다".into())),
    }
}

const DONE_PAGE: &str = "<!doctype html><html lang=\"ko\"><meta charset=\"utf-8\"><title>Sumunjang</title>\
<body style=\"font-family:system-ui,sans-serif;padding:48px\"><h1>로그인을 마쳤습니다</h1>\
<p>이 창을 닫고 sumunjang-app으로 돌아가세요.</p></body></html>";
const FAIL_PAGE: &str = "<!doctype html><html lang=\"ko\"><meta charset=\"utf-8\"><title>Sumunjang</title>\
<body style=\"font-family:system-ui,sans-serif;padding:48px\"><h1>로그인하지 못했습니다</h1>\
<p>sumunjang-app에서 다시 시도하세요.</p></body></html>";

/// 루프백 콜백 서버. 127.0.0.1에만 묶는다.
pub struct CallbackServer {
    listener: TcpListener,
    port: u16,
}

impl CallbackServer {
    pub async fn bind(port: u16) -> Result<Self, SsoError> {
        let listener = TcpListener::bind(("127.0.0.1", port)).await.map_err(|e| SsoError::Bind(port, e.to_string()))?;
        let port = listener.local_addr().map_err(|e| SsoError::Bind(port, e.to_string()))?.port();
        Ok(Self { listener, port })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// 맞는 콜백 하나를 받을 때까지 기다린다. `cancel`이 끝나면 [`SsoError::Canceled`].
    pub async fn wait(self, expected_state: &str, timeout: Duration, cancel: impl std::future::Future<Output = ()>) -> Result<String, SsoError> {
        let accept_loop = async {
            loop {
                let Ok((mut sock, _)) = self.listener.accept().await else { continue };
                let mut buf = vec![0u8; 8192];
                let mut n = 0;
                // 요청 줄과 헤더 끝까지(최대 8KiB, 5초).
                let read = tokio::time::timeout(Duration::from_secs(5), async {
                    while n < buf.len() {
                        match sock.read(&mut buf[n..]).await {
                            Ok(0) | Err(_) => break,
                            Ok(k) => {
                                n += k;
                                if buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                                    break;
                                }
                            }
                        }
                    }
                })
                .await;
                if read.is_err() {
                    continue;
                }
                let text = String::from_utf8_lossy(&buf[..n]);
                let line = text.lines().next().unwrap_or("");
                let result = parse_callback(line, expected_state);
                let (status, body) = match &result {
                    Ok(Some(_)) => ("200 OK", DONE_PAGE),
                    Ok(None) => ("404 Not Found", ""),
                    Err(_) => ("400 Bad Request", FAIL_PAGE),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
                match result {
                    Ok(None) => continue,
                    // state가 틀린 요청은 다른 곳에서 온 것일 수 있으니 무시하고 계속 기다린다.
                    Err(SsoError::BadCallback(ref m)) if m.contains("state") => continue,
                    other => return other.map(|c| c.unwrap_or_default()),
                }
            }
        };
        tokio::select! {
            r = accept_loop => r,
            _ = tokio::time::sleep(timeout) => Err(SsoError::Timeout),
            _ = cancel => Err(SsoError::Canceled),
        }
    }
}

/// 금고에 두는 SSO 세션.
#[derive(Clone, Serialize, Deserialize, PartialEq)]
pub struct SsoSession {
    pub server_url: String,
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: String,
    /// 유닉스 초.
    pub expires_at: u64,
    /// 서버가 준 사용자 정보(`sub`, `username`, `name`, `email` …).
    #[serde(default)]
    pub user: serde_json::Value,
}

impl std::fmt::Debug for SsoSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SsoSession")
            .field("server_url", &self.server_url)
            .field("expires_at", &self.expires_at)
            .field("has_refresh", &!self.refresh_token.is_empty())
            .finish_non_exhaustive()
    }
}

pub fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl SsoSession {
    pub fn needs_refresh(&self, now: u64) -> bool {
        self.expires_at <= now + REFRESH_MARGIN_SECS
    }

    /// 화면에 보일 사용자 이름.
    pub fn display_name(&self) -> String {
        for k in ["name", "username", "email", "sub"] {
            if let Some(s) = self.user.get(k).and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                return s.to_string();
            }
        }
        String::new()
    }
}

#[derive(Deserialize)]
struct TokenResp {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    user: serde_json::Value,
}

#[derive(Deserialize)]
struct OAuthErr {
    error: String,
    #[serde(default)]
    error_description: String,
}

/// `mesh-identity` 토큰 엔드포인트 클라이언트.
#[derive(Clone)]
pub struct TokenClient {
    http: reqwest::Client,
    server: String,
    client_id: String,
}

impl TokenClient {
    pub fn new(server: &str, client_id: &str) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("sumunjang-app/", env!("CARGO_PKG_VERSION")))
            .build()
            .unwrap_or_default();
        Self { http, server: server.trim_end_matches('/').into(), client_id: client_id.into() }
    }

    async fn token(&self, form: &[(&str, &str)], refresh_fallback: &str) -> Result<SsoSession, SsoError> {
        let resp = self
            .http
            .post(format!("{}/oauth2/v1/token", self.server))
            .form(form)
            .send()
            .await
            .map_err(|e| SsoError::Network(e.to_string()))?;
        let status = resp.status();
        let body = resp.bytes().await.map_err(|e| SsoError::Network(e.to_string()))?;
        if !status.is_success() {
            let msg = serde_json::from_slice::<OAuthErr>(&body)
                .map(|e| if e.error_description.is_empty() { e.error } else { format!("{}: {}", e.error, e.error_description) })
                .unwrap_or_else(|_| status.to_string());
            if matches!(status.as_u16(), 400 | 401) && msg.starts_with("invalid_grant") {
                return Err(SsoError::NeedLogin);
            }
            return Err(SsoError::Token(msg));
        }
        let t: TokenResp = serde_json::from_slice(&body).map_err(|e| SsoError::Token(e.to_string()))?;
        Ok(SsoSession {
            server_url: self.server.clone(),
            access_token: t.access_token,
            refresh_token: t.refresh_token.filter(|r| !r.is_empty()).unwrap_or_else(|| refresh_fallback.to_string()),
            expires_at: now_unix() + t.expires_in.unwrap_or(300),
            user: t.user,
        })
    }

    pub async fn exchange_code(&self, code: &str, pkce: &Pkce, redirect_uri: &str) -> Result<SsoSession, SsoError> {
        self.token(
            &[
                ("grant_type", "authorization_code"),
                ("client_id", &self.client_id),
                ("code", code),
                ("code_verifier", &pkce.verifier),
                ("redirect_uri", redirect_uri),
            ],
            "",
        )
        .await
    }

    pub async fn refresh(&self, s: &SsoSession) -> Result<SsoSession, SsoError> {
        if s.refresh_token.is_empty() {
            return Err(SsoError::NeedLogin);
        }
        let mut n = self
            .token(&[("grant_type", "refresh_token"), ("client_id", &self.client_id), ("refresh_token", &s.refresh_token)], &s.refresh_token)
            .await?;
        if n.user.is_null() {
            n.user = s.user.clone();
        }
        Ok(n)
    }

    /// refresh token을 폐기한다(실패해도 로그아웃은 계속한다).
    pub async fn revoke(&self, s: &SsoSession) {
        if s.refresh_token.is_empty() {
            return;
        }
        let _ = self
            .http
            .post(format!("{}/oauth2/v1/revoke", self.server))
            .json(&serde_json::json!({ "refresh_token": s.refresh_token, "client_id": self.client_id }))
            .send()
            .await;
    }
}

/// 금고에 둔 세션. 만료가 가까우면 갱신해 다시 저장한다. 서버가 바뀌었으면 다시 로그인.
pub async fn fresh_session(vault: &dyn mesh_vault::Vault, client: &TokenClient) -> Result<SsoSession, SsoError> {
    let s: SsoSession = mesh_vault::load_json(vault, VAULT_KEY)?.ok_or(SsoError::NeedLogin)?;
    if s.server_url != client.server {
        return Err(SsoError::NeedLogin);
    }
    if !s.needs_refresh(now_unix()) {
        return Ok(s);
    }
    match client.refresh(&s).await {
        Ok(n) => {
            mesh_vault::save_json(vault, VAULT_KEY, &n)?;
            Ok(n)
        }
        Err(SsoError::NeedLogin) => {
            let _ = vault.delete(VAULT_KEY);
            Err(SsoError::NeedLogin)
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_rfc7636_vector() {
        // RFC 7636 부록 B
        let p = Pkce::from_verifier("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".into());
        assert_eq!(p.challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
        let a = Pkce::new();
        let b = Pkce::new();
        assert_ne!(a.verifier, b.verifier);
        assert_eq!(a.verifier.len(), 43);
        assert!(format!("{a:?}").contains("challenge") && !format!("{a:?}").contains(&a.verifier));
    }

    #[test]
    fn authorize_url_shape() {
        let p = Pkce::from_verifier("v".into());
        let u = authorize_url("https://hs.example.com", "sumunjang-app", &redirect_uri(19877), "st+/=", &p);
        assert!(u.starts_with("https://hs.example.com/oauth2/v1/authorize?response_type=code&client_id=sumunjang-app"));
        assert!(u.contains("redirect_uri=http%3A%2F%2F127.0.0.1%3A19877%2Fcallback"));
        assert!(u.contains("state=st%2B%2F%3D"));
        assert!(u.contains("code_challenge_method=S256"));
        assert!(u.contains(&format!("code_challenge={}", p.challenge)));
    }

    #[test]
    fn callback_parsing() {
        assert_eq!(parse_callback("GET /callback?code=abc%2B1&state=s1 HTTP/1.1", "s1").unwrap(), Some("abc+1".into()));
        assert_eq!(parse_callback("GET /favicon.ico HTTP/1.1", "s1").unwrap(), None);
        assert_eq!(parse_callback("POST /callback?code=a&state=s1 HTTP/1.1", "s1").unwrap(), None);
        assert!(matches!(parse_callback("GET /callback?code=a&state=other HTTP/1.1", "s1"), Err(SsoError::BadCallback(_))));
        assert!(matches!(parse_callback("GET /callback?code=a HTTP/1.1", "s1"), Err(SsoError::BadCallback(_))));
        assert!(matches!(parse_callback("GET /callback?state=s1 HTTP/1.1", "s1"), Err(SsoError::BadCallback(_))));
        match parse_callback("GET /callback?error=access_denied&error_description=no+way&state=s1 HTTP/1.1", "s1") {
            Err(SsoError::Denied(m)) => assert_eq!(m, "access_denied: no way"),
            other => panic!("{other:?}"),
        }
        // state가 틀린 오류 응답은 믿지 않는다.
        assert!(matches!(parse_callback("GET /callback?error=x&state=zz HTTP/1.1", "s1"), Err(SsoError::BadCallback(_))));
    }

    async fn get(port: u16, path: &str) -> String {
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes()).await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        out
    }

    #[tokio::test]
    async fn callback_server_ignores_noise_and_wrong_state() {
        let srv = CallbackServer::bind(0).await.unwrap();
        let port = srv.port();
        let task = tokio::spawn(async move { srv.wait("good", Duration::from_secs(10), std::future::pending()).await });
        assert!(get(port, "/favicon.ico").await.starts_with("HTTP/1.1 404"));
        assert!(get(port, "/callback?code=evil&state=bad").await.starts_with("HTTP/1.1 400"));
        let ok = get(port, "/callback?code=the-code&state=good").await;
        assert!(ok.starts_with("HTTP/1.1 200") && ok.contains("로그인을 마쳤습니다"));
        assert_eq!(task.await.unwrap().unwrap(), "the-code");
    }

    #[tokio::test]
    async fn callback_server_timeout_and_cancel() {
        let srv = CallbackServer::bind(0).await.unwrap();
        assert!(matches!(srv.wait("s", Duration::from_millis(50), std::future::pending()).await, Err(SsoError::Timeout)));
        let srv = CallbackServer::bind(0).await.unwrap();
        assert!(matches!(srv.wait("s", Duration::from_secs(10), async {}).await, Err(SsoError::Canceled)));
    }

    #[test]
    fn session_helpers() {
        let s = SsoSession {
            server_url: "https://a".into(),
            access_token: "at".into(),
            refresh_token: "rt".into(),
            expires_at: 1000,
            user: serde_json::json!({"username": "thhan", "name": ""}),
        };
        assert!(s.needs_refresh(950));
        assert!(!s.needs_refresh(900));
        assert_eq!(s.display_name(), "thhan");
        let dbg = format!("{s:?}");
        assert!(!dbg.contains("at\"") && !dbg.contains("rt"), "토큰은 Debug에 나오지 않는다: {dbg}");
    }

    /// 아주 작은 토큰 서버: authorization_code / refresh_token 요청을 확인한다.
    async fn fake_token_server(expect_verifier: &'static str) -> (String, tokio::task::JoinHandle<Vec<String>>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        let h = tokio::spawn(async move {
            let mut seen = vec![];
            for _ in 0..3 {
                let (mut s, _) = l.accept().await.unwrap();
                let mut buf = vec![0u8; 8192];
                let mut n = 0;
                loop {
                    let k = s.read(&mut buf[n..]).await.unwrap();
                    n += k;
                    let t = String::from_utf8_lossy(&buf[..n]).to_string();
                    if let Some(i) = t.find("\r\n\r\n") {
                        let len: usize = t
                            .lines()
                            .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap()))
                            .unwrap_or(0);
                        if n >= i + 4 + len || k == 0 {
                            break;
                        }
                    }
                }
                let t = String::from_utf8_lossy(&buf[..n]).to_string();
                let body = t.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
                seen.push(body.clone());
                let (status, json) = if body.contains("grant_type=authorization_code") && body.contains(&format!("code_verifier={expect_verifier}")) {
                    ("200 OK", r#"{"access_token":"at1","refresh_token":"rt1","expires_in":30,"token_type":"Bearer","user":{"username":"u1"}}"#)
                } else if body.contains("grant_type=refresh_token") && body.contains("refresh_token=rt1") {
                    ("200 OK", r#"{"access_token":"at2","expires_in":3600,"token_type":"Bearer"}"#)
                } else {
                    ("400 Bad Request", r#"{"error":"invalid_grant","error_description":"nope"}"#)
                };
                let resp = format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}", json.len());
                s.write_all(resp.as_bytes()).await.unwrap();
            }
            seen
        });
        (url, h)
    }

    #[tokio::test]
    async fn token_exchange_refresh_and_vault() {
        let (url, server) = fake_token_server("verif").await;
        let c = TokenClient::new(&url, "sumunjang-app");
        let pkce = Pkce::from_verifier("verif".into());
        let s = c.exchange_code("code1", &pkce, &redirect_uri(19877)).await.unwrap();
        assert_eq!((s.access_token.as_str(), s.refresh_token.as_str()), ("at1", "rt1"));
        assert_eq!(s.display_name(), "u1");

        let vault = mesh_vault::MemoryVault::default();
        mesh_vault::save_json(&vault, VAULT_KEY, &s).unwrap();
        // expires_in 30초 < 여유 60초 → 갱신. 새 응답에 refresh token이 없으면 이전 것을 유지한다.
        let f = fresh_session(&vault, &c).await.unwrap();
        assert_eq!(f.access_token, "at2");
        assert_eq!(f.refresh_token, "rt1");
        assert_eq!(f.display_name(), "u1");
        let stored: SsoSession = mesh_vault::load_json(&vault, VAULT_KEY).unwrap().unwrap();
        assert_eq!(stored.access_token, "at2");

        // 거절된 code
        assert!(matches!(c.exchange_code("x", &Pkce::from_verifier("wrong".into()), "r").await, Err(SsoError::NeedLogin)));
        let seen = server.await.unwrap();
        assert!(seen[0].contains("client_id=sumunjang-app") && seen[0].contains("redirect_uri=http%3A%2F%2F127.0.0.1%3A19877%2Fcallback"));

        // 다른 서버의 세션은 쓰지 않는다.
        let other = TokenClient::new("https://other.example", "sumunjang-app");
        assert!(matches!(fresh_session(&vault, &other).await, Err(SsoError::NeedLogin)));
        // 세션이 없으면 로그인 필요.
        assert!(matches!(fresh_session(&mesh_vault::MemoryVault::default(), &c).await, Err(SsoError::NeedLogin)));
    }
}
