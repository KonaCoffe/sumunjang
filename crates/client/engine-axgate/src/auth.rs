//! 터널 전에 인증 서버(Setup URL)에 로그인한다. 순서는 공식 클라이언트 본 앱 코드에서 읽었다(분석 문서 "로그인").
//!
//! 1. `GET /key.cgi` → 서버 키 문자열(실제 서버에서 받아 확인함).
//! 2. 비밀번호를 [`crate::crypto::encrypt_param`]으로 암호화(키는 [`crate::crypto::session_key`]).
//! 3. `POST /user_v3.cgi` `username=…&password=…&authtype=2&purpose=3`. HTTP 200 + `sid` 쿠키가 성공,
//!    HTTP 400 + `login_failcnt`/`blockcount`/`blockremain`/`failreason` 쿠키가 거절.
//!
//! **미검증**: 올바른 계정으로 성공한 적이 없다. `real_mac`, `dev_info`(선택으로 보임)와 OTP·GOTP(`login_method.cgi`)는 보내지 않는다.
//! `sid`를 터널에서 어떻게 쓰는지도 모른다(분석 문서의 등록 헤더에는 `sid`가 없다). 그래서 `sid`는 로그인 성공 확인에만 쓴다.
//!
//! 거절은 다시 시도하지 않는다(잠긴 계정에 다시 보내면 잠금만 길어진다).

use crate::crypto::{encrypt_param, session_key};
use crate::profile::SignInTarget;
use crate::tls::{client_config, TlsPolicy};
use crate::Secret;
use std::time::Duration;

pub const AUTH_TYPE_PASSWORD: u32 = 2;
pub const PURPOSE_CONNECT: u32 = 3;

/// 서버의 로그인 거절.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Refusal {
    pub status: u16,
    /// 응답 본문의 네 자리 코드(있을 때).
    pub code: Option<String>,
    /// 태그를 뗀 본문 앞부분(200자).
    pub text: String,
    pub fail_count: Option<u32>,
    pub block_count: Option<u32>,
    pub block_remain_secs: Option<u32>,
    pub reason: Option<String>,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AXGate 서버가 로그인을 거절했습니다(HTTP {}", self.status)?;
        if let Some(c) = &self.code {
            write!(f, ", 코드 {c}")?;
        }
        if let Some(r) = &self.reason {
            write!(f, ", 이유 {r}")?;
        }
        if let Some(n) = self.fail_count {
            write!(f, ", 실패 {n}회")?;
        }
        if let Some(s) = self.block_remain_secs.filter(|s| *s > 0) {
            write!(f, ", {s}초 동안 잠김")?;
        }
        write!(f, ")")
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    /// 다시 시도하지 않는다.
    #[error("{0}")]
    Refused(Refusal),
    #[error("{0}")]
    Other(String),
}

fn other(what: &str, e: impl std::fmt::Display) -> AuthError {
    AuthError::Other(format!("{what}: {e}"))
}

/// 오류와 그 원인 사슬(reqwest는 TLS 실패 이유를 원인에만 둔다).
fn chain(what: &str, e: reqwest::Error) -> AuthError {
    let mut msg = format!("{what}: {e}");
    let mut src = std::error::Error::source(&e);
    while let Some(s) = src {
        msg.push_str(&format!(": {s}"));
        src = s.source();
    }
    AuthError::Other(msg)
}

/// 로그인한다. 성공하면 세션 ID(`sid` 쿠키)를 돌려준다.
pub async fn sign_in(target: &SignInTarget, tls: &TlsPolicy, username: &str, password: &Secret, timeout: Duration) -> Result<Secret, AuthError> {
    let cfg = client_config(tls).map_err(|e| other("TLS 설정", e))?;
    let http = reqwest::Client::builder()
        .use_preconfigured_tls(cfg)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .no_proxy()
        .build()
        .map_err(|e| other("HTTP 클라이언트", e))?;
    let base = target.base_url();

    let resp = http.get(format!("{base}/key.cgi")).send().await.map_err(|e| chain("서버 키를 읽지 못했습니다", e))?;
    let status = resp.status().as_u16();
    let body = resp.text().await.map_err(|e| other("서버 키를 읽지 못했습니다", e))?;
    let key = body.trim();
    if status != 200 || key.is_empty() || key.len() > 256 || key.to_ascii_lowercase().contains("<html") || !key.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(AuthError::Other(format!("서버가 쓸 수 있는 키를 주지 않았습니다(HTTP {status})")));
    }
    let skey = session_key(key);
    let enc = encrypt_param(password.expose().as_bytes(), &skey);
    let form = format!(
        "username={}&password={}&authtype={AUTH_TYPE_PASSWORD}&purpose={PURPOSE_CONNECT}",
        form_escape(username),
        form_escape(&enc)
    );
    let resp = http
        .post(format!("{base}/user_v3.cgi"))
        .header(reqwest::header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(form)
        .send()
        .await
        .map_err(|e| chain("로그인 요청", e))?;
    let status = resp.status().as_u16();
    let cookies: Vec<(String, String)> = resp
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter_map(parse_set_cookie)
        .collect();
    let text = resp.text().await.unwrap_or_default();
    if status != 200 {
        return Err(AuthError::Refused(refusal(status, &text, &cookies)));
    }
    match cookies.into_iter().find(|(n, v)| n == "sid" && !v.is_empty()) {
        Some((_, v)) => Ok(Secret::new(v)),
        None => Err(AuthError::Other("로그인했지만 서버가 세션(sid)을 주지 않았습니다".into())),
    }
}

/// `application/x-www-form-urlencoded` 값 이스케이프.
pub fn form_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'*') {
            out.push(b as char);
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `Set-Cookie` 값의 (이름, 값).
pub fn parse_set_cookie(v: &str) -> Option<(String, String)> {
    let first = v.split(';').next()?;
    let (n, val) = first.split_once('=')?;
    let n = n.trim();
    (!n.is_empty()).then(|| (n.to_string(), val.trim().trim_matches('"').to_string()))
}

fn strip_tags(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_tag = false;
    for c in s.chars() {
        match c {
            '<' => in_tag = true,
            '>' if in_tag => {
                in_tag = false;
                out.push(' ');
            }
            _ if !in_tag => out.push(c),
            _ => {}
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn four_digits(s: &str) -> Option<String> {
    let b = s.as_bytes();
    (0..b.len().saturating_sub(3)).find_map(|i| {
        let w = &b[i..i + 4];
        let before = i == 0 || !b[i - 1].is_ascii_alphanumeric();
        let after = b.get(i + 4).is_none_or(|c| !c.is_ascii_alphanumeric());
        (before && after && w.iter().all(u8::is_ascii_digit)).then(|| String::from_utf8_lossy(w).into_owned())
    })
}

pub fn refusal(status: u16, body: &str, cookies: &[(String, String)]) -> Refusal {
    let mut r = Refusal { status, code: four_digits(body), text: strip_tags(body).chars().take(200).collect(), ..Default::default() };
    for (n, v) in cookies {
        match n.as_str() {
            "login_failcnt" => r.fail_count = v.parse().ok(),
            "blockcount" => r.block_count = v.parse().ok(),
            "blockremain" => r.block_remain_secs = v.parse().ok(),
            "failreason" if !v.is_empty() => r.reason = Some(v.chars().take(64).collect()),
            _ => {}
        }
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_and_cookies() {
        assert_eq!(form_escape("a b+c/=="), "a+b%2Bc%2F%3D%3D");
        assert_eq!(form_escape("홍"), "%ED%99%8D");
        assert_eq!(parse_set_cookie("sid=abc123; Path=/; HttpOnly"), Some(("sid".into(), "abc123".into())));
        assert_eq!(parse_set_cookie("x=\"q\""), Some(("x".into(), "q".into())));
        assert_eq!(parse_set_cookie("novalue"), None);
    }

    #[test]
    fn refusal_reads_what_the_server_says() {
        let cookies = vec![
            ("login_failcnt".to_string(), "3".to_string()),
            ("blockremain".to_string(), "120".to_string()),
            ("failreason".to_string(), "error".to_string()),
        ];
        let r = refusal(400, "<html><body>Failed to login (1203)</body></html>", &cookies);
        assert_eq!(r.code.as_deref(), Some("1203"));
        assert_eq!(r.text, "Failed to login (1203)");
        assert_eq!((r.fail_count, r.block_remain_secs, r.reason.as_deref()), (Some(3), Some(120), Some("error")));
        let s = r.to_string();
        assert!(s.contains("HTTP 400") && s.contains("실패 3회") && s.contains("120초"));
        assert_eq!(four_digits("abc12345"), None);
        assert_eq!(four_digits("0042"), Some("0042".into()));
    }
}
