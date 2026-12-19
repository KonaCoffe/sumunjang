//! `mesh-edge` 설정. 통합 서버 설정 파일(JSON)의 `edge` 항목에 그대로 들어간다.
//!
//! 모든 필드에 기본값이 있어서 `{}`만 써도 된다. 모르는 필드는 오류로 막는다(오타 방지).
//!
//! ```json
//! {
//!   "public_bind": "0.0.0.0:443",
//!   "tailnet_bind": "100.64.0.1:443",
//!   "http_redirect_bind": "0.0.0.0:80",
//!   "cert": {
//!     "mode": "acme",
//!     "acme": { "domains": ["mesh.example.com"], "contact": ["mailto:ops@example.com"], "accept_tos": true }
//!   },
//!   "hsts": { "enabled": true, "max_age_secs": 31536000 }
//! }
//! ```

use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::PathBuf;

/// `mesh-edge` 전체 설정.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EdgeConfig {
    /// 공개 HTTPS 리스너. 기본 `0.0.0.0:443`.
    pub public_bind: SocketAddr,
    /// tailnet 전용 HTTPS 리스너(콘솔·관리 API). `None`이면 열지 않는다.
    /// 주소가 아직 없으면(인터페이스가 늦게 올라옴) 5초마다 다시 시도한다.
    pub tailnet_bind: Option<SocketAddr>,
    /// HTTP → HTTPS 리다이렉트 리스너(예: `0.0.0.0:80`). `None`이면 열지 않는다.
    pub http_redirect_bind: Option<SocketAddr>,
    /// 리다이렉트 대상 HTTPS 포트. `None`이면 `public_bind`의 포트를 쓴다.
    pub https_port: Option<u16>,
    /// 인증서 출처.
    pub cert: CertConfig,
    /// `Strict-Transport-Security` 헤더.
    pub hsts: HstsConfig,
    /// 기본 보안 헤더(`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`)를 붙인다.
    /// 핸들러가 이미 같은 헤더를 넣었으면 덮어쓰지 않는다.
    pub security_headers: bool,
    /// `Content-Security-Policy` 기본값. 핸들러가 넣은 값이 우선한다. `None`이면 붙이지 않는다.
    pub content_security_policy: Option<String>,
    /// ALPN으로 HTTP/2를 제안한다. 끄면 HTTP/1.1만 쓴다.
    pub http2: bool,
    /// TLS 핸드셰이크 제한 시간(초). 느린 연결이 메모리를 잡고 있지 않게 한다.
    pub handshake_timeout_secs: u64,
    /// HTTP/1 요청 헤더 읽기 제한 시간(초).
    pub header_read_timeout_secs: u64,
}

impl Default for EdgeConfig {
    fn default() -> Self {
        Self {
            public_bind: SocketAddr::from(([0, 0, 0, 0], 443)),
            tailnet_bind: None,
            http_redirect_bind: None,
            https_port: None,
            cert: CertConfig::default(),
            hsts: HstsConfig::default(),
            security_headers: true,
            content_security_policy: None,
            http2: true,
            handshake_timeout_secs: 10,
            header_read_timeout_secs: 30,
        }
    }
}

impl EdgeConfig {
    /// 리다이렉트가 가리킬 HTTPS 포트.
    pub fn effective_https_port(&self) -> u16 {
        self.https_port.unwrap_or(self.public_bind.port())
    }
}

/// 인증서를 어디서 얻는지.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertMode {
    /// ACME(Let's Encrypt)로 받고 스스로 갱신한다. TLS-ALPN-01이라 443만 열면 된다.
    Acme,
    /// PEM 파일을 읽고, 바뀌면 다시 읽는다(certbot 등 외부 갱신).
    Files,
    /// 개발용 자체 서명. `data_dir/edge/`에 저장해 재시작해도 같은 인증서를 쓴다.
    #[default]
    SelfSigned,
}

/// 인증서 설정. `mode`에 맞는 하위 항목만 읽는다.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CertConfig {
    pub mode: CertMode,
    pub acme: AcmeConfig,
    pub files: FilesConfig,
    pub self_signed: SelfSignedConfig,
}

/// ACME 디렉터리.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AcmeDirectory {
    #[default]
    LetsEncrypt,
    LetsEncryptStaging,
    /// 직접 지정한 디렉터리 URL(사설 ACME 등).
    Custom(String),
}

impl AcmeDirectory {
    pub fn url(&self) -> &str {
        match self {
            Self::LetsEncrypt => instant_acme::LetsEncrypt::Production.url(),
            Self::LetsEncryptStaging => instant_acme::LetsEncrypt::Staging.url(),
            Self::Custom(url) => url,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AcmeConfig {
    /// 인증서에 넣을 도메인. 첫 번째가 대표 이름이다. 와일드카드는 TLS-ALPN-01로 받을 수 없다.
    pub domains: Vec<String>,
    /// 연락처(`mailto:...`). 비워도 된다.
    pub contact: Vec<String>,
    pub directory: AcmeDirectory,
    /// CA 이용 약관 동의. `true`가 아니면 계정을 만들지 않는다.
    pub accept_tos: bool,
    /// 만료 며칠 전에 갱신할지. 기본 30일.
    pub renew_before_days: u32,
    /// 발급·갱신 실패 후 첫 재시도 간격(초). 실패할 때마다 두 배, 최대 `retry_max_secs`.
    pub retry_initial_secs: u64,
    pub retry_max_secs: u64,
    /// ACME 디렉터리 서버(HTTPS)를 신뢰할 루트 CA PEM 파일. 사설 ACME(step-ca, Pebble)나 시험용이다.
    /// `None`이면 공용 루트(webpki)를 쓴다. Let's Encrypt(운영·스테이징)에는 필요 없다.
    pub directory_ca_pem: Option<PathBuf>,
}

impl Default for AcmeConfig {
    fn default() -> Self {
        Self {
            domains: Vec::new(),
            contact: Vec::new(),
            directory: AcmeDirectory::default(),
            accept_tos: false,
            renew_before_days: 30,
            retry_initial_secs: 60,
            retry_max_secs: 6 * 3600,
            directory_ca_pem: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FilesConfig {
    /// 인증서 체인 PEM(leaf 먼저).
    pub cert_path: PathBuf,
    /// 개인키 PEM(PKCS#8, PKCS#1, SEC1).
    pub key_path: PathBuf,
    /// 파일 변경을 확인하는 간격(초). 0이면 재로드하지 않는다.
    pub reload_interval_secs: u64,
}

impl Default for FilesConfig {
    fn default() -> Self {
        Self {
            cert_path: PathBuf::from("cert.pem"),
            key_path: PathBuf::from("key.pem"),
            reload_interval_secs: 30,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SelfSignedConfig {
    /// SAN에 넣을 이름(DNS 이름 또는 IP).
    pub names: Vec<String>,
}

impl Default for SelfSignedConfig {
    fn default() -> Self {
        Self { names: vec!["localhost".into(), "127.0.0.1".into(), "::1".into()] }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HstsConfig {
    /// 기본 꺼짐. 실제 도메인과 신뢰할 수 있는 인증서가 준비된 뒤 켠다.
    pub enabled: bool,
    pub max_age_secs: u64,
    pub include_subdomains: bool,
    pub preload: bool,
}

impl Default for HstsConfig {
    fn default() -> Self {
        Self { enabled: false, max_age_secs: 365 * 24 * 3600, include_subdomains: false, preload: false }
    }
}

impl HstsConfig {
    /// 헤더 값. 꺼져 있으면 `None`.
    pub fn header_value(&self) -> Option<String> {
        if !self.enabled {
            return None;
        }
        let mut v = format!("max-age={}", self.max_age_secs);
        if self.include_subdomains {
            v.push_str("; includeSubDomains");
        }
        if self.preload {
            v.push_str("; preload");
        }
        Some(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_object_is_default() {
        let c: EdgeConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(c, EdgeConfig::default());
        assert_eq!(c.public_bind.port(), 443);
        assert_eq!(c.cert.mode, CertMode::SelfSigned);
        assert_eq!(c.cert.acme.renew_before_days, 30);
        assert!(c.security_headers);
    }

    #[test]
    fn unknown_fields_rejected() {
        assert!(serde_json::from_str::<EdgeConfig>(r#"{"public_bnd":"0.0.0.0:1"}"#).is_err());
        assert!(serde_json::from_str::<EdgeConfig>(r#"{"cert":{"acme":{"domain":["a"]}}}"#).is_err());
        assert!(serde_json::from_str::<EdgeConfig>(r#"{"hsts":{"maxage":1}}"#).is_err());
    }

    #[test]
    fn acme_example_parses() {
        let c: EdgeConfig = serde_json::from_str(
            r#"{"tailnet_bind":"100.64.0.1:443","http_redirect_bind":"0.0.0.0:80",
                "cert":{"mode":"acme","acme":{"domains":["mesh.example.com"],"accept_tos":true,
                "directory":{"custom":"https://acme.local/dir"}}},
                "hsts":{"enabled":true,"include_subdomains":true}}"#,
        )
        .unwrap();
        assert_eq!(c.cert.mode, CertMode::Acme);
        assert_eq!(c.cert.acme.directory.url(), "https://acme.local/dir");
        assert_eq!(c.hsts.header_value().unwrap(), "max-age=31536000; includeSubDomains");
        assert_eq!(c.effective_https_port(), 443);
    }
}
