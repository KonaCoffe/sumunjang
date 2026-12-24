//! 제어 서버(`mesh-control`) 클라이언트. 계약은 `mesh_proto::control`.

use async_trait::async_trait;
use mesh_proto::control::{error_codes, ApiError, EndpointUpdate, NetMap, RegisterRequest, RegisterResponse};
use mesh_proto::paths;
use mesh_proto::desk::DeskCatalog;
use mesh_proto::remote::{RedeemRequest, RemoteHostReport};
use mesh_proto::update::{UpdateReply, UpdateReport};
use std::time::Duration;

#[derive(Debug, Clone, thiserror::Error)]
pub enum ControlError {
    /// 401 또는 키 만료: 다시 SSO 로그인해야 한다. 재시도하지 않는다.
    #[error("다시 로그인해야 합니다: {0}")]
    NeedLogin(String),
    #[error("서버 오류 {status} {code}: {message}")]
    Api { status: u16, code: String, message: String },
    #[error("연결 오류: {0}")]
    Transport(String),
    #[error("설정 오류: {0}")]
    Config(String),
}

impl ControlError {
    pub fn needs_login(&self) -> bool {
        matches!(self, ControlError::NeedLogin(_))
    }

    /// 다시 시도해도 소용없는 오류(4xx).
    pub fn is_permanent(&self) -> bool {
        match self {
            ControlError::NeedLogin(_) | ControlError::Config(_) => true,
            ControlError::Api { status, .. } => (400..500).contains(status) && *status != 408 && *status != 429,
            ControlError::Transport(_) => false,
        }
    }

    pub fn from_response(status: u16, body: &[u8]) -> ControlError {
        let api: ApiError = serde_json::from_slice(body)
            .unwrap_or_else(|_| ApiError { code: String::new(), message: String::from_utf8_lossy(body).chars().take(200).collect() });
        if status == 401 || api.code == error_codes::UNAUTHORIZED || api.code == error_codes::KEY_EXPIRED {
            return ControlError::NeedLogin(api.message);
        }
        ControlError::Api { status, code: api.code, message: api.message }
    }
}

#[async_trait]
pub trait ControlApi: Send + Sync {
    async fn register(&self, sso_token: &str, req: &RegisterRequest) -> Result<RegisterResponse, ControlError>;
    /// 바뀐 것이 없으면 `Ok(None)`(204).
    async fn map(&self, device_token: &str, since: u64, timeout_secs: u32) -> Result<Option<NetMap>, ControlError>;
    async fn endpoints(&self, device_token: &str, update: &EndpointUpdate) -> Result<(), ControlError>;
    /// 업데이트 상태를 보고하고 지금 따라야 할 배포를 받는다. 이 기능이 없는 서버면 배포도 없다.
    async fn report_update(&self, _device_token: &str, _report: &UpdateReport) -> Result<UpdateReply, ControlError> {
        Ok(UpdateReply::default())
    }
    /// 이 기기의 원격 호스트 상태를 알린다.
    async fn report_remote_host(&self, _device_token: &str, _report: &RemoteHostReport) -> Result<(), ControlError> {
        Err(ControlError::Config("지원하지 않습니다".into()))
    }
    /// 원격 로그인 허가를 한 번 쓴다. `Ok`일 때만 허용이다.
    async fn redeem_grant(&self, _device_token: &str, _req: &RedeemRequest) -> Result<(), ControlError> {
        Err(ControlError::Config("지원하지 않습니다".into()))
    }
    /// 이 기기에서 접속할 수 있는 원격 대상.
    async fn desk(&self, _device_token: &str) -> Result<DeskCatalog, ControlError> {
        Err(ControlError::Config("지원하지 않습니다".into()))
    }
    async fn logout(&self, device_token: &str) -> Result<(), ControlError>;
}

pub struct HttpControl {
    base: String,
    http: reqwest::Client,
}

/// http·https 주소를 받는다. http는 IP나 사내 이름으로 TLS 없이 쓰는 게이트웨이용이고, 토큰·기기 키가 평문으로
/// 오가므로 신뢰하는 망에서만 쓴다(docs/client-agent.md 2장).
pub fn check_server_url(url: &str) -> Result<String, ControlError> {
    let u = url.trim().trim_end_matches('/');
    let rest = u.strip_prefix("https://").or_else(|| u.strip_prefix("http://"));
    match rest {
        Some(host) if !host.is_empty() && !host.starts_with('/') => Ok(u.to_string()),
        _ => Err(ControlError::Config(format!("서버 주소는 http:// 또는 https:// 주소여야 합니다: {url}"))),
    }
}

impl HttpControl {
    pub fn new(server_url: &str) -> Result<Self, ControlError> {
        let base = check_server_url(server_url)?;
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .user_agent(concat!("mesh-agent/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| ControlError::Config(e.to_string()))?;
        Ok(Self { base, http })
    }

    async fn check(resp: reqwest::Response) -> Result<reqwest::Response, ControlError> {
        let status = resp.status().as_u16();
        if resp.status().is_success() {
            return Ok(resp);
        }
        let body = resp.bytes().await.unwrap_or_default();
        Err(ControlError::from_response(status, &body))
    }
}

fn transport(e: reqwest::Error) -> ControlError {
    ControlError::Transport(e.to_string())
}

#[async_trait]
impl ControlApi for HttpControl {
    async fn register(&self, sso_token: &str, req: &RegisterRequest) -> Result<RegisterResponse, ControlError> {
        let resp = self
            .http
            .post(format!("{}{}", self.base, paths::REGISTER))
            .bearer_auth(sso_token)
            .timeout(Duration::from_secs(30))
            .json(req)
            .send()
            .await
            .map_err(transport)?;
        Self::check(resp).await?.json().await.map_err(transport)
    }

    async fn map(&self, device_token: &str, since: u64, timeout_secs: u32) -> Result<Option<NetMap>, ControlError> {
        let resp = self
            .http
            .get(format!("{}{}", self.base, paths::MAP))
            .query(&[("since", since.to_string()), ("timeout_secs", timeout_secs.to_string())])
            .bearer_auth(device_token)
            .timeout(Duration::from_secs(timeout_secs as u64 + 15))
            .send()
            .await
            .map_err(transport)?;
        let resp = Self::check(resp).await?;
        if resp.status() == reqwest::StatusCode::NO_CONTENT {
            return Ok(None);
        }
        resp.json().await.map(Some).map_err(transport)
    }

    async fn endpoints(&self, device_token: &str, update: &EndpointUpdate) -> Result<(), ControlError> {
        let resp = self
            .http
            .post(format!("{}{}", self.base, paths::ENDPOINTS))
            .bearer_auth(device_token)
            .timeout(Duration::from_secs(15))
            .json(update)
            .send()
            .await
            .map_err(transport)?;
        Self::check(resp).await.map(|_| ())
    }

    async fn report_update(&self, device_token: &str, report: &UpdateReport) -> Result<UpdateReply, ControlError> {
        let resp = self
            .http
            .post(format!("{}{}", self.base, paths::UPDATE))
            .bearer_auth(device_token)
            .timeout(Duration::from_secs(15))
            .json(report)
            .send()
            .await
            .map_err(transport)?;
        if matches!(resp.status().as_u16(), 404 | 405) {
            return Ok(UpdateReply::default()); // 이 기능이 없는 옛 서버
        }
        Self::check(resp).await?.json().await.map_err(transport)
    }

    async fn report_remote_host(&self, device_token: &str, report: &RemoteHostReport) -> Result<(), ControlError> {
        let req = self.http.post(format!("{}{}", self.base, paths::REMOTE_HOST)).bearer_auth(device_token);
        let resp = req.timeout(Duration::from_secs(15)).json(report).send().await.map_err(transport)?;
        Self::check(resp).await.map(drop)
    }

    async fn redeem_grant(&self, device_token: &str, body: &RedeemRequest) -> Result<(), ControlError> {
        let req = self.http.post(format!("{}{}", self.base, paths::REMOTE_REDEEM)).bearer_auth(device_token);
        let resp = req.timeout(Duration::from_secs(5)).json(body).send().await.map_err(transport)?;
        // 이 경로를 모르는 서버나 앞단 프록시가 200으로 다른 내용을 줄 수 있다. 약속한 204만 허용으로 본다.
        match Self::check(resp).await?.status() {
            reqwest::StatusCode::NO_CONTENT => Ok(()),
            s => Err(ControlError::Transport(format!("예상하지 못한 응답: {s}"))),
        }
    }

    async fn desk(&self, device_token: &str) -> Result<DeskCatalog, ControlError> {
        let req = self.http.get(format!("{}{}", self.base, paths::ME_DESK)).bearer_auth(device_token);
        let resp = req.timeout(Duration::from_secs(15)).send().await.map_err(transport)?;
        Self::check(resp).await?.json().await.map_err(transport)
    }

    async fn logout(&self, device_token: &str) -> Result<(), ControlError> {
        let resp = self
            .http
            .post(format!("{}{}", self.base, paths::LOGOUT))
            .bearer_auth(device_token)
            .timeout(Duration::from_secs(15))
            .send()
            .await
            .map_err(transport)?;
        Self::check(resp).await.map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_url_policy() {
        assert_eq!(check_server_url("https://mesh.example.com/").unwrap(), "https://mesh.example.com");
        assert!(check_server_url("http://localhost:8080").is_ok());
        assert!(check_server_url("http://127.0.0.1").is_ok());
        assert_eq!(check_server_url("http://192.168.0.10:4000/").unwrap(), "http://192.168.0.10:4000");
        assert!(check_server_url("http://mesh.example.com").is_ok());
        assert!(check_server_url("ftp://x").is_err());
        assert!(check_server_url("https://").is_err());
        assert!(check_server_url("mesh.example.com").is_err());
    }

    #[test]
    fn error_mapping() {
        let e = ControlError::from_response(401, br#"{"code":"unauthorized","message":"x"}"#);
        assert!(e.needs_login() && e.is_permanent());
        let e = ControlError::from_response(403, br#"{"code":"node_key_expired","message":"x"}"#);
        assert!(e.needs_login());
        let e = ControlError::from_response(400, br#"{"code":"bad_request","message":"x"}"#);
        assert!(!e.needs_login() && e.is_permanent());
        let e = ControlError::from_response(503, b"<html>gateway</html>");
        assert!(!e.is_permanent());
        assert!(matches!(e, ControlError::Api { status: 503, .. }));
        assert!(!ControlError::from_response(429, b"").is_permanent());
    }
}
