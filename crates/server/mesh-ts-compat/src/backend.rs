//! 이 모듈이 밖에서 받는 것. 통합 바이너리(`apps/sumunjang-server`)가 구현체를 꽂는다.
//!
//! - [`MeshBackend`]: 기기 등록·맵·엔드포인트·로그아웃. 구현은 `mesh-control`이다.
//!   Tailscale 기기도 sumunjang 기기와 **같은 제어 서버에 등록**되므로 같은 주소 공간(100.64.0.0/10)과
//!   같은 정책(`mesh-policy`)을 쓰고, 서로를 피어로 본다.
//! - [`OidcClient`]: 대화형 로그인. 구현은 `mesh-identity`의 OIDC(인가 코드 + PKCE)다.

use mesh_proto::control::{DeviceId, EndpointUpdate, NetMap, RegisterRequest, RegisterResponse};
use mesh_proto::keys::NodeKey;
use std::future::Future;
use std::pin::Pin;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// 제어 서버 오류([`mesh_proto::control::ApiError`]와 같은 코드 체계).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{code}: {message}")]
pub struct BackendError {
    pub status: u16,
    pub code: String,
    pub message: String,
}

pub trait MeshBackend: Send + Sync + 'static {
    /// SSO access token으로 기기를 등록한다(새 기기, 재등록, `old_node_key`로 키 교체).
    /// 토큰 검증은 제어 서버가 한다. 이 모듈은 토큰을 믿지 않고 그대로 넘긴다.
    fn register<'a>(&'a self, sso_access_token: &'a str, req: RegisterRequest) -> BoxFuture<'a, Result<RegisterResponse, BackendError>>;

    /// 노드 키 → 활성 기기 ID. 만료·로그아웃이면 오류다. 접속 시각을 갱신한다.
    ///
    /// 노드 키는 공개값이므로 **이 함수만으로 인증하면 안 된다.** 호출자는 Noise로 증명된 기기 키(machine key)와
    /// 등록 때 묶어 둔 노드 키가 같은지 먼저 확인한다.
    fn authenticate_node(&self, node_key: &NodeKey) -> Result<DeviceId, BackendError>;

    /// long-poll. `since`와 다른 버전이 생기면 맵, 시간이 다 되면 `None`.
    fn poll_map<'a>(&'a self, device: &'a str, since: u64, timeout_secs: u32) -> BoxFuture<'a, Result<Option<NetMap>, BackendError>>;

    fn update_endpoints(&self, device: &str, upd: EndpointUpdate) -> Result<(), BackendError>;

    fn logout(&self, device: &str) -> Result<(), BackendError>;
}

/// 대화형 로그인에 쓰는 OIDC 클라이언트.
pub trait OidcClient: Send + Sync + 'static {
    /// 브라우저를 보낼 인가 URL(`response_type=code`, PKCE S256).
    fn authorize_url(&self, redirect_uri: &str, state: &str, code_challenge: &str) -> String;

    /// 인가 코드를 access token으로 바꾼다.
    fn exchange<'a>(&'a self, code: &'a str, code_verifier: &'a str, redirect_uri: &'a str) -> BoxFuture<'a, Result<String, String>>;
}

/// 표준 OIDC 공개 클라이언트(HTTP). `mesh-identity`의 `/oauth2/v1/authorize`·`/oauth2/v1/token`에 맞춘다.
pub struct HttpOidc {
    /// 브라우저가 볼 인가 엔드포인트(공개 주소).
    pub authorize_endpoint: String,
    /// 서버가 직접 부르는 토큰 엔드포인트(같은 프로세스면 루프백 주소).
    pub token_endpoint: String,
    pub client_id: String,
    pub http: reqwest::Client,
}

fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

impl OidcClient for HttpOidc {
    fn authorize_url(&self, redirect_uri: &str, state: &str, code_challenge: &str) -> String {
        format!(
            "{}?response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&code_challenge={}&code_challenge_method=S256",
            self.authorize_endpoint,
            enc(&self.client_id),
            enc(redirect_uri),
            enc("openid profile"),
            enc(state),
            enc(code_challenge),
        )
    }

    fn exchange<'a>(&'a self, code: &'a str, code_verifier: &'a str, redirect_uri: &'a str) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(async move {
            #[derive(serde::Deserialize)]
            struct Tok {
                access_token: String,
            }
            let r = self
                .http
                .post(&self.token_endpoint)
                .timeout(std::time::Duration::from_secs(15))
                .form(&[
                    ("grant_type", "authorization_code"),
                    ("client_id", &self.client_id),
                    ("code", code),
                    ("code_verifier", code_verifier),
                    ("redirect_uri", redirect_uri),
                ])
                .send()
                .await
                .map_err(|e| format!("토큰 엔드포인트 호출 실패: {e}"))?;
            let status = r.status();
            if !status.is_success() {
                let body = r.text().await.unwrap_or_default();
                return Err(format!("토큰 교환 거부({status}): {}", body.chars().take(200).collect::<String>()));
            }
            Ok(r.json::<Tok>().await.map_err(|e| format!("토큰 응답 형식 오류: {e}"))?.access_token)
        })
    }
}
