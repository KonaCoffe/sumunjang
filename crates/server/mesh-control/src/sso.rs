//! 등록 인증: SSO access token → 사용자.
//!
//! [`SsoVerifier`]로 추상화한다. 기본 구현 [`JwksVerifier`]는 OIDC 발급자의 JWKS(ES256)로
//! 서명, `iss`, `exp`(선택으로 `aud`)를 검사한다. 통합 바이너리는 `mesh-identity`를 직접 꽂을 수 있다.

use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use std::future::Future;
use std::pin::Pin;
use std::sync::RwLock;
use std::time::{Duration, Instant};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// 검증된 SSO 사용자.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsoIdentity {
    pub sub: String,
    /// `preferred_username`(없으면 `sub`).
    pub login: String,
    pub display_name: String,
    pub groups: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    #[error("토큰이 유효하지 않습니다: {0}")]
    Invalid(String),
    #[error("검증 키를 가져오지 못했습니다: {0}")]
    Unavailable(String),
}

pub trait SsoVerifier: Send + Sync + 'static {
    fn verify<'a>(&'a self, access_token: &'a str) -> BoxFuture<'a, Result<SsoIdentity, VerifyError>>;
}

/// 시험·개발용: 미리 정한 토큰 → 사용자 표.
#[derive(Default)]
pub struct StaticVerifier {
    tokens: std::collections::HashMap<String, SsoIdentity>,
}

impl StaticVerifier {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with(mut self, token: &str, sub: &str, groups: &[&str]) -> Self {
        self.tokens.insert(
            token.into(),
            SsoIdentity {
                sub: sub.into(),
                login: sub.into(),
                display_name: sub.into(),
                groups: groups.iter().map(|g| g.to_string()).collect(),
            },
        );
        self
    }
}

impl SsoVerifier for StaticVerifier {
    fn verify<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Result<SsoIdentity, VerifyError>> {
        let r = self.tokens.get(token).cloned().ok_or_else(|| VerifyError::Invalid("알 수 없는 토큰".into()));
        Box::pin(async move { r })
    }
}

#[derive(Deserialize)]
struct Claims {
    sub: String,
    #[serde(default)]
    preferred_username: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
}

/// OIDC JWKS로 ES256 access token을 검증한다.
pub struct JwksVerifier {
    issuer: String,
    audience: Option<Vec<String>>,
    jwks_uri: Option<String>,
    http: reqwest::Client,
    keys: RwLock<(JwkSet, Option<Instant>)>,
}

/// 모르는 `kid`를 만났을 때 JWKS를 다시 받는 최소 간격.
const REFRESH_MIN_INTERVAL: Duration = Duration::from_secs(30);

impl JwksVerifier {
    /// 키 묶음을 직접 받는다(갱신 없음). `audience`가 `None`이면 `aud`를 검사하지 않는다.
    pub fn from_jwks(issuer: impl Into<String>, audience: Option<Vec<String>>, keys: JwkSet) -> Self {
        Self {
            issuer: issuer.into(),
            audience,
            jwks_uri: None,
            http: reqwest::Client::new(),
            keys: RwLock::new((keys, None)),
        }
    }

    /// `jwks_uri`에서 키를 받아 시작하고, 모르는 `kid`가 오면 다시 받는다(키 교체 대응).
    pub async fn fetch(
        issuer: impl Into<String>,
        audience: Option<Vec<String>>,
        jwks_uri: impl Into<String>,
    ) -> Result<Self, VerifyError> {
        let mut v = Self::from_jwks(issuer, audience, JwkSet { keys: vec![] });
        v.jwks_uri = Some(jwks_uri.into());
        v.refresh().await?;
        Ok(v)
    }

    async fn refresh(&self) -> Result<(), VerifyError> {
        let Some(uri) = &self.jwks_uri else { return Ok(()) };
        let set: JwkSet = self
            .http
            .get(uri)
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .map_err(|e| VerifyError::Unavailable(e.to_string()))?
            .json()
            .await
            .map_err(|e| VerifyError::Unavailable(e.to_string()))?;
        *self.keys.write().unwrap() = (set, Some(Instant::now()));
        Ok(())
    }

    fn key_for(&self, kid: &str) -> Option<DecodingKey> {
        let keys = self.keys.read().unwrap();
        keys.0.find(kid).and_then(|jwk| DecodingKey::from_jwk(jwk).ok())
    }

    fn may_refresh(&self) -> bool {
        self.jwks_uri.is_some()
            && self.keys.read().unwrap().1.is_none_or(|at| at.elapsed() >= REFRESH_MIN_INTERVAL)
    }

    async fn verify_inner(&self, token: &str) -> Result<SsoIdentity, VerifyError> {
        let header = decode_header(token).map_err(|e| VerifyError::Invalid(e.to_string()))?;
        if header.alg != Algorithm::ES256 {
            return Err(VerifyError::Invalid(format!("허용하지 않는 알고리즘 {:?}", header.alg)));
        }
        let kid = header.kid.ok_or_else(|| VerifyError::Invalid("kid가 없습니다".into()))?;
        let key = match self.key_for(&kid) {
            Some(k) => k,
            None if self.may_refresh() => {
                self.refresh().await?;
                self.key_for(&kid).ok_or_else(|| VerifyError::Invalid("알 수 없는 kid".into()))?
            }
            None => return Err(VerifyError::Invalid("알 수 없는 kid".into())),
        };
        let mut v = Validation::new(Algorithm::ES256);
        v.set_issuer(&[&self.issuer]);
        match &self.audience {
            Some(aud) => {
                v.set_audience(aud);
                v.set_required_spec_claims(&["exp", "iss", "sub", "aud"]);
            }
            None => {
                v.validate_aud = false;
                v.set_required_spec_claims(&["exp", "iss", "sub"]);
            }
        }
        let c = decode::<Claims>(token, &key, &v).map_err(|e| VerifyError::Invalid(e.to_string()))?.claims;
        if c.sub.trim().is_empty() {
            return Err(VerifyError::Invalid("sub가 비어 있습니다".into()));
        }
        let login = c.preferred_username.filter(|s| !s.is_empty()).unwrap_or_else(|| c.sub.clone());
        Ok(SsoIdentity { display_name: c.name.unwrap_or_else(|| login.clone()), login, sub: c.sub, groups: c.groups })
    }
}

impl SsoVerifier for JwksVerifier {
    fn verify<'a>(&'a self, token: &'a str) -> BoxFuture<'a, Result<SsoIdentity, VerifyError>> {
        Box::pin(self.verify_inner(token))
    }
}
