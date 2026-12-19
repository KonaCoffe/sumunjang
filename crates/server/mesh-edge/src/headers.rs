//! 보안 헤더와 HTTP → HTTPS 리다이렉트.

use crate::config::EdgeConfig;
use axum::extract::Request;
use axum::http::header::{self, HeaderName, HeaderValue};
use axum::http::{StatusCode, Uri};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Router;
use std::sync::Arc;

/// 리스너에 붙일 응답 헤더 묶음.
#[derive(Debug, Clone, Default)]
pub struct SecurityHeaders {
    headers: Vec<(HeaderName, HeaderValue)>,
}

impl SecurityHeaders {
    /// 설정에서 헤더 목록을 만든다. 값이 헤더로 쓸 수 없으면(제어 문자 등) 그 항목은 뺀다.
    pub fn from_config(cfg: &EdgeConfig) -> Self {
        let mut headers = Vec::new();
        if cfg.security_headers {
            headers.push((header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")));
            headers.push((header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY")));
            headers.push((header::REFERRER_POLICY, HeaderValue::from_static("strict-origin-when-cross-origin")));
        }
        if let Some(v) = cfg.hsts.header_value().and_then(|v| HeaderValue::from_str(&v).ok()) {
            headers.push((header::STRICT_TRANSPORT_SECURITY, v));
        }
        if let Some(csp) = &cfg.content_security_policy {
            match HeaderValue::from_str(csp) {
                Ok(v) => headers.push((header::CONTENT_SECURITY_POLICY, v)),
                Err(_) => tracing::warn!("content_security_policy 값이 헤더로 쓸 수 없어 무시한다"),
            }
        }
        Self { headers }
    }

    pub fn is_empty(&self) -> bool {
        self.headers.is_empty()
    }

    /// Router의 응답에 헤더를 더한다. 핸들러가 이미 넣은 같은 이름의 헤더는 그대로 둔다.
    pub fn apply(self, router: Router) -> Router {
        if self.is_empty() {
            return router;
        }
        let me = Arc::new(self);
        router.layer(axum::middleware::from_fn(move |req: Request, next: Next| {
            let me = me.clone();
            async move {
                let mut res = next.run(req).await;
                let h = res.headers_mut();
                for (name, value) in &me.headers {
                    if !h.contains_key(name) {
                        h.insert(name.clone(), value.clone());
                    }
                }
                res
            }
        }))
    }
}

/// HTTP 요청을 같은 호스트의 HTTPS로 308 리다이렉트하는 Router.
/// `Host`가 없거나 이상하면 400. 포트가 443이면 URL에서 뺀다.
pub fn redirect_router(https_port: u16) -> Router {
    Router::new().fallback(move |req: Request| async move { redirect_response(&req, https_port) })
}

fn redirect_response(req: &Request, https_port: u16) -> Response {
    let Some(host) = req.headers().get(header::HOST).and_then(|h| h.to_str().ok()).and_then(host_without_port) else {
        return (StatusCode::BAD_REQUEST, "Host 헤더가 필요하다").into_response();
    };
    let path_q = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/");
    let authority = if https_port == 443 { host } else { format!("{host}:{https_port}") };
    let target = format!("https://{authority}{path_q}");
    match target.parse::<Uri>() {
        Ok(_) => match HeaderValue::from_str(&target) {
            Ok(v) => (StatusCode::PERMANENT_REDIRECT, [(header::LOCATION, v)]).into_response(),
            Err(_) => StatusCode::BAD_REQUEST.into_response(),
        },
        Err(_) => StatusCode::BAD_REQUEST.into_response(),
    }
}

/// `example.com:80` → `example.com`, `[::1]:80` → `[::1]`. 호스트 이름에 쓸 수 없는 문자가 있으면 `None`
/// (열린 리다이렉트·헤더 주입 방지).
fn host_without_port(host: &str) -> Option<String> {
    let host = host.trim();
    let name = if let Some(rest) = host.strip_prefix('[') {
        let end = rest.find(']')?;
        let inner = &rest[..end];
        if inner.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        return Some(format!("[{inner}]"));
    } else {
        host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host)
    };
    let ok = !name.is_empty() && name.len() <= 253 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
    ok.then(|| name.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_parsing() {
        assert_eq!(host_without_port("Example.com:80").as_deref(), Some("example.com"));
        assert_eq!(host_without_port("example.com").as_deref(), Some("example.com"));
        assert_eq!(host_without_port("[::1]:8080").as_deref(), Some("[::1]"));
        assert_eq!(host_without_port("evil.com/@x").as_deref(), None);
        assert_eq!(host_without_port("a b").as_deref(), None);
        assert_eq!(host_without_port("").as_deref(), None);
    }

    #[test]
    fn defaults_have_no_hsts() {
        let h = SecurityHeaders::from_config(&EdgeConfig::default());
        assert!(h.headers.iter().all(|(n, _)| n != header::STRICT_TRANSPORT_SECURITY));
        assert_eq!(h.headers.len(), 3);
    }
}
