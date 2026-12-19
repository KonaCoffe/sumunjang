//! 경로 필터: 허용 접두사 목록에 없는 요청은 404로 끊는다.
//!
//! 공개 리스너에는 관리 경로를 "등록하지 않는" 것이 기본이지만(설계 3.9), 여러 모듈의 Router를
//! 합친 뒤 실수로 섞여 들어간 경로를 한 번 더 막는 안전장치로 쓴다. 기본 거부다.

use axum::body::Body;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Router;
use std::sync::Arc;

/// 허용 접두사 목록. 접두사는 경로 조각 단위로 맞춘다: `/api`는 `/api`, `/api/x`를 허용하고 `/apix`는 막는다.
/// `/`는 모든 경로를 허용한다. 끝이 `/`인 접두사(`/static/`)는 그 아래만 허용한다.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PathFilter {
    prefixes: Vec<String>,
    /// 허용 접두사에 맞아도 막는 접두사(같은 규칙으로 맞춘다). 막는 쪽이 이긴다.
    denied: Vec<String>,
}

impl PathFilter {
    pub fn new<I, S>(prefixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self { prefixes: prefixes.into_iter().map(Into::into).collect(), denied: Vec::new() }
    }

    /// 막을 접두사를 더한다(예: 모두 허용하되 `/scim`, `/metrics`만 막기).
    pub fn deny<I, S>(mut self, prefixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.denied.extend(prefixes.into_iter().map(Into::into));
        self
    }

    pub fn prefixes(&self) -> &[String] {
        &self.prefixes
    }

    /// 경로가 허용되는지. 점 조각(`.`/`..`, 인코딩 포함)이나 `//`, 역슬래시가 있으면
    /// 뒤에서 정규화될 수 있으므로 무조건 막는다.
    pub fn allows(&self, path: &str) -> bool {
        if !path.starts_with('/') || is_suspicious(path) {
            return false;
        }
        let lower = path.to_ascii_lowercase();
        if self.denied.iter().any(|p| prefix_matches(p, path) || prefix_matches(p, &lower)) {
            return false;
        }
        self.prefixes.iter().any(|p| prefix_matches(p, path))
    }

    /// Router의 모든 경로(fallback 포함)에 필터를 씌운다. 이 호출 **뒤에** 더한 경로에는 걸리지 않으므로
    /// 모듈 Router를 다 합친 마지막에 부른다.
    pub fn apply(self, router: Router) -> Router {
        let filter = Arc::new(self);
        router.layer(axum::middleware::from_fn(move |req: Request, next: Next| {
            let filter = filter.clone();
            async move {
                if filter.allows(req.uri().path()) {
                    next.run(req).await
                } else {
                    not_found()
                }
            }
        }))
    }
}

fn not_found() -> Response {
    (StatusCode::NOT_FOUND, Body::empty()).into_response()
}

fn prefix_matches(prefix: &str, path: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    if prefix.ends_with('/') {
        return path.starts_with(prefix);
    }
    match path.strip_prefix(prefix) {
        Some(rest) => rest.is_empty() || rest.starts_with('/'),
        None => false,
    }
}

fn is_suspicious(path: &str) -> bool {
    if path.contains("//") || path.contains('\\') {
        return true;
    }
    let lower = path.to_ascii_lowercase();
    if lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c") {
        return true;
    }
    path.split('/').any(|seg| seg == "." || seg == "..")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segment_boundaries() {
        let f = PathFilter::new(["/api/v1", "/static/", "/.well-known/openid-configuration"]);
        assert!(f.allows("/api/v1"));
        assert!(f.allows("/api/v1/devices"));
        assert!(!f.allows("/api/v1x"));
        assert!(!f.allows("/api"));
        assert!(f.allows("/static/app.js"));
        assert!(!f.allows("/static"));
        assert!(f.allows("/.well-known/openid-configuration"));
        assert!(!f.allows("/admin"));
        assert!(!f.allows(""));
    }

    #[test]
    fn traversal_blocked() {
        let f = PathFilter::new(["/api/v1"]);
        assert!(!f.allows("/api/v1/../admin"));
        assert!(!f.allows("/api/v1/%2e%2e/admin"));
        assert!(!f.allows("/api/v1/%2E%2E/admin"));
        assert!(!f.allows("/api/v1/./x"));
        assert!(!f.allows("/api/v1//x"));
        assert!(!f.allows("/api/v1/a%2fb"));
        assert!(!f.allows("/api/v1\\x"));
    }

    #[test]
    fn deny_wins_over_allow() {
        let f = PathFilter::new(["/"]).deny(["/scim", "/metrics"]);
        assert!(f.allows("/api/admin/overview"));
        assert!(f.allows("/users"));
        assert!(!f.allows("/scim/v2/Users"));
        assert!(!f.allows("/SCIM/v2/Users"));
        assert!(!f.allows("/metrics"));
        assert!(f.allows("/metricsx"));
    }

    #[test]
    fn root_allows_all_and_empty_denies_all() {
        assert!(PathFilter::new(["/"]).allows("/anything"));
        assert!(!PathFilter::default().allows("/"));
    }
}
