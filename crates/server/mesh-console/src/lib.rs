//! 웹 콘솔 정적 파일을 내보내는 axum Router.
//!
//! `web/console/dist`를 build.rs가 미리 압축해 바이너리에 넣는다(설계: docs/frontend-design.md 9·10장).
//! 조립하는 쪽은 API 경로를 먼저 붙이고 이 Router를 마지막에 합친다.
//!
//! ```ignore
//! let app = Router::new().nest("/api/v1", api).merge(mesh_console::router());
//! ```
//!
//! - `Accept-Encoding`을 보고 br → gzip → 원본 순으로 고른다(q 값을 따른다). 응답에 `Vary: Accept-Encoding`.
//! - `/assets/*`는 파일 이름에 내용 지문이 있으므로 1년 `immutable`, 나머지(index.html 등)는 `no-cache`.
//! - 없는 경로는 SPA 대체로 index.html을 준다. 단 `/api/…`와 `/assets/…`는 404다
//!   (배포 뒤 옛 조각을 요청한 화면이 HTML을 JavaScript로 읽지 않게). 지운 React 관리 화면 `/admin`, `/admin/…`도 404다.
//! - ETag와 If-None-Match(304), HEAD를 지원한다. GET·HEAD 밖은 405.
//! - HTML에는 CSP(인라인 스크립트는 해시로만 허용), frame-ancestors 'none'을 붙인다.

use std::collections::HashMap;
use std::io::Read as _;
use std::sync::{Arc, OnceLock};

use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode, Uri};
use axum::response::Response;
use axum::Router;

mod embedded {
    include!(concat!(env!("OUT_DIR"), "/embedded.rs"));
}

/// 넣어 둔 파일 하나. 글자 자산은 `gzip`(+가능하면 `br`)만, 압축된 형식은 `raw`만 있다.
#[derive(Debug)]
pub struct Asset {
    pub(crate) path: &'static str,
    pub(crate) mime: &'static str,
    /// 원본 SHA-256 앞 16바이트(base64url). 표현마다 접미사를 붙여 강한 ETag로 쓴다.
    pub(crate) etag: &'static str,
    /// 원본 길이(바이트).
    pub(crate) len: usize,
    pub(crate) raw: Option<&'static [u8]>,
    pub(crate) gzip: Option<&'static [u8]>,
    pub(crate) br: Option<&'static [u8]>,
}

/// 콘솔이 실제로 들어 있는지(false면 빌드 안내 페이지만 있다).
pub fn is_built() -> bool {
    embedded::BUILT
}

/// 콘솔 Router. API 경로를 붙인 뒤 마지막에 `merge`한다.
pub fn router() -> Router {
    static CONSOLE: OnceLock<Console> = OnceLock::new();
    let c = CONSOLE
        .get_or_init(|| Console::new(embedded::EMBEDDED, embedded::INDEX_SCRIPT_HASHES))
        .clone();
    router_with(c)
}

fn router_with(c: Console) -> Router {
    Router::new().fallback(serve).with_state(c)
}

#[derive(Clone)]
struct Console(Arc<Inner>);

struct Inner {
    by_path: HashMap<&'static str, &'static Asset>,
    csp: HeaderValue,
}

impl Console {
    fn new(assets: &'static [Asset], script_hashes: &[&str]) -> Self {
        let by_path = assets.iter().map(|a| (a.path, a)).collect();
        let csp = format!(
            "default-src 'self'; script-src 'self'{}; style-src 'self' 'unsafe-inline'; img-src 'self' data:; \
             font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; \
             frame-ancestors 'none'",
            script_hashes.iter().fold(String::new(), |acc, h| acc + " " + h)
        );
        Console(Arc::new(Inner { by_path, csp: HeaderValue::from_str(&csp).expect("CSP 헤더 값") }))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Enc {
    Br,
    Gzip,
    Identity,
}

async fn serve(State(c): State<Console>, method: Method, uri: Uri, headers: HeaderMap) -> Response {
    let path = uri.path();
    // 없는 API는 메서드와 상관없이 404(콘솔이 POST에 405를 주면 API가 있는 것처럼 보인다).
    if path == "/api" || path.starts_with("/api/") {
        return not_found(r#"{"code":"not_found","message":"없는 API 경로입니다."}"#, "application/json");
    }
    // `/admin`은 관리 화면 주소가 아니다. 콘솔을 그리지 않고 404가 되게 한다(어느 리스너에서도 `/admin`은 없다).
    if path == "/admin" || path.starts_with("/admin/") {
        return not_found("없는 경로입니다. 관리 화면은 웹 콘솔(/)입니다.", "text/plain; charset=utf-8");
    }
    if method != Method::GET && method != Method::HEAD {
        return Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .header(header::ALLOW, "GET, HEAD")
            .body(Body::empty())
            .unwrap();
    }
    let key = if path == "/" { "/index.html" } else { path };
    let (asset, immutable) = match c.0.by_path.get(key) {
        Some(a) => (*a, key.starts_with("/assets/")),
        None if path.starts_with("/assets/") => return not_found("없는 파일입니다.", "text/plain; charset=utf-8"),
        // SPA 대체: 화면 경로(/devices/…)는 index.html이 받아서 라우팅한다.
        None => match c.0.by_path.get("/index.html") {
            Some(a) => (*a, false),
            None => return not_found("콘솔이 없습니다.", "text/plain; charset=utf-8"),
        },
    };
    respond(&c, asset, immutable, method == Method::HEAD, &headers)
}

fn respond(c: &Console, a: &Asset, immutable: bool, head: bool, req: &HeaderMap) -> Response {
    let enc = negotiate(req.get(header::ACCEPT_ENCODING), a);
    let suffix = match enc {
        Enc::Br => "-br",
        Enc::Gzip => "-gz",
        Enc::Identity => "",
    };
    let etag = HeaderValue::from_str(&format!("\"{}{}\"", a.etag, suffix)).unwrap();
    let cache = if immutable { "public, max-age=31536000, immutable" } else { "no-cache" };

    let mut b = Response::builder()
        .header(header::ETAG, etag)
        .header(header::CACHE_CONTROL, cache)
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::REFERRER_POLICY, "no-referrer");
    if a.gzip.is_some() {
        b = b.header(header::VARY, "Accept-Encoding");
    }
    if a.mime.starts_with("text/html") {
        b = b
            .header(header::CONTENT_SECURITY_POLICY, c.0.csp.clone())
            .header(header::X_FRAME_OPTIONS, "DENY");
    }

    if if_none_match(req.get(header::IF_NONE_MATCH), a.etag) {
        return b.status(StatusCode::NOT_MODIFIED).body(Body::empty()).unwrap();
    }

    let body: Vec<u8> = match enc {
        Enc::Br => a.br.expect("br 있음").to_vec(),
        Enc::Gzip => a.gzip.expect("gzip 있음").to_vec(),
        Enc::Identity => match (a.raw, a.gzip) {
            (Some(r), _) => r.to_vec(),
            (None, Some(gz)) => {
                let mut out = Vec::with_capacity(a.len);
                if flate2::read::GzDecoder::new(gz).read_to_end(&mut out).is_err() {
                    return Response::builder()
                        .status(StatusCode::INTERNAL_SERVER_ERROR)
                        .body(Body::empty())
                        .unwrap();
                }
                out
            }
            (None, None) => Vec::new(),
        },
    };
    if enc != Enc::Identity {
        b = b.header(header::CONTENT_ENCODING, if enc == Enc::Br { "br" } else { "gzip" });
    }
    b = b.header(header::CONTENT_TYPE, a.mime).header(header::CONTENT_LENGTH, body.len());
    b.status(StatusCode::OK).body(if head { Body::empty() } else { Body::from(body) }).unwrap()
}

/// Accept-Encoding의 q 값을 따라 가장 나은 표현을 고른다. 같은 q면 br → gzip → 원본.
fn negotiate(accept: Option<&HeaderValue>, a: &Asset) -> Enc {
    let accept = accept.and_then(|v| v.to_str().ok()).unwrap_or("");
    let mut q_br = None;
    let mut q_gzip = None;
    let mut q_id = None;
    let mut q_star = None;
    for part in accept.split(',') {
        let mut it = part.split(';');
        let name = it.next().unwrap_or("").trim().to_ascii_lowercase();
        let q = it
            .filter_map(|p| p.trim().strip_prefix("q=").or_else(|| p.trim().strip_prefix("Q=")))
            .filter_map(|v| v.trim().parse::<f32>().ok())
            .next()
            .unwrap_or(1.0);
        match name.as_str() {
            "br" => q_br = Some(q),
            "gzip" | "x-gzip" => q_gzip = Some(q),
            "identity" => q_id = Some(q),
            "*" => q_star = Some(q),
            _ => {}
        }
    }
    let star = q_star.unwrap_or(0.0);
    let cands = [
        (Enc::Br, a.br.is_some(), q_br.unwrap_or(star)),
        (Enc::Gzip, a.gzip.is_some(), q_gzip.unwrap_or(star)),
        // 원본은 따로 막지 않는 한 늘 받을 수 있다(RFC 9110 12.5.3).
        (Enc::Identity, true, q_id.unwrap_or(if q_star == Some(0.0) { 0.0 } else { 0.001 })),
    ];
    let mut best = (Enc::Identity, 0.0f32);
    for (enc, have, q) in cands {
        if have && q > 0.0 && q > best.1 {
            best = (enc, q);
        }
    }
    // 모두 막혔으면 원본을 준다(406보다 쓸모 있다).
    best.0
}

/// If-None-Match가 이 파일의 어느 표현과든 맞으면 참. 약한 비교(W/ 무시).
fn if_none_match(v: Option<&HeaderValue>, etag: &str) -> bool {
    let Some(v) = v.and_then(|v| v.to_str().ok()) else { return false };
    v.split(',').any(|t| {
        let t = t.trim();
        if t == "*" {
            return true;
        }
        let t = t.strip_prefix("W/").unwrap_or(t).trim_matches('"');
        t == etag || t.strip_suffix("-br").or_else(|| t.strip_suffix("-gz")) == Some(etag)
    })
}

fn not_found(msg: &'static str, mime: &'static str) -> Response {
    Response::builder()
        .status(StatusCode::NOT_FOUND)
        .header(header::CONTENT_TYPE, mime)
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(msg))
        .unwrap()
}

#[cfg(test)]
mod tests;
