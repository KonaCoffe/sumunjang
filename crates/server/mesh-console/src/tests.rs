use std::io::Write as _;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use http_body_util::BodyExt as _;
use tower::ServiceExt as _;

use super::*;

const INDEX: &str = "<!doctype html><title>콘솔</title><script>1</script><div id=app></div>";
const JS: &str = "console.log('hello sumunjang');console.log('hello sumunjang');";

fn gz(b: &[u8]) -> &'static [u8] {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    e.write_all(b).unwrap();
    Box::leak(e.finish().unwrap().into_boxed_slice())
}

/// 시험용 자산. br은 내용 확인만 하므로 표시용 바이트를 넣는다.
fn console() -> Router {
    let assets: &'static [Asset] = Box::leak(Box::new([
        Asset { path: "/index.html", mime: "text/html; charset=utf-8", etag: "IDX", len: INDEX.len(), raw: None, gzip: Some(gz(INDEX.as_bytes())), br: Some(b"BR-INDEX") },
        Asset { path: "/assets/index-abc123.js", mime: "text/javascript; charset=utf-8", etag: "JS1", len: JS.len(), raw: None, gzip: Some(gz(JS.as_bytes())), br: Some(b"BR-JS") },
        Asset { path: "/assets/only-gzip.css", mime: "text/css; charset=utf-8", etag: "CSS", len: 4, raw: None, gzip: Some(gz(b"a{} ")), br: None },
        Asset { path: "/favicon.png", mime: "image/png", etag: "PNG", len: 3, raw: Some(b"PNG"), gzip: None, br: None },
    ]));
    router_with(Console::new(assets, &["'sha256-test'"]))
}

async fn get(path: &str, headers: &[(&str, &str)]) -> (StatusCode, HeaderMap, Vec<u8>) {
    req("GET", path, headers).await
}

async fn req(method: &str, path: &str, headers: &[(&str, &str)]) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut r = Request::builder().method(method).uri(path);
    for (k, v) in headers {
        r = r.header(*k, *v);
    }
    let res = console().oneshot(r.body(Body::empty()).unwrap()).await.unwrap();
    let status = res.status();
    let h = res.headers().clone();
    let body = res.into_body().collect().await.unwrap().to_bytes().to_vec();
    (status, h, body)
}

fn hv(h: &HeaderMap, k: header::HeaderName) -> &str {
    h.get(k).map(|v| v.to_str().unwrap()).unwrap_or("")
}

// ---- 인코딩 협상 ----

#[tokio::test]
async fn br을_가장_먼저_고른다() {
    let (s, h, b) = get("/assets/index-abc123.js", &[("accept-encoding", "gzip, deflate, br, zstd")]).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(hv(&h, header::CONTENT_ENCODING), "br");
    assert_eq!(b, b"BR-JS");
    assert_eq!(hv(&h, header::VARY), "Accept-Encoding");
    assert_eq!(hv(&h, header::ETAG), "\"JS1-br\"");
    assert_eq!(hv(&h, header::CONTENT_LENGTH), "5");
}

#[tokio::test]
async fn gzip만_받으면_gzip() {
    let (_, h, b) = get("/assets/index-abc123.js", &[("accept-encoding", "gzip")]).await;
    assert_eq!(hv(&h, header::CONTENT_ENCODING), "gzip");
    let mut out = String::new();
    flate2::read::GzDecoder::new(&b[..]).read_to_string(&mut out).unwrap();
    assert_eq!(out, JS);
    assert_eq!(hv(&h, header::ETAG), "\"JS1-gz\"");
}

#[tokio::test]
async fn q값을_따른다() {
    let (_, h, _) = get("/assets/index-abc123.js", &[("accept-encoding", "br;q=0.5, gzip;q=0.9")]).await;
    assert_eq!(hv(&h, header::CONTENT_ENCODING), "gzip");
    let (_, h, _) = get("/assets/index-abc123.js", &[("accept-encoding", "br;q=0, gzip")]).await;
    assert_eq!(hv(&h, header::CONTENT_ENCODING), "gzip");
    let (_, h, _) = get("/assets/index-abc123.js", &[("accept-encoding", "*")]).await;
    assert_eq!(hv(&h, header::CONTENT_ENCODING), "br");
}

#[tokio::test]
async fn 압축을_받지_않으면_풀어서_준다() {
    for ae in [None, Some("identity"), Some("deflate"), Some("br;q=0, gzip;q=0")] {
        let headers: Vec<(&str, &str)> = ae.map(|v| vec![("accept-encoding", v)]).unwrap_or_default();
        let (s, h, b) = get("/assets/index-abc123.js", &headers).await;
        assert_eq!(s, StatusCode::OK, "{ae:?}");
        assert!(h.get(header::CONTENT_ENCODING).is_none(), "{ae:?}");
        assert_eq!(String::from_utf8(b).unwrap(), JS, "{ae:?}");
        assert_eq!(hv(&h, header::CONTENT_LENGTH), JS.len().to_string());
        assert_eq!(hv(&h, header::ETAG), "\"JS1\"");
        assert_eq!(hv(&h, header::VARY), "Accept-Encoding");
    }
}

#[tokio::test]
async fn br이_없으면_gzip() {
    let (_, h, _) = get("/assets/only-gzip.css", &[("accept-encoding", "br")]).await;
    // br만 받는다고 했지만 br 표현이 없으므로 원본
    assert!(h.get(header::CONTENT_ENCODING).is_none());
    let (_, h, _) = get("/assets/only-gzip.css", &[("accept-encoding", "br, gzip")]).await;
    assert_eq!(hv(&h, header::CONTENT_ENCODING), "gzip");
}

#[tokio::test]
async fn 압축하지_않는_형식은_원본과_vary_없음() {
    let (s, h, b) = get("/favicon.png", &[("accept-encoding", "br, gzip")]).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b, b"PNG");
    assert!(h.get(header::CONTENT_ENCODING).is_none());
    assert!(h.get(header::VARY).is_none());
    assert_eq!(hv(&h, header::CONTENT_TYPE), "image/png");
}

// ---- 캐시 헤더 ----

#[tokio::test]
async fn 지문_붙은_자산은_오래_캐시() {
    let (_, h, _) = get("/assets/index-abc123.js", &[]).await;
    assert_eq!(hv(&h, header::CACHE_CONTROL), "public, max-age=31536000, immutable");
    assert_eq!(hv(&h, header::X_CONTENT_TYPE_OPTIONS), "nosniff");
}

#[tokio::test]
async fn index와_나머지는_no_cache() {
    for p in ["/", "/index.html", "/favicon.png", "/devices"] {
        let (_, h, _) = get(p, &[]).await;
        assert_eq!(hv(&h, header::CACHE_CONTROL), "no-cache", "{p}");
    }
}

#[tokio::test]
async fn html에는_csp와_프레임_금지() {
    let (_, h, _) = get("/", &[]).await;
    let csp = hv(&h, header::CONTENT_SECURITY_POLICY);
    assert!(csp.contains("script-src 'self' 'sha256-test'"), "{csp}");
    assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
    assert!(!csp.contains("'unsafe-eval'"));
    assert_eq!(hv(&h, header::X_FRAME_OPTIONS), "DENY");
    assert_eq!(hv(&h, header::REFERRER_POLICY), "no-referrer");
    // 자바스크립트 파일에는 CSP를 붙이지 않는다(문서에만 의미가 있다).
    let (_, h, _) = get("/assets/index-abc123.js", &[]).await;
    assert!(h.get(header::CONTENT_SECURITY_POLICY).is_none());
}

#[tokio::test]
async fn etag가_맞으면_304() {
    let (s, h, b) = get("/assets/index-abc123.js", &[("accept-encoding", "br"), ("if-none-match", "\"JS1-br\"")]).await;
    assert_eq!(s, StatusCode::NOT_MODIFIED);
    assert!(b.is_empty());
    assert_eq!(hv(&h, header::ETAG), "\"JS1-br\"");
    assert_eq!(hv(&h, header::CACHE_CONTROL), "public, max-age=31536000, immutable");
    // 다른 표현의 ETag, 약한 ETag, 목록도 같은 내용으로 본다
    for inm in ["\"JS1-gz\"", "W/\"JS1\"", "\"nope\", \"JS1\"", "*"] {
        let (s, _, _) = get("/assets/index-abc123.js", &[("if-none-match", inm)]).await;
        assert_eq!(s, StatusCode::NOT_MODIFIED, "{inm}");
    }
    let (s, _, _) = get("/assets/index-abc123.js", &[("if-none-match", "\"JS2\"")]).await;
    assert_eq!(s, StatusCode::OK);
}

// ---- SPA 대체 경로 ----

#[tokio::test]
async fn 화면_경로는_index를_준다() {
    for p in ["/devices", "/devices/d-alice-laptop", "/egress/rules?x=1", "/groups/dev/"] {
        let (s, h, b) = get(p, &[]).await;
        assert_eq!(s, StatusCode::OK, "{p}");
        assert!(hv(&h, header::CONTENT_TYPE).starts_with("text/html"), "{p}");
        assert_eq!(String::from_utf8(b).unwrap(), INDEX, "{p}");
    }
}

#[tokio::test]
async fn api와_assets의_없는_경로는_404() {
    let (s, h, b) = get("/api/v1/nope", &[]).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(hv(&h, header::CONTENT_TYPE), "application/json");
    assert!(String::from_utf8(b).unwrap().contains("not_found"));
    let (s, _, _) = get("/api", &[]).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // 배포 뒤 옛 조각 요청에 HTML을 주면 브라우저가 스크립트로 읽다 깨진다.
    let (s, h, _) = get("/assets/Old-zzz.js", &[]).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(hv(&h, header::CACHE_CONTROL), "no-store");
}

#[tokio::test]
async fn 지운_관리_화면_경로는_404() {
    for p in ["/admin", "/admin/", "/admin/x"] {
        let (s, h, _) = get(p, &[]).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{p}");
        assert!(hv(&h, header::CONTENT_TYPE).starts_with("text/plain"), "{p}");
    }
    // 이름이 비슷한 화면 경로(/admins)는 콘솔 화면이다.
    let (s, _, _) = get("/admins", &[]).await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn head는_본문_없이_같은_헤더() {
    let (s, h, b) = req("HEAD", "/assets/index-abc123.js", &[("accept-encoding", "gzip")]).await;
    assert_eq!(s, StatusCode::OK);
    assert!(b.is_empty());
    assert_eq!(hv(&h, header::CONTENT_ENCODING), "gzip");
    assert_ne!(hv(&h, header::CONTENT_LENGTH), "0");
}

#[tokio::test]
async fn get_head_밖은_405() {
    let (s, h, _) = req("POST", "/", &[]).await;
    assert_eq!(s, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(hv(&h, header::ALLOW), "GET, HEAD");
    let (s, _, _) = req("POST", "/api/v1/nope", &[]).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

// ---- 실제로 넣은 자산(dist가 있든 없든) ----

#[tokio::test]
async fn 넣어둔_index를_준다() {
    let res = router().oneshot(Request::get("/").header("accept-encoding", "gzip").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()[header::CONTENT_ENCODING], "gzip");
    let gz = res.into_body().collect().await.unwrap().to_bytes();
    let mut html = String::new();
    flate2::read::GzDecoder::new(&gz[..]).read_to_string(&mut html).unwrap();
    assert!(html.contains("<html"));
    if is_built() {
        assert!(html.contains("/assets/"), "빌드된 index는 지문 붙은 자산을 부른다");
        // 넣어 둔 지문 자산은 모두 immutable로 나간다
        for a in embedded::EMBEDDED.iter().filter(|a| a.path.starts_with("/assets/")) {
            let res = router().oneshot(Request::get(a.path).body(Body::empty()).unwrap()).await.unwrap();
            assert_eq!(res.status(), StatusCode::OK, "{}", a.path);
            assert_eq!(res.headers()[header::CACHE_CONTROL], "public, max-age=31536000, immutable");
        }
    } else {
        assert!(html.contains("npm run build"));
    }
}

#[test]
fn 인라인_스크립트_해시가_있다() {
    // 빌드된 index.html에는 테마 스크립트가 인라인으로 있다. 해시가 없으면 CSP가 그것을 막는다.
    if is_built() {
        assert!(!embedded::INDEX_SCRIPT_HASHES.is_empty());
        assert!(embedded::INDEX_SCRIPT_HASHES.iter().all(|h| h.starts_with("'sha256-")));
    }
}

