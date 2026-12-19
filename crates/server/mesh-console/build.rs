//! web/console/dist를 미리 압축해 바이너리에 넣는다.
//!
//! - 글자 자산(html, js, css, svg, json…)은 brotli(q11)와 gzip(9)으로 미리 압축해 두 벌만 넣는다.
//!   압축을 받지 않는 클라이언트에는 런타임에 gzip을 풀어 준다(바이너리 크기를 아끼려고 원본은 넣지 않는다).
//! - 이미 압축된 형식(png, woff2…)은 원본만 넣는다.
//! - ETag는 원본 SHA-256 앞 16바이트, index.html의 인라인 스크립트는 CSP용 해시를 뽑는다.
//! - dist가 없으면(Node 없이 cargo만 빌드) 빌드 방법을 알려 주는 안내 페이지를 넣는다.
//!
//! dist 위치는 `MESH_CONSOLE_DIST`로 바꿀 수 있다.

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use sha2::{Digest, Sha256};

fn main() {
    println!("cargo:rerun-if-env-changed=MESH_CONSOLE_DIST");
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let dist = std::env::var_os("MESH_CONSOLE_DIST")
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest.join("../../../web/console/dist"));

    let built = dist.join("index.html").is_file();
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    if built {
        println!("cargo:rerun-if-changed={}", dist.display());
        collect(&dist, &dist, &mut files);
    } else {
        // dist가 생기면 다시 돌도록 상위 폴더를 지켜본다.
        if let Some(parent) = dist.parent().filter(|p| p.is_dir()) {
            println!("cargo:rerun-if-changed={}", parent.display());
        }
        println!(
            "cargo:warning=웹 콘솔 dist가 없어 안내 페이지를 넣습니다({}). `cd web && npm ci && npm run build` 후 다시 빌드하세요.",
            dist.display()
        );
        files.push(("/index.html".into(), FALLBACK_HTML.as_bytes().to_vec()));
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut code = String::new();
    code.push_str("// build.rs가 만든 파일. 직접 고치지 않는다.\n");
    writeln!(code, "pub(crate) const BUILT: bool = {built};").unwrap();

    let index_hashes = files
        .iter()
        .find(|(p, _)| p == "/index.html")
        .map(|(_, b)| inline_script_hashes(&String::from_utf8_lossy(b)))
        .unwrap_or_default();
    writeln!(code, "pub(crate) const INDEX_SCRIPT_HASHES: &[&str] = &{index_hashes:?};").unwrap();

    code.push_str("pub(crate) static EMBEDDED: &[crate::Asset] = &[\n");
    for (i, (path, bytes)) in files.iter().enumerate() {
        let mime = mime_of(path);
        let hash = Sha256::digest(bytes);
        let etag = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&hash[..16]);
        let (raw, gzip, br) = if compressible(mime) {
            let gz = gzip(bytes);
            let brd = brotli(bytes);
            let gz_path = out.join(format!("a{i}.gz"));
            std::fs::write(&gz_path, &gz).unwrap();
            let br_part = if brd.len() < gz.len() {
                let br_path = out.join(format!("a{i}.br"));
                std::fs::write(&br_path, &brd).unwrap();
                format!("Some(include_bytes!({:?}))", br_path.display().to_string())
            } else {
                "None".into()
            };
            ("None".to_string(), format!("Some(include_bytes!({:?}))", gz_path.display().to_string()), br_part)
        } else {
            let raw_path = out.join(format!("a{i}.raw"));
            std::fs::write(&raw_path, bytes).unwrap();
            (format!("Some(include_bytes!({:?}))", raw_path.display().to_string()), "None".into(), "None".into())
        };
        writeln!(
            code,
            "    crate::Asset {{ path: {path:?}, mime: {mime:?}, etag: {etag:?}, len: {len}, raw: {raw}, gzip: {gzip}, br: {br} }},",
            len = bytes.len()
        )
        .unwrap();
    }
    code.push_str("];\n");
    std::fs::write(out.join("embedded.rs"), code).unwrap();
}

fn collect(root: &Path, dir: &Path, files: &mut Vec<(String, Vec<u8>)>) {
    let mut entries: Vec<_> = std::fs::read_dir(dir).unwrap().filter_map(Result::ok).collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let p = e.path();
        let name = e.file_name();
        if name.to_string_lossy().starts_with('.') {
            continue;
        }
        if p.is_dir() {
            collect(root, &p, files);
        } else if p.is_file() {
            let rel = p.strip_prefix(root).unwrap();
            let url: String = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .fold(String::new(), |acc, c| acc + "/" + &c);
            files.push((url, std::fs::read(&p).unwrap()));
        }
    }
}

fn mime_of(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "json" | "map" => "application/json",
        "webmanifest" => "application/manifest+json",
        "txt" => "text/plain; charset=utf-8",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "webp" => "image/webp",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        _ => "application/octet-stream",
    }
}

fn compressible(mime: &str) -> bool {
    mime.starts_with("text/") || mime == "image/svg+xml" || mime.starts_with("application/json") || mime == "application/manifest+json"
}

fn gzip(b: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    e.write_all(b).unwrap();
    e.finish().unwrap()
}

fn brotli(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut w = brotli::CompressorWriter::new(&mut out, 4096, 11, 22);
        w.write_all(b).unwrap();
    }
    out
}

/// `<script>`(src 없음) 본문의 CSP 해시 목록. 'sha256-…' 형태.
fn inline_script_hashes(html: &str) -> Vec<String> {
    let mut v = Vec::new();
    let mut rest = html;
    while let Some(start) = rest.find("<script") {
        let after = &rest[start..];
        let Some(tag_end) = after.find('>') else { break };
        let tag = &after[..tag_end];
        let body_start = tag_end + 1;
        let Some(close) = after[body_start..].find("</script>") else { break };
        let body = &after[body_start..body_start + close];
        if !tag.contains(" src=") && !body.trim().is_empty() {
            let h = Sha256::digest(body.as_bytes());
            v.push(format!("'sha256-{}'", base64::engine::general_purpose::STANDARD.encode(h)));
        }
        rest = &after[body_start + close..];
    }
    v
}

const FALLBACK_HTML: &str = r#"<!doctype html>
<html lang="ko">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>sumunjang 콘솔 — 빌드 필요</title>
<style>
  body { font-family: -apple-system, "Segoe UI", "Malgun Gothic", sans-serif; max-width: 40rem; margin: 4rem auto; padding: 0 1rem; line-height: 1.6; }
  code, pre { font-family: ui-monospace, Menlo, Consolas, monospace; }
  pre { padding: .75rem 1rem; border: 1px solid #8884; border-radius: 6px; overflow-x: auto; }
</style>
</head>
<body>
<h1>웹 콘솔이 이 바이너리에 들어 있지 않습니다</h1>
<p>서버를 빌드할 때 <code>web/console/dist</code>가 없었습니다. API는 그대로 동작합니다.</p>
<p>콘솔을 넣으려면 Node 20 이상에서 아래를 실행한 뒤 서버를 다시 빌드하세요.</p>
<pre>cd web
npm ci
npm run build
cargo build -p sumunjang-server --release</pre>
<p>dist를 다른 곳에 두었다면 <code>MESH_CONSOLE_DIST</code> 환경 변수로 경로를 알려 주세요.</p>
</body>
</html>
"#;
