//! 앱 설치 파일 내려받기: 로그인한 일반 사용자가 보는 화면(`/download`)이 쓴다.
//!
//! | 메서드 | 경로 | 내용 |
//! |---|---|---|
//! | GET | `/api/v1/downloads` | `<data_dir>/downloads`의 설치 파일 목록 `{ items: [{ name, os, size, modified, url }] }` |
//! | GET | `/api/v1/downloads/{file}` | 설치 파일 하나(첨부로 내려받기) |
//!
//! 운영자가 OS별 설치 파일(macOS `.pkg`/`.dmg`, Windows `.exe`/`.msi`)을 그 폴더에 두면 된다. 다른 확장자는 보이지 않는다.
//! 설치 파일은 비밀이 아니고(게이트웨이 주소만 들어 있다) 로그인 전 화면도 링크를 보여 줄 수 있게 인증 없이 연다.
//! 파일 이름은 영문·숫자와 `. _ -`만 받는다(경로 조각·숨김 파일 거절).

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;
use std::path::PathBuf;
use std::sync::Arc;

pub const PATH: &str = "/api/v1/downloads";

#[derive(Debug, Serialize, PartialEq)]
pub struct Item {
    pub name: String,
    /// `macos` | `windows`
    pub os: &'static str,
    pub size: u64,
    /// 바뀐 때(Unix 초)
    pub modified: u64,
    pub url: String,
}

pub fn router(dir: PathBuf) -> Router {
    Router::new()
        .route(PATH, get(list))
        .route(&format!("{PATH}/:file"), get(file))
        .with_state(Arc::new(dir))
}

/// 설치 파일 이름이면 그 OS.
pub fn os_of(name: &str) -> Option<&'static str> {
    let ok = !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if !ok {
        return None;
    }
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".pkg") || lower.ends_with(".dmg") {
        Some("macos")
    } else if lower.ends_with(".exe") || lower.ends_with(".msi") {
        Some("windows")
    } else {
        None
    }
}

async fn list(State(dir): State<Arc<PathBuf>>) -> Response {
    let mut items = Vec::new();
    if let Ok(mut rd) = tokio::fs::read_dir(dir.as_path()).await {
        while let Ok(Some(e)) = rd.next_entry().await {
            let name = e.file_name().to_string_lossy().into_owned();
            let Some(os) = os_of(&name) else { continue };
            let Ok(meta) = e.metadata().await else { continue };
            if !meta.is_file() {
                continue;
            }
            let modified = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            items.push(Item { url: format!("{PATH}/{name}"), name, os, size: meta.len(), modified });
        }
    }
    // OS별로 새 파일이 앞에 오게.
    items.sort_by(|a, b| a.os.cmp(b.os).then(b.modified.cmp(&a.modified)).then(a.name.cmp(&b.name)));
    ([(header::CACHE_CONTROL, "no-cache")], Json(serde_json::json!({ "items": items }))).into_response()
}

async fn file(State(dir): State<Arc<PathBuf>>, Path(name): Path<String>) -> Response {
    if os_of(&name).is_none() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let path = dir.join(&name);
    let f = match tokio::fs::File::open(&path).await {
        Ok(f) => f,
        Err(_) => return StatusCode::NOT_FOUND.into_response(),
    };
    let len = match f.metadata().await {
        Ok(m) if m.is_file() => m.len(),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    let body = Body::from_stream(tokio_util::io::ReaderStream::new(f));
    (
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (header::CONTENT_LENGTH, len.to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\"")),
            (header::CACHE_CONTROL, "no-cache".to_string()),
        ],
        body,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::Request;
    use tower::ServiceExt;

    async fn get(app: &Router, uri: &str) -> (StatusCode, Vec<u8>) {
        let r = app.clone().oneshot(Request::get(uri).body(Body::empty()).unwrap()).await.unwrap();
        let s = r.status();
        (s, axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap().to_vec())
    }

    #[test]
    fn only_installer_names() {
        assert_eq!(os_of("Sumunjang-1.0.pkg"), Some("macos"));
        assert_eq!(os_of("sumunjang-setup.EXE"), Some("windows"));
        for bad in ["", ".hidden.pkg", "../x.pkg", "a b.pkg", "notes.txt", "mesh-server.json", "a/b.exe"] {
            assert_eq!(os_of(bad), None, "{bad}");
        }
    }

    #[tokio::test]
    async fn lists_and_serves_installers_only() {
        let dir = std::env::temp_dir().join(format!("sumunjang-downloads-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("sumunjang.pkg"), b"pkg").unwrap();
        std::fs::write(dir.join("sumunjang-setup.exe"), b"exe!").unwrap();
        std::fs::write(dir.join("secret.json"), b"{}").unwrap();
        let app = router(dir.clone());

        let (s, body) = get(&app, PATH).await;
        assert_eq!(s, StatusCode::OK);
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let names: Vec<&str> = v["items"].as_array().unwrap().iter().map(|i| i["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["sumunjang.pkg", "sumunjang-setup.exe"]);
        assert_eq!(v["items"][1]["os"], "windows");
        assert_eq!(v["items"][1]["size"], 4);

        let (s, body) = get(&app, "/api/v1/downloads/sumunjang-setup.exe").await;
        assert_eq!((s, body.as_slice()), (StatusCode::OK, b"exe!".as_slice()));
        for bad in ["/api/v1/downloads/secret.json", "/api/v1/downloads/..%2Fsecret.json", "/api/v1/downloads/none.pkg"] {
            assert_eq!(get(&app, bad).await.0, StatusCode::NOT_FOUND, "{bad}");
        }
        std::fs::remove_dir_all(&dir).unwrap();

        // 폴더가 없으면 빈 목록
        let (s, body) = get(&app, PATH).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&body).unwrap()["items"], serde_json::json!([]));
    }
}
