//! 자체 업데이트 정보 배포(설계 4.7): `GET /api/v1/updates/{os}/{channel}`.
//!
//! 릴리스 빌드가 `mesh-update-sign manifest`로 서명한 파일을 `<data_dir>/updates/<os>/<channel>.json`에 두면
//! 그대로 돌려준다. 서버는 서명 키를 갖지 않으며 내용을 바꾸지 않는다. 확인은 클라이언트가 내장 공개키로 한다
//! (`mesh-update` crate). 내용이 서명으로 지켜지므로 인증 없이 공개 리스너에 건다.
//!
//! - 모르는 OS, 규칙에 맞지 않는 채널 이름(경로 문자 포함): 404
//! - 파일 없음: 404
//! - 파일이 [`SignedManifest`] 형식이 아님: 500(운영자가 잘못 둔 파일을 클라이언트에 퍼뜨리지 않는다)

use axum::extract::{Path, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use mesh_proto::update::{is_channel_name, SignedManifest, UpdateManifest, FORMAT, OSES};
use serde::Serialize;
use std::path::PathBuf;
use std::sync::Arc;

pub fn router(dir: PathBuf) -> Router {
    Router::new()
        .route(&format!("{}/:os/:channel", mesh_proto::paths::UPDATES), get(manifest))
        .with_state(Arc::new(dir))
}

async fn manifest(State(dir): State<Arc<PathBuf>>, Path((os, channel)): Path<(String, String)>) -> Response {
    if !OSES.contains(&os.as_str()) || !is_channel_name(&channel) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let path = dir.join(&os).join(format!("{channel}.json"));
    let bytes = match tokio::fs::read(&path).await {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            tracing::warn!("업데이트 정보 {} 읽기 실패: {e}", path.display());
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    match serde_json::from_slice::<SignedManifest>(&bytes) {
        Ok(m) if m.format == FORMAT && !m.signatures.is_empty() => {}
        _ => {
            tracing::warn!("업데이트 정보 {}가 서명된 형식이 아닙니다", path.display());
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    }
    ([(header::CONTENT_TYPE, "application/json"), (header::CACHE_CONTROL, "no-cache")], bytes).into_response()
}

/// 올려 둔 업데이트 하나(관리 콘솔 표시용).
///
/// 서명은 확인하지 않는다(서버에는 릴리스 공개키가 없다). 믿을지는 기기가 정한다.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Available {
    pub os: String,
    pub channel: String,
    pub version: String,
    pub published_at: u64,
    pub expired: bool,
    pub notes: String,
}

/// `<dir>/<os>/<channel>.json`을 모두 읽는다. 읽지 못하거나 폴더·이름과 내용이 다른 파일은 건너뛴다.
pub async fn available(dir: &std::path::Path) -> Vec<Available> {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let mut out = vec![];
    for os in OSES {
        let Ok(mut rd) = tokio::fs::read_dir(dir.join(os)).await else { continue };
        while let Ok(Some(e)) = rd.next_entry().await {
            let path = e.path();
            let channel = path.file_stem().and_then(|n| n.to_str()).unwrap_or_default().to_string();
            if path.extension().is_none_or(|x| x != "json") || !is_channel_name(&channel) {
                continue;
            }
            let manifest = tokio::fs::read(&path)
                .await
                .ok()
                .and_then(|b| serde_json::from_slice::<SignedManifest>(&b).ok())
                .and_then(|m| m.payload_bytes().ok())
                .and_then(|p| serde_json::from_slice::<UpdateManifest>(&p).ok());
            match manifest {
                Some(m) if m.os == *os && m.channel == channel => out.push(Available {
                    os: m.os,
                    channel,
                    version: m.version,
                    published_at: m.published_at,
                    expired: m.expires_at != 0 && now >= m.expires_at,
                    notes: m.notes,
                }),
                _ => tracing::warn!("업데이트 정보 {}를 읽을 수 없거나 OS·채널이 다릅니다", path.display()),
            }
        }
    }
    out.sort_by(|a, b| (&a.os, &a.channel).cmp(&(&b.os, &b.channel)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    async fn get_status(app: &Router, uri: &str) -> (StatusCode, Vec<u8>) {
        let r = app.clone().oneshot(Request::get(uri).body(Body::empty()).unwrap()).await.unwrap();
        let s = r.status();
        (s, axum::body::to_bytes(r.into_body(), 1 << 20).await.unwrap().to_vec())
    }

    #[tokio::test]
    async fn serves_signed_files_as_is_and_refuses_paths_and_broken_files() {
        let dir = tempfile_dir();
        std::fs::create_dir_all(dir.join("macos")).unwrap();
        let signed = r#"{"format":1,"payload":"e30=","signatures":[{"key_id":"00","sig":"AA=="}]}"#;
        std::fs::write(dir.join("macos/stable.json"), signed).unwrap();
        std::fs::write(dir.join("macos/broken.json"), "{}").unwrap();
        std::fs::write(dir.join("secret.json"), signed).unwrap();
        let app = router(dir.clone());

        let (s, body) = get_status(&app, "/api/v1/updates/macos/stable").await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(body, signed.as_bytes(), "서명된 바이트를 바꾸지 않는다");
        assert_eq!(get_status(&app, "/api/v1/updates/macos/beta").await.0, StatusCode::NOT_FOUND);
        assert_eq!(get_status(&app, "/api/v1/updates/macos/broken").await.0, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(get_status(&app, "/api/v1/updates/beos/stable").await.0, StatusCode::NOT_FOUND);
        for bad in ["/api/v1/updates/macos/..%2Fsecret", "/api/v1/updates/macos/Stable", "/api/v1/updates/macos/stable.json"] {
            assert_eq!(get_status(&app, bad).await.0, StatusCode::NOT_FOUND, "{bad}");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn tempfile_dir() -> PathBuf {
        let d = std::env::temp_dir().join(format!("mesh-updates-{}-{}", std::process::id(), line!()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }
}
