//! 사용자별 개인 설정(`GET`/`PUT /api/v1/me/prefs/{kind}`).
//!
//! - 인증은 SSO access token(`Authorization: Bearer`). 검증은 통합 서버가 [`PrefsAuth`]로 맡긴다.
//! - 종류는 [`mesh_proto::prefs::KINDS`]만 받는다. 내용은 해석하지 않고 그대로 둔다.
//! - 비밀처럼 보이는 키에 값이 있으면 거절한다([`find_secret`]). 비밀은 기기 키체인에 둔다.
//! - 쓰기는 `base_revision`이 지금 판과 같을 때만 된다. 다르면 409와 지금 문서를 준다.

use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use mesh_proto::control::{error_codes, ApiError};
use mesh_proto::prefs::{PrefsDoc, PutPrefs, KINDS};
use mesh_store::{Migration, Store};
use rusqlite::{params, OptionalExtension};
use std::sync::{Arc, Mutex};

/// 문서 하나의 최대 크기(직렬화한 JSON). 연결 수천 개도 들어가는 크기다.
pub const MAX_DOC_BYTES: usize = 256 * 1024;

pub const MIGRATIONS: &[Migration] = &[Migration {
    module: "prefs",
    version: 1,
    sql: "CREATE TABLE user_prefs (
        sub        TEXT    NOT NULL,
        kind       TEXT    NOT NULL,
        revision   INTEGER NOT NULL,
        data       TEXT    NOT NULL,
        updated_at INTEGER NOT NULL DEFAULT (unixepoch()),
        PRIMARY KEY (sub, kind)
    );",
}];

#[derive(Debug)]
pub enum PutError {
    /// 그 사이 다른 기기가 바꿨다. 지금 문서.
    Conflict(PrefsDoc),
    Store(String),
}

/// SQLite에 둔 개인 설정.
pub struct PrefsStore {
    db: Mutex<Store>,
}

impl PrefsStore {
    pub fn open(mut store: Store) -> Result<Self, mesh_store::StoreError> {
        store.migrate(MIGRATIONS)?;
        Ok(Self { db: Mutex::new(store) })
    }

    pub fn get(&self, sub: &str, kind: &str) -> Result<PrefsDoc, String> {
        let db = self.db.lock().unwrap_or_else(|e| e.into_inner());
        read(db.conn(), sub, kind)
    }

    /// `base_revision`이 지금 판과 같으면 바꾸고 판을 하나 올린다.
    pub fn put(&self, sub: &str, kind: &str, base_revision: u64, data: &serde_json::Value) -> Result<PrefsDoc, PutError> {
        let text = data.to_string();
        let mut db = self.db.lock().unwrap_or_else(|e| e.into_inner());
        let tx = db.conn_mut().transaction().map_err(|e| PutError::Store(e.to_string()))?;
        let cur = read(&tx, sub, kind).map_err(PutError::Store)?;
        if cur.revision != base_revision {
            return Err(PutError::Conflict(cur));
        }
        let next = cur.revision + 1;
        tx.execute(
            "INSERT INTO user_prefs (sub, kind, revision, data, updated_at) VALUES (?1, ?2, ?3, ?4, unixepoch())
             ON CONFLICT (sub, kind) DO UPDATE SET revision = excluded.revision, data = excluded.data,
             updated_at = excluded.updated_at",
            params![sub, kind, next as i64, text],
        )
        .map_err(|e| PutError::Store(e.to_string()))?;
        let doc = read(&tx, sub, kind).map_err(PutError::Store)?;
        tx.commit().map_err(|e| PutError::Store(e.to_string()))?;
        Ok(doc)
    }
}

fn read(conn: &rusqlite::Connection, sub: &str, kind: &str) -> Result<PrefsDoc, String> {
    let row: Option<(i64, String, i64)> = conn
        .query_row(
            "SELECT revision, data, updated_at FROM user_prefs WHERE sub = ?1 AND kind = ?2",
            params![sub, kind],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    Ok(match row {
        Some((revision, data, updated_at)) => PrefsDoc {
            kind: kind.into(),
            revision: revision.max(0) as u64,
            data: serde_json::from_str(&data).map_err(|e| e.to_string())?,
            updated_at,
        },
        None => PrefsDoc { kind: kind.into(), revision: 0, data: serde_json::Value::Null, updated_at: 0 },
    })
}

/// 비밀처럼 보이는 키(이름을 소문자로 하고 `_`·`-`를 뺀 것)에 값이 있는 첫 경로.
/// 값이 빈 문자열·null·불리언(`has_password` 같은 표시)이면 비밀이 아니다.
pub fn find_secret(v: &serde_json::Value) -> Option<String> {
    const WORDS: &[&str] =
        &["password", "passphrase", "secret", "privatekey", "authkey", "token", "presharedkey", "vpnkey", "tunnelkey"];
    fn carries_value(v: &serde_json::Value) -> bool {
        match v {
            serde_json::Value::Null | serde_json::Value::Bool(_) => false,
            serde_json::Value::String(s) => !s.is_empty(),
            serde_json::Value::Array(a) => !a.is_empty(),
            serde_json::Value::Object(o) => !o.is_empty(),
            serde_json::Value::Number(_) => true,
        }
    }
    fn walk(v: &serde_json::Value, path: &str) -> Option<String> {
        match v {
            serde_json::Value::Object(o) => o.iter().find_map(|(k, child)| {
                let norm: String = k.chars().filter(|c| *c != '_' && *c != '-').collect::<String>().to_lowercase();
                let here = if path.is_empty() { k.clone() } else { format!("{path}.{k}") };
                if WORDS.iter().any(|w| norm.contains(w)) && carries_value(child) {
                    Some(here)
                } else {
                    walk(child, &here)
                }
            }),
            serde_json::Value::Array(a) => a.iter().enumerate().find_map(|(i, c)| walk(c, &format!("{path}[{i}]"))),
            _ => None,
        }
    }
    walk(v, "")
}

// ---- HTTP ----

/// 인증 실패. 응답은 제어 API와 같은 [`ApiError`] 모양이다.
#[derive(Debug, Clone)]
pub struct PrefsAuthError {
    pub status: u16,
    pub code: String,
    pub message: String,
}

/// SSO access token → 사용자 `sub`. 통합 서버가 `mesh-identity`와 기준정보로 구현한다(비활성 사용자는 거부).
pub trait PrefsAuth: Send + Sync + 'static {
    fn authenticate(&self, access_token: &str) -> Result<String, PrefsAuthError>;
}

#[derive(Clone)]
pub struct PrefsState {
    pub store: Arc<PrefsStore>,
    pub auth: Arc<dyn PrefsAuth>,
}

pub fn router(state: PrefsState) -> Router {
    Router::new()
        .route(&format!("{}/:kind", mesh_proto::paths::ME_PREFS), get(get_doc).put(put_doc))
        // 본문 한도: 문서 한도에 JSON 봉투 몫을 조금 더한다.
        .layer(DefaultBodyLimit::max(MAX_DOC_BYTES + 1024))
        .with_state(state)
}

fn api_error(status: u16, code: &str, message: &str) -> Response {
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (status, Json(ApiError { code: code.to_string(), message: message.to_string() })).into_response()
}

fn no_store(status: StatusCode, doc: &PrefsDoc) -> Response {
    let mut res = (status, Json(doc)).into_response();
    res.headers_mut().insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
    res
}

/// 토큰 확인과 종류 확인. 실패하면 응답.
fn check(s: &PrefsState, headers: &HeaderMap, kind: &str) -> Result<String, Box<Response>> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| Box::new(api_error(401, error_codes::UNAUTHORIZED, "Bearer 토큰이 필요합니다")))?;
    let sub = s.auth.authenticate(token).map_err(|e| Box::new(api_error(e.status, &e.code, &e.message)))?;
    if !KINDS.contains(&kind) {
        return Err(Box::new(api_error(404, error_codes::NOT_FOUND, "없는 설정 종류입니다")));
    }
    Ok(sub)
}

async fn get_doc(State(s): State<PrefsState>, Path(kind): Path<String>, headers: HeaderMap) -> Response {
    let sub = match check(&s, &headers, &kind) {
        Ok(sub) => sub,
        Err(r) => return *r,
    };
    match s.store.get(&sub, &kind) {
        Ok(doc) => no_store(StatusCode::OK, &doc),
        Err(e) => api_error(500, "internal", &format!("설정을 읽지 못했습니다: {e}")),
    }
}

async fn put_doc(
    State(s): State<PrefsState>,
    Path(kind): Path<String>,
    headers: HeaderMap,
    body: Result<Json<PutPrefs>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let sub = match check(&s, &headers, &kind) {
        Ok(sub) => sub,
        Err(r) => return *r,
    };
    let Ok(Json(req)) = body else {
        return api_error(400, error_codes::BAD_REQUEST, "본문이 올바른 JSON이 아니거나 너무 큽니다");
    };
    if req.data.to_string().len() > MAX_DOC_BYTES {
        return api_error(413, "too_large", "설정이 너무 큽니다");
    }
    if let Some(path) = find_secret(&req.data) {
        return api_error(400, error_codes::BAD_REQUEST, &format!("비밀은 서버에 저장하지 않습니다: {path}"));
    }
    match s.store.put(&sub, &kind, req.base_revision, &req.data) {
        Ok(doc) => no_store(StatusCode::OK, &doc),
        Err(PutError::Conflict(cur)) => no_store(StatusCode::CONFLICT, &cur),
        Err(PutError::Store(e)) => api_error(500, "internal", &format!("설정을 저장하지 못했습니다: {e}")),
    }
}

#[cfg(test)]
mod tests;
