//! HTTP 경로: [`mesh_proto::paths`]의 REGISTER, MAP, ENDPOINTS, UPDATE, REMOTE_HOST, LOGOUT.

use crate::control::{Control, ControlError};
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use mesh_proto::control::{error_codes, ApiError, EndpointUpdate, MapQuery, RegisterRequest};
use mesh_proto::paths;
use mesh_proto::remote::RemoteHostReport;
use mesh_proto::update::{UpdateReply, UpdateReport};
use std::sync::Arc;

/// 제어 API Router. 공개 HTTPS 리스너에 붙인다.
pub fn router(control: Arc<Control>) -> Router {
    Router::new()
        .route(paths::REGISTER, post(register))
        .route(paths::MAP, get(map))
        .route(paths::ENDPOINTS, post(endpoints))
        .route(paths::UPDATE, post(update))
        .route(paths::REMOTE_HOST, post(remote_host))
        .route(paths::LOGOUT, post(logout))
        .with_state(control)
}

impl IntoResponse for ControlError {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        (status, Json(ApiError { code: self.code.to_string(), message: self.message })).into_response()
    }
}

fn bad_request(m: impl ToString) -> ControlError {
    ControlError { status: 400, code: error_codes::BAD_REQUEST, message: m.to_string() }
}

fn bearer(headers: &HeaderMap) -> Result<&str, ControlError> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or(ControlError { status: 401, code: error_codes::UNAUTHORIZED, message: "Bearer 토큰이 필요합니다".into() })
}

async fn register(
    State(c): State<Arc<Control>>,
    headers: HeaderMap,
    body: Result<Json<RegisterRequest>, JsonRejection>,
) -> Result<Response, ControlError> {
    let token = bearer(&headers)?;
    let Json(req) = body.map_err(bad_request)?;
    Ok(Json(c.register(token, req).await?).into_response())
}

async fn map(
    State(c): State<Arc<Control>>,
    headers: HeaderMap,
    q: Result<Query<MapQuery>, QueryRejection>,
) -> Result<Response, ControlError> {
    let id = c.authenticate_device(bearer(&headers)?)?;
    let Query(q) = q.map_err(bad_request)?;
    Ok(match c.poll_map(&id, &q).await? {
        Some(m) => Json(m).into_response(),
        None => StatusCode::NO_CONTENT.into_response(),
    })
}

async fn endpoints(
    State(c): State<Arc<Control>>,
    headers: HeaderMap,
    body: Result<Json<EndpointUpdate>, JsonRejection>,
) -> Result<StatusCode, ControlError> {
    let id = c.authenticate_device(bearer(&headers)?)?;
    let Json(upd) = body.map_err(bad_request)?;
    c.update_endpoints(&id, upd)?;
    Ok(StatusCode::NO_CONTENT)
}

/// 업데이트 상태를 받고, 지금 이 기기가 따라야 할 배포를 돌려준다.
async fn update(
    State(c): State<Arc<Control>>,
    headers: HeaderMap,
    body: Result<Json<UpdateReport>, JsonRejection>,
) -> Result<Json<UpdateReply>, ControlError> {
    let id = c.authenticate_device(bearer(&headers)?)?;
    let Json(report) = body.map_err(bad_request)?;
    Ok(Json(UpdateReply { order: c.report_update(&id, report)? }))
}

async fn remote_host(
    State(c): State<Arc<Control>>,
    headers: HeaderMap,
    body: Result<Json<RemoteHostReport>, JsonRejection>,
) -> Result<StatusCode, ControlError> {
    let id = c.authenticate_device(bearer(&headers)?)?;
    let Json(report) = body.map_err(bad_request)?;
    c.report_remote_host(&id, report)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn logout(State(c): State<Arc<Control>>, headers: HeaderMap) -> Result<StatusCode, ControlError> {
    let id = c.authenticate_device(bearer(&headers)?)?;
    c.logout(&id)?;
    Ok(StatusCode::NO_CONTENT)
}
