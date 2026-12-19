//! `/api/v1/directory/*` JSON API. 요청·응답 형식은 `docs/api/directory.md`에 있다.
//!
//! 관리자 인증은 [`AdminAuth`]로 추상화한다. 통합 바이너리가 `mesh-identity` 세션으로 구현해 꽂는다.
//! 기기 목록은 [`DeviceSource`]로 받는다(`mesh-control`의 저장소).

use crate::model::{Access, Change, EgressNode, EgressRule, Entity, GroupRule, Kind, Service, Site, Subnet, User};
use crate::store::{Actor, DirError, DirectoryStore};
use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use futures_util::future::BoxFuture;
use mesh_proto::directory::PolicyEngine;
use mesh_proto::policy::DeviceInfo;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::IpAddr;
use std::sync::Arc;

pub const BASE: &str = "/api/v1/directory";
pub const DEFAULT_LIMIT: usize = 50;
pub const MAX_LIMIT: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    /// 401: 로그인 안 됨.
    Unauthenticated,
    /// 403: 관리자 아님.
    Forbidden,
}

/// 관리자 인증. 요청 헤더(쿠키, Authorization)를 보고 [`Actor`]를 돌려준다.
pub trait AdminAuth: Send + Sync + 'static {
    fn authenticate<'a>(&'a self, headers: &'a HeaderMap) -> BoxFuture<'a, Result<Actor, AuthError>>;
}

/// 등록된 기기 목록(정책 미리보기와 경로 시뮬레이터에 쓴다).
pub trait DeviceSource: Send + Sync + 'static {
    fn devices(&self) -> Vec<DeviceInfo>;
}

/// 시험과 개발용: 모든 요청을 주어진 관리자로 본다. 운영에서 쓰면 안 된다.
pub struct InsecureAllowAll(pub Actor);

impl AdminAuth for InsecureAllowAll {
    fn authenticate<'a>(&'a self, _: &'a HeaderMap) -> BoxFuture<'a, Result<Actor, AuthError>> {
        Box::pin(async move { Ok(self.0.clone()) })
    }
}

#[derive(Clone)]
pub struct ApiState {
    pub store: Arc<DirectoryStore>,
    pub engine: Arc<dyn PolicyEngine>,
    pub devices: Arc<dyn DeviceSource>,
    pub auth: Arc<dyn AdminAuth>,
}

/// 오류 응답. `mesh_proto::control::ApiError`(`code`, `message`)에 `details`를 더한 것.
#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
    details: Option<Value>,
}

impl ApiError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self { status, code, message: message.into(), details: None }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut body = json!({"code": self.code, "message": self.message});
        if let Some(d) = self.details {
            body["details"] = d;
        }
        (self.status, Json(body)).into_response()
    }
}

impl From<DirError> for ApiError {
    fn from(e: DirError) -> Self {
        use crate::model::ChangeError;
        match e {
            DirError::Change(ChangeError::NotFound { .. }) => ApiError::new(StatusCode::NOT_FOUND, "not_found", e.to_string()),
            DirError::Change(ChangeError::Exists { .. }) => ApiError::new(StatusCode::CONFLICT, "already_exists", e.to_string()),
            DirError::Change(ChangeError::BadData(m)) => ApiError::new(StatusCode::BAD_REQUEST, "bad_request", m),
            DirError::Invalid(errors) => ApiError {
                status: StatusCode::UNPROCESSABLE_ENTITY,
                code: "validation_failed",
                message: format!("검증 오류 {}건", errors.len()),
                details: Some(json!({ "errors": errors })),
            },
            DirError::GenerationMismatch { expected, actual } => ApiError {
                status: StatusCode::CONFLICT,
                code: "generation_mismatch",
                message: e.to_string(),
                details: Some(json!({"expected": expected, "actual": actual})),
            },
            other => {
                tracing::error!(error = %other, "directory 저장소 오류");
                ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal", "저장소 오류")
            }
        }
    }
}

type ApiResult<T> = Result<Json<T>, ApiError>;

async fn require_admin(State(st): State<ApiState>, mut req: Request, next: Next) -> Response {
    let actor = match st.auth.authenticate(req.headers()).await {
        Ok(a) => a,
        Err(AuthError::Unauthenticated) => {
            return ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized", "로그인이 필요합니다").into_response()
        }
        Err(AuthError::Forbidden) => {
            return ApiError::new(StatusCode::FORBIDDEN, "forbidden", "관리자 권한이 필요합니다").into_response()
        }
    };
    // 읽기 전용 관리자는 GET과 미리보기·시뮬레이터(상태를 바꾸지 않는 POST)만.
    let path = req.uri().path();
    let read_only_post = path.ends_with("/preview") || path.ends_with("/simulate");
    if actor.read_only && req.method() != Method::GET && !read_only_post {
        return ApiError::new(StatusCode::FORBIDDEN, "forbidden", "읽기 전용 관리자입니다").into_response();
    }
    req.extensions_mut().insert(actor);
    next.run(req).await
}

/// 라우터. 경로는 `/api/v1/directory/...` 전체를 담고 있으므로 그대로 `merge`하면 된다.
pub fn router(state: ApiState) -> Router {
    fn crud<T: Entity>(r: Router<ApiState>, seg: &str) -> Router<ApiState> {
        r.route(&format!("{BASE}/{seg}"), get(list::<T>).post(create::<T>))
            .route(&format!("{BASE}/{seg}/:id"), get(get_one::<T>).put(update::<T>).delete(remove::<T>))
    }
    let mut r = Router::new();
    r = crud::<User>(r, "users");
    r = crud::<GroupRule>(r, "groups");
    r = crud::<Site>(r, "sites");
    r = crud::<Subnet>(r, "subnets");
    r = crud::<Service>(r, "services");
    r = crud::<Access>(r, "access");
    r = crud::<EgressNode>(r, "egress-nodes");
    r = crud::<EgressRule>(r, "egress-rules");
    r.route(&format!("{BASE}/generation"), get(generation))
        .route(&format!("{BASE}/check"), get(check))
        .route(&format!("{BASE}/groups/preview"), post(group_preview))
        .route(&format!("{BASE}/groups/:id/members"), get(group_members))
        .route(&format!("{BASE}/changes/preview"), post(changes_preview))
        .route(&format!("{BASE}/changes/apply"), post(changes_apply))
        .route(&format!("{BASE}/simulate"), post(simulate))
        .route(&format!("{BASE}/audit"), get(audit))
        .layer(middleware::from_fn_with_state(state.clone(), require_admin))
        .with_state(state)
}

#[derive(Debug, Deserialize)]
pub struct PageQuery {
    pub offset: Option<usize>,
    pub limit: Option<usize>,
    /// 대소문자 무시 부분 일치.
    pub q: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub total: usize,
    pub offset: usize,
    pub limit: usize,
}

fn page_bounds(q: &PageQuery) -> (usize, usize) {
    (q.offset.unwrap_or(0), q.limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT))
}

fn paginate<T>(all: Vec<T>, q: &PageQuery) -> Page<T> {
    let (offset, limit) = page_bounds(q);
    let total = all.len();
    Page { items: all.into_iter().skip(offset).take(limit).collect(), total, offset, limit }
}

async fn list<T: Entity>(State(st): State<ApiState>, Query(q): Query<PageQuery>) -> Json<Page<T>> {
    let model = st.store.model();
    let needle = q.q.as_deref().map(str::to_lowercase).filter(|s| !s.is_empty());
    let all: Vec<T> = T::table(&model)
        .values()
        .filter(|v| needle.as_deref().map(|n| v.search_text().to_lowercase().contains(n)).unwrap_or(true))
        .cloned()
        .collect();
    Json(paginate(all, &q))
}

async fn get_one<T: Entity>(State(st): State<ApiState>, Path(id): Path<String>) -> ApiResult<T> {
    st.store
        .get::<T>(&id)
        .map(Json)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", format!("{} '{id}'이(가) 없습니다", T::KIND.as_str())))
}

/// 변경 응답.
#[derive(Debug, Serialize)]
pub struct Mutation<T> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item: Option<T>,
    pub generation: u64,
    pub warnings: Vec<crate::model::Warning>,
}

#[derive(Debug, Deserialize)]
pub struct WriteQuery {
    /// 낙관적 동시성: 현재 세대와 다르면 409.
    pub expected_generation: Option<u64>,
}

fn mutate<T: Entity>(st: &ApiState, actor: &Actor, change: Change, id: &str, expected: Option<u64>) -> ApiResult<Mutation<T>> {
    let r = st.store.apply(actor, &[change], expected)?;
    Ok(Json(Mutation { item: st.store.get::<T>(id), generation: r.generation, warnings: r.warnings }))
}

fn body_id<T: Entity>(body: &Value) -> Result<String, ApiError> {
    body.get(T::ID_FIELD)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "bad_request", format!("'{}' 필드가 필요합니다", T::ID_FIELD)))
}

async fn create<T: Entity>(
    State(st): State<ApiState>,
    Extension(actor): Extension<Actor>,
    Query(w): Query<WriteQuery>,
    Json(body): Json<Value>,
) -> Result<(StatusCode, Json<Mutation<T>>), ApiError> {
    let id = body_id::<T>(&body)?;
    let r = mutate::<T>(&st, &actor, Change::Create { kind: T::KIND, data: body }, &id, w.expected_generation)?;
    Ok((StatusCode::CREATED, r))
}

async fn update<T: Entity>(
    State(st): State<ApiState>,
    Extension(actor): Extension<Actor>,
    Path(id): Path<String>,
    Query(w): Query<WriteQuery>,
    Json(mut body): Json<Value>,
) -> ApiResult<Mutation<T>> {
    let Some(obj) = body.as_object_mut() else {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "bad_request", "JSON 객체가 필요합니다"));
    };
    match obj.get(T::ID_FIELD).and_then(Value::as_str) {
        Some(b) if b != id => {
            return Err(ApiError::new(StatusCode::BAD_REQUEST, "bad_request", "경로의 ID와 본문의 ID가 다릅니다. ID는 바꿀 수 없습니다"))
        }
        Some(_) => {}
        None => {
            obj.insert(T::ID_FIELD.into(), Value::String(id.clone()));
        }
    }
    mutate::<T>(&st, &actor, Change::Update { kind: T::KIND, data: body }, &id, w.expected_generation)
}

async fn remove<T: Entity>(
    State(st): State<ApiState>,
    Extension(actor): Extension<Actor>,
    Path(id): Path<String>,
    Query(w): Query<WriteQuery>,
) -> ApiResult<Mutation<T>> {
    mutate::<T>(&st, &actor, Change::Delete { kind: T::KIND, id: id.clone() }, &id, w.expected_generation)
}

async fn generation(State(st): State<ApiState>) -> Json<Value> {
    Json(json!({"generation": st.store.generation()}))
}

async fn check(State(st): State<ApiState>) -> Json<Value> {
    Json(json!({"generation": st.store.generation(), "warnings": st.store.warnings()}))
}

#[derive(Debug, Deserialize)]
pub struct GroupPreviewRequest {
    #[serde(rename = "match")]
    pub expr: String,
    #[serde(default)]
    pub expires_field: Option<String>,
    /// 기존 그룹과 비교할 때.
    #[serde(default)]
    pub id: Option<String>,
}

async fn group_preview(State(st): State<ApiState>, Json(req): Json<GroupPreviewRequest>) -> Json<crate::store::GroupPreview> {
    Json(st.store.preview_group(&req.expr, req.expires_field.as_deref(), req.id.as_deref()))
}

async fn group_members(State(st): State<ApiState>, Path(id): Path<String>, Query(q): Query<PageQuery>) -> ApiResult<Page<User>> {
    if st.store.get::<GroupRule>(&id).is_none() {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "not_found", format!("group '{id}'이(가) 없습니다")));
    }
    let model = st.store.model();
    let members: Vec<User> = st.store.group_members(&id).iter().filter_map(|s| model.users.get(s).cloned()).collect();
    Ok(Json(paginate(members, &q)))
}

#[derive(Debug, Deserialize)]
pub struct ChangesRequest {
    pub changes: Vec<Change>,
    #[serde(default)]
    pub expected_generation: Option<u64>,
}

async fn changes_preview(State(st): State<ApiState>, Json(req): Json<ChangesRequest>) -> ApiResult<crate::store::Preview> {
    let devices = st.devices.devices();
    Ok(Json(st.store.preview(&req.changes, st.engine.as_ref(), &devices)?))
}

async fn changes_apply(
    State(st): State<ApiState>,
    Extension(actor): Extension<Actor>,
    Json(req): Json<ChangesRequest>,
) -> ApiResult<crate::store::ApplyResult> {
    Ok(Json(st.store.apply(&actor, &req.changes, req.expected_generation)?))
}

#[derive(Debug, Deserialize)]
pub struct SimulateRequest {
    pub device_id: String,
    pub dst: IpAddr,
}

async fn simulate(State(st): State<ApiState>, Json(req): Json<SimulateRequest>) -> ApiResult<mesh_proto::directory::RouteTrace> {
    use mesh_proto::directory::SnapshotSource;
    let devices = st.devices.devices();
    st.engine
        .trace_route(&st.store.snapshot(), &devices, &req.device_id, req.dst)
        .map(Json)
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "not_found", format!("기기 '{}'이(가) 없습니다", req.device_id)))
}

#[derive(Debug, Deserialize)]
pub struct AuditQuery {
    pub offset: Option<usize>,
    pub limit: Option<usize>,
    pub kind: Option<String>,
    pub entity_id: Option<String>,
}

async fn audit(State(st): State<ApiState>, Query(q): Query<AuditQuery>) -> ApiResult<Page<crate::store::AuditEntry>> {
    if let Some(k) = &q.kind {
        if Kind::parse(k).is_none() {
            return Err(ApiError::new(StatusCode::BAD_REQUEST, "bad_request", format!("알 수 없는 종류 '{k}'")));
        }
    }
    let pq = PageQuery { offset: q.offset, limit: q.limit, q: None };
    let (offset, limit) = page_bounds(&pq);
    let (items, total) = st.store.audit(offset, limit, q.kind.as_deref(), q.entity_id.as_deref())?;
    Ok(Json(Page { items, total, offset, limit }))
}
