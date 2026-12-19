//! 콘솔에서 사용자 한 명을 계정 테이블(내장 사용자 DB)에 만들고(`POST /api/admin/users`) 지운다
//! (`DELETE /api/admin/users/{username}`). 둘 다 SUPER_ADMIN. 관리자도 이 테이블의 사용자다(역할 `SUPER_ADMIN`/`ADMIN`).
//!
//! 비밀번호는 평문으로 받아 비밀번호 정책(길이·흔한 비밀번호·유출 확인)을 거친 뒤 서버에서 argon2id로 해시한다.
//! 평문은 저장하거나 기록하지 않는다. 외부 DBMS·LDAP 사용자는 그 시스템에서 만든다.

use super::*;
use crate::dynamic_db::{CreateUserOutcome, DeleteUserOutcome, NewEmbeddedUser};

#[derive(Deserialize)]
pub(crate) struct CreateUserRequest {
    username: String,
    password: String,
    name: String,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    department: Option<String>,
    #[serde(default)]
    roles: Vec<String>,
}

const MAX_ROLES: usize = 20;

/// 입력 검사. 문제가 있으면 화면에 보일 문구를 돌려준다.
fn validate(req: &CreateUserRequest) -> Result<NewEmbeddedUser, String> {
    let username = req.username.trim();
    if username.is_empty() || username.chars().count() > 64 {
        return Err("아이디는 1~64자여야 합니다.".into());
    }
    if !username.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@')) {
        return Err("아이디는 영문·숫자와 . _ - @만 쓸 수 있습니다.".into());
    }
    let name = req.name.trim();
    if name.is_empty() || name.chars().count() > 100 {
        return Err("이름은 1~100자여야 합니다.".into());
    }
    let email = req.email.as_deref().map(str::trim).filter(|e| !e.is_empty());
    if let Some(e) = email {
        if e.len() > 254 || !e.contains('@') || e.contains(char::is_whitespace) {
            return Err("이메일 형식이 올바르지 않습니다.".into());
        }
    }
    let department = req.department.as_deref().map(str::trim).filter(|d| !d.is_empty());
    if department.is_some_and(|d| d.chars().count() > 100) {
        return Err("부서는 100자 이하여야 합니다.".into());
    }
    let mut roles: Vec<String> = Vec::new();
    for r in req.roles.iter().map(|r| r.trim().to_ascii_uppercase()).filter(|r| !r.is_empty()) {
        if r.len() > 64 || !r.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(format!("역할 {r}는 영문 대문자·숫자·_만 쓸 수 있습니다."));
        }
        if !roles.contains(&r) {
            roles.push(r);
        }
    }
    if roles.len() > MAX_ROLES {
        return Err(format!("역할은 {MAX_ROLES}개까지입니다."));
    }
    Ok(NewEmbeddedUser {
        username: username.to_string(),
        password_hash: String::new(),
        name: name.to_string(),
        email: email.map(str::to_string),
        department: department.map(str::to_string),
        roles,
    })
}

fn user_exists() -> Response {
    oauth_error(StatusCode::CONFLICT, "user_exists", "같은 아이디의 사용자가 이미 있습니다(사용 중지된 사용자 포함).")
}

pub(crate) async fn admin_create_user_handler(State(state): State<Arc<AppState>>, Json(req): Json<CreateUserRequest>) -> Response {
    let mut user = match validate(&req) {
        Ok(u) => u,
        Err(msg) => return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", &msg),
    };
    let table = state.db.current_config().password_reset.user_table;
    // 비밀번호 정책보다 먼저 본다(정책 검사는 같은 아이디의 기존 비밀번호와 비교하므로 다른 오류가 난다).
    if state.db.embedded_username_taken(&table, &user.username).unwrap_or(false) {
        return user_exists();
    }
    if let Err((st, code, msg)) = password_policy::check_new_password(&state, &user.username, &req.password).await {
        return oauth_error(st, code, &msg);
    }
    let Some(hash) = mesh_common::compute_hash_hex("argon2id", req.password.trim()) else {
        return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "비밀번호를 처리하지 못했습니다.");
    };
    user.password_hash = hash;
    match state.db.create_embedded_user(&table, &user) {
        Ok(CreateUserOutcome::Created { sub }) => {
            password_policy::record_change(&state, &user.username, &user.password_hash);
            state.db.log_audit("SSO_USER_CREATED_BY_ADMIN", &user.username, &sub, &format!("roles={}", user.roles.join(",")));
            (StatusCode::CREATED, Json(json!({ "sub": sub, "username": user.username }))).into_response()
        }
        Ok(CreateUserOutcome::Exists) => user_exists(),
        Ok(CreateUserOutcome::ExternalDb) => oauth_error(
            StatusCode::BAD_REQUEST,
            "external_user_db",
            "사용자 DB가 외부 DBMS라 콘솔에서 만들 수 없습니다. 그 시스템에서 만드세요.",
        ),
        Err(e) => {
            warn!("SSO user create failed: {e}");
            oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", &format!("사용자를 만들지 못했습니다: {e}"))
        }
    }
}

/// 사용자를 지우고, 그 사용자의 세션·리프레시 토큰·터널을 모두 끝낸다(지운 뒤 남은 자격으로 들어오지 못하게).
pub(crate) async fn admin_delete_user_handler(State(state): State<Arc<AppState>>, Path(username): Path<String>) -> Response {
    let username = username.trim().to_string();
    if username.is_empty() || username.chars().count() > 64 {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "아이디가 올바르지 않습니다.");
    }
    // 관리자도 같은 계정 테이블에 있다. 마지막 SUPER_ADMIN을 지우면 아무도 관리할 수 없다.
    let supers: Vec<_> = state.db.list_admin_accounts().unwrap_or_default().into_iter().filter(|a| a.role == crate::dynamic_db::ROLE_SUPER_ADMIN).collect();
    if supers.len() == 1 && supers[0].admin_id.eq_ignore_ascii_case(&username) {
        return oauth_error(StatusCode::BAD_REQUEST, "last_super_admin", "마지막 SUPER_ADMIN 계정은 삭제할 수 없습니다.");
    }
    let table = state.db.current_config().password_reset.user_table;
    match state.db.delete_embedded_user(&table, &username) {
        Ok(DeleteUserOutcome::Deleted { sub }) => {
            let mut ended = 0;
            if !sub.is_empty() {
                let _ = state.store.revoke_refresh(false, Some(&sub), None).await;
                ended = sessions::end_user_sessions(&state, &sub, "User deleted").await;
                tunnels::close_user_tunnels(&state, &sub).await;
            }
            state.db.log_audit("SSO_USER_DELETED_BY_ADMIN", &username, &sub, &format!("sessions_ended={ended}"));
            (StatusCode::OK, Json(json!({ "sub": sub, "username": username, "sessions_ended": ended }))).into_response()
        }
        Ok(DeleteUserOutcome::NotFound) => oauth_error(StatusCode::NOT_FOUND, "user_not_found", "그 아이디의 사용자가 없습니다."),
        Ok(DeleteUserOutcome::ExternalDb) => oauth_error(
            StatusCode::BAD_REQUEST,
            "external_user_db",
            "사용자 DB가 외부 DBMS라 콘솔에서 지울 수 없습니다. 그 시스템에서 지우세요.",
        ),
        Err(e) => {
            warn!("SSO user delete failed: {e}");
            oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error", &format!("사용자를 지우지 못했습니다: {e}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(username: &str, name: &str, roles: &[&str]) -> CreateUserRequest {
        CreateUserRequest {
            username: username.into(),
            password: String::new(),
            name: name.into(),
            email: Some(" a@b.c ".into()),
            department: None,
            roles: roles.iter().map(|r| r.to_string()).collect(),
        }
    }

    #[test]
    fn validates_input() {
        let u = validate(&req(" newuser ", " 한 ", &["user", "SSO_USER", "USER"])).unwrap();
        assert_eq!(u.username, "newuser");
        assert_eq!(u.name, "한");
        assert_eq!(u.email.as_deref(), Some("a@b.c"));
        assert_eq!(u.roles, vec!["USER".to_string(), "SSO_USER".to_string()], "대문자로, 중복 없이");
        assert!(validate(&req("", "x", &[])).is_err());
        assert!(validate(&req("a b", "x", &[])).is_err());
        assert!(validate(&req("a';--", "x", &[])).is_err());
        assert!(validate(&req("ok", "", &[])).is_err());
        assert!(validate(&req("ok", "x", &["BAD-ROLE"])).is_err());
        let mut r = req("ok", "x", &[]);
        r.email = Some("no-at".into());
        assert!(validate(&r).is_err());
    }
}
