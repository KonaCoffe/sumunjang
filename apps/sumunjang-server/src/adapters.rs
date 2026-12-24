//! 모듈 사이를 잇는 어댑터. 모듈은 서로 모르고 trait만 알며, 구현은 여기에만 있다.

use axum::http::{header, HeaderMap};
use futures_util::future::BoxFuture;
use mesh_control::{Control, SsoIdentity, SsoVerifier, VerifyError};
use mesh_directory::model::User;
use mesh_directory::{Actor, AdminAuth, AuthError, Change, DeviceSource, DirectoryStore, Kind};
use mesh_identity::Identity;
use mesh_proto::policy::DeviceInfo;
use std::sync::Arc;
use tracing::warn;

/// 기기 등록 때 받은 SSO access token을 같은 프로세스의 `mesh-identity`로 검증한다(네트워크 왕복 없음).
/// 검증한 사용자는 기준정보에 반영한다([`sync_user`]).
pub struct IdentitySso {
    pub identity: Arc<Identity>,
    pub directory: Arc<DirectoryStore>,
}

impl SsoVerifier for IdentitySso {
    fn verify<'a>(&'a self, access_token: &'a str) -> mesh_control::sso::BoxFuture<'a, Result<SsoIdentity, VerifyError>> {
        Box::pin(async move {
            let u = self.identity.verify_access_token(access_token).map_err(VerifyError::Invalid)?;
            let id = SsoIdentity { sub: u.sub, login: u.login, display_name: u.display_name, groups: u.groups };
            if let Err(e) = sync_user(&self.directory, &id) {
                // 기준정보에 못 넣으면 그 사용자의 기기는 권한이 없다(기본 거부). 등록 자체는 막지 않는다.
                warn!(sub = %id.sub, "기준정보 사용자 반영 실패: {e}");
            }
            Ok(id)
        })
    }
}

/// 개인 설정 API의 인증: SSO access token을 검증하고 기준정보에 반영한 뒤, 비활성 사용자는 거부한다.
pub struct IdentityPrefs {
    pub identity: Arc<Identity>,
    pub directory: Arc<DirectoryStore>,
}

impl mesh_prefs::PrefsAuth for IdentityPrefs {
    fn authenticate(&self, access_token: &str) -> Result<String, mesh_prefs::PrefsAuthError> {
        let deny = |status: u16, code: &str, message: String| mesh_prefs::PrefsAuthError {
            status,
            code: code.into(),
            message,
        };
        let u = self
            .identity
            .verify_access_token(access_token)
            .map_err(|e| deny(401, mesh_proto::control::error_codes::UNAUTHORIZED, e))?;
        let id = SsoIdentity { sub: u.sub, login: u.login, display_name: u.display_name, groups: u.groups };
        if let Err(e) = sync_user(&self.directory, &id) {
            warn!(sub = %id.sub, "기준정보 사용자 반영 실패: {e}");
        }
        // 기준정보에 없거나 비활성이면 거부한다(기본 거부).
        match self.directory.get::<User>(&id.sub) {
            Some(user) if user.active => Ok(id.sub),
            _ => Err(deny(403, mesh_proto::control::error_codes::FORBIDDEN, "사용할 수 없는 사용자입니다".into())),
        }
    }
}

/// SSO 사용자를 기준정보 `User`로 반영한다.
/// - 없으면 만든다(활성).
/// - 있으면 SSO에서 오는 값(표시 이름, 그룹)만 바꾸고, 관리자가 정한 `active`·`attributes`·`roles`는 그대로 둔다.
///   비활성으로 바꾼 사용자가 다시 로그인해도 활성으로 돌아가지 않는다.
pub fn sync_user(dir: &DirectoryStore, id: &SsoIdentity) -> Result<bool, mesh_directory::DirError> {
    let mut groups = id.groups.clone();
    groups.sort();
    groups.dedup();
    let display_name = if id.display_name.is_empty() { id.login.clone() } else { id.display_name.clone() };
    let user = match dir.get::<User>(&id.sub) {
        Some(u) if u.display_name == display_name && u.groups == groups => return Ok(false),
        Some(mut u) => {
            u.display_name = display_name;
            u.groups = groups;
            u
        }
        None => User {
            sub: id.sub.clone(),
            email: String::new(),
            display_name,
            roles: vec![],
            groups,
            attributes: Default::default(),
            active: true,
        },
    };
    let data = serde_json::to_value(&user).expect("User는 JSON으로 바뀐다");
    dir.apply(&Actor::system("sso-sync"), &[Change::Upsert { kind: Kind::User, data }], None)?;
    Ok(true)
}

/// 기준정보 API의 관리자 인증: `mesh-identity` 관리자 콘솔 토큰(`Authorization: Bearer`).
pub struct IdentityAdmin(pub Arc<Identity>);

pub(crate) fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|t| !t.is_empty())
}

impl AdminAuth for IdentityAdmin {
    fn authenticate<'a>(&'a self, headers: &'a HeaderMap) -> BoxFuture<'a, Result<Actor, AuthError>> {
        Box::pin(async move {
            let token = bearer(headers).ok_or(AuthError::Unauthenticated)?;
            let a = self.0.verify_admin_token(token).map_err(|_| AuthError::Unauthenticated)?;
            Ok(Actor { id: a.id, name: a.name, read_only: false })
        })
    }
}

/// 정책 미리보기·경로 시뮬레이터가 쓰는 기기 목록 = `mesh-control`에 등록된 기기.
pub struct ControlDevices(pub Arc<Control>);

impl DeviceSource for ControlDevices {
    fn devices(&self) -> Vec<DeviceInfo> {
        self.0.devices()
    }
}

/// 원격 데스크톱 카탈로그(`mesh-desk`)의 기기 인증·기기 목록 = `mesh-control`.
/// 사용자 인증은 `mesh-identity`이고, 원격 로그인에는 설정한 앱(`client_ids`)의 토큰만 받는다.
pub struct ControlDesk {
    pub control: Arc<Control>,
    pub identity: Arc<Identity>,
    pub client_ids: Vec<String>,
}

impl mesh_desk::DeskBackend for ControlDesk {
    fn authenticate(&self, device_token: &str) -> Result<String, mesh_desk::DeskAuthError> {
        self.control.authenticate_device(device_token).map_err(|e| mesh_desk::DeskAuthError {
            status: e.status,
            code: e.code.to_string(),
            message: e.message,
        })
    }

    fn devices(&self) -> Vec<DeviceInfo> {
        self.control.devices()
    }

    fn authenticate_user(&self, access_token: &str) -> Result<String, mesh_desk::DeskAuthError> {
        use mesh_proto::control::error_codes::{FORBIDDEN, UNAUTHORIZED};
        let deny = |status, code: &str, message: String| mesh_desk::DeskAuthError { status, code: code.into(), message };
        let u = self.identity.verify_access_token(access_token).map_err(|e| deny(401, UNAUTHORIZED, e))?;
        // 토큰 검증은 어느 앱에 발급했는지 보지 않는다. 같은 SSO를 쓰는 다른 앱의 토큰으로 PC를 열지 못하게 여기서 막는다.
        if !self.client_ids.contains(&u.client_id) {
            return Err(deny(403, FORBIDDEN, "이 앱의 로그인으로는 원격 접속을 허가할 수 없습니다".into()));
        }
        Ok(u.sub)
    }

    fn remote_host(&self, device_id: &str) -> Option<mesh_proto::remote::RemoteHostReport> {
        self.control.remote_host(device_id)
    }

    fn audit(&self, event: &str, reason: &str, user_sub: &str, from_device: &str, to_device: &str) {
        tracing::info!(event, reason, user = user_sub, from = from_device, to = to_device, "원격 로그인");
        if let Err(e) = self.control.audit_remote(event, reason, user_sub, from_device, to_device) {
            warn!("원격 로그인 감사 기록 실패: {e}");
        }
    }
}
