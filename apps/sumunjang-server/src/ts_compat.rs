//! Tailscale 호환 서브 앱(`mesh-ts-compat`) 조립. 설정 `ts_compat.enabled`가 켜졌을 때만 만든다.
//!
//! - 기기 등록·맵은 `mesh-control`([`ControlTs`]): Tailscale 기기도 sumunjang 기기와 같은 표, 같은 주소 풀, 같은 정책.
//! - 대화형 로그인은 `mesh-identity` OIDC(인가 코드 + PKCE). 클라이언트 `ts_compat.oidc_client_id`를
//!   redirect URI `<public_url>/ts/oidc/callback`로 `mesh-identity`에 등록해 두어야 한다.
//! - DERP는 `mesh-relay`의 `/derp`가 같은 중계 허브로 맡는다(키는 이 모듈이 보관).

use crate::config::ServerConfig;
use mesh_control::{Control, ControlError};
use mesh_proto::control::{EndpointUpdate, MapQuery, NetMap, RegisterRequest, RegisterResponse};
use mesh_proto::keys::NodeKey;
use mesh_ts_compat::{BackendError, BoxFuture, HttpOidc, MeshBackend, TsCompat};
use std::sync::Arc;

pub struct ControlTs(pub Arc<Control>);

fn conv(e: ControlError) -> BackendError {
    BackendError { status: e.status, code: e.code.to_string(), message: e.message }
}

impl MeshBackend for ControlTs {
    fn register<'a>(&'a self, token: &'a str, req: RegisterRequest) -> BoxFuture<'a, Result<RegisterResponse, BackendError>> {
        Box::pin(async move { self.0.register(token, req).await.map_err(conv) })
    }

    fn authenticate_node(&self, node_key: &NodeKey) -> Result<String, BackendError> {
        self.0.authenticate_node_key(node_key).map_err(conv)
    }

    fn poll_map<'a>(&'a self, device: &'a str, since: u64, timeout_secs: u32) -> BoxFuture<'a, Result<Option<NetMap>, BackendError>> {
        Box::pin(async move {
            self.0.poll_map(device, &MapQuery { since, timeout_secs: Some(timeout_secs) }).await.map_err(conv)
        })
    }

    fn update_endpoints(&self, device: &str, upd: EndpointUpdate) -> Result<(), BackendError> {
        self.0.update_endpoints(device, upd).map_err(conv)
    }

    fn logout(&self, device: &str) -> Result<(), BackendError> {
        self.0.logout(device).map_err(conv)
    }
}

/// 설정이 켜져 있으면 만든다. `public_url`이 없으면(로그인 URL을 만들 수 없으니) 오류.
pub fn build(config: &ServerConfig, control: &Arc<Control>) -> anyhow::Result<Option<Arc<TsCompat>>> {
    let cfg = &config.ts_compat;
    if !cfg.enabled {
        return Ok(None);
    }
    let public = config
        .public_url
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("ts_compat.enabled에는 public_url이 필요합니다(Tailscale --login-server 주소)"))?
        .trim_end_matches('/');
    let listen = config.listen;
    let local_ip = if listen.ip().is_unspecified() { "127.0.0.1".to_string() } else { listen.ip().to_string() };
    let local_host = if listen.is_ipv6() && !listen.ip().is_unspecified() { format!("[{local_ip}]") } else { local_ip };
    let oidc = HttpOidc {
        authorize_endpoint: format!("{public}/oauth2/v1/authorize"),
        token_endpoint: format!("http://{local_host}:{}/oauth2/v1/token", listen.port()),
        client_id: cfg.oidc_client_id.clone(),
        http: reqwest::Client::new(),
    };
    let ts = TsCompat::new(
        cfg.clone(),
        public,
        mesh_store::Store::open(config.mesh_db())?,
        Arc::new(ControlTs(control.clone())),
        Arc::new(oidc),
    )?;
    tracing::info!(
        min = cfg.min_capver,
        max = cfg.max_capver,
        "Tailscale 호환 켜짐: --login-server={public}"
    );
    Ok(Some(ts))
}
