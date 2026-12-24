//! 통합 서버 조립. 모듈은 서로 모르고, 여기서만 연결한다.
//!
//! | 모듈 | 경로 | 연결 |
//! |---|---|---|
//! | `mesh-identity` | `/oauth2/*`, `/.well-known/*`, `/sso/*`, `/saml/*`, `/api/admin/*` | SSO 토큰 검증을 제어에, 관리자 토큰 검증을 기준정보 API에 준다 |
//! | `mesh-control` | `/api/v1/mesh/{register,map,endpoints,update,remote-host,logout}` | 정책은 `mesh-policy`, 기기 목록은 기준정보 API에 준다 |
//! | `mesh-relay` | `/api/v1/mesh/relay` | 인증과 전달 허용은 `mesh-control` |
//! | `mesh-directory` | `/api/v1/directory/*` | 변경되면 제어에 알린다 |
//! | `mesh-policy` | — | 기준정보 스냅샷 → 기기별 정책 |
//! | `mesh-desk` | `/api/v1/me/desk`, `/api/v1/me/remote/grants`, `/api/v1/mesh/remote-host/redeem` | 앱 사용자 인증은 `mesh-identity`, 기기 인증은 `mesh-control`, 판정은 `mesh-policy` 결과 |
//! | `mesh-console` | 나머지 전부(SPA, `/`) | 마지막에 합친다 |
//! | `mesh-edge` | 공개·tailnet HTTPS 리스너 | 설정이 있을 때만 |
//! | 앱 설치 파일 | `/api/v1/downloads[/{file}]` | `<data_dir>/downloads`의 `.pkg`·`.dmg`·`.exe`·`.msi` |
//! | 업데이트 정보 | `/api/v1/updates/{os}/{channel}` | `<data_dir>/updates`의 서명된 파일을 그대로 준다(설계 4.7) |
//! | `mesh-ts-compat` | `/key`, `/ts2021`, `/ts/*`, `/derp`(`mesh-relay`) | `ts_compat.enabled`일 때만. 기기는 `mesh-control`, 로그인은 `mesh-identity` OIDC |

pub mod adapters;
pub mod admin_api;
pub mod config;
pub mod downloads;
pub mod ts_compat;
pub mod updates;

use adapters::{ControlDevices, IdentityAdmin, IdentitySso};
use axum::{routing::get, Json, Router};
use config::ServerConfig;
use mesh_control::Control;
use mesh_directory::{DirectoryStore, SharedDirectory};
use mesh_identity::{Identity, IdentityOptions};
use mesh_policy::{Engine, PolicyService};
use mesh_proto::control::RelayNode;
use mesh_relay::{Relay, RelayConfig};
use std::sync::Arc;
use tracing::{info, warn};

/// 공개 리스너에서 막는 경로 접두사. 나머지(로그인·앱 내려받기·관리 콘솔과 관리 API, SSO, 제어·중계)는 모두 공개한다.
///
/// 게이트웨이 주소 하나로 로그인한다(설계 3.6): 앱이 없는 사용자도 로그인해 설치 파일을 받아야 하고,
/// 관리자도 같은 화면으로 콘솔에 들어온다. 관리 API는 관리자 토큰(사용자 테이블의 관리자 역할)으로 지킨다.
/// 기계끼리 쓰는 경로(SCIM, Prometheus 지표)와 시험용 가짜 IdP만 tailnet 리스너에 남긴다.
pub const TAILNET_ONLY_PREFIXES: &[&str] = &["/scim", "/metrics", "/mock-external-idp"];

pub struct Server {
    pub config: ServerConfig,
    pub identity: Arc<Identity>,
    pub control: Arc<Control>,
    pub relay: Arc<Relay>,
    pub directory: Arc<DirectoryStore>,
    /// 사용자별 개인 설정(개인 원격접속 연결, VPN 프로필, 라우팅 규칙).
    pub prefs: Arc<mesh_prefs::PrefsStore>,
    /// Tailscale 호환 서브 앱(켜져 있을 때만).
    pub ts_compat: Option<Arc<mesh_ts_compat::TsCompat>>,
    /// 원격 로그인 허가. 공개·tailnet 리스너의 Router가 함께 쓴다.
    grants: Arc<mesh_desk::login::Grants>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Server {
    pub async fn build(mut config: ServerConfig) -> anyhow::Result<Self> {
        config.validate()?;
        let id_dir = config.identity_dir();
        std::fs::create_dir_all(&id_dir)?;
        let identity = Arc::new(
            Identity::build(IdentityOptions {
                port: config.listen.port(),
                issuer: config.public_url.clone(),
                config_path: Some(id_dir.join("sso-config.json")),
                db_path: Some(id_dir.join("sso.db").to_string_lossy().into_owned()),
                key_dir: Some(id_dir.join("keys")),
                local_base_url: Some(format!("http://127.0.0.1:{}", config.listen.port())),
                // 로그인 화면은 웹(web/console)의 `/login` 하나다.
                login_page: Some("/login".into()),
                // refresh token은 mesh.db에 둔다(재시작·배포 뒤에도 앱 로그인이 이어진다).
                auth_state_db: Some(config.mesh_db()),
            })
            .await?,
        );

        // 제어와 기준정보는 같은 SQLite 파일을 연결 두 개로 쓴다(WAL이라 동시 읽기·쓰기 가능).
        let directory = Arc::new(DirectoryStore::open(mesh_store::Store::open(config.mesh_db())?)?);
        let policy = Arc::new(PolicyService::new(SharedDirectory(directory.clone())));
        let prefs = Arc::new(mesh_prefs::PrefsStore::open(mesh_store::Store::open(config.mesh_db())?)?);

        if config.control.relays.is_empty() {
            if let Some(node) = default_relay(&config) {
                info!("중계 노드 자동 설정: {}", node.url);
                config.control.relays.push(node);
            }
        }
        let control = Control::new(
            mesh_store::Store::open(config.mesh_db())?,
            config.control.clone(),
            Arc::new(IdentitySso { identity: identity.clone(), directory: directory.clone() }),
            policy,
        )?;
        let relay = Relay::new(control.clone(), RelayConfig::default());
        let ts_compat = ts_compat::build(&config, &control)?;

        let mut tasks = vec![control.spawn_sweeper()];
        // 기준정보가 바뀌면 주기 점검을 기다리지 않고 바로 맵을 다시 만든다.
        {
            let mut rx = directory.subscribe();
            let control = control.clone();
            tasks.push(tokio::spawn(async move {
                while rx.changed().await.is_ok() {
                    control.notify_policy_changed();
                }
            }));
        }
        // 최고 관리자 역할은 SSO 사용자 DB가 원본이다. 못 읽으면 아무도 최고 관리자로 보지 않는다.
        if config.control.super_admin_remote {
            let (identity, control) = (identity.clone(), control.clone());
            tasks.push(tokio::spawn(async move {
                let mut every = tokio::time::interval(std::time::Duration::from_secs(5));
                every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    every.tick().await;
                    let id = identity.clone();
                    let subs = match tokio::task::spawn_blocking(move || id.super_admin_subs()).await {
                        Ok(Ok(s)) => s,
                        Ok(Err(e)) => {
                            warn!("최고 관리자 목록을 읽지 못했습니다: {e}");
                            Default::default()
                        }
                        Err(_) => Default::default(),
                    };
                    control.set_super_admins(subs);
                }
            }));
        }
        // 임시 소속(만료일)이 날짜가 바뀌며 풀리는 것을 반영한다.
        {
            let directory = directory.clone();
            tasks.push(tokio::spawn(async move {
                let mut every = tokio::time::interval(std::time::Duration::from_secs(300));
                loop {
                    every.tick().await;
                    if let Err(e) = directory.tick() {
                        warn!("기준정보 만료 점검 실패: {e}");
                    }
                }
            }));
        }
        if let Some(addr) = config.stun_listen {
            let sock = tokio::net::UdpSocket::bind(addr).await?;
            info!("STUN 리스너: udp://{addr}");
            tasks.push(tokio::spawn(async move {
                if let Err(e) = mesh_relay::stun::serve_stun(sock).await {
                    warn!("STUN 리스너 종료: {e}");
                }
            }));
        }

        Ok(Self { config, identity, control, relay, directory, prefs, ts_compat, grants: Default::default(), tasks })
    }

    /// 모든 경로. 평문 `listen`(루프백·앞단 프록시용)과 tailnet 전용 리스너에 건다.
    pub fn router(&self) -> Router {
        let directory_api = mesh_directory::router(mesh_directory::ApiState {
            store: self.directory.clone(),
            engine: Arc::new(Engine),
            devices: Arc::new(ControlDevices(self.control.clone())),
            auth: Arc::new(IdentityAdmin(self.identity.clone())),
        });
        let mut r = Router::new();
        if let Some(ts) = &self.ts_compat {
            r = r.merge(ts.router()).merge(mesh_relay::derp_router(self.relay.clone(), ts.derp_private_key()));
        }
        r.route("/api/v1/server/info", get(server_info))
            .merge(mesh_control::router(self.control.clone()))
            .merge(mesh_relay::router(self.relay.clone()))
            .merge(directory_api)
            .merge(mesh_desk::router(mesh_desk::DeskState {
                backend: Arc::new(adapters::ControlDesk {
                    control: self.control.clone(),
                    identity: self.identity.clone(),
                    client_ids: self.config.remote_login_clients.clone(),
                }),
                grants: self.grants.clone(),
                snapshot: Arc::new(SharedDirectory(self.directory.clone())),
                policy: Arc::new(PolicyService::new(SharedDirectory(self.directory.clone()))),
            }))
            .merge(mesh_prefs::router(mesh_prefs::PrefsState {
                store: self.prefs.clone(),
                auth: Arc::new(adapters::IdentityPrefs { identity: self.identity.clone(), directory: self.directory.clone() }),
            }))
            .merge(updates::router(self.config.updates_dir()))
            .merge(downloads::router(self.config.downloads_dir()))
            .merge(admin_api::router_for(self))
            .merge(self.identity.router())
            .merge(mesh_console::router())
    }

    /// 공개 리스너용: [`TAILNET_ONLY_PREFIXES`]만 막는다.
    pub fn public_router(&self) -> Router {
        public_filter().apply(self.router())
    }

    pub fn shutdown(&self) {
        for t in &self.tasks {
            t.abort();
        }
        self.identity.shutdown();
    }
}

/// 공개 리스너의 경로 필터.
pub fn public_filter() -> mesh_edge::PathFilter {
    mesh_edge::PathFilter::new(["/"]).deny(TAILNET_ONLY_PREFIXES.iter().copied())
}

/// `public_url`이 있으면 이 서버 자신을 중계 노드 1번으로 쓴다.
fn default_relay(config: &ServerConfig) -> Option<RelayNode> {
    let base = url::Url::parse(config.public_url.as_deref()?).ok()?;
    let scheme = if base.scheme() == "https" { "wss" } else { "ws" };
    let host = base.host_str()?.to_string();
    let port = base.port().map(|p| format!(":{p}")).unwrap_or_default();
    Some(RelayNode {
        id: 1,
        name: "default".into(),
        url: format!("{scheme}://{host}{port}{}", mesh_proto::paths::RELAY),
        stun: config.stun_listen.map(|a| format!("{host}:{}", a.port())),
    })
}

#[derive(serde::Serialize)]
struct ServerInfo {
    product: &'static str,
    version: &'static str,
    protocol_version: u32,
}

async fn server_info() -> Json<ServerInfo> {
    Json(ServerInfo {
        product: "sumunjang-server",
        version: env!("CARGO_PKG_VERSION"),
        protocol_version: mesh_proto::PROTOCOL_VERSION,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_relay_from_public_url() {
        let c = ServerConfig {
            public_url: Some("https://mesh.example.com".into()),
            stun_listen: Some("0.0.0.0:3478".parse().unwrap()),
            ..Default::default()
        };
        let r = default_relay(&c).unwrap();
        assert_eq!(r.url, "wss://mesh.example.com/api/v1/mesh/relay");
        assert_eq!(r.stun.as_deref(), Some("mesh.example.com:3478"));
        assert!(default_relay(&ServerConfig::default()).is_none());
    }
}
