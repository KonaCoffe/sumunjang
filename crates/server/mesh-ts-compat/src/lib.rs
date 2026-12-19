//! Tailscale 호환 서브 앱(선택 모듈, 기본 꺼짐). 설계 3.8.
//!
//! 공식 Tailscale 클라이언트(폰 앱 등)를 `--login-server`로 이 서버에 붙인다.
//!
//! | 경로 | 내용 |
//! |---|---|
//! | `GET /key?v=<capver>` | ts2021 Noise 서버 공개키 |
//! | `POST /ts2021` (`Upgrade: tailscale-control-protocol`) | Noise IK → 그 위 HTTP/2: `/machine/register`, `/machine/map` |
//! | `GET /ts/login/{id}` | 대화형 로그인 URL. `mesh-identity` OIDC(인가 코드 + PKCE)로 보낸다 |
//! | `GET /ts/oidc/callback` | OIDC 콜백. 받은 access token으로 제어 서버에 기기를 등록한다 |
//!
//! DERP(중계)는 `mesh-relay`의 `/derp`가 맡는다. 같은 중계 허브를 쓰므로 Tailscale 기기와 sumunjang 기기가
//! 서로 중계로 이어진다. DERP 비밀키는 이 모듈이 만들어 보관하고 [`TsCompat::derp_private_key`]로 넘긴다.
//!
//! 기기 모델: Tailscale 기기도 `mesh-control`에 sumunjang 기기와 똑같이 등록된다([`MeshBackend`]).
//! 그래서 주소(100.64.0.0/10), 정책(`mesh-policy`), 피어 목록을 함께 쓴다.
//! 이 모듈이 따로 두는 것은 Tailscale에만 있는 값(기기 키, 디스코 키, capver, hostinfo)뿐이다.
//!
//! 지원 범위: capability version [`config::MIN_CAPVER`]..=[`config::MAX_CAPVER`](tailscale 1.80 ~ 1.104).

pub mod backend;
pub mod config;
pub mod convert;
pub mod noise;
mod server;
pub mod store;
pub mod tailcfg;
#[cfg(feature = "test-util")]
pub mod testing;

pub use backend::{BackendError, BoxFuture, HttpOidc, MeshBackend, OidcClient};
pub use config::TsCompatConfig;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use store::TsStore;
use tokio::sync::watch;
use x25519_dalek::{PublicKey, StaticSecret};

/// 공개 리스너에 걸어야 하는 경로 접두사.
pub const PUBLIC_PREFIXES: &[&str] = &["/key", "/ts2021", "/ts/"];

pub struct TsCompat {
    cfg: TsCompatConfig,
    public_url: String,
    backend: Arc<dyn MeshBackend>,
    oidc: RwLock<Arc<dyn OidcClient>>,
    store: Mutex<TsStore>,
    noise_key: StaticSecret,
    noise_pub: [u8; 32],
    derp_key: [u8; 32],
    logins: Mutex<server::Logins>,
    /// Tailscale 기기 정보(디스코 키 등)가 바뀌면 올라간다. 제어 서버 맵 버전과 따로 스트림을 깨운다.
    ts_changed: watch::Sender<u64>,
}

fn random32() -> [u8; 32] {
    use rand::RngCore;
    let mut k = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut k);
    k
}

impl TsCompat {
    /// `store`는 이 모듈 전용 연결이다(제어 서버와 같은 SQLite 파일이어도 된다).
    /// `public_url`은 클라이언트와 브라우저가 보는 주소(`--login-server` 값)다.
    pub fn new(
        cfg: TsCompatConfig,
        public_url: &str,
        store: mesh_store::Store,
        backend: Arc<dyn MeshBackend>,
        oidc: Arc<dyn OidcClient>,
    ) -> mesh_store::Result<Arc<Self>> {
        let store = TsStore::open(store)?;
        let noise_key = StaticSecret::from(store.secret("noise", random32)?);
        let derp_key = store.secret("derp", random32)?;
        let noise_pub = PublicKey::from(&noise_key).to_bytes();
        Ok(Arc::new(Self {
            cfg,
            public_url: public_url.trim_end_matches('/').to_string(),
            backend,
            oidc: RwLock::new(oidc),
            store: Mutex::new(store),
            noise_key,
            noise_pub,
            derp_key,
            logins: Mutex::new(server::Logins::default()),
            ts_changed: watch::channel(0).0,
        }))
    }

    /// 공개 경로 Router. `enabled`가 꺼져 있으면 조립하지 않는다.
    pub fn router(self: &Arc<Self>) -> axum::Router {
        server::router(self.clone())
    }

    /// `mesh-relay` DERP 경로가 쓸 서버 비밀키(Curve25519).
    pub fn derp_private_key(&self) -> [u8; 32] {
        self.derp_key
    }

    /// ts2021 Noise 서버 공개키.
    pub fn noise_public_key(&self) -> [u8; 32] {
        self.noise_pub
    }

    pub fn config(&self) -> &TsCompatConfig {
        &self.cfg
    }

    /// 등록된 Tailscale 기기 수(로그아웃 제외).
    pub fn node_count(&self) -> usize {
        self.store.lock().unwrap().all().values().filter(|n| !n.logged_out).count()
    }

    /// 시험용: OIDC 클라이언트를 바꾼다.
    #[cfg(feature = "test-util")]
    #[doc(hidden)]
    pub fn set_oidc_for_test(&self, oidc: Arc<dyn OidcClient>) {
        *self.oidc.write().unwrap() = oidc;
    }

    fn oidc(&self) -> Arc<dyn OidcClient> {
        self.oidc.read().unwrap().clone()
    }

    fn ts_nodes(&self) -> HashMap<[u8; 32], store::NodeRecord> {
        self.store.lock().unwrap().all().clone()
    }
}
