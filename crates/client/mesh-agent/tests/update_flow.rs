//! 중앙 배포 신호 → 서명 확인 → 내려받기 → 설치기 실행 → 재시작 뒤 보고. 설치기만 가짜다.

use async_trait::async_trait;
use mesh_agent::agent::Agent;
use mesh_agent::config::AgentConfig;
use mesh_agent::control::{ControlApi, ControlError};
use mesh_agent::secrets::{MemorySecretStore, SecretStore, DEVICE_TOKEN};
use mesh_agent::updater::{Installer, Updater};
use mesh_proto::control::{EndpointUpdate, NetMap, RegisterRequest, RegisterResponse};
use mesh_proto::update::{Artifact, SignedManifest, UpdateManifest, UpdateOrder, UpdateReply, UpdateReport, UpdateState};
use platform::fake::FakePlatform;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const SEED: [u8; 32] = [7; 32];
const PKG: &[u8] = b"signed installer bytes";

/// 배포를 하나 들고 있는 서버. `mesh-control`처럼 실패·설치 완료를 보고한 기기에는 더 주지 않는다.
#[derive(Default)]
struct FakeControl {
    order: Mutex<Option<UpdateOrder>>,
    reports: Mutex<Vec<UpdateReport>>,
    /// 이 상태를 보고받으면 배포를 멈춘다.
    stop_on: Option<UpdateState>,
}

#[async_trait]
impl ControlApi for FakeControl {
    async fn register(&self, _: &str, _: &RegisterRequest) -> Result<RegisterResponse, ControlError> {
        unreachable!()
    }
    async fn map(&self, _: &str, _: u64, _: u32) -> Result<Option<NetMap>, ControlError> {
        unreachable!()
    }
    async fn endpoints(&self, _: &str, _: &EndpointUpdate) -> Result<(), ControlError> {
        Ok(())
    }
    async fn report_update(&self, token: &str, r: &UpdateReport) -> Result<UpdateReply, ControlError> {
        assert_eq!(token, "dev-tok");
        self.reports.lock().unwrap().push(r.clone());
        let mut order = self.order.lock().unwrap();
        if self.stop_on == Some(r.state) {
            *order = None;
        }
        let over = matches!(r.state, UpdateState::Failed | UpdateState::Disabled | UpdateState::Installed);
        Ok(UpdateReply { order: order.clone().filter(|o| !(over && r.rollout_id == Some(o.rollout_id))) })
    }
    async fn logout(&self, _: &str) -> Result<(), ControlError> {
        Ok(())
    }
}

/// 띄운 순간의 파일 내용을 적어 둔다.
#[derive(Default)]
struct FakeInstaller(Mutex<Vec<(PathBuf, Vec<u8>)>>);

impl Installer for FakeInstaller {
    fn kind(&self) -> &'static str {
        "pkg"
    }
    fn extension(&self) -> &'static str {
        "pkg"
    }
    fn launch(&self, file: &Path, _log: &Path) -> anyhow::Result<()> {
        self.0.lock().unwrap().push((file.into(), std::fs::read(file)?));
        Ok(())
    }
}

/// 업데이트 정보와 설치 파일을 주는 HTTP 서버. 주소를 돌려준다.
async fn serve(seed: [u8; 32], version: &str, body: &'static [u8]) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let tmp = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(tmp.path(), PKG).unwrap();
    let (sha256, size) = mesh_update::hash_file(tmp.path()).unwrap();
    let signed: SignedManifest = mesh_update::sign(
        &[seed],
        &UpdateManifest {
            product: mesh_update::PRODUCT.into(),
            os: mesh_update::current_os().into(),
            channel: "stable".into(),
            version: version.into(),
            published_at: 1,
            expires_at: 0,
            min_version: None,
            artifacts: vec![Artifact { kind: "pkg".into(), url: format!("{base}/a.pkg"), size, sha256 }],
            notes: String::new(),
        },
    );
    let app = axum::Router::new()
        .route("/api/v1/updates/:os/:channel", axum::routing::get(move || async move { axum::Json(signed) }))
        .route("/a.pkg", axum::routing::get(move || async move { body }));
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    base
}

struct World {
    tmp: tempfile::TempDir,
    control: Arc<FakeControl>,
    installer: Arc<FakeInstaller>,
    server: String,
    auto_update: bool,
}

impl World {
    fn new(server: String, control: FakeControl) -> Self {
        *control.order.lock().unwrap() = Some(UpdateOrder { rollout_id: 4, version: "0.9.0".into(), spread_secs: 0 });
        Self { tmp: tempfile::tempdir().unwrap(), control: Arc::new(control), installer: Default::default(), server, auto_update: true }
    }

    /// agent를 (다시) 띄운다.
    fn start(&self, current: &str, keys: Vec<mesh_update::VerifyingKey>) -> tokio::task::JoinHandle<()> {
        let secrets = Arc::new(MemorySecretStore::default());
        secrets.set(DEVICE_TOKEN, b"dev-tok").unwrap();
        let cfg = AgentConfig { server_url: self.server.clone(), state_dir: self.tmp.path().join("state"), auto_update: self.auto_update, ..Default::default() };
        let agent = Agent::new(cfg, FakePlatform::new(), self.control.clone(), secrets);
        let u = Updater::new(agent, Some(self.installer.clone()), keys, current, self.tmp.path().join("update")).unwrap();
        tokio::spawn(u.run())
    }

    async fn wait_state(&self, want: UpdateState) -> UpdateReport {
        for _ in 0..200 {
            if let Some(r) = self.control.reports.lock().unwrap().iter().find(|r| r.state == want) {
                return r.clone();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("{want:?} 보고가 없음: {:?}", self.control.reports.lock().unwrap());
    }

    fn launched(&self) -> usize {
        self.installer.0.lock().unwrap().len()
    }
}

fn key() -> Vec<mesh_update::VerifyingKey> {
    vec![mesh_update::public_key(&SEED)]
}

#[tokio::test]
async fn a_signed_update_is_installed_and_reported_after_the_restart() {
    let w = World::new(serve(SEED, "0.9.0", PKG).await, FakeControl::default());
    let run = w.start("0.1.0", key());
    w.wait_state(UpdateState::Installing).await;
    for _ in 0..100 {
        if w.launched() > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    run.abort(); // 설치기가 서비스를 내린다
    {
        let l = w.installer.0.lock().unwrap();
        assert_eq!(l.len(), 1);
        assert!(l[0].0.ends_with("sumunjang-0.9.0.pkg"));
        assert_eq!(l[0].1, PKG);
    }
    let run = w.start("0.9.0", key());
    let r = w.wait_state(UpdateState::Installed).await;
    assert_eq!((r.agent_version.as_str(), r.rollout_id), ("0.9.0", Some(4)));
    run.abort();
    assert!(w.tmp.path().join("update/sumunjang-0.9.0.pkg").exists(), "설치기가 아직 읽고 있을 수 있어 바로 지우지 않는다");
}

#[tokio::test]
async fn a_restart_on_the_old_version_is_a_failure_and_is_not_retried() {
    let w = World::new(serve(SEED, "0.9.0", PKG).await, FakeControl::default());
    let run = w.start("0.1.0", key());
    w.wait_state(UpdateState::Installing).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    run.abort();
    let run = w.start("0.1.0", key());
    w.wait_state(UpdateState::Failed).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    run.abort();
    assert_eq!(w.launched(), 1, "같은 배포를 되풀이하지 않는다");
}

/// 신호를 보낸 서버가 뚫렸더라도 릴리스 키로 서명되지 않은 것은 설치하지 않는다.
#[tokio::test]
async fn the_signal_alone_never_installs_anything() {
    let cases: [(&str, [u8; 32], &str, Vec<mesh_update::VerifyingKey>); 4] = [
        ("다른 키의 서명", [9; 32], "0.9.0", key()),
        ("내장 키 없음", SEED, "0.9.0", vec![]),
        ("신호와 다른 버전", SEED, "0.8.0", key()),
        ("신호보다 낮은 서명된 버전", SEED, "0.0.1", key()),
    ];
    for (what, seed, version, keys) in cases {
        let w = World::new(serve(seed, version, PKG).await, FakeControl::default());
        let run = w.start("0.1.0", keys);
        let r = w.wait_state(UpdateState::Failed).await;
        assert!(!r.detail.is_empty(), "{what}");
        run.abort();
        assert_eq!(w.launched(), 0, "{what}");
    }
}

#[tokio::test]
async fn a_file_that_does_not_match_the_signature_is_not_run() {
    let w = World::new(serve(SEED, "0.9.0", b"signed installer bytez").await, FakeControl::default());
    let run = w.start("0.1.0", key());
    w.wait_state(UpdateState::Downloading).await;
    for _ in 0..100 {
        if w.control.reports.lock().unwrap().last().unwrap().detail.contains("SHA-256") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let last = w.control.reports.lock().unwrap().last().unwrap().clone();
    run.abort();
    assert_eq!(last.state, UpdateState::Waiting, "받기 실패는 잠시 뒤 다시 해 본다");
    assert!(last.detail.contains("SHA-256"), "{last:?}");
    assert_eq!(w.launched(), 0);
}

#[tokio::test]
async fn a_rollout_stopped_during_the_download_and_a_device_that_opted_out_do_not_install() {
    let w = World::new(serve(SEED, "0.9.0", PKG).await, FakeControl { stop_on: Some(UpdateState::Downloading), ..Default::default() });
    let run = w.start("0.1.0", key());
    w.wait_state(UpdateState::Downloading).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    run.abort();
    assert_eq!(w.launched(), 0);
    assert_eq!(w.control.reports.lock().unwrap().last().unwrap().state, UpdateState::Idle, "멈춘 배포는 잊는다");

    let mut w = World::new(serve(SEED, "0.9.0", PKG).await, FakeControl::default());
    w.auto_update = false;
    let run = w.start("0.1.0", key());
    w.wait_state(UpdateState::Disabled).await;
    run.abort();
    assert_eq!(w.launched(), 0);
}
