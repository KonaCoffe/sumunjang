//! 중앙 배포 신호를 받아 스스로 업데이트한다(설계 4.7, `docs/installer.md` 4.4).
//!
//! 1. 지금 버전과 상태를 서버에 보고하고 배포([`UpdateOrder`])를 받는다. 메시가 이어져 있으면 맵으로 온 신호가 바로 깨운다.
//! 2. 분산 시간을 기다린 뒤 이 기기 채널의 서명된 업데이트 정보를 받아 내장 릴리스 공개키로 확인한다.
//!    신호의 버전과 서명된 버전이 같고, 실행 중인 버전보다 높을 때만 이어 간다. **신호는 믿을 근거가 아니다.**
//! 3. 설치 파일을 관리자만 쓸 수 있는 폴더에 받아 크기·SHA-256을 확인한다.
//! 4. 배포가 아직 유효한지 다시 묻고, 파일을 다시 확인한 뒤 설치기를 이 프로세스와 떨어뜨려 띄운다.
//! 5. 설치기가 서비스를 다시 띄우면, 새 프로세스가 버전을 보고 성공·실패를 보고한다.

use crate::agent::Agent;
use mesh_proto::update::{is_newer, UpdateOrder, UpdateReport, UpdateState};
use mesh_update::{Expect, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// 신호가 없어도 상태를 보고하고 배포를 묻는 간격.
const REPORT_EVERY: Duration = Duration::from_secs(30 * 60);
/// 받기·보고가 실패했을 때, 또는 아직 등록되지 않았을 때 다시 해 보는 간격.
const RETRY_EVERY: Duration = Duration::from_secs(60);
const MAX_ATTEMPTS: u32 = 5;
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(60 * 60);
/// 설치기가 이 안에 서비스를 다시 띄우지 않으면 실패로 본다.
const INSTALL_TIMEOUT: Duration = Duration::from_secs(20 * 60);

/// 시작하고 이만큼 지나야 받은 설치 파일을 지운다. 이 프로세스를 띄운 설치기가 아직 읽고 있을 수 있다.
const KEEP_FILES: Duration = Duration::from_secs(10 * 60);

/// 확인한 설치 파일을 이 프로세스와 떨어뜨려 실행한다(설치기가 이 서비스를 멈춘다).
pub trait Installer: Send + Sync {
    /// 이 OS가 받는 설치 파일 종류([`mesh_proto::update::Artifact::kind`]).
    fn kind(&self) -> &'static str;
    fn extension(&self) -> &'static str;
    fn launch(&self, file: &Path, log: &Path) -> anyhow::Result<()>;
}

/// 재시작을 넘어 남기는 진행 상태(`<state_dir>/update.json`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct Progress {
    rollout_id: Option<u64>,
    version: String,
    state: UpdateState,
    detail: String,
    attempts: u32,
    /// 이 시각(Unix 초)부터 받는다.
    due_at: u64,
}

pub struct Updater {
    agent: Arc<Agent>,
    installer: Option<Arc<dyn Installer>>,
    keys: Vec<VerifyingKey>,
    current: String,
    /// 설치 파일을 받는 폴더. 관리자만 쓸 수 있어야 한다.
    dir: PathBuf,
    http: reqwest::Client,
    progress: Progress,
}

enum Step {
    /// 신호나 정기 보고 때까지 쉰다.
    Rest,
    /// 이만큼 뒤에 이어 간다.
    After(Duration),
}

impl Updater {
    pub fn new(agent: Arc<Agent>, installer: Option<Arc<dyn Installer>>, keys: Vec<VerifyingKey>, current: &str, dir: PathBuf) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(60))
            .user_agent(concat!("mesh-agent/", env!("CARGO_PKG_VERSION")))
            .build()?;
        let progress = std::fs::read(agent.config().state_dir.join("update.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let mut u = Self { agent, installer, keys, current: current.into(), dir, http, progress };
        u.settle_after_restart();
        Ok(u)
    }

    /// 앞선 프로세스가 남긴 상태를 지금 버전에 맞춘다.
    fn settle_after_restart(&mut self) {
        if self.progress.rollout_id.is_none() {
            return;
        }
        if !is_newer(&self.progress.version, &self.current) {
            self.set(UpdateState::Installed, "");
        } else if self.progress.state == UpdateState::Installing {
            self.set(UpdateState::Failed, "설치기가 끝났지만 버전이 바뀌지 않았습니다");
        } else if self.progress.state == UpdateState::Disabled && self.agent.config().auto_update {
            self.progress = Progress::default();
            self.save();
        }
    }

    fn save(&self) {
        let dir = &self.agent.config().state_dir;
        let tmp = dir.join("update.json.tmp");
        let r = std::fs::create_dir_all(dir)
            .and_then(|_| std::fs::write(&tmp, serde_json::to_vec_pretty(&self.progress).map_err(std::io::Error::other)?))
            .and_then(|_| std::fs::rename(&tmp, dir.join("update.json")));
        if let Err(e) = r {
            tracing::warn!(error = %e, "업데이트 상태를 저장하지 못했습니다");
        }
    }

    fn set(&mut self, state: UpdateState, detail: impl Into<String>) {
        self.progress.state = state;
        self.progress.detail = detail.into();
        tracing::info!(rollout = ?self.progress.rollout_id, version = %self.progress.version, ?state, detail = %self.progress.detail, "업데이트 상태");
        self.save();
    }

    async fn report(&self) -> anyhow::Result<Option<UpdateOrder>> {
        self.agent
            .report_update(&UpdateReport {
                agent_version: self.current.clone(),
                channel: self.agent.config().update_channel.clone(),
                state: self.progress.state,
                rollout_id: self.progress.rollout_id,
                detail: self.progress.detail.clone(),
            })
            .await
    }

    pub async fn run(mut self) {
        let mut signal = self.agent.update_signal();
        let started = tokio::time::Instant::now();
        loop {
            signal.borrow_and_update();
            let wait = match self.step().await {
                Ok(Step::Rest) => {
                    if started.elapsed() > KEEP_FILES {
                        let _ = std::fs::remove_dir_all(&self.dir);
                    }
                    REPORT_EVERY
                }
                Ok(Step::After(d)) => d,
                Err(e) => {
                    tracing::debug!(error = %e, "업데이트 보고 실패");
                    RETRY_EVERY
                }
            };
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                r = signal.changed() => if r.is_err() { return },
            }
        }
    }

    async fn step(&mut self) -> anyhow::Result<Step> {
        if !self.agent.is_registered() {
            return Ok(Step::After(RETRY_EVERY));
        }
        let Some(order) = self.report().await? else {
            // 기다리던 배포가 멈췄다.
            if matches!(self.progress.state, UpdateState::Waiting | UpdateState::Downloading) {
                self.progress = Progress::default();
                self.save();
                self.report().await?;
            }
            return Ok(Step::Rest);
        };
        if !is_newer(&order.version, &self.current) {
            return Ok(Step::Rest);
        }
        if self.progress.rollout_id != Some(order.rollout_id) {
            self.progress = Progress {
                rollout_id: Some(order.rollout_id),
                version: order.version.clone(),
                due_at: mesh_update::now_unix() + spread(order.spread_secs),
                ..Default::default()
            };
            if !self.agent.config().auto_update {
                self.set(UpdateState::Disabled, "이 기기의 설정(auto_update)이 자동 업데이트를 막았습니다");
                self.report().await?;
                return Ok(Step::Rest);
            }
            self.set(UpdateState::Waiting, "");
            self.report().await?;
        }
        if !matches!(self.progress.state, UpdateState::Waiting | UpdateState::Downloading) {
            return Ok(Step::Rest); // 이미 끝낸 배포
        }
        let now = mesh_update::now_unix();
        if self.progress.due_at > now {
            return Ok(Step::After(Duration::from_secs(self.progress.due_at - now).min(REPORT_EVERY)));
        }
        match self.install(&order).await {
            Ok(true) => {
                // 설치기가 이 프로세스를 멈춘다. 아래는 멈추지 않았을 때만 지난다.
                tokio::time::sleep(INSTALL_TIMEOUT).await;
                self.set(UpdateState::Failed, "설치기가 시간 안에 끝나지 않았습니다");
                self.report().await?;
                Ok(Step::Rest)
            }
            Ok(false) => Ok(Step::After(Duration::ZERO)), // 배포가 바뀌었다. 처음부터 다시 본다.
            Err(e) => {
                let _ = std::fs::remove_dir_all(&self.dir);
                self.progress.attempts += 1;
                let fatal = e.downcast_ref::<Fatal>().is_some() || self.progress.attempts >= MAX_ATTEMPTS;
                self.set(if fatal { UpdateState::Failed } else { UpdateState::Waiting }, e.to_string());
                self.report().await?;
                Ok(if fatal { Step::Rest } else { Step::After(RETRY_EVERY * self.progress.attempts) })
            }
        }
    }

    /// 확인하고 받아 설치기를 띄운다. 그 사이 배포가 멈추거나 바뀌었으면 `false`.
    async fn install(&mut self, order: &UpdateOrder) -> anyhow::Result<bool> {
        let installer = self.installer.clone().ok_or_else(|| Fatal("이 OS에서는 자동 업데이트를 지원하지 않습니다".into()))?;
        let agent = self.agent.clone();
        let cfg = agent.config();
        let expect = Expect { os: mesh_update::current_os(), channel: &cfg.update_channel };
        let signed = mesh_update::fetch(&self.http, &cfg.server_url, &expect).await?.ok_or_else(|| Fatal("서버에 이 채널의 업데이트가 없습니다".into()))?;
        let m = mesh_update::verify(&signed, &self.keys, &expect, mesh_update::now_unix()).map_err(|e| Fatal(e.to_string()))?;
        if m.version != order.version {
            return Err(Fatal(format!("배포 버전({})과 서명된 버전({})이 다릅니다", order.version, m.version)).into());
        }
        if !is_newer(&m.version, &self.current) {
            return Err(Fatal(format!("서명된 버전({})이 지금 버전보다 높지 않습니다", m.version)).into());
        }
        let artifact = m.artifacts.iter().find(|a| a.kind == installer.kind()).ok_or_else(|| Fatal(format!("{} 설치 파일이 없습니다", installer.kind())))?;

        self.set(UpdateState::Downloading, "");
        self.report().await?;
        private_dir(&self.dir)?;
        // m.version은 verify가 숫자와 점만 있는지 확인했다.
        let file = self.dir.join(format!("sumunjang-{}.{}", m.version, installer.extension()));
        tokio::time::timeout(DOWNLOAD_TIMEOUT, mesh_update::download(&self.http, artifact, &file))
            .await
            .map_err(|_| anyhow::anyhow!("설치 파일을 시간 안에 받지 못했습니다"))??;

        // 받는 동안 관리자가 배포를 멈췄을 수 있다.
        if self.report().await?.map(|o| o.rollout_id) != Some(order.rollout_id) {
            let _ = std::fs::remove_dir_all(&self.dir);
            return Ok(false);
        }
        self.set(UpdateState::Installing, "");
        self.report().await?;
        mesh_update::check_artifact(&file, artifact).map_err(|e| Fatal(e.to_string()))?;
        installer.launch(&file, &cfg.state_dir.join("update.log")).map_err(|e| Fatal(format!("설치기를 띄우지 못했습니다: {e}")))?;
        Ok(true)
    }
}

/// 다시 해 봐도 같은 결과인 실패. 이 배포는 포기한다.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct Fatal(String);

/// 0..=max 사이의 무작위 초.
fn spread(max: u32) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&engine_mesh::engine::generate_private_key()[8..16]);
    u64::from_le_bytes(b) % (u64::from(max) + 1)
}

/// 새 폴더를 만든다. 이미 있으면(남이 미리 만들어 둔 것일 수 있다) 지우고 다시 만든다.
fn private_dir(dir: &Path) -> std::io::Result<()> {
    match std::fs::remove_dir_all(dir) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    if let Some(p) = dir.parent() {
        std::fs::create_dir_all(p)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(dir)
    }
    #[cfg(not(unix))]
    std::fs::create_dir(dir)
}

/// 설치 파일을 받을 곳: agent 실행 파일 옆. 설치 폴더(`/Library/Sumunjang`, `Program Files`)는 관리자만 쓸 수 있다.
pub fn default_dir() -> anyhow::Result<PathBuf> {
    let exe = std::env::current_exe()?;
    Ok(exe.parent().ok_or_else(|| anyhow::anyhow!("실행 파일의 폴더를 알 수 없습니다"))?.join("update"))
}

/// 이 OS의 설치기. 설치 파일이 없는 OS(Linux 출구 노드)는 `None`.
pub fn native() -> Option<Arc<dyn Installer>> {
    #[cfg(target_os = "macos")]
    {
        Some(Arc::new(macos::Pkg))
    }
    #[cfg(windows)]
    {
        Some(Arc::new(windows::Setup))
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        None
    }
}

#[cfg(target_os = "macos")]
pub mod macos {
    use std::path::Path;
    use std::process::Command;

    const JOB: &str = "com.konnacoffe.sumunjang.updater";
    /// 설치가 실패해도 데몬을 다시 올린다(pkg의 preinstall이 데몬을 내린다). `$1`은 pkg 경로.
    const SCRIPT: &str = "/usr/sbin/installer -pkg \"$1\" -target /\nrc=$?\n\
        L=com.konnacoffe.sumunjang.agent\n\
        launchctl print \"system/$L\" >/dev/null 2>&1 || launchctl bootstrap system \"/Library/LaunchDaemons/$L.plist\"\n\
        exit $rc\n";

    /// `installer`를 한 번만 도는 launchd 작업으로 띄운다. agent의 자식으로 띄우면 데몬을 내릴 때 함께 죽는다.
    pub struct Pkg;

    fn xml(s: &str) -> String {
        s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
    }

    pub fn job_plist(file: &str, log: &str) -> String {
        let args: String = ["/bin/sh", "-c", SCRIPT, "sumunjang-update", file].iter().map(|a| format!("<string>{}</string>", xml(a))).collect();
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
             <plist version=\"1.0\"><dict><key>Label</key><string>{JOB}</string><key>RunAtLoad</key><true/>\
             <key>ProgramArguments</key><array>{args}</array>\
             <key>StandardOutPath</key><string>{log}</string><key>StandardErrorPath</key><string>{log}</string></dict></plist>\n",
            log = xml(log)
        )
    }

    impl super::Installer for Pkg {
        fn kind(&self) -> &'static str {
            "pkg"
        }
        fn extension(&self) -> &'static str {
            "pkg"
        }
        fn launch(&self, file: &Path, log: &Path) -> anyhow::Result<()> {
            let text = |p: &Path| p.to_str().map(str::to_owned).ok_or_else(|| anyhow::anyhow!("경로를 글자로 바꿀 수 없습니다"));
            // LaunchDaemons 밖에 두므로 재부팅하면 등록이 사라진다.
            let plist = file.with_extension("plist");
            std::fs::write(&plist, job_plist(&text(file)?, &text(log)?))?;
            let _ = Command::new("/bin/launchctl").args(["bootout", &format!("system/{JOB}")]).output();
            let out = Command::new("/bin/launchctl").args(["bootstrap", "system"]).arg(&plist).output()?;
            anyhow::ensure!(out.status.success(), "launchctl: {}", String::from_utf8_lossy(&out.stderr).trim());
            Ok(())
        }
    }
}

#[cfg(windows)]
mod windows {
    use std::os::windows::process::CommandExt;
    use std::path::Path;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

    /// Inno Setup 설치 파일. `/SERVICEUPDATE`는 Program Files만 바꾼다(사용자 영역의 앱은 [`crate::user_app`]).
    /// Windows는 서비스가 끝나도 자식 프로세스를 끝내지 않는다.
    pub struct Setup;

    impl super::Installer for Setup {
        fn kind(&self) -> &'static str {
            "setup-exe"
        }
        fn extension(&self) -> &'static str {
            "exe"
        }
        fn launch(&self, file: &Path, log: &Path) -> anyhow::Result<()> {
            std::process::Command::new(file)
                .args(["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/SERVICEUPDATE"])
                .raw_arg(format!("/LOG=\"{}\"", log.display()))
                .creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP)
                .spawn()?;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spread_stays_in_range() {
        assert_eq!(spread(0), 0);
        assert!((0..200).all(|_| spread(10) <= 10));
        assert!((0..200).map(|_| spread(1000)).collect::<std::collections::HashSet<_>>().len() > 1);
    }

    #[cfg(unix)]
    #[test]
    fn the_download_folder_is_always_fresh_and_private() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path().join("a/update");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o777)).unwrap();
        std::fs::write(d.join("planted"), b"x").unwrap();
        private_dir(&d).unwrap();
        assert_eq!(std::fs::metadata(&d).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 0);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_launchd_job_is_a_valid_plist() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("job.plist");
        std::fs::write(&p, macos::job_plist("/Library/Sumunjang/update/a&b.pkg", "/Library/Application Support/Sumunjang/update.log")).unwrap();
        let read = |key: &str| {
            let o = std::process::Command::new("/usr/bin/plutil").args(["-extract", key, "raw", "-o", "-"]).arg(&p).output().unwrap();
            assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
            String::from_utf8(o.stdout).unwrap().trim_end().to_string()
        };
        assert_eq!(read("ProgramArguments.4"), "/Library/Sumunjang/update/a&b.pkg");
        assert_eq!(read("RunAtLoad"), "true");
        let sh = std::process::Command::new("/bin/sh").args(["-n", "-c", &read("ProgramArguments.2")]).status().unwrap();
        assert!(sh.success());
    }
}
