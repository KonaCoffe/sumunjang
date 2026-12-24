//! 원격접속: 원격접속 core(`crates/term`)를 라이브러리로 쓴다(`serve` 자식 프로세스 없음, design.md 4.4).
//!
//! - **개인 연결**: `<앱 설정 폴더>/term/connections.json`(`term-store`, 비밀 없음)
//! - **관리 연결**: 서버의 원격 대상 목록(`GET /api/v1/me/desk`, [`crate::own_pc`])에서 받은 읽기 전용 트리. id 앞에 `m:`을 붙인다.
//! - 세션 바이트는 [`Sink`]로 내보낸다. Tauri 층이 이것을 channel로 이어 준다.

use crate::own_pc::TargetView;
use mesh_proto::desk::{DeskCatalog, DeskTarget};
use term_model::{Conn, Kind, Node, Protocol};
use term_session::{Control, Creds, Fs, Registry, Size};
use term_store::Store;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use tokio::io::AsyncReadExt;

pub const MANAGED_PREFIX: &str = "m:";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TermError {
    #[error("연결을 찾을 수 없습니다: {0}")]
    NotFound(String),
    #[error("관리 연결은 바꿀 수 없습니다. 개인 연결로 복사해 쓰세요")]
    Managed,
    #[error("폴더에는 접속할 수 없습니다")]
    Folder,
    #[error("세션이 없습니다: {0}")]
    NoSession(u64),
    #[error("키 암호가 필요합니다: {0}")]
    NeedsPassphrase(String),
    #[error("{0}")]
    Failed(String),
    #[error("이 방식은 아직 앱 안에서 열 수 없습니다: {0}")]
    Unsupported(String),
}

impl From<term_store::StoreError> for TermError {
    fn from(e: term_store::StoreError) -> Self {
        TermError::Failed(e.to_string())
    }
}

impl From<term_session::OpenError> for TermError {
    fn from(e: term_session::OpenError) -> Self {
        match e {
            term_session::OpenError::NeedsPassphrase { path } => TermError::NeedsPassphrase(path),
            term_session::OpenError::Failed(m) => TermError::Failed(m),
        }
    }
}

/// 세션 출력이 가는 곳.
pub trait Sink: Send + Sync + 'static {
    fn data(&self, bytes: Vec<u8>);
    /// 세션이 끝났다. `reason`이 있으면 오류로 끝난 것.
    fn closed(&self, reason: Option<String>);
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct TreeView {
    pub personal: Node,
    /// 서버 카탈로그. 받지 못했으면 `None`.
    pub managed: Option<Node>,
    /// 카탈로그를 받지 못한 이유(화면에 보인다).
    pub managed_note: Option<String>,
    /// 관리 연결 ID → 내 장비인지, 비밀번호 없이 되는지, 온라인인지.
    pub targets: BTreeMap<String, TargetView>,
}

/// 서버가 준 관리 연결.
#[derive(Default)]
struct Managed {
    root: Option<Node>,
    note: Option<String>,
    targets: BTreeMap<String, DeskTarget>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum OpenKind {
    Terminal,
    External,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Opened {
    pub sid: u64,
    pub kind: OpenKind,
    pub title: String,
}

enum Live {
    Terminal(Arc<dyn Control>),
    External(Arc<dyn Fn() + Send + Sync>),
}

pub struct TermService {
    store: Mutex<Store>,
    registry: Registry,
    managed: RwLock<Managed>,
    /// 내 PC에 일회용 키로 접속할 때 쓴다(비밀번호 접속은 `registry`).
    remote: term_proto_remote::Remote,
    sessions: Arc<Mutex<HashMap<u64, Live>>>,
    /// SSH 세션마다 연결 정보와 접속에 쓴 자격 증명. 옆 SFTP 패널이 같은 것으로 따로 연다.
    ssh: Arc<Mutex<HashMap<u64, (Conn, Creds)>>>,
    /// SSH 세션마다 연 SFTP. 세션이 끝나면 닫는다.
    files: Arc<Mutex<HashMap<u64, Arc<dyn Fs>>>>,
    next: AtomicU64,
}

/// SFTP 패널의 한 줄.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FileEntry {
    pub name: String,
    pub size: i64,
    /// 유닉스 초. 모르면 0.
    pub mod_time: i64,
    pub is_dir: bool,
}

/// 원격 경로 `dir` 아래 `name`.
pub fn join_remote(dir: &str, name: &str) -> String {
    if dir.ends_with('/') { format!("{dir}{name}") } else { format!("{dir}/{name}") }
}

/// 이 앱이 싣는 프로토콜. term-cli `main.rs`의 registry와 같고, RDP는 앱 안 IronRDP(`crate::rdp`)가 먼저 맡는다.
pub fn default_registry(dir: &Path) -> Registry {
    let ssh = term_proto_ssh::Ssh::new(dir.join("known_hosts"));
    Registry::new()
        .terminal(Protocol::Ssh, ssh.clone())
        .remote(Protocol::Sumunjang, term_proto_remote::Remote::new(ssh.clone()))
        .files(Protocol::Sftp, term_proto_sftp::Sftp::new(ssh))
        .external(Protocol::Rdp, term_proto_rdp::Rdp::new())
        .external(Protocol::Vnc, term_proto_vnc::Vnc)
}

impl TermService {
    pub fn open(dir: &Path) -> Result<Self, TermError> {
        Self::with_registry(dir, default_registry(dir))
    }

    pub fn with_registry(dir: &Path, registry: Registry) -> Result<Self, TermError> {
        let store = Store::open(dir.join("connections.json"))?;
        Ok(Self {
            store: Mutex::new(store),
            registry,
            managed: RwLock::default(),
            remote: term_proto_remote::Remote::new(term_proto_ssh::Ssh::new(dir.join("known_hosts"))),
            sessions: Arc::new(Mutex::new(HashMap::new())),
            ssh: Arc::new(Mutex::new(HashMap::new())),
            files: Arc::new(Mutex::new(HashMap::new())),
            next: AtomicU64::new(1),
        })
    }

    pub fn data_dir(dir: &Path) -> PathBuf {
        dir.join("term")
    }

    /// 계정별 개인 연결 폴더: `<term>/accounts/<계정 키>`. 로그인하지 않았으면 `<term>/accounts/_signed_out`.
    pub fn account_dir(term_dir: &Path, account: Option<&str>) -> PathBuf {
        term_dir.join("accounts").join(account.unwrap_or("_signed_out"))
    }

    /// 개인 연결 목록을 이 계정의 것으로 바꾼다. 계정별로 나누기 전의 `<term>/connections.json`이 있으면
    /// 처음 로그인한 계정으로 옮긴다(그 계정에 목록이 아직 없을 때만).
    pub fn use_account(&self, term_dir: &Path, account: Option<&str>) -> Result<(), TermError> {
        let dir = Self::account_dir(term_dir, account);
        std::fs::create_dir_all(&dir).map_err(|e| TermError::Failed(e.to_string()))?;
        let target = dir.join("connections.json");
        let legacy = term_dir.join("connections.json");
        if account.is_some() && legacy.is_file() && !target.exists() {
            std::fs::rename(&legacy, &target).map_err(|e| TermError::Failed(e.to_string()))?;
            tracing::info!(account, "계정별로 나누기 전의 연결 목록을 이 계정으로 옮겼습니다");
        }
        let store = Store::open(target)?;
        *self.store.lock().unwrap() = store;
        Ok(())
    }

    pub fn tree(&self) -> TreeView {
        let m = self.managed.read().unwrap();
        TreeView {
            personal: self.store.lock().unwrap().root.clone(),
            managed: m.root.clone(),
            managed_note: m.note.clone(),
            targets: m.targets.iter().map(|(id, t)| (id.clone(), t.into())).collect(),
        }
    }

    /// 개인 연결 트리(루트 포함).
    pub fn personal_root(&self) -> Node {
        self.store.lock().unwrap().root.clone()
    }

    /// 개인 연결 트리를 통째로 바꾼다(서버와 맞춘 결과). 루트 id는 그대로 둔다.
    pub fn replace_personal(&self, root: Node) -> Result<(), TermError> {
        let mut s = self.store.lock().unwrap();
        if root.id != s.root.id {
            return Err(TermError::Failed("루트가 다릅니다".into()));
        }
        let old = std::mem::replace(&mut s.root, root);
        if let Err(e) = s.save() {
            s.root = old;
            return Err(e.into());
        }
        Ok(())
    }

    /// 서버 카탈로그를 바꾼다. id마다 `m:`을 붙여 개인 연결과 섞이지 않게 한다.
    pub fn set_catalog(&self, c: DeskCatalog) {
        let (root, targets) = crate::own_pc::to_tree(c);
        self.set_managed(Some(root), None);
        self.managed.write().unwrap().targets = targets.into_iter().map(|(id, t)| (format!("{MANAGED_PREFIX}{id}"), t)).collect();
    }

    /// 비밀번호 없이 접속할 수 있는 내 PC면 그 기기 ID와 이름.
    pub fn own_pc(&self, node_id: &str) -> Option<(String, String)> {
        let m = self.managed.read().unwrap();
        let t = m.targets.get(node_id).filter(|t| t.own && t.sso)?;
        Some((t.device_id.clone()?, t.name.clone()))
    }

    pub fn remote(&self) -> &term_proto_remote::Remote {
        &self.remote
    }

    pub fn set_managed(&self, root: Option<Node>, note: Option<String>) {
        let root = root.map(|mut r| {
            r.for_each_mut(&mut |n| {
                if !n.id.starts_with(MANAGED_PREFIX) {
                    n.id = format!("{MANAGED_PREFIX}{}", n.id);
                }
            });
            r
        });
        *self.managed.write().unwrap() = Managed { root, note, targets: BTreeMap::new() };
    }

    fn find(&self, id: &str) -> Option<Node> {
        if id.starts_with(MANAGED_PREFIX) {
            self.managed.read().unwrap().root.as_ref().and_then(|r| r.find(id).cloned())
        } else {
            self.store.lock().unwrap().root.find(id).cloned()
        }
    }

    pub fn node(&self, id: &str) -> Result<Node, TermError> {
        self.find(id).ok_or_else(|| TermError::NotFound(id.into()))
    }

    pub fn add(&self, parent_id: &str, mut node: Node) -> Result<Node, TermError> {
        if parent_id.starts_with(MANAGED_PREFIX) {
            return Err(TermError::Managed);
        }
        node.id.clear();
        if let Some(c) = &node.conn {
            c.validate().map_err(|e| TermError::Failed(e.to_string()))?;
        }
        let mut s = self.store.lock().unwrap();
        let id = s.add(parent_id, node)?;
        s.save()?;
        Ok(s.root.find(&id).cloned().expect("방금 넣은 노드"))
    }

    /// 개인 연결 `id`를 폴더 `parent_id` 아래 `index` 자리로 옮긴다(자리는 원래 자리에서 빠진 뒤 기준, 없으면 맨 끝).
    pub fn move_node(&self, id: &str, parent_id: &str, index: Option<usize>) -> Result<(), TermError> {
        if id.starts_with(MANAGED_PREFIX) || parent_id.starts_with(MANAGED_PREFIX) {
            return Err(TermError::Managed);
        }
        let mut s = self.store.lock().unwrap();
        s.move_node(id, parent_id, index)?;
        s.save()?;
        Ok(())
    }

    pub fn update(&self, node: Node) -> Result<Node, TermError> {
        if node.id.starts_with(MANAGED_PREFIX) {
            return Err(TermError::Managed);
        }
        let mut s = self.store.lock().unwrap();
        let n = s.update(node)?;
        s.save()?;
        Ok(n)
    }

    pub fn remove(&self, id: &str) -> Result<(), TermError> {
        if id.starts_with(MANAGED_PREFIX) {
            return Err(TermError::Managed);
        }
        let mut s = self.store.lock().unwrap();
        s.remove(id)?;
        s.save()?;
        Ok(())
    }

    /// 관리 연결을 개인 연결 루트로 복사한다.
    pub fn copy_to_personal(&self, managed_id: &str) -> Result<Node, TermError> {
        let mut n = self.node(managed_id)?;
        if !managed_id.starts_with(MANAGED_PREFIX) {
            return Err(TermError::NotFound(managed_id.into()));
        }
        n.for_each_mut(&mut |x| x.id.clear());
        let root = self.store.lock().unwrap().root.id.clone();
        self.add(&root, n)
    }

    /// 세션을 연다. 터미널은 출력을 `sink`로 보내고, 외부 뷰어는 창이 닫히면 `sink.closed`를 부른다.
    pub async fn open_session(&self, node_id: &str, creds: Creds, size: Size, sink: Arc<dyn Sink>) -> Result<Opened, TermError> {
        self.open_session_as(node_id, creds, size, sink, false).await
    }

    /// Sumunjang Remote 노드와 같은 호스트·포트·사용자·키로 SSH 터미널을 하나 더 연다(Sumunjang Remote 화면 옆 SSH·SFTP 패널용).
    /// 노드의 Sumunjang 전용 옵션은 SSH에 맞지 않으므로 넘기지 않는다. SFTP는 이 세션의 `sid`로 `fs_open`을 부르면 열린다.
    pub async fn open_companion_ssh(&self, node_id: &str, creds: Creds, size: Size, sink: Arc<dyn Sink>) -> Result<Opened, TermError> {
        self.open_session_as(node_id, creds, size, sink, true).await
    }

    async fn open_session_as(&self, node_id: &str, creds: Creds, size: Size, sink: Arc<dyn Sink>, companion_ssh: bool) -> Result<Opened, TermError> {
        let node = self.node(node_id)?;
        if node.kind == Kind::Folder {
            return Err(TermError::Folder);
        }
        let mut conn = node.conn.clone().ok_or(TermError::Folder)?;
        if companion_ssh {
            if conn.protocol != Protocol::Sumunjang {
                return Err(TermError::Unsupported(format!("{} (Sumunjang Remote 연결이 아닙니다)", conn.protocol)));
            }
            conn.protocol = Protocol::Ssh;
            conn.options.clear();
        }
        let sid = self.next.fetch_add(1, Ordering::Relaxed);
        let title = node.name.clone();
        match self.registry.kind(conn.protocol) {
            term_session::Kind::Terminal => {
                let stream = self.registry.open(&conn, &creds, size.at_least_one()).await?;
                self.sessions.lock().unwrap().insert(sid, Live::Terminal(stream.control.clone()));
                if conn.protocol == Protocol::Ssh {
                    self.ssh.lock().unwrap().insert(sid, (conn.clone(), creds.clone()));
                }
                let sessions = self.sessions.clone();
                let (ssh, files) = (self.ssh.clone(), self.files.clone());
                let mut out = stream.output;
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16 * 1024];
                    let reason = loop {
                        match out.read(&mut buf).await {
                            Ok(0) => break None,
                            Ok(n) => sink.data(buf[..n].to_vec()),
                            Err(e) => break Some(e.to_string()),
                        }
                    };
                    sessions.lock().unwrap().remove(&sid);
                    ssh.lock().unwrap().remove(&sid);
                    let fs = files.lock().unwrap().remove(&sid);
                    if let Some(fs) = fs {
                        fs.close().await;
                    }
                    sink.closed(reason);
                });
                Ok(Opened { sid, kind: OpenKind::Terminal, title })
            }
            term_session::Kind::External => {
                let launched = self.registry.launch(&conn, &creds).await?;
                self.sessions.lock().unwrap().insert(sid, Live::External(launched.stop.clone()));
                let sessions = self.sessions.clone();
                tokio::spawn(async move {
                    let _ = launched.exited.await;
                    sessions.lock().unwrap().remove(&sid);
                    sink.closed(None);
                });
                Ok(Opened { sid, kind: OpenKind::External, title })
            }
            other => Err(TermError::Unsupported(format!("{} ({})", conn.protocol, other.as_str()))),
        }
    }

    /// Sumunjang Remote 스트림을 연다(SSH 인증까지 끝낸 상태). 그리기는 `crate::sumunjang`가 한다. 돌려주는 값: (스트림, 이름).
    pub async fn open_remote(&self, node_id: &str, creds: Creds) -> Result<(term_session::Stream, String), TermError> {
        let node = self.node(node_id)?;
        let conn = node.conn.clone().ok_or(TermError::Folder)?;
        match self.registry.kind(conn.protocol) {
            term_session::Kind::Remote => Ok((self.registry.open(&conn, &creds, Size { cols: 1, rows: 1 }).await?, node.name.clone())),
            other => Err(TermError::Unsupported(format!("{} ({})", conn.protocol, other.as_str()))),
        }
    }

    fn control(&self, sid: u64) -> Result<Arc<dyn Control>, TermError> {
        match self.sessions.lock().unwrap().get(&sid) {
            Some(Live::Terminal(c)) => Ok(c.clone()),
            _ => Err(TermError::NoSession(sid)),
        }
    }

    pub async fn write(&self, sid: u64, data: &[u8]) -> Result<(), TermError> {
        self.control(sid)?.write(data).await.map_err(|e| TermError::Failed(e.to_string()))
    }

    pub async fn resize(&self, sid: u64, size: Size) -> Result<(), TermError> {
        self.control(sid)?.resize(size.at_least_one()).await.map_err(|e| TermError::Failed(e.to_string()))
    }

    /// SSH 세션 `sid`와 같은 호스트·자격 증명으로 SFTP를 연다(이미 열었으면 그것을 쓴다). 돌려주는 값: 홈 폴더.
    pub async fn fs_open(&self, sid: u64) -> Result<String, TermError> {
        let existing = self.files.lock().unwrap().get(&sid).cloned();
        let fs = match existing {
            Some(fs) => fs,
            None => {
                let (mut conn, creds) = self.ssh.lock().unwrap().get(&sid).cloned().ok_or(TermError::NoSession(sid))?;
                conn.protocol = Protocol::Sftp;
                let fs: Arc<dyn Fs> = Arc::from(self.registry.open_fs(&conn, &creds).await?);
                // 여는 동안 세션이 끝났으면 버린다.
                if !self.ssh.lock().unwrap().contains_key(&sid) {
                    fs.close().await;
                    return Err(TermError::NoSession(sid));
                }
                self.files.lock().unwrap().entry(sid).or_insert(fs).clone()
            }
        };
        fs.home().await.map_err(|e| TermError::Failed(e.to_string()))
    }

    fn fs(&self, sid: u64) -> Result<Arc<dyn Fs>, TermError> {
        self.files.lock().unwrap().get(&sid).cloned().ok_or(TermError::NoSession(sid))
    }

    /// 폴더 먼저, 이름 순.
    pub async fn fs_list(&self, sid: u64, path: &str) -> Result<Vec<FileEntry>, TermError> {
        let mut entries = self.fs(sid)?.list(path).await.map_err(|e| TermError::Failed(e.to_string()))?;
        term_fsops::sort_entries(&mut entries);
        Ok(entries
            .into_iter()
            .filter(|e| e.name != "." && e.name != "..")
            .map(|e| FileEntry { name: e.name, size: e.size, mod_time: e.mod_time, is_dir: e.is_dir })
            .collect())
    }

    /// 원격 `remote`(파일이나 폴더)를 로컬 `local`로 받는다.
    pub async fn fs_download(&self, sid: u64, remote: &str, local: &Path, report: Option<term_fsops::Report>) -> Result<(), TermError> {
        let fs = self.fs(sid)?;
        term_fsops::download(fs.as_ref(), remote, local, report).await.map_err(|e| TermError::Failed(e.to_string()))
    }

    /// 로컬 `local`(파일이나 폴더)을 원격 폴더 `remote_dir` 안에 같은 이름으로 올린다.
    pub async fn fs_upload(&self, sid: u64, local: &Path, remote_dir: &str, report: Option<term_fsops::Report>) -> Result<String, TermError> {
        let fs = self.fs(sid)?;
        let name = local.file_name().map(|n| n.to_string_lossy().into_owned()).ok_or_else(|| TermError::Failed(format!("이름이 없는 경로입니다: {}", local.display())))?;
        let remote = join_remote(remote_dir, &name);
        term_fsops::upload(fs.as_ref(), local, &remote, report).await.map_err(|e| TermError::Failed(e.to_string()))?;
        Ok(remote)
    }

    pub async fn fs_close(&self, sid: u64) {
        let fs = self.files.lock().unwrap().remove(&sid);
        if let Some(fs) = fs {
            fs.close().await;
        }
    }

    pub async fn close(&self, sid: u64) {
        self.ssh.lock().unwrap().remove(&sid);
        self.fs_close(sid).await;
        let live = self.sessions.lock().unwrap().remove(&sid);
        match live {
            Some(Live::Terminal(c)) => c.close().await,
            Some(Live::External(stop)) => stop(),
            None => {}
        }
    }

    pub async fn close_all(&self) {
        let ids: Vec<u64> = self.sessions.lock().unwrap().keys().copied().collect();
        for sid in ids {
            self.close(sid).await;
        }
    }

    pub fn active_count(&self) -> usize {
        self.sessions.lock().unwrap().len()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use term_model::Conn;
    use term_session::{BoxFuture, OpenError, Opener, Stream};
    use std::collections::BTreeMap;
    use tokio::io::{AsyncWriteExt, DuplexStream, WriteHalf};

    /// 쓴 것을 그대로 돌려주는 가짜 셸.
    struct Echo;
    struct EchoControl(tokio::sync::Mutex<Option<WriteHalf<DuplexStream>>>, Mutex<Vec<Size>>);

    impl Control for EchoControl {
        fn write<'a>(&'a self, data: &'a [u8]) -> BoxFuture<'a, std::io::Result<()>> {
            Box::pin(async move {
                match self.0.lock().await.as_mut() {
                    Some(w) => w.write_all(data).await,
                    None => Err(std::io::Error::other("닫힘")),
                }
            })
        }
        fn resize(&self, size: Size) -> BoxFuture<'_, std::io::Result<()>> {
            self.1.lock().unwrap().push(size);
            Box::pin(async { Ok(()) })
        }
        fn close(&self) -> BoxFuture<'_, ()> {
            Box::pin(async move {
                if let Some(mut w) = self.0.lock().await.take() {
                    let _ = w.shutdown().await;
                }
            })
        }
    }

    impl Opener for Echo {
        fn open<'a>(&'a self, conn: &'a Conn, creds: &'a Creds, _size: Size) -> BoxFuture<'a, Result<Stream, OpenError>> {
            Box::pin(async move {
                if conn.host == "bad" {
                    return Err(OpenError::Failed("연결 거부".into()));
                }
                if creds.password != "pw" {
                    return Err(OpenError::Failed("인증 실패".into()));
                }
                let (a, b) = tokio::io::duplex(1024);
                let (r, _) = tokio::io::split(a);
                let (_, w) = tokio::io::split(b);
                Ok(Stream { output: Box::new(r), control: Arc::new(EchoControl(tokio::sync::Mutex::new(Some(w)), Mutex::new(vec![]))) })
            })
        }
    }

    #[derive(Default)]
    pub(crate) struct Collect {
        pub data: Mutex<Vec<u8>>,
        pub closed: Mutex<Option<Option<String>>>,
        pub notify: tokio::sync::Notify,
    }
    impl Sink for Collect {
        fn data(&self, b: Vec<u8>) {
            self.data.lock().unwrap().extend(b);
            self.notify.notify_waiters();
        }
        fn closed(&self, reason: Option<String>) {
            *self.closed.lock().unwrap() = Some(reason);
            self.notify.notify_waiters();
        }
    }

    fn session(name: &str, host: &str) -> Node {
        Node {
            id: String::new(),
            name: name.into(),
            kind: Kind::Session,
            note: String::new(),
            color: String::new(),
            conn: Some(Conn { protocol: Protocol::Ssh, host: host.into(), port: 0, user: "ops".into(), key_file: String::new(), options: BTreeMap::new() }),
            children: vec![],
        }
    }

    fn service(dir: &Path) -> TermService {
        TermService::with_registry(dir, Registry::new().terminal(Protocol::Ssh, Echo)).unwrap()
    }

    #[test]
    fn personal_connections_are_per_account() {
        let base = tempfile::tempdir().unwrap();
        let term = base.path();
        // 계정별로 나누기 전의 목록.
        let old = service(term);
        let root = old.tree().personal.id.clone();
        let id = old.add(&root, session("legacy", "h")).unwrap().id;
        assert!(term.join("connections.json").is_file());

        let svc = service(&TermService::account_dir(term, None));
        svc.use_account(term, Some("aaaa")).unwrap();
        assert!(svc.node(&id).is_ok(), "처음 로그인한 계정이 예전 목록을 받는다");
        assert!(!term.join("connections.json").exists());

        svc.use_account(term, Some("bbbb")).unwrap();
        assert!(svc.node(&id).is_err(), "다른 계정에는 보이지 않는다");
        svc.use_account(term, None).unwrap();
        assert!(svc.node(&id).is_err(), "로그아웃하면 보이지 않는다");
        svc.use_account(term, Some("aaaa")).unwrap();
        assert!(svc.node(&id).is_ok(), "다시 로그인하면 그대로 있다");
    }

    async fn wait_until(c: &Collect, f: impl Fn(&Collect) -> bool) {
        for _ in 0..200 {
            if f(c) {
                return;
            }
            let _ = tokio::time::timeout(std::time::Duration::from_millis(20), c.notify.notified()).await;
        }
        panic!("시간 초과");
    }

    #[tokio::test]
    async fn tree_crud_persists() {
        let dir = tempfile::tempdir().unwrap();
        let svc = service(dir.path());
        let root = svc.tree().personal.id.clone();
        let n = svc.add(&root, session("web", "web.example")).unwrap();
        assert!(!n.id.is_empty());
        let mut changed = n.clone();
        changed.name = "web-ssh".into();
        svc.update(changed).unwrap();
        // 다시 열어도 남아 있다.
        let again = service(dir.path());
        assert_eq!(again.node(&n.id).unwrap().name, "web-ssh");
        again.remove(&n.id).unwrap();
        assert!(matches!(again.node(&n.id), Err(TermError::NotFound(_))));
        // 저장 파일에 비밀이 없다(Conn에 비밀 필드가 없음).
        let raw = std::fs::read_to_string(dir.path().join("connections.json")).unwrap();
        assert!(!raw.contains("password"));
    }

    #[tokio::test]
    async fn move_reorders_and_changes_folder() {
        let d = tempfile::tempdir().unwrap();
        let svc = service(d.path());
        let root = svc.personal_root().id;
        let a = svc.add(&root, session("a", "h1")).unwrap().id;
        let b = svc.add(&root, session("b", "h2")).unwrap().id;
        let mut folder = session("f", "");
        folder.kind = Kind::Folder;
        folder.conn = None;
        let f = svc.add(&root, folder).unwrap().id;
        svc.move_node(&b, &root, Some(0)).unwrap();
        let names = |n: &Node| n.children.iter().map(|c| c.name.clone()).collect::<Vec<_>>();
        assert_eq!(names(&svc.personal_root()), ["b", "a", "f"]);
        svc.move_node(&a, &f, None).unwrap();
        let root_node = svc.personal_root();
        assert_eq!(names(&root_node), ["b", "f"]);
        assert_eq!(names(root_node.find(&f).unwrap()), ["a"]);
        assert!(svc.move_node(&f, &f, None).is_err(), "폴더를 자기 안으로 옮길 수 없다");
        assert_eq!(svc.move_node("m:x", &root, None), Err(TermError::Managed));
        // 저장된 것을 다시 읽어도 같다.
        let again = service(d.path());
        assert_eq!(names(&again.personal_root()), ["b", "f"]);
    }

    #[tokio::test]
    async fn managed_is_read_only_and_copyable() {
        let dir = tempfile::tempdir().unwrap();
        let svc = service(dir.path());
        let mut folder = Node { id: "f1".into(), name: "개발 서버".into(), kind: Kind::Folder, note: String::new(), color: String::new(), conn: None, children: vec![] };
        let mut s = session("build-ssh", "build.example");
        s.id = "s1".into();
        folder.children.push(s);
        svc.set_managed(Some(folder), None);
        let view = svc.tree();
        let m = view.managed.unwrap();
        assert_eq!(m.id, "m:f1");
        assert_eq!(m.children[0].id, "m:s1");
        assert_eq!(svc.remove("m:s1"), Err(TermError::Managed));
        assert_eq!(svc.add("m:f1", session("x", "y")).unwrap_err(), TermError::Managed);
        let mut upd = svc.node("m:s1").unwrap();
        upd.name = "hack".into();
        assert_eq!(svc.update(upd), Err(TermError::Managed));
        let copy = svc.copy_to_personal("m:s1").unwrap();
        assert!(!copy.id.starts_with(MANAGED_PREFIX));
        assert_eq!(svc.tree().personal.children.len(), 1);
    }

    #[test]
    fn only_own_pcs_that_allow_it_open_without_a_password() {
        let dir = tempfile::tempdir().unwrap();
        let svc = service(dir.path());
        let target = |id: &str, own: bool, sso: bool| serde_json::json!({
            "service_id": "", "name": id, "method": "sumunjang-remote", "address": "100.64.0.2", "port": 22, "proto": "tcp",
            "device_id": id, "own": own, "sso": sso
        });
        let c = serde_json::json!({"generation": 1, "device_id": "me", "targets": [target("a", true, true), target("b", true, false), target("c", false, false)]});
        svc.set_catalog(serde_json::from_value(c).unwrap());
        assert_eq!(svc.own_pc("m:device:a"), Some(("a".into(), "a".into())));
        assert!(["m:device:b", "m:device:c", "m:device:x", "device:a"].iter().all(|id| svc.own_pc(id).is_none()));
        assert!(svc.node("m:device:b").is_ok() && svc.tree().targets["m:device:b"].own);
        // 로그아웃하면 함께 사라진다.
        svc.set_managed(None, None);
        assert!(svc.own_pc("m:device:a").is_none() && svc.tree().targets.is_empty());
    }

    #[tokio::test]
    async fn terminal_session_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let svc = service(dir.path());
        let root = svc.tree().personal.id.clone();
        let n = svc.add(&root, session("web", "web.example")).unwrap();
        let sink = Arc::new(Collect::default());

        let bad = svc.open_session(&n.id, Creds::default(), Size { cols: 80, rows: 24 }, sink.clone()).await;
        assert_eq!(bad.unwrap_err(), TermError::Failed("인증 실패".into()));

        let creds = Creds { password: "pw".into(), passphrase: String::new() };
        let o = svc.open_session(&n.id, creds, Size { cols: 80, rows: 24 }, sink.clone()).await.unwrap();
        assert_eq!(o.kind, OpenKind::Terminal);
        assert_eq!(o.title, "web");
        assert_eq!(svc.active_count(), 1);
        svc.write(o.sid, b"ls -la\r").await.unwrap();
        wait_until(&sink, |c| c.data.lock().unwrap().as_slice() == b"ls -la\r").await;
        svc.resize(o.sid, Size { cols: 0, rows: 0 }).await.unwrap();
        svc.close(o.sid).await;
        wait_until(&sink, |c| c.closed.lock().unwrap().is_some()).await;
        assert_eq!(*sink.closed.lock().unwrap(), Some(None));
        assert_eq!(svc.active_count(), 0);
        assert_eq!(svc.write(o.sid, b"x").await, Err(TermError::NoSession(o.sid)));
    }

    #[tokio::test]
    async fn folders_and_unknown_protocols() {
        let dir = tempfile::tempdir().unwrap();
        let svc = service(dir.path());
        let root = svc.tree().personal.id.clone();
        let sink: Arc<dyn Sink> = Arc::new(Collect::default());
        assert_eq!(svc.open_session(&root, Creds::default(), Size { cols: 1, rows: 1 }, sink.clone()).await.unwrap_err(), TermError::Folder);
        let mut ftp = session("files", "nas");
        ftp.conn.as_mut().unwrap().protocol = Protocol::Ftp;
        let n = svc.add(&root, ftp).unwrap();
        assert!(matches!(svc.open_session(&n.id, Creds::default(), Size { cols: 1, rows: 1 }, sink).await, Err(TermError::Unsupported(_))));
    }
}
