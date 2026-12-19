//! `fs.*` and the `transfer.progress` and `transfer.done` events.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use term_fsops::{Report, WireEntry};
use term_model::Protocol;
use term_session::{Creds, Fs};
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;
use tokio::task::AbortHandle;

use crate::dispatch::{Ctx, Empty, Mode, ServeError, Sink, Table, Then};
use crate::handlers::session::session_conn;

pub fn register(t: &mut Table) {
    // All of these may wait on the network, so none holds up the read loop. Only `fs.cancel`
    // must get past a busy server, and it never waits on anything.
    t.add("fs.open", Mode::Detached, open);
    t.add("fs.list", Mode::Detached, list);
    t.add("fs.mkdir", Mode::Detached, mkdir);
    t.add("fs.remove", Mode::Detached, remove);
    t.add("fs.rename", Mode::Detached, rename);
    t.add("fs.chmod", Mode::Detached, chmod);
    t.add_then("fs.transfer", Mode::Detached, transfer);
    t.add("fs.cancel", Mode::Inline, cancel);
    t.add("fs.close", Mode::Detached, close);
}

/// Progress events are skipped when the previous one went out less than this long ago.
const PROGRESS_INTERVAL: Duration = Duration::from_millis(100);

/// What `transfer.done` carries after `fs.cancel`.
const CANCELED: &str = "canceled";

#[derive(Default)]
struct State {
    handles: HashMap<String, Arc<dyn Fs>>,
    transfers: HashMap<String, Running>,
}

struct Running {
    cancel: Arc<Notify>,
    task: Option<AbortHandle>,
}

/// The open file systems by fsid and the transfers in flight by tid. The server owns both: they
/// end with `fs.close`, `fs.cancel` or when stdin does.
#[derive(Clone, Default)]
pub struct Files(Arc<Mutex<State>>);

impl Files {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn fs(&self, fsid: &str) -> Result<Arc<dyn Fs>, ServeError> {
        self.state()
            .handles
            .get(fsid)
            .cloned()
            .ok_or_else(|| no_fs(fsid))
    }

    /// Aborts every transfer, then closes every file system. Called when stdin ends.
    pub async fn close_all(&self) {
        let (transfers, handles) = {
            let mut s = self.state();
            (
                s.transfers.drain().collect::<Vec<_>>(),
                s.handles.drain().collect::<Vec<_>>(),
            )
        };
        for (_, t) in transfers {
            if let Some(task) = t.task {
                task.abort();
            }
        }
        for (_, f) in handles {
            f.close().await;
        }
    }
}

fn no_fs(fsid: &str) -> ServeError {
    ServeError::coded(
        "no_open_fs",
        vec![fsid.to_owned()],
        format!("no open file system {fsid:?}"),
    )
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct OpenParams {
    node_id: String,
    password: String,
    passphrase: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Opened {
    fsid: String,
    home: String,
    /// Why `home` is the server's home and not `initialRemoteDir`.
    #[serde(skip_serializing_if = "Option::is_none")]
    home_note: Option<String>,
}

/// `initialRemoteDir` when it is a folder on the server, else the server's home and the reason.
async fn start_dir(fs: &dyn Fs, wanted: &str) -> Result<(String, Option<String>), ServeError> {
    let home = fs.home().await.map_err(|e| e.to_string())?;
    let wanted = wanted.trim();
    if wanted.is_empty() {
        return Ok((home, None));
    }
    let dir = if wanted.starts_with('/') {
        wanted.to_owned()
    } else {
        format!("{}/{wanted}", home.trim_end_matches('/'))
    };
    let why = match fs.stat(&dir).await {
        Ok(e) if e.is_dir => return Ok((dir, None)),
        Ok(_) => "not a folder".to_owned(),
        Err(e) => e.to_string(),
    };
    Ok((
        home,
        Some(format!(
            "initialRemoteDir {wanted:?} ({why}); showing the home folder"
        )),
    ))
}

async fn open(ctx: Ctx, p: OpenParams) -> Result<Opened, ServeError> {
    let mut conn = session_conn(&ctx, &p.node_id)?;
    // An ssh tab's side panel browses the same host over sftp: another protocol, same port and auth.
    if conn.protocol == Protocol::Ssh {
        conn.protocol = Protocol::Sftp;
    }
    let creds = Creds {
        password: p.password,
        passphrase: p.passphrase,
    };
    let fs = ctx
        .registry
        .open_fs(&conn, &creds)
        .await
        .map_err(|e| e.to_string())?;
    let (home, home_note) = match start_dir(&*fs, conn.str("initialRemoteDir")).await {
        Ok(start) => start,
        Err(e) => {
            fs.close().await;
            return Err(e);
        }
    };
    let fsid = term_store::new_id();
    ctx.files.state().handles.insert(fsid.clone(), fs.into());
    Ok(Opened {
        fsid,
        home,
        home_note,
    })
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct PathParams {
    fsid: String,
    path: String,
}

async fn list(ctx: Ctx, p: PathParams) -> Result<Vec<WireEntry>, ServeError> {
    let fs = ctx.files.fs(&p.fsid)?;
    let mut entries = fs.list(&p.path).await.map_err(|e| e.to_string())?;
    term_fsops::sort_entries(&mut entries);
    Ok(entries.iter().map(WireEntry::from).collect())
}

async fn mkdir(ctx: Ctx, p: PathParams) -> Result<Empty, ServeError> {
    let fs = ctx.files.fs(&p.fsid)?;
    fs.mkdir(&p.path).await.map_err(|e| e.to_string())?;
    Ok(Empty {})
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct RemoveParams {
    fsid: String,
    path: String,
    is_dir: bool,
}

async fn remove(ctx: Ctx, p: RemoveParams) -> Result<Empty, ServeError> {
    let fs = ctx.files.fs(&p.fsid)?;
    term_fsops::remove_all(&*fs, &p.path, p.is_dir)
        .await
        .map_err(|e| e.to_string())?;
    Ok(Empty {})
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct RenameParams {
    fsid: String,
    from: String,
    to: String,
}

async fn rename(ctx: Ctx, p: RenameParams) -> Result<Empty, ServeError> {
    let fs = ctx.files.fs(&p.fsid)?;
    fs.rename(&p.from, &p.to).await.map_err(|e| e.to_string())?;
    Ok(Empty {})
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct ChmodParams {
    fsid: String,
    path: String,
    mode: String,
    recursive: bool,
}

/// An octal permission word as chmod takes it: `755`, `2775`, up to `7777`.
fn parse_octal(s: &str) -> Result<u32, ServeError> {
    s.bytes()
        .all(|b| (b'0'..=b'7').contains(&b))
        .then(|| u32::from_str_radix(s, 8).ok())
        .flatten()
        .filter(|&v| v <= 0o7777)
        .ok_or_else(|| {
            ServeError::coded(
                "bad_mode",
                vec![s.to_owned()],
                format!("mode {s:?} is not an octal permission like 755"),
            )
        })
}

async fn chmod(ctx: Ctx, p: ChmodParams) -> Result<Empty, ServeError> {
    let fs = ctx.files.fs(&p.fsid)?;
    let mode = parse_octal(&p.mode)?;
    term_fsops::chmod_all(&*fs, &p.path, mode, p.recursive)
        .await
        .map_err(|e| e.to_string())?;
    Ok(Empty {})
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct CloseParams {
    fsid: String,
}

async fn close(ctx: Ctx, p: CloseParams) -> Result<Empty, ServeError> {
    let fs = ctx
        .files
        .state()
        .handles
        .remove(&p.fsid)
        .ok_or_else(|| no_fs(&p.fsid))?;
    fs.close().await;
    Ok(Empty {})
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct TransferParams {
    fsid: String,
    direction: String,
    remote: String,
    local: String,
}

#[derive(Serialize)]
struct Started {
    tid: String,
}

#[derive(Clone, Copy)]
enum Direction {
    Download,
    Upload,
}

async fn transfer(ctx: Ctx, p: TransferParams) -> Result<(Started, Option<Then>), ServeError> {
    let fs = ctx.files.fs(&p.fsid)?;
    let direction = match p.direction.as_str() {
        "download" => Direction::Download,
        "upload" => Direction::Upload,
        other => {
            return Err(format!(
                "direction must be download or upload, got {other:?}"
            ).into());
        }
    };
    let tid = term_store::new_id();
    let cancel = Arc::new(Notify::new());
    ctx.files.state().transfers.insert(
        tid.clone(),
        Running {
            cancel: cancel.clone(),
            task: None,
        },
    );
    let started = Started { tid: tid.clone() };
    // Started after the response is queued, so the client knows the tid before an event carries it.
    let then: Then = Box::new(move || {
        let files = ctx.files.clone();
        let task = tokio::spawn(run_transfer(
            ctx.sink,
            files.clone(),
            tid.clone(),
            fs,
            direction,
            (p.remote, p.local),
            cancel,
        ));
        if let Some(r) = files.state().transfers.get_mut(&tid) {
            r.task = Some(task.abort_handle());
        }
    });
    Ok((started, Some(then)))
}

async fn run_transfer(
    sink: Sink,
    files: Files,
    tid: String,
    fs: Arc<dyn Fs>,
    direction: Direction,
    (remote, local): (String, String),
    cancel: Arc<Notify>,
) {
    let throttle = Arc::new(Throttle::new(sink.clone(), tid.clone()));
    let report: Report = {
        let throttle = throttle.clone();
        Arc::new(move |name, done, total| throttle.report(name, done, total))
    };
    let work = async {
        match direction {
            Direction::Download => {
                term_fsops::download(&*fs, &remote, Path::new(&local), Some(report)).await
            }
            Direction::Upload => {
                term_fsops::upload(&*fs, Path::new(&local), &remote, Some(report)).await
            }
        }
    };
    // Cancelling drops `work`, which stops the transfer where it stands.
    let outcome = tokio::select! {
        r = work => r.map_err(|e| e.to_string()),
        () = cancel.notified() => Err(CANCELED.to_owned()),
    };
    throttle.flush();
    files.state().transfers.remove(&tid);
    #[derive(Serialize)]
    struct Done<'a> {
        tid: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    }
    sink.event(
        "transfer.done",
        Done {
            tid: &tid,
            error: outcome.err(),
        },
    );
}

#[derive(Serialize)]
struct ProgressEvent {
    tid: String,
    name: String,
    done: u64,
    total: u64,
}

/// Forwards progress at most every [`PROGRESS_INTERVAL`] and always the final position, which
/// [`flush`](Throttle::flush) sends.
struct Throttle {
    sink: Sink,
    tid: String,
    state: Mutex<ThrottleState>,
}

#[derive(Default)]
struct ThrottleState {
    last: Option<Instant>,
    pending: Option<ProgressEvent>,
}

impl Throttle {
    fn new(sink: Sink, tid: String) -> Throttle {
        Throttle {
            sink,
            tid,
            state: Mutex::default(),
        }
    }

    fn report(&self, name: &str, done: u64, total: u64) {
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        s.pending = Some(ProgressEvent {
            tid: self.tid.clone(),
            name: name.to_owned(),
            done,
            total,
        });
        if s.last.is_none_or(|t| t.elapsed() >= PROGRESS_INTERVAL) {
            self.send(&mut s);
        }
    }

    fn flush(&self) {
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        self.send(&mut s);
    }

    fn send(&self, s: &mut ThrottleState) {
        if let Some(p) = s.pending.take() {
            self.sink.event("transfer.progress", p);
            s.last = Some(Instant::now());
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct CancelParams {
    tid: String,
}

/// Cancelling a transfer that is already over is not an error.
async fn cancel(ctx: Ctx, p: CancelParams) -> Result<Empty, ServeError> {
    if let Some(r) = ctx.files.state().transfers.get(&p.tid) {
        r.cancel.notify_one();
    }
    Ok(Empty {})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn octal_modes_accept_special_bits_and_reject_the_rest() {
        assert_eq!(parse_octal("755").ok(), Some(0o755));
        assert_eq!(parse_octal("4755").ok(), Some(0o4755));
        assert_eq!(parse_octal("7777").ok(), Some(0o7777));
        for bad in ["", "rwx", "888", "+7", "-1", "10000", "7 7"] {
            assert_eq!(
                parse_octal(bad).map_err(|e| e.message),
                Err(format!("mode {bad:?} is not an octal permission like 755")),
                "{bad:?}"
            );
        }
    }
}
