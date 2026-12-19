//! FTP and FTPS file browsing on suppaftp.
//!
//! Options honored: `tls` (none, explicit, implicit), `insecureSkipVerify`, `disableEPSV` and
//! `connectTimeout`. Active mode is not supported; data connections are passive (EPSV, else PASV).

mod conn;
pub mod listing;
mod tls;

use std::future::Future;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

use term_model::Conn;
use term_session::{BoxFuture, Creds, Entry, Fs, FsError, FsOpener, OpenError, Progress};
use suppaftp::{FtpError, Status};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use conn::{Lease, Settings, Shared, reply_text};
use tls::Pins;

/// Options of the `ftp` schema that are honored. `initialRemoteDir` is read by `fs.open` in
/// term-serve, the rest when a control connection is made.
pub const FTP_HONORED: &[&str] = &[
    "tls",
    "insecureSkipVerify",
    "disableEPSV",
    "connectTimeout",
    "initialRemoteDir",
];

/// Options of the `ftp` schema that only the UI reads.
pub const FTP_UI_ONLY: &[&str] = &["initialLocalDir", "showHidden"];

const MAX_LINK_PROBES: usize = 50;
const CHUNK: usize = 128 * 1024;

/// The ftp [`FsOpener`]. One per process, so all connections share one pin file.
pub struct Ftp {
    pins: Arc<Pins>,
}

impl Ftp {
    /// `pins` holds the certificates trusted on first use when `insecureSkipVerify` is set.
    pub fn new(pins: impl Into<PathBuf>) -> Ftp {
        Ftp {
            pins: Arc::new(Pins::new(pins)),
        }
    }
}

impl FsOpener for Ftp {
    fn open<'a>(
        &'a self,
        c: &'a Conn,
        cr: &'a Creds,
    ) -> BoxFuture<'a, Result<Box<dyn Fs>, OpenError>> {
        Box::pin(async move {
            let shared = Shared::new(Settings::of(c, cr)?, self.pins.clone())?;
            shared.open().await.map_err(|e| OpenError::Failed(e.0))?;
            Ok(Box::new(FtpFs { shared }) as Box<dyn Fs>)
        })
    }
}

pub struct FtpFs {
    shared: Arc<Shared>,
}

/// A line break in a path would end the command and let the rest run as another one.
fn check_path(p: &str) -> Result<(), FsError> {
    if p.contains(['\r', '\n', '\0']) {
        return Err(FsError("ftp: path contains a control character".into()));
    }
    Ok(())
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn join(dir: &str, name: &str) -> String {
    match dir {
        "" => name.to_owned(),
        d if d.ends_with('/') => format!("{d}{name}"),
        d => format!("{d}/{name}"),
    }
}

/// Runs a command that moves no data. A server that never answers costs the connection.
async fn within<T>(f: impl Future<Output = Result<T, FtpError>>) -> Result<T, FtpError> {
    tokio::time::timeout(conn::REPLY_TIMEOUT, f)
        .await
        .unwrap_or_else(|_| {
            Err(FtpError::ConnectionError(io::Error::new(
                io::ErrorKind::TimedOut,
                "the server did not answer in time",
            )))
        })
}

/// Raw listing lines: MLSD when the server has it, LIST otherwise.
async fn raw_list(l: &mut Lease, dir: &str) -> Result<Vec<String>, FtpError> {
    let arg = (!dir.is_empty()).then_some(dir);
    if l.shared().use_mlsd.load(Ordering::Relaxed) {
        match l.ftp().mlsd(arg).await {
            Err(FtpError::UnexpectedResponse(r)) => match r.status.code() {
                500 | 502 => l.shared().use_mlsd.store(false, Ordering::Relaxed),
                0 | 501 | 504 => {}
                _ => return Err(FtpError::UnexpectedResponse(r)),
            },
            done => return done,
        }
    }
    l.ftp().list(arg).await
}

/// Tells a link to a directory from a link to a file, which listings do not distinguish.
async fn is_directory(l: &mut Lease, dir: &str, name: &str) -> Result<bool, FtpError> {
    let home = within(l.ftp().pwd()).await?;
    let is_dir = match within(l.ftp().cwd(join(dir, name))).await {
        Ok(()) => true,
        Err(FtpError::UnexpectedResponse(_)) => false,
        Err(e) => return Err(e),
    };
    if within(l.ftp().cwd(&home)).await.is_err() {
        // Left in the wrong directory: relative paths would now resolve elsewhere.
        l.poison();
    }
    Ok(is_dir)
}

async fn list_in(l: &mut Lease, dir: &str) -> Result<Vec<Entry>, FtpError> {
    let lines = raw_list(l, dir).await?;
    let mut out = Vec::new();
    let mut probes = 0;
    for listed in listing::parse(&lines, unix_now()) {
        if matches!(listed.name.as_str(), "." | "..") || listed.name.contains(['/', '\0']) {
            continue;
        }
        let name = listed.name.clone();
        let is_link = listed.kind == listing::Kind::Link;
        let mut entry = listed.into_entry();
        if is_link && probes < MAX_LINK_PROBES {
            probes += 1;
            entry.is_dir = is_directory(l, dir, &name).await?;
        }
        out.push(entry);
    }
    Ok(out)
}

/// Why a transfer stopped. A server reply keeps the connection; anything local or on the wire does not.
enum Stopped {
    Ftp(FtpError),
    Io(io::Error),
}

impl From<FtpError> for Stopped {
    fn from(e: FtpError) -> Stopped {
        Stopped::Ftp(e)
    }
}

impl From<io::Error> for Stopped {
    fn from(e: io::Error) -> Stopped {
        Stopped::Io(e)
    }
}

fn settle(l: Lease, r: Result<(), Stopped>) -> Result<(), FsError> {
    match r {
        Ok(()) => l.finish(Ok(())),
        Err(Stopped::Ftp(e)) => l.finish(Err(e)),
        Err(Stopped::Io(e)) => Err(e.into()),
    }
}

async fn retr(
    l: &mut Lease,
    remote: &str,
    w: &mut (dyn AsyncWrite + Send + Unpin),
    progress: &Progress,
) -> Result<(), Stopped> {
    let mut s = l.ftp().retr_as_stream(remote).await?;
    let mut buf = vec![0u8; CHUNK];
    loop {
        let n = s.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        w.write_all(&buf[..n]).await?;
        progress(n as u64);
    }
    w.flush().await?;
    s.finish().await?;
    Ok(())
}

async fn stor(
    l: &mut Lease,
    r: &mut (dyn AsyncRead + Send + Unpin),
    remote: &str,
    progress: &Progress,
) -> Result<(), Stopped> {
    let mut s = l.ftp().put_with_stream(remote).await?;
    let mut buf = vec![0u8; CHUNK];
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        s.write_all(&buf[..n]).await?;
        progress(n as u64);
    }
    s.finish().await?;
    Ok(())
}

impl Fs for FtpFs {
    fn home(&self) -> BoxFuture<'_, Result<String, FsError>> {
        Box::pin(async move {
            let mut l = self.shared.lease().await?;
            let r = within(l.ftp().pwd()).await;
            l.finish(r)
        })
    }

    fn list<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<Vec<Entry>, FsError>> {
        Box::pin(async move {
            check_path(path)?;
            let mut l = self.shared.lease().await?;
            let r = list_in(&mut l, path).await;
            l.finish(r)
        })
    }

    fn stat<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<Entry, FsError>> {
        Box::pin(async move {
            let trimmed = path.trim_end_matches('/');
            let (parent, base) = match trimmed.rsplit_once('/') {
                Some(("", base)) => ("/", base),
                Some(pair) => pair,
                None => (".", trimmed),
            };
            if base.is_empty() || base == "." {
                return Ok(Entry {
                    name: "/".into(),
                    is_dir: true,
                    ..Entry::default()
                });
            }
            self.list(parent)
                .await?
                .into_iter()
                .find(|e| e.name == base)
                .ok_or_else(|| FsError(format!("{path}: no such file or directory")))
        })
    }

    fn mkdir<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            check_path(path)?;
            let mut l = self.shared.lease().await?;
            let r = within(l.ftp().mkdir(path)).await;
            l.finish(r)
        })
    }

    fn remove<'a>(&'a self, path: &'a str, is_dir: bool) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            check_path(path)?;
            let mut l = self.shared.lease().await?;
            let r = if is_dir {
                within(l.ftp().rmdir(path)).await
            } else {
                within(l.ftp().rm(path)).await
            };
            l.finish(r)
        })
    }

    fn rename<'a>(&'a self, from: &'a str, to: &'a str) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            check_path(from)?;
            check_path(to)?;
            let mut l = self.shared.lease().await?;
            let r = within(l.ftp().rename(from, to)).await;
            l.finish(r)
        })
    }

    fn chmod<'a>(&'a self, path: &'a str, mode: u32) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            check_path(path)?;
            if mode > 0o7777 {
                return Err(FsError(format!("mode {mode:o} is not a permission value")));
            }
            let mut l = self.shared.lease().await?;
            let cmd = format!("SITE CHMOD {mode:03o} {path}");
            let verdict = match within(l.ftp().custom_command(cmd, &[Status::CommandOk])).await {
                Ok(_) => Ok(()),
                // Any 2xx counts, not only 200: 202 means the server has nothing to do.
                Err(FtpError::UnexpectedResponse(r)) if is_positive(&r) => Ok(()),
                Err(FtpError::UnexpectedResponse(r)) => {
                    let why = reply_text(&r);
                    // The reply was read, so the connection is still good.
                    let _ = l.finish(Ok(()));
                    return Err(FsError(format!("server rejected SITE CHMOD: {why}")));
                }
                Err(e) => Err(e),
            };
            l.finish(verdict)
        })
    }

    fn download<'a>(
        &'a self,
        remote: &'a str,
        w: &'a mut (dyn AsyncWrite + Send + Unpin),
        progress: Progress,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            check_path(remote)?;
            let mut l = self.shared.lease().await?;
            let r = retr(&mut l, remote, w, &progress).await;
            settle(l, r)
        })
    }

    fn upload<'a>(
        &'a self,
        r: &'a mut (dyn AsyncRead + Send + Unpin),
        remote: &'a str,
        progress: Progress,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            check_path(remote)?;
            let mut l = self.shared.lease().await?;
            let res = stor(&mut l, r, remote, &progress).await;
            settle(l, res)
        })
    }

    fn close(&self) -> BoxFuture<'_, ()> {
        Box::pin(self.shared.close())
    }
}

fn is_positive(r: &suppaftp::types::Response) -> bool {
    r.status.code() / 100 == 2 || r.body.first() == Some(&b'2')
}
