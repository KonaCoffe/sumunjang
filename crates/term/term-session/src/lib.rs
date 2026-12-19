//! How a protocol turns a [`Conn`] into something live: a terminal stream, a file browser or an
//! external viewer. Protocols register into a [`Registry`] that the
//! binary builds once at startup.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;

use term_model::{Conn, Protocol};
use tokio::io::{AsyncRead, AsyncWrite};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Supplied at connect time and never persisted by the store. Empty means not given.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Creds {
    pub password: String,
    pub passphrase: String,
}

impl fmt::Debug for Creds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Creds")
            .field("password", &(!self.password.is_empty()))
            .field("passphrase", &(!self.passphrase.is_empty()))
            .finish()
    }
}

/// Terminal size in cells.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Size {
    pub cols: u32,
    pub rows: u32,
}

impl Size {
    /// At least one cell each way: a zero size from a client that has not laid out yet is not a PTY size.
    pub fn at_least_one(self) -> Size {
        Size {
            cols: self.cols.max(1),
            rows: self.rows.max(1),
        }
    }
}

/// The input side of a [`Stream`]. Shared by reference because a writer, a resize watcher and a
/// closer act on one session at once while the output is read elsewhere.
pub trait Control: Send + Sync {
    fn write<'a>(&'a self, data: &'a [u8]) -> BoxFuture<'a, io::Result<()>>;
    fn resize(&self, size: Size) -> BoxFuture<'_, io::Result<()>>;
    /// Ends the session. The output then reaches end of file. Calling it twice is harmless.
    fn close(&self) -> BoxFuture<'_, ()>;
}

/// A live terminal session: bytes from the remote side, and the [`Control`] that feeds it.
pub struct Stream {
    /// Ends with `Ok(0)` when the remote side closes the session or [`Control::close`] is called.
    pub output: Box<dyn AsyncRead + Send + Unpin>,
    pub control: Arc<dyn Control>,
}

/// Why opening failed. Callers branch only on [`NeedsPassphrase`](OpenError::NeedsPassphrase): the
/// CLI prompts and retries. Everything else is shown as text.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OpenError {
    #[error("key {path}: this private key is passphrase protected")]
    NeedsPassphrase { path: String },
    #[error("{0}")]
    Failed(String),
}

impl OpenError {
    pub fn failed(e: impl fmt::Display) -> OpenError {
        OpenError::Failed(e.to_string())
    }
}

/// Opens terminal streams for one protocol.
pub trait Opener: Send + Sync {
    fn open<'a>(
        &'a self,
        conn: &'a Conn,
        creds: &'a Creds,
        size: Size,
    ) -> BoxFuture<'a, Result<Stream, OpenError>>;
}

/// Starts an external viewer for protocols that render their own window (rdp, vnc).
pub trait Launcher: Send + Sync {
    fn launch<'a>(
        &'a self,
        conn: &'a Conn,
        creds: &'a Creds,
    ) -> BoxFuture<'a, Result<Launched, OpenError>>;
}

/// A viewer window that is running. The UI tracks it like a session: it learns when the window
/// closes and can close it from the tab.
pub struct Launched {
    /// Resolves when the viewer has exited, by itself or after `stop`.
    pub exited: tokio::sync::oneshot::Receiver<()>,
    /// Asks the viewer to end. Calling it twice, or after the exit, is harmless.
    pub stop: Arc<dyn Fn() + Send + Sync>,
}

impl fmt::Debug for Launched {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Launched")
    }
}

/// A started process, as far as [`supervise`] needs it.
pub trait Process: Send {
    /// True once the process has ended. Must not block.
    fn exited(&mut self) -> bool;
    fn kill(&mut self);
}

impl Process for std::process::Child {
    fn exited(&mut self) -> bool {
        !matches!(self.try_wait(), Ok(None))
    }
    fn kill(&mut self) {
        let _ = std::process::Child::kill(self);
    }
}

impl<P: Process + ?Sized> Process for Box<P> {
    fn exited(&mut self) -> bool {
        (**self).exited()
    }
    fn kill(&mut self) {
        (**self).kill()
    }
}

pub mod log;

/// Watches `process` on its own thread, then runs `on_exit` (to remove what it needed) and reports
/// the exit.
pub fn supervise(
    mut process: impl Process + 'static,
    on_exit: impl FnOnce() + Send + 'static,
) -> Launched {
    use std::sync::atomic::{AtomicBool, Ordering};
    let (tx, rx) = tokio::sync::oneshot::channel();
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    std::thread::spawn(move || {
        let mut killed = false;
        // Reaps the process too, so it does not linger as a zombie on Unix.
        while !process.exited() {
            if flag.load(Ordering::SeqCst) && !killed {
                process.kill();
                killed = true;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        on_exit();
        let _ = tx.send(());
    });
    Launched {
        exited: rx,
        stop: Arc::new(move || stop.store(true, Ordering::SeqCst)),
    }
}

/// One row of a directory listing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub size: i64,
    /// Unix permission string such as `-rwxr-xr-x`, empty when the server does not report one.
    pub mode: String,
    /// `mode` as chmod takes it (`755`, `4755`), empty unless it was parsed reliably.
    pub octal: String,
    /// Seconds since the Unix epoch, 0 when unknown.
    pub mod_time: i64,
    /// True for directories and for links that resolve to one.
    pub is_dir: bool,
    /// Marks symbolic links so recursive operations never follow them.
    pub is_link: bool,
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct FsError(pub String);

impl FsError {
    pub fn new(e: impl fmt::Display) -> FsError {
        FsError(e.to_string())
    }
}

impl From<io::Error> for FsError {
    fn from(e: io::Error) -> FsError {
        FsError(e.to_string())
    }
}

/// Receives the number of bytes moved since its last call.
pub type Progress = Arc<dyn Fn(u64) + Send + Sync>;

/// A remote file system. Remote paths always use forward slashes.
///
/// Cancelling an operation means dropping its future, so every method must be cancel safe: after a
/// drop the `Fs` stays usable, or the next call reports a clear error.
pub trait Fs: Send + Sync {
    /// The directory a new browser starts in.
    fn home(&self) -> BoxFuture<'_, Result<String, FsError>>;
    fn list<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<Vec<Entry>, FsError>>;
    /// Describes `path` itself without following a final symbolic link.
    fn stat<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<Entry, FsError>>;
    fn mkdir<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<(), FsError>>;
    /// Deletes one file or one empty directory. Recursion is the caller's job.
    fn remove<'a>(&'a self, path: &'a str, is_dir: bool) -> BoxFuture<'a, Result<(), FsError>>;
    fn rename<'a>(&'a self, from: &'a str, to: &'a str) -> BoxFuture<'a, Result<(), FsError>>;
    /// Sets permission and setuid, setgid and sticky bits (`mode` up to 0o7777). Must fail loudly
    /// when the server refuses.
    fn chmod<'a>(&'a self, path: &'a str, mode: u32) -> BoxFuture<'a, Result<(), FsError>>;
    fn download<'a>(
        &'a self,
        remote: &'a str,
        w: &'a mut (dyn AsyncWrite + Send + Unpin),
        progress: Progress,
    ) -> BoxFuture<'a, Result<(), FsError>>;
    fn upload<'a>(
        &'a self,
        r: &'a mut (dyn AsyncRead + Send + Unpin),
        remote: &'a str,
        progress: Progress,
    ) -> BoxFuture<'a, Result<(), FsError>>;
    fn close(&self) -> BoxFuture<'_, ()>;
}

/// Connects to a host as a file browser.
pub trait FsOpener: Send + Sync {
    fn open<'a>(
        &'a self,
        conn: &'a Conn,
        creds: &'a Creds,
    ) -> BoxFuture<'a, Result<Box<dyn Fs>, OpenError>>;
}

/// How the UI hosts a protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Files,
    Terminal,
    /// A remote desktop: the stream carries the term-remote protocol, not terminal text.
    Remote,
    External,
    Unsupported,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Files => "files",
            Kind::Terminal => "terminal",
            Kind::Remote => "remote",
            Kind::External => "external",
            Kind::Unsupported => "unsupported",
        }
    }
}

/// Every protocol implementation the binary ships, by protocol.
#[derive(Default)]
pub struct Registry {
    files: HashMap<Protocol, Box<dyn FsOpener>>,
    terminals: HashMap<Protocol, Box<dyn Opener>>,
    remotes: HashMap<Protocol, Box<dyn Opener>>,
    launchers: HashMap<Protocol, Box<dyn Launcher>>,
}

impl Registry {
    pub fn new() -> Registry {
        Registry::default()
    }

    pub fn terminal(mut self, p: Protocol, o: impl Opener + 'static) -> Registry {
        self.terminals.insert(p, Box::new(o));
        self
    }

    /// Opens a byte stream the UI draws as a remote desktop.
    pub fn remote(mut self, p: Protocol, o: impl Opener + 'static) -> Registry {
        self.remotes.insert(p, Box::new(o));
        self
    }

    pub fn external(mut self, p: Protocol, l: impl Launcher + 'static) -> Registry {
        self.launchers.insert(p, Box::new(l));
        self
    }

    pub fn files(mut self, p: Protocol, o: impl FsOpener + 'static) -> Registry {
        self.files.insert(p, Box::new(o));
        self
    }

    /// File browsers win over terminals, so sftp opens as a browser in the UI while the CLI keeps
    /// its prompt.
    pub fn kind(&self, p: Protocol) -> Kind {
        if self.files.contains_key(&p) {
            Kind::Files
        } else if self.terminals.contains_key(&p) {
            Kind::Terminal
        } else if self.remotes.contains_key(&p) {
            Kind::Remote
        } else if self.launchers.contains_key(&p) {
            Kind::External
        } else {
            Kind::Unsupported
        }
    }

    pub async fn open(&self, conn: &Conn, creds: &Creds, size: Size) -> Result<Stream, OpenError> {
        let o = self.terminals.get(&conn.protocol).or_else(|| self.remotes.get(&conn.protocol)).ok_or_else(|| {
            OpenError::Failed(format!(
                "protocol {:?} has no terminal stream",
                conn.protocol.as_str()
            ))
        })?;
        o.open(conn, creds, size.at_least_one()).await
    }

    pub async fn open_fs(&self, conn: &Conn, creds: &Creds) -> Result<Box<dyn Fs>, OpenError> {
        let o = self.files.get(&conn.protocol).ok_or_else(|| {
            OpenError::Failed(format!(
                "protocol {:?} has no file browser",
                conn.protocol.as_str()
            ))
        })?;
        o.open(conn, creds).await
    }

    pub async fn launch(&self, conn: &Conn, creds: &Creds) -> Result<Launched, OpenError> {
        let l = self.launchers.get(&conn.protocol).ok_or_else(|| {
            OpenError::Failed(format!(
                "protocol {:?} has no external viewer",
                conn.protocol.as_str()
            ))
        })?;
        l.launch(conn, creds).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake;
    impl Opener for Fake {
        fn open<'a>(
            &'a self,
            _: &'a Conn,
            _: &'a Creds,
            size: Size,
        ) -> BoxFuture<'a, Result<Stream, OpenError>> {
            Box::pin(async move {
                Ok(Stream {
                    output: Box::new(io::Cursor::new(
                        format!("{}x{}", size.cols, size.rows).into_bytes(),
                    )),
                    control: Arc::new(NoControl),
                })
            })
        }
    }
    struct NoControl;
    impl Control for NoControl {
        fn write<'a>(&'a self, _: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
            Box::pin(async { Ok(()) })
        }
        fn resize(&self, _: Size) -> BoxFuture<'_, io::Result<()>> {
            Box::pin(async { Ok(()) })
        }
        fn close(&self) -> BoxFuture<'_, ()> {
            Box::pin(async {})
        }
    }
    struct Viewer;
    impl Launcher for Viewer {
        fn launch<'a>(&'a self, _: &'a Conn, _: &'a Creds) -> BoxFuture<'a, Result<Launched, OpenError>> {
            Box::pin(async {
                let (_, rx) = tokio::sync::oneshot::channel();
                Ok(Launched { exited: rx, stop: Arc::new(|| {}) })
            })
        }
    }
    struct Browser;
    impl FsOpener for Browser {
        fn open<'a>(
            &'a self,
            _: &'a Conn,
            _: &'a Creds,
        ) -> BoxFuture<'a, Result<Box<dyn Fs>, OpenError>> {
            Box::pin(async { Err(OpenError::failed("test double")) })
        }
    }

    fn conn(p: Protocol) -> Conn {
        Conn {
            protocol: p,
            host: "h".into(),
            port: 0,
            user: String::new(),
            key_file: String::new(),
            options: Default::default(),
        }
    }

    #[test]
    fn kind_prefers_files_then_terminal_then_external() {
        let r = Registry::new()
            .terminal(Protocol::Sftp, Fake)
            .files(Protocol::Sftp, Browser)
            .terminal(Protocol::Ssh, Fake)
            .external(Protocol::Ssh, Viewer)
            .external(Protocol::Rdp, Viewer);
        assert_eq!(r.kind(Protocol::Sftp), Kind::Files);
        assert_eq!(r.kind(Protocol::Ssh), Kind::Terminal);
        assert_eq!(r.kind(Protocol::Rdp), Kind::External);
        assert_eq!(r.kind(Protocol::Ftp), Kind::Unsupported);
        let names: Vec<_> = [
            Kind::Files,
            Kind::Terminal,
            Kind::Remote,
            Kind::External,
            Kind::Unsupported,
        ]
        .map(Kind::as_str)
        .into();
        assert_eq!(names, ["files", "terminal", "remote", "external", "unsupported"]);
    }

    #[tokio::test]
    async fn open_clamps_the_size_and_names_missing_protocols() {
        use tokio::io::AsyncReadExt;
        let r = Registry::new().terminal(Protocol::Ssh, Fake);
        let mut st = r
            .open(
                &conn(Protocol::Ssh),
                &Creds::default(),
                Size { cols: 0, rows: 0 },
            )
            .await
            .unwrap();
        let mut out = String::new();
        st.output.read_to_string(&mut out).await.unwrap();
        assert_eq!(out, "1x1");
        let err = r
            .open(
                &conn(Protocol::Vnc),
                &Creds::default(),
                Size { cols: 80, rows: 24 },
            )
            .await;
        assert_eq!(
            err.err(),
            Some(OpenError::Failed(
                "protocol \"vnc\" has no terminal stream".into()
            ))
        );
        let err = r.open_fs(&conn(Protocol::Ssh), &Creds::default()).await;
        assert_eq!(
            err.err(),
            Some(OpenError::Failed(
                "protocol \"ssh\" has no file browser".into()
            ))
        );
        let err = r.launch(&conn(Protocol::Ssh), &Creds::default()).await;
        assert_eq!(
            err.err(),
            Some(OpenError::Failed(
                "protocol \"ssh\" has no external viewer".into()
            ))
        );
    }

    #[test]
    fn creds_debug_hides_the_secrets() {
        let c = Creds {
            password: "hunter2".into(),
            passphrase: String::new(),
        };
        assert_eq!(
            format!("{c:?}"),
            "Creds { password: true, passphrase: false }"
        );
    }
}
