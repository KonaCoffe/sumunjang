//! Control connections and the pool they live in. Every operation leases its own connection, so a
//! long transfer never blocks browsing.
//!
//! Cancelling an operation means dropping its future. A lease that was not handed back through
//! [`Lease::finish`] is dropped with the future, and the control socket goes with it, as does the
//! data socket the future owned. Nothing is read off a half-finished connection and suppaftp's
//! `abort()` is never used: vsftpd answers it with a reply sequence suppaftp cannot follow, which
//! leaves every later reply off by one.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use term_model::Conn;
use term_session::{Creds, FsError, OpenError};
use suppaftp::tokio::{AsyncRustlsConnector, AsyncRustlsFtpStream};
use suppaftp::types::{FileType, Mode};
use suppaftp::{FtpError, Status};
use tokio_rustls::TlsConnector;

use crate::tls::{self, Pins};

pub(crate) type Client = AsyncRustlsFtpStream;

/// How long a command that moves no data may wait for its reply.
pub(crate) const REPLY_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_IDLE: usize = 2;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Security {
    None,
    Explicit,
    Implicit,
}

/// The `Conn.options` this protocol honors, read in this one place.
pub(crate) struct Settings {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub pass: String,
    pub security: Security,
    pub skip_verify: bool,
    pub disable_epsv: bool,
    pub connect_timeout: Duration,
}

impl Settings {
    pub fn of(c: &Conn, cr: &Creds) -> Result<Settings, OpenError> {
        let security = match c.str("tls") {
            "" | "none" => Security::None,
            "explicit" => Security::Explicit,
            "implicit" => Security::Implicit,
            other => return Err(OpenError::failed(format!("unknown tls mode {other:?}"))),
        };
        // Anonymous login ignores any password the caller holds: it is a convention, not a secret.
        let (user, pass) = match c.user.as_str() {
            "" => ("anonymous".to_owned(), "anonymous@".to_owned()),
            u => (u.to_owned(), cr.password.clone()),
        };
        Ok(Settings {
            host: c.host.clone(),
            port: u16::try_from(c.effective_port())
                .map_err(|_| OpenError::failed(format!("port {} is out of range", c.port)))?,
            user,
            pass,
            security,
            skip_verify: c.bool("insecureSkipVerify"),
            disable_epsv: c.bool("disableEPSV"),
            connect_timeout: Duration::from_secs(c.int("connectTimeout").clamp(1, 600) as u64),
        })
    }
}

pub(crate) struct Shared {
    settings: Settings,
    tls: Option<TlsConnector>,
    idle: Mutex<Vec<Client>>,
    closed: AtomicBool,
    use_epsv: AtomicBool,
    /// Cleared once a server answers MLSD with "command not understood".
    pub use_mlsd: AtomicBool,
}

impl Shared {
    pub fn new(settings: Settings, pins: Arc<Pins>) -> Result<Arc<Shared>, OpenError> {
        let tls = match settings.security {
            Security::None => None,
            _ => Some(
                tls::connector(
                    settings.skip_verify,
                    format!("{}:{}", settings.host, settings.port),
                    pins,
                )
                .map_err(OpenError::failed)?,
            ),
        };
        Ok(Arc::new(Shared {
            use_epsv: AtomicBool::new(!settings.disable_epsv),
            settings,
            tls,
            idle: Mutex::new(Vec::new()),
            closed: AtomicBool::new(false),
            use_mlsd: AtomicBool::new(true),
        }))
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn connector(&self) -> AsyncRustlsConnector {
        AsyncRustlsConnector::from(self.tls.clone().expect("tls configured"))
    }

    /// A new logged-in connection in binary mode.
    async fn dial(&self) -> Result<Client, FsError> {
        let s = &self.settings;
        let work = async {
            let addr = (s.host.as_str(), s.port);
            let mut ftp = match s.security {
                Security::None => Client::connect(addr).await?,
                Security::Explicit => {
                    Client::connect(addr)
                        .await?
                        .into_secure(self.connector(), &s.host)
                        .await?
                }
                Security::Implicit => {
                    Client::connect_secure_implicit(addr, self.connector(), &s.host).await?
                }
            };
            ftp.login(&s.user, &s.pass).await?;
            if s.security == Security::Implicit {
                // connect_secure_implicit skips these two, and servers then refuse clear data
                // connections with 522.
                ftp.custom_command("PBSZ 0", &[Status::CommandOk]).await?;
                ftp.custom_command("PROT P", &[Status::CommandOk]).await?;
            }
            // The default is ASCII, which rewrites line ends and corrupts every binary upload.
            ftp.transfer_type(FileType::Binary).await?;
            ftp.set_mode(if self.use_epsv.load(Ordering::Relaxed) {
                Mode::ExtendedPassive
            } else {
                Mode::Passive
            });
            Ok::<_, FtpError>(ftp)
        };
        match tokio::time::timeout(s.connect_timeout, work).await {
            Ok(r) => r.map_err(|e| ferr(&e)),
            Err(_) => Err(FsError(format!(
                "connect to {}:{} timed out after {} s",
                s.host,
                s.port,
                s.connect_timeout.as_secs()
            ))),
        }
    }

    /// Logs in once and settles whether the server speaks EPSV, so no later data command has to
    /// guess from a failure (a refused MLSD and a refused EPSV look alike).
    pub async fn open(self: &Arc<Self>) -> Result<(), FsError> {
        let mut first = self.dial().await?;
        if self.use_epsv.load(Ordering::Relaxed) {
            let probe = first.custom_command("EPSV", &[Status::ExtendedPassiveMode]);
            match tokio::time::timeout(REPLY_TIMEOUT, probe).await {
                Ok(Ok(_)) => {}
                Ok(Err(FtpError::UnexpectedResponse(_))) => {
                    self.use_epsv.store(false, Ordering::Relaxed);
                    first.set_mode(Mode::Passive);
                }
                Ok(Err(e)) => return Err(ferr(&e)),
                Err(_) => return Err(FsError("server did not answer EPSV".into())),
            }
        }
        self.put_back(first);
        Ok(())
    }

    pub async fn lease(self: &Arc<Self>) -> Result<Lease, FsError> {
        loop {
            if self.is_closed() {
                return Err(FsError("ftp: file system is closed".into()));
            }
            let Some(mut c) = self.idle.lock().unwrap_or_else(|e| e.into_inner()).pop() else {
                break;
            };
            if matches!(
                tokio::time::timeout(REPLY_TIMEOUT, c.noop()).await,
                Ok(Ok(()))
            ) {
                return Ok(Lease::new(self, c));
            }
        }
        let c = self.dial().await?;
        Ok(Lease::new(self, c))
    }

    fn put_back(&self, c: Client) {
        let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        if !self.is_closed() && idle.len() < MAX_IDLE {
            idle.push(c);
        }
    }

    pub async fn close(&self) {
        self.closed.store(true, Ordering::Release);
        let idle = std::mem::take(&mut *self.idle.lock().unwrap_or_else(|e| e.into_inner()));
        for mut c in idle {
            // A server that never answers QUIT must not hold up closing.
            let _ = tokio::time::timeout(Duration::from_secs(3), c.quit()).await;
        }
    }
}

/// One checked out control connection. Dropping it without [`Lease::finish`] closes the socket.
pub(crate) struct Lease {
    shared: Arc<Shared>,
    ftp: Option<Client>,
    /// Set when the connection's reply stream may be out of step with its commands.
    poisoned: bool,
}

impl Lease {
    fn new(shared: &Arc<Shared>, ftp: Client) -> Lease {
        Lease {
            shared: shared.clone(),
            ftp: Some(ftp),
            poisoned: false,
        }
    }

    pub fn shared(&self) -> &Shared {
        &self.shared
    }

    pub fn ftp(&mut self) -> &mut Client {
        self.ftp.as_mut().expect("lease is live until finish")
    }

    pub fn poison(&mut self) {
        self.poisoned = true;
    }

    /// Hands the connection back and turns the outcome into the `Fs` error type. A reply from the
    /// server (550 and the like) leaves the connection in step and reusable; anything else does not.
    pub fn finish<T>(mut self, r: Result<T, FtpError>) -> Result<T, FsError> {
        let in_step = matches!(&r, Ok(_) | Err(FtpError::UnexpectedResponse(_)));
        if let Some(c) = self.ftp.take()
            && in_step
            && !self.poisoned
        {
            self.shared.put_back(c);
        }
        r.map_err(|e| ferr(&e))
    }
}

/// The server's own words for a refusal, otherwise the library's description.
pub(crate) fn ferr(e: &FtpError) -> FsError {
    match e {
        FtpError::UnexpectedResponse(r) => FsError(reply_text(r)),
        e => FsError::new(e),
    }
}

pub(crate) fn reply_text(r: &suppaftp::types::Response) -> String {
    let text = String::from_utf8_lossy(&r.body);
    let text = text.trim();
    if text.is_empty() {
        format!("{} {}", r.status.code(), r.status.desc())
    } else {
        text.to_owned()
    }
}
