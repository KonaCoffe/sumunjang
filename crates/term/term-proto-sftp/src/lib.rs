//! A file browser over SFTP on russh-sftp, riding the ssh connection from `term-proto-ssh`.

mod modes;

use term_model::Conn;
use term_proto_ssh::{Connection, Ssh};
use term_session::{BoxFuture, Creds, Entry, Fs, FsError, FsOpener, OpenError, Progress};
use russh_sftp::client::SftpSession;
use russh_sftp::client::error::Error as SftpError;
use russh_sftp::protocol::FileAttributes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Options of the `sftp` schema that are honored. All but `initialRemoteDir` are read by
/// [`Ssh::connect`]; `initialRemoteDir` is read by `fs.open` in term-serve.
pub const SFTP_HONORED: &[&str] = &[
    "keepAlive",
    "compression",
    "connectTimeout",
    "hostKeyCheck",
    "jumpHost",
    "initialRemoteDir",
];

/// Options of the `sftp` schema that only the UI reads.
pub const SFTP_UI_ONLY: &[&str] = &["initialLocalDir", "showHidden"];

/// The sftp [`FsOpener`]. It opens its own ssh connection, so a node of either protocol works.
pub struct Sftp {
    ssh: Ssh,
}

impl Sftp {
    pub fn new(ssh: Ssh) -> Sftp {
        Sftp { ssh }
    }

    /// Like [`FsOpener::open`], with the concrete type for what the `Fs` trait leaves out.
    pub async fn open_sftp(&self, c: &Conn, cr: &Creds) -> Result<SftpFs, OpenError> {
        let conn = self.ssh.connect(c, cr).await?;
        match start(&conn).await {
            Ok(sftp) => Ok(SftpFs { sftp, conn }),
            Err(e) => {
                conn.close().await;
                Err(e)
            }
        }
    }
}

async fn start(conn: &Connection) -> Result<SftpSession, OpenError> {
    let stream = conn.subsystem("sftp").await?;
    SftpSession::new(stream).await.map_err(OpenError::failed)
}

impl FsOpener for Sftp {
    fn open<'a>(
        &'a self,
        c: &'a Conn,
        cr: &'a Creds,
    ) -> BoxFuture<'a, Result<Box<dyn Fs>, OpenError>> {
        Box::pin(async move { Ok(Box::new(self.open_sftp(c, cr).await?) as Box<dyn Fs>) })
    }
}

/// An open SFTP session. Dropping the futures of its methods is safe: requests the server
/// still answers are discarded, and the session stays usable.
pub struct SftpFs {
    sftp: SftpSession,
    conn: Connection,
}

/// Bytes per read and write call. The SFTP layer splits them to the server's packet limits and
/// keeps several requests in flight.
const CHUNK: usize = 128 * 1024;

/// `op path: reason`. A status packet's text is usually its code spelled out again, which the
/// error's own Display would print twice ("No such file: No such file").
fn fail(op: &str, path: &str, e: impl Into<SftpError>) -> FsError {
    let reason = match e.into() {
        SftpError::Status(s)
            if s.error_message.is_empty() || s.error_message == s.status_code.to_string() =>
        {
            s.status_code.to_string()
        }
        other => other.to_string(),
    };
    FsError(format!("{op} {path}: {reason}"))
}

fn join(dir: &str, name: &str) -> String {
    if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

fn entry(name: &str, a: &FileAttributes) -> Entry {
    let perm = a.permissions;
    let is_link = perm.is_some_and(|p| p & 0o170_000 == 0o120_000);
    Entry {
        name: name.to_owned(),
        size: i64::try_from(a.size.unwrap_or(0)).unwrap_or(i64::MAX),
        mode: perm.map(modes::mode_string).unwrap_or_default(),
        octal: perm.map(modes::octal).unwrap_or_default(),
        mod_time: i64::from(a.mtime.unwrap_or(0)),
        is_dir: perm.is_some_and(|p| p & 0o170_000 == 0o040_000),
        is_link,
    }
}

impl SftpFs {
    /// Lets the browser enter a link that points at a folder.
    async fn resolve_link(&self, e: &mut Entry, path: &str) {
        if let Ok(target) = self.sftp.metadata(path).await {
            e.is_dir = target.is_dir();
            e.size = i64::try_from(target.len()).unwrap_or(i64::MAX);
        }
    }

    /// Creates `link` pointing at `target`.
    pub async fn symlink(&self, target: &str, link: &str) -> Result<(), FsError> {
        // OpenSSH's sftp-server reads the two names of SSH_FXP_SYMLINK in the reverse of the draft's
        // order, and russh-sftp sends the draft's. Other servers are not verified.
        self.sftp
            .symlink(target, link)
            .await
            .map_err(|e| fail("symlink", link, e))
    }
}

impl Fs for SftpFs {
    fn home(&self) -> BoxFuture<'_, Result<String, FsError>> {
        Box::pin(async move {
            self.sftp
                .canonicalize(".")
                .await
                .map_err(|e| fail("home", ".", e))
        })
    }

    fn list<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<Vec<Entry>, FsError>> {
        Box::pin(async move {
            let dir = if path.is_empty() { "." } else { path };
            let read = self
                .sftp
                .read_dir(dir)
                .await
                .map_err(|e| fail("list", dir, e))?;
            let mut out = Vec::new();
            for de in read {
                let name = de.file_name();
                let mut e = entry(&name, &de.metadata());
                if e.is_link {
                    self.resolve_link(&mut e, &join(dir, &name)).await;
                }
                out.push(e);
            }
            Ok(out)
        })
    }

    fn stat<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<Entry, FsError>> {
        Box::pin(async move {
            let attrs = self
                .sftp
                .symlink_metadata(path)
                .await
                .map_err(|e| fail("stat", path, e))?;
            let name = path
                .trim_end_matches('/')
                .rsplit('/')
                .next()
                .unwrap_or(path);
            let mut e = entry(name, &attrs);
            if e.is_link {
                self.resolve_link(&mut e, path).await;
            }
            Ok(e)
        })
    }

    fn mkdir<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            self.sftp
                .create_dir(path)
                .await
                .map_err(|e| fail("mkdir", path, e))
        })
    }

    fn remove<'a>(&'a self, path: &'a str, is_dir: bool) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            if is_dir {
                self.sftp.remove_dir(path).await
            } else {
                self.sftp.remove_file(path).await
            }
            .map_err(|e| fail("remove", path, e))
        })
    }

    fn rename<'a>(&'a self, from: &'a str, to: &'a str) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            self.sftp
                .rename(from, to)
                .await
                .map_err(|e| fail("rename", from, e))
        })
    }

    fn chmod<'a>(&'a self, path: &'a str, mode: u32) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            let attrs = FileAttributes {
                permissions: Some(mode & 0o7777),
                ..FileAttributes::empty()
            };
            self.sftp
                .set_metadata(path, attrs)
                .await
                .map_err(|e| fail("chmod", path, e))
        })
    }

    fn download<'a>(
        &'a self,
        remote: &'a str,
        w: &'a mut (dyn AsyncWrite + Send + Unpin),
        progress: Progress,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            let mut src = self
                .sftp
                .open(remote)
                .await
                .map_err(|e| fail("open", remote, e))?;
            let mut buf = vec![0u8; CHUNK];
            loop {
                let n = src
                    .read(&mut buf)
                    .await
                    .map_err(|e| fail("read", remote, e))?;
                if n == 0 {
                    return Ok(());
                }
                w.write_all(&buf[..n]).await?;
                progress(n as u64);
            }
        })
    }

    fn upload<'a>(
        &'a self,
        r: &'a mut (dyn AsyncRead + Send + Unpin),
        remote: &'a str,
        progress: Progress,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            let mut dst = self
                .sftp
                .create(remote)
                .await
                .map_err(|e| fail("create", remote, e))?;
            let mut buf = vec![0u8; CHUNK];
            loop {
                let n = r.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                dst.write_all(&buf[..n])
                    .await
                    .map_err(|e| fail("write", remote, e))?;
                progress(n as u64);
            }
            // Waits for the server to acknowledge every pipelined write, then closes the handle.
            dst.shutdown().await.map_err(|e| fail("close", remote, e))
        })
    }

    fn close(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            let _ = self.sftp.close().await;
            self.conn.close().await;
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attrs(permissions: u32, size: u64) -> FileAttributes {
        FileAttributes {
            size: Some(size),
            permissions: Some(permissions),
            mtime: Some(1_700_000_000),
            ..FileAttributes::empty()
        }
    }

    #[test]
    fn entries_carry_mode_string_and_octal_without_type_bits() {
        let e = entry("run", &attrs(0o104_755, 9));
        assert_eq!(
            (e.mode.as_str(), e.octal.as_str(), e.is_dir, e.is_link),
            ("-rwsr-xr-x", "4755", false, false)
        );
        assert_eq!((e.size, e.mod_time), (9, 1_700_000_000));
        let d = entry("d", &attrs(0o040_750, 0));
        assert_eq!(
            (d.mode.as_str(), d.octal.as_str(), d.is_dir),
            ("drwxr-x---", "750", true)
        );
        let l = entry("l", &attrs(0o120_777, 3));
        assert_eq!(
            (l.mode.as_str(), l.is_link, l.is_dir),
            ("lrwxrwxrwx", true, false)
        );
    }

    #[test]
    fn a_server_without_permissions_gives_empty_mode_and_octal() {
        let e = entry("x", &FileAttributes::empty());
        assert_eq!((e.mode.as_str(), e.octal.as_str()), ("", ""));
    }

    #[test]
    fn join_does_not_double_the_slash() {
        assert_eq!(join("/", "a"), "/a");
        assert_eq!(join("/x/", "a"), "/x/a");
        assert_eq!(join(".", "a"), "./a");
    }
}
