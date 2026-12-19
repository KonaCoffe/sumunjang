//! Shells, `exec` and sftp run as the owner while the server itself runs as SYSTEM (the Windows service).
//!
//! The owner's identity comes from the Windows session they are logged in to, so nothing runs as SYSTEM and no
//! Windows password is needed. When the owner is not logged in, the request fails with a message saying so.

use std::io;

#[cfg(not(windows))]
use russh::{Channel, server::Msg};

use crate::auth::Account;

#[cfg(windows)]
pub use crate::win::User;

/// No one can be found to run programs as off Windows.
#[cfg(not(windows))]
pub enum User {}

#[cfg(not(windows))]
impl User {
    pub fn home(&self) -> &std::path::Path {
        match *self {}
    }
}

#[cfg(windows)]
impl User {
    pub fn home(&self) -> &std::path::Path {
        &self.home
    }
}

/// The owner as logged in to Windows on this machine.
pub fn find(owner: &Account) -> io::Result<User> {
    #[cfg(windows)]
    return crate::win::owner_session(owner);
    #[cfg(not(windows))]
    {
        let _ = owner;
        Err(io::Error::new(io::ErrorKind::Unsupported, "running programs as the owner needs Windows"))
    }
}

#[cfg(windows)]
mod imp {
    use std::fs::File;
    use std::os::windows::io::OwnedHandle;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use russh::Channel;
    use russh::server::Msg;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

    use super::User;
    use crate::exec::{failed, feed, finish};
    use crate::win::{Piped, spawn_piped};

    fn file(h: impl Into<OwnedHandle>) -> tokio::fs::File {
        tokio::fs::File::from_std(File::from(h.into()))
    }

    fn cmd() -> PathBuf {
        let root = std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from("C:\\Windows"), PathBuf::from);
        root.join("System32\\cmd.exe")
    }

    /// Runs `line` with cmd as `user`, like [`crate::exec::exec`] does as this process.
    pub async fn exec(channel: Channel<Msg>, line: String, user: User) {
        let (mut read, write) = channel.split();
        // cmd parses its own command line, so the client's line goes in unchanged.
        let command_line = format!("\"{}\" /c {line}", cmd().display());
        let Piped { stdin, stdout, stderr, process } = match spawn_piped(&command_line, user.home(), &user) {
            Ok(p) => p,
            Err(e) => return failed(&write, "cannot run the command", e).await,
        };
        let process = Arc::new(process);
        let (mut stdout, mut stderr) = (file(stdout), file(stderr));
        let mut out = write.make_writer();
        let mut err = write.make_writer_ext(Some(1));
        let waiter = process.clone();
        let ran = async {
            let _ = tokio::join!(tokio::io::copy(&mut stdout, &mut out), tokio::io::copy(&mut stderr, &mut err));
            tokio::task::spawn_blocking(move || waiter.wait()).await.ok().and_then(Result::ok)
        };
        tokio::pin!(ran);
        let input = feed(&mut read, file(stdin));
        let code = tokio::select! {
            code = &mut ran => code,
            open = input => match open {
                true => ran.await,
                false => {
                    // Nobody is left to read the output.
                    process.kill();
                    return;
                }
            },
        };
        finish(&write, code.unwrap_or(1)).await;
    }

    /// Serves sftp by running `helper sftp-server` as `user` and relaying the channel to it.
    pub async fn sftp(channel: Channel<Msg>, helper: &Path, user: User) {
        let command_line = format!("\"{}\" sftp-server", helper.display());
        let Piped { stdin, stdout, stderr, process } = match spawn_piped(&command_line, user.home(), &user) {
            Ok(p) => p,
            Err(e) => {
                note!("term-cli sshd: cannot start sftp as the owner: {e}");
                return;
            }
        };
        // Its diagnostics are not part of the protocol; read them so the helper never blocks on a full pipe.
        let mut stderr = stderr;
        std::thread::spawn(move || {
            let _ = std::io::copy(&mut stderr, &mut std::io::sink());
        });
        let (mut from_client, mut to_client) = tokio::io::split(channel.into_stream());
        let (mut to_helper, mut from_helper) = (file(stdin), file(stdout));
        tokio::select! {
            _ = pump(&mut from_client, &mut to_helper) => {}
            _ = pump(&mut from_helper, &mut to_client) => {}
        }
        process.kill();
        let _ = to_client.shutdown().await;
    }

    /// Copies until either side ends, flushing every write: sftp is request and reply, so nothing may wait in a buffer.
    async fn pump(from: &mut (impl AsyncRead + Unpin), to: &mut (impl AsyncWrite + Unpin)) {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match from.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    if to.write_all(&buf[..n]).await.is_err() || to.flush().await.is_err() {
                        return;
                    }
                }
            }
        }
    }
}

#[cfg(windows)]
pub use imp::{exec, sftp};

#[cfg(not(windows))]
pub async fn exec(_: Channel<Msg>, _: String, user: User) {
    match user {}
}

#[cfg(not(windows))]
pub async fn sftp(_: Channel<Msg>, _: &std::path::Path, user: User) {
    match user {}
}
