//! Reaching the local SSH agent for `agentForwarding`.
//!
//! `SSH_AUTH_SOCK` names a unix socket, or on Windows a named pipe. Without it Windows falls back to
//! the OpenSSH agent service's pipe.

use std::io;

use tokio::io::{AsyncRead, AsyncWrite};

pub trait Duplex: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Duplex for T {}

#[cfg(windows)]
const WINDOWS_PIPE: &str = r"\\.\pipe\openssh-ssh-agent";

/// Where the agent is, after checking that something answers there.
pub async fn locate() -> Result<String, String> {
    let candidates = match std::env::var("SSH_AUTH_SOCK") {
        Ok(s) if !s.is_empty() => vec![s],
        _ => fallback(),
    };
    let mut tried = Vec::new();
    for path in candidates {
        match connect(&path).await {
            Ok(_) => return Ok(path),
            Err(e) => tried.push(format!("{path}: {e}")),
        }
    }
    if tried.is_empty() {
        tried.push("SSH_AUTH_SOCK is not set".into());
    }
    Err(format!(
        "agentForwarding is on but no SSH agent is reachable ({})",
        tried.join("; ")
    ))
}

#[cfg(windows)]
fn fallback() -> Vec<String> {
    vec![WINDOWS_PIPE.to_owned()]
}

#[cfg(not(windows))]
fn fallback() -> Vec<String> {
    Vec::new()
}

#[cfg(windows)]
pub async fn connect(path: &str) -> io::Result<Box<dyn Duplex>> {
    use std::time::Duration;
    use tokio::net::windows::named_pipe::ClientOptions;
    // All pipe instances can be taken for a moment while the agent creates the next one.
    const ERROR_PIPE_BUSY: i32 = 231;
    let mut tries = 0;
    loop {
        match ClientOptions::new().open(path) {
            Ok(p) => return Ok(Box::new(p)),
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && tries < 20 => {
                tries += 1;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => return Err(e),
        }
    }
}

#[cfg(unix)]
pub async fn connect(path: &str) -> io::Result<Box<dyn Duplex>> {
    Ok(Box::new(tokio::net::UnixStream::connect(path).await?))
}
