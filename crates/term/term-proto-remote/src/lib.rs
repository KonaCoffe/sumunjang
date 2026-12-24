//! Sumunjang Remote: a remote desktop whose bytes ride an ssh connection. Either ssh starts the agent on the target
//! (`agentPort` 0), or the agent already runs on the target's desktop and a loopback port is reached through ssh.

use std::io;
use std::sync::Arc;

use term_model::Conn;
use term_proto_ssh::keylogin::{KeyLogin, KeyLoginError};
use term_proto_ssh::{Connection, Ssh};
use term_session::{BoxFuture, Control, Creds, OpenError, Opener, Size, Stream};
use tokio::io::{AsyncWrite, AsyncWriteExt, WriteHalf, split};
use tokio::sync::Mutex;

/// Options of the `sumunjang` schema that are honored; the connection ones are read by [`Ssh::connect`].
pub const SUMUNJANG_HONORED: &[&str] = &[
    "agentPort",
    "agentCommand",
    "compression",
    "keepAlive",
    "connectTimeout",
    "jumpHost",
    "hostKeyCheck",
];

/// Where the agent lives, parsed from the options.
#[derive(Debug, PartialEq, Eq)]
enum Agent {
    Exec(String),
    Port(u16),
}

fn agent_of(c: &Conn) -> Result<Agent, OpenError> {
    match c.int("agentPort") {
        0 => {
            let cmd = c.str("agentCommand").trim();
            Ok(Agent::Exec(if cmd.is_empty() { DEFAULT_AGENT } else { cmd }.to_owned()))
        }
        p => u16::try_from(p)
            .map(Agent::Port)
            .map_err(|_| OpenError::Failed(format!("agentPort {p} is out of range"))),
    }
}

/// The sumunjang [`Opener`].
pub struct Remote {
    ssh: Ssh,
}

impl Remote {
    pub fn new(ssh: Ssh) -> Remote {
        Remote { ssh }
    }

    async fn start(&self, c: &Conn, cr: &Creds) -> Result<Stream, OpenError> {
        let agent = agent_of(c)?;
        term_session::log::line("remote", format!("starting {}:{} with agent {agent:?}", c.host, c.effective_port()));
        let conn = self.ssh.connect(c, cr).await?;
        attach(conn, &agent).await
    }

    /// Opens the desktop of `host:port` with a one-time key; see [`term_proto_ssh::keylogin`].
    pub async fn open_with_key(&self, host: &str, port: u16, login: &KeyLogin<'_>) -> Result<Stream, KeyLoginError> {
        term_session::log::line("remote", format!("starting {host}:{port} with a one-time key"));
        let conn = self.ssh.connect_with_key(host, port, login).await?;
        Ok(attach(conn, &Agent::Exec(DEFAULT_AGENT.to_owned())).await?)
    }
}

const DEFAULT_AGENT: &str = "term-cli agent";

/// Reaches the agent over an authenticated connection.
async fn attach(conn: Connection, agent: &Agent) -> Result<Stream, OpenError> {
    let bytes = match agent {
        Agent::Exec(cmd) => boxed(conn.exec(cmd).await),
        Agent::Port(p) => boxed(conn.tcp("127.0.0.1", *p).await),
    };
    match bytes {
        Ok((read, write)) => {
            term_session::log::line("remote", "agent stream ready, waiting for its first bytes");
            Ok(Stream {
            output: read,
            control: Arc::new(Link { write: Mutex::new(write), conn }),
            })
        }
        Err(e) => {
            term_session::log::line("remote", format!("agent stream failed: {e}"));
            conn.close().await;
            Err(e)
        }
    }
}

type Output = Box<dyn tokio::io::AsyncRead + Send + Unpin>;
type Input = Box<dyn AsyncWrite + Send + Unpin>;

fn boxed<S>(s: Result<S, OpenError>) -> Result<(Output, Input), OpenError>
where
    S: tokio::io::AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (r, w): (_, WriteHalf<S>) = split(s?);
    Ok((Box::new(r), Box::new(w)))
}

impl Opener for Remote {
    fn open<'a>(&'a self, c: &'a Conn, cr: &'a Creds, _: Size) -> BoxFuture<'a, Result<Stream, OpenError>> {
        Box::pin(self.start(c, cr))
    }
}

struct Link {
    write: Mutex<Input>,
    conn: Connection,
}

impl Control for Link {
    fn write<'a>(&'a self, data: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let mut w = self.write.lock().await;
            w.write_all(data).await?;
            w.flush().await
        })
    }

    /// The remote screen is not sized by the viewer.
    fn resize(&self, _: Size) -> BoxFuture<'_, io::Result<()>> {
        Box::pin(async { Ok(()) })
    }

    fn close(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            // Fails only when the connection is already gone, which is the goal anyway.
            let _ = self.write.lock().await.shutdown().await;
            self.conn.close().await;
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn conn(options: serde_json::Value) -> Conn {
        serde_json::from_value(json!({"protocol": "sumunjang", "host": "h", "options": options})).unwrap()
    }

    #[test]
    fn the_agent_is_started_over_ssh_unless_a_port_is_given() {
        assert_eq!(agent_of(&conn(json!({}))).unwrap(), Agent::Exec("term-cli agent".into()));
        assert_eq!(
            agent_of(&conn(json!({"agentCommand": " C:/k/term-cli.exe agent "}))).unwrap(),
            Agent::Exec("C:/k/term-cli.exe agent".into())
        );
        assert_eq!(agent_of(&conn(json!({"agentPort": 7001}))).unwrap(), Agent::Port(7001));
        assert!(agent_of(&conn(json!({"agentPort": 70000}))).is_err());
    }
}
