//! Interactive shells over SSH on russh.

mod agent;
mod forward;
pub mod keylogin;
pub mod known_hosts;
pub mod options;

use std::borrow::Cow;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use futures_util::stream;
use term_model::Conn;
use term_session::{BoxFuture, Control, Creds, OpenError, Opener, Size, Stream};
use russh::client::{self, ChannelOpenHandle, Handle, Msg, Session};
use russh::keys::{PrivateKey, PublicKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate, load_secret_key};
use russh::{
    Channel, ChannelMsg, ChannelOpenFailure, ChannelReadHalf, ChannelWriteHalf, Disconnect,
    Preferred, Pty, compression,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio_util::io::StreamReader;

use crate::forward::{RemoteTarget, Tasks};
use crate::known_hosts::HostKeyCheck;
use crate::options::{Endpoint, Options, ShellOptions};

pub use known_hosts::KnownHosts;

/// zlib@openssh.com first: OpenSSH 10 offers no RFC `zlib`, so offering only that fails to negotiate.
const COMPRESSED: &[compression::Name] = &[
    compression::ZLIB_LEGACY,
    compression::ZLIB,
    compression::NONE,
];
const UNCOMPRESSED: &[compression::Name] = &[compression::NONE];

/// The ssh [`Opener`]. One per process, so all connections share one known_hosts lock; clones
/// share it too.
#[derive(Clone)]
pub struct Ssh {
    known_hosts: Arc<KnownHosts>,
}

/// An authenticated connection that other protocols ride on, such as sftp.
pub struct Connection {
    handle: Arc<Handle<Client>>,
    /// Carries `handle`'s traffic when a jump host is set, so it must outlive it.
    jump: Option<Handle<Client>>,
}

impl Connection {
    /// Starts a subsystem such as `sftp` on a new channel and returns its byte stream.
    pub async fn subsystem(
        &self,
        name: &str,
    ) -> Result<impl AsyncRead + AsyncWrite + Unpin + Send + 'static, OpenError> {
        let ch = self
            .handle
            .channel_open_session()
            .await
            .map_err(OpenError::failed)?;
        ch.request_subsystem(true, name)
            .await
            .map_err(OpenError::failed)?;
        Ok(ch.into_stream())
    }

    /// Runs `command` on a new channel and returns its stdin and stdout as one byte stream.
    pub async fn exec(
        &self,
        command: &str,
    ) -> Result<impl AsyncRead + AsyncWrite + Unpin + Send + 'static, OpenError> {
        let mut ch = self
            .handle
            .channel_open_session()
            .await
            .map_err(OpenError::failed)?;
        ch.exec(true, command).await.map_err(OpenError::failed)?;
        let early = await_reply(&mut ch, "command").await?;
        Ok(Prefixed::new(early, ch.into_stream()))
    }

    /// Opens a TCP connection to `host:port` from the server, as `ssh -L` does for each client.
    pub async fn tcp(
        &self,
        host: &str,
        port: u16,
    ) -> Result<impl AsyncRead + AsyncWrite + Unpin + Send + 'static, OpenError> {
        term_session::log::line("ssh", format!("opening a tunnel to {host}:{port}"));
        let ch = self
            .handle
            .channel_open_direct_tcpip(host, u32::from(port), "127.0.0.1", 0)
            .await
            .map_err(|e| {
                term_session::log::line("ssh", format!("tunnel to {host}:{port} refused: {e}"));
                OpenError::Failed(format!("cannot reach {host}:{port} from the server: {e}"))
            })?;
        term_session::log::line("ssh", format!("tunnel to {host}:{port} open"));
        Ok(ch.into_stream())
    }

    pub async fn close(&self) {
        // Fails only when the connection is already gone, which is the goal anyway.
        let _ = self
            .handle
            .disconnect(Disconnect::ByApplication, "", "")
            .await;
        if let Some(j) = &self.jump {
            let _ = j.disconnect(Disconnect::ByApplication, "", "").await;
        }
    }
}

/// What only a shell asks of the target's handler.
#[derive(Default)]
struct ShellHooks {
    agent: Option<String>,
    remote: Vec<RemoteTarget>,
}

impl Ssh {
    pub fn new(known_hosts: impl Into<PathBuf>) -> Ssh {
        Ssh {
            known_hosts: Arc::new(KnownHosts::new(known_hosts)),
        }
    }

    /// Connects and authenticates exactly as a shell does (credentials, host key check, jump host,
    /// keep-alive, compression, connect timeout), for protocols that run on an ssh connection.
    pub async fn connect(&self, c: &Conn, cr: &Creds) -> Result<Connection, OpenError> {
        self.dial(c, cr, &Options::of(c)?, ShellHooks::default())
            .await
    }

    fn handler(&self, host: &str, port: u16, opts: &Options, hooks: ShellHooks) -> Client {
        Client {
            known_hosts: self.known_hosts.clone(),
            host: host.to_owned(),
            port,
            policy: opts.host_key_check,
            pinned: None,
            agent: hooks.agent,
            remote: hooks.remote,
        }
    }

    fn config(&self, host: &str, port: u16, opts: &Options) -> Result<client::Config, OpenError> {
        let recorded = match opts.host_key_check {
            HostKeyCheck::Off => Vec::new(),
            _ => self
                .known_hosts
                .recorded(host, port)
                .map_err(OpenError::failed)?,
        };
        Ok(client::Config {
            preferred: Preferred {
                key: Cow::Owned(known_hosts::preferred_order(
                    &recorded,
                    &Preferred::default().key,
                )),
                compression: Cow::Borrowed(if opts.compression {
                    COMPRESSED
                } else {
                    UNCOMPRESSED
                }),
                ..Default::default()
            },
            keepalive_interval: opts.keep_alive,
            // Keystrokes are tiny packets. With Nagle's algorithm on, each waits for the ACK of the one before it,
            // and a server that delays its ACKs makes typing lag by a fraction of a second.
            nodelay: true,
            ..Default::default()
        })
    }

    /// Connects and authenticates, through the jump host if one is set, within the connect timeout.
    async fn dial(
        &self,
        c: &Conn,
        cr: &Creds,
        opts: &Options,
        hooks: ShellHooks,
    ) -> Result<Connection, OpenError> {
        let key = match c.key_file.as_str() {
            "" => None,
            path => Some(load_key(path, &cr.passphrase)?),
        };
        if key.is_none() && cr.password.is_empty() {
            return Err(OpenError::failed(
                "no credentials: need a password or a key file",
            ));
        }
        let port = u16::try_from(c.effective_port())
            .map_err(|_| OpenError::Failed(format!("port {} out of range", c.effective_port())))?;
        let jump = opts.jump.clone().map(|j| Endpoint {
            user: Some(j.user.unwrap_or_else(|| c.user.clone())),
            ..j
        });
        let config = Arc::new(self.config(&c.host, port, opts)?);
        let handler = self.handler(&c.host, port, opts, hooks);
        term_session::log::line(
            "ssh",
            format!(
                "connecting to {}@{}:{port} compression={} timeout={}s jump={}",
                c.user,
                c.host,
                opts.compression,
                opts.connect_timeout.as_secs(),
                jump.is_some()
            ),
        );
        let dial = async {
            let Some(j) = &jump else {
                let mut h = client::connect(config, (c.host.as_str(), port), handler)
                    .await
                    .map_err(OpenError::failed)?;
                term_session::log::line("ssh", "transport up, host key accepted");
                authenticate(&mut h, &c.user, key, &cr.password).await?;
                term_session::log::line("ssh", "authenticated");
                return Ok(Connection {
                    handle: Arc::new(h),
                    jump: None,
                });
            };
            let named = |e: OpenError| OpenError::Failed(format!("jump host {j}: {e}"));
            let jconfig = Arc::new(self.config(&j.host, j.port, opts).map_err(named)?);
            let jhandler = self.handler(&j.host, j.port, opts, ShellHooks::default());
            let mut jh = client::connect(jconfig, (j.host.as_str(), j.port), jhandler)
                .await
                .map_err(|e| named(OpenError::failed(e)))?;
            let user = j.user.as_deref().unwrap_or_default();
            authenticate(&mut jh, user, key.clone(), &cr.password)
                .await
                .map_err(named)?;
            let ch = jh
                .channel_open_direct_tcpip(c.host.as_str(), u32::from(port), "127.0.0.1", 0)
                .await
                .map_err(|e| {
                    OpenError::Failed(format!(
                        "jump host {j}: cannot reach {}:{port}: {e}",
                        c.host
                    ))
                })?;
            let mut h = client::connect_stream(config, ch.into_stream(), handler)
                .await
                .map_err(OpenError::failed)?;
            authenticate(&mut h, &c.user, key, &cr.password).await?;
            Ok(Connection {
                handle: Arc::new(h),
                jump: Some(jh),
            })
        };
        let result = tokio::time::timeout(opts.connect_timeout, dial)
            .await
            .unwrap_or_else(|_| {
                let via = jump
                    .as_ref()
                    .map(|j| format!(" via jump host {j}"))
                    .unwrap_or_default();
                Err(OpenError::Failed(format!(
                    "connect to {}:{port}{via}: timed out after {}s",
                    c.host,
                    opts.connect_timeout.as_secs()
                )))
            });
        if let Err(e) = &result {
            term_session::log::line("ssh", format!("connect failed: {e}"));
        }
        result
    }

    async fn shell(&self, c: &Conn, cr: &Creds, size: Size) -> Result<Stream, OpenError> {
        let opts = Options::of(c)?;
        let sh = ShellOptions::of(c)?;
        let agent = match sh.agent_forwarding {
            true => Some(agent::locate().await.map_err(OpenError::Failed)?),
            false => None,
        };
        let bound = forward::bind(&sh.forwards).await?;
        let hooks = ShellHooks {
            agent,
            remote: forward::remote_targets(&sh.forwards),
        };
        let conn = self.dial(c, cr, &opts, hooks).await?;
        let tasks = forward::serve(conn.handle.clone(), bound);
        match start_shell(&conn, &sh, size).await {
            Ok((early, read, write)) => Ok(Stream {
                output: Box::new(io::Cursor::new(early).chain(output(read))),
                control: Arc::new(Shell { write, conn, tasks }),
            }),
            Err(e) => {
                tasks.abort();
                conn.close().await;
                Err(e)
            }
        }
    }
}

/// Remote forwards, then the PTY, agent forwarding, the shell and the startup command, in the
/// order OpenSSH sends them.
async fn start_shell(
    conn: &Connection,
    sh: &ShellOptions,
    size: Size,
) -> Result<(Vec<u8>, ChannelReadHalf, ChannelWriteHalf<Msg>), OpenError> {
    forward::request_remote(&conn.handle, &sh.forwards).await?;
    let mut ch = conn
        .handle
        .channel_open_session()
        .await
        .map_err(OpenError::failed)?;
    ch.request_pty(
        true,
        &sh.term_type,
        size.cols,
        size.rows,
        0,
        0,
        &[(Pty::ECHO, 1)],
    )
    .await
    .map_err(OpenError::failed)?;
    let mut early = await_reply(&mut ch, "pty request").await?;
    if sh.agent_forwarding {
        ch.agent_forward(true).await.map_err(OpenError::failed)?;
        early.extend(await_reply(&mut ch, "agent forwarding request").await?);
    }
    ch.request_shell(true).await.map_err(OpenError::failed)?;
    early.extend(await_reply(&mut ch, "shell request").await?);
    let (read, write) = ch.split();
    if !sh.startup_command.is_empty() {
        write
            .data_bytes(format!("{}\n", sh.startup_command).into_bytes())
            .await
            .map_err(OpenError::failed)?;
    }
    Ok((early, read, write))
}

impl Opener for Ssh {
    fn open<'a>(
        &'a self,
        c: &'a Conn,
        cr: &'a Creds,
        size: Size,
    ) -> BoxFuture<'a, Result<Stream, OpenError>> {
        Box::pin(self.shell(c, cr, size))
    }
}

/// `~/...`(Windows는 `~\\...`도)를 홈 디렉터리로 펼친다. 사용자가 OpenSSH처럼 적은 경로를 그대로 쓰게 한다.
fn expand_home(path: &str) -> std::path::PathBuf {
    let rest = path.strip_prefix("~/").or_else(|| path.strip_prefix("~\\"));
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
    match (rest, home) {
        (Some(rest), Some(home)) => std::path::Path::new(&home).join(rest),
        _ if path == "~" => std::env::var_os("HOME").map(Into::into).unwrap_or_else(|| path.into()),
        _ => path.into(),
    }
}

fn load_key(path: &str, passphrase: &str) -> Result<PrivateKey, OpenError> {
    let failed = |e: russh::keys::Error| OpenError::Failed(format!("key {path}: {e}"));
    let file = expand_home(path);
    let path_buf = file.as_path();
    match load_secret_key(path_buf, None) {
        Err(russh::keys::Error::KeyIsEncrypted) if passphrase.is_empty() => {
            Err(OpenError::NeedsPassphrase {
                path: path.to_owned(),
            })
        }
        Err(russh::keys::Error::KeyIsEncrypted) => {
            load_secret_key(path_buf, Some(passphrase)).map_err(failed)
        }
        other => other.map_err(failed),
    }
}

/// Tries the key, then the password.
async fn authenticate(
    h: &mut Handle<Client>,
    user: &str,
    key: Option<PrivateKey>,
    password: &str,
) -> Result<(), OpenError> {
    let mut tried = Vec::new();
    if let Some(key) = key {
        let hash = h
            .best_supported_rsa_hash()
            .await
            .map_err(OpenError::failed)?
            .flatten();
        let r = h
            .authenticate_publickey(user, PrivateKeyWithHashAlg::new(Arc::new(key), hash))
            .await
            .map_err(OpenError::failed)?;
        if r.success() {
            return Ok(());
        }
        tried.push("publickey");
    }
    if !password.is_empty() {
        let r = h
            .authenticate_password(user, password)
            .await
            .map_err(OpenError::failed)?;
        if r.success() {
            return Ok(());
        }
        tried.push("password");
    }
    Err(OpenError::Failed(format!(
        "unable to authenticate as {user:?}: the server rejected {}",
        tried.join(" and ")
    )))
}

/// Waits for the server's answer to a channel request. Output that arrives first is kept.
async fn await_reply(ch: &mut russh::Channel<Msg>, what: &str) -> Result<Vec<u8>, OpenError> {
    let mut early = Vec::new();
    loop {
        match ch.wait().await {
            Some(ChannelMsg::Success) => return Ok(early),
            Some(ChannelMsg::Failure) => {
                return Err(OpenError::Failed(format!("{what} refused by the server")));
            }
            Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                early.extend_from_slice(&data)
            }
            Some(_) => {}
            None => return Err(OpenError::Failed(format!("channel closed during {what}"))),
        }
    }
}

/// Session output, stdout and stderr together, until the remote side ends the channel.
fn output(read: ChannelReadHalf) -> impl AsyncRead + Send + Unpin {
    let chunks = stream::unfold(read, |mut r| async move {
        loop {
            match r.wait().await? {
                ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => {
                    return Some((Ok::<_, io::Error>(data), r));
                }
                ChannelMsg::Eof | ChannelMsg::Close => return None,
                _ => {}
            }
        }
    });
    StreamReader::new(Box::pin(chunks))
}

/// A stream that yields `head` before whatever `inner` reads. Writes go straight to `inner`.
struct Prefixed<S> {
    head: io::Cursor<Vec<u8>>,
    inner: S,
}

impl<S> Prefixed<S> {
    fn new(head: Vec<u8>, inner: S) -> Prefixed<S> {
        Prefixed { head: io::Cursor::new(head), inner }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let me = &mut *self;
        if (me.head.position() as usize) < me.head.get_ref().len() {
            return std::pin::Pin::new(&mut me.head).poll_read(cx, buf);
        }
        std::pin::Pin::new(&mut me.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct Shell {
    write: ChannelWriteHalf<Msg>,
    conn: Connection,
    tasks: Tasks,
}

fn io_error(e: russh::Error) -> io::Error {
    io::Error::other(e.to_string())
}

impl Control for Shell {
    fn write<'a>(&'a self, data: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move { self.write.data_bytes(data.to_vec()).await.map_err(io_error) })
    }

    fn resize(&self, size: Size) -> BoxFuture<'_, io::Result<()>> {
        let size = size.at_least_one();
        Box::pin(async move {
            self.write
                .window_change(size.cols, size.rows, 0, 0)
                .await
                .map_err(io_error)
        })
    }

    fn close(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            // Fails only when the connection is already gone, which is the goal anyway.
            let _ = self.write.close().await;
            self.tasks.abort();
            self.conn.close().await;
        })
    }
}

struct Client {
    known_hosts: Arc<KnownHosts>,
    host: String,
    port: u16,
    policy: HostKeyCheck,
    /// Only this host key is accepted, and known_hosts is neither read nor written.
    pinned: Option<PublicKey>,
    agent: Option<String>,
    remote: Vec<RemoteTarget>,
}

#[derive(Debug, thiserror::Error)]
enum ClientError {
    #[error(transparent)]
    Ssh(#[from] russh::Error),
    #[error("{0}")]
    HostKey(String),
}

impl client::Handler for Client {
    type Error = ClientError;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, ClientError> {
        let PublicKeyOrCertificate::PublicKey { key, .. } = key else {
            return Err(ClientError::HostKey(
                "the server sent a host certificate; certificates are not supported".into(),
            ));
        };
        if let Some(pinned) = &self.pinned {
            if pinned.key_data() == key.key_data() {
                return Ok(true);
            }
            return Err(ClientError::HostKey(format!("{} is not the PC it should be: its host key differs", self.host)));
        }
        self.known_hosts
            .check(&self.host, self.port, key, self.policy)
            .map_err(ClientError::HostKey)?;
        Ok(true)
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<Msg>,
        _connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), ClientError> {
        match self
            .remote
            .iter()
            .find(|t| u32::from(t.bind) == connected_port)
        {
            Some(t) => {
                reply.accept().await;
                forward::connect_remote(t.clone(), channel);
            }
            None => {
                reply
                    .reject(ChannelOpenFailure::AdministrativelyProhibited)
                    .await
            }
        }
        Ok(())
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), ClientError> {
        let Some(path) = &self.agent else {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        match agent::connect(path).await {
            Ok(a) => {
                reply.accept().await;
                tokio::spawn(forward::pipe(a, channel));
            }
            Err(_) => reply.reject(ChannelOpenFailure::ConnectFailed).await,
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use serde_json::json;

    use super::*;

    fn conn(port: u16, options: serde_json::Value) -> Conn {
        serde_json::from_value(json!({
            "protocol": "ssh", "host": "127.0.0.1", "port": port, "user": "u", "options": options
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn connect_timeout_bounds_a_server_that_never_speaks() {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = silent.local_addr().unwrap().port();
        let _keep = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = silent.accept().await {
                held.push(s);
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let ssh = Ssh::new(dir.path().join("known_hosts"));
        let creds = Creds {
            password: "x".into(),
            passphrase: String::new(),
        };
        let started = Instant::now();
        let err = ssh
            .open(
                &conn(port, json!({"connectTimeout": 1})),
                &creds,
                Size { cols: 80, rows: 24 },
            )
            .await
            .err()
            .unwrap();
        assert_eq!(
            err,
            OpenError::Failed(format!("connect to 127.0.0.1:{port}: timed out after 1s"))
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn no_credentials_and_missing_keys_fail_before_dialing() {
        let ssh = Ssh::new("unused");
        let size = Size { cols: 80, rows: 24 };
        let err = ssh
            .open(&conn(1, json!({})), &Creds::default(), size)
            .await
            .err()
            .unwrap();
        assert_eq!(
            err,
            OpenError::failed("no credentials: need a password or a key file")
        );
        let mut c = conn(1, json!({}));
        c.key_file = "definitely/not/here".into();
        let err = ssh
            .open(&c, &Creds::default(), size)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(err.starts_with("key definitely/not/here: "), "{err}");
    }

    #[test]
    fn tilde_in_key_path_means_home() {
        let home = std::env::var_os("HOME").expect("HOME");
        assert_eq!(expand_home("~/.ssh/id"), std::path::Path::new(&home).join(".ssh/id"));
        assert_eq!(expand_home("/abs/id"), std::path::PathBuf::from("/abs/id"));
        assert_eq!(expand_home("~user/id"), std::path::PathBuf::from("~user/id"), "다른 사용자 홈은 펼치지 않는다");
    }

    #[test]
    fn an_encrypted_key_without_passphrase_is_typed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("id");
        let status = std::process::Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "sesame", "-f"])
            .arg(&path)
            .status()
            .expect("ssh-keygen on PATH");
        assert!(status.success());
        let p = path.to_str().unwrap();
        assert_eq!(
            load_key(p, "").err(),
            Some(OpenError::NeedsPassphrase { path: p.into() })
        );
        assert!(load_key(p, "sesame").is_ok());
        let wrong = load_key(p, "nope").err().unwrap();
        assert!(matches!(wrong, OpenError::Failed(_)), "{wrong:?}");
    }
}
