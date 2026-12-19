//! One connection: who it is, and what each of its channels became.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use russh::server::{Auth, ChannelOpenHandle, Msg, Session};
use russh::{Channel, ChannelId, MethodKind, MethodSet};
use tokio::sync::watch;

use crate::auth::{Account, Authenticator, Lockout, TRIES_PER_CONNECTION};
use crate::pty::Size;
use crate::sftp::Sftp;
use crate::{Programs, exec, forward, owner, pty};

/// What every connection shares.
pub struct Shared {
    pub owner: Account,
    pub auth: Arc<dyn Authenticator>,
    pub lockout: Mutex<Lockout>,
    pub agent_port: u16,
    pub agent_pipe: Option<String>,
    pub programs: Programs,
    pub home: PathBuf,
}

/// Where a connection's login stands; anything but `LoggedIn` ends with the connection dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Login {
    Pending,
    LoggedIn,
    Refused,
}

/// A session channel that has not started a program yet.
struct Idle {
    channel: Channel<Msg>,
    pty: Option<Size>,
}

pub struct Client {
    shared: Arc<Shared>,
    peer: SocketAddr,
    failures: u32,
    login: watch::Sender<Login>,
    idle: HashMap<ChannelId, Idle>,
}

/// Tells the client why a program could not start as the owner, and closes the channel.
async fn no_owner(channel: Channel<Msg>, peer: SocketAddr, what: &str, e: std::io::Error) {
    note!("term-cli sshd: cannot start {what} for {peer} as the owner: {e}");
    let (_, write) = channel.split();
    exec::failed(&write, &format!("cannot start {what}"), e).await;
}

pub fn password_only() -> MethodSet {
    MethodSet::from(&[MethodKind::Password][..])
}

fn reject(methods: MethodSet) -> Auth {
    Auth::Reject {
        proceed_with_methods: Some(methods),
        partial_success: false,
    }
}

impl Client {
    pub fn new(shared: Arc<Shared>, peer: SocketAddr, login: watch::Sender<Login>) -> Client {
        Client {
            shared,
            peer,
            failures: 0,
            login,
            idle: HashMap::new(),
        }
    }

    async fn verify(&self, user: &str, password: &str) -> bool {
        if password.is_empty() || !self.shared.owner.is_named_by(user) {
            return false;
        }
        let (shared, password) = (self.shared.clone(), password.to_owned());
        tokio::task::spawn_blocking(move || shared.auth.verify(&shared.owner, &password))
            .await
            .unwrap_or(false)
    }

    /// With programs refused a program request is refused and logged; it never runs under another identity.
    fn refuses_programs(&self, id: ChannelId, what: &str, session: &mut Session) -> Result<bool, russh::Error> {
        if self.shared.programs != Programs::Refused {
            return Ok(false);
        }
        note!("term-cli sshd: refused {what} from {}: this server only carries the desktop", self.peer);
        session.channel_failure(id)?;
        Ok(true)
    }

    /// Hands the channel to whatever runs in it; a request on a channel that already started is refused.
    fn start(
        &mut self,
        id: ChannelId,
        session: &mut Session,
    ) -> Result<Option<Idle>, russh::Error> {
        let idle = self.idle.remove(&id);
        match idle {
            Some(_) => session.channel_success(id)?,
            None => session.channel_failure(id)?,
        }
        Ok(idle)
    }
}

impl russh::server::Handler for Client {
    type Error = russh::Error;

    async fn auth_none(&mut self, _: &str) -> Result<Auth, Self::Error> {
        Ok(reject(password_only()))
    }

    async fn auth_publickey_offered(
        &mut self,
        _: &str,
        _: russh::server::PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(reject(password_only()))
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _: &str,
        _: &str,
        _: Option<russh::server::Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        Ok(reject(password_only()))
    }

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if self.failures >= TRIES_PER_CONNECTION {
            return Err(russh::Error::Disconnect);
        }
        let ip = self.peer.ip();
        let blocked = self
            .shared
            .lockout
            .lock()
            .unwrap()
            .is_blocked(ip, Instant::now());
        if !blocked && self.verify(user, password).await {
            note!("term-cli sshd: {user:?} logged in from {}", self.peer);
            self.login.send_replace(Login::LoggedIn);
            return Ok(Auth::Accept);
        }
        self.failures += 1;
        let now_blocked = self.shared.lockout.lock().unwrap().fail(ip, Instant::now());
        let note = if now_blocked { "; address blocked" } else { "" };
        note!(
            "term-cli sshd: failed login as {user:?} from {}{note}",
            self.peer
        );
        if self.failures >= TRIES_PER_CONNECTION || now_blocked {
            // No methods left tells the client to stop, and the connection drops right after.
            self.login.send_replace(Login::Refused);
            return Ok(reject(MethodSet::empty()));
        }
        Ok(reject(password_only()))
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        self.idle.insert(channel.id(), Idle { channel, pty: None });
        reply.accept().await;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host: &str,
        port: u32,
        _: &str,
        _: u32,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        let agent_port = self.shared.agent_port;
        if !forward::allowed(host, port, agent_port) {
            note!(
                "term-cli sshd: refused a tunnel to {host}:{port} from {}",
                self.peer
            );
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        tokio::spawn(forward::relay(channel, reply, agent_port, self.shared.agent_pipe.clone()));
        Ok(())
    }

    async fn channel_close(&mut self, id: ChannelId, _: &mut Session) -> Result<(), Self::Error> {
        self.idle.remove(&id);
        Ok(())
    }

    async fn pty_request(
        &mut self,
        id: ChannelId,
        _: &str,
        cols: u32,
        rows: u32,
        _: u32,
        _: u32,
        _: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        match self.idle.get_mut(&id) {
            Some(idle) => {
                idle.pty = Some(Size::new(cols, rows));
                session.channel_success(id)?;
            }
            None => session.channel_failure(id)?,
        }
        Ok(())
    }

    async fn shell_request(
        &mut self,
        id: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.refuses_programs(id, "a shell", session)? {
            return Ok(());
        }
        if let Some(Idle { channel, pty }) = self.start(id, session)? {
            let size = pty.unwrap_or(Size::DEFAULT);
            let (shared, peer) = (self.shared.clone(), self.peer);
            tokio::spawn(async move {
                match &shared.programs {
                    Programs::OwnerSession { .. } => match owner::find(&shared.owner) {
                        Ok(user) => {
                            let home = user.home().to_owned();
                            pty::shell(channel, size, &home, Some(user)).await
                        }
                        Err(e) => no_owner(channel, peer, "a shell", e).await,
                    },
                    _ => pty::shell(channel, size, &shared.home, None).await,
                }
            });
        }
        Ok(())
    }

    async fn exec_request(
        &mut self,
        id: ChannelId,
        command: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let wanted = String::from_utf8_lossy(command).into_owned();
        if self.shared.programs != Programs::Own {
            if let (Some(pipe), true) = (self.shared.agent_pipe.clone(), crate::service::is_agent_command(&wanted)) {
                if let Some(Idle { channel, .. }) = self.start(id, session)? {
                    tokio::spawn(async move { forward::attach(channel, &pipe).await });
                }
                return Ok(());
            }
        }
        if self.refuses_programs(id, "a command", session)? {
            return Ok(());
        }
        if let Some(Idle { channel, .. }) = self.start(id, session)? {
            let (shared, peer) = (self.shared.clone(), self.peer);
            tokio::spawn(async move {
                match &shared.programs {
                    Programs::OwnerSession { .. } => match owner::find(&shared.owner) {
                        Ok(user) => owner::exec(channel, wanted, user).await,
                        Err(e) => no_owner(channel, peer, "a command", e).await,
                    },
                    _ => exec::exec(channel, wanted, &shared.home).await,
                }
            });
        }
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name != "sftp" {
            session.channel_failure(id)?;
            return Ok(());
        }
        if self.refuses_programs(id, "sftp", session)? {
            return Ok(());
        }
        if let Some(Idle { channel, .. }) = self.start(id, session)? {
            match &self.shared.programs {
                Programs::OwnerSession { helper } => {
                    let (shared, peer, helper) = (self.shared.clone(), self.peer, helper.clone());
                    tokio::spawn(async move {
                        match owner::find(&shared.owner) {
                            Ok(user) => owner::sftp(channel, &helper, user).await,
                            Err(e) => no_owner(channel, peer, "sftp", e).await,
                        }
                    });
                }
                _ => {
                    let home = self.shared.home.to_string_lossy().into_owned();
                    russh_sftp::server::run(channel.into_stream(), Sftp::new(home)).await;
                }
            }
        }
        Ok(())
    }

    async fn env_request(
        &mut self,
        id: ChannelId,
        _: &str,
        _: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_failure(id)?;
        Ok(())
    }

    async fn x11_request(
        &mut self,
        id: ChannelId,
        _: bool,
        _: &str,
        _: &str,
        _: u32,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_failure(id)?;
        Ok(())
    }
}
