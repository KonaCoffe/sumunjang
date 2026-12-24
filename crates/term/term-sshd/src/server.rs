//! One connection: who it is, and what each of its channels became.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use russh::server::{Auth, ChannelOpenHandle, Msg, Session};
use russh::keys::{Algorithm, PublicKey};
use russh::{Channel, ChannelId, MethodKind, MethodSet};
use tokio::sync::watch;

use crate::auth::{Account, Authenticator, Lockout, TRIES_PER_CONNECTION};
use crate::keylogin::{Device, KEY_USER, KeyGate, KeyLogin, Verdict};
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
    pub keys: Option<Arc<dyn KeyGate>>,
}

/// Where a connection's login stands; anything but `LoggedIn` ends with the connection dropped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Login {
    Pending,
    LoggedIn,
    /// Logged in with a one-time key: the desktop only, for as long as the gate says the device may stay.
    Desktop(Device),
    Refused,
}

/// How long the gate may take to answer; it asks a server on the network.
const GATE_TIMEOUT: Duration = Duration::from_secs(8);

/// How far a key login of this connection got.
enum KeyStage {
    Untried,
    /// The key was used and gave nothing, or its login is over.
    Spent,
    NeedsPassword { device: Device, ticket: String },
}

/// A session channel that has not started a program yet.
struct Idle {
    channel: Channel<Msg>,
    pty: Option<Size>,
}

pub struct Client {
    shared: Arc<Shared>,
    peer: SocketAddr,
    /// The address of this machine the client reached.
    local: SocketAddr,
    failures: u32,
    login: watch::Sender<Login>,
    idle: HashMap<ChannelId, Idle>,
    key: KeyStage,
    /// Set by a key login: programs are refused whatever the server's setting is.
    desktop_only: bool,
}

/// Tells the client why a program could not start as the owner, and closes the channel.
async fn no_owner(channel: Channel<Msg>, peer: SocketAddr, what: &str, e: std::io::Error) {
    note!("term-cli sshd: cannot start {what} for {peer} as the owner: {e}");
    let (_, write) = channel.split();
    exec::failed(&write, &format!("cannot start {what}"), e).await;
}

/// What a client is told it may try first.
pub fn methods(keys: bool) -> MethodSet {
    if keys {
        MethodSet::from(&[MethodKind::PublicKey, MethodKind::Password][..])
    } else {
        password_only()
    }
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
    pub fn new(shared: Arc<Shared>, peer: SocketAddr, local: SocketAddr, login: watch::Sender<Login>) -> Client {
        Client {
            shared,
            peer,
            local,
            failures: 0,
            login,
            idle: HashMap::new(),
            key: KeyStage::Untried,
            desktop_only: false,
        }
    }

    fn programs(&self) -> &Programs {
        if self.desktop_only { &Programs::Refused } else { &self.shared.programs }
    }

    fn blocked(&self) -> bool {
        self.shared.lockout.lock().unwrap().is_blocked(self.peer.ip(), Instant::now())
    }

    /// Counts a failed login and says what the client may still try.
    fn failed(&mut self, what: &str) -> Auth {
        self.failures += 1;
        let now_blocked = self.shared.lockout.lock().unwrap().fail(self.peer.ip(), Instant::now());
        let note = if now_blocked { "; address blocked" } else { "" };
        note!("term-cli sshd: failed login {what} from {}{note}", self.peer);
        if self.failures >= TRIES_PER_CONNECTION || now_blocked {
            // No methods left tells the client to stop, and the connection drops right after.
            self.login.send_replace(Login::Refused);
            return reject(MethodSet::empty());
        }
        reject(password_only())
    }

    /// The gate, when a key login may still be tried on this connection.
    fn gate(&self, user: &str, algorithm: &Algorithm) -> Option<Arc<dyn KeyGate>> {
        let open = user == KEY_USER && *algorithm == Algorithm::Ed25519 && matches!(self.key, KeyStage::Untried);
        self.shared.keys.clone().filter(|_| open && !self.blocked())
    }

    fn enter_desktop(&mut self, device: Device) -> Auth {
        note!("term-cli sshd: {:?} logged in from {} with a one-time key, desktop only", device.name, self.peer);
        self.key = KeyStage::Spent;
        self.desktop_only = true;
        self.login.send_replace(Login::Desktop(device));
        Auth::Accept
    }

    /// The owner's password for a device the gate has not seen before. It opens the desktop only, as the key does.
    async fn first_visit(&mut self, device: Device, ticket: String, password: &str) -> Auth {
        if self.blocked() || !self.verify_owner(password).await {
            let auth = self.failed("with a one-time key: wrong password");
            self.key = KeyStage::NeedsPassword { device, ticket };
            return auth;
        }
        let Some(gate) = self.shared.keys.clone() else { return self.failed("with a one-time key") };
        match tokio::time::timeout(GATE_TIMEOUT, gate.trust(&ticket)).await {
            Ok(true) => self.enter_desktop(device),
            _ => self.failed("with a one-time key: the device could not be remembered"),
        }
    }

    async fn verify(&self, user: &str, password: &str) -> bool {
        self.shared.owner.is_named_by(user) && self.verify_owner(password).await
    }

    async fn verify_owner(&self, password: &str) -> bool {
        if password.is_empty() {
            return false;
        }
        let (shared, password) = (self.shared.clone(), password.to_owned());
        tokio::task::spawn_blocking(move || shared.auth.verify(&shared.owner, &password))
            .await
            .unwrap_or(false)
    }

    /// With programs refused a program request is refused and logged; it never runs under another identity.
    fn refuses_programs(&self, id: ChannelId, what: &str, session: &mut Session) -> Result<bool, russh::Error> {
        if *self.programs() != Programs::Refused {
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
        user: &str,
        offer: russh::server::PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        // Nothing is proven yet, so the gate is not asked: that would use up the permission.
        Ok(match self.gate(user, offer.algorithm) {
            Some(_) => Auth::Accept,
            None => reject(password_only()),
        })
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let Some(gate) = self.gate(user, key.algorithm) else { return Ok(reject(password_only())) };
        self.key = KeyStage::Spent;
        let Ok(public_key) = PublicKey::new(key.public_key.key_data().clone(), "").to_openssh() else {
            return Ok(self.failed("with a one-time key"));
        };
        let login = KeyLogin {
            public_key: public_key.trim().to_owned(),
            from: self.peer.ip().to_canonical(),
            to: self.local.ip().to_canonical(),
        };
        Ok(match tokio::time::timeout(GATE_TIMEOUT, gate.check(login)).await {
            Ok(Verdict::Allowed { device }) => self.enter_desktop(device),
            Ok(Verdict::NeedsPassword { device, ticket }) => {
                note!("term-cli sshd: {:?} at {} is new here and needs the password once", device.name, self.peer);
                self.key = KeyStage::NeedsPassword { device, ticket };
                Auth::Reject { proceed_with_methods: Some(password_only()), partial_success: true }
            }
            Ok(Verdict::Refused) | Err(_) => self.failed("with a one-time key"),
        })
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
        if user == KEY_USER
            && matches!(self.key, KeyStage::NeedsPassword { .. })
            && let KeyStage::NeedsPassword { device, ticket } = std::mem::replace(&mut self.key, KeyStage::Spent)
        {
            return Ok(self.first_visit(device, ticket, password).await);
        }
        if !self.blocked() && self.verify(user, password).await {
            note!("term-cli sshd: {user:?} logged in from {}", self.peer);
            self.login.send_replace(Login::LoggedIn);
            return Ok(Auth::Accept);
        }
        Ok(self.failed(&format!("as {user:?}")))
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
        if *self.programs() != Programs::Own {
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
