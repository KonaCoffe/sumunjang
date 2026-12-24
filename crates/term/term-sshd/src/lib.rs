//! A small SSH server, so another Sumunjang Term or any ssh client can reach this PC without Windows' OpenSSH Server.
//!
//! Only the account that runs it may log in, with its Windows password. It offers shells under ConPTY, `exec`,
//! `sftp`, and tunnels to the screen-sharing agent on this machine's loopback, and nothing else.

/// Writes a diagnostic to stderr and to the shared connection log.
macro_rules! note {
    ($($arg:tt)*) => {{
        let message = format!($($arg)*);
        eprintln!("{message}");
        term_session::log::line("sshd", message.trim_start_matches("term-cli sshd: "));
    }};
}

mod auth;
mod exec;
mod forward;
pub mod service;
mod hostkey;
pub mod keylogin;
mod owner;
mod pty;
mod server;
mod sftp;
#[cfg(windows)]
mod win;

use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use russh::keys::HashAlg;

use tokio::net::TcpListener;

pub use auth::{Account, Authenticator, FixedPassword};
pub use sftp::serve_stdio as serve_sftp_stdio;
pub use hostkey::{import as import_host_key, public as public_host_key};
#[cfg(windows)]
pub use win::Logon;

pub struct Config {
    pub port: u16,
    /// The only port a tunnel may reach, on 127.0.0.1.
    pub agent_port: u16,
    pub host_key_path: PathBuf,
    /// Accepted instead of the Windows password when set.
    pub password: Option<String>,
    /// Reach the agent through this named pipe instead of the loopback port; the tunnel is still requested at
    /// `127.0.0.1:agent_port`, so viewers do not change. Windows only.
    pub agent_pipe: Option<String>,
    /// Whose identity shells, `exec` and sftp run under.
    pub programs: Programs,
    /// Decides on logins with a one-time key, which open the desktop only. None refuses every key.
    pub keys: Option<Arc<dyn keylogin::KeyGate>>,
}

/// Whose identity shells, `exec` and sftp run under. Running them as SYSTEM is never acceptable, so the SYSTEM
/// service borrows the owner's own logon from their Windows session instead.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Programs {
    /// As the account that runs this server.
    Own,
    /// As the owner, with the token of the Windows session they are logged in to (the server runs as SYSTEM).
    /// `helper` is this program: run as `helper sftp-server`, it serves sftp over its stdin and stdout.
    OwnerSession { helper: PathBuf },
    /// Refused: only the desktop tunnel is served.
    Refused,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("cannot listen on port {port}: {source}")]
    Bind { port: u16, source: io::Error },
    #[error("host key {}: {source}", path.display())]
    HostKey { path: PathBuf, source: io::Error },
    #[error("cannot tell which account runs this server: {0}")]
    Account(io::Error),
    #[error("{0}")]
    Password(String),
    #[error("the ssh server runs only on Windows")]
    Unsupported,
}

/// Listens on every interface at `config.port` until the process is killed.
pub async fn run(config: Config) -> Result<Infallible, Error> {
    #[cfg(windows)]
    {
        let owner = win::current_account().map_err(Error::Account)?;
        let listener = TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, config.port))
            .await
            .map_err(|source| Error::Bind {
                port: config.port,
                source,
            })?;
        let auth: Arc<dyn Authenticator> = match config.password.clone() {
            Some(password) => Arc::new(FixedPassword::new(password).map_err(Error::Password)?),
            None => Arc::new(win::Logon),
        };
        serve(listener, &config, owner, auth).await
    }
    #[cfg(not(windows))]
    {
        let _ = config;
        Err(Error::Unsupported)
    }
}

/// Serves connections on `listener` as `owner`, checking passwords with `auth`. `config.port` is not used.
pub async fn serve(
    listener: TcpListener,
    config: &Config,
    owner: Account,
    auth: Arc<dyn Authenticator>,
) -> Result<Infallible, Error> {
    let key = hostkey::load_or_create(&config.host_key_path).map_err(|source| Error::HostKey {
        path: config.host_key_path.clone(),
        source,
    })?;
    let at = listener
        .local_addr()
        .map_or_else(|_| "?".to_owned(), |a| a.to_string());
    note!(
        "term-cli sshd: listening on {at} for {}\\{}, host key {}",
        owner.domain,
        owner.name,
        key.public_key().fingerprint(HashAlg::Sha256)
    );
    let ssh = Arc::new(russh::server::Config {
        methods: server::methods(config.keys.is_some()),
        auth_rejection_time: Duration::from_secs(1),
        auth_rejection_time_initial: Some(Duration::ZERO),
        // Counts publickey offers too; the password limit per connection is ours and lower.
        max_auth_attempts: 20,
        keys: vec![key],
        // An idle shell is normal; keep-alives find the peers that are really gone.
        inactivity_timeout: None,
        keepalive_interval: Some(Duration::from_secs(30)),
        keepalive_max: 3,
        nodelay: true,
        ..Default::default()
    });
    let shared = Arc::new(server::Shared {
        owner,
        auth,
        lockout: Mutex::new(auth::Lockout::default()),
        agent_port: config.agent_port,
        agent_pipe: config.agent_pipe.clone(),
        programs: config.programs.clone(),
        keys: config.keys.clone(),
        home: std::env::home_dir().unwrap_or_else(|| PathBuf::from(".")),
    });
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                note!("term-cli sshd: accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        if shared
            .lockout
            .lock()
            .unwrap()
            .is_blocked(peer.ip(), Instant::now())
        {
            note!("term-cli sshd: dropped a connection from {peer}: too many failed logins from this address");
            continue;
        }
        note!("term-cli sshd: connection from {peer}");
        let _ = stream.set_nodelay(true);
        tokio::spawn(connection(ssh.clone(), stream, peer, shared.clone()));
    }
}

/// Time to log in before the connection is dropped, as OpenSSH's `LoginGraceTime`.
const LOGIN_GRACE: Duration = Duration::from_secs(60);

/// How often a key login's permission is looked at again, and how long the gate may stay silent before the session
/// ends. The silence covers an update restarting the agent.
const ALIVE_EVERY: Duration = Duration::from_secs(5);
const SILENCE_LIMIT: Duration = Duration::from_secs(60);

/// Returns once `device` may no longer stay.
async fn until_revoked(gate: &dyn keylogin::KeyGate, peer: SocketAddr, device: &keylogin::Device) {
    let mut heard = tokio::time::Instant::now();
    loop {
        let answer = tokio::time::timeout(ALIVE_EVERY, gate.alive(peer.ip().to_canonical(), &device.id)).await;
        match answer.unwrap_or(keylogin::Alive::Unknown) {
            keylogin::Alive::Yes => heard = tokio::time::Instant::now(),
            keylogin::Alive::No => return,
            keylogin::Alive::Unknown if heard.elapsed() >= SILENCE_LIMIT => return,
            keylogin::Alive::Unknown => {}
        }
        tokio::time::sleep(ALIVE_EVERY).await;
    }
}

async fn connection(
    ssh: Arc<russh::server::Config>,
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    shared: Arc<server::Shared>,
) {
    let (login, mut settled) = tokio::sync::watch::channel(server::Login::Pending);
    // Key logins are allowed by the address they arrived at, so an unknown one must not pass for any.
    let local = match stream.local_addr() {
        Ok(a) => a,
        Err(e) => return note!("term-cli sshd: {peer}: no local address: {e}"),
    };
    let gate = shared.keys.clone();
    let handler = server::Client::new(shared, peer, local, login);
    let mut session = match russh::server::run_stream(ssh, stream, handler).await {
        Ok(s) => s,
        Err(e) => return report(peer, Err(e)),
    };
    let handle = session.handle();
    let refused = async {
        let outcome = tokio::time::timeout(
            LOGIN_GRACE,
            settled.wait_for(|l| *l != server::Login::Pending),
        )
        .await
        .map(|r| r.map(|l| l.clone()));
        match (outcome, gate) {
            (Ok(Ok(server::Login::LoggedIn)), _) => std::future::pending().await,
            (Ok(Ok(server::Login::Desktop(device))), Some(gate)) => {
                until_revoked(gate.as_ref(), peer, &device).await;
                note!("term-cli sshd: ended the session of {:?} at {peer}: it is no longer allowed", device.name);
                "no longer allowed"
            }
            _ => "login refused",
        }
    };
    let ended = tokio::select! {
        ended = &mut session => ended,
        why = refused => {
            let _ = handle
                .disconnect(russh::Disconnect::ByApplication, why.into(), String::new())
                .await;
            session.await
        }
    };
    report(peer, ended);
}

fn report(peer: SocketAddr, ended: Result<(), russh::Error>) {
    match ended {
        Ok(()) | Err(russh::Error::Disconnect) => {}
        Err(russh::Error::IO(e))
            if matches!(
                e.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::ConnectionReset
            ) => {}
        Err(e) => note!("term-cli sshd: {peer}: {e}"),
    }
}
