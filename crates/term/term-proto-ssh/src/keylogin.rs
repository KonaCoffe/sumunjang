//! Connecting with a one-time key to a server whose host key is known beforehand (`docs/remote-sso-login.md`).

use std::sync::Arc;
use std::time::Duration;

use russh::client::{self, AuthResult};
use russh::keys::{Algorithm, HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKey};
use russh::{MethodKind, Preferred};
use term_session::OpenError;

use crate::{Client, Connection, Ssh};

/// The user name every one-time key logs in as.
pub const KEY_USER: &str = "sumunjang-sso";

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// An ed25519 key that exists only in memory and is used for one connection.
pub struct OneTimeKey(Arc<PrivateKey>);

impl OneTimeKey {
    pub fn new() -> Result<OneTimeKey, OpenError> {
        PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).map(|k| OneTimeKey(Arc::new(k))).map_err(OpenError::failed)
    }

    /// `ssh-ed25519 <base64>`.
    pub fn public(&self) -> String {
        let bare = PublicKey::new(self.0.public_key().key_data().clone(), "");
        bare.to_openssh().expect("a generated key encodes").trim().to_owned()
    }
}

pub struct KeyLogin<'a> {
    pub key: &'a OneTimeKey,
    /// The one host key to accept, as `ssh-ed25519 <base64>`.
    pub host_key: &'a str,
    /// Sent only when the server accepts the key but asks for the password too. Empty when not known yet.
    pub password: &'a str,
}

#[derive(Debug, PartialEq, Eq)]
pub enum KeyLoginError {
    /// The server accepted the key but does not know this device yet: try again with a new key and the password.
    NeedsPassword,
    WrongPassword,
    /// The server refused the key.
    Refused,
    Open(OpenError),
}

impl From<OpenError> for KeyLoginError {
    fn from(e: OpenError) -> Self {
        KeyLoginError::Open(e)
    }
}

impl std::fmt::Display for KeyLoginError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyLoginError::NeedsPassword => f.write_str("the server wants the password as well"),
            KeyLoginError::WrongPassword => f.write_str("wrong password"),
            KeyLoginError::Refused => f.write_str("the server refused the key"),
            KeyLoginError::Open(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for KeyLoginError {}

impl Ssh {
    /// Connects to `host:port`, which must hold `login.host_key`, and logs in with the one-time key.
    pub async fn connect_with_key(&self, host: &str, port: u16, login: &KeyLogin<'_>) -> Result<Connection, KeyLoginError> {
        let pinned = PublicKey::from_openssh(login.host_key).map_err(|e| OpenError::Failed(format!("host key of {host}: {e}")))?;
        let config = client::Config {
            preferred: Preferred { key: vec![pinned.algorithm()].into(), ..Default::default() },
            keepalive_interval: Some(Duration::from_secs(30)),
            nodelay: true,
            ..Default::default()
        };
        let handler = Client {
            known_hosts: self.known_hosts.clone(),
            host: host.to_owned(),
            port,
            policy: crate::known_hosts::HostKeyCheck::Strict,
            pinned: Some(pinned),
            agent: None,
            remote: Vec::new(),
        };
        let dial = async {
            let mut h = client::connect(Arc::new(config), (host, port), handler).await.map_err(OpenError::failed)?;
            let key = PrivateKeyWithHashAlg::new(login.key.0.clone(), None::<HashAlg>);
            let refused = match h.authenticate_publickey(KEY_USER, key).await.map_err(OpenError::failed)? {
                AuthResult::Success => None,
                AuthResult::Failure { partial_success: true, remaining_methods } if remaining_methods.contains(&MethodKind::Password) => {
                    if login.password.is_empty() {
                        Some(KeyLoginError::NeedsPassword)
                    } else if h.authenticate_password(KEY_USER, login.password).await.map_err(OpenError::failed)?.success() {
                        None
                    } else {
                        Some(KeyLoginError::WrongPassword)
                    }
                }
                AuthResult::Failure { .. } => Some(KeyLoginError::Refused),
            };
            let conn = Connection { handle: Arc::new(h), jump: None };
            match refused {
                None => Ok(conn),
                Some(e) => {
                    conn.close().await;
                    Err(e)
                }
            }
        };
        let result = tokio::time::timeout(CONNECT_TIMEOUT, dial).await.unwrap_or_else(|_| {
            Err(OpenError::Failed(format!("connect to {host}:{port}: timed out after {}s", CONNECT_TIMEOUT.as_secs())).into())
        });
        match &result {
            Ok(_) => term_session::log::line("ssh", format!("logged in to {host}:{port} with a one-time key")),
            Err(e) => term_session::log::line("ssh", format!("one-time key login to {host}:{port} failed: {e}")),
        }
        result
    }
}
