//! Logins with a one-time key instead of a password, for the desktop only (`docs/remote-sso-login.md`).
//!
//! The server proves that the client holds the key; everything else, such as which device it is and whether it may
//! come in, is decided by a [`KeyGate`]. Whatever the gate does not clearly allow is refused.

use std::net::IpAddr;

use term_session::BoxFuture;

/// The user name a key login uses. It names no Windows account: the desktop has only one owner.
pub const KEY_USER: &str = "sumunjang-sso";

/// A key whose signature has been checked, and the connection it came on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyLogin {
    /// `ssh-ed25519 <base64>`, without a comment.
    pub public_key: String,
    /// The client's address.
    pub from: IpAddr,
    /// The address of this machine the client connected to.
    pub to: IpAddr,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Refused,
    Allowed { device: Device },
    /// The device is new here: the owner's password has to follow on the same connection, then [`KeyGate::trust`].
    NeedsPassword { device: Device, ticket: String },
}

/// The device a key login came from, as the gate names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    /// Opaque; handed back to [`KeyGate::alive`].
    pub id: String,
    /// For the log.
    pub name: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alive {
    Yes,
    /// The permission is gone: the session ends now.
    No,
    /// The gate did not answer. The session ends when this lasts.
    Unknown,
}

pub trait KeyGate: Send + Sync + 'static {
    /// Uses up the permission for this key, so it is asked once per connection and only after the signature check.
    fn check(&self, login: KeyLogin) -> BoxFuture<'_, Verdict>;
    /// Remembers the device of `ticket`, whose owner has just given the password. False refuses the login.
    fn trust<'a>(&'a self, ticket: &'a str) -> BoxFuture<'a, bool>;
    /// Whether a session from `device` at `from` may go on.
    fn alive<'a>(&'a self, from: IpAddr, device: &'a str) -> BoxFuture<'a, Alive>;
}
