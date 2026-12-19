//! Who may log in, and how fast a guesser is slowed down.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// Wrong passwords one connection may send before it is dropped.
pub const TRIES_PER_CONNECTION: u32 = 3;
/// Wrong passwords from one address within [`WINDOW`] that block it for [`BLOCK`].
pub const FAILURES_PER_ADDRESS: usize = 10;
pub const WINDOW: Duration = Duration::from_secs(10 * 60);
pub const BLOCK: Duration = Duration::from_secs(10 * 60);

/// A Windows account: `domain` is the machine name for a local account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub domain: String,
    pub name: String,
}

impl Account {
    /// Parses `DOMAIN\name` as `GetUserNameExW(NameSamCompatible)` writes it; a bare name gets domain `.`.
    pub fn parse(sam: &str) -> Account {
        match sam.split_once('\\') {
            Some((domain, name)) => Account {
                domain: domain.to_owned(),
                name: name.to_owned(),
            },
            None => Account {
                domain: ".".to_owned(),
                name: sam.to_owned(),
            },
        }
    }

    /// Whether the user name a client sent means this account. A `DOMAIN\` or `@domain` part is dropped:
    /// the password is always checked against this account, so naming another domain cannot reach another one.
    pub fn is_named_by(&self, supplied: &str) -> bool {
        let name = match supplied.rsplit_once('\\') {
            Some((_, name)) => name,
            None => supplied.split_once('@').map_or(supplied, |(name, _)| name),
        };
        !name.is_empty() && name.eq_ignore_ascii_case(&self.name)
    }
}

/// Checks a password against the Windows account database. Blocking; the server calls it off the async threads.
pub trait Authenticator: Send + Sync + 'static {
    fn verify(&self, account: &Account, password: &str) -> bool;
}

/// Shortest separate password the server accepts.
pub const MIN_PASSWORD_LEN: usize = 8;

/// A password chosen for this server, for an account whose Windows password is empty or unusable over the network.
pub struct FixedPassword(String);

impl FixedPassword {
    pub fn new(password: String) -> Result<FixedPassword, String> {
        if password.chars().count() < MIN_PASSWORD_LEN {
            return Err(format!(
                "the ssh password must have at least {MIN_PASSWORD_LEN} characters"
            ));
        }
        Ok(FixedPassword(password))
    }
}

impl Authenticator for FixedPassword {
    fn verify(&self, _account: &Account, password: &str) -> bool {
        let (a, b) = (self.0.as_bytes(), password.as_bytes());
        let mut diff = a.len() ^ b.len();
        for i in 0..a.len().max(b.len()) {
            diff |= usize::from(a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(1));
        }
        diff == 0
    }
}

/// Failed logins per client address, shared by every connection.
#[derive(Default)]
pub struct Lockout(HashMap<IpAddr, Record>);

#[derive(Default)]
struct Record {
    failures: VecDeque<Instant>,
    blocked_until: Option<Instant>,
}

impl Record {
    fn forget_before(&mut self, now: Instant) {
        while self
            .failures
            .front()
            .is_some_and(|&t| now.duration_since(t) >= WINDOW)
        {
            self.failures.pop_front();
        }
        if self.blocked_until.is_some_and(|until| now >= until) {
            self.blocked_until = None;
        }
    }

    fn is_empty(&self) -> bool {
        self.failures.is_empty() && self.blocked_until.is_none()
    }
}

impl Lockout {
    pub fn is_blocked(&self, ip: IpAddr, now: Instant) -> bool {
        self.0
            .get(&ip)
            .and_then(|r| r.blocked_until)
            .is_some_and(|until| now < until)
    }

    /// Records one wrong login and returns whether `ip` is now blocked.
    pub fn fail(&mut self, ip: IpAddr, now: Instant) -> bool {
        self.0.retain(|_, r| {
            r.forget_before(now);
            !r.is_empty()
        });
        let r = self.0.entry(ip).or_default();
        r.failures.push_back(now);
        if r.failures.len() >= FAILURES_PER_ADDRESS {
            r.failures.clear();
            r.blocked_until = Some(now + BLOCK);
        }
        r.blocked_until.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner() -> Account {
        Account::parse("DESKTOP-1\\Taeho")
    }

    #[test]
    fn a_separate_password_must_be_long_enough_and_match_exactly() {
        assert!(FixedPassword::new("short".into()).is_err());
        let fixed = FixedPassword::new("correct horse".into()).unwrap();
        let me = owner();
        assert!(fixed.verify(&me, "correct horse"));
        for bad in ["", "correct hors", "correct horse!", "Correct horse", "correct horsf"] {
            assert!(!fixed.verify(&me, bad), "{bad:?} must not match");
        }
    }

    #[test]
    fn parses_sam_names() {
        assert_eq!(
            owner(),
            Account {
                domain: "DESKTOP-1".into(),
                name: "Taeho".into()
            }
        );
        assert_eq!(Account::parse("solo").domain, ".");
    }

    #[test]
    fn only_the_owner_is_accepted() {
        let me = owner();
        for ok in [
            "Taeho",
            "taeho",
            "TAEHO",
            "DESKTOP-1\\taeho",
            ".\\taeho",
            "OTHER\\Taeho",
            "taeho@desktop-1",
            "taeho@corp.example.com",
        ] {
            assert!(me.is_named_by(ok), "{ok} should name the owner");
        }
        for bad in [
            "",
            "admin",
            "Taeho2",
            "Tae",
            "DESKTOP-1\\admin",
            "taeho\\",
            "@taeho",
            "admin@taeho",
        ] {
            assert!(!me.is_named_by(bad), "{bad} should not name the owner");
        }
    }

    #[test]
    fn ten_failures_block_an_address_for_ten_minutes() {
        let ip: IpAddr = "10.0.0.5".parse().unwrap();
        let other: IpAddr = "10.0.0.6".parse().unwrap();
        let t0 = Instant::now();
        let mut l = Lockout::default();
        for i in 0..FAILURES_PER_ADDRESS - 1 {
            assert!(!l.fail(ip, t0 + Duration::from_secs(i as u64)));
        }
        assert!(!l.is_blocked(ip, t0 + Duration::from_secs(9)));
        let tenth = t0 + Duration::from_secs(9);
        assert!(l.fail(ip, tenth));
        assert!(l.is_blocked(ip, tenth));
        assert!(!l.is_blocked(other, tenth));
        assert!(l.is_blocked(ip, tenth + BLOCK - Duration::from_secs(1)));
        assert!(!l.is_blocked(ip, tenth + BLOCK));
    }

    #[test]
    fn failures_older_than_the_window_do_not_count() {
        let ip: IpAddr = "::1".parse().unwrap();
        let t0 = Instant::now();
        let mut l = Lockout::default();
        for i in 0..FAILURES_PER_ADDRESS - 1 {
            l.fail(ip, t0 + Duration::from_secs(i as u64));
        }
        let later = t0 + WINDOW + Duration::from_secs(60);
        assert!(!l.fail(ip, later));
        assert!(!l.is_blocked(ip, later));
    }

    #[test]
    fn a_block_expires_and_the_count_starts_over() {
        let ip: IpAddr = "10.0.0.7".parse().unwrap();
        let t0 = Instant::now();
        let mut l = Lockout::default();
        for _ in 0..FAILURES_PER_ADDRESS {
            l.fail(ip, t0);
        }
        assert!(l.is_blocked(ip, t0));
        let after = t0 + BLOCK;
        assert!(!l.fail(ip, after));
        assert!(!l.is_blocked(ip, after));
    }
}
