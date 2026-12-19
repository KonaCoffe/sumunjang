//! The decisions the SYSTEM service makes, as pure functions: nothing here touches Windows, so all of it is tested
//! without installing anything. See `docs/SERVICE-DESIGN.md`.

use std::time::{Duration, Instant};

use rand::Rng;
use ring::pbkdf2;

use crate::auth::{Account, Authenticator, MIN_PASSWORD_LEN};

/// A `SERVICE_CONTROL_SESSIONCHANGE` event, from the `WTS_*` code the SCM passes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionEvent {
    ConsoleConnect,
    ConsoleDisconnect,
    RemoteConnect,
    RemoteDisconnect,
    Logon,
    Logoff,
    Lock,
    Unlock,
    Other,
}

impl SessionEvent {
    pub fn from_code(code: u32) -> SessionEvent {
        match code {
            1 => SessionEvent::ConsoleConnect,
            2 => SessionEvent::ConsoleDisconnect,
            3 => SessionEvent::RemoteConnect,
            4 => SessionEvent::RemoteDisconnect,
            5 => SessionEvent::Logon,
            6 => SessionEvent::Logoff,
            7 => SessionEvent::Lock,
            8 => SessionEvent::Unlock,
            _ => SessionEvent::Other,
        }
    }
}

/// What the service does about one session event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Reaction {
    /// Start the capture helper again, in the console session as it is now.
    pub restart_helper: bool,
    /// Move this session onto the console with `tscon`, once the debounce has passed.
    pub tscon: Option<u32>,
}

/// Lock, unlock, logon and logoff change nothing: the helper keeps following the input desktop. A connect or
/// disconnect can move the console to another session, and only then does the helper have to move with it.
/// A session that was just disconnected (an RDP window closed) is handed back to the console.
pub fn react(
    event: SessionEvent,
    session: u32,
    console: u32,
    helper_session: Option<u32>,
    session_is_disconnected: bool,
) -> Reaction {
    let moved = matches!(
        event,
        SessionEvent::ConsoleConnect | SessionEvent::ConsoleDisconnect | SessionEvent::RemoteConnect | SessionEvent::RemoteDisconnect
    ) && helper_session != Some(console);
    // Never the console itself, and never a session that is still connected (a user working remotely).
    let tscon = (event == SessionEvent::RemoteDisconnect && session != console && session_is_disconnected).then_some(session);
    Reaction { restart_helper: moved, tscon }
}

/// Lets a `tscon` through once its session has stayed quiet for [`Debounce::DELAY`]: the disconnect event arrives
/// in bursts, and a session reconnecting at once must not be pulled to the console.
#[derive(Default)]
pub struct Debounce {
    pending: Option<(u32, Instant)>,
}

impl Debounce {
    pub const DELAY: Duration = Duration::from_secs(1);

    pub fn request(&mut self, session: u32, now: Instant) {
        self.pending = Some((session, now));
    }

    /// A session that connected again is no longer wanted on the console.
    pub fn cancel(&mut self, session: u32) {
        if self.pending.is_some_and(|(s, _)| s == session) {
            self.pending = None;
        }
    }

    pub fn due(&mut self, now: Instant) -> Option<u32> {
        match self.pending {
            Some((session, at)) if now.duration_since(at) >= Self::DELAY => {
                self.pending = None;
                Some(session)
            }
            _ => None,
        }
    }
}

/// A pipe name is a single path component of plain characters: it ends up in `\\.\pipe\` and on a command line.
pub fn valid_pipe_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 64 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// A pipe name nobody can guess or collide with: a new one for every service start. A helper left over from an earlier
/// run (an old version that could not be stopped, say) keeps its own pipe and can no longer block the new helper's.
pub fn random_pipe_name() -> String {
    let mut bytes = [0u8; 12];
    rand::rng().fill_bytes(&mut bytes);
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("mesh-agent-{hex}")
}

pub fn pipe_path(name: &str) -> String {
    format!(r"\\.\pipe\{name}")
}

/// Whether an `exec` request is just the viewer asking for the screen agent in its default form. The service answers
/// it from the helper's pipe and runs nothing, so a session that was saved to start `term-cli agent` over exec
/// keeps working; any other command is a program and stays refused.
pub fn is_agent_command(command: &str) -> bool {
    let mut words = command.split_whitespace();
    let program = words.next().unwrap_or("");
    let program = program.strip_suffix(".exe").unwrap_or(program);
    program.eq_ignore_ascii_case("term-cli") && words.next() == Some("agent") && words.next().is_none()
}

/// The desktop the helper starts on in the console session.
pub const DEFAULT_DESKTOP: &str = r"winsta0\default";

/// A separate ssh password kept as a salted PBKDF2 hash, so the registry never holds the password itself.
pub struct PasswordHash {
    salt: [u8; 16],
    hash: [u8; 32],
}

const ITERATIONS: std::num::NonZeroU32 = std::num::NonZeroU32::new(120_000).unwrap();
const ALGORITHM: pbkdf2::Algorithm = pbkdf2::PBKDF2_HMAC_SHA256;

impl PasswordHash {
    pub fn new(password: &str) -> Result<PasswordHash, String> {
        if password.chars().count() < MIN_PASSWORD_LEN {
            return Err(format!("the ssh password must have at least {MIN_PASSWORD_LEN} characters"));
        }
        let mut salt = [0u8; 16];
        rand::rng().fill_bytes(&mut salt);
        let mut hash = [0u8; 32];
        pbkdf2::derive(ALGORITHM, ITERATIONS, &salt, password.as_bytes(), &mut hash);
        Ok(PasswordHash { salt, hash })
    }

    /// `salt` then `hash`, 48 bytes: what the registry stores.
    pub fn to_bytes(&self) -> Vec<u8> {
        [self.salt.as_slice(), self.hash.as_slice()].concat()
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<PasswordHash> {
        if bytes.len() != 48 {
            return None;
        }
        Some(PasswordHash { salt: bytes[..16].try_into().ok()?, hash: bytes[16..].try_into().ok()? })
    }
}

impl Authenticator for PasswordHash {
    fn verify(&self, _: &Account, password: &str) -> bool {
        // `verify` compares in constant time.
        pbkdf2::verify(ALGORITHM, ITERATIONS, &self.salt, password.as_bytes(), &self.hash).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONSOLE: u32 = 1;

    #[test]
    fn lock_unlock_logon_and_logoff_leave_the_helper_alone() {
        for e in [SessionEvent::Lock, SessionEvent::Unlock, SessionEvent::Logon, SessionEvent::Logoff, SessionEvent::Other] {
            assert_eq!(react(e, CONSOLE, CONSOLE, Some(CONSOLE), false), Reaction::default(), "{e:?}");
        }
    }

    #[test]
    fn the_helper_follows_the_console_only_when_it_moved() {
        assert!(react(SessionEvent::ConsoleConnect, 3, 3, Some(1), false).restart_helper);
        assert!(react(SessionEvent::ConsoleConnect, 3, 3, None, false).restart_helper, "no helper yet");
        assert!(!react(SessionEvent::ConsoleConnect, 1, 1, Some(1), false).restart_helper);
    }

    #[test]
    fn a_closed_rdp_window_goes_back_to_the_console() {
        assert_eq!(react(SessionEvent::RemoteDisconnect, 2, CONSOLE, Some(CONSOLE), true).tscon, Some(2));
        assert_eq!(react(SessionEvent::RemoteDisconnect, 2, CONSOLE, Some(CONSOLE), false).tscon, None, "still connected");
        assert_eq!(react(SessionEvent::RemoteDisconnect, CONSOLE, CONSOLE, Some(CONSOLE), true).tscon, None, "the console itself");
        assert_eq!(react(SessionEvent::RemoteConnect, 2, CONSOLE, Some(CONSOLE), true).tscon, None);
    }

    #[test]
    fn debounce_waits_and_can_be_cancelled() {
        let t0 = Instant::now();
        let mut d = Debounce::default();
        d.request(2, t0);
        assert_eq!(d.due(t0 + Duration::from_millis(500)), None);
        assert_eq!(d.due(t0 + Debounce::DELAY), Some(2));
        assert_eq!(d.due(t0 + Debounce::DELAY), None, "only once");
        d.request(2, t0);
        d.cancel(3);
        d.cancel(2);
        assert_eq!(d.due(t0 + Debounce::DELAY), None);
    }

    #[test]
    fn only_the_plain_agent_command_counts_as_the_screen() {
        assert!(is_agent_command("term-cli agent"));
        assert!(is_agent_command(" term-cli.exe  agent "));
        assert!(!is_agent_command("term-cli agent --listen 7001"));
        assert!(!is_agent_command("term-cli agent & calc"));
        assert!(!is_agent_command("term-cli sshd"));
        assert!(!is_agent_command("cmd /c term-cli agent"));
        assert!(!is_agent_command(""));
    }

    #[test]
    fn random_pipe_names_are_valid_and_differ() {
        let (a, b) = (random_pipe_name(), random_pipe_name());
        assert!(valid_pipe_name(&a));
        assert_ne!(a, b);
    }

    #[test]
    fn pipe_names_are_plain() {
        assert!(valid_pipe_name("mesh-agent_1"));
        assert!(!valid_pipe_name(""));
        assert!(!valid_pipe_name(r"..\evil"));
        assert!(!valid_pipe_name("a b"));
        assert!(!valid_pipe_name(&"x".repeat(65)));
        assert_eq!(pipe_path("x"), r"\\.\pipe\x");
    }

    #[test]
    fn a_hashed_password_checks_and_round_trips_without_holding_the_password() {
        let owner = Account::parse(r"PC\me");
        let h = PasswordHash::new("correct horse").unwrap();
        assert!(h.verify(&owner, "correct horse"));
        assert!(!h.verify(&owner, "correct horsf"));
        assert!(!h.verify(&owner, ""));
        let bytes = h.to_bytes();
        assert!(!bytes.windows(13).any(|w| w == b"correct horse"));
        let back = PasswordHash::from_bytes(&bytes).unwrap();
        assert!(back.verify(&owner, "correct horse"));
        assert!(PasswordHash::from_bytes(&bytes[1..]).is_none());
        assert!(PasswordHash::new("short").is_err());
        assert_ne!(PasswordHash::new("correct horse").unwrap().to_bytes(), bytes, "salted");
    }
}
