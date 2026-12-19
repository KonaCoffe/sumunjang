//! Host keys, trusted on first use, in OpenSSH `known_hosts` format.
//!
//! Read and written here rather than through russh's helpers: its writer puts a blank first line
//! into an empty file, its checker reports a changed key only when the type matches (a key of a new
//! type would be trusted silently), and one unparsable line fails the whole file.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use data_encoding::BASE64;
use hmac::{Hmac, KeyInit, Mac};
use russh::keys::{Algorithm, PublicKey, parse_public_key_base64};
use sha1::Sha1;

/// How a host appears in the file: bare on port 22, `[host]:port` otherwise, as OpenSSH writes it.
pub fn host_pattern(host: &str, port: u16) -> String {
    if port != 22 {
        format!("[{host}]:{port}")
    } else if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

/// The keys recorded for `pattern`, in file order. Comments, `@cert-authority` and `@revoked`
/// lines, wildcard patterns and lines whose key does not parse are skipped.
pub fn recorded(text: &str, pattern: &str) -> Vec<PublicKey> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let hosts = fields
                .next()
                .filter(|h| !h.starts_with('#') && !h.starts_with('@'))?;
            let _alg = fields.next()?;
            let key = fields.next()?;
            if !hosts.split(',').any(|h| host_matches(h, pattern)) {
                return None;
            }
            parse_public_key_base64(key).ok()
        })
        .collect()
}

fn host_matches(entry: &str, pattern: &str) -> bool {
    let Some(hashed) = entry.strip_prefix("|1|") else {
        return entry == pattern;
    };
    let Some((salt, hash)) = hashed.split_once('|') else {
        return false;
    };
    let (Ok(salt), Ok(hash)) = (
        BASE64.decode(salt.as_bytes()),
        BASE64.decode(hash.as_bytes()),
    ) else {
        return false;
    };
    Hmac::<Sha1>::new_from_slice(&salt)
        .map(|m| m.chain_update(pattern).verify_slice(&hash).is_ok())
        .unwrap_or(false)
}

/// The `hostKeyCheck` option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKeyCheck {
    /// Record an unknown host, refuse a changed key.
    Tofu,
    /// Refuse an unknown host too, and never write.
    Strict,
    /// Accept any key, and never write.
    Off,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Known,
    Unknown,
    /// The host has recorded keys and none is this one, whatever their types.
    Mismatch,
}

pub fn verdict(recorded: &[PublicKey], key: &PublicKey) -> Verdict {
    if recorded.is_empty() {
        Verdict::Unknown
    } else if recorded.iter().any(|r| r.key_data() == key.key_data()) {
        Verdict::Known
    } else {
        Verdict::Mismatch
    }
}

/// `pattern type base64\n`, without the key's comment.
pub fn line(pattern: &str, key: &PublicKey) -> String {
    let bare = PublicKey::new(key.key_data().clone(), "");
    let text = bare.to_openssh().expect("a parsed public key encodes");
    format!("{pattern} {}\n", text.trim_end())
}

/// Server host key algorithms with the types already recorded for the host first, as OpenSSH
/// orders them. A server holding several keys then shows the one we know instead of a mismatch.
pub fn preferred_order(recorded: &[PublicKey], defaults: &[Algorithm]) -> Vec<Algorithm> {
    let family = |a: &Algorithm| match a {
        Algorithm::Rsa { .. } => Algorithm::Rsa { hash: None },
        other => other.clone(),
    };
    let known: Vec<Algorithm> = recorded.iter().map(|k| family(&k.algorithm())).collect();
    let (mut first, rest): (Vec<_>, Vec<_>) = defaults
        .iter()
        .cloned()
        .partition(|a| known.contains(&family(a)));
    first.extend(rest);
    first
}

/// One `known_hosts` file. Checks and appends are serialized so two connections to a new host
/// record it once.
pub struct KnownHosts {
    path: PathBuf,
    lock: Mutex<()>,
}

impl KnownHosts {
    pub fn new(path: impl Into<PathBuf>) -> KnownHosts {
        KnownHosts {
            path: path.into(),
            lock: Mutex::new(()),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn read(&self) -> io::Result<String> {
        match fs::read_to_string(&self.path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
            other => other,
        }
    }

    pub fn recorded(&self, host: &str, port: u16) -> io::Result<Vec<PublicKey>> {
        Ok(recorded(&self.read()?, &host_pattern(host, port)))
    }

    /// Accepts a known key, records an unknown one, refuses a mismatch with the reason.
    pub fn trust(&self, host: &str, port: u16, key: &PublicKey) -> Result<(), String> {
        self.check(host, port, key, HostKeyCheck::Tofu)
    }

    /// Checks `key` under `policy`. Only [`HostKeyCheck::Tofu`] ever writes the file.
    pub fn check(
        &self,
        host: &str,
        port: u16,
        key: &PublicKey,
        policy: HostKeyCheck,
    ) -> Result<(), String> {
        if policy == HostKeyCheck::Off {
            return Ok(());
        }
        let _held = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        let pattern = host_pattern(host, port);
        let text = self.read().map_err(|e| self.io_error(e))?;
        match verdict(&recorded(&text, &pattern), key) {
            Verdict::Known => Ok(()),
            Verdict::Unknown if policy == HostKeyCheck::Strict => Err(format!(
                "host key for {pattern} is not in {} and hostKeyCheck is strict",
                self.path.display()
            )),
            Verdict::Unknown => {
                let sep = if text.is_empty() || text.ends_with('\n') {
                    ""
                } else {
                    "\n"
                };
                self.append(&format!("{sep}{}", line(&pattern, key)))
                    .map_err(|e| self.io_error(e))
            }
            Verdict::Mismatch => Err(format!(
                "host key mismatch for {pattern}: the server's {} key is not the one recorded in {}",
                key.algorithm().as_str(),
                self.path.display()
            )),
        }
    }

    fn append(&self, text: &str) -> io::Result<()> {
        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir)?;
        }
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        f.write_all(text.as_bytes())
    }

    fn io_error(&self, e: io::Error) -> String {
        format!("known_hosts {}: {e}", self.path.display())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ED_A: &str = "AAAAC3NzaC1lZDI1NTE5AAAAINN1NaxwPQUbbW5OPki2kMol9FlO5EJbRCgCKh1JsDLa";
    const ED_B: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIOpf4/BD/RLXN03530R5JtOzUjiYJTWHICJ7ahj1Xjyr";
    const ECDSA: &str = "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBLbTm7IXHXszfZ82LTlBAeSMJfarWUgIP5ZhyjzJlng/+EAq8rf4ag+0vdKKkzgHG9To/5e4pKsKCYIjfjxf2EM=";

    fn key(b64: &str) -> PublicKey {
        parse_public_key_base64(b64).unwrap()
    }

    #[test]
    fn host_pattern_brackets_non_default_ports_like_go() {
        assert_eq!(host_pattern("example.com", 22), "example.com");
        assert_eq!(host_pattern("127.0.0.1", 2222), "[127.0.0.1]:2222");
        assert_eq!(host_pattern("::1", 22), "[::1]");
        assert_eq!(host_pattern("::1", 2200), "[::1]:2200");
    }

    #[test]
    fn line_is_pattern_type_key_without_comment() {
        let mut k = key(ED_A);
        k.set_comment("someone@somewhere");
        assert_eq!(
            line("[h]:2222", &k),
            format!("[h]:2222 ssh-ed25519 {ED_A}\n")
        );
    }

    #[test]
    fn verdict_known_unknown_and_mismatch() {
        assert_eq!(verdict(&[], &key(ED_A)), Verdict::Unknown);
        assert_eq!(
            verdict(&[key(ECDSA), key(ED_A)], &key(ED_A)),
            Verdict::Known
        );
        assert_eq!(verdict(&[key(ED_B)], &key(ED_A)), Verdict::Mismatch);
    }

    #[test]
    fn a_new_key_of_a_different_type_is_a_mismatch() {
        // russh's own checker calls this "unknown" and would trust it on first use.
        assert_eq!(verdict(&[key(ECDSA)], &key(ED_A)), Verdict::Mismatch);
    }

    #[test]
    fn recorded_matches_the_exact_pattern_and_skips_junk() {
        let text = format!(
            "# comment\n\
             \n\
             @revoked [h]:2222 ssh-ed25519 {ED_B}\n\
             [h]:2222 ssh-ed25519 not-base64\n\
             [h]:22222 ssh-ed25519 {ED_B}\n\
             h ssh-ed25519 {ED_B}\n\
             other,[h]:2222 ecdsa-sha2-nistp256 {ECDSA} comment here\n\
             [h]:2222 ssh-ed25519 {ED_A}\n"
        );
        let got = recorded(&text, "[h]:2222");
        assert_eq!(got, vec![key(ECDSA), key(ED_A)]);
        assert_eq!(recorded(&text, "h"), vec![key(ED_B)]);
    }

    #[test]
    fn hashed_hosts_match() {
        // `ssh-keygen -H` form of "[127.0.0.1]:2222", salt and HMAC-SHA1 computed here.
        let salt = b"0123456789abcdef0123";
        let mac = Hmac::<Sha1>::new_from_slice(salt)
            .unwrap()
            .chain_update("[127.0.0.1]:2222")
            .finalize()
            .into_bytes();
        let entry = format!("|1|{}|{}", BASE64.encode(salt), BASE64.encode(&mac));
        let text = format!("{entry} ssh-ed25519 {ED_A}\n");
        assert_eq!(recorded(&text, "[127.0.0.1]:2222"), vec![key(ED_A)]);
        assert!(recorded(&text, "[127.0.0.1]:2223").is_empty());
    }

    #[test]
    fn preferred_order_puts_recorded_families_first() {
        let defaults = [
            Algorithm::Ed25519,
            Algorithm::Ecdsa {
                curve: russh::keys::EcdsaCurve::NistP256,
            },
            Algorithm::Rsa {
                hash: Some(russh::keys::HashAlg::Sha512),
            },
        ];
        assert_eq!(preferred_order(&[], &defaults), defaults);
        assert_eq!(preferred_order(&[key(ECDSA)], &defaults)[0], defaults[1]);
    }

    #[test]
    fn trust_learns_once_then_knows_and_refuses_another_key() {
        let dir = tempfile::tempdir().unwrap();
        let kh = KnownHosts::new(dir.path().join("sub").join("known_hosts"));
        kh.trust("127.0.0.1", 2222, &key(ED_A)).unwrap();
        kh.trust("127.0.0.1", 2222, &key(ED_A)).unwrap();
        let text = fs::read_to_string(kh.path()).unwrap();
        assert_eq!(text, format!("[127.0.0.1]:2222 ssh-ed25519 {ED_A}\n"));

        let err = kh.trust("127.0.0.1", 2222, &key(ECDSA)).unwrap_err();
        assert!(
            err.starts_with(
                "host key mismatch for [127.0.0.1]:2222: the server's ecdsa-sha2-nistp256 key"
            ),
            "{err}"
        );
        kh.trust("127.0.0.1", 22, &key(ECDSA)).unwrap();
        assert_eq!(fs::read_to_string(kh.path()).unwrap().lines().count(), 2);
    }

    #[test]
    fn strict_and_off_never_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("known_hosts");
        let kh = KnownHosts::new(&path);
        let err = kh
            .check("h", 2222, &key(ED_A), HostKeyCheck::Strict)
            .unwrap_err();
        assert_eq!(
            err,
            format!(
                "host key for [h]:2222 is not in {} and hostKeyCheck is strict",
                path.display()
            )
        );
        kh.check("h", 2222, &key(ED_A), HostKeyCheck::Off).unwrap();
        assert!(!path.exists());

        kh.trust("h", 2222, &key(ED_A)).unwrap();
        kh.check("h", 2222, &key(ED_A), HostKeyCheck::Strict)
            .unwrap();
        let err = kh
            .check("h", 2222, &key(ED_B), HostKeyCheck::Strict)
            .unwrap_err();
        assert!(err.starts_with("host key mismatch for [h]:2222"), "{err}");
        kh.check("h", 2222, &key(ED_B), HostKeyCheck::Off).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap().lines().count(), 1);
    }

    #[test]
    fn trust_appends_after_a_last_line_without_newline() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("known_hosts");
        fs::write(&path, format!("h ssh-ed25519 {ED_B}")).unwrap();
        KnownHosts::new(&path).trust("h", 2200, &key(ED_A)).unwrap();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            format!("h ssh-ed25519 {ED_B}\n[h]:2200 ssh-ed25519 {ED_A}\n")
        );
    }
}
