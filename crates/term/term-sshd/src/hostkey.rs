//! The server's ed25519 host key, made once and kept so clients' known_hosts stay valid.

use std::io::{self, Write};
use std::path::Path;

use russh::keys::ssh_key::LineEnding;
use russh::keys::{Algorithm, PrivateKey};

pub fn load_or_create(path: &Path) -> io::Result<PrivateKey> {
    match std::fs::read_to_string(path) {
        Ok(text) => PrivateKey::from_openssh(text).map_err(io::Error::other),
        Err(e) if e.kind() == io::ErrorKind::NotFound => create(path),
        Err(e) => Err(e),
    }
}

/// Makes `to` hold the key in `from`, so a server that moves to another key file keeps its identity and clients'
/// known_hosts stay valid. False when `from` does not exist; a damaged `from` is an error and `to` is left alone.
pub fn import(from: &Path, to: &Path) -> io::Result<bool> {
    let key = match load_or_create_existing(from)? {
        Some(key) => key,
        None => return Ok(false),
    };
    store(&key, to)?;
    Ok(true)
}

/// The public half of the key in `path` as `ssh-ed25519 <base64>`; None when there is no key yet.
pub fn public(path: &Path) -> io::Result<Option<String>> {
    let Some(key) = load_or_create_existing(path)? else { return Ok(None) };
    let bare = russh::keys::PublicKey::new(key.public_key().key_data().clone(), "");
    bare.to_openssh().map(|k| Some(k.trim().to_owned())).map_err(io::Error::other)
}

fn load_or_create_existing(path: &Path) -> io::Result<Option<PrivateKey>> {
    match std::fs::read_to_string(path) {
        Ok(text) => PrivateKey::from_openssh(text).map(Some).map_err(io::Error::other),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn create(path: &Path) -> io::Result<PrivateKey> {
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).map_err(io::Error::other)?;
    store(&key, path)?;
    Ok(key)
}

fn store(key: &PrivateKey, path: &Path) -> io::Result<()> {
    let text = key.to_openssh(LineEnding::LF).map_err(io::Error::other)?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    // Written aside and renamed, so a crash never leaves a half-written key that blocks every later start.
    let tmp = path.with_extension("tmp");
    match std::fs::remove_file(&tmp) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut file = private_file(&tmp)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    drop(file);
    // `rename` replaces an existing key atomically on Windows and Unix.
    std::fs::rename(&tmp, path)
}

#[cfg(windows)]
fn private_file(path: &Path) -> io::Result<std::fs::File> {
    crate::win::create_private_file(path)
}

#[cfg(unix)]
fn private_file(path: &Path) -> io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_key_is_made_once_and_reused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub").join("sshd_host_key");
        let first = load_or_create(&path).unwrap();
        assert_eq!(first.algorithm(), Algorithm::Ed25519);
        let again = load_or_create(&path).unwrap();
        assert_eq!(first.public_key(), again.public_key());
        assert!(!path.with_extension("tmp").exists());
    }

    #[test]
    fn an_imported_key_keeps_its_identity_and_replaces_another() {
        let dir = tempfile::tempdir().unwrap();
        let (from, to) = (dir.path().join("a"), dir.path().join("b"));
        assert!(!import(&from, &to).unwrap(), "nothing to import yet");
        let original = load_or_create(&from).unwrap();
        load_or_create(&to).unwrap();
        assert!(import(&from, &to).unwrap());
        assert_eq!(load_or_create(&to).unwrap().public_key(), original.public_key());
        std::fs::write(&from, "junk").unwrap();
        assert!(import(&from, &to).is_err(), "a damaged source is an error");
        assert_eq!(load_or_create(&to).unwrap().public_key(), original.public_key(), "and leaves the target alone");
    }

    #[test]
    fn a_damaged_key_is_an_error_not_a_new_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sshd_host_key");
        std::fs::write(&path, "not a key").unwrap();
        assert!(load_or_create(&path).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "not a key");
    }
}
