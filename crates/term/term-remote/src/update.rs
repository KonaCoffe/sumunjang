//! Replacing the agent program through the session that is connected to it.
//!
//! A viewer that is newer than the agent offers its own copy of the agent program. The agent accepts it only when it is
//! signed with the Sumunjang release key (the public half is built in here), is newer than the running one, and arrives
//! whole: an SSH login alone must never be enough to run a program of someone's choosing as SYSTEM.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::wire::{Message, UpdateStage};

/// The release key's public half. The private half stays with whoever builds the installer.
pub const RELEASE_PUBLIC_KEY: [u8; 32] = [
    0x3c, 0xb8, 0x6f, 0xd0, 0x53, 0xb4, 0x3a, 0xd1, 0xdd, 0x7c, 0x9a, 0x74, 0xc2, 0xb9, 0x82, 0x00,
    0xf5, 0xaf, 0x2e, 0xd9, 0xd4, 0x1f, 0x01, 0xc3, 0x07, 0xe5, 0x03, 0x73, 0x45, 0x1e, 0x18, 0xad,
];

/// Larger than any real agent program, small enough to refuse a stream that never ends.
pub const MAX_PROGRAM: u64 = 256 << 20;

/// What the agent does with a verified program, and what it is now.
pub trait Updater: Send {
    /// The version of the running program, such as `0.3.0`.
    fn current_version(&self) -> String;
    /// Puts the program at `file` in place of the running one and arranges for the new one to run.
    fn install(&mut self, file: &Path) -> io::Result<()>;
}

/// An agent that cannot be updated: it still says its version.
pub struct NoUpdates(pub String);

impl Updater for NoUpdates {
    fn current_version(&self) -> String {
        self.0.clone()
    }

    fn install(&mut self, _: &Path) -> io::Result<()> {
        Err(io::Error::other("this agent cannot be updated"))
    }
}

/// The bytes the release key signs: what the program is called, how big it is and what is in it.
pub fn signed_bytes(version: &str, size: u64, sha256: &[u8; 32]) -> Vec<u8> {
    let mut m = b"mesh-update-v1\0".to_vec();
    m.extend(version.as_bytes());
    m.push(0);
    m.extend(size.to_be_bytes());
    m.extend(sha256);
    m
}

/// Signs a program with the release key's private half. Used by the build, never by an agent.
pub fn sign(seed: &[u8; 32], version: &str, size: u64, sha256: &[u8; 32]) -> [u8; 64] {
    SigningKey::from_bytes(seed)
        .sign(&signed_bytes(version, size, sha256))
        .to_bytes()
}

/// The public half belonging to a private one.
pub fn public_key(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

/// The SHA-256 of a file, read in pieces.
pub fn hash_file(path: &Path) -> io::Result<([u8; 32], u64)> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let size = io::copy(&mut file, &mut HashWriter(&mut hasher))?;
    Ok((hasher.finalize().into(), size))
}

struct HashWriter<'a>(&'a mut Sha256);

impl Write for HashWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Whether `offered` is a higher version than `current`, comparing the dotted numbers. Text that is not dotted numbers
/// is never newer, so a malformed offer is refused rather than guessed at.
pub fn is_newer(offered: &str, current: &str) -> bool {
    let parse = |v: &str| {
        v.split('.')
            .map(|p| p.parse::<u32>().ok())
            .collect::<Option<Vec<u32>>>()
    };
    match (parse(offered), parse(current)) {
        (Some(mut a), Some(mut b)) => {
            let n = a.len().max(b.len());
            a.resize(n, 0);
            b.resize(n, 0);
            a > b
        }
        _ => false,
    }
}

struct Incoming {
    path: PathBuf,
    file: File,
    version: String,
    size: u64,
    sha256: [u8; 32],
    written: u64,
    hasher: Sha256,
}

/// What the session should do after a message.
#[derive(Debug, PartialEq, Eq)]
pub enum Reply {
    /// Send this to the viewer.
    Send(Message),
    /// Send this to the viewer, then end the session: the program was replaced and the agent restarts.
    SendAndEnd(Message),
}

/// The agent's side of an update: one offer at a time, checked as it arrives.
pub struct Updates {
    updater: Box<dyn Updater>,
    /// `None` when no usable release key is built in: every offer is then refused.
    key: Option<VerifyingKey>,
    scratch: PathBuf,
    incoming: Option<Incoming>,
}

impl Updates {
    pub fn new(updater: Box<dyn Updater>) -> Self {
        Self::with_key(updater, VerifyingKey::from_bytes(&RELEASE_PUBLIC_KEY).ok())
    }

    /// For tests, which sign with a key of their own.
    pub fn with_key(updater: Box<dyn Updater>, key: Option<VerifyingKey>) -> Self {
        // One name for each session: viewers share a process, and two receiving at once must not write one file.
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        Self {
            updater,
            key,
            scratch: std::env::temp_dir()
                .join(format!("mesh-update-{}-{n}.part", std::process::id())),
            incoming: None,
        }
    }

    pub fn current_version(&self) -> String {
        self.updater.current_version()
    }

    /// Handles a message of the update family. Anything else is not for this and yields nothing.
    pub fn handle(&mut self, msg: &Message) -> Vec<Reply> {
        match msg {
            Message::Version(_) => vec![Reply::Send(Message::Version(self.current_version()))],
            Message::UpdateOffer {
                version,
                size,
                sha256,
                signature,
            } => self.offer(version, *size, sha256, signature),
            Message::UpdateChunk { offset, data } => self.chunk(*offset, data),
            Message::UpdateEnd => self.end(),
            _ => vec![],
        }
    }

    fn status(stage: UpdateStage, text: impl Into<String>) -> Reply {
        Reply::Send(Message::UpdateStatus {
            stage,
            text: text.into(),
        })
    }

    fn drop_incoming(&mut self) {
        if let Some(i) = self.incoming.take() {
            drop(i.file);
            let _ = fs::remove_file(&i.path);
        }
    }

    fn offer(
        &mut self,
        version: &str,
        size: u64,
        sha256: &[u8; 32],
        signature: &[u8; 64],
    ) -> Vec<Reply> {
        self.drop_incoming();
        let refuse = |why: String| vec![Self::status(UpdateStage::Refused, why)];
        if !is_newer(version, &self.current_version()) {
            return refuse(format!(
                "{version} is not newer than {}",
                self.current_version()
            ));
        }
        if size == 0 || size > MAX_PROGRAM {
            return refuse(format!("a program of {size} bytes is not accepted"));
        }
        let signature = Signature::from_bytes(signature);
        let Some(key) = &self.key else {
            return refuse("this agent has no release key to check an update against".into());
        };
        if key
            .verify_strict(&signed_bytes(version, size, sha256), &signature)
            .is_err()
        {
            return refuse("the update is not signed with the Sumunjang release key".into());
        }
        match File::create(&self.scratch) {
            Ok(file) => {
                self.incoming = Some(Incoming {
                    path: self.scratch.clone(),
                    file,
                    version: version.into(),
                    size,
                    sha256: *sha256,
                    written: 0,
                    hasher: Sha256::new(),
                });
                vec![Self::status(UpdateStage::Ready, "")]
            }
            Err(e) => refuse(format!("no room to receive it: {e}")),
        }
    }

    fn chunk(&mut self, offset: u64, data: &[u8]) -> Vec<Reply> {
        let Some(i) = self.incoming.as_mut() else {
            return vec![];
        };
        let fits = offset == i.written && i.written + data.len() as u64 <= i.size;
        if !fits || i.file.write_all(data).is_err() {
            self.drop_incoming();
            return vec![Self::status(
                UpdateStage::Failed,
                "the update arrived out of order or could not be stored",
            )];
        }
        i.hasher.update(data);
        i.written += data.len() as u64;
        vec![]
    }

    fn end(&mut self) -> Vec<Reply> {
        let Some(mut i) = self.incoming.take() else {
            return vec![];
        };
        let result = (|| -> Result<String, String> {
            i.file.flush().map_err(|e| e.to_string())?;
            drop(i.file);
            if i.written != i.size {
                return Err(format!("{} of {} bytes arrived", i.written, i.size));
            }
            let digest: [u8; 32] = i.hasher.finalize().into();
            if digest != i.sha256 {
                return Err("the update does not match its signature".into());
            }
            self.updater
                .install(&i.path)
                .map_err(|e| format!("could not install it: {e}"))?;
            Ok(i.version.clone())
        })();
        let _ = fs::remove_file(&i.path);
        match result {
            Ok(version) => vec![Reply::SendAndEnd(Message::UpdateStatus {
                stage: UpdateStage::Installed,
                text: version,
            })],
            Err(why) => vec![Self::status(UpdateStage::Failed, why)],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    const SEED: [u8; 32] = [42; 32];

    struct Fake {
        version: String,
        installed: Arc<Mutex<Option<Vec<u8>>>>,
        fail: bool,
    }

    impl Updater for Fake {
        fn current_version(&self) -> String {
            self.version.clone()
        }

        fn install(&mut self, file: &Path) -> io::Result<()> {
            if self.fail {
                return Err(io::Error::other("disk full"));
            }
            *self.installed.lock().unwrap() = Some(fs::read(file)?);
            Ok(())
        }
    }

    fn updates(current: &str, fail: bool) -> (Updates, Arc<Mutex<Option<Vec<u8>>>>) {
        let installed = Arc::new(Mutex::new(None));
        let key = VerifyingKey::from_bytes(&public_key(&SEED)).unwrap();
        (
            Updates::with_key(
                Box::new(Fake {
                    version: current.into(),
                    installed: installed.clone(),
                    fail,
                }),
                Some(key),
            ),
            installed,
        )
    }

    fn offer(version: &str, program: &[u8]) -> Message {
        let sha: [u8; 32] = Sha256::digest(program).into();
        let size = program.len() as u64;
        Message::UpdateOffer {
            version: version.into(),
            size,
            sha256: sha,
            signature: sign(&SEED, version, size, &sha),
        }
    }

    fn stage(replies: &[Reply]) -> UpdateStage {
        match replies.last() {
            Some(
                Reply::Send(Message::UpdateStatus { stage, .. })
                | Reply::SendAndEnd(Message::UpdateStatus { stage, .. }),
            ) => *stage,
            other => panic!("no status in {other:?}"),
        }
    }

    /// A release check: the signature the build wrote verifies against the key built into this agent, for the program it signed.
    #[test]
    #[ignore = "needs installer/stage from a build with the release signing key"]
    fn the_builds_signature_verifies_against_the_built_in_key() {
        let stage = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../installer/stage");
        let sidecar = fs::read_to_string(stage.join("term-cli.exe.update")).expect("stage a signed term-cli.exe and its .update sidecar first");
        let field = |name: &str| -> String {
            let at = sidecar.find(&format!("\"{name}\":")).expect(name) + name.len() + 3;
            sidecar[at..].trim_start_matches('"').split(['"', ',', '}']).next().unwrap().to_string()
        };
        let unhex = |s: &str| -> Vec<u8> { (0..s.len() / 2).map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap()).collect() };
        let (version, size) = (field("version"), field("size").parse::<u64>().unwrap());
        let sha: [u8; 32] = unhex(&field("sha256")).try_into().unwrap();
        let signature = Signature::from_bytes(&unhex(&field("signature")).try_into().unwrap());
        let (real_sha, real_size) = hash_file(&stage.join("term-cli.exe")).unwrap();
        assert_eq!((real_sha, real_size), (sha, size), "the sidecar describes the program next to it");
        let key = VerifyingKey::from_bytes(&RELEASE_PUBLIC_KEY).unwrap();
        key.verify_strict(&signed_bytes(&version, size, &sha), &signature).expect("signed with the release key");
    }
    #[test]
    fn versions_compare_by_their_numbers_not_their_text() {
        assert!(is_newer("0.3.0", "0.2.28"));
        assert!(is_newer("0.10.0", "0.9.9"));
        assert!(is_newer("1.0", "0.9.9"));
        assert!(!is_newer("0.3.0", "0.3.0"));
        assert!(!is_newer("0.3", "0.3.0"));
        assert!(!is_newer("0.2.28", "0.3.0"));
        assert!(!is_newer("0.3.x", "0.2.0"));
        assert!(!is_newer("", "0.2.0"));
    }

    #[test]
    fn a_signed_newer_program_is_received_and_installed_then_the_session_ends() {
        let (mut u, installed) = updates("0.2.28", false);
        let program = vec![7u8; 100_000];
        assert_eq!(
            stage(&u.handle(&offer("0.3.0", &program))),
            UpdateStage::Ready
        );
        let mut at = 0u64;
        for part in program.chunks(32 * 1024) {
            assert!(
                u.handle(&Message::UpdateChunk {
                    offset: at,
                    data: part.to_vec()
                })
                .is_empty()
            );
            at += part.len() as u64;
        }
        let replies = u.handle(&Message::UpdateEnd);
        assert_eq!(
            replies,
            vec![Reply::SendAndEnd(Message::UpdateStatus {
                stage: UpdateStage::Installed,
                text: "0.3.0".into()
            })]
        );
        assert_eq!(
            installed.lock().unwrap().as_deref(),
            Some(program.as_slice())
        );
    }

    #[test]
    fn an_offer_that_is_old_unsigned_or_forged_is_refused_before_anything_is_stored() {
        let (mut u, installed) = updates("0.3.0", false);
        let program = b"program".to_vec();
        assert_eq!(
            stage(&u.handle(&offer("0.3.0", &program))),
            UpdateStage::Refused,
            "not newer"
        );
        assert_eq!(
            stage(&u.handle(&offer("0.2.0", &program))),
            UpdateStage::Refused,
            "older"
        );

        let mut forged = offer("0.4.0", &program);
        if let Message::UpdateOffer { signature, .. } = &mut forged {
            signature[0] ^= 1;
        }
        assert_eq!(
            stage(&u.handle(&forged)),
            UpdateStage::Refused,
            "bad signature"
        );

        // Signed for other bytes: the signature does not carry over to a program of the same size and version.
        let mut swapped = offer("0.4.0", &program);
        if let Message::UpdateOffer { sha256, .. } = &mut swapped {
            *sha256 = Sha256::digest(b"another").into();
        }
        assert_eq!(
            stage(&u.handle(&swapped)),
            UpdateStage::Refused,
            "signature does not match the hash"
        );

        let huge = Message::UpdateOffer {
            version: "0.4.0".into(),
            size: MAX_PROGRAM + 1,
            sha256: [0; 32],
            signature: [0; 64],
        };
        assert_eq!(stage(&u.handle(&huge)), UpdateStage::Refused, "too large");
        assert!(installed.lock().unwrap().is_none());
    }

    #[test]
    fn a_stream_that_differs_from_what_was_signed_is_never_installed() {
        let (mut u, installed) = updates("0.2.0", false);
        let program = vec![1u8; 1000];
        u.handle(&offer("0.3.0", &program));
        u.handle(&Message::UpdateChunk {
            offset: 0,
            data: vec![2u8; 1000],
        }); // same size, other bytes
        assert_eq!(stage(&u.handle(&Message::UpdateEnd)), UpdateStage::Failed);

        u.handle(&offer("0.3.0", &program));
        u.handle(&Message::UpdateChunk {
            offset: 0,
            data: program[..500].to_vec(),
        });
        assert_eq!(
            stage(&u.handle(&Message::UpdateEnd)),
            UpdateStage::Failed,
            "cut short"
        );

        u.handle(&offer("0.3.0", &program));
        assert_eq!(
            stage(&u.handle(&Message::UpdateChunk {
                offset: 10,
                data: vec![1u8; 10]
            })),
            UpdateStage::Failed,
            "out of order"
        );
        u.handle(&offer("0.3.0", &program));
        assert_eq!(
            stage(&u.handle(&Message::UpdateChunk {
                offset: 0,
                data: vec![1u8; 2000]
            })),
            UpdateStage::Failed,
            "more than offered"
        );
        assert!(installed.lock().unwrap().is_none());
    }

    #[test]
    fn an_install_that_fails_is_reported_and_chunks_without_an_offer_are_ignored() {
        let (mut u, _) = updates("0.2.0", true);
        let program = vec![5u8; 10];
        u.handle(&offer("0.3.0", &program));
        u.handle(&Message::UpdateChunk {
            offset: 0,
            data: program.clone(),
        });
        let replies = u.handle(&Message::UpdateEnd);
        assert_eq!(stage(&replies), UpdateStage::Failed);
        assert!(
            matches!(&replies[0], Reply::Send(Message::UpdateStatus { text, .. }) if text.contains("disk full"))
        );
        assert!(
            u.handle(&Message::UpdateChunk {
                offset: 0,
                data: vec![1]
            })
            .is_empty()
        );
        assert!(u.handle(&Message::UpdateEnd).is_empty());
    }

    #[test]
    fn a_version_message_is_answered_with_the_running_version() {
        let (mut u, _) = updates("0.2.28", false);
        assert_eq!(
            u.handle(&Message::Version("0.3.0".into())),
            vec![Reply::Send(Message::Version("0.2.28".into()))]
        );
        assert!(u.handle(&Message::Ack).is_empty());
    }

    #[test]
    fn the_built_in_key_is_a_real_key_and_refuses_what_a_test_key_signed() {
        assert!(
            VerifyingKey::from_bytes(&RELEASE_PUBLIC_KEY).is_ok(),
            "a release key is built in"
        );
        // With the real key built in, a program signed by a test key is refused.
        let installed = Arc::new(Mutex::new(None));
        let mut u = Updates::new(Box::new(Fake {
            version: "0.2.0".into(),
            installed: installed.clone(),
            fail: false,
        }));
        assert_eq!(
            stage(&u.handle(&offer("0.3.0", b"x"))),
            UpdateStage::Refused
        );
        assert!(installed.lock().unwrap().is_none());
    }
}
