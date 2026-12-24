//! One-time key logins against the real server and Sumunjang's own client, with a fake [`KeyGate`].

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::client::{self, AuthResult, Handle};
use russh::keys::{Algorithm, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{ChannelMsg, MethodKind};
use term_proto_ssh::Ssh;
use term_proto_ssh::keylogin::{KEY_USER, KeyLogin, KeyLoginError, OneTimeKey};
use term_session::BoxFuture;
use term_sshd::keylogin::{Alive, Device, KeyGate, Verdict};
use term_sshd::{Account, Config, FixedPassword, Programs, public_host_key};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const PASSWORD: &str = "right horse battery";

/// Each allowed key works once. A device that is not trusted yet needs the password.
#[derive(Default)]
struct Gate {
    grants: Mutex<HashMap<String, bool>>,
    asked: Mutex<Vec<term_sshd::keylogin::KeyLogin>>,
    trusted: Mutex<Vec<String>>,
    cannot_trust: AtomicBool,
    revoked: AtomicBool,
}

impl KeyGate for Gate {
    fn check(&self, login: term_sshd::keylogin::KeyLogin) -> BoxFuture<'_, Verdict> {
        Box::pin(async move {
            let known = self.grants.lock().unwrap().remove(&login.public_key);
            self.asked.lock().unwrap().push(login);
            let device = Device { id: "node".into(), name: "laptop".into() };
            match known {
                Some(true) => Verdict::Allowed { device },
                Some(false) => Verdict::NeedsPassword { device, ticket: "t1".into() },
                None => Verdict::Refused,
            }
        })
    }

    fn trust<'a>(&'a self, ticket: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            self.trusted.lock().unwrap().push(ticket.into());
            !self.cannot_trust.load(Ordering::SeqCst)
        })
    }

    fn alive<'a>(&'a self, _: IpAddr, device: &'a str) -> BoxFuture<'a, Alive> {
        assert_eq!(device, "node");
        Box::pin(async { if self.revoked.load(Ordering::SeqCst) { Alive::No } else { Alive::Yes } })
    }
}

struct Lab {
    port: u16,
    agent: u16,
    host_key: String,
    gate: Arc<Gate>,
    dir: tempfile::TempDir,
}

async fn start(with_gate: bool) -> Lab {
    let dir = tempfile::tempdir().unwrap();
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let agent = echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = echo.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let gate = Arc::new(Gate::default());
    let path = dir.path().join("sshd_host_key");
    let config = Config {
        port,
        agent_port: agent,
        host_key_path: path.clone(),
        password: None,
        agent_pipe: None,
        // The widest setting, so the refusals below come from the key login alone.
        programs: Programs::Own,
        keys: with_gate.then(|| gate.clone() as Arc<dyn KeyGate>),
    };
    let auth = Arc::new(FixedPassword::new(PASSWORD.into()).unwrap());
    tokio::spawn(async move { term_sshd::serve(listener, &config, Account::parse("BOX\\Tester"), auth).await });
    // The key is written before the first connection is accepted.
    let host_key = loop {
        if let Some(k) = public_host_key(&path).unwrap() {
            break k;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    Lab { port, agent, host_key, gate, dir }
}

impl Lab {
    fn grant(&self, key: &OneTimeKey, trusted: bool) {
        self.gate.grants.lock().unwrap().insert(key.public(), trusted);
    }

    async fn login(&self, key: &OneTimeKey, password: &str) -> Result<term_proto_ssh::Connection, KeyLoginError> {
        let ssh = Ssh::new(self.dir.path().join("known_hosts"));
        ssh.connect_with_key("127.0.0.1", self.port, &KeyLogin { key, host_key: &self.host_key, password }).await
    }

    async fn raw(&self) -> Handle<AnyKey> {
        client::connect(Arc::new(client::Config::default()), ("127.0.0.1", self.port), AnyKey).await.unwrap()
    }
}

struct AnyKey;

impl client::Handler for AnyKey {
    type Error = russh::Error;

    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

fn fresh() -> OneTimeKey {
    OneTimeKey::new().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_granted_key_reaches_the_desktop_once() {
    let lab = start(true).await;
    let key = fresh();
    lab.grant(&key, true);
    let conn = lab.login(&key, "").await.unwrap();
    let mut s = conn.tcp("127.0.0.1", lab.agent).await.unwrap();
    s.write_all(b"ping").await.unwrap();
    let mut buf = [0; 4];
    s.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");
    {
        let asked = lab.gate.asked.lock().unwrap();
        assert_eq!(asked.len(), 1, "an offered key alone does not ask the gate");
        assert_eq!(asked[0].public_key, key.public());
        assert!(asked[0].from.is_loopback() && asked[0].to.is_loopback());
    }
    assert_eq!(lab.login(&key, "").await.err(), Some(KeyLoginError::Refused), "the same key again");
    assert!(!lab.dir.path().join("known_hosts").exists(), "the pinned key is not remembered");
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_keys_and_servers_without_a_gate_refuse() {
    let lab = start(true).await;
    assert_eq!(lab.login(&fresh(), PASSWORD).await.err(), Some(KeyLoginError::Refused));
    let off = start(false).await;
    let key = fresh();
    off.grant(&key, true);
    assert_eq!(off.login(&key, PASSWORD).await.err(), Some(KeyLoginError::Refused));
    assert!(off.gate.asked.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_device_needs_the_password_once() {
    let lab = start(true).await;
    let try_with = async |password: &str| {
        let key = fresh();
        lab.grant(&key, false);
        lab.login(&key, password).await
    };
    assert_eq!(try_with("").await.err(), Some(KeyLoginError::NeedsPassword));
    assert_eq!(try_with("wrong password").await.err(), Some(KeyLoginError::WrongPassword));
    assert!(lab.gate.trusted.lock().unwrap().is_empty(), "nothing is trusted before the right password");
    let conn = try_with(PASSWORD).await.unwrap();
    assert_eq!(*lab.gate.trusted.lock().unwrap(), ["t1"]);
    assert!(conn.exec("echo hi").await.is_err() || !ran(&lab).await, "the password on this path opens the desktop only");
    lab.gate.cannot_trust.store(true, Ordering::SeqCst);
    assert_eq!(try_with(PASSWORD).await.err(), Some(KeyLoginError::WrongPassword), "a device that cannot be remembered stays out");
}

/// Whether a command runs after a key login.
async fn ran(lab: &Lab) -> bool {
    let (mut h, key) = raw_login(lab).await;
    assert!(h.authenticate_publickey(KEY_USER, key).await.unwrap().success());
    let mut ch = h.channel_open_session().await.unwrap();
    ch.exec(true, "echo hi").await.unwrap();
    while let Some(m) = ch.wait().await {
        match m {
            ChannelMsg::Success | ChannelMsg::Data { .. } => return true,
            ChannelMsg::Failure => return false,
            _ => {}
        }
    }
    false
}

async fn raw_login(lab: &Lab) -> (Handle<AnyKey>, PrivateKeyWithHashAlg) {
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let public = russh::keys::PublicKey::new(key.public_key().key_data().clone(), "").to_openssh().unwrap();
    lab.gate.grants.lock().unwrap().insert(public, true);
    (lab.raw().await, PrivateKeyWithHashAlg::new(Arc::new(key), None))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_login_runs_no_programs_and_reaches_no_other_port() {
    let lab = start(true).await;
    assert!(!ran(&lab).await, "exec");
    let (mut h, key) = raw_login(&lab).await;
    assert!(h.authenticate_publickey(KEY_USER, key).await.unwrap().success());
    for what in ["shell", "sftp"] {
        let mut ch = h.channel_open_session().await.unwrap();
        if what == "shell" {
            ch.request_shell(true).await.unwrap();
        } else {
            ch.request_subsystem(true, "sftp").await.unwrap();
        }
        let refused = loop {
            match ch.wait().await {
                Some(ChannelMsg::Failure) | None => break true,
                Some(ChannelMsg::Success | ChannelMsg::Data { .. }) => break false,
                Some(_) => {}
            }
        };
        assert!(refused, "{what}");
    }
    assert!(h.channel_open_direct_tcpip("127.0.0.1", lab.port.into(), "127.0.0.1", 1).await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_works_only_for_the_fixed_user_and_only_when_signed_for() {
    let lab = start(true).await;
    let (mut h, key) = raw_login(&lab).await;
    match h.authenticate_publickey("Tester", key).await.unwrap() {
        AuthResult::Failure { remaining_methods, partial_success } => {
            assert_eq!(remaining_methods.to_vec(), [MethodKind::Password]);
            assert!(!partial_success);
        }
        AuthResult::Success => panic!("the owner's account does not take keys"),
    }
    assert!(lab.gate.asked.lock().unwrap().is_empty());
    // The fixed user has no password of its own, and the password before the key opens nothing.
    assert!(!lab.raw().await.authenticate_password(KEY_USER, PASSWORD).await.unwrap().success());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_different_host_key_ends_the_connection_before_the_key_is_shown() {
    let lab = start(true).await;
    let key = fresh();
    lab.grant(&key, true);
    let other = fresh().public();
    let ssh = Ssh::new(lab.dir.path().join("known_hosts"));
    let r = ssh.connect_with_key("127.0.0.1", lab.port, &KeyLogin { key: &key, host_key: &other, password: PASSWORD }).await;
    assert!(matches!(r.err(), Some(KeyLoginError::Open(_))));
    assert!(lab.gate.asked.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_device_is_cut_off() {
    let lab = start(true).await;
    let key = fresh();
    lab.grant(&key, true);
    let conn = lab.login(&key, "").await.unwrap();
    let mut s = conn.tcp("127.0.0.1", lab.agent).await.unwrap();
    lab.gate.revoked.store(true, Ordering::SeqCst);
    let mut buf = [0; 1];
    let n = tokio::time::timeout(Duration::from_secs(15), s.read(&mut buf)).await.expect("cut off within seconds");
    assert!(matches!(n, Ok(0) | Err(_)));
}

#[tokio::test(flavor = "multi_thread")]
async fn password_logins_still_work_beside_the_gate() {
    let lab = start(true).await;
    assert!(lab.raw().await.authenticate_password("tester", PASSWORD).await.unwrap().success());
}
