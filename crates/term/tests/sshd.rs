//! The built-in ssh server, in-process on a loopback port, against Sumunjang's own ssh client and a plain
//! russh client. Passwords go to a fake [`Authenticator`]; everything else is the real server.
#![cfg(windows)]

use std::sync::Arc;
use std::time::Duration;

use term_model::Conn;
use term_proto_ssh::Ssh;
use term_session::Creds;
use term_sshd::{Account, Authenticator, Config};
use russh::client::{self, AuthResult, Handle, KeyboardInteractiveAuthResponse};
use russh::keys::{Algorithm, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{ChannelMsg, MethodKind};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const PASSWORD: &str = "right horse battery";

/// Accepts the owner's password, and also an empty one, so only the server itself can refuse that.
struct Fake;

impl Authenticator for Fake {
    fn verify(&self, account: &Account, password: &str) -> bool {
        account.name == "Tester" && (password == PASSWORD || password.is_empty())
    }
}

struct Lab {
    port: u16,
    agent: u16,
    other: u16,
    dir: tempfile::TempDir,
}

/// Echoes everything back, as a stand-in for the screen-sharing agent.
async fn echo() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    port
}

async fn start() -> Lab {
    let dir = tempfile::tempdir().unwrap();
    let (agent, other) = (echo().await, echo().await);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = Config {
        port,
        agent_port: agent,
        host_key_path: dir.path().join("sshd_host_key"),
        password: None,
        agent_pipe: None,
        programs: term_sshd::Programs::Own,
        keys: None,
    };
    let owner = Account::parse("TESTBOX\\Tester");
    tokio::spawn(async move { term_sshd::serve(listener, &config, owner, Arc::new(Fake)).await });
    Lab {
        port,
        agent,
        other,
        dir,
    }
}

impl Lab {
    fn sumunjang(&self) -> Ssh {
        Ssh::new(self.dir.path().join("known_hosts"))
    }

    fn conn(&self, user: &str) -> Conn {
        serde_json::from_value(json!({
            "protocol": "ssh", "host": "127.0.0.1", "port": self.port, "user": user
        }))
        .unwrap()
    }

    async fn raw(&self) -> Handle<AnyKey> {
        let config = Arc::new(client::Config::default());
        client::connect(config, ("127.0.0.1", self.port), AnyKey)
            .await
            .unwrap()
    }

    async fn raw_logged_in(&self) -> Handle<AnyKey> {
        let mut h = self.raw().await;
        let r = h.authenticate_password("tester", PASSWORD).await.unwrap();
        assert_eq!(r, AuthResult::Success);
        h
    }
}

fn creds(password: &str) -> Creds {
    Creds {
        password: password.into(),
        passphrase: String::new(),
    }
}

struct AnyKey;

impl client::Handler for AnyKey {
    type Error = russh::Error;

    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

fn remaining(r: AuthResult) -> Vec<MethodKind> {
    match r {
        AuthResult::Failure {
            remaining_methods, ..
        } => remaining_methods.to_vec(),
        AuthResult::Success => panic!("expected a failure"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn logins_other_than_the_owner_with_the_right_password_are_refused() {
    let lab = start().await;
    let ssh = lab.sumunjang();
    let err = ssh
        .connect(&lab.conn("tester"), &creds("wrong"))
        .await
        .err()
        .expect("wrong password must fail");
    println!("PASS wrong password refused: {err}");
    let err = ssh
        .connect(&lab.conn("intruder"), &creds(PASSWORD))
        .await
        .err()
        .expect("another user must fail even with the owner's password");
    println!("PASS wrong user refused: {err}");
    for user in ["Tester", "TESTBOX\\tester", "tester@testbox"] {
        let c = ssh.connect(&lab.conn(user), &creds(PASSWORD)).await;
        assert!(c.is_ok(), "{user} with the right password: {:?}", c.err());
    }
    println!("PASS the owner logs in by bare, DOMAIN\\ and @domain names, any case");

    let mut h = lab.raw().await;
    assert_eq!(
        remaining(h.authenticate_none("tester").await.unwrap()),
        [MethodKind::Password]
    );
    println!("PASS none refused; password is the only method offered");
    assert_eq!(
        remaining(h.authenticate_password("tester", "").await.unwrap()),
        [MethodKind::Password]
    );
    println!("PASS empty password refused by the server");
    let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let r = h
        .authenticate_publickey("tester", PrivateKeyWithHashAlg::new(Arc::new(key), None))
        .await
        .unwrap();
    assert_eq!(remaining(r), [MethodKind::Password]);
    let r = h
        .authenticate_keyboard_interactive_start("tester", None)
        .await
        .unwrap();
    assert!(
        matches!(r, KeyboardInteractiveAuthResponse::Failure { .. }),
        "keyboard-interactive must be refused: {r:?}"
    );
    println!("PASS publickey and keyboard-interactive refused");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_is_dropped_after_three_wrong_passwords() {
    let lab = start().await;
    let mut h = lab.raw().await;
    let started = std::time::Instant::now();
    for _ in 0..2 {
        let left = remaining(h.authenticate_password("tester", "nope").await.unwrap());
        assert_eq!(left, [MethodKind::Password]);
    }
    let left = remaining(h.authenticate_password("tester", "nope").await.unwrap());
    assert!(
        left.is_empty(),
        "no methods after the third failure: {left:?}"
    );
    assert!(
        started.elapsed() >= Duration::from_millis(2900),
        "each failure waits about a second"
    );
    let dropped = std::time::Instant::now();
    while !h.is_closed() {
        assert!(
            dropped.elapsed() < Duration::from_secs(5),
            "the connection should close"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    println!(
        "PASS three failures in {:?}, no method left, connection closed after {:?}",
        started.elapsed(),
        dropped.elapsed()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn tunnels_reach_only_the_agent_port() {
    let lab = start().await;
    let conn = lab
        .sumunjang()
        .connect(&lab.conn("tester"), &creds(PASSWORD))
        .await
        .unwrap();

    let err = conn
        .tcp("127.0.0.1", lab.other)
        .await
        .err()
        .expect("another port must be refused");
    println!("PASS tunnel to 127.0.0.1:{} refused: {err}", lab.other);

    for host in ["127.0.0.1", "localhost"] {
        let mut s = conn.tcp(host, lab.agent).await.unwrap();
        s.write_all(b"ping").await.unwrap();
        let mut got = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got, b"ping");
    }
    println!(
        "PASS tunnels to 127.0.0.1:{0} and localhost:{0} echo",
        lab.agent
    );

    let h = lab.raw_logged_in().await;
    let refused = h.tcpip_forward("127.0.0.1", 0).await;
    assert!(
        refused.is_err(),
        "remote forwarding must be refused: {refused:?}"
    );
    println!("PASS tcpip-forward refused");
}

#[tokio::test(flavor = "multi_thread")]
async fn exec_returns_output_and_exit_status() {
    let lab = start().await;
    let h = lab.raw_logged_in().await;
    for (command, want_out, want_status) in [("echo hi", "hi", 0), ("exit 3", "", 3)] {
        let mut ch = h.channel_open_session().await.unwrap();
        ch.exec(true, command).await.unwrap();
        let (mut out, mut status) = (Vec::new(), None);
        while let Some(msg) = tokio::time::timeout(Duration::from_secs(20), ch.wait())
            .await
            .unwrap()
        {
            match msg {
                ChannelMsg::Data { data } => out.extend_from_slice(&data),
                ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
                _ => {}
            }
        }
        assert_eq!(
            String::from_utf8_lossy(&out).trim(),
            want_out,
            "output of {command:?}"
        );
        assert_eq!(status, Some(want_status), "status of {command:?}");
        println!(
            "PASS exec {command:?}: output {:?}, status {want_status}",
            String::from_utf8_lossy(&out)
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn sftp_writes_then_reads_a_file() {
    let lab = start().await;
    let conn = lab
        .sumunjang()
        .connect(&lab.conn("tester"), &creds(PASSWORD))
        .await
        .unwrap();
    let sftp = russh_sftp::client::SftpSession::new(conn.subsystem("sftp").await.unwrap())
        .await
        .unwrap();
    let home = sftp.canonicalize(".").await.unwrap();
    assert!(
        home.starts_with('/') && home.as_bytes()[2] == b':',
        "home as a client sees it: {home}"
    );

    let local = lab.dir.path().join("hello.txt");
    let remote = format!("/{}", local.display().to_string().replace('\\', "/"));
    let mut f = sftp.create(&remote).await.unwrap();
    f.write_all(b"hello from sftp").await.unwrap();
    f.shutdown().await.unwrap();
    drop(f);
    assert_eq!(sftp.read(&remote).await.unwrap(), b"hello from sftp");
    assert_eq!(std::fs::read(&local).unwrap(), b"hello from sftp");
    let backslashed = local.display().to_string();
    assert_eq!(sftp.read(&backslashed).await.unwrap(), b"hello from sftp");

    let folder = format!(
        "/{}/sub",
        lab.dir.path().display().to_string().replace('\\', "/")
    );
    sftp.create_dir(&folder).await.unwrap();
    let names: Vec<String> = sftp
        .read_dir(format!(
            "/{}",
            lab.dir.path().display().to_string().replace('\\', "/")
        ))
        .await
        .unwrap()
        .map(|e| e.file_name())
        .collect();
    assert!(
        names.contains(&"hello.txt".to_owned()) && names.contains(&"sub".to_owned()),
        "{names:?}"
    );
    sftp.remove_dir(&folder).await.unwrap();
    sftp.remove_file(&remote).await.unwrap();
    assert!(!local.exists());
    println!(
        "PASS sftp: home {home}, write, read by / and \\ paths, mkdir, readdir, rmdir, remove"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pty_shell_runs_a_command_and_exits() {
    let lab = start().await;
    let h = lab.raw_logged_in().await;
    let mut ch = h.channel_open_session().await.unwrap();
    ch.request_pty(true, "xterm-256color", 100, 30, 0, 0, &[])
        .await
        .unwrap();
    ch.request_shell(true).await.unwrap();
    ch.window_change(120, 40, 0, 0).await.unwrap();
    ch.data(&b"echo sumunjang-$(1+1)-ok\r\n"[..]).await.unwrap();
    let mut screen = String::new();
    let mut sent_exit = false;
    let mut status = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        let Ok(msg) = tokio::time::timeout_at(deadline, ch.wait()).await else {
            panic!("shell did not finish; screen so far: {screen:?}");
        };
        match msg {
            Some(ChannelMsg::Data { data }) => {
                screen.push_str(&String::from_utf8_lossy(&data));
                if !sent_exit && screen.contains("sumunjang-2-ok") {
                    ch.data(&b"exit\r\n"[..]).await.unwrap();
                    sent_exit = true;
                }
            }
            Some(ChannelMsg::ExitStatus { exit_status }) => status = Some(exit_status),
            Some(_) => {}
            None => break,
        }
    }
    assert!(
        screen.contains("sumunjang-2-ok"),
        "the command ran in the shell: {screen:?}"
    );
    assert_eq!(status, Some(0), "exit ends the shell with status 0");
    println!(
        "PASS ConPTY shell ran a command and exited with 0 ({} bytes of screen)",
        screen.len()
    );
}

/// Writes `hello` the moment a viewer connects and then waits, as the screen-sharing agent does.
async fn talker(hello: &'static [u8]) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let _ = s.write_all(hello).await;
                let mut sink = [0u8; 64];
                while matches!(s.read(&mut sink).await, Ok(n) if n > 0) {}
            });
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_that_speaks_first_reaches_the_client() {
    let dir = tempfile::tempdir().unwrap();
    let agent = talker(b"hello-from-agent").await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = Config {
        port,
        agent_port: agent,
        host_key_path: dir.path().join("sshd_host_key"),
        password: None,
        agent_pipe: None,
        programs: term_sshd::Programs::Own,
        keys: None,
    };
    let owner = Account::parse(r"TESTBOX\Tester");
    tokio::spawn(async move { term_sshd::serve(listener, &config, owner, Arc::new(Fake)).await });
    let conn: Conn = serde_json::from_value(json!({
        "protocol": "ssh", "host": "127.0.0.1", "port": port, "user": "tester"
    }))
    .unwrap();
    let ssh = Ssh::new(dir.path().join("known_hosts"));
    let ssh_conn = ssh.connect(&conn, &creds(PASSWORD)).await.unwrap();
    let mut s = ssh_conn.tcp("127.0.0.1", agent).await.unwrap();
    let mut got = [0u8; 16];
    tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut got))
        .await
        .expect("the agent's first bytes never arrived")
        .unwrap();
    assert_eq!(&got, b"hello-from-agent");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_compressed_connection_carries_an_agent_that_speaks_first() {
    let dir = tempfile::tempdir().unwrap();
    let agent = talker(b"hello-from-agent").await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = Config {
        port,
        agent_port: agent,
        host_key_path: dir.path().join("sshd_host_key"),
        password: None,
        agent_pipe: None,
        programs: term_sshd::Programs::Own,
        keys: None,
    };
    let owner = Account::parse(r"TESTBOX\Tester");
    tokio::spawn(async move { term_sshd::serve(listener, &config, owner, Arc::new(Fake)).await });
    let conn: Conn = serde_json::from_value(json!({
        "protocol": "ssh", "host": "127.0.0.1", "port": port, "user": "tester",
        "options": {"compression": true, "keepAlive": 5}
    }))
    .unwrap();
    let ssh = Ssh::new(dir.path().join("known_hosts"));
    let ssh_conn = ssh.connect(&conn, &creds(PASSWORD)).await.unwrap();
    let mut s = ssh_conn.tcp("127.0.0.1", agent).await.unwrap();
    let mut got = [0u8; 16];
    tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut got))
        .await
        .expect("the agent's first bytes never arrived over a compressed connection")
        .unwrap();
    assert_eq!(&got, b"hello-from-agent");
}

/// What the SYSTEM service runs: the desktop tunnel goes to a named pipe, and programs are refused.
#[tokio::test(flavor = "multi_thread")]
async fn desktop_only_mode_tunnels_to_a_pipe_and_refuses_programs() {
    use tokio::net::windows::named_pipe::ServerOptions;
    let name = format!("sumunjang-test-{}", std::process::id());
    let path = term_sshd::service::pipe_path(&name);
    let mut pipe = ServerOptions::new().first_pipe_instance(true).create(&path).unwrap();
    tokio::spawn(async move {
        pipe.connect().await.unwrap();
        pipe.write_all(b"hello-from-pipe").await.unwrap();
        let mut got = [0u8; 4];
        pipe.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ping");
    });

    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = Config {
        port,
        agent_port: 7001,
        host_key_path: dir.path().join("sshd_host_key"),
        password: None,
        agent_pipe: Some(name),
        programs: term_sshd::Programs::Refused,
        keys: None,
    };
    let owner = Account::parse(r"TESTBOX\Tester");
    tokio::spawn(async move { term_sshd::serve(listener, &config, owner, Arc::new(Fake)).await });

    let conn: Conn = serde_json::from_value(json!({
        "protocol": "ssh", "host": "127.0.0.1", "port": port, "user": "tester"
    }))
    .unwrap();
    let ssh = Ssh::new(dir.path().join("known_hosts"));
    let ssh_conn = ssh.connect(&conn, &creds(PASSWORD)).await.unwrap();
    // The viewer still asks for the agent's loopback port; the server answers from the pipe.
    let mut s = ssh_conn.tcp("127.0.0.1", 7001).await.unwrap();
    let mut got = [0u8; 15];
    tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut got)).await.expect("no bytes from the pipe").unwrap();
    assert_eq!(&got, b"hello-from-pipe");
    s.write_all(b"ping").await.unwrap();

    // The default `term-cli agent` exec is answered from the pipe too, so a session saved with agentPort 0 works.
    let mut second = ServerOptions::new().create(&path).unwrap();
    tokio::spawn(async move {
        second.connect().await.unwrap();
        second.write_all(b"hello-by-exec").await.unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
    });
    let mut exec = ssh_conn.exec("term-cli agent").await.unwrap();
    let mut got = [0u8; 13];
    tokio::time::timeout(Duration::from_secs(10), exec.read_exact(&mut got)).await.expect("no bytes from the pipe over exec").unwrap();
    assert_eq!(&got, b"hello-by-exec");

    // A plain russh login: shell, exec and sftp are all refused, never run.
    let mut raw = client::connect(Arc::new(client::Config::default()), ("127.0.0.1", port), AnyKey).await.unwrap();
    assert_eq!(raw.authenticate_password("tester", PASSWORD).await.unwrap(), AuthResult::Success);
    for what in ["exec", "shell", "sftp"] {
        let mut ch = raw.channel_open_session().await.unwrap();
        match what {
            "exec" => ch.exec(true, "echo hi").await.unwrap(),
            "shell" => ch.request_shell(true).await.unwrap(),
            _ => ch.request_subsystem(true, "sftp").await.unwrap(),
        }
        let reply = tokio::time::timeout(Duration::from_secs(10), ch.wait()).await.unwrap();
        assert!(matches!(reply, Some(ChannelMsg::Failure)), "{what} was not refused: {reply:?}");
    }
}
