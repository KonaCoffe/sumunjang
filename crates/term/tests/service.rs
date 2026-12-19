//! The whole service chain without SYSTEM: `service run --console` (sshd plus a helper on a pipe), then a viewer that
//! logs in over SSH and asks for the screen the way a saved session does. Needs an unlocked interactive session, so
//! it only runs with `cargo test -p term-cli --test service -- --ignored`.

#![cfg(windows)]

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use term_model::Conn;
use term_proto_ssh::Ssh;
use term_remote::wire::{Decoder, Message};
use term_session::Creds;
use serde_json::json;
use tokio::io::AsyncReadExt;

struct Kill(std::process::Child);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "captures the interactive desktop"]
async fn a_viewer_gets_the_screen_through_the_console_service_over_exec_and_over_the_tunnel() {
    let dir = tempfile::tempdir().unwrap();
    let pw = dir.path().join("pw");
    std::fs::write(&pw, "console-test-pw\n").unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let owner = std::env::var("USERNAME").unwrap();
    let _service = Kill(
        Command::new(env!("CARGO_BIN_EXE_term-cli"))
            .args(["service", "run", "--console", "--owner", &owner, "--port", &port.to_string(), "--agent-port", "7001", "--password-file"])
            .arg(&pw)
            .stderr(Stdio::inherit())
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(20);
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(Instant::now() < deadline, "the service never listened");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let conn: Conn = serde_json::from_value(json!({"protocol": "ssh", "host": "127.0.0.1", "port": port, "user": owner})).unwrap();
    let creds = Creds { password: "console-test-pw".into(), passphrase: String::new() };
    let ssh = Ssh::new(dir.path().join("known_hosts"));
    let ssh_conn = ssh.connect(&conn, &creds).await.expect("login");

    // Retry a little: the helper starts half a second after the port opens.
    for how in ["exec", "tunnel"] {
        let mut hello = None;
        for _ in 0..20 {
            let mut s: Box<dyn tokio::io::AsyncRead + Unpin + Send> = if how == "exec" {
                Box::new(ssh_conn.exec("term-cli agent").await.unwrap())
            } else {
                Box::new(ssh_conn.tcp("127.0.0.1", 7001).await.unwrap())
            };
            let mut buf = [0u8; 64];
            if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await {
                if n > 0 {
                    hello = Decoder::default().push(&buf[..n]).ok().and_then(|m| m.into_iter().next());
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        assert!(matches!(hello, Some(Message::Hello { .. })), "{how}: no Hello from the helper, got {hello:?}");
    }
}
