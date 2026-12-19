//! The ssh, sftp and ftp options against real servers in Docker. Runs only with `SUMUNJANG_DOCKER=1`.
//!
//! Two sshd containers from `tests/docker/sshd-fwd` (tag sumunjang-rs-sshd-fwd) share a network this
//! test creates: `jump` is published on loopback, `target` is reachable only through it. An echo
//! container on the same network is the far end of the forwards. Everything is created under one
//! unique suffix and removed by name when the test ends, also on failure.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream as StdTcpStream;
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use data_encoding::BASE64;
use term_model::Conn;
use term_proto_sftp::Sftp;
use term_proto_ssh::Ssh;
use term_session::{Creds, Fs, OpenError, Opener, Size, Stream};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const IMAGE: &str = "sumunjang-rs-sshd-fwd";
const FTP_IMAGE: &str = "sumunjang-rs-ftp-vsftpd";
const BIN: &str = env!("CARGO_BIN_EXE_term-cli");
const SIZE: Size = Size { cols: 80, rows: 24 };

fn docker(args: &[&str]) -> String {
    let out = Command::new("docker")
        .args(args)
        .output()
        .expect("docker on PATH");
    assert!(
        out.status.success(),
        "docker {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn docker_ok(args: &[&str]) -> bool {
    Command::new("docker")
        .args(args)
        .output()
        .is_ok_and(|o| o.status.success())
}

fn wait(what: &str, ready: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(90);
    while !ready() {
        assert!(Instant::now() < deadline, "{what} never became ready");
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn published(name: &str, port: &str) -> u16 {
    let mapping = docker(&["port", name, port]);
    mapping
        .lines()
        .next()
        .unwrap()
        .rsplit(':')
        .next()
        .unwrap()
        .parse()
        .unwrap()
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// The containers and the network, removed by name on drop.
struct Lab {
    net: String,
    jump: String,
    target: String,
    echo: String,
    ftp: String,
    jump_port: u16,
    keys: tempfile::TempDir,
}

impl Drop for Lab {
    fn drop(&mut self) {
        for c in [&self.jump, &self.target, &self.echo, &self.ftp] {
            let _ = Command::new("docker").args(["rm", "-f", c]).output();
        }
        let _ = Command::new("docker")
            .args(["network", "rm", &self.net])
            .output();
    }
}

impl Lab {
    fn start() -> Lab {
        let here = env!("CARGO_MANIFEST_DIR");
        docker(&[
            "build",
            "-q",
            "-t",
            IMAGE,
            &format!("{here}/../tests/docker/sshd-fwd"),
        ]);
        let tag = format!(
            "{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis()
                % 1_000_000
        );
        let lab = Lab {
            net: format!("sumunjang-rs-opt-net-{tag}"),
            jump: format!("sumunjang-rs-opt-jump-{tag}"),
            target: format!("sumunjang-rs-opt-target-{tag}"),
            echo: format!("sumunjang-rs-opt-echo-{tag}"),
            ftp: format!("sumunjang-rs-opt-ftp-{tag}"),
            jump_port: 0,
            keys: tempfile::tempdir().unwrap(),
        };
        docker(&["network", "create", &lab.net]);
        let sshd = |name: &str, alias: &str, publish: bool| {
            let mut args = vec!["run", "-d", "--name", name, "--network", &lab.net];
            args.extend(["--network-alias", alias]);
            if publish {
                args.extend(["-p", "127.0.0.1::2222"]);
            }
            args.extend([
                "-e",
                "PUID=1000",
                "-e",
                "PGID=1000",
                "-e",
                "PASSWORD_ACCESS=true",
                "-e",
                "USER_NAME=tester",
                "-e",
                "USER_PASSWORD=pw123",
                "-e",
                "SUDO_ACCESS=false",
                IMAGE,
            ]);
            docker(&args);
        };
        sshd(&lab.jump, "jump", true);
        sshd(&lab.target, "target", false);
        docker(&[
            "run",
            "-d",
            "--name",
            &lab.echo,
            "--network",
            &lab.net,
            "--network-alias",
            "echo",
            "alpine:3.20",
            "nc",
            "-lk",
            "-p",
            "7000",
            "-e",
            "/bin/cat",
        ]);

        let key = lab.keys.path().join("id_plain");
        let ok = Command::new("ssh-keygen")
            .args([
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                "mesh-agent-test",
                "-f",
            ])
            .arg(&key)
            .stdin(Stdio::null())
            .status()
            .expect("ssh-keygen on PATH");
        assert!(ok.success());
        for c in [&lab.jump, &lab.target] {
            wait(c, || {
                docker_ok(&["exec", c, "test", "-f", "/config/sshd/sshd_config"])
            });
            let pubkey = key.with_extension("pub");
            docker(&[
                "cp",
                pubkey.to_str().unwrap(),
                &format!("{c}:/config/.ssh/authorized_keys"),
            ]);
            docker(&[
                "exec",
                c,
                "sh",
                "-c",
                "chown 1000:1000 /config/.ssh/authorized_keys && chmod 600 /config/.ssh/authorized_keys",
            ]);
            docker(&["restart", c]);
        }
        let mut lab = lab;
        lab.jump_port = published(&lab.jump, "2222/tcp");
        let port = lab.jump_port;
        wait("jump sshd", || speaks_ssh(port));
        let target = lab.target.clone();
        wait("target sshd", || {
            docker_ok(&["exec", &target, "nc", "-z", "127.0.0.1", "2222"])
        });
        lab
    }

    fn key(&self) -> String {
        self.keys
            .path()
            .join("id_plain")
            .to_str()
            .unwrap()
            .to_owned()
    }

    fn jump_conn(&self, options: Value) -> Conn {
        conn("ssh", "127.0.0.1", self.jump_port, options)
    }

    fn log_lines(&self) -> Vec<String> {
        docker(&["exec", &self.jump, "cat", "/config/logs/openssh/current"])
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn log_since(&self, mark: usize) -> String {
        self.log_lines()[mark..].join("\n")
    }
}

fn speaks_ssh(port: u16) -> bool {
    let Ok(mut c) = StdTcpStream::connect(("127.0.0.1", port)) else {
        return false;
    };
    c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut banner = [0u8; 4];
    c.read_exact(&mut banner).is_ok() && &banner == b"SSH-"
}

fn conn(protocol: &str, host: &str, port: u16, options: Value) -> Conn {
    serde_json::from_value(json!({
        "protocol": protocol, "host": host, "port": port, "user": "tester", "options": options
    }))
    .unwrap()
}

fn pw() -> Creds {
    Creds {
        password: "pw123".into(),
        passphrase: String::new(),
    }
}

async fn read_until(st: &mut Stream, want: &str) -> String {
    let mut seen = String::new();
    let mut buf = vec![0u8; 64 * 1024];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while !seen.contains(want) {
        let n = tokio::time::timeout_at(deadline, st.output.read(&mut buf))
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for {want:?}, saw {:?}", tail(&seen)))
            .unwrap();
        assert!(
            n > 0,
            "session ended before {want:?}, saw {:?}",
            tail(&seen)
        );
        seen.push_str(&String::from_utf8_lossy(&buf[..n]));
    }
    seen
}

fn tail(s: &str) -> &str {
    let mut i = s.len().saturating_sub(400);
    while !s.is_char_boundary(i) {
        i += 1;
    }
    &s[i..]
}

async fn ends_within(st: &mut Stream, limit: Duration) -> bool {
    let mut rest = Vec::new();
    tokio::time::timeout(limit, st.output.read_to_end(&mut rest))
        .await
        .is_ok()
}

fn payload(n: usize) -> Vec<u8> {
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut b: Vec<u8> = (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect();
    b[..6].copy_from_slice(b"\r\n\x00\xff\r\n");
    b
}

async fn echo_roundtrip(s: TcpStream, n: usize) {
    let data = payload(n);
    let (mut r, mut w) = s.into_split();
    let sent = data.clone();
    let writer = tokio::spawn(async move { w.write_all(&sent).await.map(|()| w) });
    let mut got = vec![0u8; n];
    tokio::time::timeout(Duration::from_secs(30), r.read_exact(&mut got))
        .await
        .expect("echo timed out")
        .unwrap();
    let _w = writer.await.unwrap().unwrap();
    assert!(got == data, "echoed bytes differ");
}

async fn host_key_checks(lab: &Lab) {
    let dir = tempfile::tempdir().unwrap();
    let kh = dir.path().join("known_hosts");
    let ssh = Ssh::new(&kh);
    let err = ssh
        .open(
            &lab.jump_conn(json!({"hostKeyCheck": "strict"})),
            &pw(),
            SIZE,
        )
        .await
        .err()
        .expect("strict accepted an unknown host");
    assert_eq!(
        err.to_string(),
        format!(
            "host key for [127.0.0.1]:{} is not in {} and hostKeyCheck is strict",
            lab.jump_port,
            kh.display()
        )
    );
    assert!(!kh.exists(), "strict wrote known_hosts");
    println!("PASS hostKeyCheck strict: unknown host refused, nothing written: {err}");

    let mut st = ssh
        .open(&lab.jump_conn(json!({"hostKeyCheck": "off"})), &pw(), SIZE)
        .await
        .unwrap();
    st.control.write(b"echo off-$((6*7))\n").await.unwrap();
    read_until(&mut st, "off-42").await;
    st.control.close().await;
    assert!(!kh.exists(), "off wrote known_hosts");
    let forged = dir.path().join("forged");
    let line = format!(
        "[127.0.0.1]:{} {}",
        lab.jump_port,
        std::fs::read_to_string(format!("{}.pub", lab.key()))
            .unwrap()
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ")
    );
    std::fs::write(&forged, format!("{line}\n")).unwrap();
    let st = Ssh::new(&forged)
        .open(&lab.jump_conn(json!({"hostKeyCheck": "off"})), &pw(), SIZE)
        .await
        .unwrap();
    st.control.close().await;
    assert_eq!(
        std::fs::read_to_string(&forged).unwrap(),
        format!("{line}\n")
    );
    println!("PASS hostKeyCheck off: unknown and mismatched keys accepted, nothing written");

    let st = ssh
        .open(&lab.jump_conn(json!({})), &pw(), SIZE)
        .await
        .unwrap();
    st.control.close().await;
    let text = std::fs::read_to_string(&kh).unwrap();
    assert_eq!(text.lines().count(), 1, "{text}");
    let st = ssh
        .open(
            &lab.jump_conn(json!({"hostKeyCheck": "strict"})),
            &pw(),
            SIZE,
        )
        .await
        .unwrap();
    st.control.close().await;
    assert_eq!(std::fs::read_to_string(&kh).unwrap(), text);
    println!("PASS hostKeyCheck tofu records the host, then strict accepts it unchanged");
}

async fn keepalive_checks(lab: &Lab) {
    let dir = tempfile::tempdir().unwrap();
    let ssh = Ssh::new(dir.path().join("known_hosts"));
    let count = |since: &str| since.matches("keepalive@openssh.com").count();

    let mark = lab.log_lines().len();
    let st = ssh
        .open(&lab.jump_conn(json!({"keepAlive": 0})), &pw(), SIZE)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(3500)).await;
    let off = count(&lab.log_since(mark));
    assert_eq!(off, 0, "keepAlive 0 sent keepalives");
    st.control.close().await;

    let mark = lab.log_lines().len();
    let mut alive = ssh
        .open(&lab.jump_conn(json!({"keepAlive": 1})), &pw(), SIZE)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(3500)).await;
    let on = count(&lab.log_since(mark));
    assert!(
        on >= 2,
        "sshd logged {on} keepalives in 3.5s at keepAlive 1"
    );
    println!("PASS keepAlive: sshd logged {on} keepalive@openssh.com in 3.5s at 1s, {off} at 0");

    let mut silent = ssh
        .open(&lab.jump_conn(json!({"keepAlive": 0})), &pw(), SIZE)
        .await
        .unwrap();
    docker(&["pause", &lab.jump]);
    let started = Instant::now();
    let detected = ends_within(&mut alive, Duration::from_secs(15)).await;
    let took = started.elapsed();
    let silent_ended = ends_within(&mut silent, Duration::from_secs(1)).await;
    docker(&["unpause", &lab.jump]);
    assert!(
        detected,
        "keepAlive 1 did not notice a frozen server in 15s"
    );
    assert!(!silent_ended, "keepAlive 0 session ended on its own");
    silent.control.close().await;
    println!(
        "PASS keepAlive: frozen server ends the session after {:.1}s; with keepAlive 0 it stays open",
        took.as_secs_f64()
    );
}

/// Relays one connection to `target` and counts the bytes the server sends.
async fn counting_relay(target: u16) -> (u16, Arc<AtomicU64>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let down = Arc::new(AtomicU64::new(0));
    let counter = down.clone();
    tokio::spawn(async move {
        let (client, _) = l.accept().await.unwrap();
        let server = TcpStream::connect(("127.0.0.1", target)).await.unwrap();
        let (mut cr, mut cw) = client.into_split();
        let (mut sr, mut sw) = server.into_split();
        let up = async { tokio::io::copy(&mut cr, &mut sw).await };
        let downstream = async {
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let n = sr.read(&mut buf).await?;
                if n == 0 {
                    return std::io::Result::Ok(());
                }
                counter.fetch_add(n as u64, Ordering::Relaxed);
                cw.write_all(&buf[..n]).await?;
            }
        };
        let _ = tokio::join!(up, downstream);
    });
    (port, down)
}

async fn compressed_download(lab: &Lab, compression: bool) -> u64 {
    let (port, down) = counting_relay(lab.jump_port).await;
    let dir = tempfile::tempdir().unwrap();
    let ssh = Ssh::new(dir.path().join("known_hosts"));
    let c = conn(
        "ssh",
        "127.0.0.1",
        port,
        json!({"compression": compression}),
    );
    let mut st = ssh.open(&c, &pw(), SIZE).await.unwrap();
    let before = down.load(Ordering::Relaxed);
    st.control
        .write(b"yes sumunjang-compression-line | head -n 100000; echo done-$((6*7))\n")
        .await
        .unwrap();
    let out = read_until(&mut st, "done-42").await;
    assert!(out.matches("sumunjang-compression-line").count() >= 99_000);
    let wire = down.load(Ordering::Relaxed) - before;
    st.control.close().await;
    wire
}

async fn compression_checks(lab: &Lab) {
    let mark = lab.log_lines().len();
    let zipped = compressed_download(lab, true).await;
    let log = lab.log_since(mark);
    assert!(
        log.contains("compression: zlib@openssh.com"),
        "sshd did not log zlib@openssh.com"
    );
    let mark = lab.log_lines().len();
    let plain = compressed_download(lab, false).await;
    assert!(!lab.log_since(mark).contains("compression: zlib"));
    assert!(
        zipped * 5 < plain,
        "compressed {zipped} B vs plain {plain} B"
    );
    println!(
        "PASS compression: sshd negotiated zlib@openssh.com; 2.3 MB of output cost {zipped} B on the wire compressed, {plain} B plain"
    );
}

async fn startup_command_checks(lab: &Lab) {
    let dir = tempfile::tempdir().unwrap();
    let ssh = Ssh::new(dir.path().join("known_hosts"));
    let c = lab.jump_conn(json!({"startupCommand": "export SUMUNJANG_STARTED=yes-$((6*7))"}));
    let mut st = ssh.open(&c, &pw(), SIZE).await.unwrap();
    st.control
        .write(b"echo got-$SUMUNJANG_STARTED\n")
        .await
        .unwrap();
    read_until(&mut st, "got-yes-42").await;
    st.control.close().await;
    println!("PASS startupCommand: ran in the shell before the first typed line");
}

async fn jump_checks(lab: &Lab) {
    let dir = tempfile::tempdir().unwrap();
    let kh = dir.path().join("known_hosts");
    let ssh = Ssh::new(&kh);
    let jump = format!("127.0.0.1:{}", lab.jump_port);
    let target_host = docker(&["exec", &lab.target, "cat", "/etc/hostname"]);
    let jump_host = docker(&["exec", &lab.jump, "cat", "/etc/hostname"]);
    assert_ne!(target_host, jump_host);

    let c = conn("ssh", "target", 2222, json!({"jumpHost": jump}));
    let mut st = ssh.open(&c, &pw(), SIZE).await.unwrap();
    st.control
        .write(b"echo on-$(cat /etc/hostname)\n")
        .await
        .unwrap();
    read_until(&mut st, &format!("on-{target_host}")).await;
    st.control.close().await;
    let text = std::fs::read_to_string(&kh).unwrap();
    assert!(
        text.contains(&format!("[127.0.0.1]:{} ", lab.jump_port))
            && text.contains("[target]:2222 "),
        "known_hosts has the jump host and the target: {text}"
    );
    println!(
        "PASS jumpHost: shell on the unpublished target via {jump}; known_hosts has both hosts"
    );

    let mut kc = conn("ssh", "target", 2222, json!({"jumpHost": jump}));
    kc.key_file = lab.key();
    let mut st = ssh.open(&kc, &Creds::default(), SIZE).await.unwrap();
    st.control
        .write(b"echo key-$(cat /etc/hostname)\n")
        .await
        .unwrap();
    read_until(&mut st, &format!("key-{target_host}")).await;
    st.control.close().await;
    println!("PASS jumpHost: the key file authenticates on both hops");

    let sc = conn("sftp", "target", 2222, json!({"jumpHost": jump}));
    let fs = Sftp::new(ssh.clone()).open_sftp(&sc, &pw()).await.unwrap();
    assert_eq!(fs.home().await.unwrap(), "/config");
    let names: Vec<String> = fs
        .list("/config")
        .await
        .unwrap()
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert!(names.iter().any(|n| n == "sshd"), "{names:?}");
    fs.close().await;
    println!("PASS jumpHost: sftp through the jump host lists /config on the target");

    let wrong = format!("nobody@127.0.0.1:{}", lab.jump_port);
    let err = ssh
        .open(
            &conn("ssh", "target", 2222, json!({"jumpHost": wrong})),
            &pw(),
            SIZE,
        )
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(
        err.starts_with(&format!(
            "jump host {wrong}: unable to authenticate as \"nobody\""
        )),
        "{err}"
    );
    println!("PASS jumpHost: wrong jump credentials -> {err}");

    let strict_dir = tempfile::tempdir().unwrap();
    let strict_kh = strict_dir.path().join("known_hosts");
    let err = Ssh::new(&strict_kh)
        .open(
            &conn(
                "ssh",
                "target",
                2222,
                json!({"jumpHost": jump, "hostKeyCheck": "strict"}),
            ),
            &pw(),
            SIZE,
        )
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(
        err.starts_with(&format!(
            "jump host tester@{jump}: host key for [127.0.0.1]:{} is not in",
            lab.jump_port
        )),
        "{err}"
    );
    assert!(!strict_kh.exists());
    println!("PASS jumpHost: hostKeyCheck applies to the jump host -> {err}");

    let err = ssh
        .open(
            &conn("ssh", "nothere", 2222, json!({"jumpHost": jump})),
            &pw(),
            SIZE,
        )
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(
        err.starts_with(&format!(
            "jump host tester@{jump}: cannot reach nothere:2222"
        )),
        "{err}"
    );
    println!("PASS jumpHost: unreachable target -> {err}");
}

async fn forward_checks(lab: &Lab) {
    let dir = tempfile::tempdir().unwrap();
    let ssh = Ssh::new(dir.path().join("known_hosts"));

    let (local, socks) = (free_port(), free_port());
    let c = lab.jump_conn(json!({"forwards": format!("L:{local}:echo:7000\nD:{socks}\n")}));
    let mut st = ssh.open(&c, &pw(), SIZE).await.unwrap();
    for _ in 0..2 {
        echo_roundtrip(
            TcpStream::connect(("127.0.0.1", local)).await.unwrap(),
            1_000_000,
        )
        .await;
    }
    println!("PASS forwards L: 127.0.0.1:{local} -> echo:7000, two 1 MB connections byte-exact");

    let mut s = TcpStream::connect(("127.0.0.1", socks)).await.unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut greet = [0u8; 2];
    s.read_exact(&mut greet).await.unwrap();
    assert_eq!(greet, [5, 0]);
    let mut req = vec![5, 1, 0, 3, 4];
    req.extend_from_slice(b"echo");
    req.extend_from_slice(&7000u16.to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut reply = [0u8; 10];
    s.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[..2], [5, 0], "{reply:?}");
    echo_roundtrip(s, 200_000).await;
    println!("PASS forwards D: SOCKS5 CONNECT echo:7000 via 127.0.0.1:{socks}, 200 kB byte-exact");

    st.control.close().await;
    assert!(ends_within(&mut st, Duration::from_secs(10)).await);
    let mut refused = false;
    for _ in 0..20 {
        if TcpStream::connect(("127.0.0.1", local)).await.is_err()
            && TcpStream::connect(("127.0.0.1", socks)).await.is_err()
        {
            refused = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(refused, "listeners still accept after the session closed");
    println!("PASS forwards: both listeners stop when the session closes");

    let back = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let back_port = back.local_addr().unwrap().port();
    let served = tokio::spawn(async move {
        let (mut s, _) = back.accept().await.unwrap();
        let mut buf = [0u8; 4];
        s.read_exact(&mut buf).await.unwrap();
        s.write_all(format!("pong-{}\n", String::from_utf8_lossy(&buf)).as_bytes())
            .await
            .unwrap();
        s.shutdown().await.unwrap();
    });
    let c = lab.jump_conn(json!({"forwards": format!("R:9000:127.0.0.1:{back_port}")}));
    let st = ssh.open(&c, &pw(), SIZE).await.unwrap();
    let jump = lab.jump.clone();
    let out = tokio::task::spawn_blocking(move || {
        docker(&[
            "exec",
            &jump,
            "sh",
            "-c",
            "printf ping | nc -w 5 127.0.0.1 9000",
        ])
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(10), served)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(out, "pong-ping");
    st.control.close().await;
    println!("PASS forwards R: nc on the server's port 9000 reached 127.0.0.1:{back_port} here");

    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let taken = held.local_addr().unwrap().port();
    let err = ssh
        .open(
            &lab.jump_conn(json!({"forwards": format!("D:{}\nL:{taken}:echo:7000", free_port())})),
            &pw(),
            SIZE,
        )
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(
        err.starts_with(&format!(
            "forward line 2 (L:{taken}:echo:7000): listen on 127.0.0.1:{taken}: "
        )),
        "{err}"
    );
    println!("PASS forwards: a taken port fails the connect -> {err}");

    let err = ssh
        .open(
            &lab.jump_conn(json!({"forwards": "L:8080:echo:7000\nL:8081"})),
            &pw(),
            SIZE,
        )
        .await
        .err()
        .unwrap();
    assert_eq!(
        err,
        OpenError::Failed(
            "forwards line 2: \"L:8081\" is not L:port:host:port, R:port:host:port or D:port"
                .into()
        )
    );
    println!("PASS forwards: a malformed line fails the connect -> {err}");
}

#[cfg(windows)]
mod agent {
    use russh::keys::agent::client::AgentClient;
    use russh::keys::agent::server::{Agent, serve};
    use russh::keys::{HashAlg, load_secret_key};
    use tokio::net::windows::named_pipe::ServerOptions;

    #[derive(Clone)]
    struct TestAgent;
    impl Agent for TestAgent {}

    /// russh's agent server on a private pipe, holding `key`. Returns the pipe and the key's
    /// fingerprint as `ssh-add -l` prints it.
    pub async fn start(key: &str) -> (String, String) {
        let name = format!(r"\\.\pipe\sumunjang-rs-test-agent-{}", std::process::id());
        let first = ServerOptions::new()
            .first_pipe_instance(true)
            .create(&name)
            .unwrap();
        let n = name.clone();
        let conns = futures_util::stream::unfold(first, move |server| {
            let n = n.clone();
            async move {
                let r = server.connect().await.map(|_| server);
                let next = ServerOptions::new().create(&n).ok()?;
                Some((r, next))
            }
        });
        tokio::spawn(serve(Box::pin(conns), TestAgent));
        let k = load_secret_key(key, None).unwrap();
        let mut client = AgentClient::connect_named_pipe(&name).await.unwrap();
        client.add_identity(&k, &[]).await.unwrap();
        assert_eq!(client.request_identities().await.unwrap().len(), 1);
        let fp = k.public_key().fingerprint(HashAlg::Sha256).to_string();
        (name, fp)
    }
}

/// `term-cli serve` as the UI spawns it.
struct Serve {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: mpsc::Receiver<Value>,
    next: u64,
    events: Vec<Value>,
}

impl Serve {
    fn start(config: &Path, env: &[(&str, &str)]) -> Serve {
        let mut cmd = Command::new(BIN);
        cmd.arg("serve")
            .env("SUMUNJANG_TERM_CONFIG", config)
            .env_remove("SSH_AUTH_SOCK")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        for (k, v) in env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().unwrap();
        let stdin = child.stdin.take();
        let out = BufReader::new(child.stdout.take().unwrap());
        let (tx, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in out.lines().map_while(Result::ok) {
                if tx.send(serde_json::from_str(&line).unwrap()).is_err() {
                    break;
                }
            }
        });
        Serve {
            child,
            stdin,
            lines,
            next: 0,
            events: vec![],
        }
    }

    fn call(&mut self, method: &str, params: Value) -> Value {
        self.next += 1;
        let line = json!({"id": self.next, "method": method, "params": params}).to_string();
        let stdin = self.stdin.as_mut().unwrap();
        writeln!(stdin, "{line}").unwrap();
        stdin.flush().unwrap();
        loop {
            let m = self
                .lines
                .recv_timeout(Duration::from_secs(30))
                .expect("serve went quiet");
            if m.get("event").is_some() {
                self.events.push(m);
                continue;
            }
            assert_eq!(m["id"], self.next, "{m}");
            return m;
        }
    }

    fn ok(&mut self, method: &str, params: Value) -> Value {
        let r = self.call(method, params);
        assert!(r.get("error").is_none(), "{method}: {r}");
        r["result"].clone()
    }

    fn add(&mut self, conn: Value) -> String {
        let node = self.ok(
            "tree.add",
            json!({"parentId": "root", "node": {"name": "n", "kind": "session", "conn": conn}}),
        );
        node["id"].as_str().unwrap().to_owned()
    }

    fn output_until(&mut self, sid: &str, want: &str) -> String {
        let mut seen = String::new();
        while !seen.contains(want) {
            let e = if self.events.is_empty() {
                self.lines
                    .recv_timeout(Duration::from_secs(30))
                    .unwrap_or_else(|_| panic!("no {want:?}, saw {seen:?}"))
            } else {
                self.events.remove(0)
            };
            if e["sid"] != sid {
                continue;
            }
            assert_eq!(e["event"], "session.data", "ended before {want:?}: {e}");
            let data = BASE64
                .decode(e["data"].as_str().unwrap().as_bytes())
                .unwrap();
            seen.push_str(&String::from_utf8_lossy(&data));
        }
        seen
    }

    fn write(&mut self, sid: &str, text: &str) {
        self.ok(
            "session.write",
            json!({"sid": sid, "data": BASE64.encode(text.as_bytes())}),
        );
    }
}

impl Drop for Serve {
    fn drop(&mut self) {
        drop(self.stdin.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn ssh_node(lab: &Lab, options: Value) -> Value {
    json!({"protocol": "ssh", "host": "127.0.0.1", "port": lab.jump_port, "user": "tester", "options": options})
}

#[cfg(windows)]
fn agent_checks(lab: &Lab, rt: &tokio::runtime::Runtime) {
    let (pipe, fingerprint) = rt.block_on(agent::start(&lab.key()));
    let cfg = tempfile::tempdir().unwrap();
    let mut s = Serve::start(cfg.path(), &[("SSH_AUTH_SOCK", &pipe)]);
    let id = s.add(ssh_node(lab, json!({"agentForwarding": true})));
    let sid = s.ok("session.open", json!({"nodeId": id, "password": "pw123"}))["sid"]
        .as_str()
        .unwrap()
        .to_owned();
    s.write(&sid, "ssh-add -l\n");
    s.output_until(&sid, &fingerprint);
    println!(
        "PASS agentForwarding: ssh-add -l on the server lists {fingerprint} from the local agent"
    );

    let off = s.add(ssh_node(lab, json!({})));
    let sid = s.ok("session.open", json!({"nodeId": off, "password": "pw123"}))["sid"]
        .as_str()
        .unwrap()
        .to_owned();
    s.write(&sid, "ssh-add -l; echo rc-$?\n");
    let out = s.output_until(&sid, "rc-2");
    assert!(
        out.contains("Could not open a connection to your authentication agent"),
        "{out}"
    );
    println!("PASS agentForwarding off: the server sees no agent (ssh-add -l exits 2)");
    drop(s);

    let mut s = Serve::start(
        cfg.path(),
        &[("SSH_AUTH_SOCK", r"\\.\pipe\sumunjang-rs-no-such-agent")],
    );
    let id = s.add(ssh_node(lab, json!({"agentForwarding": true})));
    let r = s.call("session.open", json!({"nodeId": id, "password": "pw123"}));
    let err = r["error"].as_str().unwrap();
    assert!(
        err.starts_with(
            r"agentForwarding is on but no SSH agent is reachable (\\.\pipe\sumunjang-rs-no-such-agent: "
        ),
        "{err}"
    );
    println!("PASS agentForwarding with no agent fails the connect -> {err}");
}

/// `initialRemoteDir` through `fs.open`, for sftp here and ftp in [`ftp_start_dir_checks`].
fn sftp_start_dir_checks(lab: &Lab) {
    let cfg = tempfile::tempdir().unwrap();
    let mut s = Serve::start(cfg.path(), &[]);
    let node = |dir: &str| {
        json!({"protocol": "sftp", "host": "127.0.0.1", "port": lab.jump_port, "user": "tester",
               "options": {"initialRemoteDir": dir}})
    };
    for (dir, home) in [("/config/logs", "/config/logs"), ("logs", "/config/logs")] {
        let id = s.add(node(dir));
        let o = s.ok("fs.open", json!({"nodeId": id, "password": "pw123"}));
        assert_eq!(o["home"], home, "{o}");
        assert!(o.get("homeNote").is_none(), "{o}");
    }
    let id = s.add(node("/config/nope"));
    let o = s.ok("fs.open", json!({"nodeId": id, "password": "pw123"}));
    assert_eq!(o["home"], "/config", "{o}");
    let note = o["homeNote"].as_str().unwrap();
    assert!(
        note.starts_with("initialRemoteDir \"/config/nope\" (")
            && note.ends_with("); showing the home folder"),
        "{note}"
    );
    println!(
        "PASS initialRemoteDir sftp: absolute and relative folders become home; a missing one -> {note}"
    );
}

fn ftp_start_dir_checks(lab: &Lab) {
    let here = env!("CARGO_MANIFEST_DIR");
    docker(&[
        "build",
        "-q",
        "-t",
        FTP_IMAGE,
        &format!("{here}/../tests/docker/ftp"),
    ]);
    let lo = passive_range();
    let range = format!("127.0.0.1:{lo}-{}:{lo}-{}", lo + 9, lo + 9);
    docker(&[
        "run",
        "-d",
        "--init",
        "--name",
        &lab.ftp,
        "-p",
        "127.0.0.1::2121",
        "-p",
        &range,
        FTP_IMAGE,
        "vsftpd",
        "/etc/vsftpd/vsftpd.conf",
        &format!("-opasv_min_port={lo}"),
        &format!("-opasv_max_port={}", lo + 9),
    ]);
    let port = published(&lab.ftp, "2121/tcp");
    docker(&[
        "exec",
        &lab.ftp,
        "sh",
        "-c",
        "mkdir -p /home/tester/sub && chown tester /home/tester/sub",
    ]);
    let cfg = tempfile::tempdir().unwrap();
    let mut s = Serve::start(cfg.path(), &[]);
    let node = |dir: &str| {
        json!({"protocol": "ftp", "host": "127.0.0.1", "port": port, "user": "tester",
               "options": {"initialRemoteDir": dir}})
    };
    let id = s.add(node("sub"));
    let o = s.ok("fs.open", json!({"nodeId": id, "password": "pw123"}));
    assert_eq!(o["home"], "/sub", "{o}");
    assert!(o.get("homeNote").is_none(), "{o}");
    let id = s.add(node("/missing"));
    let o = s.ok("fs.open", json!({"nodeId": id, "password": "pw123"}));
    assert_eq!(o["home"], "/", "{o}");
    let note = o["homeNote"].as_str().unwrap().to_owned();
    assert!(
        note.starts_with("initialRemoteDir \"/missing\" ("),
        "{note}"
    );
    println!("PASS initialRemoteDir ftp: an existing folder becomes home; a missing one -> {note}");
}

/// Ten consecutive free loopback ports: vsftpd announces its passive ports, so they are published 1:1.
fn passive_range() -> u16 {
    let mut base = 33_000 + (std::process::id() % 1000) as u16 * 10;
    loop {
        let held: Vec<_> = (base..base + 10)
            .map_while(|p| std::net::TcpListener::bind(("127.0.0.1", p)).ok())
            .collect();
        if held.len() == 10 {
            return base;
        }
        base += 10;
        assert!(base < 60_000, "no free passive port range");
    }
}

#[test]
fn ssh_sftp_and_ftp_options_in_docker() {
    if std::env::var("SUMUNJANG_DOCKER").as_deref() != Ok("1") {
        eprintln!("skipped: set SUMUNJANG_DOCKER=1 to run the option tests against Docker");
        return;
    }
    let lab = Lab::start();
    println!("network {}, jump on 127.0.0.1:{}", lab.net, lab.jump_port);
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        host_key_checks(&lab).await;
        startup_command_checks(&lab).await;
        compression_checks(&lab).await;
        jump_checks(&lab).await;
        forward_checks(&lab).await;
        keepalive_checks(&lab).await;
    });
    #[cfg(windows)]
    agent_checks(&lab, &rt);
    sftp_start_dir_checks(&lab);
    ftp_start_dir_checks(&lab);
}
