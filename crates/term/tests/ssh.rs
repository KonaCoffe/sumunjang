//! SSH against OpenSSH in Docker: the protocol crate directly, `serve` as the UI drives it, and the
//! `ssh` command. Runs only with `SUMUNJANG_DOCKER=1`. One container serves every check; it is removed
//! by id when the test ends, also on failure.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use data_encoding::BASE64;
use term_model::Conn;
use term_proto_remote::Remote;
use term_proto_ssh::Ssh;
use term_session::{Creds, OpenError, Opener, Size, Stream};
use serde_json::{Value, json};
use tokio::io::AsyncReadExt;

const IMAGE: &str = "lscr.io/linuxserver/openssh-server:latest";
const KEY_PASS: &str = "sumunjang-pass";
const BIN: &str = env!("CARGO_BIN_EXE_term-cli");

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

fn keygen(path: &Path, kind: &str, pass: &str) {
    let bits = match kind {
        "rsa" => "3072",
        "ecdsa" => "521",
        _ => "256",
    };
    let args = [
        "-q",
        "-t",
        kind,
        "-b",
        bits,
        "-N",
        pass,
        "-C",
        "sumunjang-test",
        "-f",
    ];
    let ok = Command::new("ssh-keygen")
        .args(args)
        .arg(path)
        .stdin(Stdio::null())
        .status()
        .expect("ssh-keygen on PATH");
    assert!(ok.success(), "ssh-keygen {kind}");
}

/// One OpenSSH container with user tester / pw123 and three authorized keys.
struct Server {
    id: String,
    port: u16,
    keys: tempfile::TempDir,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = Command::new("docker").args(["rm", "-f", &self.id]).output();
    }
}

impl Server {
    fn start() -> Server {
        let id = docker(&[
            "run",
            "-d",
            "-p",
            "127.0.0.1::2222",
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
        let mut s = Server {
            id,
            port: 0,
            keys: tempfile::tempdir().unwrap(),
        };
        s.wait(|s| s.exec_ok(&["test", "-f", "/config/sshd/sshd_config"]));
        // OpenSSH 10 would lock this client out for a while after the deliberate wrong password.
        docker(&[
            "exec",
            &s.id,
            "sh",
            "-c",
            "sed -i 's/^AllowTcpForwarding no/AllowTcpForwarding yes/' /config/sshd/sshd_config && printf 'PerSourcePenalties no\\n' >> /config/sshd/sshd_config",
        ]);

        let dir = s.keys.path().to_owned();
        keygen(&dir.join("id_plain"), "ed25519", "");
        keygen(&dir.join("id_enc"), "ed25519", KEY_PASS);
        keygen(&dir.join("id_rsa_enc"), "rsa", KEY_PASS);
        let mut auth = String::new();
        for k in ["id_plain", "id_enc", "id_rsa_enc"] {
            auth += &std::fs::read_to_string(dir.join(format!("{k}.pub"))).unwrap();
        }
        std::fs::write(dir.join("authorized_keys"), auth).unwrap();
        let src = dir.join("authorized_keys");
        docker(&[
            "cp",
            src.to_str().unwrap(),
            &format!("{}:/config/.ssh/authorized_keys", s.id),
        ]);
        docker(&[
            "exec",
            &s.id,
            "sh",
            "-c",
            "chown 1000:1000 /config/.ssh/authorized_keys && chmod 600 /config/.ssh/authorized_keys",
        ]);
        docker(&["restart", &s.id]);

        let mapping = docker(&["port", &s.id, "2222/tcp"]);
        let first = mapping.lines().next().unwrap();
        s.port = first.rsplit(':').next().unwrap().parse().unwrap();
        s.wait(|s| s.speaks_ssh());
        s
    }

    fn exec_ok(&self, args: &[&str]) -> bool {
        Command::new("docker")
            .args(["exec", &self.id])
            .args(args)
            .output()
            .is_ok_and(|o| o.status.success())
    }

    fn speaks_ssh(&self) -> bool {
        let Ok(mut c) = TcpStream::connect(("127.0.0.1", self.port)) else {
            return false;
        };
        c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut banner = [0u8; 4];
        c.read_exact(&mut banner).is_ok() && &banner == b"SSH-"
    }

    fn wait(&self, ready: impl Fn(&Server) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(90);
        while !ready(self) {
            assert!(
                Instant::now() < deadline,
                "container {} never became ready",
                self.id
            );
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    fn key(&self, name: &str) -> String {
        self.keys.path().join(name).to_str().unwrap().to_owned()
    }

    fn conn(&self, options: Value) -> Conn {
        serde_json::from_value(json!({
            "protocol": "ssh", "host": "127.0.0.1", "port": self.port, "user": "tester", "options": options
        }))
        .unwrap()
    }
}

fn pw(p: &str) -> Creds {
    Creds {
        password: p.into(),
        passphrase: String::new(),
    }
}

const SIZE: Size = Size { cols: 80, rows: 24 };

async fn read_until(st: &mut Stream, want: &str) -> String {
    let mut seen = String::new();
    let mut buf = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while !seen.contains(want) {
        let n = tokio::time::timeout_at(deadline, st.output.read(&mut buf))
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for {want:?}, saw {seen:?}"))
            .unwrap();
        assert!(n > 0, "session ended before {want:?}, saw {seen:?}");
        seen.push_str(&String::from_utf8_lossy(&buf[..n]));
    }
    seen
}

async fn open(ssh: &Ssh, c: &Conn, cr: &Creds) -> Result<Stream, OpenError> {
    ssh.open(c, cr, SIZE).await
}

/// The remote desktop's byte pipe: `cat` stands in for the agent, so what goes in must come back, over an exec
/// channel and over a port the server reaches (a throwaway listener in the container).
async fn remote_checks(srv: &Server) {
    let kh_dir = tempfile::tempdir().unwrap();
    let remote = Remote::new(Ssh::new(kh_dir.path().join("known_hosts")));
    let conn = |options: Value| -> Conn {
        serde_json::from_value(json!({
            "protocol": "sumunjang", "host": "127.0.0.1", "port": srv.port, "user": "tester", "options": options
        }))
        .unwrap()
    };
    let echo = |mut st: Stream| async move {
        let sent: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let writer = {
            let control = st.control.clone();
            let sent = sent.clone();
            tokio::spawn(async move {
                for chunk in sent.chunks(7_000) {
                    control.write(chunk).await.unwrap();
                }
            })
        };
        let mut got = vec![0u8; sent.len()];
        tokio::time::timeout(Duration::from_secs(30), st.output.read_exact(&mut got))
            .await
            .expect("echo timed out")
            .unwrap();
        writer.await.unwrap();
        assert_eq!(got, sent, "bytes changed in transit");
        st.control.close().await;
        let mut rest = Vec::new();
        st.output.read_to_end(&mut rest).await.unwrap();
    };

    let st = remote
        .open(&conn(json!({"agentCommand": "cat"})), &pw("pw123"), SIZE)
        .await
        .unwrap_or_else(|e| panic!("exec agent: {e}"));
    echo(st).await;
    println!("PASS remote: 200 kB round trip through an exec channel, then a clean close");

    let missing = remote
        .open(&conn(json!({"agentCommand": "definitely-not-installed"})), &pw("pw123"), SIZE)
        .await
        .unwrap();
    let mut out = missing.output;
    let mut seen = Vec::new();
    out.read_to_end(&mut seen).await.unwrap();
    assert!(seen.is_empty(), "a missing agent must end the stream with no protocol bytes: {seen:?}");
    println!("PASS remote: a missing agent command ends the stream empty");

    let listener = std::process::Command::new("docker")
        .args(["exec", "-d", &srv.id, "sh", "-c", "rm -f /tmp/f; mkfifo /tmp/f; cat /tmp/f | nc -l 127.0.0.1 7001 > /tmp/f"])
        .status()
        .unwrap();
    assert!(listener.success());
    std::thread::sleep(Duration::from_secs(1));
    let st = remote
        .open(&conn(json!({"agentPort": 7001})), &pw("pw123"), SIZE)
        .await
        .unwrap_or_else(|e| panic!("port agent: {e}"));
    echo(st).await;
    println!("PASS remote: 200 kB round trip through a forwarded port");

    let refused = remote
        .open(&conn(json!({"agentPort": 7002})), &pw("pw123"), SIZE)
        .await
        .err()
        .expect("nothing listens on 7002");
    assert!(refused.to_string().contains("127.0.0.1:7002"), "{refused}");
    println!("PASS remote: an unreachable agent port is named: {refused}");
}

/// Shell, auth, terminal type and host key checks, on the crate itself.
async fn protocol_checks(srv: &Server) {
    let kh_dir = tempfile::tempdir().unwrap();
    let kh = kh_dir.path().join("known_hosts");
    let ssh = Ssh::new(&kh);
    let c = srv.conn(json!({}));

    let wrong = open(&ssh, &c, &pw("wrong"))
        .await
        .err()
        .expect("wrong password accepted");
    assert!(wrong.to_string().contains("rejected password"), "{wrong}");
    println!("PASS wrong password rejected: {wrong}");

    let text = std::fs::read_to_string(&kh).unwrap();
    let prefix = format!("[127.0.0.1]:{} ", srv.port);
    assert!(
        text.starts_with(&prefix) && text.lines().count() == 1,
        "known_hosts after first connect: {text:?}"
    );
    assert!(text.ends_with('\n'));
    println!(
        "PASS TOFU wrote one line: {}",
        text.split(' ').take(2).collect::<Vec<_>>().join(" ")
    );

    let mut st = open(&ssh, &c, &pw("pw123")).await.unwrap();
    st.control.write(b"stty size; echo $TERM\n").await.unwrap();
    let out = read_until(&mut st, "xterm-256color").await;
    assert!(out.contains("24 80"), "{out:?}");
    st.control
        .resize(Size {
            cols: 120,
            rows: 40,
        })
        .await
        .unwrap();
    st.control
        .write(b"echo sumunjang-$((6*7)); stty size\n")
        .await
        .unwrap();
    let out = read_until(&mut st, "40 120").await;
    assert!(out.contains("sumunjang-42"), "{out:?}");
    st.control.close().await;
    let mut rest = Vec::new();
    let ended =
        tokio::time::timeout(Duration::from_secs(10), st.output.read_to_end(&mut rest)).await;
    assert!(ended.is_ok(), "output did not end after close");
    println!(
        "PASS shell: stty 24 80, then 40 120 after resize, TERM xterm-256color, output ends on close"
    );
    assert_eq!(
        std::fs::read_to_string(&kh).unwrap(),
        text,
        "second connect changed known_hosts"
    );
    println!("PASS TOFU second connect matched, file unchanged");

    let mut st = open(&ssh, &srv.conn(json!({"termType": "vt100"})), &pw("pw123"))
        .await
        .unwrap();
    st.control.write(b"echo term-$TERM\n").await.unwrap();
    read_until(&mut st, "term-vt100").await;
    st.control.write(b"exit\n").await.unwrap();
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), st.output.read_to_end(&mut rest))
        .await
        .expect("output ends when the shell exits")
        .unwrap();
    println!("PASS termType vt100 reaches the PTY; output ends when the shell exits");

    let mut kc = c.clone();
    kc.key_file = srv.key("id_plain");
    let mut st = open(&ssh, &kc, &Creds::default()).await.unwrap();
    st.control.write(b"echo key-$((6*7))\n").await.unwrap();
    read_until(&mut st, "key-42").await;
    st.control.close().await;
    println!("PASS key auth, unencrypted ed25519");

    for key in ["id_enc", "id_rsa_enc"] {
        kc.key_file = srv.key(key);
        let need = open(&ssh, &kc, &Creds::default()).await.err().unwrap();
        assert_eq!(
            need,
            OpenError::NeedsPassphrase {
                path: kc.key_file.clone()
            }
        );
        let bad = open(
            &ssh,
            &kc,
            &Creds {
                password: String::new(),
                passphrase: "nope".into(),
            },
        )
        .await
        .err()
        .unwrap();
        assert!(matches!(bad, OpenError::Failed(_)), "{bad:?}");
        let mut st = open(
            &ssh,
            &kc,
            &Creds {
                password: String::new(),
                passphrase: KEY_PASS.into(),
            },
        )
        .await
        .unwrap();
        st.control.write(b"echo enc-$((6*7))\n").await.unwrap();
        read_until(&mut st, "enc-42").await;
        st.control.close().await;
        println!(
            "PASS {key}: NeedsPassphrase without, Failed with a wrong one ({bad}), shell with the right one"
        );
    }

    let other = |file: &str| {
        let text = std::fs::read_to_string(srv.keys.path().join(file)).unwrap();
        let mut f = text.split_whitespace();
        format!("{} {}", f.next().unwrap(), f.next().unwrap())
    };
    // The server has no nistp521 host key, so it presents another type than the recorded one.
    keygen(&srv.keys.path().join("id_ecdsa521"), "ecdsa", "");
    let cases = [
        ("same type, different key", other("id_plain.pub")),
        ("different type than the server's", other("id_ecdsa521.pub")),
    ];
    for (what, key) in cases {
        let dir = tempfile::tempdir().unwrap();
        let forged = dir.path().join("known_hosts");
        let line = format!("[127.0.0.1]:{} {key}\n", srv.port);
        std::fs::write(&forged, &line).unwrap();
        let err = open(&Ssh::new(&forged), &c, &pw("pw123"))
            .await
            .err()
            .expect("forged key accepted");
        assert!(
            err.to_string()
                .starts_with("host key mismatch for [127.0.0.1]:"),
            "{what}: {err}"
        );
        assert_eq!(
            std::fs::read_to_string(&forged).unwrap(),
            line,
            "{what}: file changed"
        );
        println!("PASS pre-seeded key, {what}: {err}");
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
    fn start(config: &Path) -> Serve {
        let mut child = Command::new(BIN)
            .arg("serve")
            .env("SUMUNJANG_TERM_CONFIG", config)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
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

    fn read(&mut self) -> Value {
        self.lines
            .recv_timeout(Duration::from_secs(30))
            .expect("serve went quiet")
    }

    /// The response to a new request. Its line must come before any event about the sid it returns.
    fn call(&mut self, method: &str, params: Value) -> Value {
        self.next += 1;
        let line = json!({"id": self.next, "method": method, "params": params}).to_string();
        let stdin = self.stdin.as_mut().unwrap();
        writeln!(stdin, "{line}").unwrap();
        stdin.flush().unwrap();
        loop {
            let m = self.read();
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

    fn next_event(&mut self) -> Value {
        if self.events.is_empty() {
            let m = self.read();
            assert!(m.get("event").is_some(), "unexpected response {m}");
            return m;
        }
        self.events.remove(0)
    }

    fn output_until(&mut self, sid: &str, want: &str) -> String {
        let mut seen = String::new();
        while !seen.contains(want) {
            let e = self.next_event();
            assert_eq!(e["sid"], sid, "{e}");
            assert_eq!(
                e["event"], "session.data",
                "ended before {want:?}: {e}, saw {seen:?}"
            );
            let data = BASE64
                .decode(e["data"].as_str().unwrap().as_bytes())
                .unwrap();
            seen.push_str(&String::from_utf8_lossy(&data));
        }
        seen
    }

    fn closed(&mut self, sid: &str) -> Value {
        loop {
            let e = self.next_event();
            assert_eq!(e["sid"], sid, "{e}");
            if e["event"] == "session.closed" {
                return e;
            }
        }
    }

    fn write(&mut self, sid: &str, text: &str) {
        self.ok(
            "session.write",
            json!({"sid": sid, "data": BASE64.encode(text.as_bytes())}),
        );
    }

    fn finish_within(mut self, limit: Duration) {
        drop(self.stdin.take());
        let started = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert!(status.success(), "serve exited with {status}");
                return;
            }
            if started.elapsed() > limit {
                let _ = self.child.kill();
                panic!("serve still running {limit:?} after stdin closed");
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

fn serve_checks(srv: &Server) {
    let cfg = tempfile::tempdir().unwrap();
    let mut s = Serve::start(cfg.path());
    let conn = json!({"protocol": "ssh", "host": "127.0.0.1", "port": srv.port, "user": "tester"});
    let node = s.ok(
        "tree.add",
        json!({"parentId": "root", "node": {"name": "box", "kind": "session", "conn": conn}}),
    );
    let id = node["id"].as_str().unwrap().to_owned();

    let wrong = s.call(
        "session.open",
        json!({"nodeId": id, "password": "wrong", "cols": 80, "rows": 24}),
    );
    assert!(
        wrong["error"]
            .as_str()
            .unwrap()
            .contains("rejected password"),
        "{wrong}"
    );
    println!("PASS serve: wrong password -> {}", wrong["error"]);

    let opened = s.ok(
        "session.open",
        json!({"nodeId": id, "password": "pw123", "cols": 80, "rows": 24}),
    );
    assert_eq!(opened["kind"], "terminal");
    let sid = opened["sid"].as_str().unwrap().to_owned();
    assert!(
        s.events.is_empty(),
        "events before the open response: {:?}",
        s.events
    );
    s.write(&sid, "stty size\n");
    s.output_until(&sid, "24 80");
    s.ok(
        "session.resize",
        json!({"sid": sid, "cols": 120, "rows": 40}),
    );
    s.write(&sid, "echo sumunjang-$((6*7)); stty size\n");
    let out = s.output_until(&sid, "40 120");
    assert!(out.contains("sumunjang-42"), "{out:?}");
    s.ok("session.close", json!({"sid": sid}));
    assert_eq!(
        s.closed(&sid),
        json!({"event": "session.closed", "sid": sid, "reason": "closed"})
    );
    println!("PASS serve: open, write, resize (stty 40 120), close -> reason closed");

    let kh = std::fs::read_to_string(cfg.path().join("known_hosts")).unwrap();
    assert!(
        kh.starts_with(&format!("[127.0.0.1]:{} ", srv.port)) && kh.lines().count() == 1,
        "{kh:?}"
    );
    println!("PASS serve: known_hosts in SUMUNJANG_TERM_CONFIG");

    let sid = s.ok("session.open", json!({"nodeId": id, "password": "pw123"}))["sid"]
        .as_str()
        .unwrap()
        .to_owned();
    s.write(&sid, "exit\n");
    assert_eq!(s.closed(&sid)["reason"], "eof");
    println!("PASS serve: remote exit -> reason eof");

    let kconn = json!({"protocol": "ssh", "host": "127.0.0.1", "port": srv.port, "user": "tester", "keyFile": srv.key("id_enc")});
    let knode = s.ok(
        "tree.add",
        json!({"parentId": "root", "node": {"name": "keyed", "kind": "session", "conn": kconn}}),
    );
    let kid = knode["id"].as_str().unwrap().to_owned();
    let need = s.call("session.open", json!({"nodeId": kid}));
    assert_eq!(
        need["error"],
        format!(
            "key {}: this private key is passphrase protected",
            srv.key("id_enc")
        )
    );
    let sid = s.ok(
        "session.open",
        json!({"nodeId": kid, "passphrase": KEY_PASS}),
    )["sid"]
        .as_str()
        .unwrap()
        .to_owned();
    s.write(&sid, "echo keyed-$((6*7))\n");
    s.output_until(&sid, "keyed-42");
    println!(
        "PASS serve: passphrase key -> {} then a shell with it",
        need["error"]
    );

    s.finish_within(Duration::from_secs(10));
    println!("PASS serve: exits on stdin EOF with a session open");
}

fn cli(config: &Path, args: &[&str], stdin: &str) -> Output {
    let mut child = Command::new(BIN)
        .args(args)
        .env("SUMUNJANG_TERM_CONFIG", config)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || tx.send(child.wait_with_output()));
    rx.recv_timeout(Duration::from_secs(60))
        .unwrap_or_else(|_| panic!("term-cli {args:?} did not exit"))
        .unwrap()
}

fn cli_checks(srv: &Server) {
    let cfg = tempfile::tempdir().unwrap();
    let target = format!("tester@127.0.0.1:{}", srv.port);
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();

    let out = cli(
        cfg.path(),
        &["ssh", "-pw", "pw123", &target],
        "echo sumunjang-$((6*7)); exit\n",
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(
        text(&out.stdout).contains("sumunjang-42"),
        "{}",
        text(&out.stdout)
    );
    println!("PASS cli: -pw, piped commands, exits when the shell exits");

    let out = cli(
        cfg.path(),
        &["ssh", &target],
        "pw123\necho prompted-$((6*7)); exit\n",
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(text(&out.stderr).trim(), "tester@127.0.0.1 password:");
    assert!(text(&out.stdout).contains("prompted-42"));
    println!("PASS cli: password prompt on stderr, read from piped stdin, rest goes to the shell");

    let key = srv.key("id_enc");
    let out = cli(
        cfg.path(),
        &["ssh", "-i", &key, &target],
        &format!("{KEY_PASS}\necho unlocked-$((6*7)); exit\n"),
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(text(&out.stderr).trim(), "key passphrase:");
    assert!(text(&out.stdout).contains("unlocked-42"));
    println!("PASS cli: -i with a passphrase key prompts for the passphrase only");

    let add = Command::new(BIN)
        .env("SUMUNJANG_TERM_CONFIG", cfg.path())
        .args(["add", "box", &target])
        .output()
        .unwrap();
    assert!(add.status.success());
    let out = cli(
        cfg.path(),
        &["ssh", "-pw", "pw123", "box"],
        "echo saved-$((6*7)); exit\n",
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(text(&out.stdout).contains("saved-42"));
    println!("PASS cli: a saved node by name");

    let out = cli(cfg.path(), &["ssh", "-pw", "wrong", &target], "");
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).starts_with("term-cli: unable to authenticate"),
        "{}",
        text(&out.stderr)
    );
    println!(
        "PASS cli: wrong password exits 1 -> {}",
        text(&out.stderr).trim()
    );
}

#[test]
fn openssh_in_docker() {
    if std::env::var("SUMUNJANG_DOCKER").as_deref() != Ok("1") {
        eprintln!("skipped: set SUMUNJANG_DOCKER=1 to run against OpenSSH in Docker");
        return;
    }
    let srv = Server::start();
    println!("container {} on 127.0.0.1:{}", &srv.id[..12], srv.port);
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(async {
            protocol_checks(&srv).await;
            remote_checks(&srv).await;
        });
    serve_checks(&srv);
    cli_checks(&srv);
}
