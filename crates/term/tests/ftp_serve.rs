//! The fs.* methods of `serve` over FTP, as the file browser drives them: open, upload a folder,
//! rename, chmod, delete. Runs only with `SUMUNJANG_DOCKER=1`. The vsftpd container is this test's own
//! and is removed by id when it ends, also on failure.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

const IMAGE: &str = "sumunjang-rs-ftp-vsftpd";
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

struct Server {
    id: String,
    port: u16,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = Command::new("docker").args(["rm", "-f", &self.id]).output();
    }
}

impl Server {
    /// `--init`: vsftpd as PID 1 crashes after TLS sessions, and the image is shared with FTPS.
    fn start() -> Server {
        let here = env!("CARGO_MANIFEST_DIR");
        docker(&[
            "build",
            "-q",
            "-t",
            IMAGE,
            &format!("{here}/../tests/docker/ftp"),
        ]);
        let lo = passive_range();
        let id = docker(&[
            "run",
            "-d",
            "--init",
            "--rm",
            "-p",
            "127.0.0.1::2121",
            "-p",
            &format!("127.0.0.1:{lo}-{}:{lo}-{}", lo + 9, lo + 9),
            IMAGE,
            "vsftpd",
            "/etc/vsftpd/vsftpd.conf",
            &format!("-opasv_min_port={lo}"),
            &format!("-opasv_max_port={}", lo + 9),
        ]);
        let mapping = docker(&["port", &id, "2121/tcp"]);
        let port = mapping
            .lines()
            .next()
            .unwrap()
            .rsplit(':')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        let s = Server { id, port };
        let deadline = Instant::now() + Duration::from_secs(60);
        while !s.greets() {
            assert!(Instant::now() < deadline, "vsftpd never answered");
            std::thread::sleep(Duration::from_millis(300));
        }
        s
    }

    fn greets(&self) -> bool {
        use std::io::Read;
        let Ok(mut c) = std::net::TcpStream::connect(("127.0.0.1", self.port)) else {
            return false;
        };
        c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut code = [0u8; 3];
        c.read_exact(&mut code).is_ok() && &code == b"220"
    }
}

/// Ten consecutive free loopback ports: vsftpd announces its passive ports, so they are published 1:1.
fn passive_range() -> u16 {
    let mut base = 35_000 + (std::process::id() % 1000) as u16 * 10;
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
            .recv_timeout(Duration::from_secs(60))
            .expect("serve went quiet")
    }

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

    fn err(&mut self, method: &str, params: Value) -> String {
        let r = self.call(method, params);
        r["error"]
            .as_str()
            .unwrap_or_else(|| panic!("{method} succeeded: {r}"))
            .to_owned()
    }

    /// Runs a transfer to its `transfer.done` and returns the progress events and that event.
    fn transfer(&mut self, params: Value) -> (Vec<Value>, Value) {
        let tid = self.ok("fs.transfer", params)["tid"]
            .as_str()
            .unwrap()
            .to_owned();
        let mut progress = vec![];
        loop {
            let e = if self.events.is_empty() {
                self.read()
            } else {
                self.events.remove(0)
            };
            assert_eq!(e["tid"], tid, "event for another transfer: {e}");
            match e["event"].as_str().unwrap() {
                "transfer.progress" => progress.push(e),
                "transfer.done" => return (progress, e),
                other => panic!("unexpected event {other}: {e}"),
            }
        }
    }

    fn list(&mut self, fsid: &str, path: &str) -> Vec<Value> {
        self.ok("fs.list", json!({"fsid": fsid, "path": path}))
            .as_array()
            .unwrap()
            .clone()
    }

    fn names(&mut self, fsid: &str, path: &str) -> Vec<String> {
        self.list(fsid, path)
            .iter()
            .map(|e| e["name"].as_str().unwrap().to_owned())
            .collect()
    }

    fn finish(mut self) {
        drop(self.stdin.take());
        assert!(self.child.wait().unwrap().success());
    }
}

/// Relative path to contents; folders map to `None`.
fn tree(root: &Path) -> BTreeMap<String, Option<Vec<u8>>> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, Option<Vec<u8>>>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            let rel = p
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if p.is_dir() {
                out.insert(rel, None);
                walk(root, &p, out);
            } else {
                out.insert(rel, Some(std::fs::read(&p).unwrap()));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn make_docs(root: &Path) {
    let blob: Vec<u8> = (0..300_000u32).map(|i| (i * 31 % 251) as u8).collect();
    for (rel, data) in [
        ("top.txt", b"top".to_vec()),
        ("with space/a b.bin", blob),
        ("with space/inner/z.c", b"int main(){}\r\n".to_vec()),
        ("empty.dat", vec![]),
    ] {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, data).unwrap();
    }
    std::fs::create_dir_all(root.join("void")).unwrap();
}

#[test]
fn ftp_file_browser_through_serve() {
    if std::env::var("SUMUNJANG_DOCKER").as_deref() != Ok("1") {
        eprintln!("skipped: set SUMUNJANG_DOCKER=1 to run against vsftpd in Docker");
        return;
    }
    let srv = Server::start();
    println!("container {} on 127.0.0.1:{}", &srv.id[..12], srv.port);
    let cfg = tempfile::tempdir().unwrap();
    let mut s = Serve::start(cfg.path());
    let conn = json!({"protocol": "ftp", "host": "127.0.0.1", "port": srv.port, "user": "tester"});
    let id = s.ok(
        "tree.add",
        json!({"parentId": "root", "node": {"name": "box", "kind": "session", "conn": conn}}),
    )["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let opened = s.ok("session.open", json!({"nodeId": id, "password": "pw123"}));
    assert_eq!(opened, json!({"sid": "", "kind": "files"}));
    s.err("fs.open", json!({"nodeId": id, "password": "nope"}));
    let o = s.ok("fs.open", json!({"nodeId": id, "password": "pw123"}));
    let fsid = o["fsid"].as_str().unwrap().to_owned();
    let home = o["home"].as_str().unwrap().to_owned();
    let at = |rel: &str| format!("{}/{rel}", home.trim_end_matches('/'));
    println!("PASS session.open on ftp -> files; a wrong password is refused; fs.open home {home}");

    let docs = at("serve-box/docs");
    s.ok("fs.mkdir", json!({"fsid": fsid, "path": at("serve-box")}));
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("docs");
    make_docs(&src);
    let (progress, done) =
        s.transfer(json!({"fsid": fsid, "direction": "upload", "remote": docs, "local": src}));
    assert!(done.get("error").is_none(), "{done}");
    let last = progress.last().expect("progress events");
    assert_eq!(last["done"], last["total"], "{last}");
    let back = work.path().join("back");
    let (_, done) =
        s.transfer(json!({"fsid": fsid, "direction": "download", "remote": docs, "local": back}));
    assert!(done.get("error").is_none(), "{done}");
    assert!(tree(&back) == tree(&src), "downloaded tree differs");
    println!("PASS upload and download of a folder over FTP, byte-exact");

    s.ok(
        "fs.rename",
        json!({"fsid": fsid, "from": format!("{docs}/top.txt"), "to": format!("{docs}/moved.txt")}),
    );
    s.ok(
        "fs.rename",
        json!({"fsid": fsid, "from": format!("{docs}/void"), "to": format!("{docs}/hollow")}),
    );
    let names = s.names(&fsid, &docs);
    assert!(
        names.contains(&"moved.txt".into()) && names.contains(&"hollow".into()),
        "{names:?}"
    );
    assert!(
        !names.contains(&"top.txt".into()) && !names.contains(&"void".into()),
        "{names:?}"
    );
    println!("PASS fs.rename of a file and a folder");

    s.ok(
        "fs.chmod",
        json!({"fsid": fsid, "path": format!("{docs}/moved.txt"), "mode": "600"}),
    );
    let moved = s
        .list(&fsid, &docs)
        .into_iter()
        .find(|e| e["name"] == "moved.txt")
        .unwrap();
    assert_eq!(
        (moved["mode"].as_str(), moved["octal"].as_str()),
        (Some("-rw-------"), Some("600")),
        "{moved}"
    );
    s.ok(
        "fs.chmod",
        json!({"fsid": fsid, "path": docs, "mode": "755", "recursive": true}),
    );
    for e in s.list(&fsid, &format!("{docs}/with space/inner")) {
        assert_eq!(e["octal"], "755", "{e}");
    }
    s.err(
        "fs.chmod",
        json!({"fsid": fsid, "path": format!("{docs}/ghost"), "mode": "644"}),
    );
    println!(
        "PASS fs.chmod 600 read back as -rw-------, recursive 755 reaches the leaves, a missing file fails"
    );

    s.ok(
        "fs.remove",
        json!({"fsid": fsid, "path": format!("{docs}/moved.txt"), "isDir": false}),
    );
    assert!(!s.names(&fsid, &docs).contains(&"moved.txt".into()));
    s.ok(
        "fs.remove",
        json!({"fsid": fsid, "path": docs, "isDir": true}),
    );
    assert!(s.list(&fsid, &at("serve-box")).is_empty());
    s.ok(
        "fs.remove",
        json!({"fsid": fsid, "path": at("serve-box"), "isDir": true}),
    );
    assert!(!s.names(&fsid, &home).contains(&"serve-box".into()));
    s.ok("fs.close", json!({"fsid": fsid}));
    s.finish();
    println!("PASS fs.remove of a file, then of a non-empty folder");
}
