//! SFTP against OpenSSH in Docker: the Fs directly, the fs.* methods of `serve` as the UI drives
//! them, and the `sftp` command. Runs only with `SUMUNJANG_DOCKER=1`. One container serves every check;
//! it is removed by id when the test ends, also on failure.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Cursor, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use term_fsops::{Report, chmod_all, download, remove_all, sort_entries, upload};
use term_model::Conn;
use term_proto_sftp::{Sftp, SftpFs};
use term_proto_ssh::Ssh;
use term_session::{Creds, Fs, Progress};
use serde_json::{Value, json};
use tokio::sync::Notify;

const IMAGE: &str = "lscr.io/linuxserver/openssh-server:latest";
const BIN: &str = env!("CARGO_BIN_EXE_term-cli");
const HOME: &str = "/config";
const BIG: u64 = 48 * 1024 * 1024;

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

/// One OpenSSH container with user tester / pw123.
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
        let mut s = Server { id, port: 0 };
        s.wait(|s| s.exec_ok("test -f /config/sshd/sshd_config"));
        // OpenSSH 10 would lock this client out for a while after the deliberate wrong passwords.
        s.sh("printf 'PerSourcePenalties no\\n' >> /config/sshd/sshd_config");
        docker(&["restart", &s.id]);
        let mapping = docker(&["port", &s.id, "2222/tcp"]);
        s.port = mapping
            .lines()
            .next()
            .unwrap()
            .rsplit(':')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        s.wait(|s| s.speaks_ssh());
        s
    }

    fn exec_ok(&self, script: &str) -> bool {
        Command::new("docker")
            .args(["exec", &self.id, "sh", "-c", script])
            .output()
            .is_ok_and(|o| o.status.success())
    }

    /// Runs a shell script in the container as root and returns its stdout.
    fn sh(&self, script: &str) -> String {
        docker(&["exec", &self.id, "sh", "-c", script])
    }

    fn speaks_ssh(&self) -> bool {
        use std::io::Read;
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

    fn conn(&self, protocol: &str) -> Conn {
        serde_json::from_value(json!({
            "protocol": protocol, "host": "127.0.0.1", "port": self.port, "user": "tester"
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

/// Deterministic bytes that start with CRLF, NUL and 0xFF, the values text-mode copies mangle.
fn payload(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed | 1;
    let mut b: Vec<u8> = (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect();
    let head = b"\r\n\x00\xff\r\n";
    let k = head.len().min(n);
    b[..k].copy_from_slice(&head[..k]);
    b
}

/// Every file and folder under `root`; folders map to `None`.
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

fn write(path: &Path, data: &[u8]) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, data).unwrap();
}

/// The tree the recursive checks move: empty folders, names with spaces, binary content.
fn make_bundle(root: &Path) {
    write(&root.join("plain.txt"), b"hello\r\nworld\0\xff");
    write(&root.join("big.bin"), &payload(300_000, 5));
    write(&root.join("with space/inner file.txt"), b"spaced");
    write(&root.join("nested/a/b/c.bin"), &payload(10_000, 9));
    std::fs::create_dir_all(root.join("with space/deeper dir")).unwrap();
    std::fs::create_dir_all(root.join("empty dir")).unwrap();
}

fn counter() -> (Progress, Arc<AtomicU64>) {
    let n = Arc::new(AtomicU64::new(0));
    let c = n.clone();
    (
        Arc::new(move |k| {
            c.fetch_add(k, Ordering::SeqCst);
        }),
        n,
    )
}

/// A report that notifies once `limit` bytes have moved, for dropping a transfer in the middle.
fn tripwire(limit: u64) -> (Report, Arc<Notify>) {
    let hit = Arc::new(Notify::new());
    let h = hit.clone();
    (
        Arc::new(move |_, done, _| {
            if done >= limit {
                h.notify_one();
            }
        }),
        hit,
    )
}

async fn names(fs: &dyn Fs, dir: &str) -> Vec<String> {
    let mut es = fs.list(dir).await.unwrap();
    sort_entries(&mut es);
    es.into_iter().map(|e| e.name).collect()
}

async fn fs_checks(srv: &Server) {
    let kh = tempfile::tempdir().unwrap();
    let sftp = Sftp::new(Ssh::new(kh.path().join("known_hosts")));
    let c = srv.conn("sftp");

    let wrong = sftp.open_sftp(&c, &pw("wrong")).await.err().unwrap();
    assert!(wrong.to_string().contains("rejected password"), "{wrong}");
    let fs: SftpFs = sftp.open_sftp(&c, &pw("pw123")).await.unwrap();
    assert_eq!(fs.home().await.unwrap(), HOME);
    println!("PASS fs: wrong password refused ({wrong}), home is {HOME}");

    let base = format!("{HOME}/rs-basic");
    srv.sh(&format!("rm -rf {base}"));
    fs.mkdir(&base).await.unwrap();
    let dup = fs.mkdir(&base).await.unwrap_err();
    assert!(dup.0.starts_with(&format!("mkdir {base}: ")), "{dup}");
    let st = fs.stat(&base).await.unwrap();
    assert!(st.is_dir && !st.is_link && st.name == "rs-basic", "{st:?}");
    assert!(st.mode.starts_with('d') && st.octal.len() >= 3, "{st:?}");
    println!(
        "PASS fs: mkdir, duplicate mkdir -> {dup}, stat dir {} {}",
        st.mode, st.octal
    );

    let data = payload(1_500_000, 7);
    let blob = format!("{base}/blob.bin");
    let (prog, up) = counter();
    fs.upload(&mut Cursor::new(data.clone()), &blob, prog)
        .await
        .unwrap();
    assert_eq!(up.load(Ordering::SeqCst), data.len() as u64);
    let mut back = Vec::new();
    let (prog, down) = counter();
    fs.download(&blob, &mut back, prog).await.unwrap();
    assert!(back == data, "downloaded {} bytes differ", back.len());
    assert_eq!(down.load(Ordering::SeqCst), data.len() as u64);
    assert_eq!(srv.sh(&format!("stat -c %s {blob}")), "1500000");
    let again = payload(10, 3);
    fs.upload(&mut Cursor::new(again.clone()), &blob, counter().0)
        .await
        .unwrap();
    assert_eq!(
        fs.stat(&blob).await.unwrap().size,
        10,
        "overwrite truncates"
    );
    fs.upload(&mut Cursor::new(data.clone()), &blob, counter().0)
        .await
        .unwrap();
    println!(
        "PASS fs: 1.5 MB upload and download byte-exact (NUL, CRLF, 0xFF), progress sums to the size, overwrite truncates"
    );

    let link = format!("{base}/link");
    fs.symlink("blob.bin", &link).await.unwrap();
    assert_eq!(srv.sh(&format!("readlink {link}")), "blob.bin");
    let l = fs.stat(&link).await.unwrap();
    assert!(l.is_link && !l.is_dir && l.size == 1_500_000, "{l:?}");
    assert!(l.mode.starts_with('l'), "{l:?}");
    fs.mkdir(&format!("{base}/folder")).await.unwrap();
    fs.symlink("folder", &format!("{base}/folderlink"))
        .await
        .unwrap();
    let fl = fs.stat(&format!("{base}/folderlink")).await.unwrap();
    assert!(fl.is_link && fl.is_dir, "{fl:?}");
    let listed = fs.list(&base).await.unwrap();
    let in_list = |n: &str| listed.iter().find(|e| e.name == n).unwrap().clone();
    assert!(in_list("folderlink").is_dir && in_list("folderlink").is_link);
    assert!(!in_list("link").is_dir && in_list("link").is_link);
    assert!(!in_list("blob.bin").is_link && in_list("folder").is_dir);
    println!(
        "PASS fs: symlink swapped for OpenSSH (readlink = blob.bin); stat does not follow the link, link to a folder is_dir ({} {})",
        l.mode, fl.mode
    );

    fs.chmod(&blob, 0o4755).await.unwrap();
    assert_eq!(srv.sh(&format!("stat -c %a {blob}")), "4755");
    let e = fs.stat(&blob).await.unwrap();
    assert_eq!((e.octal.as_str(), e.mode.as_str()), ("4755", "-rwsr-xr-x"));
    let sticky = format!("{base}/folder");
    fs.chmod(&sticky, 0o3770).await.unwrap();
    assert_eq!(fs.stat(&sticky).await.unwrap().octal, "3770");
    fs.chmod(&blob, 0o644).await.unwrap();
    let gone = fs.chmod(&format!("{base}/nope"), 0o644).await.unwrap_err();
    assert!(gone.0.starts_with("chmod "), "{gone}");
    println!(
        "PASS fs: chmod 4755 read back as {} / {} and by stat -c %a; 3770 on a folder; missing path -> {gone}",
        e.octal, e.mode
    );

    let moved = format!("{base}/moved.bin");
    fs.rename(&blob, &moved).await.unwrap();
    assert!(fs.stat(&blob).await.is_err());
    assert_eq!(fs.stat(&moved).await.unwrap().size, 1_500_000);
    assert!(fs.remove(&format!("{base}/folder"), false).await.is_err());
    fs.remove(&link, false).await.unwrap();
    fs.remove(&format!("{base}/folderlink"), false)
        .await
        .unwrap();
    fs.remove(&moved, false).await.unwrap();
    fs.remove(&format!("{base}/folder"), true).await.unwrap();
    assert!(names(&fs, &base).await.is_empty());
    fs.remove(&base, true).await.unwrap();
    assert!(fs.list(&base).await.is_err());
    println!("PASS fs: rename, remove of files, links and folders, list of a missing folder fails");

    tree_checks(srv, &fs).await;
    cancel_checks(srv, &fs).await;
    fs.close().await;
    println!("PASS fs: close");
}

async fn tree_checks(srv: &Server, fs: &SftpFs) {
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("bundle");
    make_bundle(&src);
    let root = format!("{HOME}/rs-tree");
    srv.sh(&format!(
        "rm -rf {root}; mkdir -p {root}/outside; chown -R 1000:1000 {root}"
    ));
    srv.sh(&format!("echo keep > {root}/outside/keep.txt"));
    fs.mkdir(&format!("{root}/in")).await.unwrap();

    let last = Arc::new(Mutex2::default());
    let report: Report = {
        let last = last.clone();
        Arc::new(move |name, done, total| *last.0.lock().unwrap() = (name.to_owned(), done, total))
    };
    let remote = format!("{root}/in/bundle");
    upload(fs, &src, &remote, Some(report)).await.unwrap();
    let want_total: u64 = tree(&src).values().flatten().map(|b| b.len() as u64).sum();
    let (_, done, total) = last.0.lock().unwrap().clone();
    assert_eq!((done, total), (want_total, want_total));

    assert_eq!(
        names(fs, &remote).await,
        ["empty dir", "nested", "with space", "big.bin", "plain.txt"],
        "folders first, then case-insensitive"
    );
    assert_eq!(
        srv.sh(&format!("test -d '{remote}/empty dir' && echo yes")),
        "yes"
    );
    assert_eq!(
        srv.sh(&format!(
            "test -d '{remote}/with space/deeper dir' && echo yes"
        )),
        "yes"
    );
    println!(
        "PASS tree: upload of a folder with empty folders and names with spaces, progress ends at {want_total} of {want_total}"
    );

    // A second upload merges into the folder and overwrites its files.
    write(&src.join("plain.txt"), b"changed");
    write(&src.join("extra.txt"), b"x");
    upload(fs, &src, &remote, None).await.unwrap();
    let mut got = Vec::new();
    fs.download(&format!("{remote}/plain.txt"), &mut got, counter().0)
        .await
        .unwrap();
    assert_eq!(got, b"changed");
    write(&src.join("plain.txt"), b"hello\r\nworld\0\xff");
    std::fs::remove_file(src.join("extra.txt")).unwrap();
    upload(fs, &src, &remote, None).await.unwrap();
    fs.remove(&format!("{remote}/extra.txt"), false)
        .await
        .unwrap();

    let out = work.path().join("down");
    download(fs, &remote, &out, None).await.unwrap();
    assert!(tree(&out) == tree(&src), "downloaded tree differs");
    println!(
        "PASS tree: download is byte-exact, an existing folder is merged into and files overwritten"
    );

    // Links inside a tree: skipped by download, unlinked and not followed by remove.
    srv.sh(&format!(
        "ln -s {root}/outside {remote}/linkout; ln -s {remote}/nested {remote}/linknested"
    ));
    let out2 = work.path().join("down2");
    download(fs, &remote, &out2, None).await.unwrap();
    assert!(tree(&out2) == tree(&src), "links to folders were followed");
    chmod_all(fs, &remote, 0o700, true).await.unwrap();
    for p in [
        remote.clone(),
        format!("{remote}/nested/a/b"),
        format!("{remote}/nested/a/b/c.bin"),
        format!("{remote}/empty dir"),
    ] {
        assert_eq!(fs.stat(&p).await.unwrap().octal, "700", "{p}");
    }
    assert_ne!(
        fs.stat(&format!("{root}/outside")).await.unwrap().octal,
        "700"
    );
    chmod_all(fs, &remote, 0o2755, false).await.unwrap();
    assert_eq!(fs.stat(&remote).await.unwrap().octal, "2755");
    assert_eq!(
        fs.stat(&format!("{remote}/nested")).await.unwrap().octal,
        "700"
    );
    remove_all(fs, &remote, true).await.unwrap();
    assert!(fs.stat(&remote).await.is_err());
    assert_eq!(srv.sh(&format!("cat {root}/outside/keep.txt")), "keep");
    println!(
        "PASS tree: links to folders skipped on download, recursive chmod leaves links and their targets alone, recursive remove does not follow links"
    );
    srv.sh(&format!("rm -rf {root}"));
}

#[derive(Default)]
struct Mutex2(std::sync::Mutex<(String, u64, u64)>);

async fn cancel_checks(srv: &Server, fs: &SftpFs) {
    let work = tempfile::tempdir().unwrap();
    let dir = format!("{HOME}/rs-cancel");
    srv.sh(&format!(
        "rm -rf {dir}; mkdir -p {dir}; chown 1000:1000 {dir}"
    ));
    let big_local = work.path().join("big.bin");
    write(&big_local, &vec![0xA5u8; BIG as usize]);
    let remote = format!("{dir}/big.bin");

    let (report, hit) = tripwire(4 * 1024 * 1024);
    tokio::select! {
        r = upload(fs, &big_local, &remote, Some(report)) => panic!("upload finished before the cancel: {r:?}"),
        () = hit.notified() => {}
    }
    let partial = fs.stat(&remote).await.unwrap().size;
    assert!(
        (partial as u64) < BIG,
        "a cancelled upload still wrote everything ({partial})"
    );
    let probe = payload(100_000, 4);
    let probe_path = format!("{dir}/probe.bin");
    fs.upload(&mut Cursor::new(probe.clone()), &probe_path, counter().0)
        .await
        .unwrap();
    let mut back = Vec::new();
    fs.download(&probe_path, &mut back, counter().0)
        .await
        .unwrap();
    assert!(back == probe);
    println!(
        "PASS cancel: dropping a {BIG} byte upload after 4 MiB left {partial} bytes remote and the Fs usable"
    );

    srv.sh(&format!("head -c {BIG} /dev/zero > {dir}/zeros.bin"));
    let local_out = work.path().join("zeros.bin");
    let zeros = format!("{dir}/zeros.bin");
    let (report, hit) = tripwire(4 * 1024 * 1024);
    tokio::select! {
        r = download(fs, &zeros, &local_out, Some(report)) => panic!("download finished before the cancel: {r:?}"),
        () = hit.notified() => {}
    }
    assert!(!local_out.exists(), "partial download left behind");
    assert_eq!(names(fs, &dir).await.len(), 3);
    let mut back = Vec::new();
    fs.download(&probe_path, &mut back, counter().0)
        .await
        .unwrap();
    assert!(back == probe);
    println!(
        "PASS cancel: dropping a download removes the partial local file and the Fs stays usable"
    );
    srv.sh(&format!("rm -rf {dir}"));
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

    fn event(&mut self) -> Value {
        if self.events.is_empty() {
            return self.read();
        }
        self.events.remove(0)
    }

    /// Starts a transfer and returns its progress events and the final `transfer.done`.
    fn transfer(&mut self, params: Value) -> (Vec<Value>, Value) {
        let tid = self.ok("fs.transfer", params)["tid"]
            .as_str()
            .unwrap()
            .to_owned();
        self.finish_transfer(&tid)
    }

    fn finish_transfer(&mut self, tid: &str) -> (Vec<Value>, Value) {
        let mut progress = vec![];
        loop {
            let e = self.event();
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
    let node = |s: &mut Serve, protocol: &str| {
        let conn =
            json!({"protocol": protocol, "host": "127.0.0.1", "port": srv.port, "user": "tester"});
        let n = s.ok(
            "tree.add",
            json!({"parentId": "root", "node": {"name": protocol, "kind": "session", "conn": conn}}),
        );
        n["id"].as_str().unwrap().to_owned()
    };
    let sftp_node = node(&mut s, "sftp");
    let ssh_node = node(&mut s, "ssh");

    let opened = s.ok(
        "session.open",
        json!({"nodeId": sftp_node, "password": "pw123"}),
    );
    assert_eq!(opened, json!({"sid": "", "kind": "files"}));
    let wrong = s.err("fs.open", json!({"nodeId": sftp_node, "password": "wrong"}));
    assert!(wrong.contains("rejected password"), "{wrong}");
    println!(
        "PASS serve: session.open on an sftp node -> files, no sid; wrong password -> {wrong}"
    );

    // An ssh node gets a file browser too: the side panel of a terminal tab.
    let o = s.ok("fs.open", json!({"nodeId": ssh_node, "password": "pw123"}));
    let (fsid, home) = (o["fsid"].as_str().unwrap().to_owned(), o["home"].clone());
    assert_eq!(home, HOME);
    let o2 = s.ok("fs.open", json!({"nodeId": sftp_node, "password": "pw123"}));
    let fsid2 = o2["fsid"].as_str().unwrap().to_owned();
    assert_ne!(fsid, fsid2);
    s.ok("fs.close", json!({"fsid": fsid2}));
    assert_eq!(
        s.err("fs.list", json!({"fsid": fsid2, "path": HOME})),
        format!("no open file system {fsid2:?}")
    );
    assert_eq!(
        s.err("fs.close", json!({"fsid": fsid2})),
        format!("no open file system {fsid2:?}")
    );
    println!(
        "PASS serve: fs.open on an ssh node -> fsid and home {home}; fs.close ends only its own handle"
    );

    let box_dir = format!("{HOME}/rs-serve");
    srv.sh(&format!("rm -rf {box_dir}"));
    s.ok("fs.mkdir", json!({"fsid": fsid, "path": box_dir}));
    let work = tempfile::tempdir().unwrap();
    let src = work.path().join("bundle");
    make_bundle(&src);
    let remote = format!("{box_dir}/bundle");
    let (progress, done) =
        s.transfer(json!({"fsid": fsid, "direction": "upload", "remote": remote, "local": src}));
    assert!(done.get("error").is_none(), "{done}");
    let total: u64 = tree(&src).values().flatten().map(|b| b.len() as u64).sum();
    let last = progress.last().expect("progress events");
    assert_eq!(
        (last["done"].as_u64(), last["total"].as_u64()),
        (Some(total), Some(total))
    );
    assert!(
        progress
            .iter()
            .all(|p| p["total"] == total && p["name"].is_string())
    );
    assert_eq!(
        last["name"], "bundle/with space/inner file.txt",
        "the last file in flight, relative to the transferred item"
    );
    let dones: Vec<u64> = progress
        .iter()
        .map(|p| p["done"].as_u64().unwrap())
        .collect();
    assert!(
        dones.windows(2).all(|w| w[0] <= w[1]),
        "progress went backwards: {dones:?}"
    );
    println!(
        "PASS serve: upload of a folder -> {} progress events ending {total}/{total}, transfer.done without error",
        progress.len()
    );

    let listing = s.list(&fsid, &remote);
    let names: Vec<_> = listing
        .iter()
        .map(|e| e["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        ["empty dir", "nested", "with space", "big.bin", "plain.txt"]
    );
    assert_eq!(listing[0]["isDir"], true);
    assert!(listing[0]["modTime"].as_str().unwrap().starts_with("20"));

    let back = work.path().join("back");
    let (_, done) =
        s.transfer(json!({"fsid": fsid, "direction": "download", "remote": remote, "local": back}));
    assert!(done.get("error").is_none(), "{done}");
    assert!(tree(&back) == tree(&src), "downloaded tree differs");
    println!("PASS serve: fs.list folders first, download of the folder byte-exact");

    let blob = format!("{remote}/big.bin");
    s.ok(
        "fs.chmod",
        json!({"fsid": fsid, "path": blob, "mode": "4755"}),
    );
    assert_eq!(srv.sh(&format!("stat -c %a {blob}")), "4755");
    let big = s.list(&fsid, &remote);
    let e = big.iter().find(|e| e["name"] == "big.bin").unwrap();
    assert_eq!(
        (e["octal"].as_str(), e["mode"].as_str()),
        (Some("4755"), Some("-rwsr-xr-x"))
    );
    s.ok(
        "fs.chmod",
        json!({"fsid": fsid, "path": remote, "mode": "700", "recursive": true}),
    );
    assert_eq!(
        srv.sh(&format!("stat -c %a '{remote}/nested/a/b/c.bin'")),
        "700"
    );
    assert!(
        s.err(
            "fs.chmod",
            json!({"fsid": fsid, "path": remote, "mode": "rwx"})
        )
        .contains("not an octal")
    );
    println!(
        "PASS serve: fs.chmod 4755 read back, recursive 700 reaches the leaves, a bad mode is refused"
    );

    let renamed = format!("{box_dir}/renamed");
    s.ok(
        "fs.rename",
        json!({"fsid": fsid, "from": remote, "to": renamed}),
    );
    assert!(
        s.err(
            "fs.transfer",
            json!({"fsid": fsid, "direction": "sideways"})
        )
        .contains("direction must be")
    );

    // A big transfer cancelled midway ends with error "canceled" and the handle keeps working.
    let big_local = work.path().join("huge.bin");
    write(&big_local, &vec![0x5Au8; BIG as usize]);
    let tid = s.ok(
        "fs.transfer",
        json!({"fsid": fsid, "direction": "upload", "remote": format!("{box_dir}/huge.bin"), "local": big_local}),
    )["tid"]
        .as_str()
        .unwrap()
        .to_owned();
    loop {
        let e = s.event();
        assert_eq!(
            (e["event"].as_str(), e["tid"].as_str()),
            (Some("transfer.progress"), Some(tid.as_str())),
            "the transfer ended before it could be cancelled: {e}"
        );
        if e["done"].as_u64().unwrap() >= 1 << 20 {
            break;
        }
    }
    s.ok("fs.cancel", json!({"tid": tid}));
    let (_, done) = s.finish_transfer(&tid);
    assert_eq!(
        done,
        json!({"event": "transfer.done", "tid": tid, "error": "canceled"})
    );
    s.ok("fs.cancel", json!({"tid": tid}));
    let left: Vec<_> = s.list(&fsid, &box_dir);
    assert!(
        left.iter().any(|e| e["name"] == "renamed") && left.iter().all(|e| e["size"].is_u64()),
        "{left:?}"
    );
    println!(
        "PASS serve: fs.cancel -> transfer.done error \"canceled\"; cancelling it again is harmless; the handle still lists"
    );

    s.ok(
        "fs.remove",
        json!({"fsid": fsid, "path": box_dir, "isDir": true}),
    );
    assert_eq!(srv.sh(&format!("test -e {box_dir} || echo gone")), "gone");
    println!("PASS serve: fs.remove of a folder is recursive");

    // stdin EOF with a handle open and a transfer running must end the process.
    let tid = s.ok(
        "fs.transfer",
        json!({"fsid": fsid, "direction": "upload", "remote": format!("{HOME}/rs-eof.bin"), "local": big_local}),
    )["tid"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(!tid.is_empty());
    s.finish_within(Duration::from_secs(15));
    srv.sh(&format!("rm -f {HOME}/rs-eof.bin"));
    println!("PASS serve: exits on stdin EOF with an fs handle open and a transfer in flight");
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
    let work = tempfile::tempdir().unwrap();
    let target = format!("tester@127.0.0.1:{}", srv.port);
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    srv.sh(&format!("rm -rf {HOME}/rs-cli"));

    let local = work.path().join("up file.bin");
    let data = payload(200_000, 8);
    std::fs::write(&local, &data).unwrap();
    let got = work.path().join("got.bin");
    let script = format!(
        "pwd\nmkdir rs-cli\ncd rs-cli\nmkdir \"a dir\"\nput \"{}\"\nput \"{}\" \"a dir/renamed.bin\"\nls\nls \"a dir\"\nget \"up file.bin\" \"{}\"\ncd nope\ncd \"up file.bin\"\nrm \"a dir\"\nrm \"a dir/renamed.bin\"\nrm \"a dir\"\nrm \"up file.bin\"\nbogus\npwd\nexit\n",
        local.display(),
        local.display(),
        got.display()
    );
    let out = cli(cfg.path(), &["sftp", "-pw", "pw123", &target], &script);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let o = text(&out.stdout);
    assert!(
        o.starts_with("Connected. Type help for commands.\nsftp> "),
        "{o}"
    );
    for want in [
        "/config\n",
        "200000 bytes sent to /config/rs-cli/up file.bin\n",
        "200000 bytes sent to /config/rs-cli/a dir/renamed.bin\n",
        "up file.bin\n",
        "a dir/\n",
        "200000 bytes received to ",
        "error: stat /config/rs-cli/nope: ",
        "error: /config/rs-cli/up file.bin is not a directory\n",
        "error: remove /config/rs-cli/a dir: ",
        "unknown command \"bogus\", try help\n",
        "/config/rs-cli\n",
    ] {
        assert!(o.contains(want), "missing {want:?} in {o}");
    }
    assert!(o.contains("renamed.bin\n"), "{o}");
    assert_eq!(std::fs::read(&got).unwrap(), data);
    assert_eq!(srv.sh(&format!("ls -A {HOME}/rs-cli")), "");
    srv.sh(&format!("rm -rf {HOME}/rs-cli"));
    println!(
        "PASS cli: sftp -pw with quoted names: pwd mkdir cd put get ls rm, errors printed, exits on exit"
    );

    let out = cli(cfg.path(), &["sftp", &target], "pw123\npwd\n");
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(text(&out.stderr).trim(), "tester@127.0.0.1 password:");
    assert!(text(&out.stdout).contains("/config\n"));
    println!(
        "PASS cli: password prompt on stderr, command read from the same piped stdin, EOF ends the session"
    );

    let out = cli(cfg.path(), &["sftp", "-pw", "wrong", &target], "");
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).starts_with("term-cli: unable to authenticate"));
    println!(
        "PASS cli: wrong password exits 1 -> {}",
        text(&out.stderr).trim()
    );
}

#[test]
fn sftp_in_docker() {
    if std::env::var("SUMUNJANG_DOCKER").as_deref() != Ok("1") {
        eprintln!("skipped: set SUMUNJANG_DOCKER=1 to run against OpenSSH in Docker");
        return;
    }
    let srv = Server::start();
    println!("container {} on 127.0.0.1:{}", &srv.id[..12], srv.port);
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(fs_checks(&srv));
    serve_checks(&srv);
    cli_checks(&srv);
}
