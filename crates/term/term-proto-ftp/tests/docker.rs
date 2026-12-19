//! FTP and FTPS against vsftpd and ProFTPD in Docker, through the `Fs` trait. Runs only with
//! `SUMUNJANG_DOCKER=1`. Every test starts its own container and removes it by id when it ends, also on
//! failure.

use std::io;
use std::pin::Pin;
use std::process::Command;
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use term_model::{Conn, Protocol};
use term_proto_ftp::Ftp;
use term_session::{Creds, Entry, Fs, FsOpener, OpenError, Progress};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;

const VSFTPD: &str = "sumunjang-rs-ftp-vsftpd";
const VSFTPS: &str = "sumunjang-rs-ftp-vsftps";
const PROFTPD: &str = "sumunjang-rs-ftp-proftpd";
const CONTROL: u16 = 2121;

fn enabled() -> bool {
    let on = std::env::var("SUMUNJANG_DOCKER").as_deref() == Ok("1");
    if !on {
        eprintln!("skipped: set SUMUNJANG_DOCKER=1 to run the FTP Docker tests");
    }
    on
}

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

fn build_images() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let here = env!("CARGO_MANIFEST_DIR");
        docker(&[
            "build",
            "-q",
            "-t",
            VSFTPD,
            &format!("{here}/../tests/docker/ftp"),
        ]);
        docker(&[
            "build",
            "-q",
            "-t",
            VSFTPS,
            &format!("{here}/tests/docker/ftps"),
        ]);
        docker(&[
            "build",
            "-q",
            "-t",
            PROFTPD,
            &format!("{here}/tests/docker/proftpd"),
        ]);
    });
}

/// Ten consecutive free loopback ports. Passive ports are published 1:1 because the server
/// announces its own port number, so Docker cannot be left to pick them. Serialised so two tests
/// starting together never pick one range.
fn passive_range() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let mut base = match NEXT.load(Ordering::Relaxed) {
        0 => 31_000 + (std::process::id() % 2000) as u16 * 10,
        n => n,
    };
    loop {
        let held: Vec<_> = (base..base + 10)
            .map_while(|p| std::net::TcpListener::bind(("127.0.0.1", p)).ok())
            .collect();
        let free = held.len() == 10;
        drop(held);
        if free {
            NEXT.store(base + 10, Ordering::Relaxed);
            return base;
        }
        base += 10;
        assert!(base < 60_000, "no free passive port range");
    }
}

struct Server {
    id: String,
    port: u16,
    pins: tempfile::TempDir,
    ftp: Ftp,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = Command::new("docker").args(["rm", "-f", &self.id]).output();
    }
}

impl Server {
    /// `--init`: vsftpd running as PID 1 segfaults a few seconds after any TLS session ends.
    fn start(image: &str, extra: &[&str], tail: &[&str]) -> Server {
        static START: Mutex<()> = Mutex::new(());
        build_images();
        let _serial = START.lock().unwrap_or_else(|e| e.into_inner());
        let lo = passive_range();
        let hi = lo + 9;
        let range = format!("127.0.0.1:{lo}-{hi}:{lo}-{hi}");
        let mut args = vec![
            "run".to_owned(),
            "-d".into(),
            "--init".into(),
            "--rm".into(),
            "-p".into(),
            format!("127.0.0.1::{CONTROL}"),
            "-p".into(),
            range,
        ];
        let fill = |s: &&str| {
            s.replace("{lo}", &lo.to_string())
                .replace("{hi}", &hi.to_string())
        };
        args.extend(extra.iter().map(fill));
        args.push(image.to_owned());
        args.extend(tail.iter().map(fill));
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let id = docker(&refs);
        let mapping = docker(&["port", &id, &format!("{CONTROL}/tcp")]);
        let port = mapping
            .lines()
            .next()
            .unwrap()
            .rsplit(':')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        let pins = tempfile::tempdir().unwrap();
        let ftp = Ftp::new(pins.path().join("ftp_pins"));
        Server {
            id,
            port,
            pins,
            ftp,
        }
    }

    fn vsftpd() -> Server {
        let (lo, hi) = ("-opasv_min_port={lo}", "-opasv_max_port={hi}");
        Server::start(VSFTPD, &[], &["vsftpd", "/etc/vsftpd/vsftpd.conf", lo, hi])
    }

    fn vsftps(implicit: bool) -> Server {
        let (lo, hi) = ("-opasv_min_port={lo}", "-opasv_max_port={hi}");
        let mut tail = vec!["vsftpd", "/etc/vsftpd/vsftpd.conf", lo, hi];
        if implicit {
            tail.push("-oimplicit_ssl=YES");
        }
        Server::start(VSFTPS, &[], &tail)
    }

    fn proftpd() -> Server {
        Server::start(PROFTPD, &["-e", "LO={lo}", "-e", "HI={hi}"], &[])
    }

    fn conn(&self, user: &str, options: Value) -> Conn {
        Conn {
            protocol: Protocol::Ftp,
            host: "127.0.0.1".into(),
            port: self.port.into(),
            user: user.into(),
            key_file: String::new(),
            options: options.as_object().unwrap().clone().into_iter().collect(),
        }
    }

    async fn open(&self, c: &Conn, pw: &str) -> Result<Box<dyn Fs>, OpenError> {
        let cr = Creds {
            password: pw.into(),
            ..Creds::default()
        };
        self.ftp.open(c, &cr).await
    }

    /// Opens, retrying while the server is still starting.
    async fn open_ready(&self, c: &Conn) -> Box<dyn Fs> {
        let start = Instant::now();
        loop {
            match self.open(c, "pw123").await {
                Ok(f) => return f,
                Err(e) if start.elapsed() > Duration::from_secs(60) => {
                    panic!("server never came up: {e}")
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(300)).await,
            }
        }
    }

    fn exec(&self, sh: &str) {
        docker(&["exec", &self.id, "sh", "-c", sh]);
    }
}

/// NULs, high bytes and CRLF pairs, which an ASCII-mode transfer would corrupt.
fn payload(n: usize) -> Vec<u8> {
    let mut x = 0x2545_f491_4f6c_dd1du64;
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

fn counter() -> (Progress, Arc<AtomicU64>) {
    let n = Arc::new(AtomicU64::new(0));
    let n2 = n.clone();
    (
        Arc::new(move |d| {
            n2.fetch_add(d, Ordering::Relaxed);
        }),
        n,
    )
}

fn find(es: &[Entry], name: &str) -> Entry {
    es.iter()
        .find(|e| e.name == name)
        .unwrap_or_else(|| {
            panic!(
                "{name:?} not in {:?}",
                es.iter().map(|e| &e.name).collect::<Vec<_>>()
            )
        })
        .clone()
}

fn join(dir: &str, name: &str) -> String {
    format!("{}/{name}", dir.trim_end_matches('/'))
}

async fn upload(fs: &dyn Fs, data: &[u8], remote: &str) -> u64 {
    let (p, n) = counter();
    let mut r = data;
    fs.upload(&mut r, remote, p).await.unwrap();
    n.load(Ordering::Relaxed)
}

async fn download(fs: &dyn Fs, remote: &str) -> (Vec<u8>, u64) {
    let (p, n) = counter();
    let mut out = Vec::new();
    fs.download(remote, &mut out, p).await.unwrap();
    (out, n.load(Ordering::Relaxed))
}

/// The file browser surface against a writable directory, without the recursive parts.
async fn exercise(fs: &dyn Fs, base: &str) {
    fs.mkdir(base)
        .await
        .unwrap_or_else(|e| panic!("mkdir {base}: {e}"));

    let data = payload(1_500_000);
    let file = join(base, "blob.bin");
    assert_eq!(
        upload(fs, &data, &file).await,
        data.len() as u64,
        "upload progress"
    );
    let es = fs.list(base).await.unwrap();
    let e = find(&es, "blob.bin");
    assert_eq!(
        (e.size, e.is_dir, e.is_link),
        (data.len() as i64, false, false),
        "{e:?}"
    );
    assert!(e.mod_time > 1_600_000_000, "mod_time {}", e.mod_time);
    let (got, recv) = download(fs, &file).await;
    assert!(got == data, "download differs ({} bytes)", got.len());
    assert_eq!(recv, data.len() as u64, "download progress");

    let renamed = join(base, "renamed.bin");
    fs.rename(&file, &renamed).await.unwrap();
    let es = fs.list(base).await.unwrap();
    assert_eq!(
        es.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
        ["renamed.bin"]
    );

    fs.chmod(&renamed, 0o640).await.unwrap();
    let e = find(&fs.list(base).await.unwrap(), "renamed.bin");
    assert_eq!((e.mode.as_str(), e.octal.as_str()), ("-rw-r-----", "640"));
    let missing = fs.chmod(&join(base, "does-not-exist"), 0o644).await;
    assert!(missing.is_err(), "chmod of a missing path reported success");

    let e = fs.stat(&renamed).await.unwrap();
    assert_eq!(
        (e.name.as_str(), e.size, e.octal.as_str()),
        ("renamed.bin", data.len() as i64, "640")
    );
    assert!(fs.stat(base).await.unwrap().is_dir);
    assert!(fs.stat(&join(base, "nope")).await.is_err());
    assert!(fs.stat("/").await.unwrap().is_dir);

    let sub = join(base, "sub dir");
    fs.mkdir(&sub).await.unwrap();
    assert!(find(&fs.list(base).await.unwrap(), "sub dir").is_dir);
    fs.remove(&sub, true).await.unwrap();
    fs.remove(&renamed, false).await.unwrap();
    assert!(fs.list(base).await.unwrap().is_empty());
    assert!(fs.remove(&join(base, "gone"), false).await.is_err());
    fs.remove(base, true).await.unwrap();
}

async fn browse(server: &Server, options: Value) {
    let c = server.conn("tester", options);
    server.open_ready(&c).await.close().await;
    assert!(
        server.open(&c, "wrong").await.is_err(),
        "wrong password was accepted"
    );
    let fs = server.open(&c, "pw123").await.unwrap();
    let home = fs.home().await.unwrap();
    assert!(!home.is_empty());
    exercise(fs.as_ref(), &join(&home, "browser")).await;
    fs.close().await;
    assert!(fs.home().await.is_err(), "closed Fs must not reconnect");
}

/// Hands out data one 64 KiB step at a time and yields in between, so a cancel can land mid-upload.
struct Trickle {
    left: usize,
    yielded: bool,
}

impl AsyncRead for Trickle {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.yielded {
            self.yielded = true;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        self.yielded = false;
        let n = self.left.min(65_536).min(buf.remaining());
        buf.put_slice(&vec![0xA5; n]);
        self.left -= n;
        Poll::Ready(Ok(()))
    }
}

/// Takes every write one poll late, so a cancel can land between two chunks of a download.
struct YieldingSink {
    yielded: bool,
}

impl AsyncWrite for YieldingSink {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !self.yielded {
            self.yielded = true;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        self.yielded = false;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

async fn cancel_leaves_fs_usable(server: &Server, options: Value) {
    let fs = server.open_ready(&server.conn("tester", options)).await;
    let home = fs.home().await.unwrap();
    let big = join(&home, "big.bin");
    let moved = Arc::new(AtomicU64::new(0));
    let enough = Arc::new(Notify::new());
    let progress: Progress = {
        let (moved, enough) = (moved.clone(), enough.clone());
        Arc::new(move |d| {
            if moved.fetch_add(d, Ordering::Relaxed) + d > 1_000_000 {
                enough.notify_one();
            }
        })
    };
    let mut src = Trickle {
        left: 20_000_000,
        yielded: false,
    };
    tokio::select! {
        r = fs.upload(&mut src, &big, progress) => panic!("upload finished before the cancel: {r:?}"),
        () = enough.notified() => {}
    }
    let sent = moved.load(Ordering::Relaxed);
    assert!(
        sent < 20_000_000,
        "cancel came after the whole upload ({sent})"
    );

    assert!(fs.list(&home).await.is_ok(), "list after cancel");
    let data = payload(300_000);
    let again = join(&home, "after-cancel.bin");
    upload(fs.as_ref(), &data, &again).await;
    assert!(
        download(fs.as_ref(), &again).await.0 == data,
        "round trip after cancel"
    );
    fs.remove(&again, false).await.unwrap();
    // The partial file may or may not exist depending on when the server saw the socket close.
    let _ = fs.remove(&big, false).await;

    // A cancelled download is dropped the same way.
    upload(fs.as_ref(), &payload(8_000_000), &again).await;
    let seen = Arc::new(Notify::new());
    let progress: Progress = {
        let (moved, seen) = (AtomicU64::new(0), seen.clone());
        Arc::new(move |d| {
            if moved.fetch_add(d, Ordering::Relaxed) + d > 500_000 {
                seen.notify_one();
            }
        })
    };
    let mut slow = YieldingSink { yielded: false };
    tokio::select! {
        r = fs.download(&again, &mut slow, progress) => panic!("download finished before the cancel: {r:?}"),
        () = seen.notified() => {}
    }
    assert!(
        fs.list(&home).await.is_ok(),
        "list after cancelled download"
    );
    assert!(download(fs.as_ref(), &again).await.0.len() == 8_000_000);
    fs.remove(&again, false).await.unwrap();
    fs.close().await;
}

#[tokio::test]
async fn plain_file_browser() {
    if !enabled() {
        return;
    }
    let s = Server::vsftpd();
    browse(&s, json!({})).await;
}

#[tokio::test]
async fn pasv_only_when_epsv_is_disabled() {
    if !enabled() {
        return;
    }
    let s = Server::vsftpd();
    browse(&s, json!({"disableEPSV": true})).await;
}

#[tokio::test]
async fn explicit_tls_file_browser() {
    if !enabled() {
        return;
    }
    let s = Server::vsftps(false);
    browse(&s, json!({"tls": "explicit", "insecureSkipVerify": true})).await;
}

#[tokio::test]
async fn implicit_tls_file_browser() {
    if !enabled() {
        return;
    }
    let s = Server::vsftps(true);
    browse(&s, json!({"tls": "implicit", "insecureSkipVerify": true})).await;
}

#[tokio::test]
async fn cancel_leaves_plain_usable() {
    if !enabled() {
        return;
    }
    cancel_leaves_fs_usable(&Server::vsftpd(), json!({})).await;
}

#[tokio::test]
async fn cancel_leaves_explicit_tls_usable() {
    if !enabled() {
        return;
    }
    let s = Server::vsftps(false);
    cancel_leaves_fs_usable(&s, json!({"tls": "explicit", "insecureSkipVerify": true})).await;
}

#[tokio::test]
async fn cancel_leaves_implicit_tls_usable() {
    if !enabled() {
        return;
    }
    let s = Server::vsftps(true);
    cancel_leaves_fs_usable(&s, json!({"tls": "implicit", "insecureSkipVerify": true})).await;
}

#[tokio::test]
async fn anonymous_login_writes_to_pub_and_cannot_chmod() {
    if !enabled() {
        return;
    }
    let s = Server::vsftpd();
    let fs = s.open_ready(&s.conn("", json!({}))).await;
    fs.home().await.unwrap();
    let data = payload(70_000);
    upload(fs.as_ref(), &data, "/pub/anon.bin").await;
    assert!(download(fs.as_ref(), "/pub/anon.bin").await.0 == data);
    assert!(find(&fs.list("/").await.unwrap(), "pub").is_dir);
    find(&fs.list("/pub").await.unwrap(), "anon.bin");
    let err = fs
        .chmod("/pub/anon.bin", 0o600)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.starts_with("server rejected SITE CHMOD: "), "{err}");
    assert!(err.contains("550") || err.contains("ermission"), "{err}");
}

#[tokio::test]
async fn links_and_special_bits_in_listings() {
    if !enabled() {
        return;
    }
    let s = Server::vsftpd();
    let fs = s.open_ready(&s.conn("tester", json!({}))).await;
    // vsftpd masks SITE CHMOD to 0777, so the special bits are set on the server itself.
    s.exec(
        "cd /home/tester && mkdir real sg sticky && echo hi > file.txt && echo x > suid \
         && ln -s real dirlink && ln -s file.txt filelink && ln -s missing broken \
         && chmod 4755 suid && chmod 2755 sg && chmod 1777 sticky",
    );
    let es = fs.list("/").await.unwrap();
    let dirlink = find(&es, "dirlink");
    assert!(dirlink.is_link && dirlink.is_dir, "{dirlink:?}");
    for name in ["filelink", "broken"] {
        let e = find(&es, name);
        assert!(e.is_link && !e.is_dir, "{e:?}");
    }
    let table = [
        ("suid", "4755", "-rwsr-xr-x"),
        ("sg", "2755", "drwxr-sr-x"),
        ("sticky", "1777", "drwxrwxrwt"),
    ];
    for (name, octal, mode) in table {
        let e = find(&es, name);
        assert_eq!((e.octal.as_str(), e.mode.as_str()), (octal, mode), "{name}");
    }
    assert!(!find(&es, "real").is_link);
    // The probe must leave the connection where it was: relative names still resolve.
    assert_eq!(fs.list("").await.unwrap().len(), es.len());
    assert!(fs.stat("/dirlink").await.unwrap().is_link);
}

#[tokio::test]
async fn mlsd_servers_report_unix_mode_and_keep_special_bits() {
    if !enabled() {
        return;
    }
    let s = Server::proftpd();
    let fs = s.open_ready(&s.conn("tester", json!({}))).await;
    s.exec("cd /home/tester && mkdir sg && echo x > su && ln -s sg dirlink && chmod 2755 sg && chown tester su sg");
    fs.chmod("/su", 0o4755).await.unwrap();
    let es = fs.list("/").await.unwrap();
    let su = find(&es, "su");
    assert_eq!(
        (su.octal.as_str(), su.mode.as_str()),
        ("4755", "-rwsr-xr-x")
    );
    let sg = find(&es, "sg");
    assert_eq!(
        (sg.octal.as_str(), sg.mode.as_str(), sg.is_dir),
        ("2755", "drwxr-sr-x", true)
    );
    let link = find(&es, "dirlink");
    assert!(link.is_link && link.is_dir, "{link:?}");
    assert!(!es.iter().any(|e| e.name == "." || e.name == ".."));
    exercise(fs.as_ref(), "/mlsd-browser").await;
}

#[tokio::test]
async fn certificates_are_verified_or_pinned_on_first_use() {
    if !enabled() {
        return;
    }
    let s = Server::vsftps(false);
    // Wait for the server through a pinned connection first.
    let pinned = s.conn(
        "tester",
        json!({"tls": "explicit", "insecureSkipVerify": true}),
    );
    s.open_ready(&pinned).await.close().await;
    let pins_file = s.pins.path().join("ftp_pins");
    let text = std::fs::read_to_string(&pins_file).unwrap();
    assert!(
        text.starts_with(&format!("127.0.0.1:{} ", s.port)),
        "{text}"
    );

    let strict = s.conn("tester", json!({"tls": "explicit"}));
    let err = s
        .open(&strict, "pw123")
        .await
        .err()
        .expect("self-signed certificate accepted")
        .to_string();
    assert!(err.to_lowercase().contains("certificate"), "{err}");

    s.open(&pinned, "pw123").await.unwrap().close().await;
    let (key, _) = text.trim().split_once(' ').unwrap();
    std::fs::write(&pins_file, format!("{key} {}\n", "0".repeat(64))).unwrap();
    let err = s
        .open(&pinned, "pw123")
        .await
        .err()
        .expect("changed certificate accepted")
        .to_string();
    assert!(err.contains("changed"), "{err}");
}

#[tokio::test]
async fn connect_timeout_and_refused_connections_fail_clearly() {
    // No container: a closed local port and an unroutable address.
    let dir = tempfile::tempdir().unwrap();
    let ftp = Ftp::new(dir.path().join("pins"));
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let mut c = Conn {
        protocol: Protocol::Ftp,
        host: "127.0.0.1".into(),
        port: closed.into(),
        user: "u".into(),
        key_file: String::new(),
        options: Default::default(),
    };
    let err = ftp
        .open(&c, &Creds::default())
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(!err.is_empty());
    c.host = "10.255.255.1".into();
    c.port = 21;
    c.options.insert("connectTimeout".into(), json!(1));
    let t = Instant::now();
    let err = ftp
        .open(&c, &Creds::default())
        .await
        .err()
        .unwrap()
        .to_string();
    assert!(
        t.elapsed() < Duration::from_secs(5),
        "took {:?}",
        t.elapsed()
    );
    assert!(
        err.contains("timed out") || err.contains("onnection"),
        "{err}"
    );
}
