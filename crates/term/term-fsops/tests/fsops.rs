//! The fsops operations against an in-memory [`Fs`].

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use term_fsops::{Report, chmod_all, download, remove_all, upload};
use term_session::{BoxFuture, Entry, Fs, FsError, Progress};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Notify;

#[derive(Clone, Default)]
struct Node {
    dir: bool,
    link: bool,
    target: String,
    data: Vec<u8>,
    mode: u32,
}

/// Keyed by absolute path. `chunk` is how many bytes one read or write moves, small and followed
/// by a yield so a cancellation can land in the middle of a file.
struct MemFs {
    nodes: Mutex<BTreeMap<String, Node>>,
    chunk: usize,
}

fn parent(p: &str) -> String {
    match p.rsplit_once('/') {
        Some(("", _)) | None => "/".into(),
        Some((d, _)) => d.into(),
    }
}

fn base(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

impl MemFs {
    fn new() -> MemFs {
        let root = Node {
            dir: true,
            mode: 0o755,
            ..Node::default()
        };
        MemFs {
            nodes: Mutex::new(BTreeMap::from([("/".to_owned(), root)])),
            chunk: 4,
        }
    }

    fn put(self, p: &str, data: &str) -> MemFs {
        self.mkdir_all(&parent(p));
        self.nodes.lock().unwrap().insert(
            p.into(),
            Node {
                data: data.into(),
                mode: 0o644,
                ..Node::default()
            },
        );
        self
    }

    fn mkdir_all(&self, p: &str) {
        let mut n = self.nodes.lock().unwrap();
        let mut p = p.to_owned();
        while p != "/" {
            n.entry(p.clone()).or_insert(Node {
                dir: true,
                mode: 0o755,
                ..Node::default()
            });
            p = parent(&p);
        }
    }

    fn link(self, p: &str, target: &str) -> MemFs {
        self.nodes.lock().unwrap().insert(
            p.into(),
            Node {
                link: true,
                target: target.into(),
                mode: 0o777,
                ..Node::default()
            },
        );
        self
    }

    fn entry(n: &BTreeMap<String, Node>, p: &str, node: &Node) -> Entry {
        let is_dir = if node.link {
            n.get(&node.target).is_some_and(|t| t.dir)
        } else {
            node.dir
        };
        Entry {
            name: base(p).into(),
            size: node.data.len() as i64,
            octal: format!("{:03o}", node.mode),
            is_dir,
            is_link: node.link,
            ..Entry::default()
        }
    }

    /// Files as `path=content`, folders as `path/`, links as `path->target`.
    fn tree(&self) -> Vec<String> {
        self.nodes
            .lock()
            .unwrap()
            .iter()
            .filter(|(p, _)| p.as_str() != "/")
            .map(|(p, n)| match (n.link, n.dir) {
                (true, _) => format!("{p}->{}", n.target),
                (_, true) => format!("{p}/"),
                _ => format!("{p}={}", String::from_utf8_lossy(&n.data)),
            })
            .collect()
    }

    fn octal(&self, p: &str) -> String {
        format!("{:03o}", self.nodes.lock().unwrap()[p].mode)
    }
}

fn fail<T>(p: &str, why: &str) -> Result<T, FsError> {
    Err(FsError(format!("{p}: {why}")))
}

impl Fs for MemFs {
    fn home(&self) -> BoxFuture<'_, Result<String, FsError>> {
        Box::pin(async { Ok("/".to_owned()) })
    }

    fn list<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<Vec<Entry>, FsError>> {
        Box::pin(async move {
            let n = self.nodes.lock().unwrap();
            if !n.get(path).is_some_and(|d| d.dir) {
                return fail(path, "not a directory");
            }
            Ok(n.iter()
                .filter(|(p, _)| p.as_str() != "/" && parent(p) == path)
                .map(|(p, node)| MemFs::entry(&n, p, node))
                .collect())
        })
    }

    fn stat<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<Entry, FsError>> {
        Box::pin(async move {
            let n = self.nodes.lock().unwrap();
            match n.get(path) {
                Some(node) => Ok(MemFs::entry(&n, path, node)),
                None => fail(path, "no such file"),
            }
        })
    }

    fn mkdir<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            let mut n = self.nodes.lock().unwrap();
            if n.contains_key(path) {
                return fail(path, "exists");
            }
            if !n.get(&parent(path)).is_some_and(|d| d.dir) {
                return fail(path, "no parent");
            }
            n.insert(
                path.into(),
                Node {
                    dir: true,
                    mode: 0o755,
                    ..Node::default()
                },
            );
            Ok(())
        })
    }

    fn remove<'a>(&'a self, path: &'a str, is_dir: bool) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            let mut n = self.nodes.lock().unwrap();
            let Some(node) = n.get(path) else {
                return fail(path, "no such file");
            };
            if node.dir != is_dir && !node.link {
                return fail(path, "wrong kind");
            }
            if node.dir && n.keys().any(|q| q.starts_with(&format!("{path}/"))) {
                return fail(path, "not empty");
            }
            n.remove(path);
            Ok(())
        })
    }

    fn rename<'a>(&'a self, from: &'a str, to: &'a str) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            let mut n = self.nodes.lock().unwrap();
            let Some(node) = n.remove(from) else {
                return fail(from, "no such file");
            };
            n.insert(to.into(), node);
            Ok(())
        })
    }

    fn chmod<'a>(&'a self, path: &'a str, mode: u32) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            match self.nodes.lock().unwrap().get_mut(path) {
                Some(node) => {
                    node.mode = mode;
                    Ok(())
                }
                None => fail(path, "no such file"),
            }
        })
    }

    fn download<'a>(
        &'a self,
        remote: &'a str,
        w: &'a mut (dyn AsyncWrite + Send + Unpin),
        progress: Progress,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            let data = match self.nodes.lock().unwrap().get(remote) {
                Some(n) if !n.dir => n.data.clone(),
                _ => return fail(remote, "cannot download"),
            };
            for piece in data.chunks(self.chunk) {
                w.write_all(piece).await?;
                progress(piece.len() as u64);
                tokio::task::yield_now().await;
            }
            Ok(())
        })
    }

    fn upload<'a>(
        &'a self,
        r: &'a mut (dyn AsyncRead + Send + Unpin),
        remote: &'a str,
        progress: Progress,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            if !self
                .nodes
                .lock()
                .unwrap()
                .get(&parent(remote))
                .is_some_and(|d| d.dir)
            {
                return fail(remote, "no parent");
            }
            let mut data = Vec::new();
            let mut buf = vec![0u8; self.chunk];
            loop {
                let n = r.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                data.extend_from_slice(&buf[..n]);
                progress(n as u64);
                tokio::task::yield_now().await;
            }
            self.nodes.lock().unwrap().insert(
                remote.into(),
                Node {
                    data,
                    mode: 0o644,
                    ..Node::default()
                },
            );
            Ok(())
        })
    }

    fn close(&self) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }
}

fn seed() -> MemFs {
    let m = MemFs::new()
        .put("/site/index.html", "<html>")
        .put("/site/css/main.css", "body{}")
        .put("/site/css/deep/x.txt", "x")
        .put("/site/empty/.keep", "")
        .put("/outside/secret.txt", "do not touch")
        .link("/site/loop", "/site")
        .link("/site/outlink", "/outside");
    m.mkdir_all("/site/emptydir");
    m
}

fn local_tree(root: &Path) -> BTreeMap<String, String> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, String>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            let rel = p
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if p.is_dir() {
                out.insert(format!("{rel}/"), String::new());
                walk(root, &p, out);
            } else {
                out.insert(rel, std::fs::read_to_string(&p).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn tree_of(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).into(), (*v).into()))
        .collect()
}

/// Records every report: the distinct names in order and the last position.
#[derive(Default)]
struct Seen {
    names: Mutex<Vec<String>>,
    done: AtomicU64,
    total: AtomicU64,
}

impl Seen {
    fn report(self: &Arc<Self>) -> Report {
        let s = self.clone();
        Arc::new(move |name, done, total| {
            let mut names = s.names.lock().unwrap();
            if names.last().map(String::as_str) != Some(name) {
                names.push(name.to_owned());
            }
            s.done.store(done, Ordering::SeqCst);
            s.total.store(total, Ordering::SeqCst);
        })
    }
}

#[tokio::test]
async fn download_a_single_file_to_the_exact_path() {
    let dst = tempfile::tempdir().unwrap();
    let out = dst.path().join("renamed.html");
    let seen = Arc::new(Seen::default());
    download(&seed(), "/site/index.html", &out, Some(seen.report()))
        .await
        .unwrap();
    assert_eq!(std::fs::read_to_string(&out).unwrap(), "<html>");
    assert_eq!(*seen.names.lock().unwrap(), ["index.html"]);
    assert_eq!(seen.done.load(Ordering::SeqCst), 6);
    assert_eq!(seen.total.load(Ordering::SeqCst), 6);
}

#[tokio::test]
async fn download_a_folder_skips_links_to_folders_and_keeps_empty_ones() {
    let dst = tempfile::tempdir().unwrap();
    let out = dst.path().join("out");
    let seen = Arc::new(Seen::default());
    download(&seed(), "/site", &out, Some(seen.report()))
        .await
        .unwrap();
    assert_eq!(
        local_tree(&out),
        tree_of(&[
            ("css/", ""),
            ("css/deep/", ""),
            ("css/deep/x.txt", "x"),
            ("css/main.css", "body{}"),
            ("empty/", ""),
            ("empty/.keep", ""),
            ("emptydir/", ""),
            ("index.html", "<html>"),
        ])
    );
    let total = (6 + 6 + 1) as u64;
    assert_eq!(seen.done.load(Ordering::SeqCst), total);
    assert_eq!(seen.total.load(Ordering::SeqCst), total);
    assert!(
        seen.names
            .lock()
            .unwrap()
            .contains(&"site/css/main.css".to_owned()),
        "{:?}",
        seen.names.lock().unwrap()
    );
}

#[tokio::test]
async fn download_merges_into_an_existing_folder_and_overwrites_files() {
    let dst = tempfile::tempdir().unwrap();
    std::fs::write(dst.path().join("index.html"), "stale and longer than new").unwrap();
    std::fs::write(dst.path().join("mine.txt"), "keep").unwrap();
    download(&seed(), "/site", dst.path(), None).await.unwrap();
    assert_eq!(
        std::fs::read_to_string(dst.path().join("index.html")).unwrap(),
        "<html>"
    );
    assert_eq!(
        std::fs::read_to_string(dst.path().join("mine.txt")).unwrap(),
        "keep"
    );
}

#[tokio::test]
async fn download_rejects_unsafe_names() {
    let m = MemFs::new().put("/d/ok.txt", "1").put("/d/..\\evil", "x");
    let dst = tempfile::tempdir().unwrap();
    let err = download(&m, "/d", &dst.path().join("d"), None)
        .await
        .unwrap_err();
    assert!(err.0.contains("unsafe"), "{err}");
}

#[tokio::test]
async fn upload_round_trips_a_folder_with_empty_dirs() {
    let src = tempfile::tempdir().unwrap();
    let src = src.path().join("photos");
    for (rel, body) in [
        ("a.txt", "alpha"),
        ("sub/b.txt", "bravo"),
        ("sub/deep/c.txt", "charlie"),
    ] {
        let p = src.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }
    std::fs::create_dir(src.join("emptydir")).unwrap();
    let m = MemFs::new();
    m.mkdir_all("/in");
    let seen = Arc::new(Seen::default());
    upload(&m, &src, "/in/photos", Some(seen.report()))
        .await
        .unwrap();
    assert_eq!(
        m.tree(),
        [
            "/in/",
            "/in/photos/",
            "/in/photos/a.txt=alpha",
            "/in/photos/emptydir/",
            "/in/photos/sub/",
            "/in/photos/sub/b.txt=bravo",
            "/in/photos/sub/deep/",
            "/in/photos/sub/deep/c.txt=charlie",
        ]
    );
    assert_eq!(seen.done.load(Ordering::SeqCst), 5 + 5 + 7);
    assert_eq!(seen.total.load(Ordering::SeqCst), 5 + 5 + 7);

    let back = tempfile::tempdir().unwrap();
    let back = back.path().join("photos");
    download(&m, "/in/photos", &back, None).await.unwrap();
    let got = local_tree(&back);
    assert_eq!(got["sub/deep/c.txt"], "charlie");
    assert!(got.contains_key("emptydir/"));
}

#[tokio::test]
async fn upload_into_an_existing_folder_merges() {
    let src = tempfile::tempdir().unwrap();
    std::fs::write(src.path().join("n.txt"), "new").unwrap();
    let m = MemFs::new().put("/dst/old.txt", "old");
    upload(&m, src.path(), "/dst", None).await.unwrap();
    assert_eq!(m.tree(), ["/dst/", "/dst/n.txt=new", "/dst/old.txt=old"]);
}

#[tokio::test]
async fn upload_keeps_empty_folders_and_names_a_missing_source() {
    let src = tempfile::tempdir().unwrap();
    std::fs::write(src.path().join("f.txt"), "f").unwrap();
    std::fs::create_dir(src.path().join("real")).unwrap();
    let m = MemFs::new();
    upload(&m, src.path(), "/x", None).await.unwrap();
    assert_eq!(m.tree(), ["/x/", "/x/f.txt=f", "/x/real/"]);
    let err = upload(&m, &src.path().join("missing"), "/y", None)
        .await
        .unwrap_err();
    assert!(err.0.starts_with("stat "), "{err}");
}

/// Dropping the future is how a transfer is cancelled: stop polling it from the middle of a file.
#[tokio::test]
async fn dropping_a_download_leaves_no_partial_file() {
    let dst = tempfile::tempdir().unwrap();
    let out = dst.path().join("out");
    let m = MemFs::new().put("/big.bin", &"z".repeat(1000));
    let stop = Arc::new(Notify::new());
    let report: Report = {
        let stop = stop.clone();
        Arc::new(move |_, done, _| {
            if done >= 100 {
                stop.notify_one();
            }
        })
    };
    tokio::select! {
        r = download(&m, "/big.bin", &out, Some(report)) => panic!("finished: {r:?}"),
        () = stop.notified() => {}
    }
    assert!(!out.exists(), "partial file left behind");
}

#[tokio::test]
async fn remove_all_cases() {
    #[allow(clippy::type_complexity)]
    let cases: [(&str, &str, bool, Option<&[&str]>); 4] = [
        ("file", "/site/index.html", false, None),
        (
            "non-empty folder keeps what links point at",
            "/site",
            true,
            Some(&["/outside/", "/outside/secret.txt=do not touch"]),
        ),
        (
            "link to folder is unlinked, not followed",
            "/site/outlink",
            true,
            None,
        ),
        ("wrong hint is corrected by stat", "/site/css", false, None),
    ];
    for (name, target, is_dir, want) in cases {
        let m = seed();
        remove_all(&m, target, is_dir).await.unwrap();
        assert!(
            m.stat(target).await.is_err(),
            "{name}: {target} still exists"
        );
        if let Some(want) = want {
            assert_eq!(m.tree(), want, "{name}");
        }
        assert!(
            m.stat("/outside/secret.txt").await.is_ok(),
            "{name}: link target was damaged"
        );
    }
}

#[tokio::test]
async fn chmod_all_children_first_and_never_through_links() {
    let m = seed();
    chmod_all(&m, "/site", 0o700, true).await.unwrap();
    for p in [
        "/site",
        "/site/css",
        "/site/css/deep/x.txt",
        "/site/index.html",
    ] {
        assert_eq!(m.octal(p), "700", "{p}");
    }
    assert_eq!(m.octal("/outside/secret.txt"), "644", "link target changed");

    let m = seed();
    chmod_all(&m, "/site", 0o4755, false).await.unwrap();
    assert_eq!(m.octal("/site"), "4755");
    assert_eq!(
        m.octal("/site/index.html"),
        "644",
        "non-recursive touched a child"
    );
}
