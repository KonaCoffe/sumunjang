//! Recursive download and upload between an [`Fs`] and the local disk.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use term_session::{BoxFuture, Fs, FsError, Progress};
use tokio::io::AsyncWriteExt;

use crate::{Report, io_err, join};

/// One item of a transfer plan. `rel` is slash separated and empty for the root.
struct Step {
    rel: String,
    dir: bool,
    size: u64,
}

/// Counts bytes across the whole plan, so a folder reports one steady progress bar.
struct Meter {
    report: Option<Report>,
    name: Mutex<String>,
    done: AtomicU64,
    total: u64,
}

impl Meter {
    fn new(plan: &[Step], report: Option<Report>) -> Arc<Meter> {
        Arc::new(Meter {
            report,
            name: Mutex::default(),
            done: AtomicU64::new(0),
            total: plan.iter().filter(|s| !s.dir).map(|s| s.size).sum(),
        })
    }

    fn emit(&self, done: u64) {
        if let Some(report) = &self.report {
            let name = self.name.lock().unwrap_or_else(PoisonError::into_inner);
            report(&name, done, self.total);
        }
    }

    fn start(&self, name: String) {
        *self.name.lock().unwrap_or_else(PoisonError::into_inner) = name;
        self.emit(self.done.load(Ordering::SeqCst));
    }

    fn progress(self: &Arc<Self>) -> Progress {
        let m = self.clone();
        Arc::new(move |n| m.emit(m.done.fetch_add(n, Ordering::SeqCst) + n))
    }
}

fn display_name(root: &str, rel: &str) -> String {
    join(root, rel)
}

/// Rejects names that would escape the destination or name a different file on this OS.
fn safe_name(name: &str) -> Result<(), FsError> {
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\\', '\0']) {
        return Err(FsError(format!("refusing unsafe file name {name:?}")));
    }
    Ok(())
}

fn remote_base(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return "/";
    }
    trimmed.rsplit('/').next().unwrap_or(trimmed)
}

fn local_path(root: &Path, rel: &str) -> PathBuf {
    let mut p = root.to_path_buf();
    p.extend(rel.split('/').filter(|c| !c.is_empty()));
    p
}

/// Copies the remote file or folder at `remote` to exactly `local`. Links to folders are not
/// followed inside a tree, which keeps cyclic links from running forever. Existing folders are
/// merged into and existing files overwritten.
pub async fn download(
    fs: &dyn Fs,
    remote: &str,
    local: &Path,
    report: Option<Report>,
) -> Result<(), FsError> {
    let root = fs.stat(remote).await?;
    let mut plan = vec![Step {
        rel: String::new(),
        dir: root.is_dir,
        size: root.size.max(0) as u64,
    }];
    if root.is_dir {
        plan_remote(fs, remote, "", &mut plan).await?;
    }
    let meter = Meter::new(&plan, report);
    let base = remote_base(remote);
    for s in plan {
        let dst = local_path(local, &s.rel);
        if s.dir {
            tokio::fs::create_dir_all(&dst)
                .await
                .map_err(|e| io_err("mkdir", &dst, &e))?;
            continue;
        }
        meter.start(display_name(base, &s.rel));
        download_file(fs, &join(remote, &s.rel), &dst, &meter).await?;
    }
    Ok(())
}

fn plan_remote<'a>(
    fs: &'a dyn Fs,
    dir: &'a str,
    rel: &'a str,
    plan: &'a mut Vec<Step>,
) -> BoxFuture<'a, Result<(), FsError>> {
    Box::pin(async move {
        for c in fs.list(&join(dir, rel)).await? {
            safe_name(&c.name)?;
            let child = join(rel, &c.name);
            if c.is_dir && c.is_link {
                continue;
            }
            if c.is_dir {
                plan.push(Step {
                    rel: child.clone(),
                    dir: true,
                    size: 0,
                });
                plan_remote(fs, dir, &child, plan).await?;
            } else {
                plan.push(Step {
                    rel: child,
                    dir: false,
                    size: c.size.max(0) as u64,
                });
            }
        }
        Ok(())
    })
}

/// A local file being written. Dropped unfinished, whether by an error or because the transfer
/// was cancelled by dropping its future, it deletes what it wrote.
struct Partial {
    path: PathBuf,
    file: Option<tokio::fs::File>,
}

impl Drop for Partial {
    fn drop(&mut self) {
        if self.file.take().is_some() {
            let _ = fs::remove_file(&self.path);
        }
    }
}

async fn download_file(
    fs: &dyn Fs,
    remote: &str,
    local: &Path,
    meter: &Arc<Meter>,
) -> Result<(), FsError> {
    if let Some(parent) = local.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| io_err("mkdir", parent, &e))?;
    }
    let file = tokio::fs::File::create(local)
        .await
        .map_err(|e| io_err("create", local, &e))?;
    let mut partial = Partial {
        path: local.to_owned(),
        file: Some(file),
    };
    let out = partial.file.as_mut().expect("just set");
    fs.download(remote, out, meter.progress()).await?;
    // tokio's File buffers writes: without the flush the tail may never reach the disk.
    out.flush().await?;
    partial.file = None;
    Ok(())
}

/// Copies the local file or folder at `local` to exactly `remote`. Links to folders are skipped.
pub async fn upload(
    fs: &dyn Fs,
    local: &Path,
    remote: &str,
    report: Option<Report>,
) -> Result<(), FsError> {
    let st = tokio::fs::metadata(local)
        .await
        .map_err(|e| io_err("stat", local, &e))?;
    let mut plan = vec![Step {
        rel: String::new(),
        dir: st.is_dir(),
        size: st.len(),
    }];
    if st.is_dir() {
        let root = local.to_owned();
        let found = tokio::task::spawn_blocking(move || plan_local(&root))
            .await
            .map_err(FsError::new)??;
        plan.extend(found);
    } else if !st.is_file() {
        return Err(FsError(format!(
            "{} is not a regular file",
            local.display()
        )));
    }
    let meter = Meter::new(&plan, report);
    let base = local
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    for s in plan {
        let dst = join(remote, &s.rel);
        if s.dir {
            ensure_remote_dir(fs, &dst).await?;
            continue;
        }
        meter.start(display_name(&base, &s.rel));
        let src = local_path(local, &s.rel);
        let mut file = tokio::fs::File::open(&src)
            .await
            .map_err(|e| io_err("open", &src, &e))?;
        fs.upload(&mut file, &dst, meter.progress()).await?;
    }
    Ok(())
}

fn plan_local(root: &Path) -> Result<Vec<Step>, FsError> {
    fn walk(dir: &Path, rel: &str, plan: &mut Vec<Step>) -> Result<(), FsError> {
        let mut children: Vec<_> = fs::read_dir(dir)
            .and_then(|rd| rd.collect::<Result<Vec<_>, _>>())
            .map_err(|e| io_err("open", dir, &e))?;
        children.sort_by_key(|c| c.file_name());
        for c in children {
            let name = c.file_name().to_string_lossy().into_owned();
            let path = c.path();
            let child = join(rel, &name);
            let kind = c.file_type().map_err(|e| io_err("stat", &path, &e))?;
            // A link counts as what it points at, except that links to folders are skipped. A link
            // whose target is gone is skipped too.
            let meta = if kind.is_symlink() {
                match fs::metadata(&path) {
                    Ok(m) if !m.is_dir() => m,
                    _ => continue,
                }
            } else {
                c.metadata().map_err(|e| io_err("stat", &path, &e))?
            };
            if meta.is_dir() {
                plan.push(Step {
                    rel: child.clone(),
                    dir: true,
                    size: 0,
                });
                walk(&path, &child, plan)?;
            } else if meta.is_file() {
                plan.push(Step {
                    rel: child,
                    dir: false,
                    size: meta.len(),
                });
            }
        }
        Ok(())
    }
    let mut plan = Vec::new();
    walk(root, "", &mut plan)?;
    Ok(plan)
}

async fn ensure_remote_dir(fs: &dyn Fs, path: &str) -> Result<(), FsError> {
    let err = match fs.mkdir(path).await {
        Ok(()) => return Ok(()),
        Err(e) => e,
    };
    match fs.stat(path).await {
        Ok(e) if e.is_dir => Ok(()),
        _ => Err(err),
    }
}
