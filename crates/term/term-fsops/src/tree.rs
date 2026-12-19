//! Recursive remove and chmod.

use term_session::{BoxFuture, Fs, FsError};

use crate::join;

/// Deletes `path` and everything under it. Symbolic links are unlinked, never followed.
/// `is_dir` is only a hint for when `path` cannot be statted.
pub async fn remove_all(fs: &dyn Fs, path: &str, is_dir: bool) -> Result<(), FsError> {
    let is_dir = match fs.stat(path).await {
        Ok(e) => e.is_dir && !e.is_link,
        Err(_) => is_dir,
    };
    remove_tree(fs, path, is_dir).await
}

fn remove_tree<'a>(
    fs: &'a dyn Fs,
    path: &'a str,
    is_dir: bool,
) -> BoxFuture<'a, Result<(), FsError>> {
    Box::pin(async move {
        if is_dir {
            for c in fs.list(path).await? {
                remove_tree(fs, &join(path, &c.name), c.is_dir && !c.is_link).await?;
            }
        }
        fs.remove(path, is_dir).await
    })
}

/// Sets `mode` on `path` and, when `recursive`, on everything under it. Links are skipped because
/// their targets may live outside the tree. Children change before their folder so a restrictive
/// mode cannot lock the walk out.
pub async fn chmod_all(fs: &dyn Fs, path: &str, mode: u32, recursive: bool) -> Result<(), FsError> {
    let is_dir = recursive
        && match fs.stat(path).await {
            Ok(e) => e.is_dir && !e.is_link,
            Err(_) => false,
        };
    chmod_tree(fs, path, mode, is_dir).await
}

fn chmod_tree<'a>(
    fs: &'a dyn Fs,
    path: &'a str,
    mode: u32,
    is_dir: bool,
) -> BoxFuture<'a, Result<(), FsError>> {
    Box::pin(async move {
        if is_dir {
            for c in fs.list(path).await? {
                if !c.is_link {
                    chmod_tree(fs, &join(path, &c.name), mode, c.is_dir).await?;
                }
            }
        }
        fs.chmod(path, mode).await
    })
}
