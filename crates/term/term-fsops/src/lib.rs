//! What a file browser does on top of [`Fs`] and the local disk: recursive transfer, remove and
//! chmod, and local listings.
//!
//! Every operation is cancelled by dropping its future, which is why none takes a token.

pub mod local;
mod transfer;
mod tree;
mod wire;

use std::io;
use std::path::Path;
use std::sync::Arc;

use term_session::{Entry, FsError};

pub use transfer::{download, upload};
pub use tree::{chmod_all, remove_all};
pub use wire::WireEntry;

/// Called with the file in flight, the bytes moved so far and the bytes of the whole transfer.
pub type Report = Arc<dyn Fn(&str, u64, u64) + Send + Sync>;

/// Puts folders first, then orders by name ignoring case.
pub fn sort_entries(entries: &mut [Entry]) {
    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.name.cmp(&b.name))
    });
}

/// `op path: reason`, without Rust's " (os error N)" suffix.
pub(crate) fn io_err(op: &str, path: &Path, e: &io::Error) -> FsError {
    let text = e.to_string();
    let reason = text
        .rfind(" (os error ")
        .map_or(text.as_str(), |i| &text[..i]);
    FsError(format!("{op} {}: {reason}", path.display()))
}

/// Joins a slash path with a relative one that never starts with a slash. Either may be empty.
pub(crate) fn join(dir: &str, rel: &str) -> String {
    if rel.is_empty() {
        dir.to_owned()
    } else if dir.is_empty() {
        rel.to_owned()
    } else if dir.ends_with('/') {
        format!("{dir}{rel}")
    } else {
        format!("{dir}/{rel}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorts_folders_first_then_case_insensitively() {
        let e = |name: &str, is_dir| Entry {
            name: name.into(),
            is_dir,
            ..Entry::default()
        };
        let mut es = vec![
            e("b.txt", false),
            e("Zed", true),
            e("A.txt", false),
            e("alpha", true),
            e("a.txt", false),
        ];
        sort_entries(&mut es);
        let names: Vec<_> = es.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["alpha", "Zed", "A.txt", "a.txt", "b.txt"]);
    }

    #[test]
    fn join_handles_roots_and_empty_parts() {
        assert_eq!(join("/a", ""), "/a");
        assert_eq!(join("/", "x"), "/x");
        assert_eq!(join("/a/", "x/y"), "/a/x/y");
        assert_eq!(join(".", "x"), "./x");
        assert_eq!(join("", "x"), "x");
    }
}
