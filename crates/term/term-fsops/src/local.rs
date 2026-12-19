//! The local half of the file browser: listing and the few edits `local.*` offers.

use std::fs::{self, Metadata};
use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use term_session::{Entry, FsError};
use time::OffsetDateTime;

use crate::io_err;

pub struct Listing {
    pub path: String,
    pub entries: Vec<Entry>,
}

/// Lists a folder, folders first. An empty path means the drives on Windows and the home folder
/// elsewhere.
pub fn list(dir: &str) -> Result<Listing, FsError> {
    let dir = if dir.is_empty() {
        match start()? {
            Start::Drives(listing) => return Ok(listing),
            Start::Dir(home) => home,
        }
    } else {
        PathBuf::from(dir)
    };
    let abs = std::path::absolute(&dir).map_err(|e| io_err("open", &dir, &e))?;
    let read = fs::read_dir(&abs).map_err(|e| io_err("open", &abs, &e))?;
    let mut entries: Vec<Entry> = read
        .filter_map(|de| {
            let de = de.ok()?;
            let meta = de.metadata().ok()?;
            Some(entry(&de.file_name().to_string_lossy(), &meta, &de.path()))
        })
        .collect();
    crate::sort_entries(&mut entries);
    Ok(Listing {
        path: abs.to_string_lossy().into_owned(),
        entries,
    })
}

fn entry(name: &str, meta: &Metadata, path: &Path) -> Entry {
    let is_link = meta.file_type().is_symlink();
    // A link reports the target's kind and size when the target exists, so the UI can open it.
    let target = if is_link {
        fs::metadata(path).ok()
    } else {
        None
    };
    let shown = target.as_ref().unwrap_or(meta);
    Entry {
        name: name.to_string(),
        size: shown.len() as i64,
        mode: mode_string(meta),
        octal: format!("{:o}", permission_bits(meta)),
        mod_time: meta.modified().map_or(0, unix_seconds),
        is_dir: shown.is_dir(),
        is_link,
    }
}

fn unix_seconds(t: SystemTime) -> i64 {
    OffsetDateTime::from(t).unix_timestamp()
}

/// Unix-style `drwxr-xr-x` (the setuid, setgid and sticky letters are
/// not reproduced).
fn mode_string(meta: &Metadata) -> String {
    let ft = meta.file_type();
    let kind = if ft.is_dir() {
        'd'
    } else if ft.is_symlink() {
        'L'
    } else {
        '-'
    };
    let bits = permission_bits(meta);
    let mut s = String::with_capacity(10);
    s.push(kind);
    for shift in [6, 3, 0] {
        let triple = (bits >> shift) & 0o7;
        s.push(if triple & 4 != 0 { 'r' } else { '-' });
        s.push(if triple & 2 != 0 { 'w' } else { '-' });
        s.push(if triple & 1 != 0 { 'x' } else { '-' });
    }
    s
}

#[cfg(unix)]
fn permission_bits(meta: &Metadata) -> u32 {
    std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o777
}

/// Windows has no mode bits. Report 0666 (0444 when read-only) and adds execute for folders.
#[cfg(windows)]
fn permission_bits(meta: &Metadata) -> u32 {
    let base = if meta.permissions().readonly() {
        0o444
    } else {
        0o666
    };
    if meta.is_dir() { base | 0o111 } else { base }
}

/// Where an empty path starts: the drives on Windows, the home folder elsewhere.
enum Start {
    #[cfg_attr(not(windows), allow(dead_code))]
    Drives(Listing),
    #[cfg_attr(windows, allow(dead_code))]
    Dir(PathBuf),
}

#[cfg(windows)]
fn start() -> Result<Start, FsError> {
    use windows_sys::Win32::Storage::FileSystem::GetLogicalDrives;
    // SAFETY: takes no arguments and only reads system state.
    let mask = unsafe { GetLogicalDrives() };
    let entries = (0..26u8)
        .filter(|i| mask & (1 << i) != 0)
        .map(|i| Entry {
            name: format!("{}:\\", char::from(b'A' + i)),
            is_dir: true,
            ..Entry::default()
        })
        .collect();
    Ok(Start::Drives(Listing {
        path: String::new(),
        entries,
    }))
}

#[cfg(not(windows))]
fn start() -> Result<Start, FsError> {
    dirs::home_dir()
        .map(Start::Dir)
        .ok_or_else(|| FsError::new("home directory not found"))
}

pub fn mkdir(path: &str) -> Result<(), FsError> {
    fs::create_dir(path).map_err(|e| io_err("mkdir", Path::new(path), &e))
}

/// Removes a file or a whole folder, links unfollowed. A missing path is not an error.
pub fn remove(path: &str) -> Result<(), FsError> {
    let path = Path::new(path);
    remove_all(path).map_err(|e| io_err("remove", path, &e))
}

fn remove_all(path: &Path) -> io::Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if meta.is_dir() {
        fs::remove_dir_all(path)
    } else {
        // A link to a folder is a folder entry on Windows and needs remove_dir.
        fs::remove_file(path).or_else(|e| fs::remove_dir(path).map_err(|_| e))
    }
}

pub fn rename(from: &str, to: &str) -> Result<(), FsError> {
    fs::rename(from, to).map_err(|e| io_err("rename", Path::new(&format!("{from} {to}")), &e))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(l: &Listing) -> Vec<&str> {
        l.entries.iter().map(|e| e.name.as_str()).collect()
    }

    #[test]
    fn lists_folders_first_then_by_name_ignoring_case() {
        let dir = tempfile::tempdir().unwrap();
        for f in ["b.txt", "A.txt", "c.txt"] {
            fs::write(dir.path().join(f), "x").unwrap();
        }
        for d in ["zeta", "Alpha"] {
            fs::create_dir(dir.path().join(d)).unwrap();
        }
        let l = list(dir.path().to_str().unwrap()).unwrap();
        assert_eq!(names(&l), ["Alpha", "zeta", "A.txt", "b.txt", "c.txt"]);
        assert_eq!(
            l.path,
            std::path::absolute(dir.path()).unwrap().to_str().unwrap()
        );
        let a = &l.entries[2];
        assert_eq!((a.size, a.is_dir, a.is_link), (1, false, false));
        assert!(a.mode.starts_with('-') && a.mode.len() == 10, "{}", a.mode);
        assert!(l.entries[0].mode.starts_with('d'));
        for e in &l.entries {
            let bits = e.mode[1..]
                .bytes()
                .fold(0, |acc, c| acc << 1 | u32::from(c != b'-'));
            assert_eq!(e.octal, format!("{bits:o}"), "octal and mode of {}", e.name);
        }
        assert!(a.mod_time > 1_600_000_000, "{}", a.mod_time);
    }

    #[test]
    fn a_missing_folder_and_a_file_are_errors() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("f");
        fs::write(&file, "").unwrap();
        assert!(list(dir.path().join("nope").to_str().unwrap()).is_err());
        assert!(list(file.to_str().unwrap()).is_err());
    }

    #[test]
    fn the_empty_path_lists_the_roots() {
        let l = list("").unwrap();
        if cfg!(windows) {
            assert_eq!(l.path, "");
            assert!(
                l.entries
                    .iter()
                    .all(|e| e.is_dir && e.name.ends_with(":\\"))
            );
            assert!(!l.entries.is_empty());
        } else {
            assert_eq!(Path::new(&l.path), dirs::home_dir().unwrap());
        }
    }

    #[test]
    fn remove_takes_files_folders_and_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let tree = dir.path().join("t");
        fs::create_dir_all(tree.join("a/b")).unwrap();
        fs::write(tree.join("a/b/f"), "x").unwrap();
        remove(tree.to_str().unwrap()).unwrap();
        assert!(!tree.exists());
        remove(tree.to_str().unwrap()).unwrap();
        let f = dir.path().join("f");
        fs::write(&f, "").unwrap();
        remove(f.to_str().unwrap()).unwrap();
        assert!(!f.exists());
    }

    #[test]
    fn mkdir_and_rename_report_go_style_errors() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().join("d");
        mkdir(d.to_str().unwrap()).unwrap();
        let again = mkdir(d.to_str().unwrap()).unwrap_err().to_string();
        assert!(
            again.starts_with("mkdir ") && !again.contains("os error"),
            "{again}"
        );
        let moved = dir.path().join("e");
        rename(d.to_str().unwrap(), moved.to_str().unwrap()).unwrap();
        assert!(moved.is_dir() && !d.exists());
    }
}
