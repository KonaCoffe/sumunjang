//! Clipboard files in transit. The sender walks what was copied into a flat list of entries and streams each file
//! in chunks; the receiver rebuilds the tree under a scratch folder and reports the top level paths to put on its
//! own clipboard. Nothing here touches the clipboard itself, so both halves run and test anywhere.

use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::wire::{ClipEntry, Message};

/// More than this is not copied: the transfer happens when the clipboard changes, not when it is pasted, so an
/// accidental copy of a huge folder must not start a huge transfer.
pub const MAX_TOTAL: u64 = 1 << 30;
pub const MAX_ENTRIES: usize = 20_000;
/// Small enough that a chunk never holds up a screen frame for long on a slow link.
pub const CHUNK: usize = 32 * 1024;

/// What a clipboard holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    Text(String),
    Files(Vec<PathBuf>),
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

fn walk(path: &Path, rel: &str, out: &mut Vec<(PathBuf, ClipEntry)>, total: &mut u64) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    // Links could point anywhere, and reparse points loop; only real files and folders travel.
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    if out.len() >= MAX_ENTRIES {
        return Err(invalid(format!("more than {MAX_ENTRIES} files")));
    }
    if meta.is_dir() {
        out.push((path.to_owned(), ClipEntry { path: rel.to_owned(), size: 0, dir: true }));
        let mut children: Vec<_> = fs::read_dir(path)?.collect::<Result<_, _>>()?;
        children.sort_by_key(|c| c.file_name());
        for child in children {
            let Some(name) = child.file_name().to_str().map(str::to_owned) else { continue };
            walk(&child.path(), &format!("{rel}/{name}"), out, total)?;
        }
    } else if meta.is_file() {
        *total += meta.len();
        if *total > MAX_TOTAL {
            return Err(invalid(format!("more than {} MB", MAX_TOTAL >> 20)));
        }
        out.push((path.to_owned(), ClipEntry { path: rel.to_owned(), size: meta.len(), dir: false }));
    }
    Ok(())
}

/// Streams copied files out, one chunk at a time.
pub struct Outbox {
    id: u32,
    files: Vec<(PathBuf, ClipEntry)>,
    index: usize,
    offset: u64,
    open: Option<File>,
}

impl Outbox {
    /// Fails when the selection is larger than the limits or something in it cannot be read.
    pub fn new(id: u32, paths: &[PathBuf]) -> io::Result<Outbox> {
        let mut files = Vec::new();
        let mut total = 0;
        for p in paths {
            let name = p.file_name().and_then(|n| n.to_str()).ok_or_else(|| invalid("a copied item has no usable name"))?;
            walk(p, name, &mut files, &mut total)?;
        }
        if files.is_empty() {
            return Err(invalid("nothing to send"));
        }
        Ok(Outbox { id, files, index: 0, offset: 0, open: None })
    }

    pub fn offer(&self) -> Message {
        Message::ClipFiles { id: self.id, entries: self.files.iter().map(|(_, e)| e.clone()).collect() }
    }

    /// The next piece, or `None` when every byte has been sent.
    pub fn next_chunk(&mut self) -> io::Result<Option<Message>> {
        loop {
            let Some((path, entry)) = self.files.get(self.index) else { return Ok(None) };
            if entry.dir || self.offset >= entry.size {
                self.index += 1;
                self.offset = 0;
                self.open = None;
                continue;
            }
            let file = match &mut self.open {
                Some(f) => f,
                None => self.open.insert(File::open(path)?),
            };
            let want = ((entry.size - self.offset) as usize).min(CHUNK);
            let mut data = vec![0u8; want];
            file.read_exact(&mut data).map_err(|e| {
                if e.kind() == io::ErrorKind::UnexpectedEof { invalid(format!("{} changed while it was copied", entry.path)) } else { e }
            })?;
            let msg = Message::FileChunk { id: self.id, index: self.index as u32, offset: self.offset, data };
            self.offset += want as u64;
            return Ok(Some(msg));
        }
    }
}

/// A name that is safe to create under the scratch folder: no way up, no drive, no characters Windows refuses.
fn safe_relative(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && path.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && !part.ends_with(['.', ' '])
                && !part.contains(['\\', ':', '<', '>', '"', '|', '?', '*'])
                && !part.chars().any(char::is_control)
        })
}

/// Rebuilds offered files under a scratch folder.
pub struct Inbox {
    id: u32,
    root: PathBuf,
    entries: Vec<ClipEntry>,
    open: Option<(u32, File)>,
    written: Vec<u64>,
    remaining: u64,
}

impl Inbox {
    /// Starts receiving. Earlier scratch folders are deleted: only the newest copy can still be pasted.
    pub fn begin(base: &Path, id: u32, entries: Vec<ClipEntry>) -> io::Result<Inbox> {
        if entries.is_empty() || entries.len() > MAX_ENTRIES {
            return Err(invalid("the offer has no files or too many"));
        }
        let mut total = 0u64;
        for e in &entries {
            if !safe_relative(&e.path) {
                return Err(invalid(format!("refusing the unsafe path {:?}", e.path)));
            }
            total = total.saturating_add(e.size);
        }
        if total > MAX_TOTAL {
            return Err(invalid("the offer is larger than the limit"));
        }
        if base.exists() {
            let _ = fs::remove_dir_all(base);
        }
        let root = base.join(id.to_string());
        fs::create_dir_all(&root)?;
        for e in &entries {
            let target = root.join(&e.path);
            if e.dir {
                fs::create_dir_all(&target)?;
            } else {
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                }
                File::create(&target)?;
            }
        }
        let written = vec![0; entries.len()];
        Ok(Inbox { id, root, entries, open: None, written, remaining: total })
    }

    pub fn id(&self) -> u32 {
        self.id
    }

    pub fn is_complete(&self) -> bool {
        self.remaining == 0
    }

    /// Stores one chunk. Chunks must arrive in order, which a sender that follows `Outbox` guarantees.
    pub fn chunk(&mut self, index: u32, offset: u64, data: &[u8]) -> io::Result<()> {
        let i = index as usize;
        let entry = self.entries.get(i).filter(|e| !e.dir).ok_or_else(|| invalid("chunk for a file that was not offered"))?;
        let end = offset.checked_add(data.len() as u64).ok_or_else(|| invalid("chunk overflows"))?;
        if offset != self.written[i] || end > entry.size {
            return Err(invalid(format!("chunk of {} is out of order or too long", entry.path)));
        }
        if self.open.as_ref().is_none_or(|(open, _)| *open != index) {
            let mut f = fs::OpenOptions::new().write(true).open(self.root.join(&entry.path))?;
            f.seek(SeekFrom::Start(offset))?;
            self.open = Some((index, f));
        }
        let (_, f) = self.open.as_mut().expect("opened above");
        f.write_all(data)?;
        self.written[i] = end;
        self.remaining -= data.len() as u64;
        if end == entry.size {
            self.open = None;
        }
        Ok(())
    }

    /// The items to put on the clipboard: every entry that is not inside another.
    pub fn top_level(&self) -> Vec<PathBuf> {
        self.entries.iter().filter(|e| !e.path.contains('/')).map(|e| self.root.join(&e.path)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("sumunjang-clip-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn transfer(mut out: Outbox, base: &Path) -> Inbox {
        let Message::ClipFiles { id, entries } = out.offer() else { panic!("offer is ClipFiles") };
        let mut inbox = Inbox::begin(base, id, entries).unwrap();
        while let Some(Message::FileChunk { index, offset, data, .. }) = out.next_chunk().unwrap() {
            inbox.chunk(index, offset, &data).unwrap();
        }
        inbox
    }

    #[test]
    fn a_folder_with_a_large_file_arrives_intact() {
        let src = scratch("src");
        let tree = src.join("프로젝트");
        fs::create_dir_all(tree.join("sub/empty")).unwrap();
        let big: Vec<u8> = (0..CHUNK * 3 + 17).map(|i| (i % 251) as u8).collect();
        fs::write(tree.join("sub/big.bin"), &big).unwrap();
        fs::write(tree.join("note.txt"), "hi").unwrap();
        fs::write(tree.join("zero"), "").unwrap();
        let single = src.join("single.txt");
        fs::write(&single, "one").unwrap();

        let dst = scratch("dst");
        let inbox = transfer(Outbox::new(1, &[tree.clone(), single]).unwrap(), &dst.join("clip"));

        assert!(inbox.is_complete());
        let tops = inbox.top_level();
        assert_eq!(tops.len(), 2);
        let got = &tops[0];
        assert_eq!(fs::read(got.join("sub/big.bin")).unwrap(), big);
        assert_eq!(fs::read_to_string(got.join("note.txt")).unwrap(), "hi");
        assert!(got.join("sub/empty").is_dir());
        assert_eq!(fs::read(got.join("zero")).unwrap().len(), 0);
        assert_eq!(fs::read_to_string(&tops[1]).unwrap(), "one");
    }

    #[test]
    fn a_new_copy_replaces_the_previous_scratch_folder() {
        let src = scratch("replace-src");
        fs::write(src.join("a"), "a").unwrap();
        fs::write(src.join("b"), "b").unwrap();
        let base = scratch("replace-dst").join("clip");
        let first = transfer(Outbox::new(1, &[src.join("a")]).unwrap(), &base);
        let first_path = first.top_level()[0].clone();
        transfer(Outbox::new(2, &[src.join("b")]).unwrap(), &base);
        assert!(!first_path.exists());
    }

    #[test]
    fn hostile_offers_are_refused() {
        let base = scratch("hostile").join("clip");
        for path in ["../x", "/abs", "a/../b", "a\\b", "C:/x", "a//b", "", "dir/", "con?", "x."] {
            let e = vec![ClipEntry { path: path.into(), size: 1, dir: false }];
            assert!(Inbox::begin(&base, 1, e).is_err(), "{path:?} must be refused");
        }
        let huge = vec![ClipEntry { path: "a".into(), size: MAX_TOTAL + 1, dir: false }];
        assert!(Inbox::begin(&base, 1, huge).is_err());
        assert!(Inbox::begin(&base, 1, vec![]).is_err());
    }

    #[test]
    fn chunks_out_of_order_or_past_the_end_are_refused() {
        let base = scratch("order").join("clip");
        let mut inbox = Inbox::begin(&base, 1, vec![ClipEntry { path: "f".into(), size: 4, dir: false }]).unwrap();
        assert!(inbox.chunk(0, 2, b"zz").is_err(), "gap");
        assert!(inbox.chunk(0, 0, b"12345").is_err(), "too long");
        assert!(inbox.chunk(1, 0, b"1").is_err(), "unknown file");
        inbox.chunk(0, 0, b"12").unwrap();
        inbox.chunk(0, 2, b"34").unwrap();
        assert!(inbox.is_complete());
        assert_eq!(fs::read(base.join("1/f")).unwrap(), b"1234");
    }

    #[test]
    fn selections_over_the_limits_are_not_offered() {
        let src = scratch("limits");
        for i in 0..3 {
            fs::write(src.join(format!("f{i}")), "x").unwrap();
        }
        assert!(Outbox::new(1, &[src.clone()]).is_ok());
        assert!(Outbox::new(1, &[]).is_err());
        assert!(Outbox::new(1, &[src.join("missing")]).is_err());
    }
}
