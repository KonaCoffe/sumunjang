//! The `sftp` subsystem over this machine's files.
//!
//! Clients see Windows paths with forward slashes and a leading slash: `C:\Users\me` is `/C:/Users/me`.
//! Backslashes are accepted too, a path without a drive is on the home folder's drive, and a relative
//! path starts in the home folder.

use std::collections::HashMap;
use std::io::{self, SeekFrom};
use std::path::PathBuf;
use std::time::{Duration, UNIX_EPOCH};

use russh_sftp::protocol::{
    Attrs, Data, File, FileAttributes, Handle, Name, OpenFlags, Status, StatusCode, Version,
};
use russh_sftp::server::StatusReply;
use tokio::fs;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

/// The longest read answered at once, well inside the client's packet limit.
const MAX_READ: u32 = 255 * 1024;
const ENTRIES_PER_READDIR: usize = 128;

fn drive(path: &str) -> Option<&str> {
    let b = path.as_bytes();
    let is_drive = b.len() >= 2
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && (b.len() == 2 || b[2] == b'/');
    is_drive.then(|| &path[..2])
}

/// The Windows path a client's path names, with `.` and `..` resolved; `home` is a Windows path.
pub fn local_path(home: &str, path: &str) -> String {
    let path = path.replace('\\', "/");
    let home = home.replace('\\', "/");
    let home_drive = drive(&home).unwrap_or("");
    let after_slash = path.strip_prefix('/').unwrap_or(&path);
    let (root, mut parts, rest): (&str, Vec<&str>, &str) = match drive(after_slash) {
        Some(d) => (d, Vec::new(), &after_slash[2..]),
        None if path.starts_with('/') => (home_drive, Vec::new(), &path),
        None => {
            let home_parts = home[home_drive.len()..]
                .split('/')
                .filter(|p| !p.is_empty());
            (home_drive, home_parts.collect(), &path)
        }
    };
    for part in rest.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    format!("{}\\{}", root.to_ascii_uppercase(), parts.join("\\"))
}

/// How a client sees a Windows path.
pub fn remote_path(local: &str) -> String {
    let mut s = format!("/{}", local.replace('\\', "/"));
    if s.ends_with(':') {
        s.push('/');
    }
    s
}

enum Open {
    File { file: fs::File, path: PathBuf },
    Dir(Vec<File>),
}

pub struct Sftp {
    home: String,
    open: HashMap<String, Open>,
    next: u64,
}

impl Sftp {
    pub fn new(home: String) -> Sftp {
        Sftp {
            home,
            open: HashMap::new(),
            next: 0,
        }
    }

    fn local(&self, path: &str) -> PathBuf {
        PathBuf::from(local_path(&self.home, path))
    }

    fn insert(&mut self, id: u32, open: Open) -> Handle {
        self.next += 1;
        let handle = self.next.to_string();
        self.open.insert(handle.clone(), open);
        Handle { id, handle }
    }

    fn file(&mut self, handle: &str) -> Result<(&mut fs::File, &PathBuf), StatusReply> {
        match self.open.get_mut(handle) {
            Some(Open::File { file, path }) => Ok((file, path)),
            _ => Err(StatusCode::Failure.with_message("no such open file")),
        }
    }
}

fn fail(e: io::Error) -> StatusReply {
    let code = match e.kind() {
        io::ErrorKind::NotFound => StatusCode::NoSuchFile,
        io::ErrorKind::PermissionDenied => StatusCode::PermissionDenied,
        _ => StatusCode::Failure,
    };
    code.with_message(e.to_string())
}

fn ok(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: "Ok".to_owned(),
        language_tag: "en-US".to_owned(),
    }
}

/// Size, then modification time, then permissions: a read-only bit set first would refuse the others.
async fn set_attrs(path: &PathBuf, attrs: &FileAttributes) -> io::Result<()> {
    if let Some(size) = attrs.size {
        fs::OpenOptions::new()
            .write(true)
            .open(path)
            .await?
            .set_len(size)
            .await?;
    }
    if let Some(mtime) = attrs.mtime {
        let file = fs::OpenOptions::new()
            .write(true)
            .open(path)
            .await?
            .into_std()
            .await;
        let when = UNIX_EPOCH + Duration::from_secs(u64::from(mtime));
        tokio::task::spawn_blocking(move || file.set_modified(when)).await??;
    }
    if let Some(mode) = attrs.permissions {
        let mut p = fs::metadata(path).await?.permissions();
        p.set_readonly(mode & 0o200 == 0);
        fs::set_permissions(path, p).await?;
    }
    Ok(())
}

/// Serves sftp over this process's stdin and stdout, in this account's home folder. The SYSTEM service runs
/// this as the owner (`term-cli sftp-server`), so every file is opened with the owner's rights.
pub async fn serve_stdio() {
    let home = std::env::home_dir().unwrap_or_else(|| PathBuf::from("."));
    // tokio의 stdin/stdout을 russh-sftp가 나눠 쓰면 "JoinHandle polled after completion"으로 멈춘다.
    // 표준입출력은 보통 스레드가 맡고, 그 사이를 메모리 파이프로 잇는다.
    let (ours, theirs) = tokio::io::duplex(256 * 1024);
    let (mut from_pipe, mut to_pipe) = tokio::io::split(theirs);
    let handle = tokio::runtime::Handle::current();
    let reader = handle.clone();
    std::thread::spawn(move || {
        use std::io::Read;
        use tokio::io::AsyncWriteExt;
        let mut stdin = std::io::stdin().lock();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if reader.block_on(to_pipe.write_all(&buf[..n])).is_err() {
                        break;
                    }
                }
            }
        }
        let _ = reader.block_on(to_pipe.shutdown());
    });
    let writer = std::thread::spawn(move || {
        use std::io::Write;
        use tokio::io::AsyncReadExt;
        let mut stdout = std::io::stdout().lock();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match handle.block_on(from_pipe.read(&mut buf)) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if stdout.write_all(&buf[..n]).and_then(|()| stdout.flush()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    russh_sftp::server::run(ours, Sftp::new(home.to_string_lossy().into_owned())).await;
    let _ = tokio::task::spawn_blocking(move || writer.join()).await;
}

impl russh_sftp::server::Handler for Sftp {
    type Error = StatusReply;

    fn unimplemented(&self) -> StatusReply {
        StatusCode::OpUnsupported.into()
    }

    async fn init(&mut self, _: u32, _: HashMap<String, String>) -> Result<Version, StatusReply> {
        Ok(Version::new())
    }

    async fn open(
        &mut self,
        id: u32,
        filename: String,
        flags: OpenFlags,
        _: FileAttributes,
    ) -> Result<Handle, StatusReply> {
        let path = self.local(&filename);
        let create = flags.contains(OpenFlags::CREATE);
        let exclusive = flags.contains(OpenFlags::EXCLUDE);
        let append = flags.contains(OpenFlags::APPEND);
        let file = fs::OpenOptions::new()
            .read(flags.contains(OpenFlags::READ))
            .write(flags.contains(OpenFlags::WRITE) || append)
            .append(append)
            .truncate(flags.contains(OpenFlags::TRUNCATE))
            .create(create && !exclusive)
            .create_new(create && exclusive)
            .open(&path)
            .await
            .map_err(fail)?;
        Ok(self.insert(id, Open::File { file, path }))
    }

    async fn close(&mut self, id: u32, handle: String) -> Result<Status, StatusReply> {
        match self.open.remove(&handle) {
            Some(_) => Ok(ok(id)),
            None => Err(StatusCode::Failure.with_message("no such handle")),
        }
    }

    async fn read(
        &mut self,
        id: u32,
        handle: String,
        offset: u64,
        len: u32,
    ) -> Result<Data, StatusReply> {
        let (file, _) = self.file(&handle)?;
        file.seek(SeekFrom::Start(offset)).await.map_err(fail)?;
        let mut data = vec![0; len.min(MAX_READ) as usize];
        let n = file.read(&mut data).await.map_err(fail)?;
        if n == 0 && !data.is_empty() {
            return Err(StatusCode::Eof.into());
        }
        data.truncate(n);
        Ok(Data { id, data })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: String,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, StatusReply> {
        let (file, _) = self.file(&handle)?;
        file.seek(SeekFrom::Start(offset)).await.map_err(fail)?;
        file.write_all(&data).await.map_err(fail)?;
        Ok(ok(id))
    }

    async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, StatusReply> {
        let meta = fs::symlink_metadata(self.local(&path))
            .await
            .map_err(fail)?;
        Ok(Attrs {
            id,
            attrs: (&meta).into(),
        })
    }

    async fn fstat(&mut self, id: u32, handle: String) -> Result<Attrs, StatusReply> {
        let (file, _) = self.file(&handle)?;
        let meta = file.metadata().await.map_err(fail)?;
        Ok(Attrs {
            id,
            attrs: (&meta).into(),
        })
    }

    async fn setstat(
        &mut self,
        id: u32,
        path: String,
        attrs: FileAttributes,
    ) -> Result<Status, StatusReply> {
        set_attrs(&self.local(&path), &attrs).await.map_err(fail)?;
        Ok(ok(id))
    }

    async fn fsetstat(
        &mut self,
        id: u32,
        handle: String,
        attrs: FileAttributes,
    ) -> Result<Status, StatusReply> {
        let (file, path) = self.file(&handle)?;
        file.flush().await.map_err(fail)?;
        let path = path.clone();
        set_attrs(&path, &attrs).await.map_err(fail)?;
        Ok(ok(id))
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, StatusReply> {
        let mut dir = fs::read_dir(self.local(&path)).await.map_err(fail)?;
        let mut entries = Vec::new();
        while let Some(entry) = dir.next_entry().await.map_err(fail)? {
            let Ok(meta) = entry.metadata().await else {
                continue;
            };
            entries.push(File::new(
                entry.file_name().to_string_lossy(),
                (&meta).into(),
            ));
        }
        Ok(self.insert(id, Open::Dir(entries)))
    }

    async fn readdir(&mut self, id: u32, handle: String) -> Result<Name, StatusReply> {
        let Some(Open::Dir(entries)) = self.open.get_mut(&handle) else {
            return Err(StatusCode::Failure.with_message("no such open folder"));
        };
        if entries.is_empty() {
            return Err(StatusCode::Eof.into());
        }
        let n = entries.len().min(ENTRIES_PER_READDIR);
        Ok(Name {
            id,
            files: entries.drain(..n).collect(),
        })
    }

    async fn remove(&mut self, id: u32, filename: String) -> Result<Status, StatusReply> {
        fs::remove_file(self.local(&filename)).await.map_err(fail)?;
        Ok(ok(id))
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: String,
        _: FileAttributes,
    ) -> Result<Status, StatusReply> {
        fs::create_dir(self.local(&path)).await.map_err(fail)?;
        Ok(ok(id))
    }

    async fn rmdir(&mut self, id: u32, path: String) -> Result<Status, StatusReply> {
        fs::remove_dir(self.local(&path)).await.map_err(fail)?;
        Ok(ok(id))
    }

    async fn realpath(&mut self, id: u32, path: String) -> Result<Name, StatusReply> {
        let resolved = remote_path(&local_path(&self.home, &path));
        Ok(Name {
            id,
            files: vec![File::dummy(resolved)],
        })
    }

    async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, StatusReply> {
        let meta = fs::metadata(self.local(&path)).await.map_err(fail)?;
        Ok(Attrs {
            id,
            attrs: (&meta).into(),
        })
    }

    async fn rename(&mut self, id: u32, from: String, to: String) -> Result<Status, StatusReply> {
        fs::rename(self.local(&from), self.local(&to))
            .await
            .map_err(fail)?;
        Ok(ok(id))
    }

    async fn readlink(&mut self, id: u32, path: String) -> Result<Name, StatusReply> {
        let target = fs::read_link(self.local(&path)).await.map_err(fail)?;
        let target = remote_path(&target.to_string_lossy());
        Ok(Name {
            id,
            files: vec![File::dummy(target)],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOME: &str = "C:\\Users\\me";

    #[test]
    fn client_paths_map_to_windows_paths() {
        let cases = [
            ("", "C:\\Users\\me"),
            (".", "C:\\Users\\me"),
            ("docs/a.txt", "C:\\Users\\me\\docs\\a.txt"),
            ("docs\\a.txt", "C:\\Users\\me\\docs\\a.txt"),
            ("..", "C:\\Users"),
            ("a\\..\\b", "C:\\Users\\me\\b"),
            ("/C:/x/y", "C:\\x\\y"),
            ("/c:/x", "C:\\x"),
            ("C:/x", "C:\\x"),
            ("C:\\x\\y", "C:\\x\\y"),
            ("\\C:\\x", "C:\\x"),
            ("/D:", "D:\\"),
            ("/D:/", "D:\\"),
            ("/C:/..", "C:\\"),
            ("/C:/../../x", "C:\\x"),
            ("/", "C:\\"),
            ("/Windows/System32", "C:\\Windows\\System32"),
        ];
        for (path, want) in cases {
            assert_eq!(local_path(HOME, path), want, "client path {path:?}");
        }
    }

    #[test]
    fn a_home_on_another_drive_roots_drive_less_paths_there() {
        assert_eq!(local_path("D:\\work", "/tmp"), "D:\\tmp");
        assert_eq!(local_path("D:\\work", "x"), "D:\\work\\x");
    }

    #[test]
    fn windows_paths_map_back_to_client_paths() {
        assert_eq!(remote_path("C:\\Users\\me"), "/C:/Users/me");
        assert_eq!(remote_path("C:\\"), "/C:/");
        assert_eq!(remote_path("C:"), "/C:/");
        for path in ["", "..", "/C:/x", "docs/a", "/D:"] {
            let local = local_path(HOME, path);
            assert_eq!(
                local_path(HOME, &remote_path(&local)),
                local,
                "round trip of {path:?}"
            );
        }
    }
}
