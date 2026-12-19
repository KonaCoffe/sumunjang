//! `data_dir/edge/` 아래 비밀 파일 저장. 디렉터리는 0700, 파일은 0600(유닉스).
//!
//! 쓰기는 임시 파일에 쓴 뒤 이름을 바꿔서, 중간에 죽어도 반쯤 쓰인 키가 남지 않게 한다.
//! Windows에서는 모드 비트가 없으므로 `data_dir`의 ACL을 상속한다(서비스 계정 전용 폴더에 둘 것).

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// `data_dir/edge`를 만들고 권한을 0700으로 맞춘다.
pub fn edge_dir(data_dir: &Path) -> io::Result<PathBuf> {
    let dir = data_dir.join("edge");
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(dir)
}

/// 비밀 파일을 0600으로 원자적으로 쓴다.
pub fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let file_name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "파일 이름이 없다"))?
        .to_string_lossy();
    let tmp = path.with_file_name(format!(".{file_name}.tmp-{}", std::process::id()));
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        // 이미 있던 임시 파일이면 mode가 적용되지 않으므로 다시 맞춘다.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)
}

#[cfg(test)]
pub(crate) fn test_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("mesh-edge-{tag}-{}-{}", std::process::id(), rand_suffix()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(test)]
fn rand_suffix() -> u128 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_files_are_0600_and_dir_0700() {
        let base = test_dir("storage");
        let dir = edge_dir(&base).unwrap();
        let p = dir.join("key.pem");
        write_private(&p, b"first").unwrap();
        write_private(&p, b"second").unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"second");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        }
        // 임시 파일이 남지 않는다.
        let leftovers: Vec<_> = fs::read_dir(&dir).unwrap().filter_map(|e| e.ok()).collect();
        assert_eq!(leftovers.len(), 1);
        fs::remove_dir_all(base).ok();
    }
}
