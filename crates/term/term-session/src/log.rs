//! An append-only text log of connection steps, shared by every Sumunjang process on the machine, so a connection that
//! hangs shows where it stopped. Never write a password, passphrase or key into it.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_BYTES: u64 = 2 * 1024 * 1024;

static FILE: OnceLock<Mutex<Option<File>>> = OnceLock::new();

/// `SUMUNJANG_TERM_LOG` names the file; otherwise `term-cli.log` in the per-user data folder `SumunjangTerm`.
pub fn path() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("SUMUNJANG_TERM_LOG").filter(|p| !p.is_empty()) {
        return Some(PathBuf::from(p));
    }
    let base = std::env::var_os("LOCALAPPDATA").or_else(|| std::env::var_os("XDG_STATE_HOME"))?;
    Some(PathBuf::from(base).join("SumunjangTerm").join("term-cli.log"))
}

fn open() -> Option<File> {
    let path = path()?;
    fs::create_dir_all(path.parent()?).ok()?;
    if fs::metadata(&path).is_ok_and(|m| m.len() > MAX_BYTES) {
        let _ = fs::rename(&path, path.with_extension("log.old"));
    }
    OpenOptions::new().create(true).append(true).open(path).ok()
}

/// Appends `tag: message` with a UTC time and the process id. A log that cannot be written is silently skipped.
pub fn line(tag: &str, message: impl AsRef<str>) {
    let file = FILE.get_or_init(|| Mutex::new(open()));
    let Ok(mut guard) = file.lock() else { return };
    let Some(f) = guard.as_mut() else { return };
    let _ = writeln!(
        f,
        "{} [{}] {tag}: {}",
        timestamp(),
        std::process::id(),
        message.as_ref()
    );
}

fn timestamp() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let (secs, millis) = (now.as_secs(), now.subsec_millis());
    let (days, rest) = (secs / 86_400, secs % 86_400);
    let (y, m, d) = civil(days as i64);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{millis:03}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

/// Year, month and day of a count of days since 1970-01-01 (Howard Hinnant's civil-from-days).
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_matches_known_dates() {
        assert_eq!(civil(0), (1970, 1, 1));
        assert_eq!(civil(20_397), (2025, 11, 5));
        assert_eq!(civil(11_016), (2000, 2, 29));
    }
}
