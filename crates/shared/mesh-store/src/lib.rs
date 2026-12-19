//! sumunjang-server의 영구 저장소.
//!
//! - SQLite 파일 하나를 쓴다(WAL, `foreign_keys` 켬). 설정은 mesh-identity의 `open_sqlite_conn`과 같다.
//! - 스키마는 모듈마다 [`Migration`] 목록으로 선언하고, [`Store::migrate`]가 적용 여부를
//!   `mesh_migrations` 표에 기록한다. 이미 적용된 마이그레이션의 SQL이 바뀌면 오류로 멈춘다.
//! - [`Store::backup_to`]는 서비스를 멈추지 않고 `VACUUM INTO`로 일관된 복사본을 만든다.
//!
//! 짧게 사는 인증 상태(세션, 일회용 code)는 여기에 두지 않는다. mesh-identity의 세션 저장소
//! (메모리 또는 Redis)가 맡는다. 다만 재시작 뒤에도 앱 로그인이 이어지도록 refresh token(해시)과
//! 디렉터리 사용자 프로필은 Redis가 없을 때 여기에 둔다(mesh-identity `durable_store`).

use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("마이그레이션 {module}/{version}의 내용이 적용된 것과 다릅니다")]
    MigrationChanged { module: String, version: u32 },
    #[error("마이그레이션 {module}의 버전은 1부터 빈틈없이 올라가야 합니다(받은 값: {version})")]
    MigrationOrder { module: String, version: u32 },
    #[error("백업 대상 파일이 이미 있습니다: {0}")]
    BackupExists(String),
}

pub type Result<T> = std::result::Result<T, StoreError>;

/// 한 모듈의 스키마 변경 한 단계.
#[derive(Debug, Clone, Copy)]
pub struct Migration {
    /// 모듈 이름(예: `directory`). 모듈마다 버전을 따로 센다.
    pub module: &'static str,
    /// 1부터 시작해 1씩 올라간다.
    pub version: u32,
    pub sql: &'static str,
}

pub struct Store {
    conn: Connection,
}

const BOOTSTRAP: &str = "CREATE TABLE IF NOT EXISTS mesh_migrations (
    module     TEXT    NOT NULL,
    version    INTEGER NOT NULL,
    checksum   TEXT    NOT NULL,
    applied_at INTEGER NOT NULL DEFAULT (unixepoch()),
    PRIMARY KEY (module, version)
)";

impl Store {
    /// 파일을 연다. `:memory:`는 시험용 메모리 DB다.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let conn = if path == Path::new(":memory:") {
            Connection::open_in_memory()?
        } else {
            Connection::open(path)?
        };
        conn.execute_batch(
            "PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL; \
             PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON;",
        )?;
        conn.execute_batch(BOOTSTRAP)?;
        Ok(Self { conn })
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    pub fn conn_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }

    /// 아직 적용하지 않은 마이그레이션을 모듈별 버전 순서로 적용한다.
    /// 한 단계는 한 트랜잭션이다. 적용한 단계 수를 돌려준다.
    pub fn migrate(&mut self, migrations: &[Migration]) -> Result<usize> {
        let mut sorted = migrations.to_vec();
        sorted.sort_by(|a, b| a.module.cmp(b.module).then(a.version.cmp(&b.version)));
        let mut expected: Option<(&str, u32)> = None;
        for m in &sorted {
            let next = match expected {
                Some((module, v)) if module == m.module => v + 1,
                _ => 1,
            };
            if m.version != next {
                return Err(StoreError::MigrationOrder { module: m.module.into(), version: m.version });
            }
            expected = Some((m.module, m.version));
        }

        let mut applied = 0;
        for m in &sorted {
            let sum = checksum(m.sql);
            let existing: Option<String> = self
                .conn
                .query_row(
                    "SELECT checksum FROM mesh_migrations WHERE module = ?1 AND version = ?2",
                    params![m.module, m.version],
                    |r| r.get(0),
                )
                .optional()?;
            match existing {
                Some(s) if s == sum => continue,
                Some(_) => {
                    return Err(StoreError::MigrationChanged { module: m.module.into(), version: m.version })
                }
                None => {}
            }
            let tx = self.conn.transaction()?;
            tx.execute_batch(m.sql)?;
            tx.execute(
                "INSERT INTO mesh_migrations (module, version, checksum) VALUES (?1, ?2, ?3)",
                params![m.module, m.version, sum],
            )?;
            tx.commit()?;
            applied += 1;
        }
        Ok(applied)
    }

    /// 모듈의 현재 스키마 버전(없으면 0).
    pub fn schema_version(&self, module: &str) -> Result<u32> {
        Ok(self.conn.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM mesh_migrations WHERE module = ?1",
            [module],
            |r| r.get(0),
        )?)
    }

    /// 서비스 중에 일관된 복사본을 만든다. 대상 파일이 있으면 덮어쓰지 않고 오류를 낸다.
    pub fn backup_to(&self, dest: impl AsRef<Path>) -> Result<()> {
        let dest = dest.as_ref();
        if dest.exists() {
            return Err(StoreError::BackupExists(dest.display().to_string()));
        }
        self.conn.execute("VACUUM INTO ?1", [dest.to_string_lossy()])?;
        Ok(())
    }
}

/// 마이그레이션 SQL의 변경 감지용 지문(FNV-1a 64비트). 보안 용도가 아니다.
fn checksum(sql: &str) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in sql.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIR_V1: Migration = Migration {
        module: "directory",
        version: 1,
        sql: "CREATE TABLE site (id TEXT PRIMARY KEY, name TEXT NOT NULL);",
    };
    const DIR_V2: Migration = Migration {
        module: "directory",
        version: 2,
        sql: "CREATE TABLE subnet (cidr TEXT PRIMARY KEY, site_id TEXT NOT NULL REFERENCES site(id));",
    };

    #[test]
    fn applies_once_in_order() {
        let mut s = Store::open(":memory:").unwrap();
        assert_eq!(s.migrate(&[DIR_V2, DIR_V1]).unwrap(), 2);
        assert_eq!(s.migrate(&[DIR_V1, DIR_V2]).unwrap(), 0);
        assert_eq!(s.schema_version("directory").unwrap(), 2);
        assert_eq!(s.schema_version("egress").unwrap(), 0);
    }

    #[test]
    fn rejects_changed_migration() {
        let mut s = Store::open(":memory:").unwrap();
        s.migrate(&[DIR_V1]).unwrap();
        let changed = Migration { sql: "CREATE TABLE site (id TEXT PRIMARY KEY);", ..DIR_V1 };
        assert!(matches!(s.migrate(&[changed]), Err(StoreError::MigrationChanged { .. })));
    }

    #[test]
    fn rejects_gap_in_versions() {
        let mut s = Store::open(":memory:").unwrap();
        assert!(matches!(s.migrate(&[DIR_V2]), Err(StoreError::MigrationOrder { .. })));
        assert_eq!(s.schema_version("directory").unwrap(), 0);
    }

    #[test]
    fn failed_step_rolls_back() {
        let mut s = Store::open(":memory:").unwrap();
        let bad = Migration { module: "x", version: 1, sql: "CREATE TABLE t (a); NOT SQL;" };
        assert!(s.migrate(&[bad]).is_err());
        assert_eq!(s.schema_version("x").unwrap(), 0);
        let t: i64 = s
            .conn()
            .query_row("SELECT COUNT(*) FROM sqlite_master WHERE name = 't'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(t, 0);
    }

    #[test]
    fn foreign_keys_enforced() {
        let mut s = Store::open(":memory:").unwrap();
        s.migrate(&[DIR_V1, DIR_V2]).unwrap();
        let r = s.conn().execute("INSERT INTO subnet VALUES ('10.0.0.0/24', 'nope')", []);
        assert!(r.is_err());
    }

    #[test]
    fn backup_copies_and_refuses_overwrite() {
        let dir = std::env::temp_dir().join(format!("mesh-store-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("a.db");
        let dst = dir.join("b.db");
        let _ = std::fs::remove_file(&src);
        let _ = std::fs::remove_file(&dst);
        let mut s = Store::open(&src).unwrap();
        s.migrate(&[DIR_V1]).unwrap();
        s.conn().execute("INSERT INTO site VALUES ('hq', '본사')", []).unwrap();
        s.backup_to(&dst).unwrap();
        let b = Store::open(&dst).unwrap();
        let name: String = b.conn().query_row("SELECT name FROM site", [], |r| r.get(0)).unwrap();
        assert_eq!(name, "본사");
        assert_eq!(b.schema_version("directory").unwrap(), 1);
        assert!(matches!(s.backup_to(&dst), Err(StoreError::BackupExists(_))));
        drop(b);
        drop(s);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
