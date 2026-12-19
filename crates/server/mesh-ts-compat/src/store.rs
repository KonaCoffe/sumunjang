//! SQLite 표(`mesh-store` 마이그레이션 module "ts_compat").
//!
//! - `ts_compat_key`: 서버 비밀키(ts2021 Noise 키, DERP 키). 데이터 디렉터리 밖으로 내보내지 않는다.
//! - `ts_compat_node`: Tailscale 기기 하나 = (노드 키, 기기 키, 제어 서버 기기 ID). 기기 토큰은 두지 않는다.
//!   맵 요청은 Noise로 증명된 기기 키가 이 표의 기기 키와 같을 때만 받는다.

use crate::tailcfg::Hostinfo;
use mesh_store::{Migration, Store};
use rusqlite::{params, OptionalExtension};
use std::collections::HashMap;

pub const MIGRATIONS: &[Migration] = &[Migration {
    module: "ts_compat",
    version: 1,
    sql: "CREATE TABLE ts_compat_key (
    name   TEXT PRIMARY KEY,
    secret BLOB NOT NULL
);
CREATE TABLE ts_compat_node (
    node_key    BLOB    PRIMARY KEY,
    machine_key BLOB    NOT NULL,
    device_id   TEXT    NOT NULL,
    disco_key   BLOB,
    capver      INTEGER NOT NULL DEFAULT 0,
    hostinfo    TEXT    NOT NULL DEFAULT '{}',
    user_sub    TEXT    NOT NULL DEFAULT '',
    user_login  TEXT    NOT NULL DEFAULT '',
    user_name   TEXT    NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL,
    logged_out  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX ts_compat_node_machine ON ts_compat_node(machine_key);",
}];

/// Tailscale 기기 하나.
#[derive(Debug, Clone, PartialEq)]
pub struct NodeRecord {
    pub node_key: [u8; 32],
    pub machine_key: [u8; 32],
    pub device_id: String,
    pub disco_key: [u8; 32],
    pub capver: u32,
    pub hostinfo: Hostinfo,
    pub user_sub: String,
    pub user_login: String,
    pub user_name: String,
    pub created_at: i64,
    pub logged_out: bool,
}

pub struct TsStore {
    store: Store,
    nodes: HashMap<[u8; 32], NodeRecord>,
}

fn arr(v: Vec<u8>) -> [u8; 32] {
    v.try_into().unwrap_or([0; 32])
}

impl TsStore {
    pub fn open(mut store: Store) -> mesh_store::Result<Self> {
        store.migrate(MIGRATIONS)?;
        let mut nodes = HashMap::new();
        {
            let mut st = store.conn().prepare(
                "SELECT node_key, machine_key, device_id, disco_key, capver, hostinfo, user_sub, user_login, user_name,
                        created_at, logged_out FROM ts_compat_node",
            )?;
            let rows = st.query_map([], |r| {
                Ok(NodeRecord {
                    node_key: arr(r.get(0)?),
                    machine_key: arr(r.get(1)?),
                    device_id: r.get(2)?,
                    disco_key: r.get::<_, Option<Vec<u8>>>(3)?.map(arr).unwrap_or([0; 32]),
                    capver: r.get(4)?,
                    hostinfo: serde_json::from_str(&r.get::<_, String>(5)?).unwrap_or_default(),
                    user_sub: r.get(6)?,
                    user_login: r.get(7)?,
                    user_name: r.get(8)?,
                    created_at: r.get(9)?,
                    logged_out: r.get::<_, i64>(10)? != 0,
                })
            })?;
            for n in rows {
                let n = n?;
                nodes.insert(n.node_key, n);
            }
        }
        Ok(Self { store, nodes })
    }

    /// 이름 붙은 32바이트 비밀키. 없으면 `make`로 만들어 저장한다.
    pub fn secret(&self, name: &str, make: impl FnOnce() -> [u8; 32]) -> mesh_store::Result<[u8; 32]> {
        let c = self.store.conn();
        if let Some(v) = c
            .query_row("SELECT secret FROM ts_compat_key WHERE name = ?1", [name], |r| r.get::<_, Vec<u8>>(0))
            .optional()?
        {
            if v.len() == 32 {
                return Ok(arr(v));
            }
        }
        let k = make();
        c.execute(
            "INSERT INTO ts_compat_key(name, secret) VALUES (?1, ?2)
             ON CONFLICT(name) DO UPDATE SET secret = excluded.secret",
            params![name, k.to_vec()],
        )?;
        Ok(k)
    }

    pub fn get(&self, node_key: &[u8; 32]) -> Option<&NodeRecord> {
        self.nodes.get(node_key)
    }

    pub fn all(&self) -> &HashMap<[u8; 32], NodeRecord> {
        &self.nodes
    }

    pub fn put(&mut self, n: NodeRecord) -> mesh_store::Result<()> {
        self.store.conn().execute(
            "INSERT INTO ts_compat_node(node_key, machine_key, device_id, disco_key, capver, hostinfo, user_sub,
                 user_login, user_name, created_at, logged_out)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(node_key) DO UPDATE SET machine_key = excluded.machine_key, device_id = excluded.device_id,
                 disco_key = excluded.disco_key, capver = excluded.capver, hostinfo = excluded.hostinfo,
                 user_sub = excluded.user_sub, user_login = excluded.user_login, user_name = excluded.user_name,
                 logged_out = excluded.logged_out",
            params![
                n.node_key.to_vec(),
                n.machine_key.to_vec(),
                n.device_id,
                n.disco_key.to_vec(),
                n.capver,
                serde_json::to_string(&n.hostinfo).unwrap_or_else(|_| "{}".into()),
                n.user_sub,
                n.user_login,
                n.user_name,
                n.created_at,
                i64::from(n.logged_out),
            ],
        )?;
        self.nodes.insert(n.node_key, n);
        Ok(())
    }

    pub fn remove(&mut self, node_key: &[u8; 32]) -> mesh_store::Result<()> {
        self.store.conn().execute("DELETE FROM ts_compat_node WHERE node_key = ?1", [node_key.to_vec()])?;
        self.nodes.remove(node_key);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persists_nodes_and_secrets() {
        let dir = std::env::temp_dir().join(format!("ts-compat-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("mesh.db");
        let mut s = TsStore::open(Store::open(&path).unwrap()).unwrap();
        let k = s.secret("noise", || [7; 32]).unwrap();
        assert_eq!(s.secret("noise", || [8; 32]).unwrap(), k, "한 번 만든 키는 바뀌지 않는다");
        let n = NodeRecord {
            node_key: [1; 32],
            machine_key: [2; 32],
            device_id: "d1".into(),
            disco_key: [3; 32],
            capver: 139,
            hostinfo: Hostinfo { hostname: "phone".into(), ..Default::default() },
            user_sub: "u1".into(),
            user_login: "alice".into(),
            user_name: "Alice".into(),
            created_at: 1,
            logged_out: false,
        };
        s.put(n.clone()).unwrap();
        drop(s);
        let s = TsStore::open(Store::open(&path).unwrap()).unwrap();
        assert_eq!(s.get(&[1; 32]), Some(&n));
        assert_eq!(s.secret("noise", || [9; 32]).unwrap(), [7; 32]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
