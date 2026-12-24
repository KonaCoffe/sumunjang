//! SQLite 표(`mesh-store` 마이그레이션 module "control").
//!
//! 기기 토큰은 원문을 저장하지 않고 SHA-256 해시만 둔다.
//! 마지막 접속 시각은 요청마다 쓰지 않고, 오프라인으로 바뀔 때만 기록한다.

use mesh_proto::control::Os;
use mesh_proto::keys::NodeKey;
use mesh_store::Migration;
use rusqlite::{params, Connection, Row};
use std::net::SocketAddr;

pub const MIGRATIONS: &[Migration] = &[
    Migration {
    module: "control",
    version: 1,
    sql: "CREATE TABLE control_device (
    id            TEXT    PRIMARY KEY,
    name          TEXT    NOT NULL UNIQUE,
    hostname      TEXT    NOT NULL,
    node_key      BLOB    NOT NULL UNIQUE,
    token_hash    BLOB    UNIQUE,
    owner_sub     TEXT    NOT NULL,
    owner_login   TEXT    NOT NULL DEFAULT '',
    owner_name    TEXT    NOT NULL DEFAULT '',
    owner_groups  TEXT    NOT NULL DEFAULT '[]',
    tags          TEXT    NOT NULL DEFAULT '[]',
    os            TEXT    NOT NULL,
    os_version    TEXT    NOT NULL DEFAULT '',
    agent_version TEXT    NOT NULL DEFAULT '',
    ipv4          INTEGER NOT NULL UNIQUE,
    key_expiry    INTEGER NOT NULL,
    created_at    INTEGER NOT NULL,
    last_seen     INTEGER,
    endpoints     TEXT    NOT NULL DEFAULT '[]',
    home_relay    INTEGER,
    logged_out    INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX control_device_owner ON control_device(owner_sub);",
    },
    Migration { module: "control", version: 2, sql: crate::rollout::SCHEMA },
    Migration { module: "control", version: 3, sql: crate::remote::SCHEMA },
];

/// 저장되는 기기 상태. 실행 중 상태(온라인 등)는 [`crate::control`]에 따로 둔다.
#[derive(Debug, Clone)]
pub struct DeviceRow {
    pub id: String,
    pub name: String,
    pub hostname: String,
    pub node_key: NodeKey,
    pub token_hash: Option<[u8; 32]>,
    /// 등록한 사용자(SSO `sub`). 태그 기기도 등록자는 남긴다(키 소유 확인용).
    pub owner_sub: String,
    pub owner_login: String,
    pub owner_name: String,
    pub owner_groups: Vec<String>,
    pub tags: Vec<String>,
    pub os: Os,
    pub os_version: String,
    pub agent_version: String,
    pub ipv4: u32,
    pub key_expiry: i64,
    pub created_at: i64,
    pub last_seen: Option<i64>,
    pub endpoints: Vec<SocketAddr>,
    pub home_relay: Option<u16>,
    pub logged_out: bool,
}

pub(crate) fn os_str(os: Os) -> &'static str {
    match os {
        Os::Windows => "windows",
        Os::Macos => "macos",
        Os::Linux => "linux",
        Os::Other => "other",
    }
}

fn os_parse(s: &str) -> Os {
    match s {
        "windows" => Os::Windows,
        "macos" => Os::Macos,
        "linux" => Os::Linux,
        _ => Os::Other,
    }
}

fn json<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_string(v).unwrap_or_else(|_| "[]".into())
}

fn from_row(r: &Row<'_>) -> rusqlite::Result<DeviceRow> {
    let key: Vec<u8> = r.get("node_key")?;
    let token: Option<Vec<u8>> = r.get("token_hash")?;
    let text = |c: &str| -> rusqlite::Result<String> { r.get(c) };
    Ok(DeviceRow {
        id: r.get("id")?,
        name: r.get("name")?,
        hostname: r.get("hostname")?,
        node_key: NodeKey(key.as_slice().try_into().unwrap_or([0; 32])),
        token_hash: token.and_then(|t| t.as_slice().try_into().ok()),
        owner_sub: r.get("owner_sub")?,
        owner_login: r.get("owner_login")?,
        owner_name: r.get("owner_name")?,
        owner_groups: serde_json::from_str(&text("owner_groups")?).unwrap_or_default(),
        tags: serde_json::from_str(&text("tags")?).unwrap_or_default(),
        os: os_parse(&text("os")?),
        os_version: r.get("os_version")?,
        agent_version: r.get("agent_version")?,
        ipv4: r.get::<_, i64>("ipv4")? as u32,
        key_expiry: r.get("key_expiry")?,
        created_at: r.get("created_at")?,
        last_seen: r.get("last_seen")?,
        endpoints: serde_json::from_str(&text("endpoints")?).unwrap_or_default(),
        home_relay: r.get::<_, Option<i64>>("home_relay")?.map(|v| v as u16),
        logged_out: r.get::<_, i64>("logged_out")? != 0,
    })
}

pub fn load_all(conn: &Connection) -> rusqlite::Result<Vec<DeviceRow>> {
    let mut st = conn.prepare("SELECT * FROM control_device")?;
    let rows = st.query_map([], from_row)?;
    rows.collect()
}

pub fn upsert(conn: &Connection, d: &DeviceRow) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO control_device (id, name, hostname, node_key, token_hash, owner_sub, owner_login, owner_name,
            owner_groups, tags, os, os_version, agent_version, ipv4, key_expiry, created_at, last_seen, endpoints,
            home_relay, logged_out)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)
         ON CONFLICT(id) DO UPDATE SET name = ?2, hostname = ?3, node_key = ?4, token_hash = ?5, owner_sub = ?6,
            owner_login = ?7, owner_name = ?8, owner_groups = ?9, tags = ?10, os = ?11, os_version = ?12,
            agent_version = ?13, ipv4 = ?14, key_expiry = ?15, last_seen = ?17, endpoints = ?18,
            home_relay = ?19, logged_out = ?20",
        params![
            d.id,
            d.name,
            d.hostname,
            d.node_key.0.as_slice(),
            d.token_hash.as_ref().map(|h| h.as_slice()),
            d.owner_sub,
            d.owner_login,
            d.owner_name,
            json(&d.owner_groups),
            json(&d.tags),
            os_str(d.os),
            d.os_version,
            d.agent_version,
            i64::from(d.ipv4),
            d.key_expiry,
            d.created_at,
            d.last_seen,
            json(&d.endpoints),
            d.home_relay.map(i64::from),
            d.logged_out as i64,
        ],
    )?;
    Ok(())
}

pub fn delete(conn: &Connection, id: &str) -> rusqlite::Result<()> {
    conn.execute("DELETE FROM control_device WHERE id = ?1", [id])?;
    Ok(())
}
