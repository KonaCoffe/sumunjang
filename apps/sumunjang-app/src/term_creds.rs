//! 원격접속 연결의 저장된 비밀번호. 계정마다 따로 OS 비밀 저장소(macOS Keychain, Windows DPAPI 금고)에 둔다.
//!
//! - 연결 목록 파일(`connections.json`)에는 비밀을 넣지 않는다. 비밀번호는 여기 금고에만 있다.
//! - 금고 키: `tc-<계정 12자>-<연결 id>`(`[A-Za-z0-9._-]`, 64자 이하). 키로 쓸 수 없는 연결 id면 저장하지 않는다.
//! - 계정마다 어떤 연결에 비밀번호가 있는지 목록을 앱 폴더의 파일(`term-saved-<계정>.json`)에 둔다(화면 표시용, 비밀 아님).
//!   원격접속 화면을 열 때 키체인을 건드리지 않게 하려는 것이다: 팀 ID 없는 서명(자체 서명·임시 서명)의 앱은 키체인
//!   파티션이 빌드마다 바뀌어, 키체인을 읽을 때마다 macOS가 비밀번호를 다시 묻는다. 예전 판이 금고에 둔 목록
//!   (`tc-<계정>-index`)은 파일이 없을 때 한 번만 옮겨 온다.

use mesh_vault::Vault;
use std::path::{Path, PathBuf};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct SavedCred {
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub passphrase: String,
}

impl std::fmt::Debug for SavedCred {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SavedCred(***)")
    }
}

/// 서버와 사용자(sub)로 계정 키를 만든다. 서버가 달라 같은 sub가 겹쳐도 섞이지 않는다.
pub fn account_key(server_url: &str, sub: &str) -> String {
    let d = Sha256::digest(format!("{}|{}", server_url.trim_end_matches('/'), sub).as_bytes());
    d.iter().take(6).map(|b| format!("{b:02x}")).collect()
}

/// [`account_key`]가 만드는 꼴(소문자 16진 12자)인지. 파일에서 읽은 값을 경로에 쓰기 전에 확인한다.
pub fn is_account_key(s: &str) -> bool {
    s.len() == 12 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn cred_key(account: &str, node_id: &str) -> Option<String> {
    let id: String = node_id.chars().map(|c| if c == ':' { '_' } else { c }).collect();
    let k = format!("tc-{account}-{id}");
    mesh_vault::check_key(&k).ok().map(|_| k)
}

fn index_key(account: &str) -> String {
    format!("tc-{account}-index")
}

/// 저장된 연결 목록 파일. 계정 키는 해시 12자라 파일 이름으로 안전하다.
pub fn index_path(dir: &Path, account: &str) -> PathBuf {
    dir.join(format!("term-saved-{account}.json"))
}

pub fn saved_ids(v: &dyn Vault, dir: &Path, account: &str) -> Vec<String> {
    let path = index_path(dir, account);
    if let Ok(b) = std::fs::read(&path) {
        return serde_json::from_slice(&b).unwrap_or_default();
    }
    // 예전 판이 금고에 둔 목록을 한 번 옮긴다.
    let ids = mesh_vault::load_json::<Vec<String>>(v, &index_key(account)).ok().flatten().unwrap_or_default();
    if let Err(e) = write_index(dir, account, &ids) {
        tracing::warn!(error = %e, "저장된 연결 목록을 파일로 옮기지 못했습니다");
    }
    ids
}

fn write_index(dir: &Path, account: &str, ids: &[String]) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let path = index_path(dir, account);
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec(ids)?)?;
    std::fs::rename(&tmp, &path)
}

fn io(e: std::io::Error) -> mesh_vault::VaultError {
    mesh_vault::VaultError::Store(e.to_string())
}

pub fn load(v: &dyn Vault, account: &str, node_id: &str) -> mesh_vault::Result<Option<SavedCred>> {
    match cred_key(account, node_id) {
        Some(k) => mesh_vault::load_json(v, &k),
        None => Ok(None),
    }
}

/// 저장한다. 키로 쓸 수 없는 연결 id면 `Ok(false)`.
pub fn save(v: &dyn Vault, dir: &Path, account: &str, node_id: &str, cred: &SavedCred) -> mesh_vault::Result<bool> {
    let Some(k) = cred_key(account, node_id) else { return Ok(false) };
    mesh_vault::save_json(v, &k, cred)?;
    let mut ids = saved_ids(v, dir, account);
    if !ids.iter().any(|i| i == node_id) {
        ids.push(node_id.to_string());
        write_index(dir, account, &ids).map_err(io)?;
    }
    Ok(true)
}

pub fn forget(v: &dyn Vault, dir: &Path, account: &str, node_id: &str) -> mesh_vault::Result<()> {
    let mut ids = saved_ids(v, dir, account);
    let before = ids.len();
    ids.retain(|i| i != node_id);
    // 목록에 없으면 금고 항목도 없다(키체인을 건드리지 않는다).
    if ids.len() == before {
        return Ok(());
    }
    if let Some(k) = cred_key(account, node_id) {
        v.delete(&k)?;
    }
    write_index(dir, account, &ids).map_err(io)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_per_account() {
        let v = mesh_vault::MemoryVault::default();
        let tmp = tempfile::tempdir().unwrap();
        let d = tmp.path();
        assert!(is_account_key(&account_key("https://mesh.example.com", "U-1")));
        assert!(!is_account_key("../../etc"));
        let a = account_key("https://mesh.example.com/", "U-1");
        let b = account_key("https://mesh.example.com", "U-2");
        assert_eq!(a, account_key("https://mesh.example.com", "U-1"), "끝 / 는 무시");
        assert_ne!(a, b);
        assert_eq!(a.len(), 12);

        let c = SavedCred { password: "pw".into(), passphrase: String::new() };
        assert!(save(&v, d, &a, "n-1", &c).unwrap());
        assert!(save(&v, d, &a, "m:42", &c).unwrap(), "관리 연결 id의 : 도 키로 쓴다");
        assert_eq!(load(&v, &a, "n-1").unwrap().unwrap().password, "pw");
        assert!(load(&v, &b, "n-1").unwrap().is_none(), "다른 계정은 못 본다");
        assert_eq!(saved_ids(&v, d, &a), vec!["n-1".to_string(), "m:42".to_string()]);
        assert!(saved_ids(&v, d, &b).is_empty());

        forget(&v, d, &a, "n-1").unwrap();
        assert!(load(&v, &a, "n-1").unwrap().is_none());
        assert_eq!(saved_ids(&v, d, &a), vec!["m:42".to_string()]);
        assert!(!save(&v, d, &a, "bad id/../x", &c).unwrap(), "키로 못 쓰는 id는 저장하지 않는다");
        assert_eq!(format!("{c:?}"), "SavedCred(***)", "디버그 출력에 비밀번호가 나오지 않는다");
        assert!(index_path(d, &a).exists(), "목록은 파일에 있다");
        assert!(v.get(&index_key(&a)).unwrap().is_none(), "목록을 금고에 새로 쓰지 않는다");
    }

    #[test]
    fn old_vault_index_moves_to_file_once() {
        let v = mesh_vault::MemoryVault::default();
        let tmp = tempfile::tempdir().unwrap();
        mesh_vault::save_json(&v, &index_key("acc"), &vec!["n-1".to_string()]).unwrap();
        assert_eq!(saved_ids(&v, tmp.path(), "acc"), vec!["n-1".to_string()]);
        v.delete(&index_key("acc")).unwrap();
        assert_eq!(saved_ids(&v, tmp.path(), "acc"), vec!["n-1".to_string()], "그 뒤로는 파일에서 읽는다");
    }
}
