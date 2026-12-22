//! 가져온 AXGate 프로필 보관.
//!
//! - 비밀이 아닌 것(주소, 포트, 사용자 이름, 지문, 경로 등)은 `<state_dir>/axgate/<이름>.json`.
//! - 비밀번호, VPN Key, 터널 키는 [`mesh_vault::Vault`]에만 둔다(`axgate.<이름>.password`, `.vpn_key`, `.tunnel_key`).
//!   **평문 파일로 쓰지 않는다.** 에이전트는 이 금고를 System 범위 비밀 저장소(Keychain System / DPAPI LocalSystem /
//!   systemd-creds) 위에 얹어 넘긴다.

use crate::engine::AxgateRuntime;
use crate::profile::Profile;
use crate::tls::TlsPolicy;
use crate::wire::format_mac;
use crate::Secret;
use mesh_vault::Vault;
use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// 가져올 때 함께 받는 비밀. 다시 가져올 때 비운 항목은 저장된 값을 그대로 쓴다.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, serde::Serialize)]
pub struct ImportSecrets {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<Secret>,
    /// 관리자가 나눠 준 VPN Key(헤더 h3의 재료).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn_key: Option<Secret>,
    /// 비 TLS 터널의 고정 터널 키(16진수). 공식 클라이언트는 바이너리 안의 고정 값을 쓰는데 그 값은 분석 문서에 없다.
    /// 관리자가 알려 줄 때만 쓴다(**미검증**).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_key: Option<Secret>,
}

pub fn check_name(name: &str) -> anyhow::Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 32
        && name.bytes().next().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
    if ok {
        Ok(())
    } else {
        anyhow::bail!("이름은 소문자·숫자·'_'·'-'로 1..=32자여야 합니다: {name:?}")
    }
}

pub fn engine_id(name: &str) -> String {
    format!("axgate:{name}")
}

fn secret_key(name: &str, what: &str) -> String {
    format!("axgate.{name}.{what}")
}

fn decode_hex(s: &str) -> anyhow::Result<Vec<u8>> {
    let t: String = s.chars().filter(|c| !c.is_whitespace() && *c != ':').collect();
    if t.is_empty() || !t.len().is_multiple_of(2) || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        anyhow::bail!("tunnel_key는 16진수여야 합니다");
    }
    (0..t.len()).step_by(2).map(|i| u8::from_str_radix(&t[i..i + 2], 16).map_err(Into::into)).collect()
}

/// 자동 연결 프로필이 다시 붙는 간격(초).
const AUTO_RECONNECT_SECS: u32 = 30;

pub struct AxgateStore {
    dir: PathBuf,
    vault: Arc<dyn Vault>,
}

impl AxgateStore {
    pub fn new(state_dir: &Path, vault: Arc<dyn Vault>) -> Self {
        Self { dir: state_dir.join("axgate"), vault }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.json"))
    }

    fn secret(&self, name: &str, what: &str) -> anyhow::Result<Option<Secret>> {
        Ok(self.vault.get(&secret_key(name, what))?.map(|b| Secret::new(String::from_utf8_lossy(&b).into_owned())))
    }

    pub fn list(&self) -> Vec<Profile> {
        let mut out: Vec<Profile> = match std::fs::read_dir(&self.dir) {
            Ok(rd) => rd
                .flatten()
                .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
                .filter_map(|e| serde_json::from_slice(&std::fs::read(e.path()).ok()?).ok())
                .collect(),
            Err(_) => vec![],
        };
        out.sort_by(|a, b| (a.priority, &a.name).cmp(&(b.priority, &b.name)));
        out
    }

    pub fn get(&self, name: &str) -> anyhow::Result<Profile> {
        check_name(name)?;
        let b = std::fs::read(self.file(name)).map_err(|_| anyhow::anyhow!("가져온 AXGate 프로필이 없습니다: {name}"))?;
        Ok(serde_json::from_slice(&b)?)
    }

    /// 프로필을 가져온다. 같은 이름이면 바꾼다(순서·가상 MAC은 지킨다).
    pub fn import(&self, name: &str, mut profile: Profile, secrets: ImportSecrets) -> anyhow::Result<Profile> {
        check_name(name)?;
        let old = self.get(name).ok();
        profile.name = name.to_string();
        profile.priority = match &old {
            Some(p) => p.priority,
            None => self.list().iter().map(|p| p.priority + 1).max().unwrap_or(1),
        };
        profile.auto_connect = old.as_ref().is_some_and(|o| o.auto_connect);
        if profile.virtual_mac.as_deref().is_none_or(|m| m.trim().is_empty()) {
            profile.virtual_mac = Some(match old.as_ref().and_then(|o| o.virtual_mac.clone()) {
                Some(m) => m,
                None => {
                    let r: [u8; 4] = rand::random();
                    format_mac(&[0xca, 0xfe, r[0], r[1], r[2], r[3]])
                }
            });
        }
        profile.validate().map_err(|e| anyhow::anyhow!(e))?;

        // 비밀: 새로 받은 것, 없으면 저장된 것. 필요한데 둘 다 없으면 아무것도 쓰지 않고 거부한다.
        let have = |what: &str, given: &Option<Secret>| -> anyhow::Result<bool> {
            Ok(given.as_ref().is_some_and(|s| !s.is_empty()) || self.secret(name, what)?.is_some())
        };
        if !have("password", &secrets.password)? {
            anyhow::bail!("password가 필요합니다");
        }
        if !have("vpn_key", &secrets.vpn_key)? {
            anyhow::bail!("vpn_key가 필요합니다(관리자가 나눠 준 VPN Key)");
        }
        if let Some(k) = &secrets.tunnel_key {
            let raw = decode_hex(k.expose())?;
            let need = profile.encryption.bits().max(profile.transport.bits()) as usize / 8;
            if raw.len() < need {
                anyhow::bail!("tunnel_key는 {need}바이트 이상이어야 합니다");
            }
        }
        if !profile.tls_tunnel && !have("tunnel_key", &secrets.tunnel_key)? {
            anyhow::bail!("TLS가 아닌 터널은 tunnel_key가 필요합니다(공식 클라이언트의 고정 키는 알려져 있지 않습니다)");
        }
        for (what, v) in [("password", &secrets.password), ("vpn_key", &secrets.vpn_key), ("tunnel_key", &secrets.tunnel_key)] {
            if let Some(s) = v.as_ref().filter(|s| !s.is_empty()) {
                self.vault.set(&secret_key(name, what), s.expose().as_bytes())?;
            }
        }
        self.save(&profile)?;
        tracing::info!(name, host = %profile.host, "AXGate 프로필을 가져왔습니다");
        Ok(profile)
    }

    fn save(&self, p: &Profile) -> anyhow::Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        let tmp = self.dir.join(format!("{}.json.tmp", p.name));
        std::fs::write(&tmp, serde_json::to_vec_pretty(p)?)?;
        std::fs::rename(&tmp, self.file(&p.name))?;
        Ok(())
    }

    pub fn set_auto(&self, name: &str, on: bool) -> anyhow::Result<()> {
        let mut p = self.get(name)?;
        p.auto_connect = on;
        self.save(&p)
    }

    pub fn remove(&self, name: &str) -> anyhow::Result<()> {
        self.get(name)?;
        for what in ["password", "vpn_key", "tunnel_key"] {
            self.vault.delete(&secret_key(name, what))?;
        }
        std::fs::remove_file(self.file(name))?;
        Ok(())
    }

    /// 연결에 필요한 것(비밀 포함). 저장하지 않는다.
    pub fn runtime(&self, profile: &Profile) -> anyhow::Result<AxgateRuntime> {
        let name = &profile.name;
        let password = self.secret(name, "password")?.ok_or_else(|| anyhow::anyhow!("저장된 비밀번호가 없습니다: {name}"))?;
        let vpn_key = self.secret(name, "vpn_key")?.ok_or_else(|| anyhow::anyhow!("저장된 VPN Key가 없습니다: {name}"))?;
        let tunnel_key = match self.secret(name, "tunnel_key")? {
            Some(k) if !profile.tls_tunnel => Some(decode_hex(k.expose())?),
            _ => None,
        };
        let pin = profile.pin().map_err(|e| anyhow::anyhow!(e))?;
        let mut run = profile.clone();
        if run.auto_connect && run.reconnect_count == 0 {
            // 켤 때 네트워크가 아직 없거나 터널이 끊겨도 계속 붙는다. 거절된 로그인은 엔진이 다시 시도하지 않는다.
            run.reconnect_count = u32::MAX;
            run.reconnect_secs = run.reconnect_secs.max(AUTO_RECONNECT_SECS);
        }
        Ok(AxgateRuntime {
            id: engine_id(name),
            priority: profile.priority,
            profile: run,
            password,
            vpn_key,
            tunnel_key,
            tls: TlsPolicy { pin, extra_roots: vec![] },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::sample;
    use mesh_vault::MemoryVault;

    fn secrets(pw: &str) -> ImportSecrets {
        ImportSecrets { password: Some(Secret::new(pw)), vpn_key: Some(Secret::new("vk-1")), tunnel_key: None }
    }

    #[test]
    fn import_keeps_secrets_out_of_files() {
        let dir = tempfile::tempdir().unwrap();
        let vault = Arc::new(MemoryVault::default());
        let st = AxgateStore::new(dir.path(), vault.clone());
        let p = st.import("office", sample(), secrets("hunter2")).unwrap();
        assert_eq!((p.name.as_str(), p.priority), ("office", 1));
        let mac = p.virtual_mac.clone().unwrap();
        assert!(mac.starts_with("CA:FE:"), "{mac}");
        let file = std::fs::read_to_string(dir.path().join("axgate/office.json")).unwrap();
        assert!(!file.contains("hunter2") && !file.contains("vk-1"), "{file}");
        assert_eq!(vault.get("axgate.office.password").unwrap().unwrap(), b"hunter2");

        // 다시 가져올 때 비밀을 비우면 저장된 값을 쓰고, 순서와 MAC을 지킨다.
        let mut p2 = sample();
        p2.port = 443;
        assert_eq!(st.runtime(&p).unwrap().profile.reconnect_count, 0);
        st.set_auto("office", true).unwrap();
        let again = st.import("office", p2, ImportSecrets::default()).unwrap();
        assert_eq!((again.priority, again.virtual_mac.as_deref(), again.port), (1, Some(mac.as_str()), 443));
        let second = st.import("lab", sample(), secrets("x")).unwrap();
        assert_eq!(second.priority, 2);
        assert_eq!(st.list().iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["office", "lab"]);

        let rt = st.runtime(&again).unwrap();
        assert_eq!((rt.id.as_str(), rt.password.expose(), rt.vpn_key.expose()), ("axgate:office", "hunter2", "vk-1"));
        assert!(rt.tunnel_key.is_none());
        assert!(again.auto_connect && !second.auto_connect, "다시 가져와도 자동 연결을 지킨다");
        assert_eq!((rt.profile.reconnect_count, rt.profile.reconnect_secs), (u32::MAX, 30));

        st.remove("office").unwrap();
        assert!(vault.get("axgate.office.password").unwrap().is_none());
        assert!(st.get("office").is_err());
    }

    #[test]
    fn import_refuses_without_required_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let st = AxgateStore::new(dir.path(), Arc::new(MemoryVault::default()));
        assert!(st.import("a", sample(), ImportSecrets::default()).is_err(), "첫 가져오기에는 비밀번호가 필요하다");
        assert!(st.import("b", sample(), ImportSecrets { password: Some(Secret::new("p")), ..Default::default() }).is_err(), "VPN Key 필요");
        let mut plain = sample();
        plain.tls_tunnel = false;
        assert!(st.import("c", plain.clone(), secrets("p")).is_err(), "비 TLS는 터널 키가 필요하다");
        let mut s = secrets("p");
        s.tunnel_key = Some(Secret::new("00ff"));
        assert!(st.import("c", plain.clone(), s.clone()).is_err(), "키가 너무 짧다");
        s.tunnel_key = Some(Secret::new("11".repeat(32)));
        let p = st.import("c", plain, s).unwrap();
        assert_eq!(st.runtime(&p).unwrap().tunnel_key.as_deref(), Some(&[0x11u8; 32][..]));
        assert!(st.import("Bad", sample(), secrets("p")).is_err(), "이름 규칙");
        assert!(st.list().iter().all(|p| p.name == "c"), "거부된 가져오기는 아무것도 남기지 않는다");
    }
}
