//! FortiGate 프로필 보관.
//!
//! - 비밀이 아닌 것(게이트웨이, 아이디, realm, 인증서 지문, 경로 선택)은 `state_dir/fortinet/<이름>.json`.
//! - 비밀번호는 에이전트 비밀 저장소(`SecretStore`: macOS System Keychain, Windows DPAPI(LocalSystem), Linux systemd-creds)에만
//!   `forti.<이름>.password`로 둔다. **평문 저장은 없다.** `mesh-vault`(OS 금고 crate)는 사용자 로그인 범위(SSO 세션)라
//!   root/SYSTEM 서비스가 연결할 때 쓰는 비밀번호에는 같은 OS 금고의 시스템 범위인 이 저장소를 쓴다(표준 WireGuard 키와 같다).
//! - 2단계 토큰은 저장하지 않는다.

use crate::secrets::SecretStore;
use crate::wireguard::store::check_name;
use engine_fortinet::{CertPin, Credentials, FortiParams, RouteOptions, Timings, Trust};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// 가져오기 입력(비밀번호 제외).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FortiSettings {
    /// 게이트웨이 이름 또는 IP(스킴·경로 없이).
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    pub username: String,
    #[serde(default)]
    pub realm: String,
    /// 사내 자체 서명 인증서일 때만: 서버 인증서 DER의 SHA-256 지문(`AB:CD:..` 또는 16진수 64자리).
    /// 없으면 OS 신뢰 저장소로 검증한다. 검증을 끄는 선택은 없다.
    #[serde(default)]
    pub server_cert_sha256: Option<String>,
    #[serde(default)]
    pub options: RouteOptions,
    /// LCP Echo 간격(초). 없으면 30.
    #[serde(default)]
    pub keepalive_secs: Option<u32>,
}

fn default_port() -> u16 {
    443
}

/// 저장된 프로필(비밀 없음). `forti_list`가 돌려준다.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FortiProfile {
    pub name: String,
    /// 사용자 엔진끼리의 순서(작을수록 앞). 가져온 순서대로 붙는다.
    pub priority: u32,
    /// 서비스가 시작될 때 저장된 비밀번호로 연결한다. [`FortiStore::set_auto`]로만 바뀐다.
    #[serde(default)]
    pub auto_connect: bool,
    #[serde(flatten)]
    pub settings: FortiSettings,
}

impl FortiProfile {
    pub fn engine_id(&self) -> String {
        engine_id(&self.name)
    }
}

pub fn engine_id(name: &str) -> String {
    format!("forti:{name}")
}

fn password_name(name: &str) -> String {
    format!("forti.{name}.password")
}

/// 게이트웨이 이름: DNS 이름 또는 IP 주소. 스킴·경로·포트·공백은 받지 않는다.
fn check_host(h: &str) -> anyhow::Result<()> {
    let ok = !h.is_empty()
        && h.len() <= 253
        && (h.parse::<std::net::IpAddr>().is_ok() || h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.') && !h.starts_with('-') && !h.starts_with('.'));
    if ok {
        Ok(())
    } else {
        anyhow::bail!("게이트웨이 주소는 이름이나 IP만 적습니다(https://, 경로, 포트 없이): {h:?}")
    }
}

pub struct FortiStore {
    dir: PathBuf,
    secrets: Arc<dyn SecretStore>,
}

impl FortiStore {
    pub fn new(state_dir: &Path, secrets: Arc<dyn SecretStore>) -> Self {
        Self { dir: state_dir.join("fortinet"), secrets }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.json"))
    }

    pub fn list(&self) -> Vec<FortiProfile> {
        let mut out: Vec<FortiProfile> = match std::fs::read_dir(&self.dir) {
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

    pub fn get(&self, name: &str) -> anyhow::Result<FortiProfile> {
        check_name(name)?;
        let b = std::fs::read(self.file(name)).map_err(|_| anyhow::anyhow!("가져온 FortiGate 프로필이 없습니다: {name}"))?;
        Ok(serde_json::from_slice(&b)?)
    }

    /// 프로필을 저장한다. 같은 이름이면 바꾸고(순서는 지킨다), 비밀번호가 없으면 저장된 것을 그대로 둔다.
    pub fn import(&self, name: &str, mut s: FortiSettings, password: Option<&str>) -> anyhow::Result<FortiProfile> {
        check_name(name)?;
        s.host = s.host.trim().to_string();
        check_host(&s.host)?;
        if s.port == 0 {
            anyhow::bail!("포트가 올바르지 않습니다");
        }
        s.username = s.username.trim().to_string();
        if s.username.is_empty() {
            anyhow::bail!("아이디가 필요합니다");
        }
        if let Some(pin) = &s.server_cert_sha256 {
            s.server_cert_sha256 = Some(CertPin::parse(pin).map_err(anyhow::Error::msg)?.to_colon_hex());
        }
        s.options.normalize()?;
        if s.keepalive_secs == Some(0) {
            s.keepalive_secs = None;
        }
        let old = self.get(name).ok();
        let password = password.filter(|p| !p.is_empty());
        if password.is_none() && self.secrets.get(&password_name(name))?.is_none() {
            anyhow::bail!("비밀번호가 필요합니다");
        }
        let priority = match &old {
            Some(p) => p.priority,
            None => self.list().iter().map(|p| p.priority + 1).max().unwrap_or(1),
        };
        if let Some(pw) = password {
            self.secrets.set(&password_name(name), pw.as_bytes())?;
        }
        let profile = FortiProfile { name: name.to_string(), priority, auto_connect: old.is_some_and(|o| o.auto_connect), settings: s };
        self.save(&profile)?;
        tracing::info!(name, host = %profile.settings.host, "FortiGate 프로필을 저장했습니다");
        Ok(profile)
    }

    fn save(&self, p: &FortiProfile) -> anyhow::Result<()> {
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
        self.secrets.delete(&password_name(name))?;
        std::fs::remove_file(self.file(name))?;
        Ok(())
    }

    /// 엔진을 띄울 값. 비밀 저장소에서 비밀번호를 읽는다(막히는 호출).
    pub fn params(&self, p: &FortiProfile, otp: Option<String>) -> anyhow::Result<FortiParams> {
        let pw = self.secrets.get(&password_name(&p.name))?.ok_or_else(|| anyhow::anyhow!("저장된 비밀번호가 없습니다: {}. 비밀번호를 다시 넣으세요", p.name))?;
        let password = String::from_utf8(pw).map_err(|_| anyhow::anyhow!("저장된 비밀번호를 읽지 못했습니다"))?;
        let s = &p.settings;
        let trust = match &s.server_cert_sha256 {
            Some(pin) => Trust::Pin(CertPin::parse(pin).map_err(anyhow::Error::msg)?),
            None => Trust::System,
        };
        let mut timings = Timings::default();
        if let Some(k) = s.keepalive_secs {
            timings.keepalive = Duration::from_secs(k.clamp(5, 600) as u64);
        }
        Ok(FortiParams {
            id: p.engine_id(),
            priority: p.priority,
            host: s.host.clone(),
            port: s.port,
            username: s.username.clone(),
            realm: s.realm.clone(),
            trust,
            creds: Credentials { password, otp: otp.filter(|o| !o.is_empty()) },
            routes: s.options.clone(),
            timings,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets::MemorySecretStore;

    fn settings() -> FortiSettings {
        serde_json::from_value(serde_json::json!({"host": "vpn.example.com", "username": "alice", "options": {"routes": ["10.20.0.0/16"]}})).unwrap()
    }

    #[test]
    fn import_keeps_password_out_of_files() {
        let dir = tempfile::tempdir().unwrap();
        let secrets = Arc::new(MemorySecretStore::default());
        let store = FortiStore::new(dir.path(), secrets.clone());
        assert!(store.import("office", settings(), None).is_err(), "처음에는 비밀번호가 필요하다");
        let p = store.import("office", settings(), Some("test-only-pw")).unwrap();
        assert_eq!((p.priority, p.settings.port, p.engine_id().as_str()), (1, 443, "forti:office"));
        assert!(p.settings.options.use_gateway_routes);
        let text = std::fs::read_to_string(dir.path().join("fortinet/office.json")).unwrap();
        assert!(!text.contains("test-only-pw") && text.contains("vpn.example.com"));
        assert_eq!(secrets.get("forti.office.password").unwrap().unwrap(), b"test-only-pw");

        // 비밀번호 없이 다시 가져오면 저장된 비밀번호를 그대로 쓴다. 순서도 지킨다.
        let mut s = settings();
        s.server_cert_sha256 = Some("ab".repeat(32));
        assert_eq!(store.import("lab", settings(), Some("pw2")).unwrap().priority, 2);
        store.set_auto("office", true).unwrap();
        let p = store.import("office", s, None).unwrap();
        assert_eq!(p.priority, 1);
        assert!(p.auto_connect && !store.get("lab").unwrap().auto_connect, "다시 가져와도 자동 연결을 지킨다");
        assert_eq!(p.settings.server_cert_sha256.as_deref(), Some(["AB"; 32].join(":").as_str()));
        let params = store.params(&p, Some("123456".into())).unwrap();
        assert_eq!(params.creds.password, "test-only-pw");
        assert_eq!(params.creds.otp.as_deref(), Some("123456"));
        assert!(matches!(params.trust, Trust::Pin(p) if p == CertPin::Cert([0xab; 32])));
        assert!(matches!(store.params(&store.get("lab").unwrap(), Some(String::new())).unwrap().trust, Trust::System));
        assert_eq!(store.list().iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), vec!["office", "lab"]);

        store.remove("office").unwrap();
        assert!(secrets.get("forti.office.password").unwrap().is_none());
        assert!(store.get("office").is_err());
    }

    #[test]
    fn import_validates() {
        let dir = tempfile::tempdir().unwrap();
        let store = FortiStore::new(dir.path(), Arc::new(MemorySecretStore::default()));
        let bad = |f: fn(&mut FortiSettings)| {
            let mut s = settings();
            f(&mut s);
            store.import("x", s, Some("pw")).is_err()
        };
        assert!(bad(|s| s.host = "https://vpn.example.com".into()));
        assert!(bad(|s| s.host = "vpn.example.com/remote".into()));
        assert!(bad(|s| s.host = String::new()));
        assert!(bad(|s| s.username = " ".into()));
        assert!(bad(|s| s.port = 0));
        assert!(bad(|s| s.server_cert_sha256 = Some("ab".repeat(20))), "SHA-1 지문은 받지 않는다");
        assert!(bad(|s| s.options.routes = vec!["0.0.0.0/0".parse().unwrap()]));
        assert!(store.import("Bad Name", settings(), Some("pw")).is_err());
        let mut s = settings();
        s.host = "192.0.2.10".into();
        assert!(store.import("ip", s, Some("pw")).is_ok());
    }
}
