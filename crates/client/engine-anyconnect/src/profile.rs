//! AnyConnect 프로필 보관.
//!
//! - 비밀이 아닌 것(게이트웨이, 그룹, 아이디, 인증서 지문, 사용자 접두사, DNS 도메인)은 `<dir>/<이름>.json`.
//! - 비밀번호는 금고(`mesh_vault::Vault`)에만 둔다. 키는 `ac.<이름>.password`. **평문 저장은 없다.**
//!   금고 구현은 부르는 쪽이 고른다(`mesh-agent`는 System 범위 비밀 저장소를 이 trait로 감싸 넘긴다).
//! - 2단계 토큰은 저장하지 않는다(연결할 때 한 번 받는다).

use crate::engine::AcRuntimeConfig;
use crate::http::Server;
use crate::plan::too_wide;
use crate::tls::{parse_pin, pin_hex, Trust};
use crate::AcError;
use ipnet::IpNet;
use mesh_vault::Vault;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// 가져온 프로필 하나(비밀 없음). `ac_list`가 이것을 돌려준다.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcProfile {
    pub name: String,
    /// 사용자 엔진끼리의 순서(작을수록 앞).
    pub priority: u32,
    /// `https://host[:port][/path]`.
    pub server: String,
    #[serde(default)]
    pub group: Option<String>,
    pub username: String,
    /// 서버 인증서 SHA-256 지문(소문자 16진수). 없으면 시스템 신뢰 저장소로 검증한다.
    #[serde(default)]
    pub server_cert_sha256: Option<String>,
    /// 게이트웨이가 전체 터널(0/0)을 원할 때 대신 보낼 접두사.
    #[serde(default)]
    pub routes: Vec<IpNet>,
    /// 게이트웨이가 DNS 도메인을 주지 않을 때 쓸 도메인.
    #[serde(default)]
    pub dns_domains: Vec<String>,
    #[serde(default)]
    pub has_password: bool,
    /// 서비스가 시작될 때 저장된 비밀번호로 연결한다. [`AcStore::set_auto`]로만 바뀐다.
    #[serde(default)]
    pub auto_connect: bool,
}

impl AcProfile {
    pub fn engine_id(&self) -> String {
        crate::engine_id(&self.name)
    }
}

/// 가져오기 요청. `password`가 없으면 저장된 비밀번호를 그대로 둔다.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcImport {
    pub server: String,
    #[serde(default)]
    pub group: Option<String>,
    pub username: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub server_cert_sha256: Option<String>,
    #[serde(default)]
    pub routes: Vec<IpNet>,
    #[serde(default)]
    pub dns_domains: Vec<String>,
}

impl std::fmt::Debug for AcImport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcImport")
            .field("server", &self.server)
            .field("group", &self.group)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<숨김>"))
            .field("server_cert_sha256", &self.server_cert_sha256)
            .field("routes", &self.routes)
            .field("dns_domains", &self.dns_domains)
            .finish()
    }
}

/// 이름: 소문자·숫자로 시작, `[a-z0-9_-]`, 1..=32자(파일 이름과 금고 키에 쓰인다).
pub fn check_name(name: &str) -> Result<(), AcError> {
    let ok = !name.is_empty()
        && name.len() <= 32
        && name.bytes().next().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(AcError::Config(format!("이름은 소문자·숫자·'_'·'-'로 1..=32자여야 합니다: {name:?}")))
    }
}

pub fn password_key(name: &str) -> String {
    format!("ac.{name}.password")
}

pub struct AcStore {
    dir: PathBuf,
    vault: Arc<dyn Vault>,
}

fn store_err(e: impl std::fmt::Display) -> AcError {
    AcError::Config(format!("프로필 저장소: {e}"))
}

impl AcStore {
    pub fn new(dir: impl Into<PathBuf>, vault: Arc<dyn Vault>) -> Self {
        Self { dir: dir.into(), vault }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.json"))
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn list(&self) -> Vec<AcProfile> {
        let mut out: Vec<AcProfile> = match std::fs::read_dir(&self.dir) {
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

    pub fn get(&self, name: &str) -> Result<AcProfile, AcError> {
        check_name(name)?;
        let b = std::fs::read(self.file(name)).map_err(|_| AcError::Config(format!("가져온 AnyConnect 프로필이 없습니다: {name}")))?;
        serde_json::from_slice(&b).map_err(store_err)
    }

    /// 프로필을 만들거나 바꾼다(순서는 지킨다). 비밀번호는 금고로만 간다.
    pub fn import(&self, name: &str, req: &AcImport) -> Result<AcProfile, AcError> {
        check_name(name)?;
        let server = Server::parse(&req.server)?;
        let username = req.username.trim().to_string();
        if username.is_empty() || username.len() > 256 || username.chars().any(char::is_control) {
            return Err(AcError::Config("아이디가 비었거나 올바르지 않습니다".into()));
        }
        let group = req.group.as_deref().map(str::trim).filter(|g| !g.is_empty()).map(str::to_string);
        if group.as_deref().is_some_and(|g| g.len() > 128 || g.chars().any(char::is_control)) {
            return Err(AcError::Config("그룹 이름이 올바르지 않습니다".into()));
        }
        let pin = req.server_cert_sha256.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(parse_pin).transpose()?.map(|p| pin_hex(&p));
        if let Some(p) = req.routes.iter().find(|p| too_wide(p)) {
            return Err(AcError::Config(format!("{p}는 넣을 수 없습니다(0/0과 /1은 설치하지 않습니다)")));
        }
        if req.routes.iter().any(|p| matches!(p, IpNet::V6(_))) {
            return Err(AcError::Config("IPv6 접두사는 아직 쓸 수 없습니다(터널은 IPv4만)".into()));
        }
        let mut dns_domains = vec![];
        for d in &req.dns_domains {
            let c = crate::cstp::clean_domain(d).ok_or_else(|| AcError::Config(format!("DNS 도메인이 올바르지 않습니다: {d:?}")))?;
            if !dns_domains.contains(&c) {
                dns_domains.push(c);
            }
        }
        if let Some(pw) = &req.password {
            if pw.is_empty() || pw.len() > 1024 {
                return Err(AcError::Config("비밀번호가 비었거나 너무 깁니다".into()));
            }
        }
        let existing = self.get(name).ok();
        let has_password = req.password.is_some() || existing.as_ref().is_some_and(|p| p.has_password);
        if !has_password {
            return Err(AcError::Config("비밀번호가 필요합니다".into()));
        }
        let priority = existing.as_ref().map(|p| p.priority).unwrap_or_else(|| self.list().iter().map(|p| p.priority + 1).max().unwrap_or(0));
        let profile = AcProfile {
            name: name.to_string(),
            priority,
            server: server.url(),
            group,
            username,
            server_cert_sha256: pin,
            routes: req.routes.iter().map(|p| p.trunc()).collect(),
            dns_domains,
            has_password,
            auto_connect: existing.is_some_and(|p| p.auto_connect),
        };
        if let Some(pw) = &req.password {
            self.vault.set(&password_key(name), pw.as_bytes()).map_err(|e| AcError::Config(format!("비밀번호를 금고에 넣지 못했습니다: {e}")))?;
        }
        self.save(&profile)?;
        Ok(profile)
    }

    fn save(&self, p: &AcProfile) -> Result<(), AcError> {
        std::fs::create_dir_all(&self.dir).map_err(store_err)?;
        let tmp = self.dir.join(format!(".{}.json.tmp", p.name));
        std::fs::write(&tmp, serde_json::to_vec_pretty(p).map_err(store_err)?).map_err(store_err)?;
        std::fs::rename(&tmp, self.file(&p.name)).map_err(store_err)
    }

    pub fn set_auto(&self, name: &str, on: bool) -> Result<(), AcError> {
        let mut p = self.get(name)?;
        p.auto_connect = on;
        self.save(&p)
    }

    /// 프로필과 비밀번호를 지운다.
    pub fn remove(&self, name: &str) -> Result<(), AcError> {
        check_name(name)?;
        self.vault.delete(&password_key(name)).map_err(|e| AcError::Config(format!("금고에서 지우지 못했습니다: {e}")))?;
        match std::fs::remove_file(self.file(name)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(AcError::Config(format!("가져온 AnyConnect 프로필이 없습니다: {name}"))),
            Err(e) => Err(store_err(e)),
        }
    }

    /// 엔진을 띄울 설정(금고에서 비밀번호를 읽는다).
    pub fn runtime_config(&self, p: &AcProfile, token: Option<String>, mtu: u16) -> Result<AcRuntimeConfig, AcError> {
        let pw = self
            .vault
            .get(&password_key(&p.name))
            .map_err(|e| AcError::Config(format!("금고에서 비밀번호를 읽지 못했습니다: {e}")))?
            .ok_or_else(|| AcError::Config("저장된 비밀번호가 없습니다. 비밀번호를 다시 넣으세요".into()))?;
        let password = String::from_utf8(pw).map_err(|_| AcError::Config("저장된 비밀번호를 읽지 못했습니다".into()))?;
        let mut cfg = AcRuntimeConfig::new(p.engine_id(), Server::parse(&p.server)?, p.username.clone(), password);
        cfg.priority = p.priority;
        cfg.group = p.group.clone();
        cfg.trust = match &p.server_cert_sha256 {
            Some(h) => Trust::Pinned(parse_pin(h)?),
            None => Trust::System,
        };
        cfg.token = token.map(|t| t.trim().to_string()).filter(|t| !t.is_empty());
        cfg.user_routes = p.routes.clone();
        cfg.dns_domains = p.dns_domains.clone();
        cfg.mtu = mtu;
        cfg.timeout = Duration::from_secs(20);
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_vault::MemoryVault;

    fn tmp() -> PathBuf {
        let d = std::env::temp_dir().join(format!("ac-store-{}-{}", std::process::id(), rand::random::<u64>()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn req() -> AcImport {
        AcImport {
            server: "vpn.example.com:8443/staff".into(),
            group: Some(" Staff ".into()),
            username: "alice".into(),
            password: Some("s3cret!".into()),
            server_cert_sha256: Some("AB".repeat(32)),
            routes: vec!["10.1.2.3/16".parse().unwrap()],
            dns_domains: vec!["Corp.Example.".into()],
        }
    }

    #[test]
    fn import_keeps_password_only_in_the_vault() {
        let dir = tmp();
        let vault = Arc::new(MemoryVault::default());
        let s = AcStore::new(&dir, vault.clone());
        let p = s.import("office", &req()).unwrap();
        assert_eq!(p.server, "https://vpn.example.com:8443/staff");
        assert_eq!(p.group.as_deref(), Some("Staff"));
        assert_eq!(p.server_cert_sha256.as_deref(), Some("ab".repeat(32).as_str()));
        assert_eq!(p.routes, vec!["10.1.0.0/16".parse::<IpNet>().unwrap()]);
        assert_eq!(p.dns_domains, vec!["corp.example"]);
        assert!(p.has_password && p.priority == 0);
        // 디스크에는 비밀번호가 없다.
        for e in std::fs::read_dir(&dir).unwrap() {
            let b = std::fs::read(e.unwrap().path()).unwrap();
            assert!(!String::from_utf8_lossy(&b).contains("s3cret"));
        }
        assert_eq!(vault.get("ac.office.password").unwrap().unwrap(), b"s3cret!");
        // 비밀번호 없이 다시 가져오면 저장된 것을 그대로 둔다. 순서도 지킨다.
        let s2 = s.import("second", &req()).unwrap();
        assert_eq!(s2.priority, 1);
        let mut r = req();
        r.password = None;
        r.username = "bob".into();
        s.set_auto("office", true).unwrap();
        let p = s.import("office", &r).unwrap();
        assert_eq!((p.username.as_str(), p.priority, p.has_password), ("bob", 0, true));
        assert!(p.auto_connect && !s2.auto_connect, "다시 가져와도 자동 연결을 지킨다");
        let cfg = s.runtime_config(&p, Some(" 123456 ".into()), 1300).unwrap();
        assert_eq!(cfg.password, "s3cret!");
        assert_eq!(cfg.token.as_deref(), Some("123456"));
        assert!(matches!(cfg.trust, Trust::Pinned(_)));
        assert_eq!((cfg.id.as_str(), cfg.mtu), ("ac:office", 1300));
        assert_eq!(s.list().iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), vec!["office", "second"]);
        s.remove("office").unwrap();
        assert!(vault.get("ac.office.password").unwrap().is_none());
        assert!(s.get("office").is_err());
        assert!(s.remove("office").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_bad_input() {
        let dir = tmp();
        let s = AcStore::new(&dir, Arc::new(MemoryVault::default()));
        type Tweak = Box<dyn Fn(&mut AcImport)>;
        let cases: Vec<(&str, Tweak)> = vec![
            ("Bad Name", Box::new(|_| {})),
            ("ok", Box::new(|r| r.server = "http://vpn.example.com".into())),
            ("ok", Box::new(|r| r.username = " ".into())),
            ("ok", Box::new(|r| r.password = None)),
            ("ok", Box::new(|r| r.password = Some(String::new()))),
            ("ok", Box::new(|r| r.server_cert_sha256 = Some("ab".repeat(20)))),
            ("ok", Box::new(|r| r.routes = vec!["0.0.0.0/0".parse().unwrap()])),
            ("ok", Box::new(|r| r.routes = vec!["128.0.0.0/1".parse().unwrap()])),
            ("ok", Box::new(|r| r.routes = vec!["fd00::/8".parse().unwrap()])),
            ("ok", Box::new(|r| r.dns_domains = vec!["bad domain".into()])),
        ];
        for (name, f) in cases {
            let mut r = req();
            f(&mut r);
            assert!(s.import(name, &r).is_err(), "{name} {r:?}");
        }
        assert!(s.list().is_empty());
        // Debug에는 비밀번호가 없다.
        assert!(!format!("{:?}", req()).contains("s3cret"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
