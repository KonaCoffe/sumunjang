//! 에이전트 설정과 비밀이 아닌 상태 파일.
//!
//! 설정 파일(JSON) 위치
//! - macOS: `/Library/Application Support/Sumunjang/agent.json`
//! - Windows: `%ProgramData%\Sumunjang\agent.json`
//! - Linux(출구 노드 호스트): `/var/lib/sumunjang/agent.json`
//! - `SUMUNJANG_AGENT_CONFIG` 환경 변수로 바꿀 수 있다.
//!
//! 모든 필드는 생략할 수 있다(기본값). 문서: `docs/client-agent.md`.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentConfig {
    /// 제어 서버 주소(`https://mesh.example.com`). 비어 있으면 로그인·연결할 수 없다.
    pub server_url: String,
    /// 상태 파일(`state.json`)을 둘 곳. 비밀은 여기 두지 않는다.
    pub state_dir: PathBuf,
    /// WireGuard UDP 포트. 0이면 OS가 고른다.
    pub listen_port: u16,
    /// Windows·Linux 어댑터 이름(macOS는 커널이 `utunN`을 고른다). Linux는 15자 이하.
    pub tun_name: String,
    pub mtu: u16,
    /// MAP long-poll 대기(초). 서버는 5..=120으로 자른다.
    pub long_poll_secs: u32,
    /// 재시도 백오프 시작·최대(밀리초).
    pub retry_base_ms: u64,
    pub retry_max_ms: u64,
    /// 서버에 요청할 태그(`tag:server` 등). 서버가 허용한 것만 붙는다.
    pub requested_tags: Vec<String>,
    /// 서비스가 시작될 때 등록돼 있으면 자동 연결.
    pub auto_connect: bool,
    /// 출구 노드(Linux)일 때 SNAT로 내보낼 바깥 인터페이스(예: `eth0`). 없으면 어댑터가 아닌 모든 인터페이스.
    pub gateway_wan: Option<String>,
    /// Tailscale 보조 프로그램(`sumunjang-tailscale`) 경로. 없으면 agent 실행 파일 옆.
    pub tailscale_helper: Option<PathBuf>,
    /// 자체 업데이트 채널(`GET /api/v1/updates/{os}/{channel}`). 설치 때 정한다(`mesh-agent configure`).
    pub update_channel: String,
    /// 중앙 배포 신호를 받으면 스스로 업데이트한다. 끄면 신호를 받아도 설치하지 않고 서버에 그렇게 알린다.
    pub auto_update: bool,
}

/// 업데이트 채널 기본값.
pub const DEFAULT_UPDATE_CHANNEL: &str = "stable";

pub fn default_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        PathBuf::from("/Library/Application Support/Sumunjang")
    }
    #[cfg(windows)]
    {
        std::env::var_os("ProgramData").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData")).join("Sumunjang")
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        PathBuf::from("/var/lib/sumunjang")
    }
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            server_url: String::new(),
            state_dir: default_dir(),
            listen_port: 41641,
            tun_name: "Sumunjang".into(),
            mtu: platform::DEFAULT_MTU,
            long_poll_secs: 60,
            retry_base_ms: 1_000,
            retry_max_ms: 60_000,
            requested_tags: vec![],
            auto_connect: true,
            gateway_wan: None,
            tailscale_helper: None,
            update_channel: DEFAULT_UPDATE_CHANNEL.into(),
            auto_update: true,
        }
    }
}

impl AgentConfig {
    pub fn path() -> PathBuf {
        std::env::var_os("SUMUNJANG_AGENT_CONFIG").map(PathBuf::from).unwrap_or_else(|| default_dir().join("agent.json"))
    }

    /// 파일이 없으면 기본값.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        match std::fs::read(path) {
            Ok(b) => Ok(serde_json::from_slice(&b)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }
}

/// `mesh-agent configure`가 바꿀 값. `None`인 항목은 그대로 둔다.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ConfigChange {
    pub server_url: Option<String>,
    pub update_channel: Option<String>,
    /// 서버 주소가 이미 있으면 바꾸지 않는다(업데이트 설치·일괄 배포가 사용자가 정한 주소를 덮지 않게).
    pub keep_server: bool,
}

/// 서버 주소를 검사하고 정규화한다. 스킴이 없으면 https를 붙인다. 사용자 정보·쿼리·조각·공백·따옴표는 거절한다.
/// http·https를 받는다([`crate::control::check_server_url`]과 같은 규칙).
pub fn normalize_server_url(input: &str) -> anyhow::Result<String> {
    let s = input.trim();
    anyhow::ensure!(!s.is_empty(), "서버 주소가 비어 있습니다");
    anyhow::ensure!(!s.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\\' | '\'' | '`')), "서버 주소에 쓸 수 없는 문자가 있습니다");
    let with_scheme = if s.contains("://") { s.to_string() } else { format!("https://{s}") };
    let u = reqwest::Url::parse(&with_scheme).map_err(|e| anyhow::anyhow!("서버 주소가 올바르지 않습니다: {e}"))?;
    anyhow::ensure!(u.host_str().is_some(), "서버 주소에 호스트가 없습니다");
    anyhow::ensure!(
        u.username().is_empty() && u.password().is_none() && u.query().is_none() && u.fragment().is_none(),
        "서버 주소에 사용자 정보·쿼리·조각은 넣을 수 없습니다"
    );
    let url = u.as_str().trim_end_matches('/').to_string();
    crate::control::check_server_url(&url).map_err(|e| anyhow::anyhow!("{e}"))
}

/// 설정 파일의 서버 주소·업데이트 채널을 바꾼다. 파일에 있던 다른 항목(모르는 항목 포함)은 그대로 둔다.
/// 바꾼 뒤의 설정을 돌려준다. 실행 중인 서비스는 다시 시작해야 새 값을 쓴다.
pub fn configure(path: &Path, change: &ConfigChange) -> anyhow::Result<AgentConfig> {
    let mut doc = match std::fs::read(path) {
        Ok(b) => serde_json::from_slice::<serde_json::Value>(&b).map_err(|e| anyhow::anyhow!("설정 파일을 읽지 못했습니다({}): {e}", path.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => serde_json::json!({}),
        Err(e) => return Err(e.into()),
    };
    let obj = doc.as_object_mut().ok_or_else(|| anyhow::anyhow!("설정 파일이 JSON 객체가 아닙니다: {}", path.display()))?;
    if let Some(url) = &change.server_url {
        let url = normalize_server_url(url)?;
        let has = obj.get("server_url").and_then(|v| v.as_str()).is_some_and(|v| !v.trim().is_empty());
        if !(change.keep_server && has) {
            obj.insert("server_url".into(), url.into());
        }
    }
    if let Some(ch) = &change.update_channel {
        let ch = ch.trim();
        anyhow::ensure!(mesh_proto::update::is_channel_name(ch), "업데이트 채널 이름은 소문자·숫자·하이픈 1~32자여야 합니다: {ch}");
        obj.insert("update_channel".into(), ch.into());
    }
    // 서비스가 읽을 수 있는 내용인지 먼저 확인한다.
    let cfg: AgentConfig = serde_json::from_value(doc.clone())?;
    let dir = path.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(&doc)?)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // 서비스는 root, 앱은 사용자 권한으로 읽는다. 쓰기는 root만.
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(cfg)
}

/// 등록 결과 중 비밀이 아닌 것.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentState {
    pub server_url: String,
    pub device_id: String,
    pub name: String,
    pub addresses: Vec<ipnet::IpNet>,
    pub key_expiry: i64,
}

impl AgentState {
    fn file(dir: &Path) -> PathBuf {
        dir.join("state.json")
    }

    pub fn load(dir: &Path) -> Option<Self> {
        let b = std::fs::read(Self::file(dir)).ok()?;
        serde_json::from_slice(&b).ok()
    }

    pub fn save(&self, dir: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(dir)?;
        let tmp = dir.join("state.json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?)?;
        std::fs::rename(tmp, Self::file(dir))
    }

    pub fn remove(dir: &Path) {
        let _ = std::fs::remove_file(Self::file(dir));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_defaults_and_partial_file() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("agent.json");
        assert_eq!(AgentConfig::load(&p).unwrap(), AgentConfig::default());
        std::fs::write(&p, r#"{"server_url":"https://mesh.example.com","listen_port":0}"#).unwrap();
        let c = AgentConfig::load(&p).unwrap();
        assert_eq!(c.server_url, "https://mesh.example.com");
        assert_eq!(c.listen_port, 0);
        assert_eq!(c.mtu, 1280);
    }

    #[test]
    fn configure_keeps_other_fields_and_checks_values() {
        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("agent.json");
        std::fs::write(&p, r#"{"listen_port":0,"future_field":1}"#).unwrap();
        let c = configure(&p, &ConfigChange { server_url: Some("mesh.example.com/".into()), update_channel: Some("beta".into()), ..Default::default() }).unwrap();
        assert_eq!((c.server_url.as_str(), c.update_channel.as_str(), c.listen_port), ("https://mesh.example.com", "beta", 0));
        let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
        assert_eq!(v["future_field"], 1, "모르는 항목은 남긴다");

        // keep_server: 이미 있으면 그대로.
        let c = configure(&p, &ConfigChange { server_url: Some("https://other.example".into()), keep_server: true, ..Default::default() }).unwrap();
        assert_eq!(c.server_url, "https://mesh.example.com");
        let c = configure(&p, &ConfigChange { server_url: Some("https://other.example".into()), ..Default::default() }).unwrap();
        assert_eq!(c.server_url, "https://other.example");

        for bad in ["ftp://mesh.example.com", "https://u:p@mesh.example.com", "https://mesh.example.com/?x=1", "https://a b", "https://a\"b", ""] {
            assert!(configure(&p, &ConfigChange { server_url: Some(bad.into()), ..Default::default() }).is_err(), "{bad}");
        }
        for bad in ["Beta", "../x", ""] {
            assert!(configure(&p, &ConfigChange { update_channel: Some(bad.into()), ..Default::default() }).is_err(), "{bad}");
        }
        assert_eq!(AgentConfig::load(&p).unwrap().server_url, "https://other.example", "실패한 변경은 파일을 바꾸지 않는다");
        assert_eq!(AgentConfig::default().update_channel, "stable");
    }

    #[test]
    fn state_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(AgentState::load(tmp.path()).is_none());
        let s = AgentState { device_id: "d1".into(), addresses: vec!["100.64.0.1/32".parse().unwrap()], ..Default::default() };
        s.save(tmp.path()).unwrap();
        assert_eq!(AgentState::load(tmp.path()), Some(s));
        let text = std::fs::read_to_string(tmp.path().join("state.json")).unwrap();
        assert!(!text.contains("token"), "상태 파일에는 비밀이 없다");
    }
}
