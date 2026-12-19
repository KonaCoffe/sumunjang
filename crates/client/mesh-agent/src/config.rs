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
}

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
