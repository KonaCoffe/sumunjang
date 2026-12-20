//! 앱 설정(`<앱 설정 폴더>/settings.json`). 비밀은 두지 않는다(토큰은 [`crate::sso`]가 금고에 둔다).

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// 서버가 이 앱을 알아보는 공개 클라이언트 ID. 관리자가 `mesh-identity`에 PKCE 필수 공개 클라이언트로 등록한다.
pub const DEFAULT_CLIENT_ID: &str = "sumunjang-app";
/// 브라우저 로그인 콜백을 받는 루프백 포트. `redirect_uri`는 정확히 일치해야 하므로 고정한다(19876은 SSO 브리지).
pub const DEFAULT_REDIRECT_PORT: u16 = 19877;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// 게이트웨이(제어·SSO 서버) 주소(정규화된 https URL, 끝 `/` 없음). 파일 값은 쓰지 않는다([`load`]).
    /// 빌드 때 넣은 주소가 먼저고, 없으면 agent 설정 파일(`agent.json`, 설치 때 정함)의 주소다.
    /// 앱에서 바꿀 때도 관리자 승인을 받아 `agent.json`에 쓴다. 비어 있으면 아직 정하지 않은 것이다.
    pub server_url: String,
    /// 주소가 빌드에 들어 있으면 true. 이때는 앱에서 주소를 정하거나 바꾸지 않는다.
    pub server_locked: bool,
    /// 자체 업데이트 채널. `agent.json`의 값을 보여 주기만 한다(파일 값은 쓰지 않는다).
    pub update_channel: String,
    pub client_id: String,
    pub redirect_port: u16,
    /// 첫 실행에서 정한 기기 이름(등록 때 agent에 넘긴다).
    pub device_name: String,
    /// 첫 실행을 마쳤는지.
    pub onboarded: bool,
    /// "auto" | "light" | "dark"
    pub theme: String,
    /// "ko" | "en"
    pub locale: String,
    pub terminal_font_size: u16,
    /// 창을 닫으면 트레이로 내려갈지(false면 앱 종료).
    pub keep_in_tray: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            server_url: String::new(),
            server_locked: false,
            update_channel: mesh_agent::config::DEFAULT_UPDATE_CHANNEL.into(),
            client_id: DEFAULT_CLIENT_ID.into(),
            redirect_port: DEFAULT_REDIRECT_PORT,
            device_name: String::new(),
            onboarded: false,
            theme: "auto".into(),
            locale: "ko".into(),
            terminal_font_size: 13,
            keep_in_tray: true,
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SettingsError {
    #[error("서버 주소가 올바르지 않습니다: {0}")]
    BadUrl(String),
    #[error("http:// 또는 https:// 주소만 쓸 수 있습니다")]
    BadScheme,
    #[error("기기 이름은 1~63자의 영문·숫자·하이픈이어야 합니다")]
    BadDeviceName,
    #[error("설정 파일 오류: {0}")]
    Io(String),
}

/// 서버 주소를 정규화한다. 스킴이 없으면 https를 붙이고, 쿼리·조각·사용자 정보는 거절한다.
/// http·https를 받는다(agent와 같은 규칙).
pub fn normalize_server_url(input: &str) -> Result<String, SettingsError> {
    let s = input.trim();
    if s.is_empty() {
        return Err(SettingsError::BadUrl("비어 있음".into()));
    }
    let with_scheme = if s.contains("://") { s.to_string() } else { format!("https://{s}") };
    let u = reqwest::Url::parse(&with_scheme).map_err(|e| SettingsError::BadUrl(e.to_string()))?;
    let host = u.host_str().ok_or_else(|| SettingsError::BadUrl("호스트 없음".into()))?;
    if !u.username().is_empty() || u.password().is_some() || u.query().is_some() || u.fragment().is_some() {
        return Err(SettingsError::BadUrl("사용자 정보·쿼리·조각은 넣을 수 없습니다".into()));
    }
    if host.is_empty() || !matches!(u.scheme(), "https" | "http") {
        return Err(SettingsError::BadScheme);
    }
    Ok(u.as_str().trim_end_matches('/').to_string())
}

/// 기기 이름: DNS 라벨 규칙(영문·숫자·하이픈, 1~63자, 앞뒤 하이픈 없음). 소문자로 바꾼다.
pub fn normalize_device_name(input: &str) -> Result<String, SettingsError> {
    let s = input.trim().to_ascii_lowercase();
    let ok = !s.is_empty()
        && s.len() <= 63
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if ok {
        Ok(s)
    } else {
        Err(SettingsError::BadDeviceName)
    }
}

/// OS 호스트 이름에서 기기 이름 제안을 만든다(`.local` 등을 떼고 규칙에 맞게 고친다).
pub fn suggest_device_name(hostname: &str) -> String {
    let base = hostname.split('.').next().unwrap_or("");
    let mut s: String = base
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' })
        .collect();
    while s.contains("--") {
        s = s.replace("--", "-");
    }
    let s = s.trim_matches('-').chars().take(63).collect::<String>();
    let s = s.trim_end_matches('-').to_string();
    if s.is_empty() {
        "sumunjang-device".into()
    } else {
        s
    }
}

pub fn path(dir: &Path) -> PathBuf {
    dir.join("settings.json")
}

/// 서버 주소를 정하는 곳.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ServerSource {
    /// 빌드 때 넣은 게이트웨이 주소(`SUMUNJANG_PRESET_SERVER`). 있으면 이것만 쓴다.
    pub preset: Option<String>,
    /// agent 설정 파일(`agent.json`)의 주소. 설치 프로그램이나 첫 실행 화면이 관리자 권한으로 쓴다.
    pub configured: Option<String>,
    /// agent 설정 파일의 업데이트 채널.
    pub update_channel: Option<String>,
}

impl ServerSource {
    /// 빌드 값과 이 컴퓨터의 agent 설정 파일에서 읽는다.
    pub fn read(preset: Option<String>) -> Self {
        let cfg = mesh_agent::config::AgentConfig::load(&mesh_agent::config::AgentConfig::path()).ok();
        Self {
            preset,
            configured: cfg.as_ref().map(|c| c.server_url.clone()).filter(|u| !u.trim().is_empty()),
            update_channel: cfg.map(|c| c.update_channel),
        }
    }
}

/// 읽는다. 없거나 깨졌으면 기본값(깨진 파일은 `.bad`로 옮겨 둔다).
/// 서버 주소는 파일 값을 쓰지 않고 `src`로 정한다: 빌드 값이 있으면 그것(잠금), 없으면 agent 설정 파일의 값.
/// 올바르지 않으면 비운다. 저장된 주소와 다르면(다른 게이트웨이) 첫 실행부터 다시 한다.
pub fn load(dir: &Path, src: &ServerSource) -> Settings {
    let p = path(dir);
    let mut s = match std::fs::read(&p) {
        Ok(b) => match serde_json::from_slice::<Settings>(&b) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "설정 파일을 읽지 못해 기본값을 씁니다");
                let _ = std::fs::rename(&p, p.with_extension("json.bad"));
                Settings::default()
            }
        },
        Err(_) => Settings::default(),
    };
    let preset = src.preset.as_deref().and_then(|u| normalize_server_url(u).ok());
    let locked = preset.is_some();
    let url = preset.or_else(|| src.configured.as_deref().and_then(|u| normalize_server_url(u).ok())).unwrap_or_default();
    if s.server_url != url {
        s.onboarded = false;
    }
    s.server_locked = locked;
    s.server_url = url;
    s.update_channel = src
        .update_channel
        .clone()
        .filter(|c| mesh_proto::update::is_channel_name(c))
        .unwrap_or_else(|| mesh_agent::config::DEFAULT_UPDATE_CHANNEL.into());
    if s.client_id.trim().is_empty() {
        s.client_id = DEFAULT_CLIENT_ID.into();
    }
    if s.redirect_port == 0 {
        s.redirect_port = DEFAULT_REDIRECT_PORT;
    }
    s
}

/// 원자적으로 쓴다(임시 파일 → 이름 바꾸기).
pub fn save(dir: &Path, s: &Settings) -> Result<(), SettingsError> {
    std::fs::create_dir_all(dir).map_err(|e| SettingsError::Io(e.to_string()))?;
    let b = serde_json::to_vec_pretty(s).map_err(|e| SettingsError::Io(e.to_string()))?;
    let tmp = dir.join("settings.json.tmp");
    std::fs::write(&tmp, b).map_err(|e| SettingsError::Io(e.to_string()))?;
    std::fs::rename(&tmp, path(dir)).map_err(|e| SettingsError::Io(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_url_rules() {
        assert_eq!(normalize_server_url("hs.example.com").unwrap(), "https://hs.example.com");
        assert_eq!(normalize_server_url(" https://hs.example.com/ ").unwrap(), "https://hs.example.com");
        assert_eq!(normalize_server_url("https://hs.example.com:8443/mesh/").unwrap(), "https://hs.example.com:8443/mesh");
        assert_eq!(normalize_server_url("http://localhost:8080").unwrap(), "http://localhost:8080");
        assert_eq!(normalize_server_url("http://127.0.0.1:8080").unwrap(), "http://127.0.0.1:8080");
        assert_eq!(normalize_server_url("http://192.168.0.10:4000/").unwrap(), "http://192.168.0.10:4000");
        assert_eq!(normalize_server_url("ftp://hs.example.com"), Err(SettingsError::BadScheme));
        for bad in ["", "https://", "https://u:p@hs.example.com", "https://hs.example.com/?a=1", "https://hs.example.com/#x"] {
            assert!(normalize_server_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn device_name_rules() {
        assert_eq!(normalize_device_name(" THHAN-MacBook ").unwrap(), "thhan-macbook");
        for bad in ["", "-a", "a-", "a b", "한글", "a.b", &"a".repeat(64)] {
            assert!(normalize_device_name(bad).is_err(), "{bad}");
        }
        assert_eq!(suggest_device_name("THHAN's MacBook Pro.local"), "thhan-s-macbook-pro");
        assert_eq!(suggest_device_name("..."), "sumunjang-device");
        assert!(normalize_device_name(&suggest_device_name(&"x".repeat(100))).is_ok());
    }

    fn preset(u: &str) -> ServerSource {
        ServerSource { preset: Some(u.into()), ..Default::default() }
    }

    #[test]
    fn load_save_and_preset() {
        let dir = tempfile::tempdir().unwrap();
        let none_src = ServerSource::default();
        let s = load(dir.path(), &none_src);
        assert_eq!(s, Settings::default());
        let mut s2 = load(dir.path(), &preset("hs.corp.example"));
        assert_eq!((s2.server_url.as_str(), s2.server_locked), ("https://hs.corp.example", true));
        s2.onboarded = true;
        s2.theme = "dark".into();
        save(dir.path(), &s2).unwrap();
        assert_eq!(load(dir.path(), &preset("https://hs.corp.example/")), s2);
        // 주소는 파일이 아니라 빌드 값·agent 설정으로 정한다: 둘 다 없으면 비우고, 바뀌면 첫 실행부터.
        let none = load(dir.path(), &none_src);
        assert_eq!((none.server_url.as_str(), none.server_locked, none.onboarded), ("", false, false));
        let other = load(dir.path(), &preset("other.corp.example"));
        assert_eq!((other.server_url.as_str(), other.onboarded, other.theme.as_str()), ("https://other.corp.example", false, "dark"));
        assert_eq!(load(dir.path(), &preset("http://plain.example")).server_url, "http://plain.example");
        assert_eq!(load(dir.path(), &preset("ftp://x.example")).server_url, "");
        std::fs::write(path(dir.path()), b"{broken").unwrap();
        assert_eq!(load(dir.path(), &none_src), Settings::default());
        assert!(dir.path().join("settings.json.bad").exists());
    }

    #[test]
    fn agent_config_is_used_when_the_build_has_no_server() {
        let dir = tempfile::tempdir().unwrap();
        let src = ServerSource { preset: None, configured: Some("https://mesh.corp.example/".into()), update_channel: Some("beta".into()) };
        let s = load(dir.path(), &src);
        assert_eq!((s.server_url.as_str(), s.server_locked, s.update_channel.as_str()), ("https://mesh.corp.example", false, "beta"));
        // 빌드 값이 있으면 agent 설정보다 먼저고 잠근다.
        let both = ServerSource { preset: Some("https://baked.example".into()), ..src.clone() };
        let s = load(dir.path(), &both);
        assert_eq!((s.server_url.as_str(), s.server_locked), ("https://baked.example", true));
        // 채널 이름이 규칙에 맞지 않으면 기본값.
        let bad = ServerSource { update_channel: Some("../x".into()), ..src };
        assert_eq!(load(dir.path(), &bad).update_channel, "stable");
    }
}
