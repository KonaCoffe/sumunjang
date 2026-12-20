use anyhow::{Context, Result};
use mesh_common::UserInfo;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedSession {
    pub refresh_token: String,
    pub access_token: String,
    pub user: UserInfo,
}

/// 금고 서비스 이름과 키. Windows는 `%LOCALAPPDATA%\Sumunjang\vault\com.konnacoffe.sumunjang.tray\session.dpapi`
/// (DPAPI CurrentUser), macOS는 로그인 Keychain. 그 밖의 OS는 저장하지 않는다(평문 금지).
const VAULT_SERVICE: &str = "com.konnacoffe.sumunjang.tray";
const VAULT_KEY: &str = "session";

fn vault() -> Result<Box<dyn mesh_vault::Vault>> {
    mesh_vault::native(VAULT_SERVICE).context("OS 금고를 열지 못했습니다")
}

/// Saves the session in the OS vault (Windows DPAPI CurrentUser, macOS Keychain).
pub fn save_session_dpapi(session: &PersistedSession) -> Result<()> {
    mesh_vault::save_json(vault()?.as_ref(), VAULT_KEY, session).context("금고에 세션을 쓰지 못했습니다")
}

/// Loads the session from the OS vault.
pub fn load_session_dpapi() -> Result<Option<PersistedSession>> {
    mesh_vault::load_json(vault()?.as_ref(), VAULT_KEY).context("금고에서 세션을 읽지 못했습니다")
}

/// Deletes the session from the OS vault on logout.
pub fn clear_session_dpapi() -> Result<()> {
    vault()?.delete(VAULT_KEY).context("금고의 세션을 지우지 못했습니다")
}
