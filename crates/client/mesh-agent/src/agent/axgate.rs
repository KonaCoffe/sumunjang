//! AXGate SSL VPN 엔진(`engine-axgate`)을 에이전트에 붙이는 곳.
//!
//! - IPC: `{"cmd":"axgate","op":"list|import|connect|disconnect|status|remove|set_auto", …}` 하나로 받는다(요청 갈래를 하나만 늘린다).
//! - 비밀(비밀번호, VPN Key, 터널 키)은 `mesh_vault::Vault`로 저장한다. 에이전트는 그 금고를 System 범위 비밀 저장소
//!   ([`SecretStore`]: macOS System Keychain, Windows DPAPI(LocalSystem), Linux systemd-creds) 위에 얹는다. **평문 저장 없음.**
//! - 엔진은 사용자 엔진이다(잠기지 않음). 규칙표에서 서버 규칙(sumunjang mesh) 뒤에 붙는다.

use super::vpn_auto::Gate;
use super::Agent;
use crate::engines::{Claim, VpnEngine};
use crate::ipc::Role;
use crate::secrets::SecretStore;
use engine_axgate::store::engine_id;
use engine_axgate::{AxgateEngine, AxgateStore, ImportSecrets, Phase, Profile};
use engine_mesh::DesiredOs;
use mesh_vault::{check_key, Vault, VaultError};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::watch;

/// `{"cmd":"axgate", "op": …}`의 동작.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum AxgateOp {
    /// 가져온 프로필 목록(비밀 없음)과 연결 상태.
    List,
    /// 프로필을 가져온다. 같은 이름이면 바꾸고, 연결 중이었으면 다시 연결한다.
    /// `secrets`의 비운 항목은 저장된 값을 쓴다(첫 가져오기에는 `password`, `vpn_key`가 필요하다).
    Import {
        name: String,
        profile: Box<Profile>,
        #[serde(default)]
        secrets: ImportSecrets,
    },
    Connect { name: String },
    Disconnect { name: String },
    Status { name: String },
    /// 프로필과 그 비밀을 지운다(연결 중이면 먼저 끊는다).
    Remove { name: String },
    /// 서비스가 시작될 때 자동으로 연결할지 정한다. 다시 붙는 방식은 다음 연결부터 적용된다.
    SetAuto { name: String, enabled: bool },
}

impl AxgateOp {
    pub fn required_role(&self) -> Role {
        match self {
            AxgateOp::List | AxgateOp::Status { .. } => Role::Viewer,
            _ => Role::Operator,
        }
    }

    /// 로그에 남길 이름(비밀은 남기지 않는다).
    pub fn name(&self) -> &'static str {
        match self {
            AxgateOp::List => "axgate_list",
            AxgateOp::Import { .. } => "axgate_import",
            AxgateOp::Connect { .. } => "axgate_connect",
            AxgateOp::Disconnect { .. } => "axgate_disconnect",
            AxgateOp::Status { .. } => "axgate_status",
            AxgateOp::Remove { .. } => "axgate_remove",
            AxgateOp::SetAuto { .. } => "axgate_set_auto",
        }
    }
}

/// `mesh-agent ctl axgate …`의 인자. 가져오기는 `{"profile":{…},"secrets":{…}}` JSON을 파일이나 표준 입력(`-`)으로 받는다
/// (비밀번호가 명령줄·셸 기록에 남지 않게).
pub fn parse_ctl(args: &[String]) -> anyhow::Result<AxgateOp> {
    let name = || args.get(1).cloned().ok_or_else(|| anyhow::anyhow!("이름이 필요합니다"));
    Ok(match args.first().map(String::as_str) {
        Some("list") => AxgateOp::List,
        Some("connect") => AxgateOp::Connect { name: name()? },
        Some("disconnect") => AxgateOp::Disconnect { name: name()? },
        Some("status") => AxgateOp::Status { name: name()? },
        Some("remove") => AxgateOp::Remove { name: name()? },
        Some("auto") => AxgateOp::SetAuto { name: name()?, enabled: super::vpn_auto::parse_on_off(args.get(2))? },
        Some("import") => {
            #[derive(Deserialize)]
            struct File {
                profile: Profile,
                #[serde(default)]
                secrets: ImportSecrets,
            }
            let name = name()?;
            let text = match args.get(2).map(String::as_str) {
                Some("-") | None => std::io::read_to_string(std::io::stdin())?,
                Some(path) => std::fs::read_to_string(path)?,
            };
            let f: File = serde_json::from_str(&text).map_err(|e| anyhow::anyhow!("가져오기 JSON을 읽지 못했습니다: {e}"))?;
            AxgateOp::Import { name, profile: Box::new(f.profile), secrets: f.secrets }
        }
        _ => anyhow::bail!("axgate <list|import|connect|disconnect|status|remove|auto> [이름] [JSON 경로|-|on|off]"),
    })
}

/// 에이전트 비밀 저장소를 `mesh_vault::Vault`로 보인다.
pub struct SecretVault(pub Arc<dyn SecretStore>);

impl Vault for SecretVault {
    fn get(&self, key: &str) -> mesh_vault::Result<Option<Vec<u8>>> {
        check_key(key)?;
        self.0.get(key).map_err(|e| VaultError::Store(e.to_string()))
    }
    fn set(&self, key: &str, value: &[u8]) -> mesh_vault::Result<()> {
        check_key(key)?;
        self.0.set(key, value).map_err(|e| VaultError::Store(e.to_string()))
    }
    fn delete(&self, key: &str) -> mesh_vault::Result<()> {
        check_key(key)?;
        self.0.delete(key).map_err(|e| VaultError::Store(e.to_string()))
    }
}

impl VpnEngine for AxgateEngine {
    fn id(&self) -> &str {
        AxgateEngine::id(self)
    }
    fn locked(&self) -> bool {
        false
    }
    fn priority(&self) -> u32 {
        AxgateEngine::priority(self)
    }
    fn claims(&self) -> Vec<Claim> {
        AxgateEngine::claims(self).into_iter().map(|prefix| Claim { prefix, direct: false }).collect()
    }
    fn desired_os(&self) -> DesiredOs {
        DesiredOs { addresses: self.addresses(), dns: self.split_dns(), ..Default::default() }
    }
    fn os_changes(&self) -> watch::Receiver<u64> {
        AxgateEngine::os_changes(self)
    }
    fn status(&self) -> serde_json::Value {
        serde_json::to_value(AxgateEngine::status(self)).unwrap_or_default()
    }
    fn stop(&self) {
        AxgateEngine::stop(self)
    }
}

impl Agent {
    pub(super) fn axgate_store(&self) -> Arc<AxgateStore> {
        Arc::new(AxgateStore::new(&self.cfg.state_dir, Arc::new(SecretVault(self.secrets.clone()))))
    }

    pub(super) async fn axgate(&self, op: AxgateOp) -> anyhow::Result<serde_json::Value> {
        match op {
            AxgateOp::List => self.axgate_list().await,
            AxgateOp::Import { name, profile, secrets } => self.axgate_import(&name, *profile, secrets).await,
            AxgateOp::Connect { name } => self.axgate_connect(&name).await,
            AxgateOp::Disconnect { name } => self.axgate_disconnect(&name).await.map(|_| serde_json::json!({})),
            AxgateOp::Status { name } => {
                self.axgate_store().get(&name)?;
                let rt = self.rt.lock().await;
                Ok(match rt.axgate.get(&name) {
                    Some(e) => serde_json::json!({ "connected": true, "status": e.status() }),
                    None => serde_json::json!({ "connected": false }),
                })
            }
            AxgateOp::SetAuto { name, enabled } => {
                let (store, n) = (self.axgate_store(), name.clone());
                tokio::task::spawn_blocking(move || store.set_auto(&n, enabled)).await??;
                if !enabled {
                    self.auto_cancel(&engine_id(&name));
                }
                Ok(serde_json::json!({}))
            }
            AxgateOp::Remove { name } => {
                self.auto_cancel(&engine_id(&name));
                if self.rt.lock().await.axgate.contains_key(&name) {
                    self.axgate_disconnect(&name).await?;
                }
                let store = self.axgate_store();
                tokio::task::spawn_blocking(move || store.remove(&name)).await??;
                Ok(serde_json::json!({}))
            }
        }
    }

    async fn axgate_list(&self) -> anyhow::Result<serde_json::Value> {
        let store = self.axgate_store();
        let profiles = tokio::task::spawn_blocking(move || store.list()).await?;
        let rt = self.rt.lock().await;
        let items: Vec<serde_json::Value> = profiles
            .into_iter()
            .map(|p| {
                let running = rt.axgate.get(&p.name);
                let status = match running {
                    Some(e) => serde_json::to_value(e.status()).ok(),
                    None => self.auto_status(&engine_id(&p.name)),
                };
                serde_json::json!({ "profile": p, "connected": running.is_some(), "status": status })
            })
            .collect();
        Ok(serde_json::json!({ "items": items }))
    }

    async fn axgate_import(&self, name: &str, profile: Profile, secrets: ImportSecrets) -> anyhow::Result<serde_json::Value> {
        let (store, n) = (self.axgate_store(), name.to_string());
        let saved = tokio::task::spawn_blocking(move || store.import(&n, profile, secrets)).await??;
        let was_running = self.rt.lock().await.axgate.contains_key(name);
        if was_running {
            self.axgate_disconnect(name).await?;
            self.axgate_connect(name).await?;
        }
        Ok(serde_json::json!({ "profile": saved, "connected": was_running }))
    }

    async fn axgate_connect(&self, name: &str) -> anyhow::Result<serde_json::Value> {
        self.auto_cancel(&engine_id(name));
        self.axgate_connect_gated(name, None).await
    }

    /// `gate`는 자동 연결일 때만 있다.
    pub(super) async fn axgate_connect_gated(&self, name: &str, gate: Option<&Gate>) -> anyhow::Result<serde_json::Value> {
        let store = self.axgate_store();
        let profile = store.get(name)?;
        let id = engine_id(name);
        let mut rt = self.rt.lock().await;
        if gate.is_some_and(Gate::is_cancelled) {
            anyhow::bail!("자동 연결을 취소했습니다");
        }
        if let Some(e) = rt.axgate.get(name) {
            // 실패했거나 멈춘 엔진은 걷어 내고 다시 띄운다. 아니면 그대로 둔다.
            if !matches!(e.phase(), Phase::Failed | Phase::Stopped) {
                return Ok(serde_json::to_value(e.status())?);
            }
            rt.axgate.remove(name);
            self.remove_engine(&mut rt, &id).await;
        }
        let runtime = tokio::task::spawn_blocking(move || store.runtime(&profile)).await??;
        self.ensure_adapter(&mut rt).await?;
        let port = rt.adapter.as_ref().expect("방금 만듦").ctx.mux.port(&id);
        let engine = match AxgateEngine::start(runtime, port.clone()) {
            Ok(e) => Arc::new(e),
            Err(e) => {
                port.close();
                self.remove_engine(&mut rt, &id).await;
                return Err(e.into());
            }
        };
        self.add_engine(&mut rt, engine.clone()).await;
        rt.axgate.insert(name.to_string(), engine.clone());
        tracing::info!(name, "AXGate 연결을 시작했습니다");
        Ok(serde_json::to_value(engine.status())?)
    }

    async fn axgate_disconnect(&self, name: &str) -> anyhow::Result<()> {
        let pending = self.auto_cancel(&engine_id(name));
        let mut rt = self.rt.lock().await;
        let Some(engine) = rt.axgate.remove(name) else {
            if pending {
                return Ok(());
            }
            anyhow::bail!("연결되지 않은 AXGate 프로필입니다: {name}")
        };
        self.remove_engine(&mut rt, &engine_id(name)).await;
        let _ = tokio::task::spawn_blocking(move || engine.stop()).await;
        tracing::info!(name, "AXGate 연결을 끊었습니다");
        Ok(())
    }

    /// 서비스를 끝낼 때: AXGate 연결을 모두 끊는다.
    pub(super) async fn axgate_shutdown(&self) {
        let names: Vec<String> = self.rt.lock().await.axgate.keys().cloned().collect();
        for n in names {
            let _ = self.axgate_disconnect(&n).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn ctl_args() {
        assert_eq!(parse_ctl(&args(&["list"])).unwrap(), AxgateOp::List);
        assert_eq!(parse_ctl(&args(&["connect", "office"])).unwrap(), AxgateOp::Connect { name: "office".into() });
        assert!(parse_ctl(&args(&["connect"])).is_err());
        assert!(parse_ctl(&args(&["format"])).is_err());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("office.json");
        std::fs::write(&path, r#"{"profile":{"host":"vpn.example.com","port":10443,"username":"me"},"secrets":{"password":"p","vpn_key":"k"}}"#).unwrap();
        match parse_ctl(&args(&["import", "office", path.to_str().unwrap()])).unwrap() {
            AxgateOp::Import { name, profile, secrets } => {
                assert_eq!((name.as_str(), profile.port, secrets.password.unwrap().expose()), ("office", 10443, "p"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn vault_over_secret_store() {
        let v = SecretVault(Arc::new(crate::secrets::MemorySecretStore::default()));
        v.set("axgate.a.password", b"x").unwrap();
        assert_eq!(v.get("axgate.a.password").unwrap().unwrap(), b"x");
        assert!(v.set("../escape", b"x").is_err(), "금고 키 규칙을 지킨다");
        v.delete("axgate.a.password").unwrap();
        assert!(v.get("axgate.a.password").unwrap().is_none());
    }
}
