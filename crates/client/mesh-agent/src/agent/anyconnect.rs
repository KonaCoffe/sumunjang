//! AnyConnect 호환 엔진(`engine-anyconnect`)을 에이전트에 붙이는 곳: 엔진 trait 구현, IPC 요청, `ctl ac` 명령.
//!
//! `agent`의 하위 모듈이라 어댑터·규칙표 내부를 그대로 쓴다. 그래서 `agent.rs`·`ipc.rs`에는 한 줄씩만 더했다.
//!
//! - 프로필은 `state_dir/anyconnect/<이름>.json`(비밀 없음), 비밀번호는 `mesh_vault::Vault`로 쓰되
//!   그 구현은 에이전트 비밀 저장소(System 범위: Keychain System / DPAPI LocalSystem / systemd-creds)를 감싼 [`SecretVault`]다.
//!   `mesh_vault::native`는 사용자 범위(로그인 사용자의 Keychain·DPAPI CurrentUser)라 root/SYSTEM 서비스에 맞지 않는다.
//! - 연결: 로그인과 터널 열기를 먼저 끝내고(어댑터·규칙표를 잡지 않은 채), 성공하면 어댑터에 붙인다.
//!   그래서 틀린 비밀번호나 인증서 문제로 실패해도 OS 경로·DNS는 바뀌지 않는다.
//! - 2단계 토큰은 `ac_connect`의 `otp`로 한 번 받고 저장하지 않는다.

use super::vpn_auto::Gate;
use super::Agent;
use crate::engines::{Claim, VpnEngine};
use crate::secrets::SecretStore;
use engine_anyconnect::{engine_id, AcEngine, AcImport, AcStore};
use engine_mesh::DesiredOs;
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

/// 로그인부터 첫 터널까지 기다리는 시간(2단계 인증 왕복 포함).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(60);

/// AnyConnect IPC 요청. `ipc::Request`에 태그 없는 갈래로 붙는다(`cmd`가 `ac_*`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum AcRequest {
    /// 가져온 프로필(비밀 없음)과 연결 상태.
    AcList,
    /// 프로필을 만들거나 바꾼다. `profile.password`가 없으면 저장된 비밀번호를 그대로 둔다.
    AcImport { name: String, profile: AcImport },
    /// 연결. 2단계 인증이면 `otp`(한 번 쓰고 버린다).
    AcConnect {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        otp: Option<String>,
    },
    AcDisconnect { name: String },
    /// 프로필과 비밀번호를 지운다(연결 중이면 끊는다).
    AcRemove { name: String },
    /// 서비스가 시작될 때 자동으로 연결할지 정한다.
    AcSetAuto { name: String, enabled: bool },
}

impl std::fmt::Debug for AcRequest {
    // 비밀번호·토큰은 로그에 남기지 않는다.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AcRequest::AcList => write!(f, "AcList"),
            AcRequest::AcImport { name, profile } => f.debug_struct("AcImport").field("name", name).field("profile", profile).finish(),
            AcRequest::AcConnect { name, otp } => f.debug_struct("AcConnect").field("name", name).field("otp", &otp.as_ref().map(|_| "<숨김>")).finish(),
            AcRequest::AcDisconnect { name } => f.debug_struct("AcDisconnect").field("name", name).finish(),
            AcRequest::AcRemove { name } => f.debug_struct("AcRemove").field("name", name).finish(),
            AcRequest::AcSetAuto { name, enabled } => f.debug_struct("AcSetAuto").field("name", name).field("enabled", enabled).finish(),
        }
    }
}

impl AcRequest {
    pub fn required_role(&self) -> crate::ipc::Role {
        match self {
            AcRequest::AcList => crate::ipc::Role::Viewer,
            _ => crate::ipc::Role::Operator,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            AcRequest::AcList => "ac_list",
            AcRequest::AcImport { .. } => "ac_import",
            AcRequest::AcConnect { .. } => "ac_connect",
            AcRequest::AcDisconnect { .. } => "ac_disconnect",
            AcRequest::AcRemove { .. } => "ac_remove",
            AcRequest::AcSetAuto { .. } => "ac_set_auto",
        }
    }
}

/// 에이전트 비밀 저장소를 `mesh_vault::Vault`로 본다.
pub struct SecretVault(pub Arc<dyn SecretStore>);

impl mesh_vault::Vault for SecretVault {
    fn get(&self, key: &str) -> mesh_vault::Result<Option<Vec<u8>>> {
        mesh_vault::check_key(key)?;
        self.0.get(key).map_err(|e| mesh_vault::VaultError::Store(e.to_string()))
    }
    fn set(&self, key: &str, value: &[u8]) -> mesh_vault::Result<()> {
        mesh_vault::check_key(key)?;
        self.0.set(key, value).map_err(|e| mesh_vault::VaultError::Store(e.to_string()))
    }
    fn delete(&self, key: &str) -> mesh_vault::Result<()> {
        mesh_vault::check_key(key)?;
        self.0.delete(key).map_err(|e| mesh_vault::VaultError::Store(e.to_string()))
    }
}

/// [`AcEngine`]을 엔진 trait으로 본다. 사용자 엔진이라 잠기지 않는다.
pub struct AcVpn(pub Arc<AcEngine>);

impl VpnEngine for AcVpn {
    fn id(&self) -> &str {
        self.0.id()
    }
    fn locked(&self) -> bool {
        false
    }
    fn priority(&self) -> u32 {
        self.0.priority()
    }
    fn claims(&self) -> Vec<Claim> {
        self.0.routes().into_iter().map(|prefix| Claim { prefix, direct: false }).collect()
    }
    fn desired_os(&self) -> DesiredOs {
        DesiredOs { addresses: self.0.addresses(), dns: self.0.dns(), ..Default::default() }
    }
    fn os_changes(&self) -> watch::Receiver<u64> {
        self.0.os_changes()
    }
    fn status(&self) -> serde_json::Value {
        serde_json::to_value(self.0.ac_status()).unwrap_or_default()
    }
    fn stop(&self) {
        self.0.stop()
    }
}

impl Agent {
    pub(super) fn ac_store(&self) -> Arc<AcStore> {
        Arc::new(AcStore::new(self.cfg.state_dir.join("anyconnect"), Arc::new(SecretVault(self.secrets.clone()))))
    }

    /// 붙어 있는 엔진 중 이 ID의 상태.
    async fn ac_running(&self, id: &str) -> Option<serde_json::Value> {
        let rt = self.rt.lock().await;
        let ad = rt.adapter.as_ref()?;
        let v = ad.ctx.engines.lock().unwrap();
        v.iter().find(|e| e.id() == id).map(|e| e.status())
    }

    pub async fn anyconnect(&self, req: AcRequest) -> anyhow::Result<serde_json::Value> {
        match req {
            AcRequest::AcList => self.ac_list().await,
            AcRequest::AcImport { name, profile } => self.ac_import(&name, profile).await,
            AcRequest::AcConnect { name, otp } => self.ac_connect(&name, otp).await,
            AcRequest::AcDisconnect { name } => self.ac_disconnect(&name).await.map(|_| serde_json::json!({})),
            AcRequest::AcRemove { name } => self.ac_remove(&name).await.map(|_| serde_json::json!({})),
            AcRequest::AcSetAuto { name, enabled } => {
                let (store, n) = (self.ac_store(), name.clone());
                tokio::task::spawn_blocking(move || store.set_auto(&n, enabled)).await??;
                if !enabled {
                    self.auto_cancel(&engine_id(&name));
                }
                Ok(serde_json::json!({}))
            }
        }
    }

    pub async fn ac_list(&self) -> anyhow::Result<serde_json::Value> {
        let store = self.ac_store();
        let profiles = tokio::task::spawn_blocking(move || store.list()).await?;
        let mut items = vec![];
        for p in profiles {
            let status = self.ac_running(&p.engine_id()).await;
            let connected = status.is_some();
            let status = status.or_else(|| self.auto_status(&p.engine_id()));
            items.push(serde_json::json!({ "profile": p, "connected": connected, "status": status }));
        }
        Ok(serde_json::json!({ "items": items }))
    }

    /// 프로필을 가져온다. 연결 중이면 새 설정은 다음 연결부터 쓴다(2단계 토큰이 필요할 수 있어 저절로 다시 붙지 않는다).
    pub async fn ac_import(&self, name: &str, req: AcImport) -> anyhow::Result<serde_json::Value> {
        let (store, n) = (self.ac_store(), name.to_string());
        let profile = tokio::task::spawn_blocking(move || store.import(&n, &req)).await??;
        let connected = self.ac_running(&profile.engine_id()).await.is_some();
        Ok(serde_json::json!({ "profile": profile, "connected": connected, "reconnect_needed": connected }))
    }

    pub async fn ac_connect(&self, name: &str, otp: Option<String>) -> anyhow::Result<serde_json::Value> {
        self.auto_cancel(&engine_id(name));
        self.ac_connect_gated(name, otp, None).await
    }

    /// `gate`는 자동 연결일 때만 있다. 로그인하는 사이에 취소됐으면 붙이지 않고 닫는다.
    pub(super) async fn ac_connect_gated(&self, name: &str, otp: Option<String>, gate: Option<&Gate>) -> anyhow::Result<serde_json::Value> {
        let id = engine_id(name);
        if let Some(st) = self.ac_running(&id).await {
            return Ok(st);
        }
        let store = self.ac_store();
        let mtu = self.cfg.mtu;
        let n = name.to_string();
        let cfg = tokio::task::spawn_blocking(move || store.get(&n).and_then(|p| store.runtime_config(&p, otp, mtu))).await??;
        // 로그인·터널은 어댑터를 잡기 전에 끝낸다. 실패하면 OS는 그대로다.
        let engine = Arc::new(AcEngine::start(cfg)?);
        let e = engine.clone();
        if let Err(err) = tokio::task::spawn_blocking(move || e.wait_ready(CONNECT_TIMEOUT)).await? {
            let e = engine.clone();
            let _ = tokio::task::spawn_blocking(move || e.stop()).await;
            // 자동 연결이 다시 시도할 오류인지 가리게 원래 오류를 안에 남긴다. 응답에는 이 문장만 나간다.
            let msg = format!("AnyConnect 연결 실패({name}): {err}");
            return Err(anyhow::Error::new(err).context(msg));
        }
        let mut rt = self.rt.lock().await;
        let stop = |e: Arc<AcEngine>| tokio::task::spawn_blocking(move || e.stop());
        if gate.is_some_and(Gate::is_cancelled) {
            drop(rt);
            let _ = stop(engine).await;
            anyhow::bail!("자동 연결을 취소했습니다");
        }
        // 그새 같은 이름이 붙었으면 새 것은 버린다.
        if let Some(st) = rt.adapter.as_ref().and_then(|ad| ad.ctx.engines.lock().unwrap().iter().find(|e| e.id() == id).map(|e| e.status())) {
            drop(rt);
            let _ = stop(engine).await;
            return Ok(st);
        }
        if let Err(err) = self.ensure_adapter(&mut rt).await {
            let _ = stop(engine).await;
            return Err(err);
        }
        let port = rt.adapter.as_ref().expect("방금 만듦").ctx.mux.port(&id);
        if let Err(err) = engine.attach(port.clone()) {
            port.close();
            self.remove_engine(&mut rt, &id).await;
            let _ = stop(engine).await;
            return Err(err.into());
        }
        self.add_engine(&mut rt, Arc::new(AcVpn(engine.clone()))).await;
        tracing::info!(name, "AnyConnect 연결을 시작했습니다");
        Ok(serde_json::to_value(engine.ac_status())?)
    }

    pub async fn ac_disconnect(&self, name: &str) -> anyhow::Result<()> {
        let id = engine_id(name);
        let pending = self.auto_cancel(&id);
        // 붙이는 중이었으면 끝나기를 기다렸다가(런타임 잠금) 본다.
        if self.ac_running(&id).await.is_none() {
            if pending {
                return Ok(());
            }
            anyhow::bail!("연결되지 않은 AnyConnect 프로필입니다: {name}");
        }
        let mut rt = self.rt.lock().await;
        self.remove_engine(&mut rt, &id).await;
        tracing::info!(name, "AnyConnect 연결을 끊었습니다");
        Ok(())
    }

    pub async fn ac_remove(&self, name: &str) -> anyhow::Result<()> {
        self.auto_cancel(&engine_id(name));
        if self.ac_running(&engine_id(name)).await.is_some() {
            self.ac_disconnect(name).await?;
        }
        let (store, n) = (self.ac_store(), name.to_string());
        Ok(tokio::task::spawn_blocking(move || store.remove(&n)).await??)
    }

    /// 서비스를 끝낼 때: AnyConnect 연결을 모두 끊는다.
    pub async fn ac_shutdown(&self) {
        let mut rt = self.rt.lock().await;
        let ids: Vec<String> = rt
            .adapter
            .as_ref()
            .map(|ad| ad.ctx.engines.lock().unwrap().iter().map(|e| e.id().to_string()).filter(|id| id.starts_with("ac:")).collect())
            .unwrap_or_default();
        for id in ids {
            self.remove_engine(&mut rt, &id).await;
        }
    }
}

/// `mesh-agent ctl ac …`
///
/// ```text
/// ac list
/// ac import <이름> --server <https://host[:port][/path]> --user <아이디> [--group <그룹>] [--pin <SHA-256>]
///           [--route <CIDR>]... [--dns-domain <도메인>]... [--keep-password]
///           (비밀번호는 표준 입력에서 읽는다. 명령줄에 남기지 않는다)
/// ac connect <이름> [--otp -]      ('-'이면 2단계 토큰을 표준 입력에서 읽는다)
/// ac disconnect|remove <이름>
/// ac auto <이름> on|off            (서비스가 시작될 때 자동 연결)
/// ```
pub fn parse_ctl(args: &[String]) -> anyhow::Result<crate::ipc::Request> {
    let name = || args.get(1).cloned().ok_or_else(|| anyhow::anyhow!("이름이 필요합니다"));
    let stdin_line = || -> anyhow::Result<String> {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s)?;
        Ok(s.trim_end_matches(['\r', '\n']).to_string())
    };
    let req = match args.first().map(String::as_str) {
        Some("list") => AcRequest::AcList,
        Some("disconnect") => AcRequest::AcDisconnect { name: name()? },
        Some("remove") => AcRequest::AcRemove { name: name()? },
        Some("auto") => AcRequest::AcSetAuto { name: name()?, enabled: super::vpn_auto::parse_on_off(args.get(2))? },
        Some("connect") => {
            let name = name()?;
            let otp = match (args.get(2).map(String::as_str), args.get(3).map(String::as_str)) {
                (None, _) => None,
                (Some("--otp"), Some("-")) => Some(stdin_line()?),
                _ => anyhow::bail!("사용법: ac connect <이름> [--otp -]  (토큰은 표준 입력으로만 받는다)"),
            };
            AcRequest::AcConnect { name, otp }
        }
        Some("import") => {
            let name = name()?;
            let mut p = AcImport::default();
            let mut keep = false;
            let mut rest = args.iter().skip(2);
            while let Some(a) = rest.next() {
                let mut val = || rest.next().cloned().ok_or_else(|| anyhow::anyhow!("{a} 뒤에 값이 필요합니다"));
                match a.as_str() {
                    "--server" => p.server = val()?,
                    "--user" => p.username = val()?,
                    "--group" => p.group = Some(val()?),
                    "--pin" => p.server_cert_sha256 = Some(val()?),
                    "--route" => p.routes.push(val()?.parse()?),
                    "--dns-domain" => p.dns_domains.push(val()?),
                    "--keep-password" => keep = true,
                    "--password" => anyhow::bail!("비밀번호는 명령줄로 받지 않습니다. 표준 입력으로 넘기세요"),
                    other => anyhow::bail!("모르는 선택: {other}"),
                }
            }
            if !keep {
                if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
                    eprintln!("비밀번호를 입력하고 Ctrl-D를 누르세요(화면에 보입니다. 파이프로 넘기는 편이 낫습니다):");
                }
                p.password = Some(stdin_line()?);
            }
            AcRequest::AcImport { name, profile: p }
        }
        _ => anyhow::bail!("사용법: ac list | import <이름> --server <URL> --user <아이디> ... | connect <이름> [--otp -] | disconnect|remove <이름> | auto <이름> on|off"),
    };
    Ok(crate::ipc::Request::AnyConnect(req))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::{Request, Role};
    use crate::secrets::MemorySecretStore;
    use mesh_vault::Vault;
    use serde_json::json;

    #[test]
    fn request_json_shape_and_roles() {
        let cases = vec![
            (AcRequest::AcList, json!({"cmd": "ac_list"})),
            (AcRequest::AcConnect { name: "office".into(), otp: None }, json!({"cmd": "ac_connect", "name": "office"})),
            (AcRequest::AcConnect { name: "office".into(), otp: Some("123456".into()) }, json!({"cmd": "ac_connect", "name": "office", "otp": "123456"})),
            (AcRequest::AcDisconnect { name: "office".into() }, json!({"cmd": "ac_disconnect", "name": "office"})),
            (AcRequest::AcRemove { name: "office".into() }, json!({"cmd": "ac_remove", "name": "office"})),
            (AcRequest::AcSetAuto { name: "office".into(), enabled: true }, json!({"cmd": "ac_set_auto", "name": "office", "enabled": true})),
        ];
        for (req, want) in cases {
            let outer = Request::AnyConnect(req.clone());
            assert_eq!(serde_json::to_value(&outer).unwrap(), want);
            assert_eq!(serde_json::from_value::<Request>(want).unwrap(), outer);
        }
        let imp: Request = serde_json::from_value(json!({
            "cmd": "ac_import", "name": "office",
            "profile": {"server": "vpn.example.com", "username": "alice", "password": "pw", "routes": ["10.0.0.0/8"]}
        }))
        .unwrap();
        let Request::AnyConnect(AcRequest::AcImport { name, profile }) = &imp else { panic!("{imp:?}") };
        assert_eq!((name.as_str(), profile.password.as_deref(), profile.routes.len()), ("office", Some("pw"), 1));
        assert!(!format!("{imp:?}").contains("\"pw\""), "Debug에 비밀번호가 없다: {imp:?}");
        let c = Request::AnyConnect(AcRequest::AcConnect { name: "x".into(), otp: Some("987654".into()) });
        assert!(!format!("{c:?}").contains("987654"));
        // 기존 요청은 그대로 읽힌다.
        assert_eq!(serde_json::from_value::<Request>(json!({"cmd": "status"})).unwrap(), Request::Status);
        assert!(serde_json::from_value::<Request>(json!({"cmd": "ac_format"})).is_err());
        assert_eq!(Request::AnyConnect(AcRequest::AcList).required_role(), Role::Viewer);
        assert_eq!(imp.required_role(), Role::Operator);
        assert_eq!(c.required_role(), Role::Operator);
        assert_eq!(c.name(), "ac_connect");
    }

    #[test]
    fn vault_over_secret_store() {
        let v = SecretVault(Arc::new(MemorySecretStore::default()));
        v.set("ac.office.password", b"pw").unwrap();
        assert_eq!(v.get("ac.office.password").unwrap().unwrap(), b"pw");
        v.delete("ac.office.password").unwrap();
        assert!(v.get("ac.office.password").unwrap().is_none());
        assert!(v.set("../x", b"pw").is_err());
    }

    #[test]
    fn ctl_parsing() {
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(parse_ctl(&a(&["list"])).unwrap(), Request::AnyConnect(AcRequest::AcList));
        assert_eq!(parse_ctl(&a(&["disconnect", "office"])).unwrap(), Request::AnyConnect(AcRequest::AcDisconnect { name: "office".into() }));
        assert_eq!(parse_ctl(&a(&["connect", "office"])).unwrap(), Request::AnyConnect(AcRequest::AcConnect { name: "office".into(), otp: None }));
        assert!(parse_ctl(&a(&["connect", "office", "--otp", "123456"])).is_err(), "토큰을 명령줄로 받지 않는다");
        assert!(parse_ctl(&a(&["import", "office", "--server", "vpn", "--password", "x"])).is_err());
        let r = parse_ctl(&a(&["import", "office", "--server", "vpn.example.com", "--user", "alice", "--group", "Staff", "--route", "10.0.0.0/8", "--keep-password"])).unwrap();
        let Request::AnyConnect(AcRequest::AcImport { profile, .. }) = r else { panic!() };
        assert_eq!((profile.server.as_str(), profile.username.as_str(), profile.group.as_deref(), profile.password), ("vpn.example.com", "alice", Some("Staff"), None));
        assert!(parse_ctl(&a(&["bogus"])).is_err());
    }
}
