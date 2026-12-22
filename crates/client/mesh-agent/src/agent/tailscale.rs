//! Tailscale 엔진(`engine-tailscale`)을 에이전트에 붙이는 곳.
//!
//! - IPC: `{"cmd":"tailscale","op":"list|add|connect|disconnect|login|logout|remove", …}` 하나로 받는다.
//! - 프로필은 `<state_dir>/tailscale/<이름>.json`(비밀 없음). tsnet 노드 상태(노드 키)는 `<이름>.node/`에 두고,
//!   폴더는 root/SYSTEM만 읽게 만든다(0700). 로그인은 앱에 뜨는 링크로 하거나, 연결 요청에
//!   사전 인증 키(`auth_key`, Tailscale·Headscale)를 한 번 넘긴다. 키는 보조 프로그램의 표준 입력으로만 가고 저장·기록하지 않는다.
//! - `control_url`을 정하면 Tailscale 대신 그 제어 서버(Headscale 등)에 등록한다.
//! - 연결해 둔 프로필은 서비스가 다시 시작될 때 다시 연결한다(`auto_connect`). 끊으면 다시 연결하지 않는다.
//! - 보조 프로그램 `sumunjang-tailscale`은 agent 실행 파일 옆에 둔다(설정 `tailscale_helper`로 바꿀 수 있다).
//! - 사용자 엔진이다(잠기지 않음). 규칙표에서 서버 규칙(sumunjang mesh) 뒤에 붙는다.

use super::Agent;
use crate::engines::{Claim, VpnEngine};
use crate::fortinet::Secret;
use crate::ipc::Role;
use crate::wireguard::store::check_name;
use engine_mesh::DesiredOs;
use engine_tailscale::{engine_id, ProcessSpawner, Spawner, TsEngine, TsParams, TsPhase};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::watch;

/// `{"cmd":"tailscale", "op": …}`의 동작.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum TsOp {
    /// 프로필 목록과 연결 상태(로그인 링크 포함).
    List,
    /// 프로필을 만든다(같은 이름이면 설정을 바꾼다). 비운 항목은 기본값: 이 기기 이름, Tailscale 제어 서버, 서브넷 경로 받기.
    Add {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hostname: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        control_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        accept_routes: Option<bool>,
    },
    /// 연결. `auth_key`는 등록할 때 한 번 쓰는 사전 인증 키다(이미 등록돼 있으면 쓰이지 않는다).
    Connect {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth_key: Option<Secret>,
    },
    Disconnect { name: String },
    /// 로그인 링크를 새로 받는다.
    Login { name: String },
    /// 이 기기를 tailnet에서 로그아웃한다(다음에는 다시 로그인해야 한다).
    Logout { name: String },
    /// 프로필과 노드 상태를 지운다(연결 중이면 먼저 끊는다).
    Remove { name: String },
}

impl TsOp {
    pub fn required_role(&self) -> Role {
        match self {
            TsOp::List => Role::Viewer,
            _ => Role::Operator,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            TsOp::List => "tailscale_list",
            TsOp::Add { .. } => "tailscale_add",
            TsOp::Connect { .. } => "tailscale_connect",
            TsOp::Disconnect { .. } => "tailscale_disconnect",
            TsOp::Login { .. } => "tailscale_login",
            TsOp::Logout { .. } => "tailscale_logout",
            TsOp::Remove { .. } => "tailscale_remove",
        }
    }
}

/// `mesh-agent ctl tailscale …`의 인자.
pub fn parse_ctl(args: &[String]) -> anyhow::Result<TsOp> {
    let name = || args.get(1).cloned().ok_or_else(|| anyhow::anyhow!("이름이 필요합니다"));
    Ok(match args.first().map(String::as_str) {
        Some("list") => TsOp::List,
        Some("connect") => {
            let name = name()?;
            let auth_key = match args.get(2).map(String::as_str) {
                None => None,
                Some("--auth-key-stdin") => {
                    let mut s = String::new();
                    std::io::stdin().read_line(&mut s)?;
                    Some(Secret(s.trim().to_string()))
                }
                Some(_) => anyhow::bail!("사용법: tailscale connect <이름> [--auth-key-stdin]  (키는 표준 입력으로만 받는다)"),
            };
            TsOp::Connect { name, auth_key }
        }
        Some("disconnect") => TsOp::Disconnect { name: name()? },
        Some("login") => TsOp::Login { name: name()? },
        Some("logout") => TsOp::Logout { name: name()? },
        Some("remove") => TsOp::Remove { name: name()? },
        Some("add") => {
            let name = name()?;
            let (mut hostname, mut control_url, mut accept_routes) = (None, None, None);
            let mut it = args[2..].iter();
            while let Some(a) = it.next() {
                let mut val = || it.next().cloned().ok_or_else(|| anyhow::anyhow!("{a} 뒤에 값이 필요합니다"));
                match a.as_str() {
                    "--hostname" => hostname = Some(val()?),
                    "--control-url" => control_url = Some(val()?),
                    "--no-accept-routes" => accept_routes = Some(false),
                    _ => anyhow::bail!("모르는 인자: {a}"),
                }
            }
            TsOp::Add { name, hostname, control_url, accept_routes }
        }
        _ => anyhow::bail!("tailscale <list|add|connect|disconnect|login|logout|remove> [이름] [--hostname H] [--control-url URL] [--no-accept-routes] | connect <이름> [--auth-key-stdin]"),
    })
}

fn yes() -> bool {
    true
}

/// 저장하는 프로필(비밀 없음).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TsProfile {
    pub name: String,
    pub priority: u32,
    pub hostname: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_url: Option<String>,
    #[serde(default = "yes")]
    pub accept_routes: bool,
    /// 서비스가 다시 시작될 때 연결한다(연결하면 켜고, 끊으면 끈다).
    #[serde(default)]
    pub auto_connect: bool,
}

pub struct TsStore {
    dir: PathBuf,
}

impl TsStore {
    pub fn new(state_dir: &Path) -> Self {
        Self { dir: state_dir.join("tailscale") }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.json"))
    }

    pub fn node_dir(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.node"))
    }

    pub fn list(&self) -> Vec<TsProfile> {
        let mut v: Vec<TsProfile> = std::fs::read_dir(&self.dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
            .filter_map(|e| serde_json::from_slice(&std::fs::read(e.path()).ok()?).ok())
            .collect();
        v.sort_by(|a: &TsProfile, b| (a.priority, &a.name).cmp(&(b.priority, &b.name)));
        v
    }

    pub fn get(&self, name: &str) -> anyhow::Result<TsProfile> {
        check_name(name)?;
        let b = std::fs::read(self.file(name)).map_err(|_| anyhow::anyhow!("없는 Tailscale 프로필입니다: {name}"))?;
        Ok(serde_json::from_slice(&b)?)
    }

    pub fn save(&self, p: &TsProfile) -> anyhow::Result<()> {
        check_name(&p.name)?;
        std::fs::create_dir_all(&self.dir)?;
        let tmp = self.dir.join(format!("{}.json.tmp", p.name));
        std::fs::write(&tmp, serde_json::to_vec_pretty(p)?)?;
        std::fs::rename(&tmp, self.file(&p.name))?;
        Ok(())
    }

    /// 만들거나 바꾼다. 우선순위는 처음 만들 때 맨 뒤로 정하고 그대로 둔다.
    pub fn add(&self, name: &str, hostname: Option<String>, control_url: Option<String>, accept_routes: Option<bool>) -> anyhow::Result<TsProfile> {
        check_name(name)?;
        let control_url = control_url.map(|u| u.trim().to_string()).filter(|u| !u.is_empty());
        if let Some(u) = &control_url {
            anyhow::ensure!(u.starts_with("https://") || u.starts_with("http://"), "제어 서버 주소는 http(s):// 주소여야 합니다");
        }
        let hostname = hostname.map(|h| h.trim().to_string()).filter(|h| !h.is_empty());
        if let Some(h) = &hostname {
            anyhow::ensure!(h.len() <= 63 && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'), "기기 이름은 영문·숫자·'-'로 63자 이하여야 합니다");
        }
        let old = self.get(name).ok();
        let priority = match &old {
            Some(o) => o.priority,
            None => self.list().iter().map(|p| p.priority).max().unwrap_or(0) + 1,
        };
        if let (Some(o), Some(u)) = (&old, &control_url) {
            // 노드 키는 등록한 제어 서버의 것이다. 서버가 바뀌면 새로 등록한다.
            let node = self.node_dir(name);
            if o.control_url.as_ref() != Some(u) && node.exists() {
                std::fs::remove_dir_all(node)?;
            }
        }
        let p = TsProfile {
            name: name.to_string(),
            priority,
            hostname: hostname.or_else(|| old.as_ref().map(|o| o.hostname.clone())).unwrap_or_else(default_hostname),
            control_url: control_url.or_else(|| old.as_ref().and_then(|o| o.control_url.clone())),
            accept_routes: accept_routes.or(old.as_ref().map(|o| o.accept_routes)).unwrap_or(true),
            auto_connect: old.as_ref().is_some_and(|o| o.auto_connect),
        };
        self.save(&p)?;
        Ok(p)
    }

    pub fn set_auto(&self, name: &str, on: bool) -> anyhow::Result<()> {
        let mut p = self.get(name)?;
        if p.auto_connect != on {
            p.auto_connect = on;
            self.save(&p)?;
        }
        Ok(())
    }

    pub fn remove(&self, name: &str) -> anyhow::Result<()> {
        check_name(name)?;
        let _ = std::fs::remove_file(self.file(name));
        let node = self.node_dir(name);
        if node.exists() {
            std::fs::remove_dir_all(node)?;
        }
        Ok(())
    }

    /// 노드 상태 폴더를 만들고 소유자만 쓰게 한다.
    fn prepare_node_dir(&self, name: &str) -> anyhow::Result<PathBuf> {
        let d = self.node_dir(name);
        std::fs::create_dir_all(&d)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o700))?;
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(d)
    }
}

/// tailnet에 보일 기본 이름: 이 기기 이름(`.local` 등 도메인은 뗀다).
fn default_hostname() -> String {
    let h = super::hostname();
    let short = h.split('.').next().unwrap_or("").to_ascii_lowercase();
    let clean: String = short.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect::<String>().trim_matches('-').chars().take(63).collect();
    if clean.is_empty() {
        "sumunjang".into()
    } else {
        clean
    }
}

/// 보조 프로그램 실행 파일: 설정에 있으면 그것, 없으면 agent 실행 파일 옆.
pub fn helper_path(configured: Option<&Path>) -> PathBuf {
    if let Some(p) = configured {
        return p.to_path_buf();
    }
    let file = if cfg!(windows) { "sumunjang-tailscale.exe" } else { "sumunjang-tailscale" };
    std::env::current_exe().ok().and_then(|e| e.parent().map(|d| d.join(file))).unwrap_or_else(|| PathBuf::from(file))
}

impl VpnEngine for TsEngine {
    fn id(&self) -> &str {
        TsEngine::id(self)
    }
    fn locked(&self) -> bool {
        false
    }
    fn priority(&self) -> u32 {
        TsEngine::priority(self)
    }
    fn claims(&self) -> Vec<Claim> {
        TsEngine::claims(self).into_iter().map(|prefix| Claim { prefix, direct: false }).collect()
    }
    fn desired_os(&self) -> DesiredOs {
        DesiredOs { addresses: self.addresses(), ..Default::default() }
    }
    fn os_changes(&self) -> watch::Receiver<u64> {
        TsEngine::os_changes(self)
    }
    fn status(&self) -> serde_json::Value {
        serde_json::to_value(TsEngine::status(self)).unwrap_or_default()
    }
    fn stop(&self) {
        TsEngine::stop(self)
    }
}

impl Agent {
    fn ts_store(&self) -> Arc<TsStore> {
        Arc::new(TsStore::new(&self.cfg.state_dir))
    }

    /// 시험이 가짜 보조 프로그램을 쓰게 한다.
    pub fn set_tailscale_spawner(&self, s: Arc<dyn Spawner>) {
        *self.ts_spawner.lock().unwrap() = Some(s);
    }

    pub(super) async fn tailscale(&self, op: TsOp) -> anyhow::Result<serde_json::Value> {
        match op {
            TsOp::List => self.ts_list().await,
            TsOp::Add { name, hostname, control_url, accept_routes } => {
                let store = self.ts_store();
                let n = name.clone();
                // 연결 중에 설정을 바꾸면 다시 연결한다. 제어 서버가 바뀌면 노드 상태를 지우므로 먼저 끊는다.
                let running = self.rt.lock().await.tailscale.contains_key(&name);
                if running {
                    self.ts_disconnect(&name, false).await?;
                }
                let added = tokio::task::spawn_blocking(move || store.add(&n, hostname, control_url, accept_routes)).await?;
                if running {
                    self.ts_connect(&name, None).await?;
                }
                let p = added?;
                Ok(serde_json::json!({ "profile": p, "connected": running }))
            }
            TsOp::Connect { name, auth_key } => self.ts_connect(&name, auth_key).await,
            TsOp::Disconnect { name } => self.ts_disconnect(&name, true).await.map(|_| serde_json::json!({})),
            TsOp::Login { name } => {
                let e = self.ts_running(&name).await?;
                e.login()?;
                Ok(serde_json::json!({}))
            }
            TsOp::Logout { name } => {
                let e = self.ts_running(&name).await?;
                e.logout()?;
                Ok(serde_json::json!({}))
            }
            TsOp::Remove { name } => {
                if self.rt.lock().await.tailscale.contains_key(&name) {
                    self.ts_disconnect(&name, false).await?;
                }
                let store = self.ts_store();
                tokio::task::spawn_blocking(move || store.remove(&name)).await??;
                Ok(serde_json::json!({}))
            }
        }
    }

    async fn ts_running(&self, name: &str) -> anyhow::Result<Arc<TsEngine>> {
        self.rt.lock().await.tailscale.get(name).cloned().ok_or_else(|| anyhow::anyhow!("연결되지 않은 Tailscale 프로필입니다: {name}"))
    }

    async fn ts_list(&self) -> anyhow::Result<serde_json::Value> {
        let store = self.ts_store();
        let profiles = tokio::task::spawn_blocking(move || store.list()).await?;
        let rt = self.rt.lock().await;
        let items: Vec<serde_json::Value> = profiles
            .into_iter()
            .map(|p| {
                let running = rt.tailscale.get(&p.name);
                serde_json::json!({ "profile": p, "connected": running.is_some(), "status": running.map(|e| e.status()) })
            })
            .collect();
        Ok(serde_json::json!({ "items": items }))
    }

    async fn ts_connect(&self, name: &str, auth_key: Option<Secret>) -> anyhow::Result<serde_json::Value> {
        let auth_key = auth_key.map(|k| k.0.trim().to_string()).filter(|k| !k.is_empty());
        if auth_key.as_ref().is_some_and(|k| k.len() > 1024 || k.chars().any(|c| c.is_whitespace() || c.is_control())) {
            anyhow::bail!("인증 키 형식이 올바르지 않습니다");
        }
        let store = self.ts_store();
        let profile = store.get(name)?;
        let id = engine_id(name);
        let mut rt = self.rt.lock().await;
        if let Some(e) = rt.tailscale.get(name) {
            // 로그인을 기다리던 중에 인증 키를 받았으면 그 키로 다시 띄운다.
            let register = auth_key.is_some() && e.phase() == TsPhase::NeedsLogin;
            if e.phase() != TsPhase::Stopped && !register {
                return Ok(serde_json::to_value(e.status())?);
            }
            let old = rt.tailscale.remove(name);
            self.remove_engine(&mut rt, &id).await;
            if let Some(old) = old {
                // 노드 상태 폴더를 두 프로그램이 함께 쓰지 않게 끝나기를 기다린다.
                let _ = tokio::task::spawn_blocking(move || old.stop()).await;
            }
        }
        let (s2, n2) = (store.clone(), name.to_string());
        let node_dir = tokio::task::spawn_blocking(move || -> anyhow::Result<PathBuf> {
            let d = s2.prepare_node_dir(&n2)?;
            s2.set_auto(&n2, true)?;
            Ok(d)
        })
        .await??;
        let params = TsParams {
            name: name.to_string(),
            priority: profile.priority,
            hostname: profile.hostname.clone(),
            control_url: profile.control_url.clone(),
            accept_routes: profile.accept_routes,
            state_dir: node_dir,
            helper: helper_path(self.cfg.tailscale_helper.as_deref()),
        };
        let spawner: Arc<dyn Spawner> = match self.ts_spawner.lock().unwrap().clone() {
            Some(s) => s,
            None => Arc::new(ProcessSpawner { params: params.clone() }),
        };
        self.ensure_adapter(&mut rt).await?;
        let port = rt.adapter.as_ref().expect("방금 만듦").ctx.mux.port(&id);
        let engine = match TsEngine::start(id.clone(), params.priority, spawner, port.clone(), auth_key.as_deref()) {
            Ok(e) => Arc::new(e),
            Err(e) => {
                port.close();
                self.remove_engine(&mut rt, &id).await;
                return Err(e.into());
            }
        };
        self.add_engine(&mut rt, engine.clone()).await;
        rt.tailscale.insert(name.to_string(), engine.clone());
        tracing::info!(name, "Tailscale 연결을 시작했습니다");
        Ok(serde_json::to_value(engine.status())?)
    }

    /// 끊는다. `forget`이면 서비스가 다시 시작돼도 연결하지 않는다(사용자가 끊었을 때).
    async fn ts_disconnect(&self, name: &str, forget: bool) -> anyhow::Result<()> {
        let mut rt = self.rt.lock().await;
        let Some(engine) = rt.tailscale.remove(name) else { anyhow::bail!("연결되지 않은 Tailscale 프로필입니다: {name}") };
        self.remove_engine(&mut rt, &engine_id(name)).await;
        drop(rt);
        let _ = tokio::task::spawn_blocking(move || engine.stop()).await;
        if forget {
            let (store, n) = (self.ts_store(), name.to_string());
            tokio::task::spawn_blocking(move || store.set_auto(&n, false)).await??;
        }
        tracing::info!(name, "Tailscale 연결을 끊었습니다");
        Ok(())
    }

    /// 서비스가 시작될 때: 연결해 두었던 프로필을 다시 연결한다.
    pub async fn tailscale_autostart(&self) {
        let store = self.ts_store();
        let profiles = tokio::task::spawn_blocking(move || store.list()).await.unwrap_or_default();
        for p in profiles.into_iter().filter(|p| p.auto_connect) {
            if let Err(e) = self.ts_connect(&p.name, None).await {
                tracing::warn!(name = %p.name, error = %e, "Tailscale 자동 연결 실패");
            }
        }
    }

    /// 서비스를 끝낼 때: 모두 끊되 다음 시작 때 다시 연결하게 둔다.
    pub(super) async fn tailscale_shutdown(&self) {
        let names: Vec<String> = self.rt.lock().await.tailscale.keys().cloned().collect();
        for n in names {
            let _ = self.ts_disconnect(&n, false).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctl_and_json_shape() {
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(parse_ctl(&a(&["connect", "home"])).unwrap(), TsOp::Connect { name: "home".into(), auth_key: None });
        assert!(parse_ctl(&a(&["connect", "home", "--auth-key", "x"])).is_err(), "키를 명령줄로 받지 않는다");
        let add = parse_ctl(&a(&["add", "home", "--hostname", "ts-mac", "--no-accept-routes"])).unwrap();
        assert_eq!(add, TsOp::Add { name: "home".into(), hostname: Some("ts-mac".into()), control_url: None, accept_routes: Some(false) });
        assert!(parse_ctl(&a(&["add", "home", "--authkey", "x"])).is_err());
        let r = crate::ipc::Request::Tailscale { op: TsOp::Connect { name: "home".into(), auth_key: None } };
        assert_eq!(serde_json::to_value(&r).unwrap(), serde_json::json!({"cmd": "tailscale", "op": "connect", "name": "home"}));
        assert_eq!(r.required_role(), Role::Operator);
        let k: crate::ipc::Request = serde_json::from_value(serde_json::json!({"cmd": "tailscale", "op": "connect", "name": "home", "auth_key": "hskey-1"})).unwrap();
        assert!(!format!("{k:?}").contains("hskey-1"), "Debug에 키가 없다");
        assert_eq!(crate::ipc::Request::Tailscale { op: TsOp::List }.required_role(), Role::Viewer);
    }

    #[test]
    fn store_defaults_priority_and_validation() {
        let d = tempfile::tempdir().unwrap();
        let s = TsStore::new(d.path());
        let p = s.add("home", None, None, None).unwrap();
        assert!(p.accept_routes && !p.auto_connect && p.control_url.is_none() && !p.hostname.is_empty());
        assert_eq!(p.priority, 1);
        assert_eq!(s.add("work", Some("ts-mac".into()), Some("https://hs.example.com".into()), None).unwrap().priority, 2);
        // 다시 add하면 우선순위·자동 연결은 그대로, 준 것만 바뀐다.
        s.set_auto("home", true).unwrap();
        let p2 = s.add("home", Some("ts-mac".into()), None, Some(false)).unwrap();
        assert_eq!((p2.priority, p2.auto_connect, p2.accept_routes, p2.hostname.as_str()), (1, true, false, "ts-mac"));
        assert!(s.add("Bad", None, None, None).is_err());
        assert!(s.add("x", Some("a b".into()), None, None).is_err());
        assert!(s.add("x", None, Some("ftp://x".into()), None).is_err());
        assert_eq!(s.list().iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), vec!["home", "work"]);
        let node = s.prepare_node_dir("home").unwrap();
        std::fs::write(node.join("tailscaled.state"), b"x").unwrap();
        s.add("home", Some("ts-mac2".into()), None, None).unwrap();
        assert!(node.exists(), "제어 서버가 그대로면 등록을 지킨다");
        s.add("home", None, Some("https://hs.example.com".into()), None).unwrap();
        assert!(!node.exists(), "제어 서버가 바뀌면 새로 등록한다");
        s.prepare_node_dir("home").unwrap();
        s.remove("home").unwrap();
        assert!(!node.exists() && s.get("home").is_err());
    }
}
