//! FortiGate 엔진의 IPC 처리. 다른 엔진과 같은 어댑터·규칙표에 사용자 엔진으로 붙는다(설계 4.2).
//!
//! 로그인과 PPP 협상(수 초)은 런타임 잠금 밖에서 하고, 성공한 뒤에만 어댑터에 붙인다.

use super::vpn_auto::Gate;
use super::Agent;
use crate::fortinet::store::engine_id;
use crate::fortinet::{FortiSettings, FortiStore, FortiVpn};
use crate::ipc::Request;
use engine_fortinet::FortiEngine;
use std::sync::Arc;

impl Agent {
    pub(super) fn forti_store(&self) -> Arc<FortiStore> {
        Arc::new(FortiStore::new(&self.cfg.state_dir, self.secrets.clone()))
    }

    /// `forti_*` 요청 하나.
    pub(super) async fn forti_handle(&self, req: Request) -> anyhow::Result<serde_json::Value> {
        match req {
            Request::FortiList => self.forti_list().await,
            Request::FortiImport { name, settings, password } => self.forti_import(&name, settings, password.map(|p| p.0)).await,
            Request::FortiConnect { name, otp } => self.forti_connect(&name, otp.map(|o| o.0)).await,
            Request::FortiDisconnect { name } => self.forti_disconnect(&name).await.map(|_| serde_json::json!({})),
            Request::FortiRemove { name } => self.forti_remove(&name).await.map(|_| serde_json::json!({})),
            Request::FortiSetAuto { name, enabled } => {
                let (store, n) = (self.forti_store(), name.clone());
                tokio::task::spawn_blocking(move || store.set_auto(&n, enabled)).await??;
                if !enabled {
                    self.auto_cancel(&engine_id(&name));
                }
                Ok(serde_json::json!({}))
            }
            _ => anyhow::bail!("FortiGate 요청이 아닙니다"),
        }
    }

    /// 프로필 목록(비밀 없음)과 연결 상태.
    pub async fn forti_list(&self) -> anyhow::Result<serde_json::Value> {
        let store = self.forti_store();
        let profiles = tokio::task::spawn_blocking(move || store.list()).await?;
        let rt = self.rt.lock().await;
        let items: Vec<serde_json::Value> = profiles
            .into_iter()
            .map(|p| {
                let running = rt.forti.get(&p.name);
                let status = match running {
                    Some(e) => serde_json::to_value(e.0.status()).ok(),
                    None => self.auto_status(&p.engine_id()),
                };
                serde_json::json!({ "profile": p, "connected": running.is_some(), "status": status })
            })
            .collect();
        Ok(serde_json::json!({ "items": items }))
    }

    /// 프로필을 저장한다. 연결 중이면 다음 연결부터 적용된다(2단계 토큰이 필요할 수 있어 자동으로 다시 붙지 않는다).
    pub async fn forti_import(&self, name: &str, settings: FortiSettings, password: Option<String>) -> anyhow::Result<serde_json::Value> {
        let store = self.forti_store();
        let n = name.to_string();
        let profile = tokio::task::spawn_blocking(move || store.import(&n, settings, password.as_deref())).await??;
        let connected = self.rt.lock().await.forti.contains_key(name);
        Ok(serde_json::json!({ "profile": profile, "connected": connected, "reconnect_needed": connected }))
    }

    /// 로그인 → 설정 → 터널 → PPP. 성공하면 어댑터에 붙이고 상태를 돌려준다.
    pub async fn forti_connect(&self, name: &str, otp: Option<String>) -> anyhow::Result<serde_json::Value> {
        self.auto_cancel(&engine_id(name));
        self.forti_connect_gated(name, otp, None).await
    }

    /// `gate`는 자동 연결일 때만 있다. 로그인하는 사이에 취소됐으면 붙이지 않고 닫는다.
    pub(super) async fn forti_connect_gated(&self, name: &str, otp: Option<String>, gate: Option<&Gate>) -> anyhow::Result<serde_json::Value> {
        if let Some(e) = self.rt.lock().await.forti.get(name) {
            return Ok(serde_json::to_value(e.0.status())?);
        }
        let store = self.forti_store();
        let n = name.to_string();
        let params = tokio::task::spawn_blocking(move || store.get(&n).and_then(|p| store.params(&p, otp))).await??;
        let id = params.id.clone();
        let est = FortiEngine::connect(params).await?;
        let mut rt = self.rt.lock().await;
        if gate.is_some_and(Gate::is_cancelled) {
            drop(rt);
            est.abort().await;
            anyhow::bail!("자동 연결을 취소했습니다");
        }
        if let Some(e) = rt.forti.get(name) {
            // 그 사이 다른 요청이 먼저 연결했다.
            let st = serde_json::to_value(e.0.status())?;
            drop(rt);
            est.abort().await;
            return Ok(st);
        }
        if let Err(e) = self.ensure_adapter(&mut rt).await {
            est.abort().await;
            return Err(e);
        }
        let port = rt.adapter.as_ref().expect("방금 만듦").ctx.mux.port(&id);
        let engine = match FortiEngine::start(est, port.clone()) {
            Ok(e) => Arc::new(FortiVpn(e)),
            Err(e) => {
                port.close();
                self.remove_engine(&mut rt, &id).await;
                return Err(e.into());
            }
        };
        self.add_engine(&mut rt, engine.clone()).await;
        rt.forti.insert(name.to_string(), engine.clone());
        tracing::info!(name, "FortiGate 연결을 시작했습니다");
        Ok(serde_json::to_value(engine.0.status())?)
    }

    pub async fn forti_disconnect(&self, name: &str) -> anyhow::Result<()> {
        let pending = self.auto_cancel(&engine_id(name));
        let mut rt = self.rt.lock().await;
        let Some(engine) = rt.forti.remove(name) else {
            if pending {
                return Ok(());
            }
            anyhow::bail!("연결되지 않은 FortiGate 프로필입니다: {name}")
        };
        let id = engine.0.id().to_string();
        self.remove_engine(&mut rt, &id).await;
        let _ = tokio::task::spawn_blocking(move || engine.0.stop()).await;
        tracing::info!(name, "FortiGate 연결을 끊었습니다");
        Ok(())
    }

    /// 프로필과 비밀번호를 지운다(연결 중이면 먼저 끊는다).
    pub async fn forti_remove(&self, name: &str) -> anyhow::Result<()> {
        self.auto_cancel(&engine_id(name));
        if self.rt.lock().await.forti.contains_key(name) {
            self.forti_disconnect(name).await?;
        }
        let store = self.forti_store();
        let n = name.to_string();
        tokio::task::spawn_blocking(move || store.remove(&n)).await?
    }

    /// 서비스를 끝낼 때 FortiGate 연결을 모두 끊는다.
    pub(super) async fn forti_shutdown(&self) {
        let names: Vec<String> = self.rt.lock().await.forti.keys().cloned().collect();
        for n in names {
            let _ = self.forti_disconnect(&n).await;
        }
    }
}
