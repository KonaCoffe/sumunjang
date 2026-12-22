//! SSL VPN(FortiGate·AnyConnect·AXGate) 자동 연결: 서비스가 시작될 때 `auto_connect`를 켠 프로필을 연결한다.
//!
//! - 켜고 끄는 것은 사용자가 프로필마다 정한다(`forti_set_auto`, `ac_set_auto`, `axgate set_auto`). 가져오기로는 바뀌지 않는다.
//! - 저장된 비밀번호로만 로그인한다. 2단계 토큰은 저장하지 않으므로 토큰을 묻는 게이트웨이는 이유를 보이고 멈춘다.
//! - 다시 시도하는 것은 네트워크 오류뿐이다. 거절된 로그인을 되풀이하면 계정이 잠길 수 있어 바로 멈춘다.
//!   게이트웨이에 닿는지 먼저 보고, 닿은 뒤의 로그인은 [`MAX_LOGINS`]번까지만 한다.
//! - 아직 붙지 않은 동안의 상태(연결 중, 실패 이유)는 여기 두고 각 엔진의 목록이 함께 보인다.
//! - AXGate는 엔진이 스스로 다시 시도한다(연결 요청은 바로 돌아온다).

use super::Agent;
use engine_mesh::backoff::Backoff;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;

/// 게이트웨이에 닿았는데도 일시 오류로 실패한 로그인을 다시 하는 한도.
pub const MAX_LOGINS: u32 = 5;
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// 자동 연결 하나를 멈추는 신호. 연결 코드는 어댑터에 붙이기 직전에 런타임 잠금 안에서 확인한다.
#[derive(Default)]
pub(super) struct Gate {
    cancelled: AtomicBool,
    wake: Notify,
}

impl Gate {
    fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.wake.notify_one();
    }

    pub(super) fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }
}

/// 아직 붙지 않은 자동 연결의 상태.
pub(super) struct Pending {
    gate: Arc<Gate>,
    failed: bool,
    error: Option<String>,
}

#[derive(Clone, Copy)]
enum Kind {
    Forti,
    AnyConnect,
    Axgate,
}

struct Target {
    kind: Kind,
    id: String,
    name: String,
    /// 로그인하기 전에 닿는지 볼 곳. AXGate는 엔진이 알아서 한다.
    gateway: Option<(String, u16)>,
}

/// 다시 시도할 만한 오류인가. 엔진이 알려 준 일시 오류만 그렇다(비밀번호 없음, 어댑터 오류 등은 아니다).
fn retryable(e: &anyhow::Error) -> bool {
    if let Some(f) = e.downcast_ref::<engine_fortinet::FortiError>() {
        return !f.is_fatal();
    }
    e.downcast_ref::<engine_anyconnect::AcError>().is_some_and(|a| !a.is_fatal())
}

/// `ctl … auto <이름> on|off`의 값.
pub fn parse_on_off(v: Option<&String>) -> anyhow::Result<bool> {
    match v.map(String::as_str) {
        Some("on") => Ok(true),
        Some("off") => Ok(false),
        _ => anyhow::bail!("on 또는 off가 필요합니다"),
    }
}

impl Agent {
    /// 서비스가 시작될 때 부른다. 연결은 뒤에서 하고 바로 돌아온다(게이트웨이를 기다리느라 서비스 멈춤이 늦어지지 않게).
    pub async fn vpn_autostart(self: &Arc<Self>) {
        let (forti, ac, axgate) = (self.forti_store(), self.ac_store(), self.axgate_store());
        let targets = tokio::task::spawn_blocking(move || {
            let mut v: Vec<Target> = vec![];
            for p in forti.list().into_iter().filter(|p| p.auto_connect) {
                v.push(Target { kind: Kind::Forti, id: p.engine_id(), gateway: Some((p.settings.host.clone(), p.settings.port)), name: p.name });
            }
            for p in ac.list().into_iter().filter(|p| p.auto_connect) {
                let gateway = engine_anyconnect::http::Server::parse(&p.server).ok().map(|s| (s.host, s.port));
                v.push(Target { kind: Kind::AnyConnect, id: p.engine_id(), gateway, name: p.name });
            }
            for p in axgate.list().into_iter().filter(|p| p.auto_connect) {
                v.push(Target { kind: Kind::Axgate, id: engine_axgate::store::engine_id(&p.name), gateway: None, name: p.name });
            }
            v
        })
        .await
        .unwrap_or_default();
        for t in targets {
            let gate = Arc::new(Gate::default());
            self.vpn_auto.lock().unwrap().insert(t.id.clone(), Pending { gate: gate.clone(), failed: false, error: None });
            tokio::spawn(auto_run(self.clone(), t, gate));
        }
    }

    /// 자동 연결을 멈춘다(사용자가 연결·끊기·지우기를 했거나 서비스가 끝날 때). 연결을 시도하던 중이었으면 참.
    pub(super) fn auto_cancel(&self, id: &str) -> bool {
        match self.vpn_auto.lock().unwrap().remove(id) {
            Some(p) => {
                p.gate.cancel();
                !p.failed
            }
            None => false,
        }
    }

    pub(super) fn auto_cancel_all(&self) {
        for (_, p) in self.vpn_auto.lock().unwrap().drain() {
            p.gate.cancel();
        }
    }

    /// 붙지 않은 프로필의 목록에 넣을 상태.
    pub(super) fn auto_status(&self, id: &str) -> Option<serde_json::Value> {
        let g = self.vpn_auto.lock().unwrap();
        let p = g.get(id)?;
        Some(serde_json::json!({ "phase": if p.failed { "failed" } else { "connecting" }, "last_error": p.error }))
    }

    fn auto_note(&self, id: &str, gate: &Arc<Gate>, failed: bool, error: String) {
        if let Some(p) = self.vpn_auto.lock().unwrap().get_mut(id).filter(|p| Arc::ptr_eq(&p.gate, gate)) {
            p.failed = failed;
            p.error = Some(error);
        }
    }

    async fn auto_attempt(&self, t: &Target, gate: &Gate) -> anyhow::Result<()> {
        match t.kind {
            Kind::Forti => self.forti_connect_gated(&t.name, None, Some(gate)).await,
            Kind::AnyConnect => self.ac_connect_gated(&t.name, None, Some(gate)).await,
            Kind::Axgate => self.axgate_connect_gated(&t.name, Some(gate)).await,
        }
        .map(|_| ())
    }
}

async fn reachable(gw: &(String, u16)) -> Result<(), String> {
    match tokio::time::timeout(PROBE_TIMEOUT, tokio::net::TcpStream::connect((gw.0.as_str(), gw.1))).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(format!("게이트웨이에 닿지 않습니다: {e}")),
        Err(_) => Err("게이트웨이에 닿지 않습니다: 시간 초과".into()),
    }
}

async fn auto_run(agent: Arc<Agent>, t: Target, gate: Arc<Gate>) {
    let mut backoff = Backoff::new(Duration::from_millis(agent.cfg.retry_base_ms), Duration::from_millis(agent.cfg.retry_max_ms));
    let mut logins = 0;
    loop {
        if gate.is_cancelled() {
            return;
        }
        let up = match &t.gateway {
            Some(gw) => reachable(gw).await,
            None => Ok(()),
        };
        if gate.is_cancelled() {
            return;
        }
        let msg = match up {
            Err(m) => m,
            Ok(()) => match agent.auto_attempt(&t, &gate).await {
                Ok(()) => {
                    let mut g = agent.vpn_auto.lock().unwrap();
                    if g.get(&t.id).is_some_and(|p| Arc::ptr_eq(&p.gate, &gate)) {
                        g.remove(&t.id);
                    }
                    tracing::info!(id = %t.id, "SSL VPN을 자동으로 연결했습니다");
                    return;
                }
                Err(_) if gate.is_cancelled() => return,
                Err(e) => {
                    logins += 1;
                    if !retryable(&e) || logins >= MAX_LOGINS {
                        tracing::warn!(id = %t.id, error = %e, "SSL VPN 자동 연결을 멈춥니다");
                        agent.auto_note(&t.id, &gate, true, format!("자동 연결을 멈췄습니다: {e}"));
                        return;
                    }
                    e.to_string()
                }
            },
        };
        tracing::info!(id = %t.id, error = %msg, "SSL VPN 자동 연결을 다시 시도합니다");
        agent.auto_note(&t.id, &gate, false, msg);
        tokio::select! {
            _ = tokio::time::sleep(backoff.next_delay()) => {}
            _ = gate.wake.notified() => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use engine_anyconnect::AcError;
    use engine_fortinet::FortiError;

    #[test]
    fn only_transient_engine_errors_are_retried() {
        assert!(retryable(&FortiError::Timeout("x").into()));
        assert!(!retryable(&FortiError::AuthRefused.into()));
        assert!(!retryable(&FortiError::NeedOtp(String::new()).into()));
        assert!(retryable(&anyhow::Error::new(AcError::Transient("x".into())).context("AnyConnect 연결 실패")));
        assert!(!retryable(&anyhow::Error::new(AcError::AuthRefused(String::new())).context("AnyConnect 연결 실패")));
        assert!(!retryable(&anyhow::anyhow!("저장된 비밀번호가 없습니다")));
    }

    #[test]
    fn on_off() {
        assert!(parse_on_off(Some(&"on".to_string())).unwrap());
        assert!(!parse_on_off(Some(&"off".to_string())).unwrap());
        assert!(parse_on_off(None).is_err());
    }
}
