//! `mesh-agent`(특권 서비스)와의 로컬 IPC. 형식과 명령은 `mesh_agent::ipc`를 그대로 쓴다.
//!
//! - macOS: Unix socket `/var/run/sumunjang.sock`(root:admin 0660)
//! - Windows: named pipe `\\.\pipe\sumunjang`
//!
//! 앱은 경로·DNS·방화벽을 직접 바꾸지 않는다. 모든 특권 작업은 이 링크로 agent에 부탁한다.

use async_trait::async_trait;
pub use mesh_agent::ipc::{Request, Response};
use std::time::Duration;

const CALL_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum LinkError {
    /// 서비스가 없거나 꺼져 있거나 권한이 없다.
    #[error("Sumunjang 서비스에 연결할 수 없습니다: {0}")]
    Unavailable(String),
    /// 서비스가 요청을 거절했다.
    #[error("{0}")]
    Agent(String),
    #[error("Sumunjang 서비스가 응답하지 않습니다")]
    Timeout,
}

/// agent에 요청 하나를 보내고 `data`를 받는다. OS별 연결은 구현 뒤에 숨긴다.
#[async_trait]
pub trait AgentLink: Send + Sync {
    async fn call(&self, req: Request) -> Result<serde_json::Value, LinkError>;
}

fn into_result(r: Response) -> Result<serde_json::Value, LinkError> {
    if r.ok {
        Ok(r.data.unwrap_or(serde_json::Value::Null))
    } else {
        Err(LinkError::Agent(r.error.unwrap_or_else(|| "알 수 없는 오류".into())))
    }
}

/// 이 OS의 agent 링크.
pub struct NativeLink {
    #[cfg(unix)]
    path: String,
}

impl NativeLink {
    /// macOS는 `SUMUNJANG_AGENT_SOCKET`(개발용)으로 소켓 경로를 바꿀 수 있다.
    pub fn new() -> Self {
        Self {
            #[cfg(unix)]
            path: std::env::var("SUMUNJANG_AGENT_SOCKET").unwrap_or_else(|_| mesh_agent::ipc::SOCKET_PATH.to_string()),
        }
    }

    #[cfg(unix)]
    pub fn with_path(path: impl Into<String>) -> Self {
        Self { path: path.into() }
    }
}

impl Default for NativeLink {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl AgentLink for NativeLink {
    async fn call(&self, req: Request) -> Result<serde_json::Value, LinkError> {
        let fut = async {
            #[cfg(unix)]
            let stream = mesh_agent::ipc::unix::connect(&self.path)
                .await
                .map_err(|e| LinkError::Unavailable(format!("{}: {e}", self.path)))?;
            #[cfg(windows)]
            let stream = mesh_agent::ipc::pipe::connect().await.map_err(|e| LinkError::Unavailable(e.to_string()))?;
            mesh_agent::ipc::call(stream, &req).await.map_err(|e| LinkError::Unavailable(e.to_string()))
        };
        match tokio::time::timeout(CALL_TIMEOUT, fut).await {
            Ok(r) => into_result(r?),
            Err(_) => Err(LinkError::Timeout),
        }
    }
}

/// 시험·화면 개발용 가짜 agent(`SUMUNJANG_FAKE_AGENT=1`). 상태를 메모리에 둔다.
#[derive(Default)]
pub struct FakeLink {
    state: std::sync::Mutex<FakeState>,
}

#[derive(Default)]
struct FakeState {
    registered: bool,
    connected: bool,
    name: String,
    user_routes: Vec<serde_json::Value>,
    remote_host: Option<mesh_agent::agent::remote_host::HostConfig>,
    remote_sso: bool,
}

#[async_trait]
impl AgentLink for FakeLink {
    async fn call(&self, req: Request) -> Result<serde_json::Value, LinkError> {
        let mut s = self.state.lock().unwrap();
        let status = |s: &FakeState| {
            let phase = match (s.registered, s.connected) {
                (false, _) => "logged_out",
                (true, false) => "disconnected",
                (true, true) => "connected",
            };
            serde_json::json!({
                "phase": phase, "server_url": "", "device_id": if s.registered { "dev-fake" } else { "" },
                "name": s.name, "addresses": if s.registered { serde_json::json!(["100.64.0.12/32"]) } else { serde_json::json!([]) },
                "last_error": null, "engine": null,
            })
        };
        match req {
            Request::Status => Ok(status(&s)),
            Request::Desk => Ok(serde_json::json!({ "generation": 1, "device_id": "dev-fake", "targets": [] })),
            Request::Login { token, hostname } => {
                if token.is_empty() {
                    return Err(LinkError::Agent("토큰이 비어 있습니다".into()));
                }
                s.registered = true;
                s.connected = true;
                s.name = hostname.unwrap_or_else(|| "fake-device".into());
                Ok(status(&s))
            }
            Request::Connect if !s.registered => Err(LinkError::Agent("먼저 로그인하세요".into())),
            Request::Connect => {
                s.connected = true;
                Ok(serde_json::json!({}))
            }
            Request::Disconnect => {
                s.connected = false;
                Ok(serde_json::json!({}))
            }
            Request::Logout => {
                *s = FakeState::default();
                Ok(serde_json::json!({}))
            }
            Request::Routes => Ok(serde_json::json!({ "routes": [], "pending": [], "egress": [] })),
            Request::Whereis { ip } => Ok(serde_json::json!({ "destination": { "kind": "direct" }, "ip": ip })),
            // 표준 WireGuard(phase 9)는 아직 앱 화면이 없다. 가짜 agent는 빈 목록만 준다.
            Request::WgList => Ok(serde_json::json!({ "items": [] })),
            Request::WgImport { .. } | Request::WgConnect { .. } | Request::WgDisconnect { .. } | Request::WgRemove { .. } => {
                Err(LinkError::Agent("가짜 agent는 WireGuard 설정을 다루지 않습니다".into()))
            }
            Request::FortiList => Ok(serde_json::json!({ "items": [] })),
            Request::FortiImport { .. } | Request::FortiConnect { .. } | Request::FortiDisconnect { .. } | Request::FortiRemove { .. } | Request::FortiSetAuto { .. } => {
                Err(LinkError::Agent("가짜 agent는 FortiGate 프로필을 다루지 않습니다".into()))
            }
            Request::AnyConnect(_) => Err(LinkError::Agent("가짜 agent는 AnyConnect 프로필을 다루지 않습니다".into())),
            Request::Axgate { .. } => Err(LinkError::Agent("가짜 agent는 AXGate 프로필을 다루지 않습니다".into())),
            Request::Tailscale { op: mesh_agent::agent::tailscale::TsOp::List } => Ok(serde_json::json!({ "items": [] })),
            Request::Tailscale { .. } => Err(LinkError::Agent("가짜 agent는 Tailscale 프로필을 다루지 않습니다".into())),
            Request::UserRoutes { op } => {
                use mesh_agent::agent::user_routes::UrOp;
                match op {
                    UrOp::List => {}
                    UrOp::Put { prefix, via, old_prefix, enabled } => {
                        let key = old_prefix.unwrap_or_else(|| prefix.clone());
                        let was = s.user_routes.iter().find(|r| r["prefix"] == key.as_str() || r["prefix"] == prefix.as_str()).and_then(|r| r["enabled"].as_bool());
                        let enabled = enabled.or(was).unwrap_or(true);
                        s.user_routes.retain(|r| r["prefix"] != key.as_str() && r["prefix"] != prefix.as_str());
                        s.user_routes.push(serde_json::json!({ "prefix": prefix, "via": via, "enabled": enabled, "active": enabled && via == "direct" }));
                    }
                    UrOp::Remove { prefix } => s.user_routes.retain(|r| r["prefix"] != prefix.as_str()),
                    UrOp::Claim { .. } => {}
                    UrOp::Replace { items } => {
                        s.user_routes = items
                            .into_iter()
                            .map(|r| serde_json::json!({ "prefix": r.prefix, "via": r.via, "enabled": r.enabled, "active": r.enabled && r.via == "direct" }))
                            .collect();
                    }
                }
                Ok(serde_json::json!({ "items": s.user_routes }))
            }
            Request::RemoteHost { op } => {
                use mesh_agent::agent::remote_host::{HostConfig, RhOp, DEFAULT_PORT};
                match op {
                    RhOp::Status => {}
                    RhOp::Enable { owner, port, password, windows_password } => {
                        let old = s.remote_host.take();
                        let port = port.or(old.as_ref().map(|o| o.port)).unwrap_or(DEFAULT_PORT);
                        let has_password = !windows_password && (password.is_some() || old.is_some_and(|o| o.has_password));
                        s.remote_host = Some(HostConfig { owner, port, has_password, host_key: String::new() });
                    }
                    RhOp::Disable => (s.remote_host, s.remote_sso) = (None, false),
                    RhOp::SetSso { enabled } => s.remote_sso = enabled,
                    RhOp::Forget { .. } => {}
                    RhOp::SsoCheck { .. } | RhOp::SsoTrust { .. } | RhOp::SsoAlive { .. } => {
                        return Err(LinkError::Agent("원격 호스트만 부르는 요청입니다".into()));
                    }
                }
                Ok(match &s.remote_host {
                    Some(c) => serde_json::json!({ "state": "running", "port": c.port, "owner": c.owner, "has_password": c.has_password, "sso": { "enabled": s.remote_sso, "trusted": [], "active": [] } }),
                    None => serde_json::json!({ "state": "not_installed", "port": DEFAULT_PORT, "owner": null, "has_password": false, "sso": null }),
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mesh_agent::ipc::{serve_conn, Handler, Role};
    use std::sync::Arc;

    /// 진짜 agent 핸들러 대신, 받은 요청을 기록하고 정해진 응답을 주는 핸들러.
    struct Recorder(std::sync::Mutex<Vec<Request>>);
    #[async_trait]
    impl Handler for Recorder {
        async fn handle(&self, req: Request) -> Response {
            self.0.lock().unwrap().push(req.clone());
            match req {
                Request::Status => Response::ok(serde_json::json!({"phase": "connected"})),
                Request::Connect => Response::err("어댑터를 만들 수 없습니다"),
                _ => Response::ok(serde_json::json!({})),
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn native_link_over_unix_socket() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let rec = Arc::new(Recorder(Default::default()));
        let h: Arc<dyn Handler> = rec.clone();
        tokio::spawn(async move {
            loop {
                let (s, _) = listener.accept().await.unwrap();
                tokio::spawn(serve_conn(s, Role::Admin, h.clone()));
            }
        });
        let link = NativeLink::with_path(path.to_string_lossy());
        assert_eq!(link.call(Request::Status).await.unwrap()["phase"], "connected");
        assert_eq!(link.call(Request::Connect).await, Err(LinkError::Agent("어댑터를 만들 수 없습니다".into())));
        link.call(Request::Login { token: "tok".into(), hostname: Some("my-mac".into()) }).await.unwrap();
        let seen = rec.0.lock().unwrap().clone();
        assert_eq!(seen[2], Request::Login { token: "tok".into(), hostname: Some("my-mac".into()) });
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn native_link_reports_missing_service() {
        let link = NativeLink::with_path("/nonexistent/sumunjang.sock");
        assert!(matches!(link.call(Request::Status).await, Err(LinkError::Unavailable(_))));
    }

    #[tokio::test]
    async fn viewer_role_cannot_connect() {
        // 권한이 낮은 연결이면 agent가 거절하고, 링크는 그 문구를 그대로 돌려준다.
        let (client, server) = tokio::io::duplex(4096);
        tokio::spawn(serve_conn(server, Role::Viewer, Arc::new(Recorder(Default::default()))));
        let r = mesh_agent::ipc::call(client, &Request::Connect).await.unwrap();
        assert!(matches!(into_result(r), Err(LinkError::Agent(m)) if m.contains("권한")));
    }

    #[tokio::test]
    async fn fake_link_flow() {
        let f = FakeLink::default();
        assert_eq!(f.call(Request::Status).await.unwrap()["phase"], "logged_out");
        assert!(f.call(Request::Connect).await.is_err());
        let st = f.call(Request::Login { token: "t".into(), hostname: Some("a".into()) }).await.unwrap();
        assert_eq!((st["phase"].as_str(), st["name"].as_str()), (Some("connected"), Some("a")));
        f.call(Request::Disconnect).await.unwrap();
        assert_eq!(f.call(Request::Status).await.unwrap()["phase"], "disconnected");
        f.call(Request::Logout).await.unwrap();
        assert_eq!(f.call(Request::Status).await.unwrap()["phase"], "logged_out");
    }
}
