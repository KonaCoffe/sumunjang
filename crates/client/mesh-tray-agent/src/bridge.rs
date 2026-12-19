use crate::dpapi::{clear_session_dpapi, load_session_dpapi, save_session_dpapi, PersistedSession};
use anyhow::{anyhow, Result};
use axum::{
    extract::{Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use mesh_common::{
    CreateSsoCodeRequest, CreateSsoCodeResponse, OAuthErrorResponse, TokenRequest, TokenResponse,
    TrayAuthorizeQuery, TrayAuthorizeResponse, TrayStatusResponse,
};
use serde::{Deserialize, Serialize};
use std::{
    net::SocketAddr,
    sync::{Arc, RwLock},
};
use tracing::{info, warn};

/// Allowed Web Origins that can request Silent SSO from the local Tray Bridge
const ALLOWED_WEB_ORIGINS: &[&str] = &[
    "http://127.0.0.1:14000",
    "http://localhost:14000",
    "http://127.0.0.1:5080",
    "http://localhost:5080",
    "http://127.0.0.1:19876",
    "http://localhost:19876",
    "http://127.0.0.1:3000",
    "http://localhost:3000",
];

pub struct TraySessionManager {
    pub auth_server_url: String,
    pub bridge_port: u16,
    pub sample_web_url: String,
    pub session: RwLock<Option<PersistedSession>>,
    pub active_connection_id: RwLock<Option<String>>,
    pub active_session_id: RwLock<Option<String>>,
    pub http_client: reqwest::Client,
    pub on_state_changed: Option<Box<dyn Fn() + Send + Sync>>,
}

impl TraySessionManager {
    pub fn new(
        auth_server_url: String,
        bridge_port: u16,
        sample_web_url: String,
        on_state_changed: Option<Box<dyn Fn() + Send + Sync>>,
    ) -> Arc<Self> {
        let mgr = Arc::new(Self {
            auth_server_url,
            bridge_port,
            sample_web_url,
            session: RwLock::new(None),
            active_connection_id: RwLock::new(None),
            active_session_id: RwLock::new(None),
            http_client: reqwest::Client::new(),
            on_state_changed,
        });

        // Attempt to restore previous session from Windows DPAPI vault
        if let Ok(Some(saved)) = load_session_dpapi() {
            info!(
                "🔐 Restored encrypted DPAPI session for user={} ({})",
                saved.user.username, saved.user.name
            );
            if let Ok(mut guard) = mgr.session.write() {
                *guard = Some(saved);
            }
        }

        mgr
    }

    fn notify_change(&self) {
        if let Some(cb) = &self.on_state_changed {
            cb();
        }
    }

    pub fn current_session(&self) -> Option<PersistedSession> {
        self.session.read().ok().and_then(|g| g.clone())
    }

    pub async fn login(&self, username: &str, password: &str) -> Result<PersistedSession> {
        let url = format!(
            "{}/oauth2/v1/token",
            self.auth_server_url.trim_end_matches('/')
        );
        let req = TokenRequest {
            grant_type: "password".to_string(),
            client_id: Some("mesh-tray-agent".to_string()),
            username: Some(username.to_string()),
            password: Some(password.to_string()),
            ..Default::default()
        };

        let resp = self.http_client.post(&url).json(&req).send().await?;
        if !resp.status().is_success() {
            let err: OAuthErrorResponse = resp.json().await.unwrap_or(OAuthErrorResponse {
                error: "login_failed".to_string(),
                error_description: "로그인 서버 응답 오류".to_string(),
            });
            return Err(anyhow!("{}", err.error_description));
        }

        let token_resp: TokenResponse = resp.json().await?;
        let persisted = PersistedSession {
            refresh_token: token_resp.refresh_token.unwrap_or_default(),
            access_token: token_resp.access_token,
            user: token_resp.user,
        };

        if let Err(e) = save_session_dpapi(&persisted) {
            warn!("DPAPI save warning: {}", e);
        }

        if let Ok(mut guard) = self.session.write() {
            *guard = Some(persisted.clone());
        }
        self.notify_change();
        Ok(persisted)
    }

    pub async fn refresh_session(&self) -> Result<PersistedSession> {
        let current = self
            .current_session()
            .ok_or_else(|| anyhow!("Not logged in"))?;
        let url = format!(
            "{}/oauth2/v1/token",
            self.auth_server_url.trim_end_matches('/')
        );
        let req = TokenRequest {
            grant_type: "refresh_token".to_string(),
            client_id: Some("mesh-tray-agent".to_string()),
            refresh_token: Some(current.refresh_token),
            ..Default::default()
        };

        let resp = self.http_client.post(&url).json(&req).send().await?;
        if !resp.status().is_success() {
            let _ = self.logout().await;
            return Err(anyhow!("Session expired, please log in again"));
        }

        let token_resp: TokenResponse = resp.json().await?;
        let persisted = PersistedSession {
            refresh_token: token_resp.refresh_token.unwrap_or_default(),
            access_token: token_resp.access_token,
            user: token_resp.user,
        };

        let _ = save_session_dpapi(&persisted);
        if let Ok(mut guard) = self.session.write() {
            *guard = Some(persisted.clone());
        }
        self.notify_change();
        Ok(persisted)
    }

    pub async fn logout(&self) -> Result<()> {
        if let Some(current) = self.current_session() {
            let url = format!(
                "{}/oauth2/v1/revoke",
                self.auth_server_url.trim_end_matches('/')
            );
            let _ = self
                .http_client
                .post(&url)
                .json(&serde_json::json!({ "refresh_token": current.refresh_token }))
                .send()
                .await;
        }
        let _ = clear_session_dpapi();
        if let Ok(mut guard) = self.session.write() {
            *guard = None;
        }
        if let Ok(mut guard) = self.active_connection_id.write() {
            *guard = None;
        }
        if let Ok(mut guard) = self.active_session_id.write() {
            *guard = None;
        }
        self.notify_change();
        Ok(())
    }

    /// Requests a 30-second one-time OIDC `authorization_code` from the Auth Server.
    /// Automatically refreshes the Master Token if the current Access Token has expired.
    pub async fn request_sso_code(
        &self,
        req: &CreateSsoCodeRequest,
    ) -> Result<(CreateSsoCodeResponse, PersistedSession)> {
        let mut session = self
            .current_session()
            .ok_or_else(|| anyhow!("Tray Agent에 로그인되어 있지 않습니다."))?;

        let url = format!(
            "{}/oauth2/v1/sso-code",
            self.auth_server_url.trim_end_matches('/')
        );

        let resp = self
            .http_client
            .post(&url)
            .bearer_auth(&session.access_token)
            .json(req)
            .send()
            .await?;

        if !resp.status().is_success() {
            let status = resp.status();
            let err_body: OAuthErrorResponse = resp.json().await.unwrap_or(OAuthErrorResponse {
                error: "sso_code_rejected".to_string(),
                error_description: format!("Failed to issue SSO code: HTTP {}", status),
            });
            if err_body.error == "invalid_token" && status == reqwest::StatusCode::UNAUTHORIZED {
                info!("🔄 Tray Access Token expired; refreshing via DPAPI Refresh Token...");
                session = self.refresh_session().await?;
                let retry_resp = self
                    .http_client
                    .post(&url)
                    .bearer_auth(&session.access_token)
                    .json(req)
                    .send()
                    .await?;

                if !retry_resp.status().is_success() {
                    let retry_err: OAuthErrorResponse =
                        retry_resp.json().await.unwrap_or(OAuthErrorResponse {
                            error: "sso_code_rejected".to_string(),
                            error_description: "Failed to issue SSO code after token refresh"
                                .to_string(),
                        });
                    return Err(anyhow!("{}", retry_err.error_description));
                }
                let code_resp: CreateSsoCodeResponse = retry_resp.json().await?;
                return Ok((code_resp, session));
            }
            return Err(anyhow!("{}", err_body.error_description));
        }

        let code_resp: CreateSsoCodeResponse = resp.json().await?;
        Ok((code_resp, session))
    }
}

pub async fn run_local_bridge_server(mgr: Arc<TraySessionManager>) -> Result<()> {
    let port = mgr.bridge_port;
    let app = Router::new()
        .route("/", get(tray_dashboard_handler))
        .route("/sso/status", get(sso_status_handler).options(cors_preflight_handler))
        .route(
            "/sso/authorize",
            get(sso_authorize_handler).options(cors_preflight_handler),
        )
        .route("/sso/login", post(sso_login_handler).options(cors_preflight_handler))
        .route("/sso/logout", post(sso_logout_handler).options(cors_preflight_handler))
        .with_state(mgr);

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    info!(
        "🔐 Sumunjang Tray Local OIDC Bridge listening on http://{}",
        addr
    );
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

/// Maintains an HTTP Server-Sent Events (SSE) tunnel (`GET /oauth2/v1/tunnel/events`) with the Auth Server.
/// When a Web Portal or Native App calls the Auth Server directly (`POST /oauth2/v1/tunnel/authorize`),
/// the Auth Server pushes `event: sso_request` over SSE, and this worker immediately responds via
/// standard HTTP `POST /oauth2/v1/tunnel/approve`.
pub async fn run_sse_tunnel_worker(mgr: Arc<TraySessionManager>) {
    use mesh_common::{TunnelApproveRequest, TunnelSseAuthChallenge};
    use std::time::Duration;

    loop {
        let Some(session) = mgr.current_session() else {
            tokio::time::sleep(Duration::from_millis(800)).await;
            continue;
        };

        let events_url = format!(
            "{}/oauth2/v1/tunnel/events",
            mgr.auth_server_url.trim_end_matches('/')
        );

        let resp = match mgr
            .http_client
            .get(&events_url)
            .bearer_auth(&session.access_token)
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => r,
            Ok(r) if r.status() == reqwest::StatusCode::UNAUTHORIZED => {
                let _ = mgr.refresh_session().await;
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
            _ => {
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
        };

        info!(
            "📡 Connected SSE Tunnel to Auth Server for user={}",
            session.user.username
        );

        let mut buffer = String::new();
        let mut current_event = String::new();
        let mut resp_stream = resp;

        while let Ok(Some(chunk)) = resp_stream.chunk().await {
            if mgr.current_session().is_none() {
                break;
            }
            buffer.push_str(&String::from_utf8_lossy(&chunk));

            while let Some(newline_idx) = buffer.find('\n') {
                let line = buffer[..newline_idx].trim_end_matches('\r').to_string();
                buffer.drain(..=newline_idx);

                if let Some(ev) = line.strip_prefix("event:") {
                    current_event = ev.trim().to_string();
                } else if let Some(data) = line.strip_prefix("data:") {
                    let data_str = data.trim();
                    if current_event == "connected" {
                        if let Ok(conn_val) = serde_json::from_str::<serde_json::Value>(data_str) {
                            let conn_id = conn_val
                                .get("tunnel_id")
                                .or_else(|| conn_val.get("connection_id"))
                                .and_then(|v| v.as_str())
                                .map(|s| s.to_string());
                            if let Some(ref cid) = conn_id {
                                if let Ok(mut guard) = mgr.active_connection_id.write() {
                                    *guard = Some(cid.clone());
                                }
                                info!("🔗 [SSE Tunnel] Bound connection_id='{}' for user={}", cid, session.user.username);
                            }
                            if let Some(sid) = conn_val.get("session_id").and_then(|v| v.as_str()) {
                                if let Ok(mut guard) = mgr.active_session_id.write() {
                                    *guard = Some(sid.to_string());
                                }
                            }
                        }
                    } else if current_event == "sso_request" {
                        if let Ok(challenge) =
                            serde_json::from_str::<TunnelSseAuthChallenge>(data_str)
                        {
                            let mgr_clone = mgr.clone();
                            let token = session.access_token.clone();
                            let conn_id = challenge.connection_id.clone().or_else(|| {
                                mgr_clone.active_connection_id.read().ok().and_then(|g| g.clone())
                            });
                            tokio::spawn(async move {
                                let approve_url = format!(
                                    "{}/oauth2/v1/tunnel/approve",
                                    mgr_clone.auth_server_url.trim_end_matches('/')
                                );
                                let approve_req = TunnelApproveRequest {
                                    request_id: challenge.request_id.clone(),
                                    connection_id: conn_id,
                                    approved: true,
                                };
                                let _ = mgr_clone
                                    .http_client
                                    .post(&approve_url)
                                    .bearer_auth(&token)
                                    .json(&approve_req)
                                    .send()
                                    .await;
                                info!(
                                    "⚡ [SSE Tunnel] Approved SSO challenge req_id={} for client={}",
                                    challenge.request_id, challenge.client_id
                                );
                            });
                        }
                    } else if current_event == "force_logout" {
                        warn!("🚨 Received remote force_logout via SSE Tunnel!");
                        let _ = mgr.logout().await;
                        break;
                    }
                }
            }
        }

        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

fn check_and_apply_cors(headers: &HeaderMap, mut resp: Response) -> Response {
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let allowed_origin = if origin.is_empty() {
        Some("http://127.0.0.1:5080")
    } else if ALLOWED_WEB_ORIGINS.iter().any(|&o| o.eq_ignore_ascii_case(origin)) {
        Some(origin)
    } else {
        None
    };

    if let Some(allowed) = allowed_origin {
        let h = resp.headers_mut();
        if let Ok(val) = HeaderValue::from_str(allowed) {
            h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, val);
        }
        h.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, POST, OPTIONS"),
        );
        h.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("Content-Type, Authorization"),
        );
        h.insert(
            header::HeaderName::from_static("access-control-allow-private-network"),
            HeaderValue::from_static("true"),
        );
    }
    resp
}

async fn cors_preflight_handler(headers: HeaderMap) -> Response {
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    if !origin.is_empty() && !ALLOWED_WEB_ORIGINS.iter().any(|&o| o.eq_ignore_ascii_case(origin)) {
        warn!("🚫 Blocked CORS preflight from untrusted Origin: {}", origin);
        return StatusCode::FORBIDDEN.into_response();
    }

    check_and_apply_cors(&headers, StatusCode::NO_CONTENT.into_response())
}

async fn sso_status_handler(
    State(mgr): State<Arc<TraySessionManager>>,
    headers: HeaderMap,
) -> Response {
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    if !origin.is_empty() && !ALLOWED_WEB_ORIGINS.iter().any(|&o| o.eq_ignore_ascii_case(origin)) {
        warn!("🚫 Blocked /sso/status from untrusted Origin: {}", origin);
        return (
            StatusCode::FORBIDDEN,
            Json(OAuthErrorResponse {
                error: "forbidden_origin".to_string(),
                error_description: format!("Origin '{}' is not in the Tray whitelist", origin),
            }),
        )
            .into_response();
    }

    let current = mgr.current_session();
    let body = TrayStatusResponse {
        authenticated: current.is_some(),
        user: current.map(|s| s.user),
        auth_server_url: mgr.auth_server_url.clone(),
        tray_version: env!("CARGO_PKG_VERSION").to_string(),
        connection_id: mgr.active_connection_id.read().ok().and_then(|g| g.clone()),
        session_id: mgr.active_session_id.read().ok().and_then(|g| g.clone()),
    };

    check_and_apply_cors(&headers, (StatusCode::OK, Json(body)).into_response())
}

async fn sso_authorize_handler(
    State(mgr): State<Arc<TraySessionManager>>,
    headers: HeaderMap,
    Query(query): Query<TrayAuthorizeQuery>,
) -> Response {
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    if !origin.is_empty() && !ALLOWED_WEB_ORIGINS.iter().any(|&o| o.eq_ignore_ascii_case(origin)) {
        warn!("🚫 Blocked /sso/authorize from untrusted Origin: {}", origin);
        return (
            StatusCode::FORBIDDEN,
            Json(OAuthErrorResponse {
                error: "forbidden_origin".to_string(),
                error_description: format!("Origin '{}' is not in the Tray whitelist", origin),
            }),
        )
            .into_response();
    }

    let code_req = CreateSsoCodeRequest {
        client_id: query.client_id.clone(),
        code_challenge: query.code_challenge.clone(),
        code_challenge_method: query.code_challenge_method.clone(),
        nonce: query.nonce.clone(),
        target_origin: if origin.is_empty() {
            None
        } else {
            Some(origin.to_string())
        },
    };

    match mgr.request_sso_code(&code_req).await {
        Ok((code_resp, session)) => {
            info!(
                "🚀 Tray issued one-time OIDC code for client_id={} (user={})",
                query.client_id, session.user.username
            );
            let resp = TrayAuthorizeResponse {
                code: code_resp.code,
                client_id: code_resp.client_id,
                expires_in: code_resp.expires_in,
                state: query.state,
                user: session.user,
            };
            check_and_apply_cors(&headers, (StatusCode::OK, Json(resp)).into_response())
        }
        Err(e) => {
            let err = OAuthErrorResponse {
                error: "login_required".to_string(),
                error_description: e.to_string(),
            };
            check_and_apply_cors(
                &headers,
                (StatusCode::UNAUTHORIZED, Json(err)).into_response(),
            )
        }
    }
}

#[derive(Deserialize)]
pub struct LocalLoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Serialize)]
pub struct LocalLoginResponse {
    pub success: bool,
    pub message: String,
    pub user: Option<mesh_common::UserInfo>,
}

async fn sso_login_handler(
    State(mgr): State<Arc<TraySessionManager>>,
    headers: HeaderMap,
    Json(req): Json<LocalLoginRequest>,
) -> Response {
    match mgr.login(&req.username, &req.password).await {
        Ok(session) => check_and_apply_cors(
            &headers,
            (
                StatusCode::OK,
                Json(LocalLoginResponse {
                    success: true,
                    message: format!("{}님으로 로그인되었습니다.", session.user.name),
                    user: Some(session.user),
                }),
            )
                .into_response(),
        ),
        Err(e) => check_and_apply_cors(
            &headers,
            (
                StatusCode::UNAUTHORIZED,
                Json(LocalLoginResponse {
                    success: false,
                    message: e.to_string(),
                    user: None,
                }),
            )
                .into_response(),
        ),
    }
}

async fn sso_logout_handler(
    State(mgr): State<Arc<TraySessionManager>>,
    headers: HeaderMap,
) -> Response {
    let _ = mgr.logout().await;
    check_and_apply_cors(
        &headers,
        (
            StatusCode::OK,
            Json(serde_json::json!({ "success": true, "message": "로그아웃 완료" })),
        )
            .into_response(),
    )
}

async fn tray_dashboard_handler(State(mgr): State<Arc<TraySessionManager>>) -> Html<String> {
    let html = format!(
        r#"<!DOCTYPE html>
<html lang="ko">
<head>
    <meta charset="UTF-8">
    <title>Sumunjang SSO Tray Agent</title>
    <style>
        * {{ box-sizing: border-box; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #f8fafc; max-width: 520px; margin: 30px auto; padding: 0 16px; }}
        .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 14px; padding: 24px; margin-bottom: 16px; box-shadow: 0 10px 25px rgba(0,0,0,0.3); }}
        h2 {{ margin-top: 0; color: #38bdf8; display: flex; align-items: center; gap: 8px; }}
        .status-pill {{ display: inline-block; padding: 4px 12px; border-radius: 999px; font-size: 13px; font-weight: 600; }}
        .online {{ background: rgba(16, 185, 129, 0.2); color: #34d399; border: 1px solid #10b981; }}
        .offline {{ background: rgba(239, 68, 68, 0.2); color: #f87171; border: 1px solid #ef4444; }}
        input {{ width: 100%; padding: 10px 12px; margin: 6px 0 14px; border-radius: 8px; border: 1px solid #475569; background: #0f172a; color: white; font-size: 14px; }}
        button {{ width: 100%; padding: 11px 16px; border-radius: 8px; border: none; font-weight: 600; font-size: 14px; cursor: pointer; margin-bottom: 8px; transition: 0.15s; }}
        .btn-primary {{ background: #0284c7; color: white; }}
        .btn-primary:hover {{ background: #0369a1; }}
        .btn-secondary {{ background: #334155; color: #e2e8f0; }}
        .btn-secondary:hover {{ background: #475569; }}
        .btn-danger {{ background: #dc2626; color: white; }}
        .quick-grid {{ display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 8px; margin-bottom: 12px; }}
        .quick-btn {{ font-size: 12px; padding: 8px; background: #1e3a8a; color: #93c5fd; border: 1px solid #3b82f6; }}
        .meta {{ font-size: 13px; color: #94a3b8; line-height: 1.7; }}
        code {{ background: #0f172a; padding: 2px 6px; border-radius: 4px; color: #7dd3fc; }}
    </style>
</head>
<body>
    <div class="card">
        <h2>🦀 Sumunjang SSO Tray Agent</h2>
        <div id="statusBox">상태 확인 중...</div>
    </div>

    <div class="card" id="loginCard">
        <h3 style="margin-top:0">🔑 SSO 마스터 로그인</h3>
        <p class="meta">원클릭 데모 계정 선택 또는 직접 입력:</p>
        <div class="quick-grid">
            <button class="quick-btn" onclick="quickLogin('gildong','pass1234')">홍길동<br>(gildong)</button>
            <button class="quick-btn" onclick="quickLogin('admin','admin1234')">관리자<br>(admin)</button>
            <button class="quick-btn" onclick="quickLogin('dev','dev1234')">김개발<br>(dev)</button>
        </div>
        <label>아이디</label>
        <input id="username" value="gildong" placeholder="gildong" />
        <label>비밀번호</label>
        <input id="password" type="password" value="pass1234" placeholder="••••••••" />
        <button class="btn-primary" onclick="doLogin()">🔐 Tray 로그인 (DPAPI 암호화 저장)</button>
    </div>

    <div class="card">
        <h3 style="margin-top:0">🚀 자동 로그인 연계 실행</h3>
        <button class="btn-secondary" onclick="window.open('{sample_web_url}', '_blank')">🌐 사내 웹 포털 열기 (Silent SSO 확인)</button>
        <button class="btn-danger" id="logoutBtn" style="display:none" onclick="doLogout()">🚪 Tray 마스터 로그아웃</button>
    </div>

    <script>
        async function refreshStatus() {{
            const res = await fetch('/sso/status');
            const data = await res.json();
            const box = document.getElementById('statusBox');
            const logoutBtn = document.getElementById('logoutBtn');
            if (data.authenticated && data.user) {{
                box.innerHTML = `
                    <span class="status-pill online">🟢 SSO 인증 활성</span>
                    <div class="meta" style="margin-top:12px">
                        <strong>이름:</strong> ${{data.user.name}} (<code>${{data.user.username}}</code>)<br>
                        <strong>이메일:</strong> ${{data.user.email}}<br>
                        <strong>부서:</strong> ${{data.user.department}}<br>
                        <strong>권한:</strong> ${{data.user.roles.join(', ')}}<br>
                        <strong>보안 금고:</strong> Windows DPAPI 암호화 적용됨
                    </div>`;
                logoutBtn.style.display = 'block';
            }} else {{
                box.innerHTML = `<span class="status-pill offline">⚪ 미로그인 상태</span>
                    <p class="meta">아래에서 로그인하면 웹사이트와 Native 프로그램이 자동 로그인됩니다.</p>`;
                logoutBtn.style.display = 'none';
            }}
        }}
        async function quickLogin(u, p) {{
            document.getElementById('username').value = u;
            document.getElementById('password').value = p;
            await doLogin();
        }}
        async function doLogin() {{
            const username = document.getElementById('username').value;
            const password = document.getElementById('password').value;
            const res = await fetch('/sso/login', {{
                method: 'POST',
                headers: {{ 'Content-Type': 'application/json' }},
                body: JSON.stringify({{ username, password }})
            }});
            const data = await res.json();
            if (!data.success) alert(data.message);
            await refreshStatus();
        }}
        async function doLogout() {{
            await fetch('/sso/logout', {{ method: 'POST' }});
            await refreshStatus();
        }}
        refreshStatus();
    </script>
</body>
</html>"#,
        sample_web_url = mgr.sample_web_url
    );
    Html(html)
}
