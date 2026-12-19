//! SSE tunnel, central SSO session/ticket and client-policy models.

use serde::{Deserialize, Serialize};

use crate::*;

// ============================================================================
// SSE + HTTP Tunneling SSO Models (Server-Mediated SSO without Localhost calls)
// ============================================================================

/// Web or Native client calls Auth Server directly (`POST /oauth2/v1/tunnel/authorize`)
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TunnelAuthorizeRequest {
    pub client_id: String,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub nonce: Option<String>,
    pub state: Option<String>,
    /// Target specific Tray SSE tunnel by connection_id instead of IP matching
    #[serde(default)]
    pub connection_id: Option<String>,
    /// Target specific active master session_id (Agentless)
    #[serde(default)]
    pub session_id: Option<String>,
    /// One-time session ticket for cross-domain / app handoff
    #[serde(default)]
    pub session_ticket: Option<String>,
    /// Optional device/tunnel hint if multiple PCs share NAT IP
    pub device_id: Option<String>,
}

/// SSE Event payload pushed from Auth Server -> Tray Agent (`event: sso_request`)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelSseAuthChallenge {
    pub request_id: String,
    #[serde(default)]
    pub connection_id: Option<String>,
    pub client_id: String,
    pub client_ip: String,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub nonce: Option<String>,
}

/// Tray Agent responds to Auth Server via standard HTTP (`POST /oauth2/v1/tunnel/approve`)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelApproveRequest {
    pub request_id: String,
    #[serde(default)]
    pub connection_id: Option<String>,
    pub approved: bool,
}

// ============================================================================
// Central SSO Master Session & Cross-Domain Ticket Models (Agentless & Hybrid)
// ============================================================================

/// Central Master SSO Session record stored on Auth Server
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SsoSessionRecord {
    pub session_id: String,
    pub user_sub: String,
    pub user: UserInfo,
    /// "spa_web_login" | "tray_agent" | "direct_api"
    pub auth_channel: String,
    #[serde(default)]
    pub bound_connection_id: Option<String>,
    pub client_ip: String,
    pub user_agent: String,
    #[serde(default)]
    pub participating_clients: Vec<String>,
    pub created_at_epoch: u64,
    pub last_accessed_epoch: u64,
    pub expires_at_epoch: u64,
}

/// Request to create a one-time session ticket (`POST /oauth2/v1/session/ticket`)
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CreateSessionTicketRequest {
    pub target_client_id: Option<String>,
    pub connection_id: Option<String>,
    pub session_id: Option<String>,
}

/// Response containing short-lived one-time session ticket
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateSessionTicketResponse {
    pub session_ticket: String,
    pub session_id: Option<String>,
    pub connection_id: Option<String>,
    pub expires_in: u64,
}

/// Response returned by `GET /oauth2/v1/session/status`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionStatusResponse {
    pub authenticated: bool,
    pub session_id: Option<String>,
    pub user: Option<UserInfo>,
    pub auth_channel: Option<String>,
    pub bound_connection_id: Option<String>,
    pub expires_in: u64,
    #[serde(default)]
    pub available_apps: Vec<RegisteredSsoApp>,
    #[serde(default)]
    pub branding: Option<LoginBrandingConfig>,
}

/// Request to login directly on Auth Server SPA (`POST /oauth2/v1/session/login`)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionLoginRequest {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub redirect_uri: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub code_challenge: Option<String>,
    #[serde(default)]
    pub code_challenge_method: Option<String>,
    #[serde(default)]
    pub nonce: Option<String>,
    /// TOTP (or recovery) code when the user has MFA (`mfa.user_mode`)
    #[serde(default)]
    pub mfa_code: Option<String>,
}

/// Response returned after session login
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionLoginResponse {
    pub success: bool,
    pub session_id: String,
    pub user: UserInfo,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub redirect_uri: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    /// Set when a third-party app needs the user's approval before a code is issued: send the browser here
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consent_url: Option<String>,
}

/// Direct session-based authorization request (`POST /oauth2/v1/session/authorize`)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionAuthorizeRequest {
    pub client_id: String,
    #[serde(default)]
    pub redirect_uri: Option<String>,
    #[serde(default)]
    pub code_challenge: Option<String>,
    #[serde(default)]
    pub code_challenge_method: Option<String>,
    #[serde(default)]
    pub nonce: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub session_ticket: Option<String>,
    #[serde(default)]
    pub connection_id: Option<String>,
}

/// Client policy synchronized from Auth Server (`GET /oauth2/v1/client-policy`)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientPolicyResponse {
    pub enforce_registered_apps: bool,
    pub allowed_origins: Vec<String>,
    pub registered_client_ids: Vec<String>,
}
