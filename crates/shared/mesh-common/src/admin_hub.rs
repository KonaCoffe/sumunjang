//! Admin real-time hub models (WebSocket + SSE).

use serde::{Deserialize, Serialize};

// ============================================================================
// Admin Real-Time Hub Models (SignalR-style WebSocket Hub & SSE Fallback)
// ============================================================================

/// Real-time event broadcast from Auth Server to connected Admin UI clients
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminHubEvent {
    pub event_id: String,
    pub timestamp: String,
    /// `"lifecycle"` | `"tunnel"` | `"session"` | `"audit"` | `"security"` | `"config"` | `"apps"` | `"admins"` | `"users"`
    pub category: String,
    /// e.g. `"TUNNEL_CONNECTED"`, `"TUNNEL_DISCONNECTED"`, `"FORCE_LOGOUT"`, `"SESSION_ISSUED"`,
    /// `"SESSION_REVOKED"`, `"AUDIT_LOGGED"`, `"SECURITY_ALERT"`, `"CONFIG_UPDATED"`, `"APPS_UPDATED"`,
    /// `"ADMINS_UPDATED"`, `"USERS_SYNCED"`
    pub event_name: String,
    /// `"info"` | `"success"` | `"warning"` | `"error"`
    pub severity: String,
    /// Concise human-readable summary for live notification feed & toast
    pub summary: String,
    /// State scopes that changed: `["overview"]`, `["apps", "overview"]`, `["config", "overview"]`, `["admins"]`
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Optional structured event payload
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<serde_json::Value>,
}

/// Client-to-Server RPC Invocation sent over WebSocket Hub (`/api/admin/hub/ws`)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminClientCommand {
    #[serde(default)]
    pub invocation_id: Option<String>,
    /// `"ping"` | `"get_overview"` | `"force_logout"` | `"revoke_session"`
    pub command: String,
    #[serde(default)]
    pub args: Option<serde_json::Value>,
}

/// Request payload to revoke active Refresh Token session(s) (`POST /api/admin/sessions/revoke`)
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RevokeAdminSessionRequest {
    pub user_sub: Option<String>,
    pub client_id: Option<String>,
    pub revoke_all: Option<bool>,
}
