pub mod db_drivers;
mod dynamic_db;
mod auth_engine;
mod admin;
mod hub;
mod diagnostics;
mod config_api;
mod authorize;
mod session;
mod token;
mod login_guard;
mod mfa;
mod store;
mod durable_store;
mod tunnels;
mod ldap_auth;
mod sessions;
mod idp;
mod saml_xml;
mod saml;
mod scim;
mod access_policy;
mod tenants;
mod password_reset;
mod keys;
mod user_mfa;
mod password_policy;
mod saml_enc;
mod consent;
mod risk;
mod metrics;
mod otel;
mod kerberos;
mod self_service;
mod introspect;
mod device;
mod par;
mod mailer;
mod user_admin;

use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        ConnectInfo, Path, Query, State,
    },
    http::{header, HeaderMap, StatusCode},
    response::{
        sse::{Event, KeepAlive, Sse},
        Html, IntoResponse, Redirect, Response,
    },
    routing::{get, post, put},
    Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chrono::Utc;
use dashmap::DashMap;
use dynamic_db::{hmac_signing_algorithms, DynamicDatabaseEngine, UserSyncPushRequest};
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use mesh_common::{
    compute_hash_bytes, compute_s256_challenge, generate_pkce_pair, verify_pkce,
    AdminAccountRecord, AdminHubEvent, AdminNotificationPrefs,
    ClientPolicyResponse, CreateSessionTicketRequest, CreateSessionTicketResponse,
    CreateSsoCodeRequest, CreateSsoCodeResponse, IssueSsoAppKeyRequest, JwkKey, JwksDocument,
    JwtClaims, LoginBrandingConfig, OAuthErrorResponse, OidcDiscoveryDocument, RegisteredSsoApp,
    RevokeAdminSessionRequest, SessionAuthorizeRequest, SessionLoginRequest, SessionLoginResponse,
    SessionStatusResponse, SsoSessionRecord, SsoServerConfig, TokenRequest, TokenResponse,
    TrayAuthorizeResponse, TunnelApproveRequest, TunnelAuthorizeRequest, TunnelSseAuthChallenge,
    UserInfo, DEFAULT_AUTH_SERVER_PORT,
};
use p256::{
    ecdsa::SigningKey,
    pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    convert::Infallible,
    net::SocketAddr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use futures_util::{SinkExt, StreamExt};
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio_stream::wrappers::UnboundedReceiverStream;
use tower_http::cors::{AllowOrigin, Any, CorsLayer};
use tracing::{info, warn};
use uuid::Uuid;

use auth_engine::*;
use admin::*;
use hub::*;
use diagnostics::*;
use config_api::*;
use authorize::*;
use session::*;
use token::*;
use login_guard::*;
use mfa::*;
use store::*;
use ldap_auth::*;
use sessions::*;
use idp::*;
use saml::*;
use scim::*;
use access_policy::test_access_handler;
use saml_xml::SamlKeys;
use password_reset::*;
use keys::*;
use user_mfa::*;
use password_policy::*;
use self_service::{forget_my_device_handler, my_activity_handler, my_devices_handler, my_sessions_handler, revoke_my_session_handler, revoke_other_sessions_handler};
use introspect::introspect_handler;
use par::par_handler;
use device::{device_authorization_handler, device_decision_handler, device_info_handler};
use metrics::{metrics_handler, observability_mw};
use risk::{risk_history_handler, risk_reset_handler, test_risk_handler};
use consent::{consent_decision_handler, consent_info_handler, list_consents_handler, revoke_consent_handler};

/// 사용자용 SSO 화면(`/sso/*`) 묶음. 생성물이다: `web/sso`에서 `npm run build`로 만든다.
/// 관리 화면은 들어 있지 않다(관리는 웹 콘솔 `web/console`이 맡는다).
const SSO_UI_HTML: &str = include_str!("sso_ui.html");

/// Seconds since the record was created (records carry epoch timestamps so they can live in Redis).
fn age_since(created_at_epoch: u64) -> u64 {
    now_epoch().saturating_sub(created_at_epoch)
}

#[derive(Clone, Serialize, Deserialize)]
struct RefreshTokenRecord {
    user_sub: String,
    client_id: String,
    created_at_epoch: u64,
    /// Master session this token family belongs to (feeds the `sid` claim); `None` for password-grant logins
    #[serde(default)]
    session_id: Option<String>,
}

impl RefreshTokenRecord {
    fn age_secs(&self) -> u64 {
        age_since(self.created_at_epoch)
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct AuthorizationCodeRecord {
    user_sub: String,
    client_id: String,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    nonce: Option<String>,
    ttl_secs: u64,
    created_at_epoch: u64,
    /// Master session the code was issued from (feeds the `sid` claim)
    #[serde(default)]
    session_id: Option<String>,
}

impl AuthorizationCodeRecord {
    fn age_secs(&self) -> u64 {
        age_since(self.created_at_epoch)
    }
}

#[allow(dead_code)]
#[derive(Clone, Serialize, Deserialize)]
struct SessionTicketRecord {
    ticket: String,
    session_id: Option<String>,
    connection_id: Option<String>,
    user_sub: String,
    target_client_id: Option<String>,
    ttl_secs: u64,
    created_at_epoch: u64,
}

impl SessionTicketRecord {
    fn age_secs(&self) -> u64 {
        age_since(self.created_at_epoch)
    }
}

/// Represents an active HTTP SSE Tunnel from a user's Tray Agent to the Auth Server
#[derive(Clone)]
struct ActiveSseTunnel {
    tunnel_id: String,
    user_sub: String,
    client_ip: String,
    tx: mpsc::UnboundedSender<Event>,
}

struct PendingTunnelAuth {
    user_sub: String,
    approve_tx: oneshot::Sender<bool>,
}

struct AppState {
    issuer: String,
    local_base_url: String,
    /// Unique identifier for this server boot instance (used to detect server stop & restart on reconnect)
    server_boot_id: String,
    started_at_iso: String,
    /// Self-issuance ES256 key pair
    /// Active + retired keys (rotation); sign with `keys.signing()`, verify with `keys.verify()`
    keys: KeyRing,
    metrics: metrics::Metrics,
    tracer: otel::Tracer,
    /// `true` when the key ring is backed by `--key-dir` (rotation survives restarts)
    keys_persistent: bool,
    /// Built-in External IdP simulator ES256 key pair (for demonstrating External Auth Server JWT Relay)
    ext_kid: String,
    ext_encoding_key: EncodingKey,
    ext_decoding_key: DecodingKey,
    ext_jwk_key: JwkKey,
    /// Dynamic SQL, Admin DB & App Registry Engine (`sso-config.json`)
    db: DynamicDatabaseEngine,
    http_client: reqwest::Client,
    sse_tunnels: DashMap<String, ActiveSseTunnel>,
    pending_tunnel_reqs: DashMap<String, PendingTunnelAuth>,
    login_guard: LoginGuard,
    /// Sessions, one-time tickets/codes and refresh tokens (memory or Redis)
    store: Arc<SessionStore>,
    /// SAML IdP signing key/cert (created lazily when SAML is first used)
    saml_keys: std::sync::RwLock<Option<Arc<SamlKeys>>>,
    saml_key_dir: std::path::PathBuf,
    saml_key_gen: tokio::sync::Mutex<()>,
    /// Broadcast channel for pushing real-time events to Admin UI clients (WebSocket Hub & SSE Fallback)
    admin_hub_tx: broadcast::Sender<AdminHubEvent>,
    active_admin_hub_clients: AtomicUsize,
    /// Set when a tenant is removed at runtime: this instance's background loops end
    stopped: std::sync::atomic::AtomicBool,
    /// 통합 서버의 하나뿐인 로그인 화면(예: `/login`). 있으면 `/sso/login`은 질의를 그대로 붙여 이리로 넘긴다.
    login_page: Option<String>,
}

impl AppState {
    fn emit_admin_event(&self, event: AdminHubEvent) {
        let _ = self.admin_hub_tx.send(event);
    }
}

fn load_or_generate_es256_keypair(
    prefix: &str,
    key_dir: Option<&std::path::Path>,
) -> anyhow::Result<(String, EncodingKey, DecodingKey, JwkKey)> {
    let secret_key = if let Some(dir) = key_dir {
        let _ = std::fs::create_dir_all(dir);
        let pem_path = dir.join(format!("{}.pem", prefix));
        if pem_path.exists() {
            if let Ok(pem_str) = std::fs::read_to_string(&pem_path) {
                if let Ok(sk) = p256::SecretKey::from_pkcs8_pem(&pem_str) {
                    sk
                } else {
                    let signing_key = SigningKey::random(&mut rand::thread_rng());
                    let sk = p256::SecretKey::from(&signing_key);
                    if let Ok(pem) = sk.to_pkcs8_pem(LineEnding::LF) {
                        let _ = write_private_key_file(&pem_path, pem.as_str());
                    }
                    sk
                }
            } else {
                let signing_key = SigningKey::random(&mut rand::thread_rng());
                p256::SecretKey::from(&signing_key)
            }
        } else {
            let signing_key = SigningKey::random(&mut rand::thread_rng());
            let sk = p256::SecretKey::from(&signing_key);
            if let Ok(pem) = sk.to_pkcs8_pem(LineEnding::LF) {
                let _ = write_private_key_file(&pem_path, pem.as_str());
            }
            sk
        }
    } else {
        let signing_key = SigningKey::random(&mut rand::thread_rng());
        p256::SecretKey::from(&signing_key)
    };

    keys::derive_material(prefix, &secret_key)
}

fn write_private_key_file(path: &std::path::Path, content: &str) -> std::io::Result<()> {
    std::fs::write(path, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn find_cli_opt(args: &[String], flag_long: &str, flag_short: Option<&str>) -> Option<String> {
    let eq_prefix = format!("{}=", flag_long);
    for (i, arg) in args.iter().enumerate().skip(1) {
        if arg == flag_long || flag_short.map_or(false, |s| arg == s) {
            if let Some(val) = args.get(i + 1) {
                if !val.starts_with('-') {
                    return Some(val.clone());
                }
            }
        } else if let Some(val) = arg.strip_prefix(&eq_prefix) {
            return Some(val.to_string());
        }
    }
    None
}

fn print_usage() {
    println!(
        "Sumunjang OIDC + JWT Auth Server v{}\n\n\
         USAGE:\n  \
           sumunjang-auth-server [OPTIONS]\n\n\
         OPTIONS:\n  \
           -p, --port <PORT>          Listen port (env: SUMUNJANG_SSO_PORT, default: 4000)\n  \
               --host <IP>            Bind IP address (env: SUMUNJANG_SSO_HOST, default: 0.0.0.0 on Linux)\n  \
           -c, --config <PATH>        Path to sso-config.json (env: SSO_CONFIG_PATH)\n  \
               --db-path <PATH>       Path to persistent SQLite DB file (env: SSO_DB_PATH)\n  \
               --key-dir <DIR>        Directory to persist ES256 signing keys (env: SSO_KEY_DIR)\n  \
               --issuer <URL>         External OIDC Issuer URL (env: SUMUNJANG_SSO_ISSUER_URL)\n  \
           -V, --version              Print version info\n  \
               --help                 Print this help message\n\n\
         There is no admin web UI in this binary: manage it with /api/admin/* (or use the sumunjang-server web console).",
        env!("CARGO_PKG_VERSION")
    );
}

/// Multi-tenant shutdown: the tenant list can change at runtime, so ask the registry for the live states.
async fn shutdown_signal_dynamic(reg: Arc<tenants::Registry>) {
    shutdown_signal(Vec::new()).await;
    for state in reg.states() {
        state.db.checkpoint_on_shutdown();
    }
}

async fn shutdown_signal(states: Vec<Arc<AppState>>) {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {
            info!("🛑 Received SIGINT (Ctrl+C), initiating graceful shutdown...");
        },
        _ = terminate => {
            info!("🛑 Received SIGTERM, initiating graceful shutdown...");
        },
    }

    for state in &states {
        state.db.checkpoint_on_shutdown();
    }
}

/// Everything one SSO instance (or tenant) needs to start.
struct InstanceSpec {
    port: u16,
    issuer: Option<String>,
    config_path: Option<std::path::PathBuf>,
    db_path: Option<String>,
    key_dir: Option<std::path::PathBuf>,
    /// Set in multi-tenant mode; isolates shared-store keys (`<prefix><tenant>:`)
    tenant_id: Option<String>,
    /// Base URL this instance uses to call its own built-in endpoints (default `http://127.0.0.1:<port>`)
    local_base_url: Option<String>,
    /// Initial admin password supplied by the caller (platform API); it wins over the environment and is never printed
    admin_password: Option<String>,
    login_page: Option<String>,
    /// SQLite file for refresh tokens / directory users when the session store is memory (survives restarts)
    durable_db: Option<std::path::PathBuf>,
}

/// Loads keys, config/DB and the session store for one instance and builds its router.
async fn build_instance(spec: InstanceSpec) -> anyhow::Result<(Arc<AppState>, Router)> {
    let InstanceSpec { port, issuer, config_path: cli_config, db_path: cli_db_path, key_dir: cli_key_dir, tenant_id, local_base_url, admin_password, login_page, durable_db } = spec;
    let local_base_url = local_base_url.unwrap_or_else(|| format!("http://127.0.0.1:{}", port));
    let issuer = issuer
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| local_base_url.clone());
    register_own_origin(&issuer);
    register_own_origin(&local_base_url);

    // 1. Self-Issuance ES256 Key Pair
    let keys = KeyRing::load("sumunjang-self-es256", cli_key_dir.as_deref())?;
    let keys_persistent = cli_key_dir.is_some();
    let kid = keys.signing().kid.clone();
    // 2. External Auth Server (Relay) ES256 Key Pair
    let (ext_kid, ext_encoding_key, ext_decoding_key, ext_jwk_key) =
        load_or_generate_es256_keypair("ext-idp-relay-es256", cli_key_dir.as_deref())?;

    let db = DynamicDatabaseEngine::init_with_options(cli_config, cli_db_path)?;
    db.ensure_signing_secrets()?;
    // Never leave the public default `admin`/`admin` account in place (set SUMUNJANG_SSO_INSECURE_DEFAULT_ADMIN=1
    // for throw-away dev/test instances only).
    if let Some(pw) = admin_password.as_deref() {
        db.ensure_bootstrap_admin(Some(pw))?;
    } else if std::env::var("SUMUNJANG_SSO_INSECURE_DEFAULT_ADMIN").map(|v| v == "1").unwrap_or(false) {
        warn!("⚠️ SUMUNJANG_SSO_INSECURE_DEFAULT_ADMIN=1: the admin account keeps the public default password 'admin'");
    } else if let Some(b) = db.ensure_bootstrap_admin(std::env::var("SUMUNJANG_SSO_BOOTSTRAP_ADMIN_PASSWORD").ok().as_deref())? {
        let tenant = tenant_id.as_deref().map(|t| format!("[tenant {}] ", t)).unwrap_or_default();
        println!("\n==================================================================");
        match &b.password {
            Some(pw) => println!(" {}INITIAL ADMIN '{}' PASSWORD (shown once): {}", tenant, b.username, pw),
            None => println!(" {}INITIAL ADMIN '{}' uses SUMUNJANG_SSO_BOOTSTRAP_ADMIN_PASSWORD", tenant, b.username),
        }
        println!(" Sign in to the gateway login page (https://<gateway>/) as '{}'; you must change it at first login.", b.username);
        println!("==================================================================\n");
    }
    let metrics = metrics::Metrics::new(tenant_id.as_deref());
    {
        let counter = metrics.audit_events.clone();
        db.set_audit_hook(move |ev| metrics::Metrics::count_audit_event(&counter, ev));
    }
    let store = Arc::new(SessionStore::from_config(&db.current_config().session_store, tenant_id.as_deref(), durable_db.as_deref()).await?);
    info!("🧰 Session store backend: {}", store.backend_name());
    {
        let sc = db.current_config().session_store.clone();
        if sc.share_user_state {
            anyhow::ensure!(store.is_shared(), "session_store.share_user_state needs session_store.backend = 'redis'");
            let client = store::redis_client(&sc)?;
            let shared = Arc::new(dynamic_db::SharedState::new(client, store::key_prefix(&sc, tenant_id.as_deref())));
            db.enable_shared_state(shared)?;
        }
    }
    let (admin_hub_tx, _) = broadcast::channel::<AdminHubEvent>(512);
    db.set_hub_sender(admin_hub_tx.clone());

    let server_boot_id = format!("boot_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let started_at_iso = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();

    let tracer = otel::Tracer::new(metrics.trace_spans.clone());
    let state = Arc::new(AppState {
        issuer: issuer.clone(),
        local_base_url,
        server_boot_id,
        started_at_iso,
        keys,
        metrics,
        tracer,
        keys_persistent,
        ext_kid: ext_kid.clone(),
        ext_encoding_key,
        ext_decoding_key,
        ext_jwk_key,
        db,
        http_client: reqwest::Client::new(),
        sse_tunnels: DashMap::new(),
        pending_tunnel_reqs: DashMap::new(),
        login_guard: LoginGuard::new(Arc::clone(&store)),
        store,
        saml_keys: std::sync::RwLock::new(None),
        saml_key_gen: tokio::sync::Mutex::new(()),
        saml_key_dir: cli_key_dir.clone().unwrap_or_else(|| std::path::PathBuf::from("keys")),
        admin_hub_tx,
        active_admin_hub_clients: AtomicUsize::new(0),
        stopped: std::sync::atomic::AtomicBool::new(false),
        login_page,
    });

    otel::spawn_exporter(&state, tenant_id.clone());

    // Audit retention: purge old rows hourly (no-op while `audit.retention_days` is 0).
    {
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            loop {
                if st.stopped.load(std::sync::atomic::Ordering::Relaxed) {
                    break;
                }
                let s2 = Arc::clone(&st);
                if let Ok(n) = tokio::task::spawn_blocking(move || s2.db.purge_old_audit_logs()).await {
                    if n > 0 {
                        tracing::info!("audit retention: purged {} rows", n);
                    }
                }
                // wake up every minute so a removed tenant's task ends promptly
                for _ in 0..60 {
                    if st.stopped.load(std::sync::atomic::Ordering::Relaxed) {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                }
            }
        });
    }

    // Cluster mode (Redis): receive events/approvals routed to this instance.
    if state.store.is_shared() {
        tokio::spawn(tunnels::run_node_subscriber(Arc::clone(&state)));
    }

    // CORS: only origins registered on an enabled SSO app (`allowed_origins`) get CORS headers.
    // The Admin UI is same-origin and needs none. Re-read per request so config edits apply live.
    let cors_state = Arc::clone(&state);
    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::predicate(move |origin, _parts| {
            let Ok(origin) = origin.to_str() else {
                return false;
            };
            let origin = origin.trim_end_matches('/');
            cors_state
                .db
                .current_config()
                .registered_apps
                .iter()
                .filter(|app| app.enabled)
                .flat_map(|app| app.allowed_origins.iter())
                .any(|o| o.trim().trim_end_matches('/').eq_ignore_ascii_case(origin))
        }))
        .allow_methods(Any)
        .allow_headers(Any);

    // Admin-only routes: a single middleware enforces an admin console token.
    // Account management, config writes, SQL console and bulk user sync need the SUPER_ADMIN role.
    let super_only = || axum::middleware::from_fn_with_state(Arc::clone(&state), require_super_admin_mw);

    let admin_routes = Router::new()
        .route(
            "/oauth2/v1/tunnel/force-logout",
            post(tunnel_force_logout_handler),
        )
        .route("/api/admin/me", get(admin_me_handler))
        .route(
            "/api/admin/me/notification-prefs",
            get(get_my_notification_prefs_handler).put(update_my_notification_prefs_handler),
        )
        .route("/api/admin/overview", get(admin_overview_handler))
        .route("/api/admin/sessions/revoke", post(admin_revoke_session_handler))
        // 관리자 = 계정 테이블에서 관리자 역할이 있는 사용자(dynamic_db/accounts.rs)
        .route("/api/admin/accounts", get(list_admin_accounts_handler))
        .route("/api/admin/users/:username/role", put(set_admin_role_handler).route_layer(super_only()))
        // Registered SSO App Management
        .route(
            "/api/admin/apps",
            get(list_apps_handler).post(upsert_app_handler),
        )
        .route("/api/admin/apps/issue-key", post(issue_app_key_handler))
        .route(
            "/api/admin/apps/:client_id",
            put(update_app_by_id_handler).delete(delete_app_handler),
        )
        .route(
            "/api/admin/apps/:client_id/rotate-secret",
            post(rotate_app_secret_handler),
        )
        // Dynamic Config, Diagnostics, Zero-Downtime Sync & SQL Execution
        .route(
            "/api/admin/config",
            get(get_config_handler).merge(put(update_config_handler).route_layer(super_only())),
        )
        .route("/api/admin/sql", post(execute_sql_handler).route_layer(super_only()))
        .route("/api/admin/sql/preview", post(preview_sql_handler).route_layer(super_only()))
        .route("/api/admin/mfa/status", get(admin_mfa_status_handler))
        .route("/api/admin/mfa/reset", post(admin_mfa_reset_handler))
        .route("/api/admin/users", get(list_accounts_handler).merge(post(user_admin::admin_create_user_handler).route_layer(super_only())))
        .route("/api/admin/users/:username", axum::routing::delete(user_admin::admin_delete_user_handler).route_layer(super_only()))
        .route("/api/admin/users/password-expire", post(admin_expire_password_handler).route_layer(super_only()))
        .route("/api/admin/user-mfa/reset", post(admin_user_mfa_reset_handler).route_layer(super_only()))
        .route("/api/admin/audit", get(search_audit_logs_handler))
        .route("/api/admin/keys", get(list_keys_handler))
        .route("/api/admin/keys/rotate", post(rotate_key_handler).route_layer(super_only()))
        .route("/api/admin/keys/:kid", axum::routing::delete(purge_key_handler).route_layer(super_only()))
        .route("/api/admin/security/locks", get(list_locks_handler))
        .route("/api/admin/security/unlock", post(unlock_handler))
        .route("/api/admin/test/auth", post(test_auth_handler))
        .route("/api/admin/test/ldap", post(test_ldap_handler))
        .route("/api/admin/test/idp", post(test_idp_handler))
        .route("/api/admin/test/access", post(test_access_handler))
        .route("/api/admin/test/risk", post(test_risk_handler))
        .route("/api/admin/test/smtp", post(mailer::test_smtp_handler).route_layer(super_only()))
        .route("/api/admin/risk/history", get(risk_history_handler))
        .route("/api/admin/risk/reset", post(risk_reset_handler).route_layer(super_only()))
        .route("/api/admin/saml/import-metadata", post(saml_import_metadata_handler))
        .route("/api/admin/scim/tokens", get(scim_tokens_list_handler).merge(post(scim_token_create_handler).route_layer(super_only())))
        .route("/api/admin/scim/tokens/:name", axum::routing::delete(scim_token_delete_handler).route_layer(super_only()))
        .route("/api/admin/test/sso-flow", post(test_sso_flow_handler))
        .route(
            "/api/admin/test/db-connection",
            post(test_db_connection_handler).route_layer(super_only()),
        )
        .route("/api/sync/users", post(sync_users_handler).route_layer(super_only()))
        .route("/api/sync/status", get(sync_status_handler))
        .route("/api/crypto/hash", post(crypto_hash_handler))
        .route_layer(axum::middleware::from_fn_with_state(
            Arc::clone(&state),
            require_admin_mw,
        ));

    // Password-checking routes: per-IP throttling on repeated failed (401) responses.
    let login_routes = Router::new()
        .route("/oauth2/v1/token", post(token_handler))
        .route("/oauth2/v1/introspect", post(introspect_handler))
        .route("/oauth2/v1/device_authorization", post(device_authorization_handler))
        .route("/oauth2/v1/par", post(par_handler))
        .route("/oauth2/v1/session/login", post(session_login_handler))
        .route("/oauth2/v1/session/negotiate", get(kerberos::negotiate_handler).post(kerberos::negotiate_handler))
        .route("/api/admin/login", post(admin_login_handler))
        .route("/api/admin/session", post(admin_session_handler))
        .route("/api/admin/password", post(admin_change_password_handler))
        .route("/api/admin/login/mfa", post(admin_mfa_login_handler))
        .route("/api/admin/mfa/enable", post(admin_mfa_enable_handler))
        .route("/oauth2/v1/password/change", post(password_change_handler))
        .route("/oauth2/v1/mfa/setup", post(user_mfa_setup_handler))
        .route("/oauth2/v1/mfa/enable", post(user_mfa_enable_handler))
        .route("/oauth2/v1/mfa/disable", post(user_mfa_disable_handler))
        .route_layer(axum::middleware::from_fn_with_state(
            Arc::clone(&state),
            login_ip_guard_mw,
        ));

    // SCIM provisioning: bearer-token auth inside, per-IP throttling of failed (401) calls outside.
    let scim_routes = Router::new()
        .route("/scim/v2/ServiceProviderConfig", get(scim_service_provider_config))
        .route("/scim/v2/ResourceTypes", get(scim_resource_types))
        .route("/scim/v2/Schemas", get(scim_schemas))
        .route("/scim/v2/Users", get(scim_list_users).post(scim_create_user))
        .route(
            "/scim/v2/Users/:id",
            get(scim_get_user).put(scim_replace_user).patch(scim_patch_user).delete(scim_delete_user),
        )
        .route("/scim/v2/Bulk", post(scim_bulk))
        .route("/scim/v2/Groups", get(scim_list_groups).post(scim_create_group))
        .route(
            "/scim/v2/Groups/:id",
            get(scim_get_group).put(scim_replace_group).patch(scim_patch_group).delete(scim_delete_group),
        )
        .route_layer(axum::middleware::from_fn_with_state(Arc::clone(&state), scim_auth_mw))
        .route_layer(axum::middleware::from_fn_with_state(Arc::clone(&state), login_ip_guard_mw));

    // 관리 화면(`/admin`, 단독 실행의 `/`)은 없다. 관리는 웹 콘솔(통합 서버의 tailnet 리스너)이나 `/api/admin/*`로 한다.
    let app = Router::new()
        .route("/sso/login", get(sso_login_handler))
        .route("/sso/portal", get(index_handler))
        .route("/sso/consent", get(index_handler))
        .route("/sso/device", get(index_handler))
        .route("/oauth2/v1/device/info", get(device_info_handler))
        .route("/oauth2/v1/device/decision", post(device_decision_handler))
        .route("/metrics", get(metrics_handler))
        .route("/oauth2/v1/me/sessions", get(my_sessions_handler))
        .route("/oauth2/v1/me/sessions/revoke-others", post(revoke_other_sessions_handler))
        .route("/oauth2/v1/me/sessions/:handle/revoke", post(revoke_my_session_handler))
        .route("/oauth2/v1/me/devices", get(my_devices_handler))
        .route("/oauth2/v1/me/devices/:device", axum::routing::delete(forget_my_device_handler))
        .route("/oauth2/v1/me/activity", get(my_activity_handler))
        .route("/oauth2/v1/consent/info", get(consent_info_handler))
        .route("/oauth2/v1/consent/decision", post(consent_decision_handler))
        .route("/oauth2/v1/consents", get(list_consents_handler))
        .route("/oauth2/v1/consents/:client_id", axum::routing::delete(revoke_consent_handler))
        .route("/sso/forgot", get(index_handler))
        .route("/sso/reset", get(index_handler))
        .route("/health", get(health_handler))
        .route(
            "/.well-known/openid-configuration",
            get(oidc_discovery_handler),
        )
        .route("/.well-known/jwks.json", get(jwks_handler))
        // OIDC / OAuth2 & Windows Intra SSO Endpoints
        .route("/oauth2/v1/authorize", get(standard_authorize_handler))
        .route("/oauth2/v1/sso-code", post(create_sso_code_handler))
        .route("/oauth2/v1/userinfo", get(userinfo_handler))
        .route("/oauth2/v1/revoke", post(revoke_handler))
        .route("/oauth2/v1/client-policy", get(client_policy_handler))
        .route("/oauth2/v1/branding", get(get_branding_handler))
        // Central SSO Master Session & Ticket Endpoints (Agentless & Hybrid)
        .route("/oauth2/v1/session/status", get(session_status_handler))
        .route("/oauth2/v1/session/ticket", post(session_create_ticket_handler))
        .route("/oauth2/v1/session/authorize", post(session_authorize_handler))
        .route("/oauth2/v1/session/logout", post(session_logout_handler))
        .route("/saml/metadata", get(saml_metadata_handler))
        .route("/saml/sso", get(saml_sso_get_handler).post(saml_sso_post_handler))
        .route("/saml/resume", get(saml_resume_handler))
        .route("/saml/slo", get(saml_slo_handler))
        .route("/saml/idp-init", get(saml_idp_init_handler))
        .route("/oauth2/v1/idps", get(list_idps_handler))
        .route("/oauth2/v1/idp/:id/start", get(idp_start_handler))
        .route("/oauth2/v1/idp/:id/callback", get(idp_callback_handler))
        .route("/oauth2/v1/password/forgot", post(password_forgot_handler))
        .route("/oauth2/v1/password/reset", post(password_reset_handler))
        .route("/oauth2/v1/logout", get(rp_logout_get_handler).post(rp_logout_post_handler))
        .route("/oauth2/v1/tunnel/bind", get(tunnel_bind_cookie_handler))
        // SSE + HTTP Tunneling SSO Endpoints
        .route("/oauth2/v1/tunnel/events", get(tunnel_sse_events_handler))
        .route(
            "/oauth2/v1/tunnel/authorize",
            post(tunnel_authorize_handler),
        )
        .route("/oauth2/v1/approve", post(tunnel_approve_handler))
        .route("/oauth2/v1/tunnel/approve", post(tunnel_approve_handler))
        // Admin Real-Time Hub (SignalR-style WebSocket Hub + SSE Automatic Fallback)
        .route("/api/admin/hub/ws", get(admin_hub_ws_handler))
        .route("/api/admin/hub/sse", get(admin_hub_sse_handler))
        // Admin Authentication (public: init-status, login)
        .route("/api/admin/init-status", get(admin_init_status_handler))
        // Built-in External IdP & Remote Auth Simulators
        .route(
            "/mock-external-idp/issue-jwt",
            post(mock_external_idp_issue_handler),
        )
        .route(
            "/mock-external-idp/jwks.json",
            get(mock_external_idp_jwks_handler),
        )
        .route(
            "/mock-remote-auth/verify",
            post(mock_remote_auth_verify_handler),
        )
        .route("/api/admin/mfa/setup", post(admin_mfa_setup_handler))
        .merge(login_routes)
        .merge(scim_routes)
        .merge(admin_routes)
        .layer(cors)
        .layer(axum::middleware::from_fn_with_state(Arc::clone(&state), observability_mw))
        .with_state(Arc::clone(&state));

    info!(
        "🔑 {}Self-Issuance Key ID: {} | External Relay Key ID: {} (issuer={})",
        tenant_id.as_deref().map(|t| format!("[tenant {}] ", t)).unwrap_or_default(),
        kid,
        ext_kid,
        issuer
    );
    spawn_key_maintenance(Arc::clone(&state));
    Ok((state, app))
}

/// 단독 실행 파일 `sumunjang-auth-server`의 진입점(명령줄 인자와 환경 변수를 읽어 단독으로 서비스).
/// 통합 서버는 [`Identity`]를 쓴다.
pub async fn run_cli() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().skip(1).any(|a| a == "--help") {
        print_usage();
        return Ok(());
    }
    if args.iter().skip(1).any(|a| a == "--version" || a == "-V") {
        println!("sumunjang-auth-server {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    // rustls 0.23 needs one process-wide crypto provider; several dependencies (Redis TLS, LDAP, HTTP clients)
    // pull in different provider features, so pick one explicitly instead of letting the first TLS use panic.
    let _ = rustls::crypto::ring::default_provider().install_default();

    // SUMUNJANG_LOG_FORMAT=json -> one JSON object per line (fields + the request span, so `request_id` is a field)
    let log_builder = tracing_subscriber::fmt().with_env_filter(
        tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| "mesh_identity=info,sumunjang_auth_server=info,tower_http=info".into()),
    );
    if std::env::var("SUMUNJANG_LOG_FORMAT").map(|v| v.eq_ignore_ascii_case("json")).unwrap_or(false) {
        log_builder.json().with_current_span(true).with_span_list(false).init();
    } else {
        log_builder.init();
    }

    let cli_port = find_cli_opt(&args, "--port", Some("-p"))
        .and_then(|v| v.parse::<u16>().ok())
        .or_else(|| args.iter().skip(1).find_map(|arg| arg.parse::<u16>().ok()));

    let cli_host = find_cli_opt(&args, "--host", Some("-h"));
    let cli_config = find_cli_opt(&args, "--config", Some("-c")).map(std::path::PathBuf::from);
    let cli_db_path = find_cli_opt(&args, "--db-path", None);
    let cli_key_dir = find_cli_opt(&args, "--key-dir", None)
        .or_else(|| std::env::var("SSO_KEY_DIR").ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(std::path::PathBuf::from);
    let cli_issuer = find_cli_opt(&args, "--issuer", None);

    let port = cli_port
        .or_else(|| {
            std::env::var("SUMUNJANG_SSO_PORT")
                .or_else(|_| std::env::var("PORT"))
                .ok()
                .and_then(|p| p.parse::<u16>().ok())
        })
        .unwrap_or(DEFAULT_AUTH_SERVER_PORT);

    #[cfg(windows)]
    let default_host = "127.0.0.1";
    #[cfg(not(windows))]
    let default_host = "0.0.0.0";

    let host_str = cli_host
        .or_else(|| std::env::var("SUMUNJANG_SSO_HOST").ok())
        .or_else(|| std::env::var("HOST").ok())
        .unwrap_or_else(|| default_host.to_string());
    let bind_ip: std::net::IpAddr = host_str
        .parse()
        .unwrap_or_else(|_| std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));

    let addr = SocketAddr::new(bind_ip, port);

    // Multi-tenant mode: one process, one listener, a fully isolated instance per tenant host.
    if let Some(path) = find_cli_opt(&args, "--tenants", None).or_else(|| std::env::var("SUMUNJANG_SSO_TENANTS").ok()).filter(|s| !s.trim().is_empty()) {
        let builder: tenants::Builder = Arc::new(move |t: tenants::Tenant, admin_password: Option<String>| {
            Box::pin(async move {
                let built = build_instance(InstanceSpec {
                    port,
                    issuer: Some(t.issuer.clone()),
                    config_path: Some(t.config_path.clone()),
                    db_path: t.db_path.clone(),
                    key_dir: Some(t.key_dir.clone()),
                    tenant_id: Some(t.id.clone()),
                    local_base_url: Some(t.issuer.clone()),
                    admin_password,
                    login_page: None,
                    durable_db: None,
                })
                .await?;
                info!("🏢 Tenant '{}' ready for hosts {:?}", t.id, t.hosts);
                Ok(built)
            })
        });
        let registry = tenants::Registry::start(std::path::Path::new(path.trim()), builder).await?;
        let count = registry.count();
        let app = tenants::dispatcher(Arc::clone(&registry));
        info!("⚡ Sumunjang multi-tenant Auth Server listening on http://{} ({} tenants)", addr, count);
        let listener = tokio::net::TcpListener::bind(addr).await?;
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
            .with_graceful_shutdown(shutdown_signal_dynamic(Arc::clone(&registry)))
            .await?;
        info!("✅ Sumunjang Auth Server stopped cleanly.");
        return Ok(());
    }

    let (state, app) = build_instance(InstanceSpec {
        port,
        issuer: cli_issuer.or_else(|| std::env::var("SUMUNJANG_SSO_ISSUER_URL").ok()),
        config_path: cli_config,
        db_path: cli_db_path,
        key_dir: cli_key_dir,
        tenant_id: None,
        local_base_url: None,
        admin_password: None,
        login_page: None,
        durable_db: None,
    })
    .await?;
    info!(
        "⚡ Sumunjang OIDC + JWT Auth Server listening on http://{} (issuer={})",
        addr, state.issuer
    );

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal(vec![state]))
    .await?;
    info!("✅ Sumunjang Auth Server stopped cleanly.");
    Ok(())
}

/// 통합 서버에 넣을 때의 설정. 값이 없으면 단독 실행과 같은 기본값과 환경 변수를 쓴다.
#[derive(Debug, Clone, Default)]
pub struct IdentityOptions {
    /// 자기 내장 엔드포인트를 부를 때 쓰는 포트(`local_base_url` 기본값 계산용).
    pub port: u16,
    /// 외부에 보이는 issuer URL.
    pub issuer: Option<String>,
    pub config_path: Option<std::path::PathBuf>,
    pub db_path: Option<String>,
    pub key_dir: Option<std::path::PathBuf>,
    /// 통합 서버가 자기 자신을 부를 기준 URL(기본 `http://127.0.0.1:<port>`).
    pub local_base_url: Option<String>,
    /// 하나뿐인 로그인 화면 경로(예: `/login`). 있으면 `/sso/login`(authorize·IdP·SAML이 보내는 곳)이 이리로 넘긴다.
    pub login_page: Option<String>,
    /// refresh token과 디렉터리 사용자를 둘 SQLite 파일(통합 서버는 `mesh.db`). 세션 저장소가 메모리일 때만 쓴다.
    /// 없으면 예전처럼 메모리에 두어 재시작하면 앱 로그인이 풀린다.
    pub auth_state_db: Option<std::path::PathBuf>,
}

/// 검증된 사용자 access token에서 꺼낸 값.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedUser {
    pub sub: String,
    /// `preferred_username`, 없으면 `name`.
    pub login: String,
    pub display_name: String,
    pub groups: Vec<String>,
    /// 토큰을 받은 앱(`aud`).
    pub client_id: String,
}

/// 검증된 관리자 콘솔 토큰에서 꺼낸 값.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAdmin {
    pub id: String,
    pub name: String,
    pub roles: Vec<String>,
    pub super_admin: bool,
}

pub use dynamic_db::InstallAdmin;

/// 설치 프로그램용: 서버를 띄우지 않고 SSO DB를 열어 첫 관리자(SUPER_ADMIN)를 만든다.
/// 경로는 [`IdentityOptions`]의 `config_path`·`db_path`와 같은 것을 준다. 관리자가 이미 있으면 바꾸지 않는다.
pub fn install_admin(
    config_path: std::path::PathBuf,
    db_path: String,
    username: &str,
    password: &str,
) -> anyhow::Result<InstallAdmin> {
    let db = DynamicDatabaseEngine::init_with_options(Some(config_path), Some(db_path))?;
    let out = db.install_admin(username, password);
    db.checkpoint_on_shutdown();
    out
}

/// 설치 프로그램용: 로그인할 수 있는 관리자가 이미 있는지(공개 기본값 `admin`/`admin`만 있으면 없는 것으로 본다).
/// SSO DB 파일이 아직 없으면 만들지 않고 `false`.
pub fn has_admin(config_path: std::path::PathBuf, db_path: String) -> anyhow::Result<bool> {
    if !std::path::Path::new(&db_path).exists() {
        return Ok(false);
    }
    let db = DynamicDatabaseEngine::init_with_options(Some(config_path), Some(db_path))?;
    let admins = db.list_admin_accounts()?;
    let only_default = admins.len() == 1 && admins[0].admin_id.eq_ignore_ascii_case("admin") && db.authenticate_user("admin", "admin").is_ok();
    Ok(!admins.is_empty() && !only_default)
}

/// 통합 서버(`sumunjang-server`)에 꽂는 SSO 모듈.
pub struct Identity {
    state: Arc<AppState>,
    router: Router,
}

impl Identity {
    /// 키·설정·DB·세션 저장소를 불러오고 라우터를 만든다. 단일 인스턴스만 지원한다(멀티 테넌트는 `run_cli`).
    pub async fn build(opts: IdentityOptions) -> anyhow::Result<Self> {
        let port = if opts.port == 0 { DEFAULT_AUTH_SERVER_PORT } else { opts.port };
        let (state, router) = build_instance(InstanceSpec {
            port,
            issuer: opts.issuer,
            config_path: opts.config_path,
            db_path: opts.db_path,
            key_dir: opts.key_dir,
            tenant_id: None,
            local_base_url: opts.local_base_url,
            admin_password: None,
            login_page: opts.login_page,
            durable_db: opts.auth_state_db,
        })
        .await?;
        Ok(Self { state, router })
    }

    /// SSO 경로 전체(`/oauth2/*`, `/.well-known/*`, `/sso/*`, `/saml/*`, `/api/admin/*` 등). 상태는 이미 붙어 있다.
    pub fn router(&self) -> Router {
        self.router.clone()
    }

    pub fn issuer(&self) -> &str {
        &self.state.issuer
    }

    /// 이 서버가 발급한 사용자 **access token**을 검증한다(서명, issuer, 만료, 알고리즘 허용 목록).
    /// id token, 클라이언트 토큰, 관리자 토큰은 거부한다.
    pub fn verify_access_token(&self, token: &str) -> Result<VerifiedUser, String> {
        let c = verify_token_str(&self.state, token)?;
        if c.token_use != "access" {
            return Err("access token이 아닙니다".to_string());
        }
        let login = c.preferred_username.clone().filter(|s| !s.is_empty()).unwrap_or_else(|| c.name.clone());
        let groups = if c.groups.is_empty() { c.roles.clone() } else { c.groups.clone() };
        Ok(VerifiedUser { sub: c.sub, login, display_name: c.name, groups, client_id: c.aud })
    }

    /// 관리자 콘솔 토큰을 검증한다(HS256 `admin_auth.token_secret`, issuer, audience, `token_use == "admin"`,
    /// 계정이 아직 유효한지 매번 다시 확인). 비밀번호 변경·MFA 단계의 제한 토큰은 거부한다.
    pub fn verify_admin_token(&self, token: &str) -> Result<VerifiedAdmin, String> {
        let c = verify_admin_token_str(&self.state, token)?;
        let super_admin = c.roles.iter().any(|r| r.eq_ignore_ascii_case(ROLE_SUPER_ADMIN));
        Ok(VerifiedAdmin { id: c.sub, name: c.name, roles: c.roles, super_admin })
    }

    /// 지금 활성인 최고 관리자의 `sub`. 역할의 원본인 사용자 DB를 읽는다(막히는 호출).
    pub fn super_admin_subs(&self) -> anyhow::Result<std::collections::HashSet<String>> {
        self.state.db.super_admin_subs()
    }

    /// 시험 전용: 로그인 절차 없이 이 사용자에게 토큰을 발급한다. `test-util` 기능에서만 있다.
    #[cfg(feature = "test-util")]
    #[doc(hidden)]
    pub async fn issue_tokens_for_test(&self, user: &UserInfo, client_id: &str) -> anyhow::Result<(String, String)> {
        let t = issue_token_response(&self.state, user, client_id, None, None, None).await?;
        Ok((t.access_token, t.id_token))
    }

    /// 종료 전에 DB를 정리한다(WAL checkpoint).
    pub fn shutdown(&self) {
        self.state.db.checkpoint_on_shutdown();
    }
}

async fn index_handler() -> Html<&'static str> {
    Html(SSO_UI_HTML)
}

/// `/sso/login`: 통합 서버에서는 하나뿐인 로그인 화면으로 질의(앱의 client_id·PKCE 등)를 그대로 붙여 넘긴다.
async fn sso_login_handler(State(state): State<Arc<AppState>>, uri: axum::http::Uri) -> Response {
    match state.login_page.as_deref() {
        Some(page) => {
            let target = match uri.query() {
                Some(q) if !q.is_empty() => format!("{page}?{q}"),
                _ => page.to_string(),
            };
            Redirect::temporary(&target).into_response()
        }
        None => Html(SSO_UI_HTML).into_response(),
    }
}

#[cfg(test)]
mod console_tools_tests;

#[cfg(test)]
mod identity_api_tests {
    use super::*;

    /// 임시 폴더에서 `f`를 돌리고 폴더를 지운다. `Identity`의 주기 작업은 런타임이 끝날 때까지 DB를 열어 두고,
    /// Windows는 열려 있는 파일을 지우지 못하므로 런타임을 먼저 닫는다.
    fn with_dir<F: std::future::Future<Output = ()>>(name: &str, f: impl FnOnce(std::path::PathBuf) -> F) {
        let dir = std::env::temp_dir().join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(f(dir.clone()));
        drop(rt);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn verify_access_token_accepts_access_rejects_id() {
        with_dir("mesh-identity-api", verify_access_token_accepts_access_rejects_id_in);
    }

    async fn verify_access_token_accepts_access_rejects_id_in(dir: std::path::PathBuf) {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let id = Identity::build(IdentityOptions {
            port: 4999,
            config_path: Some(dir.join("sso-config.json")),
            db_path: Some(dir.join("sso.db").to_string_lossy().into_owned()),
            key_dir: Some(dir.join("keys")),
            ..Default::default()
        })
        .await
        .unwrap();
        let mut attributes = std::collections::BTreeMap::new();
        attributes.insert("groups".to_string(), json!(["dev"]));
        let user = UserInfo {
            sub: "u-1".into(),
            username: "thhan".into(),
            name: "한태호".into(),
            email: String::new(),
            department: String::new(),
            roles: vec!["USER".into()],
            attributes,
        };
        let t = issue_token_response(&id.state, &user, "mesh-agent", None, None, None).await.unwrap();
        let v = id.verify_access_token(&t.access_token).unwrap();
        assert_eq!(v.sub, "u-1");
        assert_eq!(v.login, "thhan");
        assert_eq!(v.groups, vec!["USER", "dev"]);
        assert_eq!(v.client_id, "mesh-agent");
        assert!(id.verify_access_token(&t.id_token).is_err());
        let mut forged = t.access_token.clone();
        forged.pop();
        forged.push(if t.access_token.ends_with('A') { 'B' } else { 'A' });
        assert!(id.verify_access_token(&forged).is_err());
        id.shutdown();
    }

    async fn refresh_grant(id: &Identity, token: &str) -> (StatusCode, Value) {
        let req = TokenRequest {
            grant_type: "refresh_token".into(),
            client_id: Some("mesh-tray-agent".into()),
            refresh_token: Some(token.into()),
            ..Default::default()
        };
        let resp = handle_refresh_token_grant(&id.state, req, "127.0.0.1").await;
        let status = resp.status();
        let body = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
    }

    /// 서버를 다시 띄워도(같은 `auth_state_db`) 앱이 받아 둔 refresh token으로 갱신할 수 있다.
    #[test]
    fn refresh_survives_restart() {
        with_dir("mesh-identity-restart", refresh_survives_restart_in);
    }

    async fn refresh_survives_restart_in(dir: std::path::PathBuf) {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let opts = IdentityOptions {
            port: 4998,
            config_path: Some(dir.join("sso-config.json")),
            db_path: Some(dir.join("sso.db").to_string_lossy().into_owned()),
            key_dir: Some(dir.join("keys")),
            auth_state_db: Some(dir.join("mesh.db")),
            ..Default::default()
        };

        // 사용자 DB에 없는 디렉터리 사용자: 프로필도 재시작 뒤에 남아야 refresh가 된다.
        let user = UserInfo {
            sub: "ext-1".into(),
            username: "kim".into(),
            name: "Kim".into(),
            email: String::new(),
            department: String::new(),
            roles: vec!["USER".into()],
            attributes: Default::default(),
        };
        let token = "krt_restart_test_token";
        {
            let id = Identity::build(opts.clone()).await.unwrap();
            assert_eq!(id.state.store.backend_name(), "memory (refresh tokens: sqlite)");
            id.state.store.put_external_user(&user, 3600).await.unwrap();
            let rec = RefreshTokenRecord {
                user_sub: user.sub.clone(),
                client_id: "mesh-tray-agent".into(),
                created_at_epoch: now_epoch(),
                session_id: None,
            };
            id.state.store.put_refresh(token, rec, 3600).await.unwrap();
            id.shutdown();
        }

        let id = Identity::build(opts).await.unwrap();
        let (status, body) = refresh_grant(&id, token).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let rotated = body["refresh_token"].as_str().expect("new refresh token").to_string();
        assert_ne!(rotated, token);
        assert_eq!(id.verify_access_token(body["access_token"].as_str().unwrap()).unwrap().sub, "ext-1");

        // 회전: 쓴 토큰은 다시 쓸 수 없고, 새 토큰은 된다.
        let (status, body) = refresh_grant(&id, token).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"], "invalid_grant");
        let (status, _) = refresh_grant(&id, &rotated).await;
        assert_eq!(status, StatusCode::OK);

        id.shutdown();
    }

    /// 데스크톱 앱(native·tray)이 PKCE로 코드를 바꾸면 refresh token을 받고, 그것으로 갱신된다.
    /// 웹 앱이나 PKCE 없는 교환은 받지 않는다.
    #[test]
    fn code_exchange_gives_refresh_token_to_desktop_apps_only() {
        with_dir("mesh-identity-code-rt", code_exchange_gives_refresh_token_to_desktop_apps_only_in);
    }

    async fn code_exchange_gives_refresh_token_to_desktop_apps_only_in(dir: std::path::PathBuf) {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let id = Identity::build(IdentityOptions {
            port: 4997,
            config_path: Some(dir.join("sso-config.json")),
            db_path: Some(dir.join("sso.db").to_string_lossy().into_owned()),
            key_dir: Some(dir.join("keys")),
            auth_state_db: Some(dir.join("mesh.db")),
            ..Default::default()
        })
        .await
        .unwrap();
        let user = UserInfo {
            sub: "ext-2".into(),
            username: "lee".into(),
            name: "Lee".into(),
            email: String::new(),
            department: String::new(),
            roles: vec!["USER".into()],
            attributes: Default::default(),
        };
        id.state.store.put_external_user(&user, 3600).await.unwrap();

        async fn exchange(id: &Identity, n: u32, client_id: &str, pkce: bool) -> Value {
            let pair = generate_pkce_pair();
            let code = format!("code-{n}");
            let rec = AuthorizationCodeRecord {
                user_sub: "ext-2".into(),
                client_id: client_id.into(),
                code_challenge: pkce.then(|| pair.code_challenge.clone()),
                code_challenge_method: pkce.then(|| "S256".into()),
                nonce: None,
                ttl_secs: 60,
                created_at_epoch: now_epoch(),
                session_id: None,
            };
            id.state.store.put_auth_code(&code, rec).await.unwrap();
            let req = TokenRequest {
                grant_type: "authorization_code".into(),
                client_id: Some(client_id.into()),
                code: Some(code),
                code_verifier: pkce.then_some(pair.code_verifier),
                ..Default::default()
            };
            let resp = handle_authorization_code_grant(&id.state, req).await;
            assert_eq!(resp.status(), StatusCode::OK);
            let body = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
            serde_json::from_slice(&body).unwrap()
        }

        let body = exchange(&id, 1, "mesh-tray-agent", true).await;
        let rt = body["refresh_token"].as_str().expect("desktop app gets a refresh token").to_string();
        let (status, body) = refresh_grant(&id, &rt).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(id.verify_access_token(body["access_token"].as_str().unwrap()).unwrap().sub, "ext-2");

        assert!(exchange(&id, 2, "mesh-tray-agent", false).await.get("refresh_token").is_none(), "no PKCE, no refresh token");
        assert!(exchange(&id, 3, "sumunjang-web-portal", true).await.get("refresh_token").is_none(), "web apps use the browser session");

        id.shutdown();
    }
}
