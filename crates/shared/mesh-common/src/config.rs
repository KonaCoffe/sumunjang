//! `sso-config.json` models: DB, remote auth, apps, admin accounts, branding, JWT issuer.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::*;

// ============================================================================
// Dynamic DB, Column Mapping, Remote Auth, App Registry & Admin Configuration (`sso-config.json`)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SsoServerConfig {
    #[serde(default)]
    pub admin_auth: AdminAuthConfig,
    #[serde(default)]
    pub remote_auth: RemoteAuthConfig,
    #[serde(default)]
    pub integration_spec: IntegrationSpecConfig,
    #[serde(default = "default_registered_apps")]
    pub registered_apps: Vec<RegisteredSsoApp>,
    pub jwt_issuer: JwtIssuerConfig,
    pub database: DynamicUserDbConfig,
    #[serde(default)]
    pub login_branding: LoginBrandingConfig,
    #[serde(default)]
    pub login_protection: LoginProtectionConfig,
    #[serde(default)]
    pub mfa: MfaConfig,
    #[serde(default)]
    pub session_store: SessionStoreConfig,
    #[serde(default)]
    pub ldap: LdapAuthConfig,
    #[serde(default)]
    pub session_policy: SessionPolicyConfig,
    #[serde(default)]
    pub password_reset: PasswordResetConfig,
    /// Password lifecycle: expiry, reuse history, breached-password check (embedded user DB only)
    #[serde(default)]
    pub password_policy: PasswordPolicyConfig,
    /// Federated login through external OpenID Connect providers (Google, Microsoft Entra, Keycloak, ...)
    #[serde(default)]
    pub external_idps: Vec<ExternalOidcProvider>,
    /// SAML 2.0 Identity Provider settings (this server acts as the IdP for legacy SaaS / groupware)
    #[serde(default)]
    pub saml: SamlIdpConfig,
    /// Registered SAML Service Providers
    #[serde(default)]
    pub saml_sps: Vec<SamlServiceProvider>,
    /// SCIM 2.0 user provisioning endpoint (`/scim/v2/*`)
    #[serde(default)]
    pub scim: ScimConfig,
    /// Audit log retention and SIEM forwarding
    #[serde(default)]
    pub audit: AuditConfig,
    /// Conditional access: restrictions by network, time of day and who/what is accessed
    #[serde(default)]
    pub access_policies: Vec<AccessPolicy>,
    /// Risk-based access: score each password login by device / location anomalies and step up or block
    #[serde(default)]
    pub risk: RiskConfig,
    /// Prometheus `/metrics` endpoint
    #[serde(default)]
    pub metrics: MetricsConfig,
    /// Kerberos/SPNEGO (Integrated Windows Authentication): password-less browser login on domain PCs
    #[serde(default)]
    pub kerberos: KerberosConfig,
    /// Distributed tracing: export one server span per request to an OpenTelemetry (OTLP/HTTP JSON) collector
    #[serde(default)]
    pub tracing: TracingConfig,
}

/// Kerberos/SPNEGO login (`GET /oauth2/v1/session/negotiate`). Needs a build with the `kerberos` feature.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KerberosConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Keytab holding the service key (exported as `KRB5_KTNAME` for the GSSAPI library)
    #[serde(default)]
    pub keytab_path: String,
    /// Host-based service name, e.g. `HTTP@sso.corp.example` (empty = any key in the keytab)
    #[serde(default)]
    pub service_principal: String,
    /// Realms whose principals may sign in (required when enabled), e.g. `CORP.EXAMPLE`
    #[serde(default)]
    pub allowed_realms: Vec<String>,
    /// Map `Alice@CORP.EXAMPLE` to the login id `alice` (the user lookup is case-insensitive anyway)
    #[serde(default = "default_true_k")]
    pub lowercase_username: bool,
}

fn default_true_k() -> bool {
    true
}

impl Default for KerberosConfig {
    fn default() -> Self {
        Self { enabled: false, keytab_path: String::new(), service_principal: String::new(), allowed_realms: Vec::new(), lowercase_username: true }
    }
}

/// OTLP/HTTP (JSON) trace export. Off by default.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TracingConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Collector base URL, e.g. `http://otel-collector:4318` (spans go to `<endpoint>/v1/traces`)
    #[serde(default)]
    pub otlp_endpoint: String,
    /// Extra request headers (e.g. `Authorization` for a hosted backend); values are masked in the config API
    #[serde(default)]
    pub headers: std::collections::BTreeMap<String, String>,
    #[serde(default = "default_service_name")]
    pub service_name: String,
    /// Fraction of requests without an incoming sampling decision that are exported (0.0–1.0)
    #[serde(default = "default_sample_ratio")]
    pub sample_ratio: f64,
}

fn default_service_name() -> String {
    "sumunjang-identity".to_string()
}
fn default_sample_ratio() -> f64 {
    1.0
}

impl Default for TracingConfig {
    fn default() -> Self {
        Self { enabled: false, otlp_endpoint: String::new(), headers: Default::default(), service_name: default_service_name(), sample_ratio: default_sample_ratio() }
    }
}

/// Prometheus scrape endpoint (`GET /metrics`). Off by default; when on it needs the bearer token.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MetricsConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Scrape credential (`Authorization: Bearer …`), at least 16 characters
    #[serde(default)]
    pub bearer_token: String,
    /// If non-empty, only these client IPs/CIDRs may scrape (in addition to the token)
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
}

/// Risk-based access control for password logins (session login, password grant). A login scores points for
/// each anomaly versus the user's own recent history; the total decides: allow, **step-up** (require the TOTP
/// code even if MFA is otherwise optional) or deny. Users with no history yet are the baseline: nothing is
/// anomalous on their first recorded login.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskConfig {
    /// Off by default
    #[serde(default)]
    pub enabled: bool,
    /// Logins older than this are forgotten (default 90 days)
    #[serde(default = "default_risk_history_days")]
    pub history_days: u32,
    /// Points: a device (long-lived `sumunjang_did` cookie; User-Agent hash for non-browser clients) not seen before
    #[serde(default = "default_w_device")]
    pub weight_new_device: u32,
    /// Points: a location (zone name or country) not seen before
    #[serde(default = "default_w_location")]
    pub weight_new_location: u32,
    /// Points: implied speed from the previous login location above `max_travel_kmh`
    #[serde(default = "default_w_travel")]
    pub weight_impossible_travel: u32,
    /// Score at which a login must present the TOTP code (0 = never)
    #[serde(default = "default_step_up")]
    pub step_up_score: u32,
    /// Score at which the login is refused (0 = never)
    #[serde(default)]
    pub deny_score: u32,
    /// Step-up for a user who has no MFA enrolled: `"allow"` (default, audited) or `"deny"`
    #[serde(default = "default_step_up_unenrolled")]
    pub step_up_unenrolled: String,
    #[serde(default = "default_max_kmh")]
    pub max_travel_kmh: u32,
    /// Known networks / sites. First matching zone names the location; `trusted` zones (office, VPN) never
    /// raise new-device / new-location points.
    #[serde(default)]
    pub zones: Vec<RiskZone>,
    /// Request headers set by a trusted CDN / reverse proxy / GeoIP module with the client's country and
    /// coordinates (e.g. `CF-IPCountry`). Honoured only when `login_protection.trust_forwarded_for` is on.
    #[serde(default)]
    pub country_header: String,
    #[serde(default)]
    pub lat_header: String,
    #[serde(default)]
    pub lon_header: String,
    /// Users holding any of these roles are never scored (e.g. break-glass admins)
    #[serde(default)]
    pub exempt_roles: Vec<String>,
}

/// A named network with an optional position (for impossible-travel checks).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskZone {
    pub name: String,
    #[serde(default)]
    pub cidrs: Vec<String>,
    #[serde(default)]
    pub lat: Option<f64>,
    #[serde(default)]
    pub lon: Option<f64>,
    #[serde(default)]
    pub trusted: bool,
}

fn default_risk_history_days() -> u32 {
    90
}
fn default_w_device() -> u32 {
    30
}
fn default_w_location() -> u32 {
    30
}
fn default_w_travel() -> u32 {
    60
}
fn default_step_up() -> u32 {
    50
}
fn default_step_up_unenrolled() -> String {
    "allow".to_string()
}
fn default_max_kmh() -> u32 {
    900
}

impl Default for RiskConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            history_days: default_risk_history_days(),
            weight_new_device: default_w_device(),
            weight_new_location: default_w_location(),
            weight_impossible_travel: default_w_travel(),
            step_up_score: default_step_up(),
            deny_score: 0,
            step_up_unenrolled: default_step_up_unenrolled(),
            max_travel_kmh: default_max_kmh(),
            zones: Vec::new(),
            country_header: String::new(),
            lat_header: String::new(),
            lon_header: String::new(),
            exempt_roles: Vec::new(),
        }
    }
}

/// One conditional-access rule. A request is **denied** when it falls in the rule's scope and violates any of
/// its conditions; with no matching rule, access is allowed. Rules apply at password login, refresh, code
/// issuance and SAML responses.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessPolicy {
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Scope: `client_id`s / SAML entityIDs this rule covers (empty = every app)
    #[serde(default)]
    pub apps: Vec<String>,
    /// Scope: users holding any of these roles (empty = everyone)
    #[serde(default)]
    pub roles: Vec<String>,
    /// Scope: these login names (added to `roles`, not intersected)
    #[serde(default)]
    pub usernames: Vec<String>,
    /// Users holding any of these roles are exempt from the rule (e.g. break-glass admins)
    #[serde(default)]
    pub exempt_roles: Vec<String>,
    /// Condition: the client IP must be in one of these addresses / CIDRs (empty = no restriction)
    #[serde(default)]
    pub ip_allow: Vec<String>,
    /// Condition: the client IP must not be in any of these
    #[serde(default)]
    pub ip_deny: Vec<String>,
    /// Condition: allowed weekdays, 1 = Monday … 7 = Sunday (empty = every day)
    #[serde(default)]
    pub allowed_days: Vec<u8>,
    /// Condition: allowed time of day `HH:MM`–`HH:MM` (both empty = all day; start > end wraps midnight)
    #[serde(default)]
    pub allowed_start: String,
    #[serde(default)]
    pub allowed_end: String,
    /// Offset from UTC in minutes used for the day/time conditions (KST = 540)
    #[serde(default)]
    pub utc_offset_minutes: i32,
}

/// Audit log retention and forwarding to a SIEM / log collector.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditConfig {
    /// Also write every audit event to the external Admin DBMS when one is configured
    /// (`admin_auth.storage_mode` = `dedicated_db` / `share_user_db`). The embedded SQLite audit log is always written.
    /// Default `true`; turn off to keep the audit trail only in the embedded DB.
    #[serde(default = "default_true")]
    pub external_mirror: bool,
    /// Delete audit rows older than this many days from the embedded DB (0 = keep forever)
    #[serde(default)]
    pub retention_days: u32,
    /// HTTP(S) endpoint that receives every audit event as a JSON POST (Splunk HEC, Elastic, Loki gateway, …). Empty = off.
    #[serde(default)]
    pub siem_url: String,
    /// Sent as `Authorization: <siem_auth_header>` when non-empty (e.g. `Splunk <token>` or `Bearer <token>`)
    #[serde(default)]
    pub siem_auth_header: String,
    /// Forward only events whose type contains one of these strings (empty = all)
    #[serde(default)]
    pub siem_event_filter: Vec<String>,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self { external_mirror: true, retention_days: 0, siem_url: String::new(), siem_auth_header: String::new(), siem_event_filter: Vec::new() }
    }
}

/// SCIM 2.0 provisioning into the **embedded** user DB. Off by default.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScimConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Bearer tokens accepted on `/scim/v2/*` (create with `POST /api/admin/scim/tokens`)
    #[serde(default)]
    pub tokens: Vec<ScimToken>,
    /// Table that holds the user rows (columns from `database.column_mapping`)
    #[serde(default = "default_scim_table")]
    pub user_table: String,
    /// Column holding the active flag (`Y` / `N`)
    #[serde(default = "default_scim_active_column")]
    pub active_column: String,
    /// Prefix of generated user ids (the `sub` column)
    #[serde(default = "default_scim_sub_prefix")]
    pub sub_prefix: String,
    /// Roles every provisioned user gets
    #[serde(default = "default_ldap_roles")]
    pub default_roles: Vec<String>,
    /// Roles a SCIM client may assign (anything else is ignored). `ADMIN` / `SUPER_ADMIN` can never be
    /// assigned this way, whatever is listed here.
    #[serde(default)]
    pub assignable_roles: Vec<String>,
    /// `DELETE /Users/{id}`: `"deactivate"` (default, keeps the row) or `"delete"`
    #[serde(default = "default_scim_delete_mode")]
    pub delete_mode: String,
    /// Let SCIM modify users it did not create (ids without `sub_prefix`, e.g. HR-imported rows). Off by default.
    /// Users holding `ADMIN` / `SUPER_ADMIN` / `USER_DB_ADMIN` are never modifiable through SCIM.
    #[serde(default)]
    pub manage_existing_users: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScimToken {
    pub name: String,
    pub secret: String,
}

fn default_scim_table() -> String {
    "TB_EMP_MASTER".to_string()
}
fn default_scim_active_column() -> String {
    "USE_YN".to_string()
}
fn default_scim_sub_prefix() -> String {
    "SCIM-".to_string()
}
fn default_scim_delete_mode() -> String {
    "deactivate".to_string()
}

impl Default for ScimConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            tokens: Vec::new(),
            user_table: default_scim_table(),
            active_column: default_scim_active_column(),
            sub_prefix: default_scim_sub_prefix(),
            default_roles: default_ldap_roles(),
            assignable_roles: Vec::new(),
            delete_mode: default_scim_delete_mode(),
            manage_existing_users: false,
        }
    }
}

/// SAML 2.0 IdP (Web Browser SSO profile; Redirect/POST AuthnRequest in, signed POST Response out).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SamlIdpConfig {
    /// Off by default. When on, an RSA-2048 signing key + self-signed certificate are created in the key dir.
    #[serde(default)]
    pub enabled: bool,
    /// IdP entityID (default `<issuer>/saml/metadata`)
    #[serde(default)]
    pub entity_id: String,
    /// Default assertion lifetime (`NotOnOrAfter`), seconds
    #[serde(default = "default_saml_ttl")]
    pub assertion_ttl_secs: u64,
}

fn default_saml_ttl() -> u64 {
    300
}

impl Default for SamlIdpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            entity_id: String::new(),
            assertion_ttl_secs: default_saml_ttl(),
        }
    }
}

/// One SAML Service Provider allowed to request logins.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SamlServiceProvider {
    /// SP entityID — must equal the `Issuer` of its AuthnRequests
    pub entity_id: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Allowed AssertionConsumerService URLs (HTTP-POST binding). The first is the default.
    /// A request's `AssertionConsumerServiceURL` must match one of them exactly.
    pub acs_urls: Vec<String>,
    /// `emailAddress` (default) | `persistent` | `transient` | `unspecified`
    #[serde(default = "default_saml_nameid_format")]
    pub nameid_format: String,
    /// Value of the NameID: `email` | `username` | `sub`
    #[serde(default = "default_saml_nameid_source")]
    pub nameid_source: String,
    /// SAML attribute name -> user field (`email`, `name`, `username`, `department`, `sub`, `roles`,
    /// `attributes.<key>`). Empty = a sensible default set.
    #[serde(default)]
    pub attribute_mappings: std::collections::BTreeMap<String, String>,
    /// Also sign the whole Response (the Assertion is always signed)
    #[serde(default)]
    pub sign_response: bool,
    #[serde(default)]
    pub assertion_ttl_secs: Option<u64>,
    /// SP signing certificate (PEM) — verifies signed Redirect-binding AuthnRequests
    #[serde(default)]
    pub sp_certificate_pem: String,
    /// Reject AuthnRequests without a valid signature (Redirect binding only)
    #[serde(default)]
    pub require_signed_requests: bool,
    /// Allow `/saml/idp-init?sp=…` (unsolicited responses). Off by default: they cannot be bound to a request.
    #[serde(default)]
    pub allow_idp_initiated: bool,
    /// If non-empty, only users holding one of these roles may use this SP
    #[serde(default)]
    pub allowed_roles: Vec<String>,
    /// SP's SingleLogoutService URL (HTTP-Redirect binding) that receives the LogoutResponse. Empty = SLO off for this SP.
    /// SLO also requires `sp_certificate_pem`: LogoutRequests must be signed.
    #[serde(default)]
    pub slo_url: String,
    /// Encrypt the Assertion for this SP (`saml:EncryptedAssertion`, RSA-OAEP key wrap). If the SP has no usable
    /// encryption certificate the login is refused — it never falls back to a clear-text Assertion.
    #[serde(default)]
    pub encrypt_assertions: bool,
    /// SP encryption certificate (PEM); empty = reuse `sp_certificate_pem`
    #[serde(default)]
    pub sp_encryption_certificate_pem: String,
    /// `aes256-gcm` (default) | `aes128-gcm` | `aes256-cbc` | `aes128-cbc`
    #[serde(default = "default_saml_enc_algorithm")]
    pub encryption_algorithm: String,
    /// SP's SingleLogoutService URL for the **SOAP** binding. When set, the IdP pushes a signed LogoutRequest to it
    /// whenever the user's SSO session ends for any reason (IdP-initiated SLO, server to server).
    #[serde(default)]
    pub slo_soap_url: String,
}

fn default_saml_enc_algorithm() -> String {
    "aes256-gcm".to_string()
}

fn default_saml_nameid_format() -> String {
    "emailAddress".to_string()
}
fn default_saml_nameid_source() -> String {
    "email".to_string()
}

/// One external OpenID Connect provider users may sign in with (authorization-code flow + PKCE).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalOidcProvider {
    /// URL-safe slug (`[a-z0-9-]`), used in `/oauth2/v1/idp/<id>/start`
    pub id: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Expected `iss` of the provider's ID tokens (e.g. `https://accounts.google.com`)
    pub issuer: String,
    /// Discovery document URL (default `<issuer>/.well-known/openid-configuration`)
    #[serde(default)]
    pub discovery_url: String,
    /// Optional explicit endpoints (skip discovery when all three are set)
    #[serde(default)]
    pub authorization_endpoint: String,
    #[serde(default)]
    pub token_endpoint: String,
    #[serde(default)]
    pub jwks_uri: String,
    pub client_id: String,
    #[serde(default)]
    pub client_secret: String,
    #[serde(default = "default_idp_scopes")]
    pub scopes: Vec<String>,
    /// Claim used as the login name (default `email`)
    #[serde(default = "default_idp_username_claim")]
    pub username_claim: String,
    /// Only these e-mail domains may sign in (case-insensitive). Required unless `allow_any_account`.
    #[serde(default)]
    pub allowed_email_domains: Vec<String>,
    /// Let *any* account of the provider sign in. Dangerous with public providers — default false.
    #[serde(default)]
    pub allow_any_account: bool,
    /// Require `email_verified == true` (default true)
    #[serde(default = "default_true")]
    pub require_verified_email: bool,
    #[serde(default = "default_ldap_roles")]
    pub default_roles: Vec<String>,
}

fn default_idp_scopes() -> Vec<String> {
    vec!["openid".to_string(), "profile".to_string(), "email".to_string()]
}
fn default_idp_username_claim() -> String {
    "email".to_string()
}

/// Self-service password reset for users stored in the embedded user DB.
/// Delivery is either a signed webhook to your mail/SMS gateway (`delivery = "webhook"`, default) or mail sent
/// directly through an SMTP relay (`delivery = "smtp"`, see `smtp`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordResetConfig {
    /// Off by default
    #[serde(default)]
    pub enabled: bool,
    /// Table holding the user rows (columns come from `database.column_mapping`)
    #[serde(default = "default_reset_user_table")]
    pub user_table: String,
    /// Webhook that delivers the reset link (`POST` JSON: `event`, `username`, `email`, `name`, `reset_url`, `expires_in_secs`)
    #[serde(default)]
    pub webhook_url: String,
    /// Shared secret: the request carries `X-Sumunjang-Signature: sha256=<hex HMAC of the body>`
    #[serde(default)]
    pub webhook_secret: String,
    /// Public base URL of this SSO server used in the link (default: the issuer)
    #[serde(default)]
    pub public_base_url: String,
    #[serde(default = "default_reset_ttl")]
    pub token_ttl_secs: u64,
    #[serde(default = "default_reset_min_len")]
    pub min_length: usize,
    /// `"webhook"` (default) or `"smtp"`
    #[serde(default = "default_reset_delivery")]
    pub delivery: String,
    #[serde(default)]
    pub smtp: SmtpConfig,
}

/// SMTP relay for sending password-reset mail directly.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmtpConfig {
    #[serde(default)]
    pub host: String,
    /// 0 = the usual port for `security` (587 starttls, 465 tls, 25 none)
    #[serde(default)]
    pub port: u16,
    /// `"starttls"` (default), `"tls"` (implicit TLS) or `"none"` (plain text — only for a trusted local relay)
    #[serde(default = "default_smtp_security")]
    pub security: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    /// Sender address, e.g. `sso@corp.example`
    #[serde(default)]
    pub from: String,
    #[serde(default)]
    pub from_name: String,
    /// Extra trusted CA certificate(s) in PEM (private mail CA), added to the public roots
    #[serde(default)]
    pub ca_cert_pem: String,
    /// Allow SMTP AUTH credentials over `security = "none"` (clear text). Default: false.
    #[serde(default)]
    pub allow_insecure_plaintext: bool,
    #[serde(default = "default_smtp_timeout")]
    pub timeout_secs: u64,
    /// Mail subject (default: a Korean notice)
    #[serde(default)]
    pub subject: String,
    /// Plain-text body; placeholders `{name}`, `{username}`, `{reset_url}`, `{minutes}`. Empty = built-in text.
    #[serde(default)]
    pub body_template: String,
}

fn default_smtp_security() -> String {
    "starttls".to_string()
}
fn default_smtp_timeout() -> u64 {
    10
}

impl Default for SmtpConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: 0,
            security: default_smtp_security(),
            username: String::new(),
            password: String::new(),
            from: String::new(),
            from_name: String::new(),
            ca_cert_pem: String::new(),
            allow_insecure_plaintext: false,
            timeout_secs: default_smtp_timeout(),
            subject: String::new(),
            body_template: String::new(),
        }
    }
}

fn default_reset_delivery() -> String {
    "webhook".to_string()
}

fn default_reset_user_table() -> String {
    "TB_EMP_MASTER".to_string()
}
fn default_reset_ttl() -> u64 {
    900
}
fn default_reset_min_len() -> usize {
    10
}

impl Default for PasswordResetConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            user_table: default_reset_user_table(),
            webhook_url: String::new(),
            webhook_secret: String::new(),
            public_base_url: String::new(),
            token_ttl_secs: default_reset_ttl(),
            min_length: default_reset_min_len(),
            delivery: default_reset_delivery(),
            smtp: SmtpConfig::default(),
        }
    }
}

/// Password lifecycle rules for users stored in the **embedded** user DB (the only place Sumunjang can write a
/// password). Directory (LDAP) and external-DB users are governed by their own systems.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordPolicyConfig {
    /// Passwords older than this many days must be changed at the next login (`0` = never expire, default).
    /// Users with no recorded change date start their clock at their first login after enabling.
    #[serde(default)]
    pub max_age_days: u32,
    /// Number of previous passwords that cannot be reused (`0` = no history, default). The current password
    /// can never be re-chosen.
    #[serde(default)]
    pub history_count: u32,
    /// Breached/common password check on new passwords: `"off"` (default), `"builtin"` (offline list of very
    /// common passwords) or `"hibp"` (builtin + the Pwned Passwords k-anonymity range API — only the first 5
    /// hex chars of the SHA-1 leave the server).
    #[serde(default = "default_breached_check")]
    pub breached_check: String,
    /// Pwned Passwords range endpoint (override for a mirror or tests)
    #[serde(default = "default_hibp_url")]
    pub hibp_api_url: String,
    /// If the range API cannot be reached: `false` (default) accepts the password, `true` rejects the change.
    #[serde(default)]
    pub breached_check_fail_closed: bool,
}

fn default_breached_check() -> String {
    "off".to_string()
}
fn default_hibp_url() -> String {
    "https://api.pwnedpasswords.com/range/".to_string()
}

impl Default for PasswordPolicyConfig {
    fn default() -> Self {
        Self {
            max_age_days: 0,
            history_count: 0,
            breached_check: default_breached_check(),
            hibp_api_url: default_hibp_url(),
            breached_check_fail_closed: false,
        }
    }
}

/// Limits on concurrent master SSO sessions per user.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionPolicyConfig {
    /// Maximum simultaneous master sessions per user (`0` = unlimited, the default)
    #[serde(default)]
    pub max_sessions_per_user: u32,
    /// What happens at the limit: `"kick_oldest"` (end the oldest session, the default) or
    /// `"deny_new"` (refuse the new login)
    #[serde(default = "default_session_on_exceed")]
    pub on_exceed: String,
}

fn default_session_on_exceed() -> String {
    "kick_oldest".to_string()
}

impl Default for SessionPolicyConfig {
    fn default() -> Self {
        Self {
            max_sessions_per_user: 0,
            on_exceed: default_session_on_exceed(),
        }
    }
}

/// LDAP / Active Directory password authentication (`remote_auth.auth_source` = `"ldap"` or
/// `"hybrid_ldap_first"`). Search-then-bind: a service account finds the user's DN, then the DN is
/// bound with the submitted password on a separate connection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LdapAuthConfig {
    /// `ldaps://dc.corp.local:636` (recommended) or `ldap://host:389` together with `start_tls`
    #[serde(default)]
    pub url: String,
    /// Upgrade an `ldap://` connection with StartTLS
    #[serde(default)]
    pub start_tls: bool,
    /// Allow plain `ldap://` without StartTLS — passwords cross the network in clear text. Default: false.
    #[serde(default)]
    pub allow_insecure_plaintext: bool,
    /// Skip TLS certificate validation. Default: false. Never enable in production.
    #[serde(default)]
    pub tls_insecure_skip_verify: bool,
    /// Extra trusted CA certificate(s) in PEM (e.g. your private/AD CA), added to the system trust store.
    #[serde(default)]
    pub ca_cert_pem: String,
    /// Service account used for the user search (empty = anonymous search)
    #[serde(default)]
    pub bind_dn: String,
    #[serde(default)]
    pub bind_password: String,
    /// Search base, e.g. `dc=corp,dc=local`
    #[serde(default)]
    pub base_dn: String,
    /// Search filter; `{username}` is replaced by the LDAP-escaped login name.
    /// AD: `(&(objectClass=user)(sAMAccountName={username}))`, OpenLDAP: `(&(objectClass=inetOrgPerson)(uid={username}))`
    #[serde(default = "default_ldap_user_filter")]
    pub user_filter: String,
    #[serde(default = "default_ldap_attr_username")]
    pub attr_username: String,
    /// Attribute that becomes the stable subject (`sub = sub_prefix + value`)
    #[serde(default = "default_ldap_attr_username")]
    pub attr_sub: String,
    #[serde(default = "default_ldap_attr_name")]
    pub attr_name: String,
    #[serde(default = "default_ldap_attr_email")]
    pub attr_email: String,
    #[serde(default = "default_ldap_attr_department")]
    pub attr_department: String,
    /// Multi-valued group attribute (`memberOf`)
    #[serde(default = "default_ldap_attr_groups")]
    pub attr_groups: String,
    #[serde(default = "default_ldap_sub_prefix")]
    pub sub_prefix: String,
    /// Group (full DN or CN, case-insensitive) → role added to the token
    #[serde(default)]
    pub group_role_mappings: std::collections::BTreeMap<String, String>,
    /// Roles every LDAP user gets
    #[serde(default = "default_ldap_roles")]
    pub default_roles: Vec<String>,
    /// If set, only members of this group (DN or CN) may sign in
    #[serde(default)]
    pub require_group: Option<String>,
    /// Connect + search + bind time limit, seconds
    #[serde(default = "default_ldap_timeout")]
    pub timeout_secs: u64,
}

fn default_ldap_user_filter() -> String {
    "(&(objectClass=person)(sAMAccountName={username}))".to_string()
}
fn default_ldap_attr_username() -> String {
    "sAMAccountName".to_string()
}
fn default_ldap_attr_name() -> String {
    "displayName".to_string()
}
fn default_ldap_attr_email() -> String {
    "mail".to_string()
}
fn default_ldap_attr_department() -> String {
    "department".to_string()
}
fn default_ldap_attr_groups() -> String {
    "memberOf".to_string()
}
fn default_ldap_sub_prefix() -> String {
    "LDAP-".to_string()
}
fn default_ldap_roles() -> Vec<String> {
    vec!["USER".to_string()]
}
fn default_ldap_timeout() -> u64 {
    8
}

impl Default for LdapAuthConfig {
    fn default() -> Self {
        Self {
            url: String::new(),
            start_tls: false,
            allow_insecure_plaintext: false,
            tls_insecure_skip_verify: false,
            ca_cert_pem: String::new(),
            bind_dn: String::new(),
            bind_password: String::new(),
            base_dn: String::new(),
            user_filter: default_ldap_user_filter(),
            attr_username: default_ldap_attr_username(),
            attr_sub: default_ldap_attr_username(),
            attr_name: default_ldap_attr_name(),
            attr_email: default_ldap_attr_email(),
            attr_department: default_ldap_attr_department(),
            attr_groups: default_ldap_attr_groups(),
            sub_prefix: default_ldap_sub_prefix(),
            group_role_mappings: Default::default(),
            default_roles: default_ldap_roles(),
            require_group: None,
            timeout_secs: default_ldap_timeout(),
        }
    }
}

/// Where short-lived auth state (sessions, one-time tickets/codes, refresh tokens) lives.
/// Read once at startup — changing it requires a restart.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionStoreConfig {
    /// `"memory"` (default, single instance) or `"redis"` (Redis / Valkey, shared by several instances)
    #[serde(default = "default_store_backend")]
    pub backend: String,
    /// `redis://[:password@]host:6379/0` or `rediss://…` (TLS). The `SSO_REDIS_URL` env var overrides it,
    /// so the password can stay out of the config file.
    #[serde(default)]
    pub url: String,
    /// Prefix for every key written to Redis (lets several environments share one server)
    #[serde(default = "default_store_key_prefix")]
    pub key_prefix: String,
    /// Fail startup when Redis is not reachable within this many milliseconds
    #[serde(default = "default_store_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    /// Trusted CA certificate(s) in PEM for `rediss://` (private CA). Without it the public web PKI roots are used.
    #[serde(default)]
    pub ca_cert_pem: String,
    /// With `backend: redis`, keep the per-user state that otherwise lives in the instance's SQLite file (end-user MFA
    /// enrolment and recovery codes, consent grants, password age/history, login-risk history) in Redis, so several
    /// instances behind a load balancer agree. Takes effect at start-up; the first instance copies its local rows over.
    #[serde(default)]
    pub share_user_state: bool,
}

fn default_store_backend() -> String {
    "memory".to_string()
}
fn default_store_key_prefix() -> String {
    "sumunjang:".to_string()
}
fn default_store_connect_timeout_ms() -> u64 {
    3000
}

impl Default for SessionStoreConfig {
    fn default() -> Self {
        Self {
            backend: default_store_backend(),
            url: String::new(),
            key_prefix: default_store_key_prefix(),
            connect_timeout_ms: default_store_connect_timeout_ms(),
            ca_cert_pem: String::new(),
            share_user_state: false,
        }
    }
}

/// Second factor (TOTP, RFC 6238) for Admin console logins.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MfaConfig {
    /// When `true`, every admin must pass a TOTP check after the password (and is forced to enrol
    /// on first login). Off by default: small deployments may not need it.
    #[serde(default)]
    pub enabled: bool,
    /// Issuer label shown in the authenticator app
    #[serde(default = "default_mfa_issuer")]
    pub issuer_label: String,
    /// TOTP for SSO end users: `"off"` (default), `"optional"` (users may enrol from their portal session;
    /// enrolled users must always present a code) or `"required"` (users without a second factor must
    /// enrol before they get a session or token). Directory/IdP-brokered logins are not affected.
    #[serde(default = "default_user_mfa_mode")]
    pub user_mode: String,
}

fn default_user_mfa_mode() -> String {
    "off".to_string()
}

fn default_mfa_issuer() -> String {
    "Sumunjang SSO".to_string()
}

impl Default for MfaConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            issuer_label: default_mfa_issuer(),
            user_mode: default_user_mfa_mode(),
        }
    }
}

/// Per-admin TOTP enrolment state (kept in `admin_auth.mfa_enrollments`, never returned by the config API).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AdminMfaRecord {
    /// Base32 shared secret
    #[serde(default)]
    pub totp_secret: String,
    /// `false` while the admin is still confirming the first code
    #[serde(default)]
    pub enabled: bool,
    /// SHA-256 hashes of unused recovery codes
    #[serde(default)]
    pub recovery_hashes: Vec<String>,
    /// Last accepted TOTP step (replay protection)
    #[serde(default)]
    pub last_used_step: u64,
}

/// Brute-force protection for password logins (admin console and SSO users).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginProtectionConfig {
    /// Master switch (default: true)
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Failed attempts per account within `failure_window_secs` before the account is locked (default: 5)
    #[serde(default = "default_lock_max_failures")]
    pub max_failures: u32,
    /// Sliding window in which failures are counted, seconds (default: 900)
    #[serde(default = "default_lock_secs")]
    pub failure_window_secs: u64,
    /// How long a locked account / IP stays locked, seconds (default: 900)
    #[serde(default = "default_lock_secs")]
    pub lockout_secs: u64,
    /// Failed login responses per client IP within the window before the IP is throttled (default: 50)
    #[serde(default = "default_ip_max_failures")]
    pub ip_max_failures: u32,
    /// Read the client IP from `X-Forwarded-For` / `X-Real-IP` — for login throttling and tunnel IP matching
    /// (only enable behind a trusted reverse proxy that overwrites these headers; default: false)
    #[serde(default)]
    pub trust_forwarded_for: bool,
    /// Number of trusted reverse proxies in front of this server. The client IP is the `N`-th entry counted
    /// from the **right** of `X-Forwarded-For` (each trusted proxy appends the address it saw), so entries the
    /// client prepends are ignored. Default 1.
    #[serde(default = "default_forwarded_hops")]
    pub forwarded_hops: u32,
}

fn default_forwarded_hops() -> u32 {
    1
}

fn default_lock_max_failures() -> u32 {
    5
}
fn default_lock_secs() -> u64 {
    900
}
fn default_ip_max_failures() -> u32 {
    50
}

impl Default for LoginProtectionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_failures: default_lock_max_failures(),
            failure_window_secs: default_lock_secs(),
            lockout_secs: default_lock_secs(),
            ip_max_failures: default_ip_max_failures(),
            trust_forwarded_for: false,
            forwarded_hops: default_forwarded_hops(),
        }
    }
}

/// Per-Admin-Account Notification & Alert Filtering Preferences (Level + Category + Matrix)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminNotificationPrefs {
    /// Enable toast popups for matching events
    #[serde(default = "default_true")]
    pub toast_enabled: bool,
    /// Enable recording/unread badge in live event feed for matching events
    #[serde(default = "default_true")]
    pub feed_enabled: bool,
    /// Level toggles: `"error"`, `"warning"`, `"success"`, `"info"`
    #[serde(default = "default_notification_levels")]
    pub levels: std::collections::BTreeMap<String, bool>,
    /// Category toggles: `"lifecycle"`, `"security"`, `"tunnel"`, `"session"`, `"audit"`, `"apps"`, `"config"`, `"admins"`, `"users"`
    #[serde(default = "default_notification_categories")]
    pub categories: std::collections::BTreeMap<String, bool>,
    /// Optional fine-grained Category × Level matrix overrides (`category -> { level -> enabled }`)
    #[serde(default)]
    pub category_levels: std::collections::BTreeMap<String, std::collections::BTreeMap<String, bool>>,
}

impl Default for AdminNotificationPrefs {
    fn default() -> Self {
        Self {
            toast_enabled: true,
            feed_enabled: true,
            levels: default_notification_levels(),
            categories: default_notification_categories(),
            category_levels: std::collections::BTreeMap::new(),
        }
    }
}

impl AdminNotificationPrefs {
    /// Checks whether a given `(category, severity)` event is enabled for this admin account
    pub fn is_event_enabled(&self, category: &str, severity: &str) -> bool {
        let cat_key = category.trim().to_ascii_lowercase();
        let sev_key = severity.trim().to_ascii_lowercase();

        let cat_enabled = self
            .categories
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(&cat_key))
            .map(|(_, &v)| v)
            .unwrap_or(true);
        if !cat_enabled {
            return false;
        }

        let sev_enabled = self
            .levels
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(&sev_key))
            .map(|(_, &v)| v)
            .unwrap_or(true);
        if !sev_enabled {
            return false;
        }

        if let Some(cat_map) = self
            .category_levels
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(&cat_key))
            .map(|(_, m)| m)
        {
            if let Some(&cell_enabled) = cat_map
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(&sev_key))
                .map(|(_, v)| v)
            {
                return cell_enabled;
            }
        }

        true
    }
}

pub fn default_notification_levels() -> std::collections::BTreeMap<String, bool> {
    let mut m = std::collections::BTreeMap::new();
    m.insert("error".to_string(), true);
    m.insert("warning".to_string(), true);
    m.insert("success".to_string(), true);
    m.insert("info".to_string(), true);
    m
}

pub fn default_notification_categories() -> std::collections::BTreeMap<String, bool> {
    let mut m = std::collections::BTreeMap::new();
    for cat in [
        "lifecycle",
        "security",
        "tunnel",
        "session",
        "audit",
        "apps",
        "config",
        "admins",
        "users",
    ] {
        m.insert(cat.to_string(), true);
    }
    m
}

/// Admin Account stored in the embedded self-DB (`SSO_ADMIN_ACCOUNTS`) and backed up in `sso-config.json`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminAccountRecord {
    pub admin_id: String,
    #[serde(default)]
    pub password_hash: String,
    pub name: String,
    #[serde(default)]
    pub email: String,
    #[serde(default = "default_super_admin_role")]
    pub role: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub require_password_change: bool,
    #[serde(default)]
    pub last_login_at: Option<String>,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub updated_at: String,
    /// Per-account real-time notification filter preferences (by Level & Category)
    #[serde(default)]
    pub notification_prefs: AdminNotificationPrefs,
}

/// Request payload for creating or updating an Admin Account in self-DB (`SSO_ADMIN_ACCOUNTS`)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertAdminAccountRequest {
    pub admin_id: String,
    /// Optional plaintext password when creating or changing password (hashed before storing in DB)
    pub password: Option<String>,
    pub name: String,
    #[serde(default)]
    pub email: String,
    #[serde(default = "default_super_admin_role")]
    pub role: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional notification preferences update
    #[serde(default)]
    pub notification_prefs: Option<AdminNotificationPrefs>,
}

fn default_super_admin_role() -> String {
    "SUPER_ADMIN".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminDatabaseConfig {
    /// DBMS driver for Admin DB: `"sqlite"`, `"postgres"`, `"mysql"`, `"mssql"`, `"oracle"`
    #[serde(default = "default_sqlite_driver")]
    pub driver: String,
    /// Connection string for dedicated Admin DB
    #[serde(default)]
    pub connection_string: String,
    /// Optional custom SQL query to authenticate/fetch admin record by `:admin_id`
    #[serde(default)]
    pub custom_admin_query: Option<String>,
    /// Connection timeout in milliseconds
    #[serde(default = "default_db_timeout_ms")]
    pub connect_timeout_ms: u64,
}

impl Default for AdminDatabaseConfig {
    fn default() -> Self {
        Self {
            driver: default_sqlite_driver(),
            connection_string: String::new(),
            custom_admin_query: None,
            connect_timeout_ms: default_db_timeout_ms(),
        }
    }
}

fn default_sqlite_driver() -> String {
    "sqlite".to_string()
}

fn default_admin_storage_mode() -> String {
    "embedded_sqlite".to_string()
}

pub fn default_db_timeout_ms() -> u64 {
    5000
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminAuthConfig {
    /// 더 쓰지 않는다. 관리자는 언제나 사용자 테이블에서 역할 `SUPER_ADMIN`/`ADMIN`인 사용자다(예전 설정 호환용 필드).
    #[serde(default)]
    pub allow_user_db_admin_role: bool,
    /// Admin session token TTL in seconds (default: 7200 = 2 hours)
    #[serde(default = "default_admin_ttl")]
    pub session_ttl_secs: u64,
    /// Admin & Audit DB storage mode:
    /// - `"embedded_sqlite"` (default): Store `SSO_ADMIN_ACCOUNTS` & `SSO_AUDIT_LOGS` in local/embedded SQLite DB
    /// - `"share_user_db"`: Share the same DBMS connection configured in `database` (Oracle, PostgreSQL, MySQL, MSSQL, SQLite)
    /// - `"dedicated_db"`: Connect to a dedicated external DBMS configured in `admin_database`
    #[serde(default = "default_admin_storage_mode")]
    pub storage_mode: String,
    /// Dedicated external DBMS configuration when `storage_mode == "dedicated_db"`
    #[serde(default)]
    pub admin_database: AdminDatabaseConfig,
    /// 더 쓰지 않는다(예전 `SSO_ADMIN_ACCOUNTS` 사본). 관리자는 사용자 테이블에서 역할 `SUPER_ADMIN`/`ADMIN`인 사용자다.
    /// 시작할 때 비운다. 예전 설정 파일을 읽을 수 있게 필드만 남긴다.
    #[serde(default = "default_admin_seed_accounts")]
    pub seed_accounts: Vec<AdminAccountRecord>,
    /// HMAC key that signs Admin console session tokens. Separate from `jwt_issuer.hmac_secret`
    /// (which legacy services may share). Generated and persisted automatically on first start.
    #[serde(default)]
    pub token_secret: String,
    /// TOTP enrolments keyed by lower-case admin id
    #[serde(default)]
    pub mfa_enrollments: std::collections::BTreeMap<String, AdminMfaRecord>,
}

impl Default for AdminAuthConfig {
    fn default() -> Self {
        Self {
            allow_user_db_admin_role: false,
            session_ttl_secs: 7200,
            storage_mode: default_admin_storage_mode(),
            admin_database: AdminDatabaseConfig::default(),
            seed_accounts: default_admin_seed_accounts(),
            token_secret: String::new(),
            mfa_enrollments: Default::default(),
        }
    }
}

fn default_admin_ttl() -> u64 {
    7200
}

/// 예전 관리자 표의 사본 자리. 관리자 계정은 이제 사용자 테이블의 역할이라 비어 있다(mesh-identity `dynamic_db/accounts.rs`).
pub fn default_admin_seed_accounts() -> Vec<AdminAccountRecord> {
    Vec::new()
}

/// Dynamic Remote Authentication Configuration (`remote_auth`)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteAuthConfig {
    /// Authentication source mode:
    /// - `"internal_db"`: Verify users against internal DB (`database` config)
    /// - `"remote_api"`: Verify users by calling external/remote authentication REST API (`login_endpoint`)
    /// - `"hybrid_remote_first"`: Try remote auth API first, fallback to internal DB on failure
    /// - `"hybrid_db_first"`: Try internal DB first, fallback to remote auth API on failure
    #[serde(default = "default_internal_db_source")]
    pub auth_source: String,
    #[serde(default = "default_remote_login_endpoint")]
    pub login_endpoint: String,
    #[serde(default = "default_post_method")]
    pub http_method: String,
    #[serde(default = "default_remote_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_remote_api_key_header")]
    pub api_key_header: String,
    #[serde(default = "default_remote_api_key")]
    pub api_key: Option<String>,
    #[serde(default)]
    pub custom_headers: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub request_mapping: RemoteRequestMapping,
    #[serde(default)]
    pub response_mapping: RemoteResponseMapping,
}

impl Default for RemoteAuthConfig {
    fn default() -> Self {
        Self {
            auth_source: default_internal_db_source(),
            login_endpoint: default_remote_login_endpoint(),
            http_method: default_post_method(),
            timeout_ms: default_remote_timeout_ms(),
            api_key_header: default_remote_api_key_header(),
            api_key: default_remote_api_key(),
            custom_headers: std::collections::BTreeMap::new(),
            request_mapping: RemoteRequestMapping::default(),
            response_mapping: RemoteResponseMapping::default(),
        }
    }
}

fn default_internal_db_source() -> String {
    "internal_db".to_string()
}
fn default_remote_login_endpoint() -> String {
    "/mock-remote-auth/verify".to_string()
}
fn default_post_method() -> String {
    "POST".to_string()
}
fn default_remote_timeout_ms() -> u64 {
    5000
}
fn default_remote_api_key_header() -> String {
    "X-Remote-Auth-Key".to_string()
}
fn default_remote_api_key() -> Option<String> {
    Some(generate_random_secret())
}

/// API keys older releases shipped in `sso-config.json` / defaults (public — never trust them).
pub const LEGACY_DEFAULT_API_KEYS: [&str; 2] = ["remote-auth-secret-2026", "ext-idp-secret-key-2026"];

/// `true` when an optional API key is missing/blank or one of the public shipped values.
pub fn is_weak_api_key(key: Option<&str>) -> bool {
    match key.map(str::trim) {
        None | Some("") => true,
        Some(k) => LEGACY_DEFAULT_API_KEYS.contains(&k),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteRequestMapping {
    #[serde(default = "default_username_field")]
    pub username_field: String,
    #[serde(default = "default_password_field")]
    pub password_field: String,
    #[serde(default = "default_client_id_field")]
    pub client_id_field: String,
    #[serde(default)]
    pub static_fields: std::collections::BTreeMap<String, serde_json::Value>,
}

impl Default for RemoteRequestMapping {
    fn default() -> Self {
        Self {
            username_field: default_username_field(),
            password_field: default_password_field(),
            client_id_field: default_client_id_field(),
            static_fields: std::collections::BTreeMap::new(),
        }
    }
}

fn default_username_field() -> String {
    "username".to_string()
}
fn default_password_field() -> String {
    "password".to_string()
}
fn default_client_id_field() -> String {
    "client_id".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteResponseMapping {
    #[serde(default = "default_success_field")]
    pub success_field: String,
    #[serde(default = "default_sub_field")]
    pub sub_field: String,
    #[serde(default = "default_username_field")]
    pub username_field: String,
    #[serde(default = "default_name_field")]
    pub name_field: String,
    #[serde(default = "default_email_field")]
    pub email_field: String,
    #[serde(default = "default_department_field")]
    pub department_field: String,
    #[serde(default = "default_roles_field")]
    pub roles_field: String,
    #[serde(default = "default_attributes_field")]
    pub attributes_field: String,
}

impl Default for RemoteResponseMapping {
    fn default() -> Self {
        Self {
            success_field: default_success_field(),
            sub_field: default_sub_field(),
            username_field: default_username_field(),
            name_field: default_name_field(),
            email_field: default_email_field(),
            department_field: default_department_field(),
            roles_field: default_roles_field(),
            attributes_field: default_attributes_field(),
        }
    }
}

fn default_success_field() -> String {
    "authenticated".to_string()
}
fn default_sub_field() -> String {
    "sub".to_string()
}
fn default_name_field() -> String {
    "name".to_string()
}
fn default_email_field() -> String {
    "email".to_string()
}
fn default_department_field() -> String {
    "department".to_string()
}
fn default_roles_field() -> String {
    "roles".to_string()
}
fn default_attributes_field() -> String {
    "attributes".to_string()
}

/// Dynamic Protocol & Windows Intra SSO Integration Specification (`integration_spec`)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegrationSpecConfig {
    /// Only allow SSO authorization & token exchange for registered & enabled apps (`registered_apps`)
    #[serde(default = "default_true")]
    pub enforce_registered_apps: bool,
    /// SSO execution mode: `"hybrid"` (default), `"session_only"` (Agentless), or `"tray_only"`
    #[serde(default = "default_sso_execution_mode")]
    pub sso_execution_mode: String,
    /// Enable Agentless SPA Web Login redirect (`/sso/login`) when no Tray session exists
    #[serde(default = "default_true")]
    pub enable_agentless_web_login: bool,
    /// Enable one-time session ticket issuance for cross-domain / app handoff (`POST /oauth2/v1/session/ticket`)
    #[serde(default = "default_true")]
    pub enable_session_ticket_handoff: bool,
    /// Allow fallback to client IP matching if connection_id is omitted (disabled in strict RDS/VDI multi-user setups)
    #[serde(default = "default_true")]
    pub allow_ip_fallback_matching: bool,
    /// Master SSO cookie name (default: `"sumunjang_sso_sid"`)
    #[serde(default = "default_session_cookie_name")]
    pub session_cookie_name: String,
    /// Master SSO cookie SameSite policy (`"Lax"`, `"None"`, `"Strict"`)
    #[serde(default = "default_cookie_same_site")]
    pub session_cookie_same_site: String,
    /// Master SSO cookie Secure attribute
    #[serde(default)]
    pub session_cookie_secure: bool,
    /// Master Central Session TTL in seconds (default: 28800 = 8 hours)
    #[serde(default = "default_master_session_ttl")]
    pub master_session_ttl_secs: u64,
    /// One-time session ticket TTL in seconds (default: 30s)
    #[serde(default = "default_sso_code_ttl")]
    pub session_ticket_ttl_secs: u64,
    /// Default Access/ID Token TTL in seconds (default: 1800 = 30 mins)
    #[serde(default = "default_access_ttl")]
    pub access_token_ttl_secs: u64,
    /// Default Refresh Token TTL in seconds (default: 1209600 = 14 days)
    #[serde(default = "default_refresh_ttl")]
    pub refresh_token_ttl_secs: u64,
    /// Default one-time SSO authorization_code TTL in seconds (default: 30s)
    #[serde(default = "default_sso_code_ttl")]
    pub sso_code_ttl_secs: u64,
    /// SSE Tunnel Tray approval wait timeout in seconds (default: 5s)
    #[serde(default = "default_tunnel_timeout")]
    pub tunnel_approve_timeout_secs: u64,
    /// Require PKCE by default for authorization_code flows
    #[serde(default)]
    pub require_pkce_by_default: bool,
    /// Allowed PKCE challenge methods
    #[serde(default = "default_allowed_pkce_methods")]
    pub allowed_pkce_methods: Vec<String>,
    /// Allowed OAuth2 grant types
    #[serde(default = "default_allowed_grant_types")]
    pub allowed_grant_types: Vec<String>,
    /// Enable standard Intranet OIDC redirect endpoint (`GET /oauth2/v1/authorize`)
    #[serde(default = "default_true")]
    pub enable_standard_authorize_redirect: bool,
}

impl Default for IntegrationSpecConfig {
    fn default() -> Self {
        Self {
            enforce_registered_apps: true,
            sso_execution_mode: default_sso_execution_mode(),
            enable_agentless_web_login: true,
            enable_session_ticket_handoff: true,
            allow_ip_fallback_matching: false,
            session_cookie_name: default_session_cookie_name(),
            session_cookie_same_site: default_cookie_same_site(),
            session_cookie_secure: false,
            master_session_ttl_secs: default_master_session_ttl(),
            session_ticket_ttl_secs: default_sso_code_ttl(),
            access_token_ttl_secs: default_access_ttl(),
            refresh_token_ttl_secs: default_refresh_ttl(),
            sso_code_ttl_secs: default_sso_code_ttl(),
            tunnel_approve_timeout_secs: default_tunnel_timeout(),
            require_pkce_by_default: false,
            allowed_pkce_methods: default_allowed_pkce_methods(),
            allowed_grant_types: default_allowed_grant_types(),
            enable_standard_authorize_redirect: true,
        }
    }
}

fn default_sso_execution_mode() -> String {
    "hybrid".to_string()
}
fn default_session_cookie_name() -> String {
    "sumunjang_sso_sid".to_string()
}
fn default_cookie_same_site() -> String {
    "Lax".to_string()
}
fn default_master_session_ttl() -> u64 {
    28800
}

fn default_access_ttl() -> u64 {
    1800
}
fn default_refresh_ttl() -> u64 {
    1209600
}
fn default_sso_code_ttl() -> u64 {
    30
}
fn default_tunnel_timeout() -> u64 {
    5
}
/// 기본은 S256만 허용한다(RFC 9700 권고). `plain`·`MD5`·`S512`가 필요한 기존 연동은 설정에 명시한다.
fn default_allowed_pkce_methods() -> Vec<String> {
    vec!["S256".to_string()]
}
/// 기본은 `password` grant를 끈다(RFC 9700). 기존 Windows 트레이 에이전트처럼 비밀번호 grant를 쓰는
/// 연동은 `integration_spec.allowed_grant_types`에 `"password"`를 명시한다.
fn default_allowed_grant_types() -> Vec<String> {
    vec!["authorization_code".to_string(), "refresh_token".to_string()]
}

/// Registered SSO Application / Relying Party (`registered_apps`)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisteredSsoApp {
    #[serde(default = "default_generated_client_id")]
    pub client_id: String,
    #[serde(default = "generate_client_secret")]
    pub client_secret: String,
    pub app_name: String,
    /// `"web"` | `"native"` | `"tray"` | `"service"`
    #[serde(default = "default_web_type")]
    pub app_type: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Allowed CORS / Bridge Web Origins (e.g. `["http://127.0.0.1:5080", "http://localhost:5080"]`)
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    /// Allowed OIDC Redirect URIs (e.g. `["http://127.0.0.1:5080/sso/callback"]`)
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    /// Optional launch URL or native executable path for Tray Agent launcher
    #[serde(default)]
    pub launch_url_or_path: Option<String>,
    /// Require PKCE verification during Step 2 & Step 3
    #[serde(default)]
    pub require_pkce: bool,
    /// Allowed PKCE methods for this app (`["S256"]`, etc.)
    #[serde(default = "default_allowed_pkce_methods")]
    pub allowed_pkce_methods: Vec<String>,
    /// Require `client_secret` validation on `/oauth2/v1/token` exchange
    #[serde(default)]
    pub require_client_secret: bool,
    /// Per-app JWT issuance mode: `"default"` (use server default), `"self"`, or `"relay"`
    #[serde(default = "default_mode_str")]
    pub jwt_mode: String,
    /// Per-app signing algorithm override: `None` (use server default), or `Some("ES256" | "HS256" | "HS384" | "HS512")`
    #[serde(default)]
    pub signing_algorithm: Option<String>,
    /// Optional per-app Access Token TTL override in seconds
    #[serde(default)]
    pub access_token_ttl_secs: Option<u64>,
    /// Optional per-app One-Time SSO Code TTL override in seconds
    #[serde(default)]
    pub sso_code_ttl_secs: Option<u64>,
    #[serde(default = "default_scopes")]
    pub allowed_scopes: Vec<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub created_at: String,
    /// Allow the OAuth2 `client_credentials` grant (machine-to-machine) for this app. Needs the app's
    /// `client_secret` and `"client_credentials"` in `integration_spec.allowed_grant_types`.
    #[serde(default)]
    pub allow_client_credentials: bool,
    /// Roles placed in `client_credentials` access tokens (default: `["SERVICE"]`)
    #[serde(default = "default_service_roles")]
    pub service_roles: Vec<String>,
    /// OIDC Back-Channel Logout endpoint of this app (`https://app/backchannel-logout`). When a master
    /// session this app took part in ends, the server POSTs a signed `logout_token` here.
    #[serde(default)]
    pub backchannel_logout_uri: Option<String>,
    /// Allowed `post_logout_redirect_uri` values for RP-initiated logout (exact match)
    #[serde(default)]
    pub post_logout_redirect_uris: Vec<String>,
    /// Third-party app: the user must approve what it receives (profile, e-mail, roles …) once before any
    /// authorization code is issued to it. First-party apps leave this off (default).
    #[serde(default)]
    pub require_consent: bool,
    /// How long an approval stays valid, days (`0` = until the user revokes it)
    #[serde(default = "default_consent_ttl_days")]
    pub consent_ttl_days: u32,
    /// Allow the OAuth 2.0 Device Authorization Grant (RFC 8628) for this app (CLIs, TVs, headless tools). Needs
    /// `urn:ietf:params:oauth:grant-type:device_code` in `integration_spec.allowed_grant_types`.
    #[serde(default)]
    pub allow_device_grant: bool,
    /// Pushed Authorization Requests (RFC 9126): the app must send its authorization request to `/oauth2/v1/par`
    /// first and then use the returned `request_uri`; plain query-string `/authorize` requests are refused.
    #[serde(default)]
    pub require_par: bool,
}

fn default_consent_ttl_days() -> u32 {
    365
}

fn default_service_roles() -> Vec<String> {
    vec!["SERVICE".to_string()]
}

/// Request payload for self-issuing / auto-numbering SSO App credentials (`POST /api/admin/apps/issue-key`)
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct IssueSsoAppKeyRequest {
    /// Optional app type (`"web"`, `"native"`, `"tray"`, `"service"`) used for default client_id prefix
    pub app_type: Option<String>,
    /// Optional custom prefix for random `client_id` numbering (e.g. `"sumunjang-web"`)
    pub client_id_prefix: Option<String>,
    /// Key format: `"ksec"` (default Base64URL), `"hex64"` (256-bit Hex), `"hex32"` (128-bit Hex), `"alnum24"` (24-char alphanumeric)
    pub key_format: Option<String>,
    /// Optional custom prefix for the issued auth key
    pub key_prefix: Option<String>,
}

/// Response payload containing self-issued SSO App credentials
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssueSsoAppKeyResponse {
    pub client_id: String,
    pub client_secret: String,
    pub key_format: String,
    pub issued_at: String,
}

fn default_generated_client_id() -> String {
    generate_client_id(None)
}
fn default_web_type() -> String {
    "web".to_string()
}
fn default_mode_str() -> String {
    "default".to_string()
}
fn default_scopes() -> Vec<String> {
    vec![
        "openid".to_string(),
        "profile".to_string(),
        "email".to_string(),
        "roles".to_string(),
        "attributes".to_string(),
    ]
}

/// Generates a random SSO `client_id` with an optional prefix (e.g. `sumunjang-web-8f3a1b2c`).
pub fn generate_client_id(prefix: Option<&str>) -> String {
    let clean_prefix = prefix
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("sumunjang-app");
    let mut bytes = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut bytes);
    format!("{}-{}", clean_prefix, bytes_to_hex(&bytes))
}

/// Self-issues a cryptographic SSO authentication key (`client_secret`) in the requested format.
/// Supported `key_format` values:
/// - `"ksec"` | `"base64url"` (default): `ksec_<32-char URL-safe Base64 from 24 random bytes>`
/// - `"hex64"` | `"sha256"`: 64-character lowercase hex string (256-bit entropy)
/// - `"hex32"` | `"md5"`: 32-character lowercase hex string (128-bit entropy)
/// - `"alnum24"` | `"alnum"`: 24-character alphanumeric random string
pub fn generate_sso_auth_key(key_format: Option<&str>, key_prefix: Option<&str>) -> String {
    let fmt = key_format
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("ksec")
        .to_ascii_lowercase();
    let custom_prefix = key_prefix.map(str::trim).filter(|s| !s.is_empty());

    let raw_body = match fmt.as_str() {
        "hex64" | "sha256" | "hex256" => {
            let mut bytes = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut bytes);
            bytes_to_hex(&bytes)
        }
        "hex32" | "md5" | "hex128" => {
            let mut bytes = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut bytes);
            bytes_to_hex(&bytes)
        }
        "alnum24" | "alnum" | "random" => {
            const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
            let mut bytes = [0u8; 24];
            rand::thread_rng().fill_bytes(&mut bytes);
            bytes
                .iter()
                .map(|&b| CHARSET[(b as usize) % CHARSET.len()] as char)
                .collect()
        }
        _ => {
            let mut bytes = [0u8; 24];
            rand::thread_rng().fill_bytes(&mut bytes);
            let encoded = URL_SAFE_NO_PAD.encode(bytes);
            if let Some(pfx) = custom_prefix {
                return format!("{}_{}", pfx.trim_end_matches('_'), encoded);
            }
            return format!("ksec_{}", encoded);
        }
    };

    if let Some(pfx) = custom_prefix {
        format!("{}_{}", pfx.trim_end_matches('_'), raw_body)
    } else {
        raw_body
    }
}

pub fn generate_client_secret() -> String {
    generate_sso_auth_key(Some("ksec"), None)
}

/// 예전 판이 기본 앱에 넣던 고정 client_secret(`ksec_<이름>_2026_default`)인지 본다. 소스에 공개된 값이라 쓰면 안 된다.
pub fn is_published_default_client_secret(secret: &str) -> bool {
    secret.starts_with("ksec_") && secret.ends_with("_2026_default")
}

/// 새 설치의 기본 SSO 앱. client_secret은 부를 때마다 무작위로 만든다(설정 파일에 저장된 값을 쓴다).
pub fn default_registered_apps() -> Vec<RegisteredSsoApp> {
    vec![
        RegisteredSsoApp {
            client_id: "mesh-tray-agent".to_string(),
            client_secret: generate_client_secret(),
            app_name: "Sumunjang Windows Tray SSO 에이전트".to_string(),
            app_type: "tray".to_string(),
            enabled: true,
            allowed_origins: vec![
                "http://127.0.0.1:19876".to_string(),
                "http://localhost:19876".to_string(),
            ],
            redirect_uris: vec!["http://127.0.0.1:19876/callback".to_string()],
            launch_url_or_path: Some("http://127.0.0.1:19876".to_string()),
            require_pkce: false,
            allowed_pkce_methods: default_allowed_pkce_methods(),
            require_client_secret: false,
            jwt_mode: "self".to_string(),
            signing_algorithm: Some("ES256".to_string()),
            access_token_ttl_secs: Some(1800),
            sso_code_ttl_secs: Some(30),
            allowed_scopes: default_scopes(),
            description: "Windows 시스템 트레이 및 DPAPI 마스터 세션 관리 에이전트".to_string(),
            created_at: "2026-01-01 09:00:00".to_string(),
            allow_client_credentials: false,
            require_consent: false,
            consent_ttl_days: 365,
            allow_device_grant: false,
            require_par: false,
            service_roles: default_service_roles(),
            backchannel_logout_uri: None,
            post_logout_redirect_uris: vec![],
        },
        RegisteredSsoApp {
            client_id: "sumunjang-web-portal".to_string(),
            client_secret: generate_client_secret(),
            app_name: "Sumunjang 사내 통합 웹 포털".to_string(),
            app_type: "web".to_string(),
            enabled: true,
            allowed_origins: vec![
                "http://127.0.0.1:5080".to_string(),
                "http://localhost:5080".to_string(),
                "http://127.0.0.1:3000".to_string(),
                "http://localhost:3000".to_string(),
            ],
            redirect_uris: vec![
                "http://127.0.0.1:5080/sso/callback".to_string(),
                "http://localhost:5080/sso/callback".to_string(),
            ],
            launch_url_or_path: Some("http://127.0.0.1:5080".to_string()),
            require_pkce: false,
            allowed_pkce_methods: default_allowed_pkce_methods(),
            require_client_secret: false,
            jwt_mode: "default".to_string(),
            signing_algorithm: None,
            access_token_ttl_secs: None,
            sso_code_ttl_secs: None,
            allowed_scopes: default_scopes(),
            description: "사내 인트라넷 통합 웹 포털 (SSE 터널, 로컬 브릿지 및 Push 런처 연동)".to_string(),
            created_at: "2026-01-01 09:00:00".to_string(),
            allow_client_credentials: false,
            require_consent: false,
            consent_ttl_days: 365,
            allow_device_grant: false,
            require_par: false,
            service_roles: default_service_roles(),
            backchannel_logout_uri: None,
            post_logout_redirect_uris: vec![],
        },
        RegisteredSsoApp {
            client_id: "sumunjang-native-erp".to_string(),
            client_secret: generate_client_secret(),
            app_name: "Sumunjang Native ERP 데스크톱 앱".to_string(),
            app_type: "native".to_string(),
            enabled: true,
            allowed_origins: vec![],
            redirect_uris: vec!["sumunjang-erp://sso/callback".to_string()],
            launch_url_or_path: Some("sumunjang-sample-native.exe".to_string()),
            require_pkce: false,
            allowed_pkce_methods: default_allowed_pkce_methods(),
            require_client_secret: false,
            jwt_mode: "default".to_string(),
            signing_algorithm: None,
            access_token_ttl_secs: None,
            sso_code_ttl_secs: None,
            allowed_scopes: default_scopes(),
            description: "Windows Native ERP 클라이언트 프로그램 (PKCE Pull & CLI Push 연동)".to_string(),
            created_at: "2026-01-01 09:00:00".to_string(),
            allow_client_credentials: false,
            require_consent: false,
            consent_ttl_days: 365,
            allow_device_grant: false,
            require_par: false,
            service_roles: default_service_roles(),
            backchannel_logout_uri: None,
            post_logout_redirect_uris: vec![],
        },
        RegisteredSsoApp {
            client_id: "sumunjang-external-relay-demo".to_string(),
            client_secret: generate_client_secret(),
            app_name: "외부 인증서버(IdP) 중계 발급 데모 앱".to_string(),
            app_type: "native".to_string(),
            enabled: true,
            allowed_origins: vec!["http://127.0.0.1:5080".to_string()],
            redirect_uris: vec!["http://127.0.0.1:5080/sso/callback".to_string()],
            launch_url_or_path: Some("sumunjang-sample-native.exe --client-id sumunjang-external-relay-demo".to_string()),
            require_pkce: true,
            allowed_pkce_methods: vec!["S256".to_string()],
            require_client_secret: false,
            jwt_mode: "relay".to_string(),
            signing_algorithm: Some("ES256".to_string()),
            access_token_ttl_secs: Some(1800),
            sso_code_ttl_secs: Some(30),
            allowed_scopes: default_scopes(),
            description: "외부 레거시 IdP로 JWT 발급을 중계(Relay)하는 전용 연동 앱".to_string(),
            created_at: "2026-01-01 09:00:00".to_string(),
            allow_client_credentials: false,
            require_consent: false,
            consent_ttl_days: 365,
            allow_device_grant: false,
            require_par: false,
            service_roles: default_service_roles(),
            backchannel_logout_uri: None,
            post_logout_redirect_uris: vec![],
        },
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwtIssuerConfig {
    /// Default issuance mode: "self" (Sumunjang local signing) or "relay" (Relay via external Auth Server)
    pub mode: String,
    /// Dynamic JWT signing algorithm: "ES256" (default), "HS256" (HMAC-SHA256), "HS384", "HS512" (HMAC-SHA512)
    #[serde(default = "default_es256")]
    pub signing_algorithm: String,
    /// Shared secret when using symmetric HMAC signing ("HS256" / "HS384" / "HS512") for legacy services
    #[serde(default = "default_hmac_secret")]
    pub hmac_secret: String,
    /// External Auth Server (IdP) configuration for relay issuance
    pub external_idp: Option<ExternalIdpRelayConfig>,
    /// Optional per-client override (`client_id` -> `"self"` | `"relay"`)
    #[serde(default)]
    pub client_mode_overrides: std::collections::BTreeMap<String, String>,
    /// How long a rotated-out ES256 signing key stays in the JWKS and keeps verifying older tokens.
    /// Should be at least the longest token lifetime (refresh tokens are opaque and unaffected). 0 = keep until purged by hand.
    #[serde(default = "default_retired_key_retention_secs")]
    pub retired_key_retention_secs: u64,
}

fn default_retired_key_retention_secs() -> u64 {
    7 * 24 * 3600
}

fn default_es256() -> String {
    "ES256".to_string()
}

/// Publicly known value that older releases shipped as the default `hmac_secret`. Never trust it.
pub const LEGACY_DEFAULT_HMAC_SECRET: &str = "sumunjang-legacy-hmac-secret-key-2026-sha256-sha512";

/// Minimum accepted length (bytes) for HMAC / admin-token secrets.
pub const MIN_SECRET_LEN: usize = 32;

/// 256-bit random secret, hex encoded (64 chars).
pub fn generate_random_secret() -> String {
    let mut buf = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{:02x}", b)).collect()
}

/// `true` when `secret` is the known legacy default or too short to be a safe HMAC key.
pub fn is_weak_secret(secret: &str) -> bool {
    secret == LEGACY_DEFAULT_HMAC_SECRET || secret.len() < MIN_SECRET_LEN
}

fn default_hmac_secret() -> String {
    generate_random_secret()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalIdpRelayConfig {
    pub provider_name: String,
    pub token_endpoint: String,
    pub jwks_uri: Option<String>,
    pub api_key: Option<String>,
    #[serde(default = "default_true")]
    pub forward_user_attributes: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DynamicUserDbConfig {
    /// Database driver type: `"embedded_sql"`, `"sqlite"`, `"postgres"`, `"mysql"`, `"mssql"`, `"oracle"`
    pub driver: String,
    /// Connection string (e.g. `":memory:"`, `"file:sumunjang_hr.db"`, `"postgres://..."`, `"mysql://..."`, `"mssql://..."`, `"oracle://..."`)
    pub connection_string: String,
    /// User lookup execution mode:
    /// - `"snapshot_rcu"` (default): Preload active users into zero-lock RCU in-memory snapshot + fallback to Direct SQL on cache miss
    /// - `"direct_sql"`: Always execute live parameterized SQL queries against target DBMS without full table preload
    /// - `"hybrid_cache"`: Execute Direct SQL on demand and cache authenticated/fetched users in memory
    #[serde(default = "default_query_mode")]
    pub query_mode: String,
    /// SQL query executed to fetch a user row by `:username` parameter
    pub user_query_by_username: String,
    /// SQL query executed to fetch a user row by `:sub` parameter (for token refresh / userinfo)
    pub user_query_by_sub: String,
    /// Optional explicit SQL query to scan all active users when building an RCU snapshot
    #[serde(default)]
    pub user_query_all: Option<String>,
    /// Connection timeout in milliseconds (default: 5000)
    #[serde(default = "default_db_timeout_ms")]
    pub connect_timeout_ms: u64,
    /// Dynamic column mapping rules
    pub column_mapping: ColumnMappingConfig,
    /// Dynamic password hashing & encryption verification specification (supports MD5, SHA256, SHA512, plain, auto)
    #[serde(default)]
    pub password_crypto: PasswordCryptoConfig,
    /// Optional initialization SQL (for embedded memory DB seeding or schema setup)
    #[serde(default)]
    pub init_sql: Vec<String>,
}

pub fn default_query_mode() -> String {
    "snapshot_rcu".to_string()
}

/// Request payload for testing DBMS connectivity (`POST /api/admin/test/db-connection`)
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DbConnectionTestRequest {
    /// Target scope: `"user_db"` (default) or `"admin_db"`
    #[serde(default)]
    pub target: Option<String>,
    pub driver: Option<String>,
    pub connection_string: Option<String>,
    pub test_query: Option<String>,
    pub connect_timeout_ms: Option<u64>,
}

/// Response payload from DBMS connectivity diagnostic test
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbConnectionTestResponse {
    pub success: bool,
    pub target: String,
    pub driver: String,
    pub dialect: String,
    pub elapsed_ms: u128,
    pub dbms_version: Option<String>,
    pub sample_row_count: Option<usize>,
    pub rewritten_query: Option<String>,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Dynamic Password Hashing / Encryption Verification Config (`password_crypto`)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordCryptoConfig {
    /// Hash algorithm:
    /// - `"auto"`: Automatically detects `{MD5}`, `{SHA256}`, `{SHA512}`, `{PLAIN}` prefix or hex length (32=MD5, 64=SHA256, 128=SHA512, else plain)
    /// - `"sha256"`: Force SHA-256 verification
    /// - `"sha512"`: Force SHA-512 verification
    /// - `"md5"`: Force legacy MD5 verification
    /// - `"plain"`: Plaintext comparison
    #[serde(default = "default_auto")]
    pub algorithm: String,
    /// Digest output encoding: `"auto"` (matches Hex upper/lower, Base64, or Base64Url automatically), `"hex"`, `"base64"`, `"base64url"`
    #[serde(default = "default_auto")]
    pub encoding: String,
    /// Optional DB column name containing per-user salt (e.g. `"PWD_SALT"`)
    #[serde(default)]
    pub salt_column: Option<String>,
    /// Optional static salt string applied to all passwords
    #[serde(default)]
    pub static_salt: Option<String>,
    /// Salt combination order: `"prefix"` (`salt + password`), `"suffix"` (`password + salt`), or `"none"`
    #[serde(default = "default_none_pos")]
    pub salt_position: String,
}

impl Default for PasswordCryptoConfig {
    fn default() -> Self {
        Self {
            algorithm: "auto".to_string(),
            encoding: "auto".to_string(),
            salt_column: None,
            static_salt: None,
            salt_position: "none".to_string(),
        }
    }
}

fn default_auto() -> String {
    "auto".to_string()
}

fn default_none_pos() -> String {
    "none".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ColumnMappingConfig {
    /// DB column mapped to OIDC `sub` (Unique ID, e.g. "EMP_NO" or "USER_ID")
    pub sub_column: String,
    /// DB column mapped to `username` (Login ID, e.g. "LOGIN_ID")
    pub username_column: String,
    /// DB column used to verify password (never exposed in JWT or UserInfo, e.g. "PWD_HASH" or "LOGIN_PWD")
    pub password_column: String,
    /// DB column mapped to `name` (Full name, e.g. "KOR_NM" or "USER_NM")
    pub name_column: String,
    /// Optional DB column mapped to `email`
    pub email_column: Option<String>,
    /// Optional DB column mapped to `department`
    pub department_column: Option<String>,
    /// Optional DB column mapped to `roles` (comma-separated or JSON array)
    pub roles_column: Option<String>,
    /// Explicit mapping of `<JWT claim key> -> <DB column name>` for extra attributes
    /// e.g. { "emp_no": "EMP_NO", "position": "POS_NM", "mobile": "CELL_NO", "company_cd": "COMP_CD" }
    #[serde(default)]
    pub extra_attributes: std::collections::BTreeMap<String, String>,
    /// When true, any other columns returned by `SELECT` (except `password_column`) are automatically
    /// included in `user.attributes` and JWT claims!
    #[serde(default = "default_true")]
    pub include_unmapped_columns: bool,
}

fn default_true() -> bool {
    true
}

/// Login and portal branding customization config
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginBrandingConfig {
    #[serde(default = "default_branding_logo_type")]
    pub logo_type: String,
    #[serde(default = "default_branding_logo_value")]
    pub logo_value: String,
    #[serde(default = "default_branding_logo_height")]
    pub logo_height: u32,
    #[serde(default = "default_branding_page_title")]
    pub page_title: String,
    #[serde(default = "default_branding_header_title")]
    pub header_title: String,
    #[serde(default = "default_branding_header_subtitle")]
    pub header_subtitle: String,
    #[serde(default = "default_branding_username_label")]
    pub username_label: String,
    #[serde(default = "default_branding_username_placeholder")]
    pub username_placeholder: String,
    #[serde(default = "default_branding_password_label")]
    pub password_label: String,
    #[serde(default = "default_branding_password_placeholder")]
    pub password_placeholder: String,
    #[serde(default = "default_branding_submit_button_text")]
    pub submit_button_text: String,
    #[serde(default)]
    pub notice_enabled: bool,
    #[serde(default = "default_branding_notice_type")]
    pub notice_type: String,
    #[serde(default)]
    pub notice_text: String,
    #[serde(default)]
    pub footer_text: String,
    #[serde(default = "default_branding_primary_color")]
    pub primary_color: String,
    #[serde(default = "default_branding_button_color")]
    pub button_color: String,
    #[serde(default)]
    pub show_demo_accounts: bool,
    #[serde(default = "default_true")]
    pub show_portal_link: bool,
    #[serde(default = "default_true")]
    pub show_admin_link: bool,
}

impl Default for LoginBrandingConfig {
    fn default() -> Self {
        Self {
            logo_type: default_branding_logo_type(),
            logo_value: default_branding_logo_value(),
            logo_height: default_branding_logo_height(),
            page_title: default_branding_page_title(),
            header_title: default_branding_header_title(),
            header_subtitle: default_branding_header_subtitle(),
            username_label: default_branding_username_label(),
            username_placeholder: default_branding_username_placeholder(),
            password_label: default_branding_password_label(),
            password_placeholder: default_branding_password_placeholder(),
            submit_button_text: default_branding_submit_button_text(),
            notice_enabled: false,
            notice_type: default_branding_notice_type(),
            notice_text: String::new(),
            footer_text: String::new(),
            primary_color: default_branding_primary_color(),
            button_color: default_branding_button_color(),
            show_demo_accounts: false,
            show_portal_link: true,
            show_admin_link: true,
        }
    }
}

fn default_branding_logo_type() -> String {
    "emoji".to_string()
}
fn default_branding_logo_value() -> String {
    "🦀".to_string()
}
fn default_branding_logo_height() -> u32 {
    48
}
fn default_branding_page_title() -> String {
    "Sumunjang Single Sign-On".to_string()
}
fn default_branding_header_title() -> String {
    "Sumunjang Single Sign-On".to_string()
}
fn default_branding_header_subtitle() -> String {
    "Agentless 중앙 웹 세션 기반 통합 인증".to_string()
}
fn default_branding_username_label() -> String {
    "아이디".to_string()
}
fn default_branding_username_placeholder() -> String {
    "아이디를 입력하세요".to_string()
}
fn default_branding_password_label() -> String {
    "비밀번호".to_string()
}
fn default_branding_password_placeholder() -> String {
    "비밀번호를 입력하세요".to_string()
}
fn default_branding_submit_button_text() -> String {
    "로그인 및 계속".to_string()
}
fn default_branding_notice_type() -> String {
    "info".to_string()
}
fn default_branding_primary_color() -> String {
    "#38bdf8".to_string()
}
fn default_branding_button_color() -> String {
    "#0284c7".to_string()
}
