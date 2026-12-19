//! OIDC core DTOs: discovery, JWKS, claims, token and tray-bridge models.

use serde::{Deserialize, Serialize};

pub const DEFAULT_AUTH_SERVER_PORT: u16 = 4000;
pub const DEFAULT_AUTH_SERVER_URL: &str = "http://127.0.0.1:4000";

pub const DEFAULT_TRAY_BRIDGE_PORT: u16 = 19876;
pub const DEFAULT_TRAY_BRIDGE_URL: &str = "http://127.0.0.1:19876";

pub const DEFAULT_SAMPLE_WEB_PORT: u16 = 5080;
pub const DEFAULT_SAMPLE_WEB_URL: &str = "http://127.0.0.1:5080";

/// OIDC Discovery Document (`/.well-known/openid-configuration`)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcDiscoveryDocument {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
    pub jwks_uri: String,
    pub sso_code_endpoint: String,
    pub revocation_endpoint: String,
    pub response_types_supported: Vec<String>,
    pub grant_types_supported: Vec<String>,
    pub subject_types_supported: Vec<String>,
    pub id_token_signing_alg_values_supported: Vec<String>,
    pub code_challenge_methods_supported: Vec<String>,
    /// 토큰과 userinfo가 내보내는 클레임
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub claims_supported: Vec<String>,
    /// RP-Initiated Logout endpoint
    #[serde(default)]
    pub end_session_endpoint: String,
    #[serde(default)]
    pub backchannel_logout_supported: bool,
    #[serde(default)]
    pub backchannel_logout_session_supported: bool,
    /// RFC 7662 Token Introspection
    #[serde(default)]
    pub introspection_endpoint: String,
    /// RFC 8628 Device Authorization endpoint
    #[serde(default)]
    pub device_authorization_endpoint: String,
    /// RFC 9126 Pushed Authorization Request endpoint
    #[serde(default)]
    pub pushed_authorization_request_endpoint: String,
}

/// JSON Web Key Set (`/.well-known/jwks.json`)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwksDocument {
    pub keys: Vec<JwkKey>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwkKey {
    pub kty: String,
    pub crv: String,
    pub kid: String,
    #[serde(rename = "use")]
    pub key_use: String,
    pub alg: String,
    pub x: String,
    pub y: String,
}

/// Standard OIDC + Custom Dynamic SSO JWT Claims
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwtClaims {
    /// Subject (Unique User ID mapped from configured ID column)
    pub sub: String,
    /// Issuer URL
    pub iss: String,
    /// Audience (Client ID)
    pub aud: String,
    /// Expiration time (Unix timestamp)
    pub exp: usize,
    /// Issued at (Unix timestamp)
    pub iat: usize,
    /// JWT ID
    pub jti: String,
    /// Token use: "access" or "id"
    pub token_use: String,
    /// User display name (mapped from configured Name column)
    pub name: String,
    /// User email (optional, can also be in attributes)
    #[serde(default)]
    pub email: String,
    /// Department name (optional, can also be in attributes)
    #[serde(default)]
    pub department: String,
    /// Assigned roles
    #[serde(default)]
    pub roles: Vec<String>,
    /// Dynamic extra user attributes mapped from DB columns (e.g. emp_no, position, phone, custom fields)
    #[serde(default)]
    pub attributes: std::collections::BTreeMap<String, serde_json::Value>,
    /// Optional OIDC nonce
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    /// Per-app opaque session id (`id_token` only): matches the `sid` of the back-channel `logout_token`,
    /// so an app can map a logout to the local session it created. Never the real session cookie value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    /// OIDC 표준: 로그인 ID. 사용자 토큰에만 넣는다.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_username: Option<String>,
    /// OIDC 표준: 이메일 확인 여부. 원천(DB 속성 `email_verified`)에 값이 있을 때만 넣는다.
    /// 값이 없으면 확인됐다고 가정하지 않고 클레임을 생략한다.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
    /// 그룹: 역할 + 속성 `groups`. 이후 mesh-directory 그룹 규칙의 계산 결과가 더해진다.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
}

impl UserInfo {
    /// `preferred_username` 클레임 값. 로그인 ID가 비어 있으면 없음.
    pub fn preferred_username(&self) -> Option<String> {
        let u = self.username.trim();
        (!u.is_empty()).then(|| u.to_string())
    }

    /// `email_verified` 클레임 값. 이메일이 없거나 속성 `email_verified`가 없으면 없음.
    /// 속성은 bool, 숫자(0/1), 문자열(true/false, Y/N, 1/0)을 받는다. 알 수 없는 값은 없음으로 본다.
    pub fn email_verified(&self) -> Option<bool> {
        if self.email.trim().is_empty() {
            return None;
        }
        match self.attributes.get("email_verified")? {
            serde_json::Value::Bool(b) => Some(*b),
            serde_json::Value::Number(n) => match n.as_i64() {
                Some(1) => Some(true),
                Some(0) => Some(false),
                _ => None,
            },
            serde_json::Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
                "true" | "y" | "yes" | "1" => Some(true),
                "false" | "n" | "no" | "0" => Some(false),
                _ => None,
            },
            _ => None,
        }
    }

    /// `groups` 클레임 값: 역할과 속성 `groups`(문자열 배열 또는 쉼표 구분 문자열)의 합집합.
    /// 빈 값은 버리고, 정렬해 중복을 없앤다.
    pub fn groups(&self) -> Vec<String> {
        let mut out: Vec<String> = self.roles.iter().map(|r| r.trim().to_string()).collect();
        match self.attributes.get("groups") {
            Some(serde_json::Value::Array(a)) => {
                out.extend(a.iter().filter_map(|v| v.as_str()).map(|s| s.trim().to_string()))
            }
            Some(serde_json::Value::String(s)) => out.extend(s.split(',').map(|g| g.trim().to_string())),
            _ => {}
        }
        out.retain(|g| !g.is_empty());
        out.sort();
        out.dedup();
        out
    }
}

/// User profile returned by `/oauth2/v1/userinfo`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserInfo {
    /// Unique User ID (mapped from DB `id_column`)
    pub sub: String,
    /// Login ID (mapped from DB `username_column`)
    pub username: String,
    /// Display Name (mapped from DB `name_column`)
    pub name: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub department: String,
    #[serde(default)]
    pub roles: Vec<String>,
    /// Dynamic extra attributes configured via `sso-config.json` column_mapping
    #[serde(default)]
    pub attributes: std::collections::BTreeMap<String, serde_json::Value>,
}

/// OAuth2 / OIDC Token Endpoint Request (`POST /oauth2/v1/token`)
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TokenRequest {
    /// "password" | "refresh_token" | "authorization_code"
    pub grant_type: String,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    /// For grant_type = "password"
    pub username: Option<String>,
    pub password: Option<String>,
    /// For grant_type = "refresh_token"
    pub refresh_token: Option<String>,
    /// For grant_type = "urn:ietf:params:oauth:grant-type:device_code"
    #[serde(default)]
    pub device_code: Option<String>,
    /// For grant_type = "authorization_code"
    pub code: Option<String>,
    pub code_verifier: Option<String>,
    pub redirect_uri: Option<String>,
    pub scope: Option<String>,
    /// For grant_type = "password": TOTP (or recovery) code when the user has MFA (`mfa.user_mode`)
    #[serde(default)]
    pub mfa_code: Option<String>,
}

/// OAuth2 / OIDC Token Endpoint Response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub id_token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    pub token_type: String,
    pub expires_in: u64,
    pub scope: String,
    pub user: UserInfo,
}

/// Standard OAuth2 Error Response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthErrorResponse {
    pub error: String,
    pub error_description: String,
}

/// Request from Authenticated Tray Agent to Auth Server (`POST /oauth2/v1/sso-code`)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateSsoCodeRequest {
    pub client_id: String,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub nonce: Option<String>,
    pub target_origin: Option<String>,
}

/// Response from Auth Server containing short-lived one-time `authorization_code`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateSsoCodeResponse {
    pub code: String,
    pub client_id: String,
    pub expires_in: u64,
}

/// Local Tray Bridge Status (`GET http://127.0.0.1:19876/sso/status`)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrayStatusResponse {
    pub authenticated: bool,
    pub user: Option<UserInfo>,
    pub auth_server_url: String,
    pub tray_version: String,
    #[serde(default)]
    pub connection_id: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
}

/// Local Tray Bridge Authorize Query (`GET http://127.0.0.1:19876/sso/authorize`)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrayAuthorizeQuery {
    pub client_id: String,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub nonce: Option<String>,
    pub state: Option<String>,
}

/// Local Tray Bridge Authorize Response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrayAuthorizeResponse {
    pub code: String,
    pub client_id: String,
    pub expires_in: u64,
    pub state: Option<String>,
    pub user: UserInfo,
}

#[cfg(test)]
mod claim_tests {
    use super::*;
    use serde_json::json;

    fn user(attrs: serde_json::Value) -> UserInfo {
        UserInfo {
            sub: "u1".into(),
            username: "thhan".into(),
            name: "한태호".into(),
            email: "thhan@example.com".into(),
            department: String::new(),
            roles: vec!["USER".into(), "ADMIN".into()],
            attributes: serde_json::from_value(attrs).unwrap(),
        }
    }

    #[test]
    fn preferred_username_from_login_id() {
        assert_eq!(user(json!({})).preferred_username().as_deref(), Some("thhan"));
        let mut u = user(json!({}));
        u.username = "  ".into();
        assert_eq!(u.preferred_username(), None);
    }

    #[test]
    fn email_verified_only_from_source() {
        assert_eq!(user(json!({})).email_verified(), None);
        assert_eq!(user(json!({"email_verified": true})).email_verified(), Some(true));
        assert_eq!(user(json!({"email_verified": "N"})).email_verified(), Some(false));
        assert_eq!(user(json!({"email_verified": 1})).email_verified(), Some(true));
        assert_eq!(user(json!({"email_verified": "maybe"})).email_verified(), None);
        let mut u = user(json!({"email_verified": true}));
        u.email.clear();
        assert_eq!(u.email_verified(), None);
    }

    #[test]
    fn groups_merge_roles_and_attribute() {
        assert_eq!(user(json!({})).groups(), vec!["ADMIN", "USER"]);
        assert_eq!(
            user(json!({"groups": ["dev", "USER", " "]})).groups(),
            vec!["ADMIN", "USER", "dev"]
        );
        assert_eq!(user(json!({"groups": "ops, dev"})).groups(), vec!["ADMIN", "USER", "dev", "ops"]);
    }

    #[test]
    fn claims_roundtrip_and_old_tokens_still_parse() {
        let u = user(json!({"email_verified": true, "groups": ["dev"]}));
        let c = JwtClaims {
            sub: u.sub.clone(),
            iss: "https://idp".into(),
            aud: "app".into(),
            exp: 2,
            iat: 1,
            jti: "j".into(),
            token_use: "id".into(),
            name: u.name.clone(),
            email: u.email.clone(),
            department: String::new(),
            roles: u.roles.clone(),
            attributes: Default::default(),
            nonce: None,
            sid: None,
            preferred_username: u.preferred_username(),
            email_verified: u.email_verified(),
            groups: u.groups(),
        };
        let v = serde_json::to_value(&c).unwrap();
        assert_eq!(v["preferred_username"], "thhan");
        assert_eq!(v["email_verified"], true);
        assert_eq!(v["groups"], json!(["ADMIN", "USER", "dev"]));

        // 이전 서버가 발급한 토큰(새 클레임 없음)도 그대로 읽혀야 한다.
        let old = json!({"sub":"u1","iss":"i","aud":"a","exp":2,"iat":1,"jti":"j","token_use":"access","name":"n"});
        let parsed: JwtClaims = serde_json::from_value(old).unwrap();
        assert!(parsed.preferred_username.is_none() && parsed.email_verified.is_none() && parsed.groups.is_empty());

        // 값이 없으면 클레임을 내보내지 않는다.
        let none = JwtClaims { preferred_username: None, email_verified: None, groups: vec![], ..c };
        let v = serde_json::to_value(&none).unwrap();
        assert!(v.get("preferred_username").is_none() && v.get("email_verified").is_none() && v.get("groups").is_none());
    }
}
