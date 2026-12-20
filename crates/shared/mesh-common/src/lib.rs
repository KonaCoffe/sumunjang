//! Shared DTOs, configuration models and crypto/PKCE utilities for the Sumunjang SSO workspace.

mod oidc;
mod tunnel_session;
mod admin_hub;
mod config;
mod crypto;
mod totp;

pub use oidc::*;
pub use tunnel_session::*;
pub use admin_hub::*;
pub use config::*;
pub use crypto::*;
pub use totp::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pkce_s256_roundtrip() {
        let pair = generate_pkce_pair();
        assert_eq!(pair.code_challenge_method, "S256");
        assert!(verify_pkce(
            Some(&pair.code_challenge),
            Some("S256"),
            Some(&pair.code_verifier)
        ));
        assert!(!verify_pkce(
            Some(&pair.code_challenge),
            Some("S256"),
            Some("wrong-verifier")
        ));
        assert!(!verify_pkce(Some(&pair.code_challenge), Some("S256"), None));
    }

    #[test]
    fn test_dynamic_password_hashes_md5_sha256_sha512() {
        let cfg_auto = PasswordCryptoConfig::default();

        // 1. MD5 (32-char hex auto-detected)
        let md5_hash = compute_hash_hex("md5", "pass1234").unwrap();
        assert_eq!(md5_hash.len(), 32);
        assert!(verify_dynamic_password("pass1234", &md5_hash, &cfg_auto, None));
        assert!(verify_dynamic_password("pass1234", &md5_hash.to_uppercase(), &cfg_auto, None));
        assert!(!verify_dynamic_password("wrong", &md5_hash, &cfg_auto, None));

        // 2. SHA-256 (64-char hex auto-detected)
        let sha256_hash = compute_hash_hex("sha256", "admin1234").unwrap();
        assert_eq!(sha256_hash.len(), 64);
        assert!(verify_dynamic_password("admin1234", &sha256_hash, &cfg_auto, None));

        // 3. SHA-512 (128-char hex auto-detected)
        let sha512_hash = compute_hash_hex("sha512", "dev1234").unwrap();
        assert_eq!(sha512_hash.len(), 128);
        assert!(verify_dynamic_password("dev1234", &sha512_hash, &cfg_auto, None));

        // 4. Explicit algorithm with prefix salt
        let cfg_salted = PasswordCryptoConfig {
            algorithm: "sha256".to_string(),
            encoding: "hex".to_string(),
            salt_column: Some("SALT".to_string()),
            static_salt: None,
            salt_position: "prefix".to_string(),
        };
        let salted_hash = compute_hash_hex("sha256", "MY_SALT_secret").unwrap();
        assert!(verify_dynamic_password("secret", &salted_hash, &cfg_salted, Some("MY_SALT_")));
    }

    #[test]
    fn default_apps_get_random_secrets() {
        let a = default_registered_apps();
        let b = default_registered_apps();
        for (x, y) in a.iter().zip(&b) {
            assert!(x.client_secret.starts_with("ksec_") && x.client_secret.len() > 20);
            assert!(!is_published_default_client_secret(&x.client_secret));
            assert_ne!(x.client_secret, y.client_secret, "설치마다 달라야 한다");
        }
        assert!(is_published_default_client_secret("ksec_web_portal_intranet_2026_default"));
    }

    #[test]
    fn test_sso_app_key_self_issuance_and_numbering() {
        let id1 = generate_client_id(Some("sumunjang-web"));
        let id2 = generate_client_id(Some("sumunjang-web"));
        assert!(id1.starts_with("sumunjang-web-"));
        assert_ne!(id1, id2);

        let ksec = generate_sso_auth_key(Some("ksec"), None);
        assert!(ksec.starts_with("ksec_"));

        let hex64 = generate_sso_auth_key(Some("hex64"), None);
        assert_eq!(hex64.len(), 64);
        assert!(hex64.chars().all(|c| c.is_ascii_hexdigit()));

        let hex32 = generate_sso_auth_key(Some("hex32"), None);
        assert_eq!(hex32.len(), 32);
        assert!(hex32.chars().all(|c| c.is_ascii_hexdigit()));

        let alnum = generate_sso_auth_key(Some("alnum24"), None);
        assert_eq!(alnum.len(), 24);
        assert!(alnum.chars().all(|c| c.is_ascii_alphanumeric()));
    }

    #[test]
    fn test_session_ticket_and_integration_spec_defaults() {
        let default_spec = IntegrationSpecConfig::default();
        assert_eq!(default_spec.sso_execution_mode, "hybrid");
        assert!(default_spec.enable_agentless_web_login);
        assert!(default_spec.enable_session_ticket_handoff);
        assert!(!default_spec.allow_ip_fallback_matching, "IP fallback matching must be opt-in");
        assert_eq!(default_spec.master_session_ttl_secs, 28800);
        assert_eq!(default_spec.session_ticket_ttl_secs, 30);
        assert_eq!(default_spec.session_cookie_name, "sumunjang_sso_sid");

        // Verify JSON roundtrip
        let json_str = serde_json::to_string(&default_spec).unwrap();
        let parsed: IntegrationSpecConfig = serde_json::from_str(&json_str).unwrap();
        assert_eq!(parsed.sso_execution_mode, "hybrid");
        assert_eq!(parsed.session_cookie_name, "sumunjang_sso_sid");
    }

    #[test]
    fn test_verify_pkce_rejects_mismatch_and_missing_verifier() {
        let pair = generate_pkce_pair();
        assert!(verify_pkce(Some(&pair.code_challenge), Some("S256"), Some(&pair.code_verifier)));
        assert!(!verify_pkce(Some(&pair.code_challenge), Some("S256"), Some("wrong-verifier")));
        assert!(!verify_pkce(Some(&pair.code_challenge), Some("S256"), None));
        assert!(!verify_pkce(Some(&pair.code_challenge), Some("unknown-method"), Some(&pair.code_verifier)));
        assert!(verify_pkce(None, None, None));
    }

    #[test]
    fn test_verify_pkce_plain_method() {
        assert!(verify_pkce(Some("abc"), Some("plain"), Some("abc")));
        assert!(!verify_pkce(Some("abc"), Some("plain"), Some("abd")));
    }

    #[test]
    fn test_argon2id_hash_roundtrip() {
        let phc = hash_password_argon2id("s3cret!").expect("argon2id hash");
        assert!(phc.starts_with("$argon2id$"));
        assert!(verify_argon2id("s3cret!", &phc));
        assert!(!verify_argon2id("S3cret!", &phc));
    }

    #[test]
    fn test_verify_dynamic_password_rejects_wrong_password() {
        let cfg = PasswordCryptoConfig::default();
        let stored = compute_hash_hex("sha256", "pass1234").unwrap();
        let mut sha_cfg = cfg.clone();
        sha_cfg.algorithm = "sha256".to_string();
        assert!(verify_dynamic_password("pass1234", &stored, &sha_cfg, None));
        assert!(!verify_dynamic_password("pass12345", &stored, &sha_cfg, None));
        assert!(!verify_dynamic_password("", &stored, &sha_cfg, None));
    }
}
