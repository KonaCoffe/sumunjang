//! Password hashing/verification and PKCE utilities.

use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use md5::Md5;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};

use crate::*;

// ============================================================================
// Dynamic Cryptographic Hashing Utilities (MD5, SHA256, SHA512, Auto-Detect)
// ============================================================================

/// Computes raw digest bytes for `"md5"`, `"sha256"`, or `"sha512"`
pub fn compute_hash_bytes(algorithm: &str, input: &[u8]) -> Option<Vec<u8>> {
    match algorithm.trim().to_ascii_lowercase().as_str() {
        "md5" => {
            let mut hasher = Md5::new();
            hasher.update(input);
            Some(hasher.finalize().to_vec())
        }
        "sha256" | "sha-256" | "s256" => {
            let mut hasher = Sha256::new();
            hasher.update(input);
            Some(hasher.finalize().to_vec())
        }
        "sha512" | "sha-512" | "s512" => {
            let mut hasher = Sha512::new();
            hasher.update(input);
            Some(hasher.finalize().to_vec())
        }
        _ => None,
    }
}

/// Encodes raw bytes as lowercase hex string
pub fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{:02x}", b);
    }
    s
}

/// Computes an Argon2id PHC password hash (`$argon2id$v=19$...`) with a random cryptographic salt.
pub fn hash_password_argon2id(plain_password: &str) -> Option<String> {
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    argon2
        .hash_password(plain_password.as_bytes(), &salt)
        .ok()
        .map(|h| h.to_string())
}

/// Verifies a plaintext password against an Argon2 PHC string (`$argon2id$...` / `$argon2i$...` / `$argon2d$...`).
pub fn verify_argon2id(plain_password: &str, phc_hash: &str) -> bool {
    let Ok(parsed_hash) = PasswordHash::new(phc_hash.trim()) else {
        return false;
    };
    Argon2::default()
        .verify_password(plain_password.as_bytes(), &parsed_hash)
        .is_ok()
}

/// Computes password hash string for `"argon2id"`, `"sha512"`, `"sha256"`, or `"md5"`
/// Marks a stored password hash as "initial": it works for one login, after which the admin is forced to
/// choose a new password (see `require_password_change`).
pub const INITIAL_PASSWORD_PREFIX: &str = "{INIT-ARGON2ID}";

pub fn compute_hash_hex(algorithm: &str, input: &str) -> Option<String> {
    let alg = algorithm.trim().to_ascii_lowercase();
    if alg == "argon2id" || alg == "argon2" {
        return hash_password_argon2id(input);
    }
    compute_hash_bytes(&alg, input.as_bytes()).map(|b| bytes_to_hex(&b))
}

/// Verifies a user's plaintext password against the DB stored value using `PasswordCryptoConfig`.
/// Supports `"argon2id"` (`$argon2id$...`), `"sha512"`, `"sha256"`, `"md5"`, `"plain"`, and `"auto"`,
/// as well as Hex (case-insensitive), Base64, and Base64Url encodings, plus optional Salt!
pub fn verify_dynamic_password(
    plain_password: &str,
    stored_db_value: &str,
    cfg: &PasswordCryptoConfig,
    row_salt: Option<&str>,
) -> bool {
    let stored_trimmed = stored_db_value.trim();

    // Combine password with salt if configured
    let salt_str = row_salt
        .or(cfg.static_salt.as_deref())
        .unwrap_or("");
    let salted_input = if !salt_str.is_empty() {
        match cfg.salt_position.to_ascii_lowercase().as_str() {
            "prefix" => format!("{}{}", salt_str, plain_password),
            "suffix" => format!("{}{}", plain_password, salt_str),
            _ => plain_password.to_string(),
        }
    } else {
        plain_password.to_string()
    };

    // Bootstrap password (generated at first start): an Argon2id hash that must be replaced at first login.
    if let Some(rest) = stored_trimmed.strip_prefix(INITIAL_PASSWORD_PREFIX) {
        return verify_argon2id(&salted_input, rest) || verify_argon2id(plain_password, rest);
    }

    // Check Argon2 PHC format (`$argon2id$...`, `$argon2i$...`, `$argon2d$...` or `{ARGON2ID}$argon2id$...`)
    if let Some(rest) = stored_trimmed
        .strip_prefix("{ARGON2ID}")
        .or_else(|| stored_trimmed.strip_prefix("{argon2id}"))
    {
        return verify_argon2id(&salted_input, rest) || verify_argon2id(plain_password, rest);
    }
    if stored_trimmed.starts_with("$argon2") {
        return verify_argon2id(&salted_input, stored_trimmed)
            || verify_argon2id(plain_password, stored_trimmed);
    }

    // Check explicit prefix tags like `{MD5}...`, `{SHA256}...`, `{SHA512}...`, `{PLAIN}...`
    let (detected_alg, target_hash) = if let Some(rest) = stored_trimmed.strip_prefix("{MD5}").or_else(|| stored_trimmed.strip_prefix("{md5}")) {
        ("md5", rest.trim())
    } else if let Some(rest) = stored_trimmed.strip_prefix("{SHA256}").or_else(|| stored_trimmed.strip_prefix("{sha256}")) {
        ("sha256", rest.trim())
    } else if let Some(rest) = stored_trimmed.strip_prefix("{SHA512}").or_else(|| stored_trimmed.strip_prefix("{sha512}")) {
        ("sha512", rest.trim())
    } else if let Some(rest) = stored_trimmed.strip_prefix("{PLAIN}").or_else(|| stored_trimmed.strip_prefix("{plain}")) {
        ("plain", rest.trim())
    } else if cfg.algorithm.eq_ignore_ascii_case("auto") {
        // Auto-detect based on hex length (32 = MD5, 64 = SHA256, 128 = SHA512) if all chars are hex
        let is_all_hex = stored_trimmed.chars().all(|c| c.is_ascii_hexdigit());
        match (is_all_hex, stored_trimmed.len()) {
            (true, 32) => ("md5", stored_trimmed),
            (true, 64) => ("sha256", stored_trimmed),
            (true, 128) => ("sha512", stored_trimmed),
            _ => ("plain", stored_trimmed),
        }
    } else {
        (cfg.algorithm.as_str(), stored_trimmed)
    };

    if detected_alg.eq_ignore_ascii_case("argon2id") || detected_alg.eq_ignore_ascii_case("argon2") {
        return verify_argon2id(&salted_input, target_hash)
            || verify_argon2id(plain_password, target_hash);
    }

    if detected_alg.eq_ignore_ascii_case("plain") {
        return salted_input == target_hash || plain_password == target_hash;
    }

    let Some(digest_bytes) = compute_hash_bytes(detected_alg, salted_input.as_bytes()) else {
        return false;
    };

    let hex_str = bytes_to_hex(&digest_bytes);
    let b64_std = STANDARD.encode(&digest_bytes);
    let b64_url = URL_SAFE_NO_PAD.encode(&digest_bytes);

    match cfg.encoding.to_ascii_lowercase().as_str() {
        "hex" => hex_str.eq_ignore_ascii_case(target_hash),
        "base64" => b64_std == target_hash,
        "base64url" => b64_url == target_hash,
        _ => {
            // "auto": accept case-insensitive Hex, Standard Base64, or URL-Safe Base64
            hex_str.eq_ignore_ascii_case(target_hash)
                || b64_std == target_hash
                || b64_url == target_hash
        }
    }
}

/// PKCE (RFC 7636) Pair (`code_verifier`, `code_challenge`)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PkcePair {
    pub code_verifier: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
}

/// Generates a cryptographically random PKCE verifier and S256 challenge.
pub fn generate_pkce_pair() -> PkcePair {
    let mut random_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut random_bytes);
    let code_verifier = URL_SAFE_NO_PAD.encode(random_bytes);
    let code_challenge = compute_s256_challenge(&code_verifier);
    PkcePair {
        code_verifier,
        code_challenge,
        code_challenge_method: "S256".to_string(),
    }
}

/// Computes `BASE64URL-ENCODE(SHA256(ASCII(code_verifier)))`
pub fn compute_s256_challenge(code_verifier: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(code_verifier.as_bytes());
    let digest = hasher.finalize();
    URL_SAFE_NO_PAD.encode(digest)
}

/// Verifies PKCE challenge against the provided verifier.
/// Supports `S256` (SHA-256), `S512` (SHA-512), `MD5` (legacy MD5), and `plain`.
pub fn verify_pkce(
    stored_challenge: Option<&str>,
    stored_method: Option<&str>,
    provided_verifier: Option<&str>,
) -> bool {
    match (stored_challenge, provided_verifier) {
        (None, None) => true,
        (None, Some(_)) => true,
        (Some(_), None) => false,
        (Some(challenge), Some(verifier)) => {
            let method = stored_method.unwrap_or("S256");
            if method.eq_ignore_ascii_case("S256") || method.eq_ignore_ascii_case("SHA256") {
                let b64 = compute_s256_challenge(verifier);
                let hex = compute_hash_hex("sha256", verifier).unwrap_or_default();
                b64 == challenge || hex.eq_ignore_ascii_case(challenge)
            } else if method.eq_ignore_ascii_case("S512") || method.eq_ignore_ascii_case("SHA512") {
                let bytes = compute_hash_bytes("sha512", verifier.as_bytes()).unwrap_or_default();
                let b64 = URL_SAFE_NO_PAD.encode(&bytes);
                let hex = bytes_to_hex(&bytes);
                b64 == challenge || hex.eq_ignore_ascii_case(challenge)
            } else if method.eq_ignore_ascii_case("MD5") {
                let bytes = compute_hash_bytes("md5", verifier.as_bytes()).unwrap_or_default();
                let b64 = URL_SAFE_NO_PAD.encode(&bytes);
                let hex = bytes_to_hex(&bytes);
                b64 == challenge || hex.eq_ignore_ascii_case(challenge)
            } else if method.eq_ignore_ascii_case("plain") {
                verifier == challenge
            } else {
                false
            }
        }
    }
}


/// Constant-time equality for secrets (client secrets, API keys).
/// Both sides are hashed first so neither the content nor the length leaks through timing.
pub fn secrets_equal(a: &str, b: &str) -> bool {
    let ha = Sha256::digest(a.as_bytes());
    let hb = Sha256::digest(b.as_bytes());
    ha.iter().zip(hb.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod secrets_equal_tests {
    use super::secrets_equal;

    #[test]
    fn compares_by_value() {
        assert!(secrets_equal("abc", "abc"));
        assert!(!secrets_equal("abc", "abd"));
        assert!(!secrets_equal("abc", "abcd"));
        assert!(!secrets_equal("", "x"));
        assert!(secrets_equal("", ""));
    }
}
