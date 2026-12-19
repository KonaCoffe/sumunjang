//! RFC 6238 TOTP (SHA-1, 6 digits, 30 s) and one-time recovery codes for admin MFA.

use hmac::{Hmac, Mac};
use rand::RngCore;
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::secrets_equal;

pub const TOTP_STEP_SECS: u64 = 30;
const TOTP_DIGITS: u32 = 6;
const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// RFC 4648 base32 without padding.
pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::new();
    let (mut buffer, mut bits) = (0u32, 0u32);
    for &b in data {
        buffer = (buffer << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            out.push(BASE32[((buffer >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(BASE32[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Decodes base32 (case-insensitive, spaces / `-` / `=` ignored). `None` on invalid characters.
pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let (mut buffer, mut bits) = (0u32, 0u32);
    let mut out = Vec::new();
    for c in s.chars().filter(|c| !matches!(c, ' ' | '-' | '=')) {
        let v = BASE32.iter().position(|&b| b as char == c.to_ascii_uppercase())? as u32;
        buffer = (buffer << 5) | v;
        bits += 5;
        if bits >= 8 {
            out.push((buffer >> (bits - 8)) as u8);
            bits -= 8;
        }
    }
    Some(out)
}

/// New random 160-bit shared secret, base32 encoded (what authenticator apps expect).
pub fn generate_totp_secret() -> String {
    let mut buf = [0u8; 20];
    rand::thread_rng().fill_bytes(&mut buf);
    base32_encode(&buf)
}

fn totp_at_step(secret: &[u8], step: u64) -> u32 {
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 0x0f) as usize;
    let bin = ((digest[offset] as u32 & 0x7f) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | digest[offset + 3] as u32;
    bin % 10u32.pow(TOTP_DIGITS)
}

/// Verifies a 6-digit code against steps `now-window ..= now+window` (default usage: window 1 = ±30 s).
/// Returns the matched step so callers can reject replays (`step <= last_used_step`).
pub fn verify_totp(secret_b32: &str, code: &str, now_unix: u64, window: u64) -> Option<u64> {
    let code = code.trim().replace(' ', "");
    if code.len() != TOTP_DIGITS as usize || !code.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let secret = base32_decode(secret_b32)?;
    let current = now_unix / TOTP_STEP_SECS;
    let mut matched = None;
    // Check every step in the window without early exit.
    for step in current.saturating_sub(window)..=current + window {
        let expected = format!("{:0width$}", totp_at_step(&secret, step), width = TOTP_DIGITS as usize);
        if secrets_equal(&expected, &code) {
            matched = Some(step);
        }
    }
    matched
}

/// `otpauth://` provisioning URI (what the QR code of an authenticator app encodes).
pub fn totp_otpauth_uri(issuer: &str, account: &str, secret_b32: &str) -> String {
    fn enc(s: &str) -> String {
        s.bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
                _ => format!("%{:02X}", b),
            })
            .collect()
    }
    format!(
        "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm=SHA1&digits={}&period={}",
        enc(issuer),
        enc(account),
        secret_b32,
        enc(issuer),
        TOTP_DIGITS,
        TOTP_STEP_SECS
    )
}

/// One-time recovery codes (`xxxx-xxxx`, no ambiguous characters).
pub fn generate_recovery_codes(count: usize) -> Vec<String> {
    const ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
    let mut rng = rand::thread_rng();
    (0..count)
        .map(|_| {
            let mut pick = || {
                let mut b = [0u8; 1];
                loop {
                    rng.fill_bytes(&mut b);
                    // rejection sampling to avoid modulo bias
                    if (b[0] as usize) < 248 {
                        return ALPHABET[b[0] as usize % ALPHABET.len()] as char;
                    }
                }
            };
            let a: String = (0..4).map(|_| pick()).collect();
            let b: String = (0..4).map(|_| pick()).collect();
            format!("{}-{}", a, b)
        })
        .collect()
}

/// Stable hash for storing / comparing recovery codes (codes carry ~39 bits of entropy and are single-use).
pub fn hash_recovery_code(code: &str) -> String {
    let normalized: String = code.trim().to_ascii_lowercase().chars().filter(|c| *c != '-' && *c != ' ').collect();
    Sha256::digest(normalized.as_bytes()).iter().map(|b| format!("{:02x}", b)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_sha1_vectors() {
        // RFC 6238 appendix B, secret "12345678901234567890"; 6-digit truncations of the 8-digit vectors.
        let secret = b"12345678901234567890";
        assert_eq!(totp_at_step(secret, 59 / 30), 287082);
        assert_eq!(totp_at_step(secret, 1111111109 / 30), 81804);
        assert_eq!(totp_at_step(secret, 1234567890 / 30), 5924);
    }

    #[test]
    fn verify_accepts_window_and_returns_step() {
        let secret_b32 = base32_encode(b"12345678901234567890");
        assert_eq!(verify_totp(&secret_b32, "287082", 59, 1), Some(1));
        // one step later is still inside the ±1 window, two steps later is not
        assert_eq!(verify_totp(&secret_b32, "287082", 59 + 30, 1), Some(1));
        assert_eq!(verify_totp(&secret_b32, "287082", 59 + 90, 1), None);
        assert_eq!(verify_totp(&secret_b32, "000000", 59, 1), None);
        assert_eq!(verify_totp(&secret_b32, "28708", 59, 1), None);
        assert_eq!(verify_totp(&secret_b32, "abcdef", 59, 1), None);
    }

    #[test]
    fn base32_roundtrip() {
        for data in [&b""[..], b"f", b"fo", b"foo", b"foobar", &[0u8, 255, 17, 3, 99][..]] {
            assert_eq!(base32_decode(&base32_encode(data)).unwrap(), data);
        }
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");
        assert!(base32_decode("not*base32").is_none());
        let s = generate_totp_secret();
        assert_eq!(s.len(), 32);
        assert!(base32_decode(&s).is_some());
    }

    #[test]
    fn recovery_codes_hash_normalises() {
        let codes = generate_recovery_codes(8);
        assert_eq!(codes.len(), 8);
        assert!(codes.iter().all(|c| c.len() == 9 && c.as_bytes()[4] == b'-'));
        assert_eq!(hash_recovery_code("ab2c-d3ef"), hash_recovery_code(" AB2C D3EF "));
        assert_ne!(hash_recovery_code("ab2c-d3ef"), hash_recovery_code("ab2c-d3eg"));
    }

    #[test]
    fn otpauth_uri_is_encoded() {
        let uri = totp_otpauth_uri("Sumunjang SSO", "admin@corp", "ABC234");
        assert_eq!(
            uri,
            "otpauth://totp/Sumunjang%20SSO:admin%40corp?secret=ABC234&issuer=Sumunjang%20SSO&algorithm=SHA1&digits=6&period=30"
        );
    }
}
