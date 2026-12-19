//! 서버 인증서 검증.
//!
//! - 기본: 시스템 신뢰 저장소(macOS Keychain, Windows 인증서 저장소, Linux CA 묶음)로 사슬과 이름을 검증한다.
//! - 사내 자체 서명 인증서: 프로필에 **서버 인증서(끝 인증서) DER의 SHA-256 지문**을 고정한다.
//!   고정하면 그 지문과 같은 인증서만 받는다(사슬·이름·만료는 보지 않고, TLS 서명 검증은 그대로 한다).
//!   고정한 지문과 다르면 시스템이 믿는 인증서라도 거절한다.
//! - 검증을 끄는 선택은 없다.

use crate::AcError;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};
use std::sync::{Arc, OnceLock};

/// SHA-256 지문을 읽는다. 64자리 16진수, `:`·공백 허용, 앞에 `sha256:`/`SHA256 Fingerprint=` 허용.
pub fn parse_pin(s: &str) -> Result<[u8; 32], AcError> {
    let t = s.trim();
    let t = t.strip_prefix("SHA256 Fingerprint=").or_else(|| t.strip_prefix("sha256:")).or_else(|| t.strip_prefix("SHA256:")).unwrap_or(t);
    let hex: String = t.chars().filter(|c| !matches!(c, ':' | ' ' | '-')).collect();
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AcError::Config("서버 인증서 지문은 SHA-256 16진수 64자리여야 합니다".into()));
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).expect("위에서 확인");
    }
    Ok(out)
}

/// 지문을 저장용 형식(소문자 16진수 64자리)으로.
pub fn pin_hex(pin: &[u8; 32]) -> String {
    pin.iter().map(|b| format!("{b:02x}")).collect()
}

/// 인증서 DER의 SHA-256.
pub fn fingerprint(der: &[u8]) -> [u8; 32] {
    Sha256::digest(der).into()
}

fn provider() -> Arc<CryptoProvider> {
    static P: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    P.get_or_init(|| Arc::new(rustls::crypto::ring::default_provider())).clone()
}

/// 고정한 지문과 같은 끝 인증서만 받는다.
#[derive(Debug)]
struct PinVerifier {
    pin: [u8; 32],
    provider: Arc<CryptoProvider>,
}

fn ct_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if ct_eq(&fingerprint(end_entity.as_ref()), &self.pin) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(PIN_MISMATCH.into()))
        }
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

const PIN_MISMATCH: &str = "서버 인증서 지문이 프로필에 고정한 값과 다릅니다";

fn system_roots() -> Result<Arc<RootCertStore>, AcError> {
    static ROOTS: OnceLock<Result<Arc<RootCertStore>, String>> = OnceLock::new();
    ROOTS
        .get_or_init(|| {
            let res = rustls_native_certs::load_native_certs();
            let mut store = RootCertStore::empty();
            let (added, _) = store.add_parsable_certificates(res.certs);
            if added == 0 {
                return Err(format!("시스템 신뢰 저장소를 읽지 못했습니다({} 오류)", res.errors.len()));
            }
            Ok(Arc::new(store))
        })
        .clone()
        .map_err(AcError::Certificate)
}

/// 검증 방법.
#[derive(Clone)]
pub enum Trust {
    /// 시스템 신뢰 저장소.
    System,
    /// 끝 인증서 SHA-256 고정.
    Pinned([u8; 32]),
    /// 주어진 루트만(시험용. 프로필로는 고를 수 없다).
    Roots(Arc<RootCertStore>),
}

impl std::fmt::Debug for Trust {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Trust::System => write!(f, "System"),
            Trust::Pinned(p) => write!(f, "Pinned({})", pin_hex(p)),
            Trust::Roots(r) => write!(f, "Roots({})", r.len()),
        }
    }
}

pub fn client_config(trust: &Trust) -> Result<Arc<ClientConfig>, AcError> {
    let b = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| AcError::Config(e.to_string()))?;
    let mut cfg = match trust {
        Trust::System => b.with_root_certificates(system_roots()?).with_no_client_auth(),
        Trust::Roots(r) => b.with_root_certificates(r.clone()).with_no_client_auth(),
        Trust::Pinned(pin) => b.dangerous().with_custom_certificate_verifier(Arc::new(PinVerifier { pin: *pin, provider: provider() })).with_no_client_auth(),
    };
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// TLS 연결 오류를 사람이 읽을 말로. 인증서 문제는 다시 시도하지 않는다.
pub fn classify_io(e: std::io::Error, trust: &Trust) -> AcError {
    let inner = e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>()).cloned();
    match inner {
        Some(rustls::Error::General(m)) if m == PIN_MISMATCH => AcError::Certificate(m),
        Some(rustls::Error::InvalidCertificate(c)) => AcError::Certificate(match trust {
            Trust::System => format!("{c:?}. 사내 자체 서명 인증서라면 관리자에게 받은 SHA-256 지문을 프로필에 고정하세요"),
            _ => format!("{c:?}"),
        }),
        Some(other) => AcError::Transient(format!("TLS 오류: {other}")),
        None => AcError::Transient(format!("연결 오류: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_formats() {
        let hex = "AB".repeat(32);
        let want = [0xabu8; 32];
        assert_eq!(parse_pin(&hex).unwrap(), want);
        let colon: Vec<String> = (0..32).map(|_| "ab".to_string()).collect();
        assert_eq!(parse_pin(&colon.join(":")).unwrap(), want);
        assert_eq!(parse_pin(&format!("sha256:{hex}")).unwrap(), want);
        assert_eq!(parse_pin(&format!("SHA256 Fingerprint={}", colon.join(":").to_uppercase())).unwrap(), want);
        assert!(parse_pin("ab").is_err());
        assert!(parse_pin(&"zz".repeat(32)).is_err());
        // SHA-1(40자리)은 받지 않는다.
        assert!(parse_pin(&"ab".repeat(20)).is_err());
        assert_eq!(pin_hex(&want), "ab".repeat(32));
        assert!(ct_eq(&want, &want) && !ct_eq(&want, &[0u8; 32]));
    }
}
