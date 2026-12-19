//! 서버 인증서 검증. 인증 서버(HTTPS)와 TLS 터널이 함께 쓴다.
//!
//! - 기본: OS 신뢰 저장소(macOS Keychain, Windows 인증서 저장소, Linux 배포판 묶음)로 체인과 이름을 검증한다.
//! - 자체 서명 서버: 프로필에 **서버 인증서(끝 인증서 DER)의 SHA-256 지문**이나 **끝 인증서 공개키(SPKI)의 SHA-256**
//!   (`pin-sha256:BASE64`, Sumunjang VPN 설정과 같은 형식)을 고정한다. 고정하면 그 인증서(공개키)만 받는다
//!   (체인·이름 대신 지문으로 검증하고, 핸드셰이크 서명은 그대로 검증한다). 시스템이 신뢰하는 다른 인증서도 받지 않는다.
//! - **검증을 끄는 옵션은 없다.**

use crate::crypto::sha256;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use std::sync::Arc;

/// 고정한 값. 둘 다 SHA-256(32바이트)이다.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pin {
    /// 끝 인증서 DER 전체의 지문.
    Cert([u8; 32]),
    /// 끝 인증서 공개키(SubjectPublicKeyInfo DER)의 SHA-256. 같은 키로 다시 발급한 인증서도 맞는다.
    Spki([u8; 32]),
}

impl Pin {
    /// 이 끝 인증서(DER)가 고정 값과 맞는가. 비교는 상수 시간으로 한다(값은 비밀이 아니다).
    pub fn matches(&self, der: &[u8]) -> bool {
        let (want, got) = match self {
            Pin::Cert(w) => (w, sha256(der)),
            Pin::Spki(w) => match spki_sha256(der) {
                Some(g) => (w, g),
                None => return false,
            },
        };
        want.iter().zip(got.iter()).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
    }
}

/// 인증서 DER의 공개키(SubjectPublicKeyInfo) SHA-256. 인증서를 읽지 못하면 없음.
pub fn spki_sha256(der: &[u8]) -> Option<[u8; 32]> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    Some(sha256(cert.tbs_certificate.subject_pki.raw))
}

/// 고정 문자열을 읽는다: 인증서 지문(`sha256:` 접두사 선택, 16진수 64자, `:`·공백 구분 허용, 대소문자 무관)
/// 또는 공개키 고정 `pin-sha256:BASE64`.
pub fn parse_pin(s: &str) -> Result<Pin, String> {
    let t = s.trim();
    if let Some(b64) = t.strip_prefix("pin-sha256:") {
        use base64::Engine as _;
        let raw = base64::engine::general_purpose::STANDARD.decode(b64.trim()).map_err(|_| "pin-sha256 값은 base64여야 합니다".to_string())?;
        let out: [u8; 32] = raw.try_into().map_err(|_| "pin-sha256 값은 SHA-256(32바이트)이어야 합니다".to_string())?;
        return Ok(Pin::Spki(out));
    }
    let t = t.strip_prefix("sha256:").or_else(|| t.strip_prefix("SHA256:")).unwrap_or(t);
    let hex: String = t.chars().filter(|c| !matches!(c, ':' | ' ')).collect();
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("서버 인증서 지문은 SHA-256 16진수 64자(예: sha256:AB:CD:…)이거나 pin-sha256:BASE64여야 합니다".into());
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|e| e.to_string())?;
    }
    Ok(Pin::Cert(out))
}

/// 지문을 표준 꼴(`AB:CD:…`, 대문자)로 쓴다.
pub fn format_pin(pin: &[u8; 32]) -> String {
    pin.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

/// 검증 방법.
#[derive(Clone, Default)]
pub struct TlsPolicy {
    /// 고정한 서버 인증서 지문이나 공개키. 있으면 이것만 받는다.
    pub pin: Option<Pin>,
    /// 시험 전용: OS 신뢰 저장소에 더할 루트. 프로필에서는 정할 수 없다.
    #[doc(hidden)]
    pub extra_roots: Vec<CertificateDer<'static>>,
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// 이 정책의 rustls 설정.
pub fn client_config(policy: &TlsPolicy) -> Result<ClientConfig, String> {
    let p = provider();
    let b = ClientConfig::builder_with_provider(p.clone()).with_safe_default_protocol_versions().map_err(|e| e.to_string())?;
    let mut cfg = match policy.pin {
        Some(pin) => b.dangerous().with_custom_certificate_verifier(Arc::new(PinVerifier { pin, provider: p })).with_no_client_auth(),
        None => {
            let mut roots = RootCertStore::empty();
            let native = rustls_native_certs::load_native_certs();
            for e in &native.errors {
                tracing::debug!(error = %e, "OS 인증서 일부를 읽지 못했습니다");
            }
            let (added, ignored) = roots.add_parsable_certificates(native.certs);
            tracing::debug!(added, ignored, "OS 신뢰 저장소");
            for c in &policy.extra_roots {
                roots.add(c.clone()).map_err(|e| e.to_string())?;
            }
            b.with_root_certificates(roots).with_no_client_auth()
        }
    };
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

/// 서버 이름(호스트 이름이나 IP 문자열).
pub fn server_name(host: &str) -> Result<ServerName<'static>, String> {
    ServerName::try_from(host.to_string()).map_err(|_| format!("서버 이름이 올바르지 않습니다: {host}"))
}

#[derive(Debug)]
struct PinVerifier {
    pin: Pin,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if self.pin.matches(end_entity.as_ref()) {
            Ok(ServerCertVerified::assertion())
        } else {
            let got = sha256(end_entity.as_ref());
            Err(rustls::Error::General(format!("서버 인증서 지문이 고정한 값과 다릅니다(받은 지문 {})", format_pin(&got))))
        }
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_text() {
        let hex = "ab".repeat(32);
        assert_eq!(parse_pin(&hex).unwrap(), Pin::Cert([0xab; 32]));
        let colons = format_pin(&[0xab; 32]);
        assert_eq!(colons.len(), 95);
        assert_eq!(parse_pin(&colons).unwrap(), Pin::Cert([0xab; 32]));
        assert_eq!(parse_pin(&format!("sha256:{colons}")).unwrap(), Pin::Cert([0xab; 32]));
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD.encode([0xab; 32]);
        assert_eq!(parse_pin(&format!(" pin-sha256:{b64} ")).unwrap(), Pin::Spki([0xab; 32]));
        assert!(parse_pin("pin-sha256:@@").is_err());
        assert!(parse_pin(&format!("pin-sha256:{}", base64::engine::general_purpose::STANDARD.encode([1u8; 20]))).is_err());
        assert!(parse_pin("abcd").is_err());
        assert!(parse_pin(&"zz".repeat(32)).is_err());
        assert!(parse_pin("").is_err());
    }

    #[test]
    fn configs_build() {
        assert!(client_config(&TlsPolicy::default()).is_ok());
        assert!(client_config(&TlsPolicy { pin: Some(Pin::Cert([1; 32])), extra_roots: vec![] }).is_ok());
        assert!(server_name("vpn.example.com").is_ok());
        assert!(server_name("10.0.0.1").is_ok());
        assert!(server_name("bad name").is_err());
    }

    #[test]
    fn spki_pin_matches_same_key_only() {
        let key = rcgen::KeyPair::generate().unwrap();
        let a = rcgen::CertificateParams::new(vec!["vpn.example".into()]).unwrap().self_signed(&key).unwrap();
        let b = rcgen::CertificateParams::new(vec!["again.example".into()]).unwrap().self_signed(&key).unwrap();
        let other = rcgen::CertificateParams::new(vec!["vpn.example".into()]).unwrap().self_signed(&rcgen::KeyPair::generate().unwrap()).unwrap();
        let pin = Pin::Spki(spki_sha256(a.der()).unwrap());
        assert!(pin.matches(a.der()) && pin.matches(b.der()));
        assert!(!pin.matches(other.der()));
        assert!(!pin.matches(b"not a certificate"));
        assert!(Pin::Cert(sha256(a.der())).matches(a.der()));
        assert!(!Pin::Cert(sha256(a.der())).matches(b.der()));
    }
}
