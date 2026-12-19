//! 게이트웨이 인증서 검증.
//!
//! - 기본: OS 신뢰 저장소(macOS Keychain, Windows 인증서 저장소, Linux CA 묶음; `rustls-native-certs`)로 체인과 이름을 검증한다.
//! - 사내 자체 서명 인증서: 프로필에 **서버 인증서(leaf) DER의 SHA-256 지문**이나 **leaf 공개키(SPKI)의 SHA-256**
//!   (`pin-sha256:BASE64`, Sumunjang VPN 설정과 같은 형식)을 고정한 때만 받는다.
//!   지문이 있으면 체인 검증 대신 지문 일치를 보고, TLS 서명(핸드셰이크)은 그 인증서의 공개키로 그대로 검증한다.
//!   체인 속 CA 인증서가 아니라 leaf만 비교한다(아무 leaf나 붙인 체인에 공개 CA 인증서를 끼워 넣는 우회를 막는다).
//! - 검증을 끄는 선택은 없다.

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};
use std::sync::Arc;

/// 서버 인증서 고정. 둘 다 SHA-256(32바이트)이다.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum CertPin {
    /// 서버 인증서(leaf) DER 전체의 SHA-256 지문.
    Cert([u8; 32]),
    /// 서버 인증서(leaf) 공개키(SubjectPublicKeyInfo DER)의 SHA-256. `pin-sha256:BASE64`로 적는다(Sumunjang VPN·HPKP 형식).
    /// 같은 키로 인증서를 다시 발급받아도 그대로 맞는다.
    Spki([u8; 32]),
}

impl CertPin {
    /// `AB:CD:...`, `abcd...`(64자리 16진수, `:`·공백 허용) 인증서 지문, 또는 `pin-sha256:BASE64` 공개키 고정을 읽는다.
    pub fn parse(s: &str) -> Result<CertPin, String> {
        let s = s.trim();
        if let Some(b64) = s.strip_prefix("pin-sha256:") {
            use base64::Engine as _;
            let raw = base64::engine::general_purpose::STANDARD
                .decode(b64.trim())
                .map_err(|_| "pin-sha256 값은 base64여야 합니다".to_string())?;
            let out: [u8; 32] = raw.try_into().map_err(|_| "pin-sha256 값은 SHA-256(32바이트)이어야 합니다".to_string())?;
            return Ok(CertPin::Spki(out));
        }
        let s = s.strip_prefix("sha256:").or_else(|| s.strip_prefix("sha256/")).unwrap_or(s);
        let hex: String = s.chars().filter(|c| *c != ':' && !c.is_whitespace()).collect();
        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("인증서 지문은 SHA-256 16진수 64자리이거나 pin-sha256:BASE64여야 합니다(SHA-1 등 다른 지문은 받지 않습니다)".into());
        }
        let mut out = [0u8; 32];
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|e| e.to_string())?;
        }
        Ok(CertPin::Cert(out))
    }

    /// 인증서 DER의 지문.
    pub fn of_der(der: &[u8]) -> CertPin {
        CertPin::Cert(Sha256::digest(der).into())
    }

    /// 인증서 DER의 공개키 고정 값. 인증서를 읽지 못하면 없음.
    pub fn spki_of_der(der: &[u8]) -> Option<CertPin> {
        let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
        Some(CertPin::Spki(Sha256::digest(cert.tbs_certificate.subject_pki.raw).into()))
    }

    /// 이 인증서(leaf DER)가 고정 값과 맞는가. 비교는 상수 시간으로 한다(값은 비밀이 아니다).
    pub fn matches(&self, der: &[u8]) -> bool {
        let (want, got) = match self {
            CertPin::Cert(w) => (w, Sha256::digest(der).into()),
            CertPin::Spki(w) => match CertPin::spki_of_der(der) {
                Some(CertPin::Spki(g)) => (w, g),
                _ => return false,
            },
        };
        let got: [u8; 32] = got;
        want.iter().zip(got.iter()).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0
    }

    /// 저장·표시 형식: 인증서 지문은 `AB:CD:..`(대문자, 콜론), 공개키 고정은 `pin-sha256:BASE64`.
    pub fn to_colon_hex(&self) -> String {
        match self {
            CertPin::Cert(b) => b.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":"),
            CertPin::Spki(b) => {
                use base64::Engine as _;
                format!("pin-sha256:{}", base64::engine::general_purpose::STANDARD.encode(b))
            }
        }
    }
}

impl std::fmt::Debug for CertPin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CertPin({})", self.to_colon_hex())
    }
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// 지문 고정 검증기.
#[derive(Debug)]
struct PinVerifier {
    pin: CertPin,
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        // 체인 속 다른 인증서가 아니라 leaf만 본다(모듈 설명).
        if self.pin.matches(end_entity.as_ref()) {
            Ok(ServerCertVerified::assertion())
        } else {
            let got = match self.pin {
                CertPin::Cert(_) => Some(CertPin::of_der(end_entity.as_ref())),
                CertPin::Spki(_) => CertPin::spki_of_der(end_entity.as_ref()),
            };
            tracing::warn!(got = ?got, "게이트웨이 인증서 지문이 프로필과 다릅니다");
            Err(TlsError::General(PIN_MISMATCH.into()))
        }
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// 지문 불일치 오류 문구(다시 시도해도 고쳐지지 않는 오류로 가른다).
pub const PIN_MISMATCH: &str = "게이트웨이 인증서 지문이 프로필에 고정한 값과 다릅니다";

/// OS 신뢰 저장소의 루트들. 하나도 못 읽으면 오류(빈 저장소로 아무것도 믿지 않는 것보다 이유를 알리는 편이 낫다).
pub fn system_roots() -> Result<RootCertStore, String> {
    let res = rustls_native_certs::load_native_certs();
    let mut roots = RootCertStore::empty();
    let (added, _ignored) = roots.add_parsable_certificates(res.certs);
    if added == 0 {
        let why = res.errors.first().map(|e| e.to_string()).unwrap_or_else(|| "인증서가 없습니다".into());
        return Err(format!("OS 신뢰 저장소를 읽지 못했습니다: {why}"));
    }
    Ok(roots)
}

/// 검증 방식.
#[derive(Debug, Clone)]
pub enum Trust {
    /// OS 신뢰 저장소.
    System,
    /// 주어진 루트(시험용, 그리고 OS 저장소를 미리 읽어 둔 경우).
    Roots(Arc<RootCertStore>),
    /// 서버 인증서 지문 고정.
    Pin(CertPin),
}

/// TLS 1.2 이상, ring 암호 모음.
pub fn client_config(trust: &Trust) -> Result<Arc<ClientConfig>, String> {
    let p = provider();
    let builder = ClientConfig::builder_with_provider(p.clone()).with_safe_default_protocol_versions().map_err(|e| e.to_string())?;
    let cfg = match trust {
        Trust::Pin(pin) => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinVerifier { pin: *pin, algs: p.signature_verification_algorithms }))
            .with_no_client_auth(),
        Trust::System => builder.with_root_certificates(system_roots()?).with_no_client_auth(),
        Trust::Roots(r) => builder.with_root_certificates(r.clone()).with_no_client_auth(),
    };
    Ok(Arc::new(cfg))
}

/// 게이트웨이가 내놓은 인증서. 사용자가 지문을 확인하고 프로필에 고정하려고 읽는다.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ProbedCert {
    /// 인증서(leaf) DER의 SHA-256, `AB:CD:..` 형식(프로필의 `server_cert_sha256`에 그대로 넣는다).
    pub fingerprint: String,
    pub subject: String,
    pub issuer: String,
    pub not_after: String,
    /// OS 신뢰 저장소가 이미 믿는 인증서인가(그러면 지문을 고정하지 않아도 된다).
    pub trusted: bool,
}

/// 받은 인증서를 기록만 하고 통과시키는 검증기. **인증서를 읽어 보이는 데만** 쓴다: 핸드셰이크만 하고 끊으며
/// 계정·비밀번호 등 어떤 데이터도 이 연결로 보내지 않는다.
#[derive(Debug)]
struct RecordingVerifier {
    algs: WebPkiSupportedAlgorithms,
    seen: Arc<std::sync::Mutex<Option<Vec<u8>>>>,
}

impl ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(&self, end_entity: &CertificateDer<'_>, _i: &[CertificateDer<'_>], _n: &ServerName<'_>, _ocsp: &[u8], _now: UnixTime) -> Result<ServerCertVerified, TlsError> {
        *self.seen.lock().unwrap() = Some(end_entity.as_ref().to_vec());
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

async fn handshake_only(host: &str, port: u16, cfg: Arc<ClientConfig>, timeout: std::time::Duration) -> Result<(), String> {
    let name = ServerName::try_from(host.to_string()).map_err(|_| format!("게이트웨이 주소가 올바르지 않습니다: {host}"))?;
    let fut = async move {
        let tcp = tokio::net::TcpStream::connect((host, port)).await.map_err(|e| format!("게이트웨이에 연결하지 못했습니다: {e}"))?;
        tokio_rustls::TlsConnector::from(cfg).connect(name, tcp).await.map(|_| ()).map_err(|e| format!("TLS 오류: {e}"))
    };
    tokio::time::timeout(timeout, fut).await.map_err(|_| "게이트웨이가 응답하지 않습니다".to_string())?
}

/// 게이트웨이에 TLS로 붙어 서버 인증서를 읽는다(검증은 하지 않고, OS가 믿는 인증서인지만 따로 알린다).
pub async fn probe_server_cert(host: &str, port: u16, timeout: std::time::Duration) -> Result<ProbedCert, String> {
    let p = provider();
    let seen = Arc::new(std::sync::Mutex::new(None));
    let cfg = ClientConfig::builder_with_provider(p.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(RecordingVerifier { algs: p.signature_verification_algorithms, seen: seen.clone() }))
        .with_no_client_auth();
    handshake_only(host, port, Arc::new(cfg), timeout).await?;
    let der = seen.lock().unwrap().take().ok_or_else(|| "서버 인증서를 받지 못했습니다".to_string())?;
    let trusted = match client_config(&Trust::System) {
        Ok(c) => handshake_only(host, port, c, timeout).await.is_ok(),
        Err(_) => false,
    };
    let (_, cert) = x509_parser::parse_x509_certificate(&der).map_err(|e| format!("인증서를 읽지 못했습니다: {e}"))?;
    Ok(ProbedCert {
        fingerprint: CertPin::of_der(&der).to_colon_hex(),
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        not_after: cert.validity().not_after.to_string(),
        trusted,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_parse() {
        let hex = "ab".repeat(32);
        assert_eq!(CertPin::parse(&hex).unwrap(), CertPin::Cert([0xab; 32]));
        let colon = ["AB"; 32].join(":");
        assert_eq!(CertPin::parse(&colon).unwrap(), CertPin::Cert([0xab; 32]));
        assert_eq!(CertPin::parse(&format!(" sha256:{hex} ")).unwrap(), CertPin::Cert([0xab; 32]));
        assert_eq!(CertPin::parse(&hex).unwrap().to_colon_hex(), colon);
        // SHA-1(40자리), 짧은 값, 16진수 아님은 거절.
        assert!(CertPin::parse(&"ab".repeat(20)).is_err());
        assert!(CertPin::parse("").is_err());
        assert!(CertPin::parse(&"zz".repeat(32)).is_err());
        assert_eq!(CertPin::of_der(b"abc").to_colon_hex()[..8], *"BA:78:16");
    }

    #[test]
    fn spki_pin() {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD.encode([0xab; 32]);
        let pin = CertPin::parse(&format!(" pin-sha256:{b64} ")).unwrap();
        assert_eq!(pin, CertPin::Spki([0xab; 32]));
        assert_eq!(pin.to_colon_hex(), format!("pin-sha256:{b64}"));
        assert!(CertPin::parse("pin-sha256:!!").is_err());
        assert!(CertPin::parse(&format!("pin-sha256:{}", base64::engine::general_purpose::STANDARD.encode([1u8; 20]))).is_err());

        // 같은 키로 다시 발급한 인증서도 맞고, 다른 키는 맞지 않는다.
        let key = rcgen::KeyPair::generate().unwrap();
        let a = rcgen::CertificateParams::new(vec!["vpn.example".into()]).unwrap().self_signed(&key).unwrap();
        let b = rcgen::CertificateParams::new(vec!["other.example".into()]).unwrap().self_signed(&key).unwrap();
        let other = rcgen::CertificateParams::new(vec!["vpn.example".into()]).unwrap().self_signed(&rcgen::KeyPair::generate().unwrap()).unwrap();
        let pin = CertPin::spki_of_der(a.der()).unwrap();
        assert!(pin.matches(a.der()));
        assert!(pin.matches(b.der()));
        assert!(!pin.matches(other.der()));
        assert!(!pin.matches(b"not a certificate"));
        assert!(CertPin::of_der(a.der()).matches(a.der()));
        assert!(!CertPin::of_der(a.der()).matches(b.der()));
    }
}
