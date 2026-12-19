//! 인증서 보관과 선택(`ResolvesServerCert`), PEM 읽기, 자체 서명, 파일 재로드.

use crate::config::{FilesConfig, SelfSignedConfig};
use crate::storage;
use crate::EdgeError;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// TLS-ALPN-01 검증에 쓰는 ALPN 이름(RFC 8737).
pub const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";

/// 리스너가 함께 쓰는 인증서 저장소. 교체는 잠금 한 번으로 끝나고 이미 맺은 연결에는 영향이 없다.
#[derive(Default)]
pub struct CertResolver {
    current: RwLock<Option<Arc<CertifiedKey>>>,
    /// TLS-ALPN-01 검증용 임시 인증서. SNI(소문자 도메인) → 인증서.
    challenges: RwLock<HashMap<String, Arc<CertifiedKey>>>,
}

impl fmt::Debug for CertResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertResolver")
            .field("has_cert", &self.current.read().map(|c| c.is_some()).unwrap_or(false))
            .finish()
    }
}

impl CertResolver {
    pub fn new() -> Self {
        Self::default()
    }

    /// 지금 쓰는 인증서를 바꾼다.
    pub fn set(&self, key: Arc<CertifiedKey>) {
        *self.current.write().unwrap_or_else(|e| e.into_inner()) = Some(key);
    }

    pub fn current(&self) -> Option<Arc<CertifiedKey>> {
        self.current.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// 지금 인증서(leaf)의 만료 시각.
    pub fn current_not_after(&self) -> Option<SystemTime> {
        self.current().and_then(|k| k.cert.first().and_then(|c| not_after(c).ok()))
    }

    /// TLS-ALPN-01 검증용 인증서를 건다. ALPN `acme-tls/1`을 보낸 연결에만 준다.
    pub fn set_challenge(&self, domain: &str, key: Arc<CertifiedKey>) {
        self.challenges.write().unwrap_or_else(|e| e.into_inner()).insert(domain.to_ascii_lowercase(), key);
    }

    pub fn clear_challenge(&self, domain: &str) {
        self.challenges.write().unwrap_or_else(|e| e.into_inner()).remove(&domain.to_ascii_lowercase());
    }
}

impl ResolvesServerCert for CertResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let is_acme = hello.alpn().is_some_and(|mut protos| protos.any(|p| p == ACME_TLS_ALPN));
        if is_acme {
            // 검증 연결에는 검증용 인증서만 준다. 없으면 핸드셰이크를 실패시킨다.
            let sni = hello.server_name()?.to_ascii_lowercase();
            return self.challenges.read().unwrap_or_else(|e| e.into_inner()).get(&sni).cloned();
        }
        self.current()
    }
}

/// PEM 체인과 키로 `CertifiedKey`를 만든다.
pub fn certified_key_from_pem(cert_pem: &[u8], key_pem: &[u8]) -> Result<Arc<CertifiedKey>, EdgeError> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<_, _>>()
        .map_err(|e| EdgeError::Cert(format!("인증서 PEM: {e}")))?;
    if certs.is_empty() {
        return Err(EdgeError::Cert("인증서 PEM에 CERTIFICATE가 없다".into()));
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| EdgeError::Cert(format!("개인키 PEM: {e}")))?;
    certified_key(certs, key)
}

pub(crate) fn certified_key(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<CertifiedKey>, EdgeError> {
    let signer = rustls::crypto::ring::sign::any_supported_type(&key)
        .map_err(|e| EdgeError::Cert(format!("지원하지 않는 개인키: {e}")))?;
    let ck = CertifiedKey::new(certs, signer);
    // 키와 인증서가 짝이 맞는지 확인한다(rustls 0.23.x는 공개키 비교를 제공한다).
    match ck.keys_match() {
        Ok(()) | Err(rustls::Error::InconsistentKeys(rustls::InconsistentKeys::Unknown)) => Ok(Arc::new(ck)),
        Err(e) => Err(EdgeError::Cert(format!("인증서와 개인키가 맞지 않는다: {e}"))),
    }
}

/// DER 인증서의 만료 시각.
pub fn not_after(der: &CertificateDer<'_>) -> Result<SystemTime, EdgeError> {
    let (_, cert) =
        x509_parser::parse_x509_certificate(der.as_ref()).map_err(|e| EdgeError::Cert(format!("X.509 해석: {e}")))?;
    let ts = cert.validity().not_after.timestamp();
    Ok(if ts >= 0 { UNIX_EPOCH + Duration::from_secs(ts as u64) } else { UNIX_EPOCH })
}

// ---------- 자체 서명 ----------

const SELF_CERT: &str = "selfsigned-cert.pem";
const SELF_KEY: &str = "selfsigned-key.pem";
const SELF_NAMES: &str = "selfsigned-names.txt";

/// 개발용 자체 서명 인증서. `edge_dir`에 있고 이름이 같으면 다시 쓰고, 아니면 새로 만든다.
/// 반환값의 두 번째는 인증서 PEM(시험·클라이언트 신뢰 설정용).
pub fn load_or_create_self_signed(
    edge_dir: &Path,
    cfg: &SelfSignedConfig,
) -> Result<(Arc<CertifiedKey>, String), EdgeError> {
    let names_text = cfg.names.join("\n");
    let (cp, kp, np) = (edge_dir.join(SELF_CERT), edge_dir.join(SELF_KEY), edge_dir.join(SELF_NAMES));
    if std::fs::read_to_string(&np).ok().as_deref() == Some(names_text.as_str()) {
        if let (Ok(c), Ok(k)) = (std::fs::read(&cp), std::fs::read(&kp)) {
            match certified_key_from_pem(&c, &k) {
                Ok(ck) => return Ok((ck, String::from_utf8_lossy(&c).into_owned())),
                Err(e) => tracing::warn!("저장된 자체 서명 인증서를 못 읽어 새로 만든다: {e}"),
            }
        }
    }
    let (cert_pem, key_pem) = generate_self_signed(&cfg.names)?;
    storage::write_private(&kp, key_pem.as_bytes())?;
    storage::write_private(&cp, cert_pem.as_bytes())?;
    storage::write_private(&np, names_text.as_bytes())?;
    tracing::info!(names = ?cfg.names, "개발용 자체 서명 인증서를 만들었다");
    Ok((certified_key_from_pem(cert_pem.as_bytes(), key_pem.as_bytes())?, cert_pem))
}

/// 자체 서명 인증서와 키를 PEM으로 만든다.
pub fn generate_self_signed(names: &[String]) -> Result<(String, String), EdgeError> {
    let names = if names.is_empty() { vec!["localhost".to_string()] } else { names.to_vec() };
    let ck = rcgen::generate_simple_self_signed(names).map_err(|e| EdgeError::Cert(format!("자체 서명 생성: {e}")))?;
    Ok((ck.cert.pem(), ck.key_pair.serialize_pem()))
}

// ---------- 파일 + 재로드 ----------

/// 파일 인증서를 한 번 읽는다.
pub fn load_files(cfg: &FilesConfig) -> Result<Arc<CertifiedKey>, EdgeError> {
    let c = std::fs::read(&cfg.cert_path)
        .map_err(|e| EdgeError::Cert(format!("{} 읽기: {e}", cfg.cert_path.display())))?;
    let k = std::fs::read(&cfg.key_path)
        .map_err(|e| EdgeError::Cert(format!("{} 읽기: {e}", cfg.key_path.display())))?;
    certified_key_from_pem(&c, &k)
}

/// 파일의 (수정 시각, 크기). 둘 중 하나라도 바뀌면 다시 읽는다.
fn stamp(paths: &[&PathBuf]) -> Vec<Option<(SystemTime, u64)>> {
    paths
        .iter()
        .map(|p| std::fs::metadata(p).ok().map(|m| (m.modified().unwrap_or(UNIX_EPOCH), m.len())))
        .collect()
}

/// 파일 변경을 주기적으로 확인해 인증서를 바꾼다. `notify`(감시 스레드) 대신 폴링을 쓴다:
/// 30초 간격 `stat` 두 번이라 비용이 거의 없고, 두 OS에서 같은 방식으로 동작한다.
/// 새 파일을 못 읽으면(쓰는 도중, 짝이 안 맞음) 경고만 남기고 이전 인증서를 계속 쓴다.
pub(crate) fn spawn_file_reloader(cfg: FilesConfig, resolver: Arc<CertResolver>) -> Option<tokio::task::JoinHandle<()>> {
    if cfg.reload_interval_secs == 0 {
        return None;
    }
    let interval = Duration::from_secs(cfg.reload_interval_secs);
    Some(tokio::spawn(async move {
        let paths = [&cfg.cert_path, &cfg.key_path];
        let mut last = stamp(&paths);
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        tick.tick().await;
        loop {
            tick.tick().await;
            let now = stamp(&paths);
            if now == last {
                continue;
            }
            match load_files(&cfg) {
                Ok(ck) => {
                    resolver.set(ck);
                    last = now;
                    tracing::info!(cert = %cfg.cert_path.display(), "인증서 파일을 다시 읽었다");
                }
                // last를 갱신하지 않아 다음 주기에 다시 시도한다.
                Err(e) => tracing::warn!("인증서 파일 재로드 실패, 이전 인증서를 유지한다: {e}"),
            }
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_signed_is_reused_when_names_match() {
        let base = storage::test_dir("selfsigned");
        let dir = storage::edge_dir(&base).unwrap();
        let cfg = SelfSignedConfig::default();
        let (_, pem1) = load_or_create_self_signed(&dir, &cfg).unwrap();
        let (_, pem2) = load_or_create_self_signed(&dir, &cfg).unwrap();
        assert_eq!(pem1, pem2);
        let other = SelfSignedConfig { names: vec!["dev.local".into()] };
        let (_, pem3) = load_or_create_self_signed(&dir, &other).unwrap();
        assert_ne!(pem1, pem3);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(dir.join(SELF_KEY)).unwrap().permissions().mode();
            assert_eq!(m & 0o777, 0o600);
        }
        std::fs::remove_dir_all(base).ok();
    }

    #[test]
    fn mismatched_key_rejected() {
        let (c1, _) = generate_self_signed(&["a".into()]).unwrap();
        let (_, k2) = generate_self_signed(&["b".into()]).unwrap();
        assert!(certified_key_from_pem(c1.as_bytes(), k2.as_bytes()).is_err());
        assert!(certified_key_from_pem(b"", k2.as_bytes()).is_err());
    }

    #[test]
    fn not_after_is_read() {
        let (c, k) = generate_self_signed(&["a".into()]).unwrap();
        let ck = certified_key_from_pem(c.as_bytes(), k.as_bytes()).unwrap();
        let r = CertResolver::new();
        assert!(r.current_not_after().is_none());
        r.set(ck);
        assert!(r.current_not_after().unwrap() > SystemTime::now());
    }
}
