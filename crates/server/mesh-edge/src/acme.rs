//! ACME(Let's Encrypt) 발급과 갱신. 검증은 TLS-ALPN-01(RFC 8737)이라 443 하나만 열면 된다.
//!
//! 흐름: 계정 불러오기(없으면 생성) → 주문 → 도메인마다 검증용 인증서를 `CertResolver`에 걸고 준비 알림
//! → 주문 완료 대기 → CSR 제출 → 인증서 받기 → `data_dir/edge/`에 0600으로 저장 → 리졸버 교체.
//! 만료 `renew_before_days`일 전에 다시 받는다. 실패하면 지수 백오프로 다시 시도하고 경고를 남긴다.
//!
//! ## crate 선택: `instant-acme`
//! - `rustls-acme`는 리졸버까지 묶어 주지만 `async-io`/`futures-rustls`/`async-web-client` 계열을
//!   새로 끌어와 tokio 옆에 두 번째 비동기 스택(전용 reactor 스레드 포함)이 생긴다. 저장 형식과
//!   파일 권한, 갱신 정책도 crate가 정한다.
//! - `instant-acme`는 ACME 프로토콜만 담당하고 HTTP는 이미 워크스페이스에 있는 hyper/hyper-rustls를
//!   쓴다(ring 백엔드로 빌드). 검증 인증서(rcgen)·저장(0600)·갱신 시점·백오프는 이 모듈이 직접 정한다.

use crate::cert::{certified_key_from_pem, CertResolver};
use crate::config::AcmeConfig;
use crate::storage;
use crate::EdgeError;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, NewAccount, NewOrder,
    OrderStatus, RetryPolicy,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

const ACCOUNT_FILE: &str = "acme-account.json";
const CERT_FILE: &str = "acme-cert.pem";
const KEY_FILE: &str = "acme-key.pem";
const DOMAINS_FILE: &str = "acme-domains.txt";

/// 갱신 확인을 이보다 오래 미루지 않는다(시계 변경, 절전 복귀 대비).
const MAX_SLEEP: Duration = Duration::from_secs(12 * 3600);

/// 갱신할 시각: 만료 `renew_before_days`일 전.
pub fn renew_at(not_after: SystemTime, renew_before_days: u32) -> SystemTime {
    let before = Duration::from_secs(u64::from(renew_before_days) * 24 * 3600);
    match not_after.checked_sub(before) {
        Some(t) if t >= SystemTime::UNIX_EPOCH => t,
        _ => SystemTime::UNIX_EPOCH,
    }
}

/// 지금부터 갱신까지 기다릴 시간. 이미 지났으면 0.
pub fn time_until_renewal(now: SystemTime, not_after: SystemTime, renew_before_days: u32) -> Duration {
    renew_at(not_after, renew_before_days).duration_since(now).unwrap_or(Duration::ZERO)
}

/// `attempt`번째(1부터) 실패 뒤 기다릴 시간: `initial * 2^(attempt-1)`, 최대 `max`.
pub fn backoff(attempt: u32, initial: Duration, max: Duration) -> Duration {
    let shift = attempt.saturating_sub(1).min(32);
    initial.saturating_mul(1u32.checked_shl(shift).unwrap_or(u32::MAX)).min(max)
}

#[derive(Serialize, Deserialize)]
struct StoredAccount {
    directory: String,
    credentials: AccountCredentials,
}

struct Paths {
    account: PathBuf,
    cert: PathBuf,
    key: PathBuf,
    domains: PathBuf,
}

impl Paths {
    fn new(edge_dir: &Path) -> Self {
        Self {
            account: edge_dir.join(ACCOUNT_FILE),
            cert: edge_dir.join(CERT_FILE),
            key: edge_dir.join(KEY_FILE),
            domains: edge_dir.join(DOMAINS_FILE),
        }
    }
}

/// 저장된 인증서가 어떤 요청으로 받은 것인지: 디렉터리 URL 한 줄 + 도메인(소문자) 한 줄씩.
/// 디렉터리를 바꾸면(스테이징 → 운영) 저장된 인증서를 쓰지 않고 새로 받는다.
fn domains_text(cfg: &AcmeConfig) -> String {
    let mut lines = vec![format!("directory={}", cfg.directory.url())];
    lines.extend(cfg.domains.iter().map(|d| d.trim().to_ascii_lowercase()));
    lines.join("\n")
}

/// 저장된 ACME 인증서를 불러와 리졸버에 건다. 도메인 목록이나 ACME 디렉터리가 설정과 다르면 쓰지 않는다(새로 받는다).
/// 반환: 불러왔는지.
pub fn load_stored(edge_dir: &Path, cfg: &AcmeConfig, resolver: &CertResolver) -> bool {
    let p = Paths::new(edge_dir);
    if std::fs::read_to_string(&p.domains).ok().as_deref() != Some(domains_text(cfg).as_str()) {
        return false;
    }
    let (Ok(c), Ok(k)) = (std::fs::read(&p.cert), std::fs::read(&p.key)) else { return false };
    match certified_key_from_pem(&c, &k) {
        Ok(ck) => {
            resolver.set(ck);
            true
        }
        Err(e) => {
            tracing::warn!("저장된 ACME 인증서를 못 읽는다, 새로 받는다: {e}");
            false
        }
    }
}

fn validate(cfg: &AcmeConfig) -> Result<(), EdgeError> {
    if cfg.domains.is_empty() {
        return Err(EdgeError::Config("cert.acme.domains가 비어 있다".into()));
    }
    if let Some(d) = cfg.domains.iter().find(|d| d.contains('*')) {
        return Err(EdgeError::Config(format!("와일드카드 {d}는 TLS-ALPN-01로 받을 수 없다")));
    }
    if !cfg.accept_tos {
        return Err(EdgeError::Config("ACME를 쓰려면 cert.acme.accept_tos를 true로 둬야 한다".into()));
    }
    Ok(())
}

/// 갱신 루프를 띄운다. 리스너가 이미 떠 있어야 검증이 통과한다.
pub(crate) fn spawn(cfg: AcmeConfig, edge_dir: PathBuf, resolver: Arc<CertResolver>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let initial = Duration::from_secs(cfg.retry_initial_secs.max(1));
        let max = Duration::from_secs(cfg.retry_max_secs.max(cfg.retry_initial_secs.max(1)));
        let mut failures = 0u32;
        loop {
            let wait = match resolver.current_not_after() {
                Some(na) => time_until_renewal(SystemTime::now(), na, cfg.renew_before_days),
                None => Duration::ZERO,
            };
            if !wait.is_zero() {
                tokio::time::sleep(wait.min(MAX_SLEEP)).await;
                continue;
            }
            match issue(&cfg, &edge_dir, &resolver).await {
                Ok(()) => {
                    failures = 0;
                    tracing::info!(domains = ?cfg.domains, "ACME 인증서를 받았다");
                }
                Err(e) => {
                    failures += 1;
                    let delay = backoff(failures, initial, max);
                    let expired = resolver.current_not_after().is_none_or(|na| na <= SystemTime::now());
                    tracing::warn!(
                        attempt = failures,
                        retry_in_secs = delay.as_secs(),
                        cert_valid = !expired,
                        "ACME 발급·갱신 실패: {e}"
                    );
                    tokio::time::sleep(delay).await;
                }
            }
        }
    })
}

/// 계정 빌더. `directory_ca_pem`이 있으면 그 루트만 신뢰한다(사설 ACME·시험).
fn account_builder(cfg: &AcmeConfig) -> Result<instant_acme::AccountBuilder, EdgeError> {
    match &cfg.directory_ca_pem {
        Some(pem) => Account::builder_with_root(pem).map_err(acme_err),
        None => Account::builder().map_err(acme_err),
    }
}

async fn load_or_create_account(cfg: &AcmeConfig, path: &Path) -> Result<Account, EdgeError> {
    let directory = cfg.directory.url().to_string();
    if let Ok(text) = std::fs::read_to_string(path) {
        match serde_json::from_str::<StoredAccount>(&text) {
            Ok(stored) if stored.directory == directory => {
                return account_builder(cfg)?
                    .from_credentials(stored.credentials)
                    .await
                    .map_err(acme_err);
            }
            Ok(_) => tracing::warn!("ACME 디렉터리가 바뀌어 새 계정을 만든다"),
            Err(e) => tracing::warn!("ACME 계정 파일을 못 읽어 새 계정을 만든다: {e}"),
        }
    }
    let contact: Vec<&str> = cfg.contact.iter().map(String::as_str).collect();
    let (account, credentials) = account_builder(cfg)?
        .create(
            &NewAccount { contact: &contact, terms_of_service_agreed: true, only_return_existing: false },
            directory.clone(),
            None,
        )
        .await
        .map_err(acme_err)?;
    let json = serde_json::to_vec_pretty(&StoredAccount { directory, credentials })
        .map_err(|e| EdgeError::Acme(format!("계정 직렬화: {e}")))?;
    storage::write_private(path, &json)?;
    Ok(account)
}

fn acme_err(e: instant_acme::Error) -> EdgeError {
    EdgeError::Acme(e.to_string())
}

/// 검증이 끝나면(성공·실패 모두) 검증용 인증서를 치운다.
struct ChallengeGuard<'a> {
    resolver: &'a CertResolver,
    domains: Vec<String>,
}

impl Drop for ChallengeGuard<'_> {
    fn drop(&mut self) {
        for d in &self.domains {
            self.resolver.clear_challenge(d);
        }
    }
}

/// TLS-ALPN-01 검증용 자체 서명 인증서(acmeIdentifier 확장 포함). [`CertResolver::set_challenge`]에 건다.
pub fn challenge_cert(
    domain: &str,
    key_auth_digest: &[u8],
) -> Result<Arc<rustls::sign::CertifiedKey>, EdgeError> {
    let mut params = rcgen::CertificateParams::new(vec![domain.to_string()])
        .map_err(|e| EdgeError::Acme(format!("검증 인증서: {e}")))?;
    params.custom_extensions = vec![rcgen::CustomExtension::new_acme_identifier(key_auth_digest)];
    let key = rcgen::KeyPair::generate().map_err(|e| EdgeError::Acme(format!("검증 키: {e}")))?;
    let cert = params.self_signed(&key).map_err(|e| EdgeError::Acme(format!("검증 인증서: {e}")))?;
    // acmeIdentifier는 critical 확장이라 webpki로 해석하는 키 짝 검사를 거치지 않는다(방금 같은 키로 만들었다).
    let key_der = rustls_pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into());
    let signer = rustls::crypto::ring::sign::any_supported_type(&key_der)
        .map_err(|e| EdgeError::Acme(format!("검증 키: {e}")))?;
    Ok(Arc::new(rustls::sign::CertifiedKey::new(vec![cert.der().clone()], signer)))
}

async fn issue(cfg: &AcmeConfig, edge_dir: &Path, resolver: &CertResolver) -> Result<(), EdgeError> {
    validate(cfg)?;
    let p = Paths::new(edge_dir);
    let account = load_or_create_account(cfg, &p.account).await?;
    let ids: Vec<Identifier> = cfg.domains.iter().map(|d| Identifier::Dns(d.trim().to_ascii_lowercase())).collect();
    let mut order = account.new_order(&NewOrder::new(&ids)).await.map_err(acme_err)?;

    let mut guard = ChallengeGuard { resolver, domains: Vec::new() };
    {
        let mut authzs = order.authorizations();
        while let Some(res) = authzs.next().await {
            let mut authz = res.map_err(acme_err)?;
            match authz.status {
                AuthorizationStatus::Pending => {}
                AuthorizationStatus::Valid => continue,
                s => return Err(EdgeError::Acme(format!("authorization 상태 {s:?}"))),
            }
            let domain = authz.identifier().to_string();
            let mut ch = authz
                .challenge(ChallengeType::TlsAlpn01)
                .ok_or_else(|| EdgeError::Acme(format!("{domain}: CA가 tls-alpn-01을 제공하지 않는다")))?;
            let digest = ch.key_authorization().digest();
            resolver.set_challenge(&domain, challenge_cert(&domain, digest.as_ref())?);
            guard.domains.push(domain);
            ch.set_ready().await.map_err(acme_err)?;
        }
    }

    let retry = RetryPolicy::new().initial_delay(Duration::from_secs(1)).timeout(Duration::from_secs(120));
    let status = order.poll_ready(&retry).await.map_err(acme_err)?;
    if status != OrderStatus::Ready {
        return Err(EdgeError::Acme(format!("주문 상태 {status:?}")));
    }
    drop(guard);

    let names: Vec<String> = ids
        .iter()
        .map(|i| match i {
            Identifier::Dns(d) => d.clone(),
            other => other.authorized(false).to_string(),
        })
        .collect();
    let mut params = rcgen::CertificateParams::new(names).map_err(|e| EdgeError::Acme(format!("CSR: {e}")))?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    let key = rcgen::KeyPair::generate().map_err(|e| EdgeError::Acme(format!("인증서 키: {e}")))?;
    let csr = params.serialize_request(&key).map_err(|e| EdgeError::Acme(format!("CSR: {e}")))?;
    order.finalize_csr(csr.der()).await.map_err(acme_err)?;
    let chain_pem = order.poll_certificate(&retry).await.map_err(acme_err)?;
    let key_pem = key.serialize_pem();

    let ck = certified_key_from_pem(chain_pem.as_bytes(), key_pem.as_bytes())?;
    storage::write_private(&p.key, key_pem.as_bytes())?;
    storage::write_private(&p.cert, chain_pem.as_bytes())?;
    storage::write_private(&p.domains, domains_text(cfg).as_bytes())?;
    resolver.set(ck);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::generate_self_signed;

    const DAY: u64 = 24 * 3600;

    #[test]
    fn renewal_time_is_30_days_before_expiry() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000 * DAY);
        let na = now + Duration::from_secs(90 * DAY);
        assert_eq!(renew_at(na, 30), now + Duration::from_secs(60 * DAY));
        assert_eq!(time_until_renewal(now, na, 30), Duration::from_secs(60 * DAY));
        // 30일 안쪽이면 바로 갱신.
        let soon = now + Duration::from_secs(29 * DAY);
        assert_eq!(time_until_renewal(now, soon, 30), Duration::ZERO);
        // 이미 만료.
        assert_eq!(time_until_renewal(now, now - Duration::from_secs(DAY), 30), Duration::ZERO);
        assert_eq!(renew_at(SystemTime::UNIX_EPOCH, 30), SystemTime::UNIX_EPOCH);
    }

    #[test]
    fn backoff_doubles_and_caps() {
        let i = Duration::from_secs(60);
        let m = Duration::from_secs(6 * 3600);
        assert_eq!(backoff(1, i, m), Duration::from_secs(60));
        assert_eq!(backoff(2, i, m), Duration::from_secs(120));
        assert_eq!(backoff(5, i, m), Duration::from_secs(960));
        assert_eq!(backoff(9, i, m), Duration::from_secs(15360));
        assert_eq!(backoff(10, i, m), m);
        assert_eq!(backoff(200, i, m), m);
        assert_eq!(backoff(0, i, m), i);
    }

    #[test]
    fn validation_rules() {
        let mut c = AcmeConfig::default();
        assert!(validate(&c).is_err());
        c.domains = vec!["mesh.example.com".into()];
        assert!(validate(&c).is_err(), "약관 동의 없이는 막는다");
        c.accept_tos = true;
        assert!(validate(&c).is_ok());
        c.domains.push("*.example.com".into());
        assert!(validate(&c).is_err());
    }

    #[test]
    fn stored_cert_requires_matching_domains() {
        let base = storage::test_dir("acme");
        let dir = storage::edge_dir(&base).unwrap();
        let cfg = AcmeConfig { domains: vec!["Mesh.Example.com".into()], accept_tos: true, ..Default::default() };
        let r = CertResolver::new();
        assert!(!load_stored(&dir, &cfg, &r));
        let (c, k) = generate_self_signed(&["mesh.example.com".into()]).unwrap();
        let p = Paths::new(&dir);
        storage::write_private(&p.cert, c.as_bytes()).unwrap();
        storage::write_private(&p.key, k.as_bytes()).unwrap();
        storage::write_private(&p.domains, b"other.example.com").unwrap();
        assert!(!load_stored(&dir, &cfg, &r));
        storage::write_private(&p.domains, domains_text(&cfg).as_bytes()).unwrap();
        assert!(load_stored(&dir, &cfg, &r));
        assert!(r.current().is_some());

        // 스테이징에서 받은 인증서는 운영 디렉터리로 바꾸면 쓰지 않는다.
        let staging = AcmeConfig { directory: crate::config::AcmeDirectory::LetsEncryptStaging, ..cfg.clone() };
        storage::write_private(&p.domains, domains_text(&staging).as_bytes()).unwrap();
        assert!(!load_stored(&dir, &cfg, &CertResolver::new()), "디렉터리가 바뀌면 다시 받는다");
        assert!(load_stored(&dir, &staging, &CertResolver::new()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for f in [&p.cert, &p.key, &p.domains] {
                assert_eq!(std::fs::metadata(f).unwrap().permissions().mode() & 0o777, 0o600);
            }
        }
        std::fs::remove_dir_all(base).ok();
    }

    #[test]
    fn challenge_cert_has_acme_identifier() {
        let digest = [7u8; 32];
        let ck = challenge_cert("mesh.example.com", &digest).unwrap();
        let (_, x) = x509_parser::parse_x509_certificate(ck.cert[0].as_ref()).unwrap();
        // id-pe-acmeIdentifier 1.3.6.1.5.5.7.1.31, critical
        let ext = x
            .extensions()
            .iter()
            .find(|e| e.oid.to_id_string() == "1.3.6.1.5.5.7.1.31")
            .expect("acmeIdentifier 확장");
        assert!(ext.critical);
        assert!(ext.value.ends_with(&digest));
    }

}
