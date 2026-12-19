//! LDAP / Active Directory authentication (search-then-bind).
//!
//! 1. Bind as the service account (or anonymously) and look the user up with `ldap.user_filter`
//!    (`{username}` is LDAP-escaped, so the login name can never alter the filter).
//! 2. Require exactly one match, then bind that DN with the submitted password on a **fresh connection**.
//! 3. Map attributes and group memberships to a `UserInfo`.
//!
//! Failures return one generic message to the caller (no user-exists oracle); details go to the log.

use super::*;
use mesh_common::LdapAuthConfig;
use ldap3::{ldap_escape, Ldap, LdapConnAsync, LdapConnSettings, Scope, SearchEntry};

const GENERIC_FAILURE: &str = "아이디 또는 비밀번호가 일치하지 않습니다.";
const MAX_USERNAME_LEN: usize = 256;
const MAX_PASSWORD_LEN: usize = 1024;

/// Result of the directory lookup, before the password check.
pub(crate) struct LdapEntry {
    pub dn: String,
    pub attrs: std::collections::HashMap<String, Vec<String>>,
}

fn reject_input(username: &str, password: Option<&str>) -> anyhow::Result<()> {
    anyhow::ensure!(
        !username.trim().is_empty() && username.len() <= MAX_USERNAME_LEN && !username.chars().any(|c| c.is_control()),
        GENERIC_FAILURE
    );
    if let Some(pw) = password {
        // An empty password makes many servers treat the bind as anonymous and "succeed".
        anyhow::ensure!(!pw.is_empty() && pw.len() <= MAX_PASSWORD_LEN && !pw.contains('\0'), GENERIC_FAILURE);
    }
    Ok(())
}

/// Replaces `{username}` with the LDAP-escaped name. The template must contain the placeholder.
pub(crate) fn build_user_filter(template: &str, username: &str) -> anyhow::Result<String> {
    anyhow::ensure!(
        template.contains("{username}"),
        "ldap.user_filter must contain the {{username}} placeholder"
    );
    Ok(template.replace("{username}", &ldap_escape(username.trim())))
}

fn check_transport(cfg: &LdapAuthConfig) -> anyhow::Result<()> {
    anyhow::ensure!(!cfg.url.trim().is_empty(), "ldap.url이 설정되지 않았습니다.");
    anyhow::ensure!(!cfg.base_dn.trim().is_empty(), "ldap.base_dn이 설정되지 않았습니다.");
    let url = cfg.url.trim().to_ascii_lowercase();
    if url.starts_with("ldap://") {
        anyhow::ensure!(
            cfg.start_tls || cfg.allow_insecure_plaintext,
            "ldap:// 연결은 비밀번호가 평문으로 전송됩니다. ldaps:// 를 쓰거나 start_tls를 켜세요(또는 allow_insecure_plaintext)."
        );
    } else {
        anyhow::ensure!(url.starts_with("ldaps://"), "ldap.url은 ldaps:// 또는 ldap:// 로 시작해야 합니다.");
    }
    Ok(())
}

/// Accepts any server certificate. Only used when `tls_insecure_skip_verify` is set (never in production).
#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _m: &[u8],
        _c: &rustls::pki_types::CertificateDer<'_>,
        _d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _m: &[u8],
        _c: &rustls::pki_types::CertificateDer<'_>,
        _d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// TLS client config used for every LDAPS / StartTLS connection (always set explicitly: relying on the
/// library default panics when rustls cannot pick a crypto provider). Verification uses the system roots plus
/// the optional `ca_cert_pem`, unless `tls_insecure_skip_verify` is on.
fn tls_config(cfg: &LdapAuthConfig) -> anyhow::Result<Arc<rustls::ClientConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider)).with_safe_default_protocol_versions()?;
    if cfg.tls_insecure_skip_verify {
        warn!("⚠️ ldap.tls_insecure_skip_verify is enabled: server certificates are NOT validated");
        let config = builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
            .with_no_client_auth();
        return Ok(Arc::new(config));
    }
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(cert);
    }
    let mut rest = cfg.ca_cert_pem.as_bytes();
    while !rest.iter().all(|b| b.is_ascii_whitespace()) {
        let (remaining, pem) = x509_parser::pem::parse_x509_pem(rest)
            .map_err(|e| anyhow::anyhow!("ldap.ca_cert_pem is not valid PEM: {}", e))?;
        roots.add(rustls::pki_types::CertificateDer::from(pem.contents))?;
        rest = remaining;
    }
    anyhow::ensure!(!roots.is_empty(), "no trusted CA certificates available (system store empty, ca_cert_pem unset)");
    Ok(Arc::new(builder.with_root_certificates(roots).with_no_client_auth()))
}

async fn connect(cfg: &LdapAuthConfig) -> anyhow::Result<Ldap> {
    let timeout = Duration::from_secs(cfg.timeout_secs.max(1));
    let mut settings = LdapConnSettings::new().set_conn_timeout(timeout);
    settings = settings.set_config(tls_config(cfg)?);
    if cfg.start_tls && cfg.url.trim().to_ascii_lowercase().starts_with("ldap://") {
        settings = settings.set_starttls(true);
    }
    let (conn, ldap) = LdapConnAsync::with_settings(settings, cfg.url.trim()).await?;
    ldap3::drive!(conn);
    Ok(ldap)
}

fn first<'a>(attrs: &'a std::collections::HashMap<String, Vec<String>>, name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .and_then(|(_, v)| v.first())
        .map(|s| s.as_str())
        .filter(|s| !s.trim().is_empty())
}

/// Finds the single directory entry for `username` (service-account bind + search).
pub(crate) async fn find_entry(cfg: &LdapAuthConfig, username: &str) -> anyhow::Result<LdapEntry> {
    check_transport(cfg)?;
    let filter = build_user_filter(&cfg.user_filter, username)?;
    let mut ldap = connect(cfg).await?;
    if !cfg.bind_dn.trim().is_empty() {
        ldap.simple_bind(cfg.bind_dn.trim(), &cfg.bind_password)
            .await?
            .success()
            .map_err(|e| anyhow::anyhow!("LDAP service account bind failed: {}", e))?;
    }
    let wanted = [
        cfg.attr_username.as_str(),
        cfg.attr_sub.as_str(),
        cfg.attr_name.as_str(),
        cfg.attr_email.as_str(),
        cfg.attr_department.as_str(),
        cfg.attr_groups.as_str(),
    ];
    let (entries, _res) = ldap
        .search(cfg.base_dn.trim(), Scope::Subtree, &filter, wanted.to_vec())
        .await?
        .success()
        .map_err(|e| anyhow::anyhow!("LDAP search failed: {}", e))?;
    let _ = ldap.unbind().await;

    anyhow::ensure!(entries.len() == 1, "LDAP search matched {} entries (expected exactly 1)", entries.len());
    let entry = SearchEntry::construct(entries.into_iter().next().unwrap());
    Ok(LdapEntry {
        dn: entry.dn,
        attrs: entry.attrs,
    })
}

/// `true` if `group` (a DN such as `CN=Admins,OU=G,DC=x`) is `key`, given as full DN or just the CN.
pub(crate) fn group_matches(group: &str, key: &str) -> bool {
    let (g, k) = (group.trim(), key.trim());
    if g.eq_ignore_ascii_case(k) {
        return true;
    }
    let cn = g
        .split(',')
        .next()
        .and_then(|first| first.trim().split_once('='))
        .filter(|(attr, _)| attr.trim().eq_ignore_ascii_case("cn"))
        .map(|(_, v)| v.trim());
    cn.map(|c| c.eq_ignore_ascii_case(k)).unwrap_or(false)
}

/// Maps a directory entry to a `UserInfo`; `Err` when `require_group` is not satisfied.
pub(crate) fn map_entry(cfg: &LdapAuthConfig, entry: &LdapEntry, login: &str) -> anyhow::Result<UserInfo> {
    let groups: Vec<String> = entry
        .attrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(&cfg.attr_groups))
        .map(|(_, v)| v.clone())
        .unwrap_or_default();

    if let Some(req) = cfg.require_group.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        anyhow::ensure!(
            groups.iter().any(|g| group_matches(g, req)),
            "user is not a member of the required group '{}'",
            req
        );
    }

    let mut roles: Vec<String> = cfg.default_roles.clone();
    for (group_key, role) in &cfg.group_role_mappings {
        if groups.iter().any(|g| group_matches(g, group_key)) && !roles.iter().any(|r| r == role) {
            roles.push(role.clone());
        }
    }

    let username = first(&entry.attrs, &cfg.attr_username).unwrap_or(login).to_string();
    let sub_raw = first(&entry.attrs, &cfg.attr_sub).unwrap_or(&username).to_ascii_lowercase();

    let mut attributes = BTreeMap::new();
    attributes.insert("auth_source".to_string(), json!("ldap"));
    attributes.insert("ldap_dn".to_string(), json!(entry.dn));
    attributes.insert("ldap_groups".to_string(), json!(groups));

    Ok(UserInfo {
        sub: format!("{}{}", cfg.sub_prefix, sub_raw),
        name: first(&entry.attrs, &cfg.attr_name).unwrap_or(&username).to_string(),
        email: first(&entry.attrs, &cfg.attr_email).unwrap_or_default().to_string(),
        department: first(&entry.attrs, &cfg.attr_department).unwrap_or_default().to_string(),
        username,
        roles,
        attributes,
    })
}

/// Full login: search, verify the password by binding as the user, map the result.
pub(crate) async fn authenticate_via_ldap(cfg: &LdapAuthConfig, username: &str, password: &str) -> anyhow::Result<UserInfo> {
    reject_input(username, Some(password))?;
    let timeout = Duration::from_secs(cfg.timeout_secs.max(1) * 2);
    let work = async {
        let entry = find_entry(cfg, username).await.map_err(|e| {
            warn!("LDAP lookup failed for '{}': {}", username, e);
            anyhow::anyhow!(GENERIC_FAILURE)
        })?;
        // Password check on its own connection, as the user.
        let mut ldap = connect(cfg).await.map_err(|e| {
            warn!("LDAP connect failed: {}", e);
            anyhow::anyhow!(GENERIC_FAILURE)
        })?;
        let bound = ldap.simple_bind(&entry.dn, password).await;
        let _ = ldap.unbind().await;
        match bound.map(|r| r.success()) {
            Ok(Ok(_)) => {}
            other => {
                warn!("LDAP bind rejected for '{}': {:?}", username, other.map(|r| r.map(|_| ()).map_err(|e| e.to_string())));
                anyhow::bail!(GENERIC_FAILURE);
            }
        }
        map_entry(cfg, &entry, username).map_err(|e| {
            warn!("LDAP login denied for '{}': {}", username, e);
            anyhow::anyhow!(GENERIC_FAILURE)
        })
    };
    tokio::time::timeout(timeout, work)
        .await
        .map_err(|_| anyhow::anyhow!("LDAP 서버 응답 시간이 초과되었습니다."))?
}

/// Re-reads a directory user (no password check) so refresh tokens cannot outlive the directory account:
/// fails when the entry is gone / no longer matches `require_group`, otherwise returns current roles.
pub(crate) async fn refresh_ldap_user(cfg: &LdapAuthConfig, cached: &UserInfo) -> anyhow::Result<UserInfo> {
    reject_input(&cached.username, None)?;
    let timeout = Duration::from_secs(cfg.timeout_secs.max(1) * 2);
    let fresh = tokio::time::timeout(timeout, async {
        let entry = find_entry(cfg, &cached.username).await?;
        map_entry(cfg, &entry, &cached.username)
    })
    .await
    .map_err(|_| anyhow::anyhow!("LDAP re-validation timed out"))??;
    anyhow::ensure!(fresh.sub == cached.sub, "directory subject changed ({} -> {})", cached.sub, fresh.sub);
    Ok(fresh)
}

#[derive(Deserialize)]
pub(crate) struct LdapTestRequest {
    username: Option<String>,
    password: Option<String>,
}

/// `POST /api/admin/test/ldap` — checks connectivity, service-account bind and, when a username is given,
/// the user lookup / role mapping (and the full login when a password is given too).
pub(crate) async fn test_ldap_handler(State(state): State<Arc<AppState>>, Json(req): Json<LdapTestRequest>) -> Response {
    let cfg = state.db.current_config().ldap;
    let mut steps: Vec<Value> = Vec::new();
    let mut step = |name: &str, ok: bool, detail: String| steps.push(json!({ "step": name, "ok": ok, "detail": detail }));

    if let Err(e) = check_transport(&cfg) {
        step("config", false, e.to_string());
        return (StatusCode::OK, Json(json!({ "ok": false, "steps": steps }))).into_response();
    }
    step("config", true, format!("url={} base_dn={}", cfg.url, cfg.base_dn));

    let Some(username) = req.username.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        match connect(&cfg).await {
            Ok(mut ldap) => {
                let bind = if cfg.bind_dn.trim().is_empty() {
                    Ok(())
                } else {
                    ldap.simple_bind(cfg.bind_dn.trim(), &cfg.bind_password)
                        .await
                        .and_then(|r| r.success())
                        .map(|_| ())
                        .map_err(|e| e.to_string())
                };
                let _ = ldap.unbind().await;
                match bind {
                    Ok(()) => step("connect+bind", true, "connected and service account bound".into()),
                    Err(e) => step("connect+bind", false, e),
                }
            }
            Err(e) => step("connect+bind", false, e.to_string()),
        }
        let ok = steps.iter().all(|s| s["ok"] == true);
        return (StatusCode::OK, Json(json!({ "ok": ok, "steps": steps }))).into_response();
    };

    match find_entry(&cfg, username).await {
        Ok(entry) => {
            step("search", true, format!("dn={}", entry.dn));
            match map_entry(&cfg, &entry, username) {
                Ok(u) => step("mapping", true, format!("sub={} roles={:?}", u.sub, u.roles)),
                Err(e) => step("mapping", false, e.to_string()),
            }
        }
        Err(e) => step("search", false, e.to_string()),
    }
    if let Some(pw) = req.password.as_deref().filter(|p| !p.is_empty()) {
        match authenticate_via_ldap(&cfg, username, pw).await {
            Ok(u) => step("login", true, format!("authenticated as {}", u.username)),
            Err(e) => step("login", false, e.to_string()),
        }
    }
    let ok = steps.iter().all(|s| s["ok"] == true);
    (StatusCode::OK, Json(json!({ "ok": ok, "steps": steps }))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(groups: &[&str]) -> LdapEntry {
        let mut attrs = std::collections::HashMap::new();
        attrs.insert("sAMAccountName".into(), vec!["JKim".into()]);
        attrs.insert("displayName".into(), vec!["Jane Kim".into()]);
        attrs.insert("mail".into(), vec!["jane@corp.local".into()]);
        attrs.insert("memberOf".into(), groups.iter().map(|s| s.to_string()).collect());
        LdapEntry {
            dn: "CN=Jane Kim,OU=Users,DC=corp,DC=local".into(),
            attrs,
        }
    }

    #[test]
    fn filter_escapes_injection() {
        let f = build_user_filter("(&(objectClass=person)(sAMAccountName={username}))", "a)(uid=*").unwrap();
        assert!(f.contains("a\\29\\28uid=\\2a"), "{}", f);
        assert!(!f.contains("a)(uid=*"));
        assert!(build_user_filter("(uid=x)", "bob").is_err());
    }

    #[test]
    fn input_validation_rejects_empty_password_and_control_chars() {
        assert!(reject_input("bob", Some("")).is_err());
        assert!(reject_input("", Some("x")).is_err());
        assert!(reject_input("bo\nb", Some("x")).is_err());
        assert!(reject_input(&"a".repeat(300), Some("x")).is_err());
        assert!(reject_input("bob", Some("secret")).is_ok());
    }

    #[test]
    fn group_matching_by_dn_or_cn() {
        assert!(group_matches("CN=Admins,OU=Groups,DC=corp,DC=local", "admins"));
        assert!(group_matches("CN=Admins,OU=Groups,DC=corp,DC=local", "cn=admins,ou=groups,dc=corp,dc=local"));
        assert!(!group_matches("CN=Admins,OU=Groups,DC=corp,DC=local", "Group"));
        assert!(!group_matches("OU=Admins,DC=corp", "Admins"));
    }

    #[test]
    fn maps_user_and_roles() {
        let mut cfg = LdapAuthConfig::default();
        cfg.group_role_mappings.insert("SSO-Admins".into(), "ADMIN".into());
        cfg.group_role_mappings.insert("Contractors".into(), "EXTERNAL".into());
        let u = map_entry(&cfg, &entry(&["CN=SSO-Admins,OU=G,DC=corp,DC=local"]), "jkim").unwrap();
        assert_eq!(u.sub, "LDAP-jkim");
        assert_eq!(u.username, "JKim");
        assert_eq!(u.name, "Jane Kim");
        assert_eq!(u.email, "jane@corp.local");
        assert_eq!(u.roles, vec!["USER".to_string(), "ADMIN".to_string()]);
        assert_eq!(u.attributes["auth_source"], "ldap");
    }

    #[test]
    fn require_group_blocks_non_members() {
        let cfg = LdapAuthConfig {
            require_group: Some("SSO-Users".into()),
            ..LdapAuthConfig::default()
        };
        assert!(map_entry(&cfg, &entry(&["CN=Other,DC=corp"]), "jkim").is_err());
        assert!(map_entry(&cfg, &entry(&["CN=SSO-Users,DC=corp"]), "jkim").is_ok());
    }

    #[test]
    fn rejects_garbage_ca_pem() {
        let cfg = LdapAuthConfig { ca_cert_pem: "not a certificate".into(), ..LdapAuthConfig::default() };
        assert!(tls_config(&cfg).is_err());
    }

    #[test]
    fn plaintext_ldap_needs_explicit_opt_in() {
        let mut cfg = LdapAuthConfig {
            url: "ldap://dc.corp.local:389".into(),
            base_dn: "dc=corp".into(),
            ..LdapAuthConfig::default()
        };
        assert!(check_transport(&cfg).is_err());
        cfg.start_tls = true;
        assert!(check_transport(&cfg).is_ok());
        cfg.start_tls = false;
        cfg.allow_insecure_plaintext = true;
        assert!(check_transport(&cfg).is_ok());
        cfg.url = "ldaps://dc.corp.local".into();
        cfg.allow_insecure_plaintext = false;
        assert!(check_transport(&cfg).is_ok());
        cfg.url = "http://x".into();
        assert!(check_transport(&cfg).is_err());
    }
}
