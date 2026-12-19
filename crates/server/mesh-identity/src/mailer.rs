//! Direct SMTP delivery of password-reset mail (`password_reset.delivery = "smtp"`).

use super::*;
use mesh_common::SmtpConfig;
use lettre::message::{header::ContentType, Mailbox};
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{Certificate, Tls, TlsParameters};
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

fn clean(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect::<String>().trim().to_string()
}

/// Config-save validation.
pub(crate) fn validate(pr: &mesh_common::PasswordResetConfig) -> Result<(), String> {
    if !matches!(pr.delivery.as_str(), "webhook" | "smtp") {
        return Err("password_reset.delivery는 webhook 또는 smtp여야 합니다.".to_string());
    }
    if pr.delivery != "smtp" {
        return Ok(());
    }
    let s = &pr.smtp;
    if s.host.trim().is_empty() || s.from.trim().is_empty() {
        return Err("SMTP 전송에는 smtp.host와 smtp.from이 필요합니다.".to_string());
    }
    if s.from.parse::<lettre::Address>().is_err() {
        return Err("smtp.from이 올바른 이메일 주소가 아닙니다.".to_string());
    }
    if !matches!(s.security.as_str(), "starttls" | "tls" | "none") {
        return Err("smtp.security는 starttls, tls, none 중 하나여야 합니다.".to_string());
    }
    if s.security == "none" && !s.username.is_empty() && !s.allow_insecure_plaintext {
        return Err("smtp.security=none에서 인증(username)을 쓰면 비밀번호가 평문으로 전송됩니다. 정말 필요하면 allow_insecure_plaintext를 켜세요.".to_string());
    }
    if !s.ca_cert_pem.trim().is_empty() && Certificate::from_pem(s.ca_cert_pem.as_bytes()).is_err() {
        return Err("smtp.ca_cert_pem을 해석할 수 없습니다.".to_string());
    }
    Ok(())
}

fn transport(s: &SmtpConfig) -> Result<AsyncSmtpTransport<Tokio1Executor>, String> {
    let host = s.host.trim();
    let tls_params = || -> Result<TlsParameters, String> {
        let mut b = TlsParameters::builder(host.to_string());
        if !s.ca_cert_pem.trim().is_empty() {
            b = b.add_root_certificate(Certificate::from_pem(s.ca_cert_pem.as_bytes()).map_err(|e| e.to_string())?);
        }
        b.build_rustls().map_err(|e| e.to_string())
    };
    let mut b = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host);
    let default_port = match s.security.as_str() {
        "tls" => 465,
        "none" => 25,
        _ => 587,
    };
    b = b.port(if s.port == 0 { default_port } else { s.port });
    b = match s.security.as_str() {
        "tls" => b.tls(Tls::Wrapper(tls_params()?)),
        "none" => b.tls(Tls::None),
        _ => b.tls(Tls::Required(tls_params()?)),
    };
    if !s.username.is_empty() {
        b = b.credentials(Credentials::new(s.username.clone(), s.password.clone()));
    }
    Ok(b.timeout(Some(Duration::from_secs(s.timeout_secs.clamp(2, 60)))).build())
}

fn render(template: &str, name: &str, username: &str, reset_url: &str, minutes: u64) -> String {
    template
        .replace("{name}", name)
        .replace("{username}", username)
        .replace("{reset_url}", reset_url)
        .replace("{minutes}", &minutes.to_string())
}

const DEFAULT_SUBJECT: &str = "[Sumunjang SSO] 비밀번호 재설정 안내";
const DEFAULT_BODY: &str = "{name}님, 안녕하세요.\n\n비밀번호 재설정이 요청되었습니다. 아래 링크에서 {minutes}분 안에 새 비밀번호를 설정하세요.\n\n{reset_url}\n\n본인이 요청하지 않았다면 이 메일을 무시하세요. 비밀번호는 바뀌지 않습니다.\n";

fn build(s: &SmtpConfig, to_name: &str, to_email: &str, subject: &str, body: String) -> Result<Message, String> {
    let from_addr: lettre::Address = s.from.trim().parse().map_err(|_| "invalid from address".to_string())?;
    let from = Mailbox::new(Some(clean(&s.from_name)).filter(|n| !n.is_empty()), from_addr);
    let to_addr: lettre::Address = to_email.trim().parse().map_err(|_| "invalid recipient address".to_string())?;
    let to = Mailbox::new(Some(clean(to_name)).filter(|n| !n.is_empty()), to_addr);
    Message::builder()
        .from(from)
        .to(to)
        .subject(clean(subject))
        .header(ContentType::TEXT_PLAIN)
        .body(body)
        .map_err(|e| e.to_string())
}

/// Sends the reset mail; the `Err` is a short, non-sensitive reason for the audit log.
pub(crate) async fn send_reset_mail(s: &SmtpConfig, name: &str, username: &str, email: &str, reset_url: &str, ttl_secs: u64) -> Result<(), String> {
    let tpl = if s.body_template.trim().is_empty() { DEFAULT_BODY } else { s.body_template.as_str() };
    let body = render(tpl, &clean(name), &clean(username), reset_url, (ttl_secs / 60).max(1));
    let subject = if s.subject.trim().is_empty() { DEFAULT_SUBJECT } else { s.subject.as_str() };
    let msg = build(s, name, email, subject, body)?;
    let t = transport(s)?;
    t.send(msg).await.map(|_| ()).map_err(|e| {
        // Coarse class only (no server banner / credentials in logs).
        let m = e.to_string().to_ascii_lowercase();
        if m.contains("auth") { "SMTP authentication failed" } else if m.contains("tls") || m.contains("certificate") { "SMTP TLS failed" } else if m.contains("timed out") { "SMTP timeout" } else if m.contains("connect") { "SMTP connection failed" } else { "SMTP send failed" }.to_string()
    })
}

#[derive(Deserialize)]
pub(crate) struct TestMailRequest {
    to: String,
}

/// `POST /api/admin/test/smtp {"to"}` (SUPER_ADMIN) — sends a test mail with the saved SMTP settings.
pub(crate) async fn test_smtp_handler(State(state): State<Arc<AppState>>, Json(req): Json<TestMailRequest>) -> Response {
    let cfg = state.db.current_config();
    let pr = &cfg.password_reset;
    if let Err(msg) = validate(pr) {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_config", &msg);
    }
    if pr.delivery != "smtp" {
        return oauth_error(StatusCode::BAD_REQUEST, "not_smtp", "password_reset.delivery가 smtp가 아닙니다.");
    }
    match send_reset_mail(&pr.smtp, "테스트 수신자", "test", &req.to, &format!("{}/sso/reset#token=TEST-ONLY", state.issuer.trim_end_matches('/')), pr.token_ttl_secs).await {
        Ok(()) => {
            state.db.log_audit("SMTP_TEST_OK", "ADMIN", "SYSTEM", "test mail sent");
            (StatusCode::OK, Json(json!({ "status": "ok" }))).into_response()
        }
        Err(why) => {
            state.db.log_audit("SMTP_TEST_FAIL", "ADMIN", "SYSTEM", &why);
            (StatusCode::BAD_GATEWAY, Json(json!({ "status": "failed", "reason": why }))).into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_and_header_injection() {
        assert_eq!(render("{name}/{username}/{minutes}/{reset_url}", "홍길동", "gd", "https://x/r", 15), "홍길동/gd/15/https://x/r");
        assert_eq!(clean("Evil\r\nBcc: x@y.z"), "EvilBcc: x@y.z");
        let s = SmtpConfig { from: "sso@corp.example".into(), ..SmtpConfig::default() };
        let m = build(&s, "Eve\r\nBcc: attacker@evil.example", "victim@corp.example", "Hi\r\nBcc: a@b.c", "body".into()).unwrap();
        let raw = String::from_utf8_lossy(&m.formatted()).to_string();
        assert!(!raw.contains("\r\nBcc:"), "no header may be injected: {}", raw);
        assert!(build(&s, "x", "not-an-address", "s", "b".into()).is_err());
    }

    #[test]
    fn validation_rules() {
        let mut pr = mesh_common::PasswordResetConfig::default();
        assert!(validate(&pr).is_ok());
        pr.delivery = "smtp".into();
        assert!(validate(&pr).is_err(), "host/from required");
        pr.smtp.host = "mail.corp".into();
        pr.smtp.from = "sso@corp.example".into();
        assert!(validate(&pr).is_ok());
        pr.smtp.security = "none".into();
        pr.smtp.username = "u".into();
        assert!(validate(&pr).is_err(), "auth over plaintext needs explicit opt-in");
        pr.smtp.allow_insecure_plaintext = true;
        assert!(validate(&pr).is_ok());
        pr.smtp.security = "ssl".into();
        assert!(validate(&pr).is_err());
        pr.delivery = "carrier-pigeon".into();
        assert!(validate(&pr).is_err());
    }
}
