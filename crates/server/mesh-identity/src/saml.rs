//! SAML 2.0 Identity Provider — Web Browser SSO profile.
//!
//! * `GET|POST /saml/sso`   — AuthnRequest (HTTP-Redirect or HTTP-POST binding) from a registered SP
//! * `GET  /saml/resume`    — continues a pending request after the user has logged in
//! * `GET  /saml/idp-init`  — IdP-initiated SSO for SPs that allow it
//! * `GET  /saml/slo`      — SP-initiated Single Logout (signed Redirect-binding LogoutRequest)
//! * `GET  /saml/metadata`  — IdP metadata (signing certificate, endpoints)
//! * `POST /api/admin/saml/import-metadata` — turns SP metadata XML into an `saml_sps[]` draft
//!
//! The response carries a signed Assertion (RSA-SHA256, enveloped, exclusive c14n) delivered by an
//! auto-submitting HTTP-POST form to a **registered** ACS URL.
//! Single Logout is SP-initiated only: a *signed* LogoutRequest (HTTP-Redirect) at `GET /saml/slo` ends the user's
//! session here and answers with a signed LogoutResponse to the SP's registered `slo_url`.

use super::*;
use crate::saml_xml::*;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use mesh_common::SamlServiceProvider;
use sha2::{Digest, Sha256};
use std::io::Read;

const MAX_REQUEST_BYTES: usize = 64 * 1024;
const MAX_INFLATED_BYTES: u64 = 256 * 1024;
const REQUEST_SKEW_SECS: i64 = 300;
const PENDING_TTL_SECS: u64 = 600;
const NAMEID_EMAIL: &str = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";
const NAMEID_UNSPEC: &str = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified";
const NAMEID_PERSISTENT: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";
const NAMEID_TRANSIENT: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";
const BINDING_POST: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
const BINDING_REDIRECT: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
const BINDING_SOAP: &str = "urn:oasis:names:tc:SAML:2.0:bindings:SOAP";

// ---- small helpers -----------------------------------------------------------------------------

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

fn error_page(status: StatusCode, msg: &str) -> Response {
    (
        status,
        Html(format!(
            "<!doctype html><html lang=\"ko\"><head><meta charset=\"utf-8\"><title>SAML SSO</title></head>\
             <body style=\"font-family:sans-serif;background:#0f172a;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0\">\
             <div style=\"background:#1e293b;padding:28px;border-radius:12px;max-width:480px\"><h3 style=\"margin-top:0\">SAML 로그인을 처리할 수 없습니다</h3><p>{}</p></div></body></html>",
            html_escape(msg)
        )),
    )
        .into_response()
}

fn fmt_time(t: chrono::DateTime<Utc>) -> String {
    t.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn new_id() -> String {
    format!("_{}", &mesh_common::generate_random_secret()[..40])
}

fn base_url(state: &AppState) -> String {
    state.issuer.trim_end_matches('/').to_string()
}

fn idp_entity_id(state: &AppState, cfg: &SsoServerConfig) -> String {
    if cfg.saml.entity_id.trim().is_empty() {
        format!("{}/saml/metadata", base_url(state))
    } else {
        cfg.saml.entity_id.trim().to_string()
    }
}

fn reject_dtd(xml: &str) -> anyhow::Result<()> {
    let lower = xml.to_ascii_lowercase();
    anyhow::ensure!(!lower.contains("<!doctype") && !lower.contains("<!entity"), "DTD/ENTITY declarations are not allowed");
    Ok(())
}

/// Signing keys, created on first use (RSA keygen runs off the async runtime).
async fn saml_keys(state: &AppState) -> anyhow::Result<Arc<SamlKeys>> {
    if let Some(k) = state.saml_keys.read().unwrap().as_ref() {
        return Ok(Arc::clone(k));
    }
    // One creator at a time: two concurrent first requests must not write different key/cert pairs.
    let _guard = state.saml_key_gen.lock().await;
    if let Some(k) = state.saml_keys.read().unwrap().as_ref() {
        return Ok(Arc::clone(k));
    }
    let dir = state.saml_key_dir.clone();
    let keys = tokio::task::spawn_blocking(move || load_or_create_keys(&dir)).await??;
    let keys = Arc::new(keys);
    *state.saml_keys.write().unwrap() = Some(Arc::clone(&keys));
    Ok(keys)
}

fn pem_from_b64(b64: &str) -> String {
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        b64.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap_or("")).collect::<Vec<_>>().join("\n")
    )
}

// ---- metadata ----------------------------------------------------------------------------------

pub(crate) async fn saml_metadata_handler(State(state): State<Arc<AppState>>) -> Response {
    let cfg = state.db.current_config();
    if !cfg.saml.enabled {
        return error_page(StatusCode::NOT_FOUND, "SAML IdP가 활성화되어 있지 않습니다.");
    }
    let keys = match saml_keys(&state).await {
        Ok(k) => k,
        Err(e) => {
            tracing::error!("SAML key error: {}", e);
            return error_page(StatusCode::SERVICE_UNAVAILABLE, "SAML 서명 키를 준비하지 못했습니다.");
        }
    };
    let sso = format!("{}/saml/sso", base_url(&state));
    let md = El::new("md:EntityDescriptor")
        .ns("md", NS_MD)
        .ns("ds", NS_DS)
        .attr("entityID", &idp_entity_id(&state, &cfg))
        .child(
            El::new("md:IDPSSODescriptor")
                .attr("WantAuthnRequestsSigned", "false")
                .attr("protocolSupportEnumeration", NS_SAMLP)
                .child(
                    El::new("md:KeyDescriptor").attr("use", "signing").child(
                        El::new("ds:KeyInfo").child(El::new("ds:X509Data").child(El::leaf("ds:X509Certificate", &keys.cert_b64))),
                    ),
                )
                .child(El::leaf("md:NameIDFormat", NAMEID_EMAIL))
                .child(El::leaf("md:NameIDFormat", NAMEID_PERSISTENT))
                .child(El::leaf("md:NameIDFormat", NAMEID_TRANSIENT))
                .child(El::leaf("md:NameIDFormat", NAMEID_UNSPEC))
                .child(El::new("md:SingleLogoutService").attr("Binding", BINDING_REDIRECT).attr("Location", &format!("{}/saml/slo", base_url(&state))))
                .child(El::new("md:SingleSignOnService").attr("Binding", BINDING_REDIRECT).attr("Location", &sso))
                .child(El::new("md:SingleSignOnService").attr("Binding", BINDING_POST).attr("Location", &sso)),
        );
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/samlmetadata+xml; charset=utf-8")],
        format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>{}", serialize(&md)),
    )
        .into_response()
}

// ---- AuthnRequest ------------------------------------------------------------------------------

#[derive(Debug)]
struct AuthnRequest {
    id: String,
    issuer: String,
    acs_url: Option<String>,
    destination: Option<String>,
    protocol_binding: Option<String>,
}

fn parse_authn_request(xml: &str) -> anyhow::Result<AuthnRequest> {
    reject_dtd(xml)?;
    let doc = roxmltree::Document::parse(xml)?;
    let root = doc.root_element();
    anyhow::ensure!(
        root.tag_name().name() == "AuthnRequest" && root.tag_name().namespace() == Some(NS_SAMLP),
        "not a samlp:AuthnRequest"
    );
    anyhow::ensure!(root.attribute("Version") == Some("2.0"), "unsupported SAML version");
    let id = root.attribute("ID").unwrap_or("").to_string();
    anyhow::ensure!(!id.is_empty() && id.len() <= 256, "missing request ID");
    let instant = root
        .attribute("IssueInstant")
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .ok_or_else(|| anyhow::anyhow!("missing or invalid IssueInstant"))?;
    let skew = (Utc::now() - instant.with_timezone(&Utc)).num_seconds().abs();
    anyhow::ensure!(skew <= REQUEST_SKEW_SECS, "request IssueInstant is too far from the server time ({}s)", skew);
    let issuer = root
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "Issuer" && n.tag_name().namespace() == Some(NS_SAML))
        .and_then(|n| n.text())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("missing Issuer"))?;
    Ok(AuthnRequest {
        id,
        issuer,
        acs_url: root.attribute("AssertionConsumerServiceURL").map(str::to_string),
        destination: root.attribute("Destination").map(str::to_string),
        protocol_binding: root.attribute("ProtocolBinding").map(str::to_string),
    })
}

fn inflate_limited(data: &[u8]) -> anyhow::Result<String> {
    let mut out = Vec::new();
    flate2::read::DeflateDecoder::new(data).take(MAX_INFLATED_BYTES + 1).read_to_end(&mut out)?;
    anyhow::ensure!(out.len() as u64 <= MAX_INFLATED_BYTES, "request too large");
    Ok(String::from_utf8(out)?)
}

fn decode_request(b64: &str, deflated: bool) -> anyhow::Result<String> {
    anyhow::ensure!(b64.len() <= MAX_REQUEST_BYTES, "SAMLRequest too large");
    let cleaned: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
    let raw = B64.decode(cleaned)?;
    if deflated {
        inflate_limited(&raw)
    } else {
        anyhow::ensure!(raw.len() as u64 <= MAX_INFLATED_BYTES, "request too large");
        Ok(String::from_utf8(raw)?)
    }
}

fn find_sp(cfg: &SsoServerConfig, entity_id: &str) -> Option<SamlServiceProvider> {
    cfg.saml_sps.iter().find(|s| s.enabled && s.entity_id == entity_id).cloned()
}

/// What the Redirect binding signed: the raw (still percent-encoded) query fields in canonical order.
struct RedirectSignature {
    signed_string: String,
    sig_alg: String,
    signature: Vec<u8>,
}

fn raw_query_param<'a>(raw: &'a str, name: &str) -> Option<&'a str> {
    raw.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        (k == name).then_some(v)
    })
}

fn redirect_signature(raw_query: &str) -> Option<RedirectSignature> {
    let sig = raw_query_param(raw_query, "Signature")?;
    let alg = raw_query_param(raw_query, "SigAlg")?;
    let req = raw_query_param(raw_query, "SAMLRequest")?;
    let mut signed = format!("SAMLRequest={}", req);
    if let Some(rs) = raw_query_param(raw_query, "RelayState") {
        signed.push_str(&format!("&RelayState={}", rs));
    }
    signed.push_str(&format!("&SigAlg={}", alg));
    let signature = B64.decode(urlencoding_decode(sig).replace(' ', "+")).ok()?;
    Some(RedirectSignature { signed_string: signed, sig_alg: urlencoding_decode(alg), signature })
}

#[derive(Serialize, Deserialize)]
struct PendingSaml {
    sp_entity_id: String,
    request_id: String,
    acs_url: String,
    relay_state: Option<String>,
}

async fn process_authn_request(
    state: &Arc<AppState>,
    headers: &HeaderMap,
    saml_request: &str,
    relay_state: Option<String>,
    redirect_sig: Option<RedirectSignature>,
    deflated: bool,
    ip: &str,
) -> Response {
    let cfg = state.db.current_config();
    if !cfg.saml.enabled {
        return error_page(StatusCode::NOT_FOUND, "SAML IdP가 활성화되어 있지 않습니다.");
    }
    if relay_state.as_deref().map(|r| r.len() > 80).unwrap_or(false) {
        return error_page(StatusCode::BAD_REQUEST, "RelayState가 너무 깁니다.");
    }
    let xml = match decode_request(saml_request, deflated) {
        Ok(x) => x,
        Err(e) => return error_page(StatusCode::BAD_REQUEST, &format!("SAMLRequest를 해석할 수 없습니다: {}", e)),
    };
    let req = match parse_authn_request(&xml) {
        Ok(r) => r,
        Err(e) => return error_page(StatusCode::BAD_REQUEST, &format!("잘못된 AuthnRequest입니다: {}", e)),
    };
    let Some(sp) = find_sp(&cfg, &req.issuer) else {
        state.db.log_audit("SAML_SSO_DENIED", &req.issuer, "SYSTEM", "unregistered SP");
        return error_page(StatusCode::BAD_REQUEST, "등록되지 않았거나 비활성화된 서비스 제공자(SP)입니다.");
    };
    if sp.acs_urls.is_empty() {
        return error_page(StatusCode::BAD_REQUEST, "SP에 ACS URL이 등록되어 있지 않습니다.");
    }

    // Destination, binding and ACS must all be consistent with what was registered.
    let sso_url = format!("{}/saml/sso", base_url(state));
    if let Some(d) = req.destination.as_deref() {
        if d != sso_url {
            return error_page(StatusCode::BAD_REQUEST, "AuthnRequest의 Destination이 이 IdP와 다릅니다.");
        }
    }
    if let Some(b) = req.protocol_binding.as_deref() {
        if b != BINDING_POST {
            return error_page(StatusCode::BAD_REQUEST, "HTTP-POST 응답 바인딩만 지원합니다.");
        }
    }
    let acs_url = match req.acs_url.as_deref() {
        Some(u) if sp.acs_urls.iter().any(|a| a == u) => u.to_string(),
        Some(_) => {
            state.db.log_audit("SAML_SSO_DENIED", &sp.entity_id, "SYSTEM", "ACS URL not registered");
            return error_page(StatusCode::BAD_REQUEST, "요청한 AssertionConsumerServiceURL이 등록된 ACS가 아닙니다.");
        }
        None => sp.acs_urls[0].clone(),
    };

    // Signed requests (Redirect binding): verify when present, require when the SP demands it.
    match (&redirect_sig, sp.sp_certificate_pem.trim().is_empty()) {
        (Some(sig), false) => {
            if sig.sig_alg != ALG_RSA_SHA256 || !verify_with_cert_pem(&sp.sp_certificate_pem, sig.signed_string.as_bytes(), &sig.signature) {
                state.db.log_audit("SAML_SSO_DENIED", &sp.entity_id, "SYSTEM", "invalid request signature");
                return error_page(StatusCode::BAD_REQUEST, "AuthnRequest 서명 검증에 실패했습니다.");
            }
        }
        _ if sp.require_signed_requests => {
            state.db.log_audit("SAML_SSO_DENIED", &sp.entity_id, "SYSTEM", "unsigned request");
            return error_page(StatusCode::BAD_REQUEST, "이 SP는 서명된 AuthnRequest(Redirect 바인딩)만 허용합니다.");
        }
        _ => {}
    }

    // Replay: every request ID may be used once per SP.
    let replay_key = format!("{}|{}", sp.entity_id, req.id);
    let replay_id = hex_sha256(&replay_key);
    if state.store.kv_get::<u8>("samlid", &replay_id).await.ok().flatten().is_some() {
        return error_page(StatusCode::BAD_REQUEST, "이미 처리된 AuthnRequest입니다. 다시 시도해 주세요.");
    }
    let _ = state.store.kv_put("samlid", &replay_id, &1u8, 2 * REQUEST_SKEW_SECS as u64).await;

    let pending = PendingSaml { sp_entity_id: sp.entity_id.clone(), request_id: req.id.clone(), acs_url, relay_state };

    match current_session(state, headers, &cfg).await {
        Ok(Some(session)) => issue_response(state, &cfg, &sp, &session, Some(&pending), ip).await,
        Ok(None) => {
            let key = new_id();
            if let Err(e) = state.store.kv_put("samlreq", &key, &pending, PENDING_TTL_SECS).await {
                return store_unavailable(e);
            }
            let ret = format!("/saml/resume?req={}", key);
            Redirect::to(&format!("/sso/login?return_to={}", simple_percent_encode(&ret))).into_response()
        }
        Err(resp) => resp,
    }
}

fn session_index_for(session_id: &str) -> String {
    format!("_{}", &hex_sha256(session_id)[..32])
}

fn hex_sha256(s: &str) -> String {
    Sha256::digest(s.as_bytes()).iter().map(|b| format!("{:02x}", b)).collect()
}

async fn current_session(state: &Arc<AppState>, headers: &HeaderMap, cfg: &SsoServerConfig) -> Result<Option<SsoSessionRecord>, Response> {
    match extract_session_id(headers, &cfg.integration_spec.session_cookie_name, None) {
        Some(sid) => state.store.touch_session(&sid, None).await.map_err(store_unavailable),
        None => Ok(None),
    }
}

// ---- response ----------------------------------------------------------------------------------

fn nameid(sp: &SamlServiceProvider, user: &UserInfo) -> Result<(String, String), String> {
    let value = match sp.nameid_source.to_ascii_lowercase().as_str() {
        "username" => user.username.clone(),
        "sub" => user.sub.clone(),
        _ => user.email.clone(),
    };
    let (format, value) = match sp.nameid_format.to_ascii_lowercase().as_str() {
        "persistent" => (NAMEID_PERSISTENT, value),
        "transient" => (NAMEID_TRANSIENT, new_id()),
        "unspecified" => (NAMEID_UNSPEC, value),
        _ => (NAMEID_EMAIL, value),
    };
    if value.trim().is_empty() {
        return Err("사용자에게 NameID로 쓸 값(이메일/아이디)이 없습니다.".to_string());
    }
    Ok((format.to_string(), value))
}

fn attribute_values(user: &UserInfo, source: &str) -> Vec<String> {
    let one = |s: &str| if s.trim().is_empty() { vec![] } else { vec![s.to_string()] };
    match source {
        "email" => one(&user.email),
        "name" => one(&user.name),
        "username" => one(&user.username),
        "department" => one(&user.department),
        "sub" => one(&user.sub),
        "roles" => user.roles.clone(),
        other => other
            .strip_prefix("attributes.")
            .and_then(|k| user.attributes.get(k))
            .map(|v| match v {
                Value::String(s) => vec![s.clone()],
                Value::Array(a) => a.iter().map(|x| x.as_str().map(str::to_string).unwrap_or_else(|| x.to_string())).collect(),
                Value::Null => vec![],
                v => vec![v.to_string()],
            })
            .unwrap_or_default(),
    }
}

fn default_attribute_mappings() -> Vec<(String, String)> {
    [("email", "email"), ("displayName", "name"), ("uid", "username"), ("department", "department"), ("roles", "roles")]
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect()
}

/// Builds the signed `<samlp:Response>` XML for `user` and `sp`.
fn build_response(
    keys: &SamlKeys,
    idp_entity: &str,
    sp: &SamlServiceProvider,
    default_ttl: u64,
    user: &UserInfo,
    session_id: &str,
    acs_url: &str,
    in_response_to: Option<&str>,
) -> Result<String, String> {
    let now = Utc::now();
    let ttl = sp.assertion_ttl_secs.unwrap_or(default_ttl).clamp(30, 3600) as i64;
    let not_after = fmt_time(now + chrono::Duration::seconds(ttl));
    let (format, value) = nameid(sp, user)?;

    let mut conf = El::new("saml:SubjectConfirmationData").attr("NotOnOrAfter", &not_after).attr("Recipient", acs_url);
    if let Some(id) = in_response_to {
        conf = conf.attr("InResponseTo", id);
    }
    let mappings: Vec<(String, String)> = if sp.attribute_mappings.is_empty() {
        default_attribute_mappings()
    } else {
        sp.attribute_mappings.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
    };
    let mut attr_stmt = El::new("saml:AttributeStatement");
    for (name, source) in &mappings {
        let values = attribute_values(user, source);
        if values.is_empty() {
            continue;
        }
        let mut a = El::new("saml:Attribute")
            .attr("Name", name)
            .attr("NameFormat", "urn:oasis:names:tc:SAML:2.0:attrname-format:basic");
        for v in values {
            a = a.child(El::leaf("saml:AttributeValue", &v));
        }
        attr_stmt = attr_stmt.child(a);
    }

    let assertion_id = new_id();
    let session_index = session_index_for(session_id);
    let mut assertion = El::new("saml:Assertion")
        .ns("saml", NS_SAML)
        .attr("ID", &assertion_id)
        .attr("IssueInstant", &fmt_time(now))
        .attr("Version", "2.0")
        .child(El::leaf("saml:Issuer", idp_entity))
        .child(
            El::new("saml:Subject")
                .child(El::new("saml:NameID").attr("Format", &format).text(&value))
                .child(El::new("saml:SubjectConfirmation").attr("Method", "urn:oasis:names:tc:SAML:2.0:cm:bearer").child(conf)),
        )
        .child(
            El::new("saml:Conditions")
                .attr("NotBefore", &fmt_time(now - chrono::Duration::seconds(30)))
                .attr("NotOnOrAfter", &not_after)
                .child(El::new("saml:AudienceRestriction").child(El::leaf("saml:Audience", &sp.entity_id))),
        )
        .child(
            El::new("saml:AuthnStatement")
                .attr("AuthnInstant", &fmt_time(now))
                .attr("SessionIndex", &session_index)
                .child(El::new("saml:AuthnContext").child(El::leaf(
                    "saml:AuthnContextClassRef",
                    "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport",
                ))),
        );
    if !attr_stmt.children.is_empty() {
        assertion = assertion.child(attr_stmt);
    }
    // Sign the assertion: digest over the canonical element without the signature, signature goes after Issuer.
    let sig = build_signature(keys, &assertion, &assertion_id);
    assertion.children.insert(1, Node::El(sig));

    let response_id = new_id();
    let mut response = El::new("samlp:Response")
        .ns("samlp", NS_SAMLP)
        .attr("Destination", acs_url)
        .attr("ID", &response_id)
        .attr("IssueInstant", &fmt_time(now))
        .attr("Version", "2.0");
    if let Some(id) = in_response_to {
        response = response.attr("InResponseTo", id);
    }
    // Sign-then-encrypt: the signed Assertion becomes the plaintext. Refuse (never downgrade to clear text) when
    // the SP asked for encryption but we cannot do it.
    let assertion_node = if sp.encrypt_assertions {
        let cert = if sp.sp_encryption_certificate_pem.trim().is_empty() { &sp.sp_certificate_pem } else { &sp.sp_encryption_certificate_pem };
        if cert.trim().is_empty() {
            return Err("이 SP는 Assertion 암호화가 필요하지만 암호화 인증서가 등록되어 있지 않습니다.".to_string());
        }
        match crate::saml_enc::encrypt_assertion(cert, &serialize(&assertion), &sp.encryption_algorithm) {
            Ok(enc) => enc,
            Err(e) => {
                tracing::error!("SAML assertion encryption for {} failed: {}", sp.entity_id, e);
                return Err("Assertion을 암호화하지 못했습니다. SP 암호화 인증서/알고리즘 설정을 확인하세요.".to_string());
            }
        }
    } else {
        assertion
    };
    // Each saml:* sibling declares the namespace itself — exactly what exclusive c14n would render.
    response = response
        .child(El::new("saml:Issuer").ns("saml", NS_SAML).text(idp_entity))
        .child(El::new("samlp:Status").child(El::new("samlp:StatusCode").attr("Value", "urn:oasis:names:tc:SAML:2.0:status:Success")))
        .child(assertion_node);
    if sp.sign_response {
        let sig = build_signature(keys, &response, &response_id);
        response.children.insert(1, Node::El(sig));
    }
    Ok(serialize(&response))
}

fn auto_post_page(acs_url: &str, saml_response_b64: &str, relay_state: Option<&str>) -> Response {
    let relay = relay_state
        .map(|r| format!("<input type=\"hidden\" name=\"RelayState\" value=\"{}\">", html_escape(r)))
        .unwrap_or_default();
    let page = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>SSO</title></head>\
         <body onload=\"document.forms[0].submit()\"><noscript><p>JavaScript가 꺼져 있습니다. 아래 버튼을 눌러 계속하세요.</p></noscript>\
         <form method=\"post\" action=\"{}\"><input type=\"hidden\" name=\"SAMLResponse\" value=\"{}\">{}\
         <noscript><button type=\"submit\">계속</button></noscript></form></body></html>",
        html_escape(acs_url),
        html_escape(saml_response_b64),
        relay
    );
    let mut resp = Html(page).into_response();
    resp.headers_mut().insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
    resp
}

async fn issue_response(
    state: &Arc<AppState>,
    cfg: &SsoServerConfig,
    sp: &SamlServiceProvider,
    session: &SsoSessionRecord,
    pending: Option<&PendingSaml>,
    ip: &str,
) -> Response {
    // Re-read the user: the session holds a login-time snapshot (roles may have changed, the account may be gone).
    let fresh = match resolve_user(state, &session.user_sub).await {
        Ok(u) => u,
        Err(_) => return error_page(StatusCode::FORBIDDEN, "사용자 계정을 확인할 수 없습니다. 다시 로그인해 주세요."),
    };
    let user = &fresh;
    if let Err(resp) = access_policy::enforce(state, user, Some(&sp.entity_id), ip) {
        return resp;
    }
    if !sp.allowed_roles.is_empty()
        && !user.roles.iter().any(|r| sp.allowed_roles.iter().any(|a| a.eq_ignore_ascii_case(r)))
    {
        state.db.log_audit("SAML_SSO_DENIED", &user.username, &sp.entity_id, "missing required role");
        return error_page(StatusCode::FORBIDDEN, "이 서비스를 이용할 권한(역할)이 없습니다.");
    }
    let acs_url = pending.map(|p| p.acs_url.clone()).unwrap_or_else(|| sp.acs_urls[0].clone());
    let keys = match saml_keys(state).await {
        Ok(k) => k,
        Err(e) => {
            tracing::error!("SAML key error: {}", e);
            return error_page(StatusCode::SERVICE_UNAVAILABLE, "SAML 서명 키를 준비하지 못했습니다.");
        }
    };
    let xml = match build_response(
        &keys,
        &idp_entity_id(state, cfg),
        sp,
        cfg.saml.assertion_ttl_secs,
        user,
        &session.session_id,
        &acs_url,
        pending.map(|p| p.request_id.as_str()).filter(|id| !id.is_empty()),
    ) {
        Ok(x) => x,
        Err(msg) => {
            state.db.log_audit("SAML_SSO_DENIED", &user.username, &sp.entity_id, &msg);
            return error_page(StatusCode::BAD_REQUEST, &msg);
        }
    };
    // Remember who got an assertion for this session so IdP-initiated SLO can reach them later.
    if !sp.slo_soap_url.trim().is_empty() {
        if let Ok((format, value)) = nameid(sp, user) {
            let ttl = cfg.integration_spec.master_session_ttl_secs.max(60);
            let mut list: Vec<SamlParticipant> = state.store.kv_get("samlpart", &session.session_id).await.ok().flatten().unwrap_or_default();
            list.retain(|p| p.sp != sp.entity_id);
            list.push(SamlParticipant { sp: sp.entity_id.clone(), name_id: value, format, session_index: session_index_for(&session.session_id) });
            let _ = state.store.kv_put("samlpart", &session.session_id, &list, ttl).await;
        }
    }
    state.db.log_audit(
        "SAML_SSO_ISSUED",
        &user.username,
        &sp.entity_id,
        if pending.map(|p| !p.request_id.is_empty()).unwrap_or(false) { "SP-initiated" } else { "IdP-initiated" },
    );
    auto_post_page(&acs_url, &B64.encode(xml.as_bytes()), pending.and_then(|p| p.relay_state.as_deref()))
}

#[derive(Serialize, Deserialize, Clone)]
struct SamlParticipant {
    sp: String,
    name_id: String,
    format: String,
    session_index: String,
}

// ---- handlers ----------------------------------------------------------------------------------

pub(crate) async fn saml_sso_get_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    axum::extract::RawQuery(raw): axum::extract::RawQuery,
) -> Response {
    let raw = raw.unwrap_or_default();
    let Some(req) = raw_query_param(&raw, "SAMLRequest") else {
        return error_page(StatusCode::BAD_REQUEST, "SAMLRequest 파라미터가 없습니다.");
    };
    let req = urlencoding_decode(&req.replace('+', "%2B"));
    let relay = raw_query_param(&raw, "RelayState").map(|r| urlencoding_decode(&r.replace('+', " ")));
    let ip = extract_client_ip(&headers, addr, &state.db.current_config().login_protection);
    process_authn_request(&state, &headers, &req, relay, redirect_signature(&raw), true, &ip).await
}

pub(crate) async fn saml_sso_post_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let (mut req, mut relay) = (None, None);
    for pair in body.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            let v = urlencoding_decode(&v.replace('+', "%2B"));
            match k {
                "SAMLRequest" => req = Some(v),
                "RelayState" => relay = Some(v),
                _ => {}
            }
        }
    }
    let Some(req) = req else {
        return error_page(StatusCode::BAD_REQUEST, "SAMLRequest 필드가 없습니다.");
    };
    let ip = extract_client_ip(&headers, addr, &state.db.current_config().login_protection);
    process_authn_request(&state, &headers, &req, relay, None, false, &ip).await
}

#[derive(Deserialize)]
pub(crate) struct ResumeQuery {
    req: String,
}

pub(crate) async fn saml_resume_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<ResumeQuery>,
) -> Response {
    let ip = extract_client_ip(&headers, addr, &state.db.current_config().login_protection);
    let cfg = state.db.current_config();
    if !cfg.saml.enabled {
        return error_page(StatusCode::NOT_FOUND, "SAML IdP가 활성화되어 있지 않습니다.");
    }
    let session = match current_session(&state, &headers, &cfg).await {
        Ok(Some(s)) => s,
        Ok(None) => {
            // Not logged in yet: go back to the login page and come back here afterwards.
            let ret = format!("/saml/resume?req={}", simple_percent_encode(&q.req));
            return Redirect::to(&format!("/sso/login?return_to={}", simple_percent_encode(&ret))).into_response();
        }
        Err(resp) => return resp,
    };
    let pending = match state.store.kv_take::<PendingSaml>("samlreq", &q.req).await {
        Ok(Some(p)) => p,
        Ok(None) => return error_page(StatusCode::BAD_REQUEST, "요청이 만료되었거나 이미 처리되었습니다. 서비스에서 다시 로그인해 주세요."),
        Err(e) => return store_unavailable(e),
    };
    let Some(sp) = find_sp(&cfg, &pending.sp_entity_id) else {
        return error_page(StatusCode::BAD_REQUEST, "등록되지 않았거나 비활성화된 서비스 제공자(SP)입니다.");
    };
    issue_response(&state, &cfg, &sp, &session, Some(&pending), &ip).await
}

#[derive(Deserialize)]
pub(crate) struct IdpInitQuery {
    sp: String,
    relay_state: Option<String>,
}

pub(crate) async fn saml_idp_init_handler(
    State(state): State<Arc<AppState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<IdpInitQuery>,
) -> Response {
    let ip = extract_client_ip(&headers, addr, &state.db.current_config().login_protection);
    let cfg = state.db.current_config();
    if !cfg.saml.enabled {
        return error_page(StatusCode::NOT_FOUND, "SAML IdP가 활성화되어 있지 않습니다.");
    }
    let Some(sp) = find_sp(&cfg, &q.sp).filter(|s| s.allow_idp_initiated && !s.acs_urls.is_empty()) else {
        return error_page(StatusCode::BAD_REQUEST, "IdP 시작 로그인이 허용되지 않은 서비스입니다.");
    };
    let session = match current_session(&state, &headers, &cfg).await {
        Ok(Some(s)) => s,
        Ok(None) => {
            let ret = format!(
                "/saml/idp-init?sp={}{}",
                simple_percent_encode(&q.sp),
                q.relay_state.as_deref().map(|r| format!("&relay_state={}", simple_percent_encode(r))).unwrap_or_default()
            );
            return Redirect::to(&format!("/sso/login?return_to={}", simple_percent_encode(&ret))).into_response();
        }
        Err(resp) => return resp,
    };
    let pending = PendingSaml {
        sp_entity_id: sp.entity_id.clone(),
        request_id: String::new(),
        acs_url: sp.acs_urls[0].clone(),
        relay_state: q.relay_state.clone(),
    };
    // Unsolicited response: an empty request id means "no InResponseTo".
    issue_response(&state, &cfg, &sp, &session, Some(&pending), &ip).await
}

// ---- SP metadata import ------------------------------------------------------------------------

// ---- Single Logout (SP-initiated, HTTP-Redirect) -------------------------------------------------

const STATUS_SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
const STATUS_REQUESTER: &str = "urn:oasis:names:tc:SAML:2.0:status:Requester";

#[derive(Debug)]
struct LogoutRequest {
    id: String,
    issuer: String,
    destination: Option<String>,
    name_id: String,
}

fn parse_logout_request(xml: &str) -> anyhow::Result<LogoutRequest> {
    reject_dtd(xml)?;
    let doc = roxmltree::Document::parse(xml)?;
    let root = doc.root_element();
    anyhow::ensure!(
        root.tag_name().name() == "LogoutRequest" && root.tag_name().namespace() == Some(NS_SAMLP),
        "not a samlp:LogoutRequest"
    );
    anyhow::ensure!(root.attribute("Version") == Some("2.0"), "unsupported SAML version");
    let id = root.attribute("ID").unwrap_or("").to_string();
    anyhow::ensure!(!id.is_empty() && id.len() <= 256, "missing request ID");
    let instant = root
        .attribute("IssueInstant")
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .ok_or_else(|| anyhow::anyhow!("missing or invalid IssueInstant"))?;
    let skew = (Utc::now() - instant.with_timezone(&Utc)).num_seconds().abs();
    anyhow::ensure!(skew <= REQUEST_SKEW_SECS, "request IssueInstant is too far from the server time ({}s)", skew);
    let text_of = |name: &str| {
        root.children()
            .find(|n| n.is_element() && n.tag_name().name() == name && n.tag_name().namespace() == Some(NS_SAML))
            .and_then(|n| n.text())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    Ok(LogoutRequest {
        id,
        issuer: text_of("Issuer").ok_or_else(|| anyhow::anyhow!("missing Issuer"))?,
        destination: root.attribute("Destination").map(str::to_string),
        name_id: text_of("NameID").ok_or_else(|| anyhow::anyhow!("missing NameID"))?,
    })
}

fn deflate_b64(xml: &str) -> String {
    use std::io::Write;
    let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    let _ = enc.write_all(xml.as_bytes());
    B64.encode(enc.finish().unwrap_or_default())
}

/// Redirects to the SP's registered SLO endpoint with a signed LogoutResponse.
fn logout_response_redirect(
    state: &AppState,
    cfg: &SsoServerConfig,
    keys: &SamlKeys,
    sp: &SamlServiceProvider,
    in_response_to: &str,
    status: &str,
    relay_state: Option<&str>,
) -> Response {
    let xml = serialize(
        &El::new("samlp:LogoutResponse")
            .ns("samlp", NS_SAMLP)
            .ns("saml", NS_SAML)
            .attr("ID", &new_id())
            .attr("Version", "2.0")
            .attr("IssueInstant", &fmt_time(Utc::now()))
            .attr("Destination", &sp.slo_url)
            .attr("InResponseTo", in_response_to)
            .child(El::leaf("saml:Issuer", &idp_entity_id(state, cfg)))
            .child(El::new("samlp:Status").child(El::new("samlp:StatusCode").attr("Value", status))),
    );
    let mut signed = format!("SAMLResponse={}", simple_percent_encode(&deflate_b64(&xml)));
    if let Some(rs) = relay_state {
        signed.push_str(&format!("&RelayState={}", simple_percent_encode(rs)));
    }
    signed.push_str(&format!("&SigAlg={}", simple_percent_encode(ALG_RSA_SHA256)));
    let sig = B64.encode(sign_redirect_string(keys, &signed));
    let sep = if sp.slo_url.contains('?') { '&' } else { '?' };
    let target = format!("{}{}{}&Signature={}", sp.slo_url, sep, signed, simple_percent_encode(&sig));

    let integ = &cfg.integration_spec;
    let secure = if integ.session_cookie_secure { "; Secure" } else { "" };
    let clear = format!("{}=; Path=/; HttpOnly; SameSite={}{}; Max-Age=0", integ.session_cookie_name, integ.session_cookie_same_site, secure);
    let mut resp = Redirect::to(&target).into_response();
    if status == STATUS_SUCCESS {
        if let Ok(hv) = header::HeaderValue::from_str(&clear) {
            resp.headers_mut().insert(header::SET_COOKIE, hv);
        }
    }
    resp
}

pub(crate) async fn saml_slo_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    axum::extract::RawQuery(raw): axum::extract::RawQuery,
) -> Response {
    let cfg = state.db.current_config();
    if !cfg.saml.enabled {
        return error_page(StatusCode::NOT_FOUND, "SAML IdP가 활성화되어 있지 않습니다.");
    }
    let raw = raw.unwrap_or_default();
    let Some(enc) = raw_query_param(&raw, "SAMLRequest") else {
        return error_page(StatusCode::BAD_REQUEST, "SAMLRequest 파라미터가 없습니다.");
    };
    let relay = raw_query_param(&raw, "RelayState").map(|r| urlencoding_decode(&r.replace('+', " ")));
    if relay.as_deref().map(|r| r.len() > 80).unwrap_or(false) {
        return error_page(StatusCode::BAD_REQUEST, "RelayState가 너무 깁니다.");
    }
    let xml = match decode_request(&urlencoding_decode(&enc.replace('+', "%2B")), true) {
        Ok(x) => x,
        Err(e) => return error_page(StatusCode::BAD_REQUEST, &format!("SAMLRequest를 해석할 수 없습니다: {}", e)),
    };
    let req = match parse_logout_request(&xml) {
        Ok(r) => r,
        Err(e) => return error_page(StatusCode::BAD_REQUEST, &format!("잘못된 LogoutRequest입니다: {}", e)),
    };
    let Some(sp) = find_sp(&cfg, &req.issuer) else {
        return error_page(StatusCode::BAD_REQUEST, "등록되지 않았거나 비활성화된 서비스 제공자(SP)입니다.");
    };
    // Forced logout is a cross-site navigation anyone could trigger: only a signed request from a registered SP
    // with a registered SLO endpoint is honoured.
    if sp.slo_url.trim().is_empty() || sp.sp_certificate_pem.trim().is_empty() {
        return error_page(StatusCode::BAD_REQUEST, "이 SP는 Single Logout이 설정되어 있지 않습니다(slo_url, sp_certificate_pem 필요).");
    }
    let sig_ok = redirect_signature(&raw).map(|sig| {
        // the signed string for a LogoutRequest names SAMLRequest, not SAMLResponse
        sig.sig_alg == ALG_RSA_SHA256 && verify_with_cert_pem(&sp.sp_certificate_pem, sig.signed_string.as_bytes(), &sig.signature)
    });
    if sig_ok != Some(true) {
        state.db.log_audit("SAML_SLO_DENIED", &sp.entity_id, "SYSTEM", "missing or invalid request signature");
        return error_page(StatusCode::BAD_REQUEST, "LogoutRequest 서명 검증에 실패했습니다.");
    }
    if let Some(d) = req.destination.as_deref() {
        if d != format!("{}/saml/slo", base_url(&state)) {
            return error_page(StatusCode::BAD_REQUEST, "LogoutRequest의 Destination이 이 IdP와 다릅니다.");
        }
    }
    let replay_id = hex_sha256(&format!("slo|{}|{}", sp.entity_id, req.id));
    if state.store.kv_get::<u8>("samlid", &replay_id).await.ok().flatten().is_some() {
        return error_page(StatusCode::BAD_REQUEST, "이미 처리된 LogoutRequest입니다.");
    }
    let _ = state.store.kv_put("samlid", &replay_id, &1u8, 2 * REQUEST_SKEW_SECS as u64).await;

    let keys = match saml_keys(&state).await {
        Ok(k) => k,
        Err(e) => {
            tracing::error!("SAML key error: {}", e);
            return error_page(StatusCode::SERVICE_UNAVAILABLE, "SAML 서명 키를 준비하지 못했습니다.");
        }
    };

    let mut status = STATUS_SUCCESS;
    if let Some(sid) = extract_session_id(&headers, &cfg.integration_spec.session_cookie_name, None) {
        match state.store.touch_session(&sid, None).await {
            Ok(Some(rec)) => {
                // A persistent/email/username/sub NameID must name the person whose session this is.
                let expected = nameid(&sp, &rec.user).ok();
                let transient = sp.nameid_format.eq_ignore_ascii_case("transient");
                if !transient && expected.as_ref().map(|(_, v)| v != &req.name_id).unwrap_or(true) {
                    state.db.log_audit("SAML_SLO_DENIED", &rec.user.username, &rec.user_sub, &format!("NameID mismatch from {}", sp.entity_id));
                    status = STATUS_REQUESTER;
                } else if let Ok(Some(rec)) = state.store.remove_session(&sid).await {
                    state.db.log_audit("SESSION_LOGOUT", &rec.user.username, &rec.user_sub, &format!("SAML SLO from {}", sp.entity_id));
                    // The requesting SP already knows; tell every *other* SP that holds a session.
                    terminate_session_except_sp(&state, rec, Some(&sp.entity_id));
                }
            }
            Ok(None) => {}
            Err(e) => return store_unavailable(e),
        }
    }
    logout_response_redirect(&state, &cfg, &keys, &sp, &req.id, status, relay.as_deref())
}

// ---- IdP-initiated SLO (SOAP back-channel push) ------------------------------------------------

fn soap_logout_request(keys: &SamlKeys, idp_entity: &str, sp: &SamlServiceProvider, part: &SamlParticipant) -> String {
    let id = new_id();
    let now = Utc::now();
    // saml:* children declare their own namespace, exactly what exclusive c14n renders (see build_response).
    let mut lr = El::new("samlp:LogoutRequest")
        .ns("samlp", NS_SAMLP)
        .attr("ID", &id)
        .attr("Version", "2.0")
        .attr("IssueInstant", &fmt_time(now))
        .attr("NotOnOrAfter", &fmt_time(now + chrono::Duration::seconds(300)))
        .attr("Destination", &sp.slo_soap_url)
        .child(El::new("saml:Issuer").ns("saml", NS_SAML).text(idp_entity))
        .child(El::new("saml:NameID").ns("saml", NS_SAML).attr("Format", &part.format).text(&part.name_id))
        .child(El::leaf("samlp:SessionIndex", &part.session_index));
    let sig = build_signature(keys, &lr, &id);
    lr.children.insert(1, Node::El(sig));
    format!(
        "<soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\"><soap:Body>{}</soap:Body></soap:Envelope>",
        serialize(&lr)
    )
}

/// `Ok(())` when the SOAP reply carries a LogoutResponse with Success status.
fn parse_soap_logout_response(body: &str) -> Result<(), String> {
    reject_dtd(body).map_err(|e| e.to_string())?;
    let doc = roxmltree::Document::parse(body).map_err(|_| "unparseable reply".to_string())?;
    let status = doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "StatusCode")
        .and_then(|n| n.attribute("Value"))
        .ok_or_else(|| "no status in reply".to_string())?;
    if status == STATUS_SUCCESS {
        Ok(())
    } else {
        Err(status.rsplit(':').next().unwrap_or("error").to_string())
    }
}

/// Sends a signed SOAP LogoutRequest to every SP (with `slo_soap_url`) that received an assertion for this
/// session, except `except_sp`. Fire-and-forget like OIDC back-channel logout: failures are audited, never block.
pub(crate) fn push_logout_to_sps(state: &Arc<AppState>, rec: &SsoSessionRecord, except_sp: Option<&str>) {
    if !state.db.current_config().saml.enabled {
        return;
    }
    let (st, session_id, username, user_sub, except) =
        (Arc::clone(state), rec.session_id.clone(), rec.user.username.clone(), rec.user_sub.clone(), except_sp.map(str::to_string));
    let ctx = crate::metrics::Outbound::current();
    tokio::spawn(async move {
        let participants: Vec<SamlParticipant> = match st.store.kv_get("samlpart", &session_id).await {
            Ok(Some(p)) => p,
            _ => return,
        };
        let _ = st.store.kv_del("samlpart", &session_id).await;
        let cfg = st.db.current_config();
        let Ok(keys) = saml_keys(&st).await else { return };
        let idp = idp_entity_id(&st, &cfg);
        let client = match reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(crate::sessions::BACKCHANNEL_TIMEOUT_SECS))
            .build()
        {
            Ok(c) => c,
            Err(_) => return,
        };
        for part in participants {
            if except.as_deref() == Some(part.sp.as_str()) {
                continue;
            }
            let Some(sp) = find_sp(&cfg, &part.sp) else { continue };
            let url = sp.slo_soap_url.trim();
            if url.is_empty() || !crate::sessions::valid_backchannel_uri(url) {
                continue;
            }
            let body = soap_logout_request(&keys, &idp, &sp, &part);
            let outcome = crate::metrics::with_ctx(client.post(url), &ctx)
                .header("Content-Type", "text/xml; charset=utf-8")
                .header("SOAPAction", "http://www.oasis-open.org/committees/security")
                .body(body)
                .send()
                .await;
            // Coarse classes only: detailed errors would turn the audit log into a port-scan oracle.
            let (ok, detail) = match outcome {
                Ok(r) if r.status().is_success() => match r.text().await {
                    Ok(t) => match parse_soap_logout_response(&t) {
                        Ok(()) => (true, "Success".to_string()),
                        Err(why) => (false, format!("SP replied {}", why)),
                    },
                    Err(_) => (false, "unreadable reply".to_string()),
                },
                Ok(r) => (false, format!("HTTP {}", r.status().as_u16())),
                Err(e) if e.is_timeout() => (false, "timeout".to_string()),
                Err(e) if e.is_connect() => (false, "connection failed".to_string()),
                Err(_) => (false, "request failed".to_string()),
            };
            st.db.log_audit(if ok { "SAML_SLO_PUSH_OK" } else { "SAML_SLO_PUSH_FAIL" }, &username, &part.sp, &format!("{} sub={}", detail, user_sub));
        }
    });
}

#[derive(Deserialize)]
pub(crate) struct ImportMetadataRequest {
    xml: String,
}

fn slo_location(sp_desc: &roxmltree::Node, binding: &str) -> String {
    sp_desc
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "SingleLogoutService" && n.attribute("Binding") == Some(binding))
        .and_then(|n| n.attribute("Location"))
        .unwrap_or("")
        .to_string()
}

fn parse_sp_metadata(xml: &str) -> anyhow::Result<SamlServiceProvider> {
    reject_dtd(xml)?;
    anyhow::ensure!(xml.len() <= 512 * 1024, "metadata too large");
    let doc = roxmltree::Document::parse(xml)?;
    let ed = doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "EntityDescriptor")
        .ok_or_else(|| anyhow::anyhow!("no EntityDescriptor"))?;
    let entity_id = ed.attribute("entityID").unwrap_or("").trim().to_string();
    anyhow::ensure!(!entity_id.is_empty(), "EntityDescriptor has no entityID");
    let sp_desc = ed
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "SPSSODescriptor")
        .ok_or_else(|| anyhow::anyhow!("no SPSSODescriptor (is this IdP metadata?)"))?;

    let mut acs: Vec<(u32, bool, String)> = Vec::new();
    for n in sp_desc.children().filter(|n| n.is_element() && n.tag_name().name() == "AssertionConsumerService") {
        if n.attribute("Binding") == Some(BINDING_POST) {
            if let Some(loc) = n.attribute("Location") {
                let idx = n.attribute("index").and_then(|i| i.parse().ok()).unwrap_or(u32::MAX);
                acs.push((idx, n.attribute("isDefault") != Some("true"), loc.to_string()));
            }
        }
    }
    acs.sort();
    anyhow::ensure!(!acs.is_empty(), "no HTTP-POST AssertionConsumerService found");

    let cert_b64 = sp_desc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "KeyDescriptor" && n.attribute("use") != Some("encryption"))
        .flat_map(|k| k.descendants())
        .find(|n| n.is_element() && n.tag_name().name() == "X509Certificate")
        .and_then(|n| n.text())
        .map(|t| t.chars().filter(|c| !c.is_whitespace()).collect::<String>())
        .unwrap_or_default();

    let enc_cert_b64 = sp_desc
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "KeyDescriptor" && n.attribute("use") == Some("encryption"))
        .flat_map(|k| k.descendants())
        .find(|n| n.is_element() && n.tag_name().name() == "X509Certificate")
        .and_then(|n| n.text())
        .map(|t| t.chars().filter(|c| !c.is_whitespace()).collect::<String>())
        .unwrap_or_default();

    let nameid_format = sp_desc
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "NameIDFormat")
        .and_then(|n| n.text())
        .map(|t| match t.trim() {
            NAMEID_PERSISTENT => "persistent",
            NAMEID_TRANSIENT => "transient",
            NAMEID_UNSPEC => "unspecified",
            _ => "emailAddress",
        })
        .unwrap_or("emailAddress")
        .to_string();

    Ok(SamlServiceProvider {
        entity_id: entity_id.clone(),
        display_name: entity_id,
        enabled: true,
        acs_urls: acs.into_iter().map(|(_, _, l)| l).collect(),
        nameid_format: nameid_format.clone(),
        nameid_source: if nameid_format == "emailAddress" { "email".into() } else { "sub".into() },
        attribute_mappings: Default::default(),
        sign_response: false,
        assertion_ttl_secs: None,
        sp_certificate_pem: if cert_b64.is_empty() { String::new() } else { pem_from_b64(&cert_b64) },
        require_signed_requests: false,
        allow_idp_initiated: false,
        allowed_roles: vec![],
        slo_url: slo_location(&sp_desc, BINDING_REDIRECT),
        encrypt_assertions: false,
        sp_encryption_certificate_pem: if enc_cert_b64.is_empty() { String::new() } else { pem_from_b64(&enc_cert_b64) },
        encryption_algorithm: "aes256-gcm".to_string(),
        slo_soap_url: slo_location(&sp_desc, BINDING_SOAP),
    })
}

/// `POST /api/admin/saml/import-metadata {"xml": "<EntityDescriptor …>"}` → a draft `saml_sps[]` entry (not saved).
pub(crate) async fn saml_import_metadata_handler(Json(req): Json<ImportMetadataRequest>) -> Response {
    match parse_sp_metadata(&req.xml) {
        Ok(sp) => (StatusCode::OK, Json(sp)).into_response(),
        Err(e) => oauth_error(StatusCode::BAD_REQUEST, "invalid_metadata", &e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn authn(extra: &str) -> String {
        let now = fmt_time(Utc::now());
        format!(
            "<samlp:AuthnRequest xmlns:samlp=\"{}\" xmlns:saml=\"{}\" ID=\"_r1\" Version=\"2.0\" IssueInstant=\"{}\" {}><saml:Issuer>https://sp.example/meta</saml:Issuer></samlp:AuthnRequest>",
            NS_SAMLP, NS_SAML, now, extra
        )
    }

    #[test]
    fn parses_authn_request_and_checks_freshness() {
        let r = parse_authn_request(&authn("AssertionConsumerServiceURL=\"https://sp.example/acs\"")).unwrap();
        assert_eq!(r.id, "_r1");
        assert_eq!(r.issuer, "https://sp.example/meta");
        assert_eq!(r.acs_url.as_deref(), Some("https://sp.example/acs"));
        let old = authn("").replace(&fmt_time(Utc::now()), "2020-01-01T00:00:00Z");
        assert!(parse_authn_request(&old).is_err());
        assert!(parse_authn_request(&authn("").replace("Version=\"2.0\"", "Version=\"1.1\"")).is_err());
        assert!(parse_authn_request("<foo/>").is_err());
    }

    #[test]
    fn rejects_dtd_and_entities() {
        let evil = format!("<!DOCTYPE x [<!ENTITY a \"b\">]>{}", authn(""));
        assert!(parse_authn_request(&evil).is_err());
    }

    #[test]
    fn deflate_roundtrip_and_size_limit() {
        use flate2::{write::DeflateEncoder, Compression};
        use std::io::Write;
        let xml = authn("");
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(xml.as_bytes()).unwrap();
        let b64 = B64.encode(enc.finish().unwrap());
        assert_eq!(decode_request(&b64, true).unwrap(), xml);

        // a zip bomb: tiny input, huge output
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::best());
        enc.write_all(&vec![b'a'; 2 * 1024 * 1024]).unwrap();
        assert!(decode_request(&B64.encode(enc.finish().unwrap()), true).is_err());
    }

    #[test]
    fn redirect_signature_uses_raw_query_order() {
        let q = "SAMLRequest=abc%2B&RelayState=xyz&SigAlg=http%3A%2F%2Fwww.w3.org%2F2001%2F04%2Fxmldsig-more%23rsa-sha256&Signature=QUJD";
        let s = redirect_signature(q).unwrap();
        assert_eq!(s.signed_string, "SAMLRequest=abc%2B&RelayState=xyz&SigAlg=http%3A%2F%2Fwww.w3.org%2F2001%2F04%2Fxmldsig-more%23rsa-sha256");
        assert_eq!(s.sig_alg, ALG_RSA_SHA256);
        assert_eq!(s.signature, b"ABC");
        assert!(redirect_signature("SAMLRequest=abc").is_none());
    }

    #[test]
    fn imports_sp_metadata() {
        let md = format!(
            "<md:EntityDescriptor xmlns:md=\"{}\" xmlns:ds=\"{}\" entityID=\"https://sp.example/meta\"><md:SPSSODescriptor protocolSupportEnumeration=\"{}\">\
             <md:KeyDescriptor use=\"signing\"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>\nTUlJ\nQQ==\n</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>\
             <md:NameIDFormat>{}</md:NameIDFormat>\
             <md:AssertionConsumerService Binding=\"{}\" Location=\"https://sp.example/acs\" index=\"0\"/>\
             <md:AssertionConsumerService Binding=\"{}\" Location=\"https://sp.example/artifact\" index=\"1\"/>\
             </md:SPSSODescriptor></md:EntityDescriptor>",
            NS_MD, NS_DS, NS_SAMLP, NAMEID_PERSISTENT, BINDING_POST, BINDING_REDIRECT
        );
        let sp = parse_sp_metadata(&md).unwrap();
        assert_eq!(sp.entity_id, "https://sp.example/meta");
        assert_eq!(sp.acs_urls, vec!["https://sp.example/acs".to_string()]);
        assert_eq!(sp.nameid_format, "persistent");
        assert!(sp.sp_certificate_pem.contains("TUlJQQ=="));
        assert!(parse_sp_metadata("<md:EntityDescriptor xmlns:md=\"x\" entityID=\"a\"/>").is_err());
    }
}

#[cfg(test)]
mod slo_tests {
    use super::*;

    fn lr(extra: &str, instant: &str) -> String {
        format!(
            "<samlp:LogoutRequest xmlns:samlp=\"{}\" xmlns:saml=\"{}\" ID=\"_1\" Version=\"2.0\" IssueInstant=\"{}\"><saml:Issuer>sp</saml:Issuer>{}</samlp:LogoutRequest>",
            NS_SAMLP, NS_SAML, instant, extra
        )
    }

    #[test]
    fn logout_request_parsing() {
        let now = fmt_time(Utc::now());
        let ok = parse_logout_request(&lr("<saml:NameID>a@b.c</saml:NameID>", &now)).unwrap();
        assert_eq!((ok.issuer.as_str(), ok.name_id.as_str()), ("sp", "a@b.c"));
        assert!(parse_logout_request(&lr("", &now)).is_err(), "NameID is required");
        assert!(parse_logout_request(&lr("<saml:NameID>x</saml:NameID>", "2000-01-01T00:00:00Z")).is_err(), "stale");
        assert!(parse_logout_request("<!DOCTYPE a [<!ENTITY x \"y\">]><a/>").is_err(), "DTD rejected");
    }
}
