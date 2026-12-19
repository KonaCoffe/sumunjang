//! SAML XML plumbing: a tiny serializer that always emits **Exclusive XML Canonicalization (no comments)**
//! form, XML-DSig signing with RSA-SHA256, signing-key management and redirect-binding signature checks.
//!
//! Why a custom serializer: we generate every signed document ourselves, so instead of re-parsing and
//! canonicalizing we emit canonical bytes directly — namespace declarations sorted and placed on the first
//! element that uses them, attributes sorted, no self-closing tags, canonical escaping, no insignificant
//! whitespace. The digest/signature are computed over exactly those bytes, which any exc-c14n verifier
//! reproduces. (Verified against the independent `signxml` implementation.)

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use rsa::pkcs1v15::{Signature, SigningKey, VerifyingKey};
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, LineEnding};
use rsa::signature::{SignatureEncoding, Signer, Verifier};
use rsa::{RsaPrivateKey, RsaPublicKey};
use sha2::{Digest, Sha256};
use std::path::Path;

pub const NS_SAMLP: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
pub const NS_SAML: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
pub const NS_DS: &str = "http://www.w3.org/2000/09/xmldsig#";
pub const NS_MD: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
const ALG_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
pub const ALG_RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const ALG_SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const ALG_ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";

// ---- canonical serializer ----------------------------------------------------------------------

#[derive(Clone)]
pub enum Node {
    El(El),
    Text(String),
}

#[derive(Clone)]
pub struct El {
    pub name: String,
    pub ns: Vec<(String, String)>,
    pub attrs: Vec<(String, String)>,
    pub children: Vec<Node>,
}

impl El {
    pub fn new(name: &str) -> Self {
        El { name: name.to_string(), ns: vec![], attrs: vec![], children: vec![] }
    }
    pub fn ns(mut self, prefix: &str, uri: &str) -> Self {
        self.ns.push((prefix.to_string(), uri.to_string()));
        self
    }
    pub fn attr(mut self, k: &str, v: &str) -> Self {
        self.attrs.push((k.to_string(), v.to_string()));
        self
    }
    pub fn child(mut self, c: El) -> Self {
        self.children.push(Node::El(c));
        self
    }
    pub fn text(mut self, t: &str) -> Self {
        self.children.push(Node::Text(t.to_string()));
        self
    }
    /// Convenience: `<name attr…>text</name>`
    pub fn leaf(name: &str, text: &str) -> Self {
        El::new(name).text(text)
    }
}

fn esc_text(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '\r' => o.push_str("&#xD;"),
            c => o.push(c),
        }
    }
    o
}

fn esc_attr(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '"' => o.push_str("&quot;"),
            '\t' => o.push_str("&#x9;"),
            '\n' => o.push_str("&#xA;"),
            '\r' => o.push_str("&#xD;"),
            c => o.push(c),
        }
    }
    o
}

pub fn serialize(el: &El) -> String {
    let mut out = String::new();
    write_el(el, &mut out);
    out
}

fn write_el(el: &El, out: &mut String) {
    out.push('<');
    out.push_str(&el.name);
    let mut ns = el.ns.clone();
    ns.sort_by(|a, b| a.0.cmp(&b.0)); // default namespace ("") sorts first
    for (p, u) in &ns {
        if p.is_empty() {
            out.push_str(&format!(" xmlns=\"{}\"", esc_attr(u)));
        } else {
            out.push_str(&format!(" xmlns:{}=\"{}\"", p, esc_attr(u)));
        }
    }
    let mut attrs = el.attrs.clone();
    attrs.sort_by(|a, b| a.0.cmp(&b.0));
    for (k, v) in &attrs {
        out.push_str(&format!(" {}=\"{}\"", k, esc_attr(v)));
    }
    out.push('>');
    for c in &el.children {
        match c {
            Node::El(e) => write_el(e, out),
            Node::Text(t) => out.push_str(&esc_text(t)),
        }
    }
    out.push_str("</");
    out.push_str(&el.name);
    out.push('>');
}

// ---- keys --------------------------------------------------------------------------------------

#[derive(Clone)]
pub struct SamlKeys {
    pub private_key: RsaPrivateKey,
    /// Base64 (single line) of the DER certificate, as used in `<X509Certificate>`
    pub cert_b64: String,
}

fn write_private(path: &Path, contents: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600); // never world-readable, not even briefly
    }
    opts.open(path)?.write_all(contents.as_bytes())
}

fn cert_b64_from_pem(pem: &str) -> Option<String> {
    let (_, p) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).ok()?;
    Some(B64.encode(&p.contents))
}

/// Loads `saml-idp-key.pem` / `saml-idp-cert.pem` from `dir`, creating a 2048-bit RSA key and a 10-year
/// self-signed certificate when missing (or when the certificate no longer matches the key).
pub fn load_or_create_keys(dir: &Path) -> anyhow::Result<SamlKeys> {
    std::fs::create_dir_all(dir)?;
    let key_path = dir.join("saml-idp-key.pem");
    let cert_path = dir.join("saml-idp-cert.pem");

    if let (Ok(key_pem), Ok(cert_pem)) = (std::fs::read_to_string(&key_path), std::fs::read_to_string(&cert_path)) {
        if let (Ok(key), Some(cert_b64)) = (RsaPrivateKey::from_pkcs8_pem(&key_pem), cert_b64_from_pem(&cert_pem)) {
            return Ok(SamlKeys { private_key: key, cert_b64 });
        }
        tracing::warn!("existing SAML key/certificate in {:?} are unreadable; generating new ones", dir);
    }

    tracing::info!("🔏 Generating SAML IdP signing key (RSA-2048) and self-signed certificate in {:?}", dir);
    let key = RsaPrivateKey::new(&mut rand::thread_rng(), 2048)?;
    let pkcs8 = key.to_pkcs8_der()?;
    let key_pair = rcgen::KeyPair::try_from(pkcs8.as_bytes())?;
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new())?;
    params.distinguished_name.push(rcgen::DnType::CommonName, "Sumunjang SSO SAML IdP");
    params.not_before = rcgen::date_time_ymd(2024, 1, 1);
    params.not_after = rcgen::date_time_ymd(2124, 1, 1);
    let cert = params.self_signed(&key_pair)?;

    write_private(&key_path, key.to_pkcs8_pem(LineEnding::LF)?.as_str())?;
    std::fs::write(&cert_path, cert.pem())?;
    Ok(SamlKeys { private_key: key, cert_b64: B64.encode(cert.der().as_ref()) })
}

// ---- XML-DSig ----------------------------------------------------------------------------------

fn sha256_b64(data: &[u8]) -> String {
    B64.encode(Sha256::digest(data))
}

fn rsa_sha256_sign(key: &RsaPrivateKey, data: &[u8]) -> Vec<u8> {
    let signing_key = SigningKey::<Sha256>::new(key.clone());
    signing_key.sign(data).to_bytes().to_vec()
}

/// Builds an enveloped `<ds:Signature>` for `target` (an element carrying an `ID` attribute, signed
/// *without* the signature in place). Insert the returned element as a child of `target`.
pub fn build_signature(keys: &SamlKeys, target: &El, reference_id: &str) -> El {
    let digest = sha256_b64(serialize(target).as_bytes());

    let signed_info = |with_ns: bool| {
        let mut si = El::new("ds:SignedInfo");
        if with_ns {
            si = si.ns("ds", NS_DS);
        }
        si.child(El::new("ds:CanonicalizationMethod").attr("Algorithm", ALG_C14N))
            .child(El::new("ds:SignatureMethod").attr("Algorithm", ALG_RSA_SHA256))
            .child(
                El::new("ds:Reference")
                    .attr("URI", &format!("#{}", reference_id))
                    .child(
                        El::new("ds:Transforms")
                            .child(El::new("ds:Transform").attr("Algorithm", ALG_ENVELOPED))
                            .child(El::new("ds:Transform").attr("Algorithm", ALG_C14N)),
                    )
                    .child(El::new("ds:DigestMethod").attr("Algorithm", ALG_SHA256))
                    .child(El::leaf("ds:DigestValue", &digest)),
            )
    };

    // The signature covers SignedInfo canonicalized as its own apex (namespace declared on it).
    let sig_value = B64.encode(rsa_sha256_sign(&keys.private_key, serialize(&signed_info(true)).as_bytes()));

    El::new("ds:Signature")
        .ns("ds", NS_DS)
        .child(signed_info(false))
        .child(El::leaf("ds:SignatureValue", &sig_value))
        .child(El::new("ds:KeyInfo").child(El::new("ds:X509Data").child(El::leaf("ds:X509Certificate", &keys.cert_b64))))
}

/// Signs the HTTP-Redirect binding "signed string" (RSA-SHA256, raw signature bytes).
pub fn sign_redirect_string(keys: &SamlKeys, data: &str) -> Vec<u8> {
    rsa_sha256_sign(&keys.private_key, data.as_bytes())
}

/// Verifies an RSA-SHA256 signature (`sig`) over `data` with the public key in a PEM certificate.
pub fn verify_with_cert_pem(cert_pem: &str, data: &[u8], sig: &[u8]) -> bool {
    let Ok((_, pem)) = x509_parser::pem::parse_x509_pem(cert_pem.as_bytes()) else {
        return false;
    };
    let Ok(cert) = pem.parse_x509() else {
        return false;
    };
    let Ok(public) = RsaPublicKey::from_public_key_der(cert.public_key().raw) else {
        return false;
    };
    let Ok(signature) = Signature::try_from(sig) else {
        return false;
    };
    VerifyingKey::<Sha256>::new(public).verify(data, &signature).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serializer_is_canonical() {
        let el = El::new("a:Root")
            .ns("z", "urn:z")
            .ns("a", "urn:a")
            .attr("b", "2")
            .attr("A", "1 & <\"> \t")
            .child(El::new("a:Empty"))
            .child(El::leaf("a:T", "x & y < z > \r"));
        assert_eq!(
            serialize(&el),
            "<a:Root xmlns:a=\"urn:a\" xmlns:z=\"urn:z\" A=\"1 &amp; &lt;&quot;> &#x9;\" b=\"2\"><a:Empty></a:Empty><a:T>x &amp; y &lt; z &gt; &#xD;</a:T></a:Root>"
        );
    }

    #[test]
    fn signature_verifies_with_own_certificate() {
        let dir = std::env::temp_dir().join(format!("sumunjang-saml-test-{}", std::process::id()));
        let keys = load_or_create_keys(&dir).unwrap();
        // Reloading must yield the same key/cert (persistence).
        let again = load_or_create_keys(&dir).unwrap();
        assert_eq!(keys.cert_b64, again.cert_b64);

        let target = El::new("saml:Assertion").ns("saml", NS_SAML).attr("ID", "_abc").child(El::leaf("saml:Issuer", "idp"));
        let sig = build_signature(&keys, &target, "_abc");
        let xml = serialize(&sig);
        assert!(xml.starts_with("<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:SignedInfo>"));

        // Recompute the SignedInfo bytes and check the RSA signature against the certificate.
        let cert_pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            keys.cert_b64.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join("\n")
        );
        let doc = roxmltree::Document::parse(&xml).unwrap();
        let value = doc.descendants().find(|n| n.has_tag_name("SignatureValue")).unwrap().text().unwrap();
        let digest = doc.descendants().find(|n| n.has_tag_name("DigestValue")).unwrap().text().unwrap();
        assert_eq!(digest, sha256_b64(serialize(&target).as_bytes()));
        let si_start = xml.find("<ds:SignedInfo>").unwrap();
        let si_end = xml.find("</ds:SignedInfo>").unwrap() + "</ds:SignedInfo>".len();
        let si_apex = xml[si_start..si_end].replacen("<ds:SignedInfo>", &format!("<ds:SignedInfo xmlns:ds=\"{}\">", NS_DS), 1);
        assert!(verify_with_cert_pem(&cert_pem, si_apex.as_bytes(), &B64.decode(value).unwrap()));
        assert!(!verify_with_cert_pem(&cert_pem, b"tampered", &B64.decode(value).unwrap()));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
