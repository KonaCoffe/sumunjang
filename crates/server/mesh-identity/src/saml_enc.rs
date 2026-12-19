//! SAML Assertion encryption (W3C XML Encryption, `saml:EncryptedAssertion`).
//!
//! The serialized, already-signed `<saml:Assertion>` is encrypted with a fresh random AES key (AES-GCM by
//! default; AES-CBC for SPs that predate GCM), and that key is wrapped for the SP with RSA-OAEP
//! (`rsa-oaep-mgf1p`, SHA-1 digest — the algorithm every SAML stack implements) using the public key in the
//! SP's encryption certificate. Sign-then-encrypt: the Assertion signature stays inside the ciphertext.

use crate::saml_xml::*;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use aes::cipher::{block_padding::Pkcs7, BlockEncryptMut, KeyIvInit};
use aes_gcm::aead::{Aead, KeyInit};
use rand::RngCore;
use rsa::pkcs8::DecodePublicKey;
use rsa::{Oaep, RsaPublicKey};

const NS_XENC: &str = "http://www.w3.org/2001/04/xmlenc#";
const ALG_RSA_OAEP: &str = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p";
const ALG_SHA1: &str = "http://www.w3.org/2000/09/xmldsig#sha1";

/// Supported `encryption_algorithm` values -> (XML Encryption URI, key bytes, is_gcm)
fn algorithm(name: &str) -> Option<(&'static str, usize, bool)> {
    match name.trim().to_ascii_lowercase().as_str() {
        "" | "aes256-gcm" => Some(("http://www.w3.org/2009/xmlenc11#aes256-gcm", 32, true)),
        "aes128-gcm" => Some(("http://www.w3.org/2009/xmlenc11#aes128-gcm", 16, true)),
        "aes256-cbc" => Some(("http://www.w3.org/2001/04/xmlenc#aes256-cbc", 32, false)),
        "aes128-cbc" => Some(("http://www.w3.org/2001/04/xmlenc#aes128-cbc", 16, false)),
        _ => None,
    }
}

pub(crate) fn valid_algorithm(name: &str) -> bool {
    algorithm(name).is_some()
}

fn rsa_public_from_cert_pem(cert_pem: &str) -> anyhow::Result<RsaPublicKey> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(cert_pem.as_bytes()).map_err(|e| anyhow::anyhow!("bad certificate PEM: {}", e))?;
    let cert = pem.parse_x509().map_err(|e| anyhow::anyhow!("bad certificate: {}", e))?;
    RsaPublicKey::from_public_key_der(cert.public_key().raw).map_err(|_| anyhow::anyhow!("the encryption certificate does not hold an RSA public key"))
}

/// Config-save validation for SAML SPs: catches an unusable encryption setup before it can break a login.
pub(crate) fn validate_sps(sps: &[mesh_common::SamlServiceProvider]) -> Result<(), String> {
    for sp in sps {
        if sp.encrypt_assertions {
            if !valid_algorithm(&sp.encryption_algorithm) {
                return Err(format!("SP '{}': 지원하지 않는 encryption_algorithm '{}'", sp.entity_id, sp.encryption_algorithm));
            }
            let cert = if sp.sp_encryption_certificate_pem.trim().is_empty() { &sp.sp_certificate_pem } else { &sp.sp_encryption_certificate_pem };
            if cert.trim().is_empty() {
                return Err(format!("SP '{}': Assertion 암호화에는 암호화 인증서(또는 SP 인증서)가 필요합니다.", sp.entity_id));
            }
            let key = rsa_public_from_cert_pem(cert).map_err(|e| format!("SP '{}': {}", sp.entity_id, e))?;
            if rsa::traits::PublicKeyParts::size(&key) < 256 {
                return Err(format!("SP '{}': 암호화 키는 RSA 2048비트 이상이어야 합니다.", sp.entity_id));
            }
        }
        let soap = sp.slo_soap_url.trim();
        if !soap.is_empty() && !crate::sessions::valid_backchannel_uri(soap) {
            return Err(format!("SP '{}': slo_soap_url은 http(s) 절대 주소여야 합니다.", sp.entity_id));
        }
    }
    Ok(())
}

fn cipher_data(b64: &str) -> El {
    El::new("xenc:CipherData").child(El::leaf("xenc:CipherValue", b64))
}

/// Encrypts the serialized assertion for the SP. Never falls back to plaintext: any problem is an error.
pub(crate) fn encrypt_assertion(sp_cert_pem: &str, assertion_xml: &str, algorithm_name: &str) -> anyhow::Result<El> {
    let (alg_uri, key_len, gcm) = algorithm(algorithm_name).ok_or_else(|| anyhow::anyhow!("unsupported encryption_algorithm '{}'", algorithm_name))?;
    let public = rsa_public_from_cert_pem(sp_cert_pem)?;
    anyhow::ensure!(rsa::traits::PublicKeyParts::size(&public) >= 256, "SP encryption key is shorter than 2048 bits");

    let mut rng = rand::thread_rng();
    let mut key = vec![0u8; key_len];
    rng.fill_bytes(&mut key);

    // IV (12 bytes for GCM, 16 for CBC) is prepended to the ciphertext, as XML Encryption specifies.
    let ciphertext = if gcm {
        let mut iv = [0u8; 12];
        rng.fill_bytes(&mut iv);
        let ct = if key_len == 32 {
            aes_gcm::Aes256Gcm::new_from_slice(&key)?.encrypt(&aes_gcm::Nonce::from(iv), assertion_xml.as_bytes())
        } else {
            aes_gcm::Aes128Gcm::new_from_slice(&key)?.encrypt(&aes_gcm::Nonce::from(iv), assertion_xml.as_bytes())
        }
        .map_err(|_| anyhow::anyhow!("AES-GCM encryption failed"))?;
        [iv.to_vec(), ct].concat()
    } else {
        let mut iv = [0u8; 16];
        rng.fill_bytes(&mut iv);
        let ct = if key_len == 32 {
            cbc::Encryptor::<aes::Aes256>::new_from_slices(&key, &iv)?.encrypt_padded_vec_mut::<Pkcs7>(assertion_xml.as_bytes())
        } else {
            cbc::Encryptor::<aes::Aes128>::new_from_slices(&key, &iv)?.encrypt_padded_vec_mut::<Pkcs7>(assertion_xml.as_bytes())
        };
        [iv.to_vec(), ct].concat()
    };

    let wrapped = public.encrypt(&mut rng, Oaep::new::<sha1::Sha1>(), &key)?;

    Ok(El::new("saml:EncryptedAssertion").ns("saml", NS_SAML).child(
        El::new("xenc:EncryptedData")
            .ns("xenc", NS_XENC)
            .attr("Type", "http://www.w3.org/2001/04/xmlenc#Element")
            .child(El::new("xenc:EncryptionMethod").attr("Algorithm", alg_uri))
            .child(
                El::new("ds:KeyInfo").ns("ds", NS_DS).child(
                    El::new("xenc:EncryptedKey")
                        .child(El::new("xenc:EncryptionMethod").attr("Algorithm", ALG_RSA_OAEP).child(El::new("ds:DigestMethod").attr("Algorithm", ALG_SHA1)))
                        .child(cipher_data(&B64.encode(&wrapped))),
                ),
            )
            .child(cipher_data(&B64.encode(&ciphertext))),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::BlockDecryptMut;
    use uuid::Uuid;
    use rsa::traits::PublicKeyParts;

    fn test_keys() -> (SamlKeys, String) {
        let dir = std::env::temp_dir().join(format!("sumunjang-saml-enc-{}", Uuid::new_v4()));
        let keys = crate::saml_xml::load_or_create_keys(&dir).unwrap();
        let pem = format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", keys.cert_b64.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join("\n"));
        let _ = std::fs::remove_dir_all(&dir);
        (keys, pem)
    }

    /// Independent-in-spirit decryptor used only to prove the output is what an SP would parse.
    fn decrypt(keys: &SamlKeys, el: &El) -> String {
        let xml = crate::saml_xml::serialize(el);
        let doc = roxmltree::Document::parse(&xml).unwrap();
        let method = doc.descendants().find(|n| n.tag_name().name() == "EncryptionMethod").unwrap().attribute("Algorithm").unwrap().to_string();
        let values: Vec<_> = doc.descendants().filter(|n| n.tag_name().name() == "CipherValue").map(|n| B64.decode(n.text().unwrap()).unwrap()).collect();
        // document order: EncryptedKey's CipherValue first (nested in KeyInfo), data second
        let key = keys.private_key.decrypt(Oaep::new::<sha1::Sha1>(), &values[0]).unwrap();
        let data = &values[1];
        let plain = if method.contains("gcm") {
            let (iv, ct) = data.split_at(12);
            if key.len() == 32 {
                aes_gcm::Aes256Gcm::new_from_slice(&key).unwrap().decrypt(&aes_gcm::Nonce::from(<[u8; 12]>::try_from(iv).unwrap()), ct).unwrap()
            } else {
                aes_gcm::Aes128Gcm::new_from_slice(&key).unwrap().decrypt(&aes_gcm::Nonce::from(<[u8; 12]>::try_from(iv).unwrap()), ct).unwrap()
            }
        } else {
            let (iv, ct) = data.split_at(16);
            if key.len() == 32 {
                cbc::Decryptor::<aes::Aes256>::new_from_slices(&key, iv).unwrap().decrypt_padded_vec_mut::<Pkcs7>(ct).unwrap()
            } else {
                cbc::Decryptor::<aes::Aes128>::new_from_slices(&key, iv).unwrap().decrypt_padded_vec_mut::<Pkcs7>(ct).unwrap()
            }
        };
        String::from_utf8(plain).unwrap()
    }

    #[test]
    fn roundtrips_for_every_algorithm() {
        let (keys, pem) = test_keys();
        assert!(keys.private_key.size() >= 256);
        let assertion = "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_a1\">한글 ✓ &amp; data</saml:Assertion>";
        for alg in ["aes256-gcm", "aes128-gcm", "aes256-cbc", "aes128-cbc", ""] {
            let enc = encrypt_assertion(&pem, assertion, alg).unwrap();
            assert_eq!(decrypt(&keys, &enc), assertion, "{}", alg);
            let xml = crate::saml_xml::serialize(&enc);
            assert!(!xml.contains("ID=\"_a1\"") && !xml.contains("한글"), "plaintext leaked");
            assert!(xml.starts_with("<saml:EncryptedAssertion"));
        }
    }

    #[test]
    fn ciphertext_is_fresh_each_time_and_bad_input_is_refused() {
        let (_, pem) = test_keys();
        let a = crate::saml_xml::serialize(&encrypt_assertion(&pem, "<x/>", "aes256-gcm").unwrap());
        let b = crate::saml_xml::serialize(&encrypt_assertion(&pem, "<x/>", "aes256-gcm").unwrap());
        assert_ne!(a, b);
        assert!(encrypt_assertion(&pem, "<x/>", "rot13").is_err());
        assert!(encrypt_assertion("not a cert", "<x/>", "aes256-gcm").is_err());
        assert!(valid_algorithm("AES128-CBC") && !valid_algorithm("des"));
    }
}
