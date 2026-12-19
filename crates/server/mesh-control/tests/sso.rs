//! JwksVerifier: ES256 서명, iss, exp, aud, kid 검사.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use mesh_control::{JwksVerifier, SsoVerifier};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::pkcs8::{EncodePrivateKey, LineEnding};
use serde_json::json;

const ISS: &str = "https://sso.example.test";

struct Key {
    enc: EncodingKey,
    jwks: JwkSet,
}

fn key(kid: &str) -> Key {
    let sk = p256::SecretKey::random(&mut rand::rngs::OsRng);
    let pem = sk.to_pkcs8_pem(LineEnding::LF).unwrap();
    let pt = sk.public_key().to_encoded_point(false);
    let jwks = serde_json::from_value(json!({"keys": [{
        "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": kid,
        "x": URL_SAFE_NO_PAD.encode(pt.x().unwrap()),
        "y": URL_SAFE_NO_PAD.encode(pt.y().unwrap()),
    }]}))
    .unwrap();
    Key { enc: EncodingKey::from_ec_pem(pem.as_bytes()).unwrap(), jwks }
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

fn sign(k: &Key, kid: &str, claims: serde_json::Value) -> String {
    let mut h = Header::new(Algorithm::ES256);
    h.kid = Some(kid.into());
    encode(&h, &claims, &k.enc).unwrap()
}

#[tokio::test]
async fn verifies_es256_access_token() {
    let k = key("k1");
    let v = JwksVerifier::from_jwks(ISS, None, k.jwks.clone());
    let tok = sign(
        &k,
        "k1",
        json!({"iss": ISS, "sub": "u-1", "exp": now() + 300, "preferred_username": "kim", "name": "김", "groups": ["dev"]}),
    );
    let id = v.verify(&tok).await.unwrap();
    assert_eq!((id.sub.as_str(), id.login.as_str(), id.display_name.as_str()), ("u-1", "kim", "김"));
    assert_eq!(id.groups, vec!["dev"]);
}

#[tokio::test]
async fn rejects_wrong_iss_expired_unknown_kid_and_aud() {
    let k = key("k1");
    let v = JwksVerifier::from_jwks(ISS, None, k.jwks.clone());
    let base = json!({"iss": ISS, "sub": "u-1", "exp": now() + 300});

    let mut c = base.clone();
    c["iss"] = json!("https://evil.test");
    assert!(v.verify(&sign(&k, "k1", c)).await.is_err());

    let mut c = base.clone();
    c["exp"] = json!(now() - 3600);
    assert!(v.verify(&sign(&k, "k1", c)).await.is_err());

    assert!(v.verify(&sign(&k, "other", base.clone())).await.is_err());

    // 다른 키로 서명했지만 kid는 맞춘 토큰
    let k2 = key("k1");
    assert!(v.verify(&sign(&k2, "k1", base.clone())).await.is_err());

    let mut c = base.clone();
    c.as_object_mut().unwrap().remove("exp");
    assert!(v.verify(&sign(&k, "k1", c)).await.is_err());

    let va = JwksVerifier::from_jwks(ISS, Some(vec!["mesh-agent".into()]), k.jwks.clone());
    assert!(va.verify(&sign(&k, "k1", base.clone())).await.is_err());
    let mut c = base.clone();
    c["aud"] = json!("mesh-agent");
    assert!(va.verify(&sign(&k, "k1", c)).await.is_ok());

    assert!(v.verify("not.a.jwt").await.is_err());
}
