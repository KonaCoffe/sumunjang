//! 자체 업데이트(설계 4.7)의 클라이언트 쪽 확인과 릴리스 서명.
//!
//! 흐름
//! 1. [`fetch`]: `GET {server}/api/v1/updates/{os}/{channel}` → [`SignedManifest`].
//! 2. [`verify`]: 내장 릴리스 공개키([`release_keys`])로 서명 확인 → 제품·OS·채널·기한 확인 → [`UpdateManifest`].
//! 3. [`is_newer`]: 실행 중인 버전보다 높을 때만 진행한다.
//! 4. [`download`]: 설치 파일을 크기 상한 안에서 받고, 서명된 크기와 SHA-256이 맞을 때만 남긴다.
//! 5. 설치는 특권 서비스(`mesh-agent`)가 한다. macOS `installer -pkg`, Windows 설치 파일 `/VERYSILENT`(남은 일, 설계 4.7).
//!
//! 기본 거부: 내장 키가 없으면(저장소 기본 빌드) 모든 업데이트 정보를 거절한다.
//! 릴리스 빌드는 `SUMUNJANG_UPDATE_PUBKEYS`(공개키 hex, 쉼표로 여럿) 환경 변수를 주고 빌드해 키를 넣는다.

use base64::Engine as _;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use mesh_proto::update::{signed_bytes, Artifact, ManifestSignature, SignedManifest, UpdateManifest, FORMAT};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::Path;

pub use mesh_proto::update;

/// 업데이트 정보의 제품 이름.
pub const PRODUCT: &str = "sumunjang";

/// 설치 파일 크기 상한. 끝나지 않는 응답을 막는다.
pub const MAX_ARTIFACT: u64 = 1 << 30;

/// 업데이트 정보 JSON 크기 상한.
pub const MAX_MANIFEST: usize = 256 << 10;

/// 빌드 때 넣은 릴리스 공개키(hex). 저장소 기본 빌드에는 없다.
const BUILT_IN_KEYS: Option<&str> = option_env!("SUMUNJANG_UPDATE_PUBKEYS");

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("이 빌드에는 릴리스 공개키가 없어 업데이트를 확인할 수 없습니다")]
    NoKeys,
    #[error("업데이트 정보 형식 {0}은 지원하지 않습니다")]
    Format(u32),
    #[error("업데이트 정보가 릴리스 키로 서명되지 않았습니다")]
    BadSignature,
    #[error("업데이트 정보를 읽을 수 없습니다: {0}")]
    Malformed(String),
    #[error("다른 대상의 업데이트 정보입니다({field}: 기대 {want}, 받음 {got})")]
    Mismatch { field: &'static str, want: String, got: String },
    #[error("업데이트 정보의 기한이 지났습니다")]
    Expired,
    #[error("설치 파일이 서명된 내용과 다릅니다: {0}")]
    ArtifactMismatch(String),
    #[error("{0}")]
    Io(String),
}

/// 클라이언트가 기대하는 대상.
#[derive(Debug, Clone)]
pub struct Expect<'a> {
    pub os: &'a str,
    pub channel: &'a str,
}

/// 이 빌드가 믿는 릴리스 공개키.
pub fn release_keys() -> Vec<VerifyingKey> {
    BUILT_IN_KEYS.map(parse_keys).unwrap_or_default()
}

/// 쉼표로 나눈 공개키 hex 목록. 잘못된 항목은 버린다(믿을 키를 늘리지 않는 쪽으로).
pub fn parse_keys(s: &str) -> Vec<VerifyingKey> {
    s.split(',')
        .filter_map(|k| {
            let b: [u8; 32] = hex::decode(k.trim()).ok()?.try_into().ok()?;
            VerifyingKey::from_bytes(&b).ok()
        })
        .collect()
}

/// 공개키 앞 8바이트 hex. 서명 항목을 고르는 힌트.
pub fn key_id(key: &VerifyingKey) -> String {
    hex::encode(&key.to_bytes()[..8])
}

/// 이 프로그램이 도는 OS의 경로 조각.
pub fn current_os() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(windows) {
        "windows"
    } else {
        "linux"
    }
}

pub fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// 서명을 확인하고 내용을 돌려준다. 서명이 맞기 전에는 payload를 해석하지 않는다.
pub fn verify(signed: &SignedManifest, keys: &[VerifyingKey], expect: &Expect, now: u64) -> Result<UpdateManifest, Error> {
    if keys.is_empty() {
        return Err(Error::NoKeys);
    }
    if signed.format != FORMAT {
        return Err(Error::Format(signed.format));
    }
    let payload = signed.payload_bytes().map_err(|e| Error::Malformed(format!("payload: {e}")))?;
    if payload.len() > MAX_MANIFEST {
        return Err(Error::Malformed("payload가 너무 큽니다".into()));
    }
    let message = signed_bytes(&payload);
    let b64 = base64::engine::general_purpose::STANDARD;
    let trusted = signed.signatures.iter().any(|s| {
        let Ok(sig) = b64.decode(&s.sig) else { return false };
        let Ok(sig) = <[u8; 64]>::try_from(sig.as_slice()) else { return false };
        let sig = Signature::from_bytes(&sig);
        // key_id는 힌트일 뿐이라 모든 내장 키로 확인해도 결과는 같다.
        keys.iter().any(|k| k.verify_strict(&message, &sig).is_ok())
    });
    if !trusted {
        return Err(Error::BadSignature);
    }
    let m: UpdateManifest = serde_json::from_slice(&payload).map_err(|e| Error::Malformed(e.to_string()))?;
    let check = |field: &'static str, want: &str, got: &str| {
        if want == got {
            Ok(())
        } else {
            Err(Error::Mismatch { field, want: want.into(), got: got.into() })
        }
    };
    check("product", PRODUCT, &m.product)?;
    check("os", expect.os, &m.os)?;
    check("channel", expect.channel, &m.channel)?;
    if m.expires_at != 0 && now >= m.expires_at {
        return Err(Error::Expired);
    }
    if parse_version(&m.version).is_none() {
        return Err(Error::Malformed(format!("버전 {}", m.version)));
    }
    for a in &m.artifacts {
        if a.size == 0 || a.size > MAX_ARTIFACT || parse_sha(&a.sha256).is_none() {
            return Err(Error::Malformed(format!("설치 파일 {}", a.url)));
        }
    }
    Ok(m)
}

fn parse_version(v: &str) -> Option<Vec<u32>> {
    v.split('.').map(|p| p.parse::<u32>().ok()).collect()
}

fn parse_sha(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || s.bytes().any(|b| b.is_ascii_uppercase()) {
        return None;
    }
    hex::decode(s).ok()?.try_into().ok()
}

/// `offered`가 `current`보다 높은가. 점으로 나눈 숫자로 비교한다(term-cli `update.rs`와 같은 규칙).
/// 숫자가 아니면 높지 않다고 본다(추측하지 않고 거절).
pub fn is_newer(offered: &str, current: &str) -> bool {
    match (parse_version(offered), parse_version(current)) {
        (Some(mut a), Some(mut b)) => {
            let n = a.len().max(b.len());
            a.resize(n, 0);
            b.resize(n, 0);
            a > b
        }
        _ => false,
    }
}

/// 받은 파일이 서명된 크기·해시와 같은지.
pub fn check_artifact(path: &Path, a: &Artifact) -> Result<(), Error> {
    let want = parse_sha(&a.sha256).ok_or_else(|| Error::ArtifactMismatch("sha256 형식".into()))?;
    let mut f = std::fs::File::open(path).map_err(|e| Error::Io(e.to_string()))?;
    let mut h = Sha256::new();
    let size = std::io::copy(&mut f, &mut h).map_err(|e| Error::Io(e.to_string()))?;
    if size != a.size {
        return Err(Error::ArtifactMismatch(format!("크기 {size} ≠ {}", a.size)));
    }
    if <[u8; 32]>::from(h.finalize()) != want {
        return Err(Error::ArtifactMismatch("SHA-256".into()));
    }
    Ok(())
}

/// 업데이트 정보를 받는다. 없으면(404) `None`.
pub async fn fetch(client: &reqwest::Client, server_url: &str, expect: &Expect<'_>) -> anyhow::Result<Option<SignedManifest>> {
    anyhow::ensure!(mesh_proto::update::OSES.contains(&expect.os), "모르는 OS: {}", expect.os);
    anyhow::ensure!(mesh_proto::update::is_channel_name(expect.channel), "잘못된 채널 이름: {}", expect.channel);
    let url = format!("{}{}/{}/{}", server_url.trim_end_matches('/'), mesh_proto::paths::UPDATES, expect.os, expect.channel);
    let resp = client.get(url).send().await?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let resp = resp.error_for_status()?;
    let body = resp.bytes().await?;
    anyhow::ensure!(body.len() <= MAX_MANIFEST * 2, "업데이트 정보가 너무 큽니다");
    Ok(Some(serde_json::from_slice(&body)?))
}

/// 설치 파일을 `dest`에 받는다. 서명된 크기를 넘으면 멈추고, 끝나면 [`check_artifact`]로 확인한다.
/// 확인에 실패하면 파일을 지운다.
pub async fn download(client: &reqwest::Client, a: &Artifact, dest: &Path) -> anyhow::Result<()> {
    let mut resp = client.get(&a.url).send().await?.error_for_status()?;
    let mut file = std::fs::File::create(dest)?;
    let mut written = 0u64;
    let result: anyhow::Result<()> = async {
        while let Some(chunk) = resp.chunk().await? {
            written += chunk.len() as u64;
            anyhow::ensure!(written <= a.size, "서명된 크기({})보다 많이 왔습니다", a.size);
            file.write_all(&chunk)?;
        }
        file.flush()?;
        check_artifact(dest, a)?;
        Ok(())
    }
    .await;
    if result.is_err() {
        drop(file);
        let _ = std::fs::remove_file(dest);
    }
    result
}

/// 릴리스 서명(빌드 도구 전용). `seed`는 Ed25519 비밀키 32바이트.
pub fn sign(seeds: &[[u8; 32]], m: &UpdateManifest) -> SignedManifest {
    let payload = serde_json::to_vec(m).expect("직렬화");
    let message = signed_bytes(&payload);
    let b64 = base64::engine::general_purpose::STANDARD;
    SignedManifest {
        format: FORMAT,
        payload: b64.encode(&payload),
        signatures: seeds
            .iter()
            .map(|seed| {
                let k = SigningKey::from_bytes(seed);
                ManifestSignature { key_id: key_id(&k.verifying_key()), sig: b64.encode(k.sign(&message).to_bytes()) }
            })
            .collect(),
    }
}

/// 비밀키의 공개키.
pub fn public_key(seed: &[u8; 32]) -> VerifyingKey {
    SigningKey::from_bytes(seed).verifying_key()
}

/// 파일의 SHA-256 hex와 크기.
pub fn hash_file(path: &Path) -> std::io::Result<(String, u64)> {
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let size = std::io::copy(&mut f, &mut h)?;
    Ok((hex::encode(h.finalize()), size))
}

#[cfg(test)]
mod tests {
    use super::*;

    // 시험 안에서만 쓰는 키. 실제 릴리스 키와 관계없다.
    fn test_seed(n: u8) -> [u8; 32] {
        let mut s = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut s);
        s[0] = n;
        s
    }

    fn manifest(version: &str) -> UpdateManifest {
        UpdateManifest {
            product: PRODUCT.into(),
            os: "macos".into(),
            channel: "stable".into(),
            version: version.into(),
            published_at: 1_000,
            expires_at: 2_000,
            min_version: None,
            artifacts: vec![Artifact {
                kind: "pkg".into(),
                url: "https://example.invalid/sumunjang.pkg".into(),
                size: 5,
                sha256: hex::encode(Sha256::digest(b"hello")),
            }],
            notes: String::new(),
        }
    }

    const MAC: Expect = Expect { os: "macos", channel: "stable" };

    #[test]
    fn a_signed_manifest_verifies_and_round_trips_through_json() {
        let seed = test_seed(1);
        let signed = sign(&[seed], &manifest("0.2.0"));
        let json = serde_json::to_string(&signed).unwrap();
        let back: SignedManifest = serde_json::from_str(&json).unwrap();
        let m = verify(&back, &[public_key(&seed)], &MAC, 1_500).unwrap();
        assert_eq!(m, manifest("0.2.0"));
        assert!(is_newer(&m.version, "0.1.0"));
        assert!(!is_newer(&m.version, "0.2.0"));
    }

    #[test]
    fn no_built_in_key_refuses_everything() {
        let signed = sign(&[test_seed(1)], &manifest("9.0.0"));
        assert_eq!(verify(&signed, &[], &MAC, 1_500), Err(Error::NoKeys));
        // 저장소 기본 빌드에는 키가 없다(릴리스 빌드에서만 환경 변수로 넣는다).
        if BUILT_IN_KEYS.is_none() {
            assert!(release_keys().is_empty());
        }
    }

    #[test]
    fn other_keys_forged_payloads_and_bad_signatures_are_refused() {
        let (good, other) = (test_seed(1), test_seed(2));
        let keys = [public_key(&good)];
        assert_eq!(verify(&sign(&[other], &manifest("0.2.0")), &keys, &MAC, 1_500), Err(Error::BadSignature));

        // 서명은 그대로 두고 payload만 바꾼다.
        let mut forged = sign(&[good], &manifest("0.2.0"));
        let mut m = manifest("0.2.0");
        m.artifacts[0].url = "https://attacker.invalid/x.pkg".into();
        forged.payload = base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(&m).unwrap());
        assert_eq!(verify(&forged, &keys, &MAC, 1_500), Err(Error::BadSignature));

        let mut broken = sign(&[good], &manifest("0.2.0"));
        broken.signatures[0].sig = "AAAA".into();
        assert_eq!(verify(&broken, &keys, &MAC, 1_500), Err(Error::BadSignature));

        let mut v2 = sign(&[good], &manifest("0.2.0"));
        v2.format = 2;
        assert_eq!(verify(&v2, &keys, &MAC, 1_500), Err(Error::Format(2)));
    }

    #[test]
    fn rotation_accepts_any_trusted_signature() {
        let (old, new) = (test_seed(1), test_seed(2));
        let signed = sign(&[old, new], &manifest("0.2.0"));
        assert!(verify(&signed, &[public_key(&new)], &MAC, 1_500).is_ok());
        assert!(verify(&signed, &[public_key(&old)], &MAC, 1_500).is_ok());
    }

    #[test]
    fn a_manifest_for_another_os_channel_or_product_or_past_its_expiry_is_refused() {
        let seed = test_seed(1);
        let keys = [public_key(&seed)];
        let signed = sign(&[seed], &manifest("0.2.0"));
        assert!(matches!(verify(&signed, &keys, &Expect { os: "windows", channel: "stable" }, 1_500), Err(Error::Mismatch { field: "os", .. })));
        assert!(matches!(verify(&signed, &keys, &Expect { os: "macos", channel: "beta" }, 1_500), Err(Error::Mismatch { field: "channel", .. })));
        assert_eq!(verify(&signed, &keys, &MAC, 2_000), Err(Error::Expired));

        let mut m = manifest("0.2.0");
        m.product = "other".into();
        assert!(matches!(verify(&sign(&[seed], &m), &keys, &MAC, 1_500), Err(Error::Mismatch { field: "product", .. })));
        let mut m = manifest("0.2.x");
        m.expires_at = 0;
        assert!(matches!(verify(&sign(&[seed], &m), &keys, &MAC, u64::MAX), Err(Error::Malformed(_))));
    }

    #[test]
    fn versions_compare_by_number() {
        assert!(is_newer("0.10.0", "0.9.9"));
        assert!(is_newer("1.0", "0.9.9"));
        assert!(!is_newer("0.3", "0.3.0"));
        assert!(!is_newer("0.3.x", "0.2.0"));
        assert!(!is_newer("", "0.2.0"));
    }

    #[test]
    fn keys_parse_from_comma_separated_hex_and_bad_entries_are_dropped() {
        let (a, b) = (public_key(&test_seed(1)), public_key(&test_seed(2)));
        let s = format!("{}, {} ,zz,{}", hex::encode(a.to_bytes()), hex::encode(b.to_bytes()), "00");
        assert_eq!(parse_keys(&s), vec![a, b]);
        assert_eq!(key_id(&a).len(), 16);
    }

    #[test]
    fn artifacts_are_checked_against_size_and_hash() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("a.pkg");
        let a = manifest("0.2.0").artifacts.remove(0);
        std::fs::write(&p, b"hello").unwrap();
        check_artifact(&p, &a).unwrap();
        std::fs::write(&p, b"hellp").unwrap();
        assert!(matches!(check_artifact(&p, &a), Err(Error::ArtifactMismatch(_))));
        std::fs::write(&p, b"hello!").unwrap();
        assert!(matches!(check_artifact(&p, &a), Err(Error::ArtifactMismatch(_))));
    }

    #[tokio::test]
    async fn fetch_and_download_against_a_local_server() {
        use axum::{routing::get, Router};
        let seed = test_seed(1);
        let mut m = manifest("0.2.0");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        m.artifacts[0].url = format!("{base}/files/sumunjang.pkg");
        let signed = serde_json::to_string(&sign(&[seed], &m)).unwrap();
        let app = Router::new()
            .route("/api/v1/updates/macos/stable", get(move || async move { signed }))
            .route("/files/sumunjang.pkg", get(|| async { "hello" }))
            .route("/files/big.pkg", get(|| async { "hello, world" }));
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let client = reqwest::Client::new();
        let got = fetch(&client, &base, &MAC).await.unwrap().unwrap();
        let m = verify(&got, &[public_key(&seed)], &MAC, 1_500).unwrap();
        assert!(fetch(&client, &base, &Expect { os: "windows", channel: "stable" }).await.unwrap().is_none());
        assert!(fetch(&client, &base, &Expect { os: "macos", channel: "../x" }).await.is_err());

        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("sumunjang.pkg");
        download(&client, &m.artifacts[0], &dest).await.unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"hello");

        let mut big = m.artifacts[0].clone();
        big.url = format!("{base}/files/big.pkg");
        assert!(download(&client, &big, &dest).await.is_err());
        assert!(!dest.exists(), "확인에 실패한 파일은 남기지 않는다");
    }
}
