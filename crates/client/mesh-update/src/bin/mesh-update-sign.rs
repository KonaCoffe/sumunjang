//! 릴리스 서명 도구. 업데이트 정보(`GET /api/v1/updates/{os}/{channel}`가 돌려줄 파일)를 만든다.
//!
//! ```text
//! mesh-update-sign keygen <비밀키 파일>      새 키 쌍. 비밀키는 파일(0600)에, 공개키 hex는 표준 출력에
//! mesh-update-sign pubkey                    서명 키의 공개키 hex
//! mesh-update-sign manifest --os <macos|windows|linux> --channel <이름> --version <x.y.z>
//!     --artifact <설치 파일> --kind <pkg|setup-exe> --url <내려받을 주소>
//!     [--expires-days <일, 기본 90>] [--min-version <x.y.z>] [--notes <글>] [-o <출력 파일>]
//! mesh-update-sign verify <서명된 파일> --pubkeys <hex,...> --os <os> --channel <이름>
//! ```
//!
//! 서명 키(32바이트 seed)는 다음 중 하나로만 받는다. 저장소에 두지 않는다.
//! - `SUMUNJANG_UPDATE_SIGNING_KEY_FILE`: 비밀키 파일 경로(32바이트 원본 또는 hex 64자). 여러 개면 `:`로 나눈다(키 교체 기간).
//! - `SUMUNJANG_UPDATE_SIGNING_KEY`: hex 64자(CI 비밀 값). 여러 개면 쉼표로 나눈다.

use anyhow::{bail, Context};
use mesh_update::update::{Artifact, UpdateManifest};
use std::path::Path;

fn usage() -> ! {
    eprintln!("사용법: mesh-update-sign keygen <파일> | pubkey | manifest --os .. --channel .. --version .. --artifact .. --kind .. --url .. [-o 파일] | verify <파일> --pubkeys .. --os .. --channel ..");
    std::process::exit(2)
}

fn parse_seed(bytes: &[u8]) -> anyhow::Result<[u8; 32]> {
    if let Ok(raw) = <[u8; 32]>::try_from(bytes) {
        return Ok(raw);
    }
    let text = std::str::from_utf8(bytes).context("비밀키 형식")?.trim();
    hex::decode(text).ok().and_then(|b| b.try_into().ok()).context("비밀키는 32바이트 원본이거나 hex 64자여야 합니다")
}

fn signing_keys() -> anyhow::Result<Vec<[u8; 32]>> {
    let mut seeds = vec![];
    if let Some(files) = std::env::var_os("SUMUNJANG_UPDATE_SIGNING_KEY_FILE") {
        for p in std::env::split_paths(&files) {
            seeds.push(parse_seed(&std::fs::read(&p).with_context(|| format!("비밀키 파일 {}", p.display()))?)?);
        }
    }
    if let Ok(hexes) = std::env::var("SUMUNJANG_UPDATE_SIGNING_KEY") {
        for h in hexes.split(',').filter(|h| !h.trim().is_empty()) {
            seeds.push(parse_seed(h.trim().as_bytes())?);
        }
    }
    if seeds.is_empty() {
        bail!("서명 키가 없습니다. SUMUNJANG_UPDATE_SIGNING_KEY_FILE 또는 SUMUNJANG_UPDATE_SIGNING_KEY를 주세요");
    }
    Ok(seeds)
}

fn opt(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1).cloned())
}

fn need(args: &[String], name: &str) -> anyhow::Result<String> {
    opt(args, name).with_context(|| format!("{name}가 필요합니다"))
}

fn keygen(path: &Path) -> anyhow::Result<()> {
    if path.exists() {
        bail!("{}가 이미 있습니다. 덮어쓰지 않습니다", path.display());
    }
    let mut seed = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut seed);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    std::io::Write::write_all(&mut o.open(path)?, hex::encode(seed).as_bytes())?;
    println!("{}", hex::encode(mesh_update::public_key(&seed).to_bytes()));
    eprintln!("비밀키를 {}에 썼습니다. 저장소 밖(오프라인 보관 또는 CI 비밀)에 두세요", path.display());
    Ok(())
}

fn manifest(args: &[String]) -> anyhow::Result<()> {
    let os = need(args, "--os")?;
    let channel = need(args, "--channel")?;
    if !mesh_update::update::OSES.contains(&os.as_str()) || !mesh_update::update::is_channel_name(&channel) {
        bail!("OS({os}) 또는 채널({channel}) 이름이 올바르지 않습니다");
    }
    let version = need(args, "--version")?;
    if !mesh_update::is_newer(&version, "0") {
        bail!("버전은 점으로 나눈 숫자여야 합니다: {version}");
    }
    let file = need(args, "--artifact")?;
    let (sha256, size) = mesh_update::hash_file(Path::new(&file)).with_context(|| format!("설치 파일 {file}"))?;
    let days: u64 = opt(args, "--expires-days").map(|d| d.parse()).transpose()?.unwrap_or(90);
    let now = mesh_update::now_unix();
    let m = UpdateManifest {
        product: mesh_update::PRODUCT.into(),
        os,
        channel,
        version,
        published_at: now,
        expires_at: if days == 0 { 0 } else { now + days * 86_400 },
        min_version: opt(args, "--min-version"),
        artifacts: vec![Artifact { kind: need(args, "--kind")?, url: need(args, "--url")?, size, sha256 }],
        notes: opt(args, "--notes").unwrap_or_default(),
    };
    let signed = mesh_update::sign(&signing_keys()?, &m);
    let json = serde_json::to_string_pretty(&signed)?;
    match opt(args, "-o") {
        Some(out) => std::fs::write(&out, json + "\n")?,
        None => println!("{json}"),
    }
    Ok(())
}

fn verify(args: &[String]) -> anyhow::Result<()> {
    let file = args.get(1).context("파일이 필요합니다")?;
    let signed = serde_json::from_slice(&std::fs::read(file)?)?;
    let keys = mesh_update::parse_keys(&need(args, "--pubkeys")?);
    let (os, channel) = (need(args, "--os")?, need(args, "--channel")?);
    let m = mesh_update::verify(&signed, &keys, &mesh_update::Expect { os: &os, channel: &channel }, mesh_update::now_unix())?;
    println!("{}", serde_json::to_string_pretty(&m)?);
    Ok(())
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("keygen") => keygen(Path::new(args.get(1).unwrap_or_else(|| usage()))),
        Some("pubkey") => {
            for s in signing_keys()? {
                println!("{}", hex::encode(mesh_update::public_key(&s).to_bytes()));
            }
            Ok(())
        }
        Some("manifest") => manifest(&args),
        Some("verify") => verify(&args),
        _ => usage(),
    }
}
