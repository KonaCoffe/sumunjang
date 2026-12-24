//! `term-cli push-setup`: 중앙 배포를 모르는 구형 Windows 클라이언트에 새 설치 파일을 올려 깐다(docs/installer.md 4.5).
//!
//! 대상 PC의 Sumunjang Remote 호스트(`term-sshd`)에 내장 SSH·SFTP 모듈로 접속한다. 설치가 그 호스트를 멈춰
//! 연결이 끊기므로 설치는 SYSTEM 예약 작업으로 띄우고, 결과는 `--check`로 따로 본다.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use clap::Parser;
use data_encoding::BASE64;
use term_model::{Conn, Protocol};
use term_proto_sftp::Sftp;
use term_proto_ssh::Ssh;
use term_remote::update::hash_file;
use term_session::{Creds, Fs};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::commands::parse_target;
use crate::connect::prompt_secret;
use crate::updater::hex;
use crate::{Env, usage_error};

/// `/SERVICEUPDATE`를 아는 첫 판보다 앞선 마지막 버전. 모르는 설치 파일을 SYSTEM으로 돌리면 앱이 SYSTEM 프로필에
/// 깔리고 원격 호스트의 주인이 SYSTEM으로 바뀐다.
const LAST_WITHOUT_SERVICEUPDATE: [u32; 3] = [0, 2, 0];

/// 서버가 명령을 `cmd /c`로 돌리는데 cmd의 명령줄은 8191자까지다.
const MAX_COMMAND: usize = 8000;

const REPLY_TIMEOUT: Duration = Duration::from_secs(300);

// 답은 `SMJ <상태> <base64(UTF-8)>` 한 줄이다(콘솔 코드 페이지와 무관하게).
const COMMON: &str = include_str!("push_common.ps1");
const INSTALL: &str = include_str!("push_install.ps1");
const CHECK: &str = include_str!("push_check.ps1");

#[derive(Parser)]
#[command(no_binary_name = true, disable_help_flag = true, disable_version_flag = true)]
struct PushArgs {
    /// 설치하지 않고 버전과 서비스 상태만 본다
    #[arg(long)]
    check: bool,
    /// 대상을 한 줄에 하나씩 적은 파일(`#` 뒤는 주석)
    #[arg(long)]
    hosts: Option<String>,
    args: Vec<String>,
}

struct Setup {
    path: String,
    version: String,
    sha256: String,
}

pub fn push_setup(env: &mut Env, args: &[String]) -> Result<()> {
    let a = PushArgs::try_parse_from(args).map_err(|e| anyhow!("{}", e.render().to_string().trim_end()))?;
    let mut rest = a.args.into_iter();
    let setup = match a.check {
        true => None,
        false => Some(Setup::open(&rest.next().ok_or_else(usage_error)?)?),
    };
    let mut names: Vec<String> = rest.collect();
    if let Some(file) = &a.hosts {
        names.extend(hosts(&std::fs::read_to_string(file).with_context(|| format!("{file}을(를) 읽지 못했습니다"))?));
    }
    if names.is_empty() {
        return Err(usage_error());
    }
    // 하나라도 잘못 적었으면 아무 PC도 건드리지 않는다.
    let targets = names.iter().map(|n| target(n)).collect::<Result<Vec<_>>>()?;

    let ssh = Ssh::new(env.dir.join("known_hosts"));
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    if let Some(s) = &setup {
        writeln!(env.stdout, "Sumunjang {} (SHA-256 {})", s.version, s.sha256)?;
    }
    let mut failed = Vec::new();
    for (name, conn) in names.iter().zip(&targets) {
        writeln!(env.stdout, "{name}")?;
        let password = prompt_secret(&format!("{name} 비밀번호: "))?;
        // 실패해도 다시 시도하지 않는다. 틀린 로그인이 쌓이면 대상 PC가 이 주소를 막는다.
        match runtime.block_on(one(&ssh, conn, password, setup.as_ref())) {
            Ok(line) => writeln!(env.stdout, "  {line}")?,
            Err(e) => {
                writeln!(env.stdout, "  실패: {e:#}")?;
                failed.push(name.as_str());
            }
        }
        env.stdout.flush()?;
    }
    if !failed.is_empty() {
        bail!("{}대 가운데 {}대가 실패했습니다: {}", names.len(), failed.len(), failed.join(", "));
    }
    Ok(())
}

impl Setup {
    fn open(path: &str) -> Result<Setup> {
        let name = Path::new(path).file_name().and_then(|n| n.to_str()).unwrap_or_default();
        let version = setup_version(name)?;
        let (sha256, _) = hash_file(Path::new(path)).with_context(|| format!("{path}을(를) 읽지 못했습니다"))?;
        Ok(Setup { path: path.to_owned(), version, sha256: hex(&sha256) })
    }
}

/// 빌드가 붙인 이름에서 버전을 읽는다. 여기서 나온 값은 숫자와 점뿐이라 PowerShell에 그대로 넣을 수 있다.
fn setup_version(name: &str) -> Result<String> {
    let parts = name
        .strip_prefix("sumunjang-")
        .and_then(|n| n.strip_suffix("-windows-x64-setup.exe"))
        .and_then(|v| v.split('.').map(|p| p.parse::<u32>().ok()).collect::<Option<Vec<_>>>());
    let Some([major, minor, patch]) = parts.as_deref() else {
        bail!("빌드가 만든 이름(sumunjang-x.y.z-windows-x64-setup.exe)의 설치 파일이 필요합니다: {name:?}");
    };
    let version = format!("{major}.{minor}.{patch}");
    if [*major, *minor, *patch] <= LAST_WITHOUT_SERVICEUPDATE {
        let [a, b, c] = LAST_WITHOUT_SERVICEUPDATE;
        bail!("{version} 설치 파일은 /SERVICEUPDATE를 모릅니다. {a}.{b}.{c}보다 높은 버전이 필요합니다");
    }
    Ok(version)
}

fn hosts(text: &str) -> impl Iterator<Item = String> {
    text.lines().map(|l| l.split('#').next().unwrap_or_default().trim().to_owned()).filter(|l| !l.is_empty())
}

fn target(name: &str) -> Result<Conn> {
    let (user, host, port) = parse_target(name).with_context(|| format!("대상 {name:?}"))?;
    if user.is_empty() {
        bail!("대상은 사용자@호스트[:포트]여야 합니다: {name:?}");
    }
    Ok(Conn { protocol: Protocol::Ssh, host, port, user, key_file: String::new(), options: Default::default() })
}

async fn one(ssh: &Ssh, conn: &Conn, password: String, setup: Option<&Setup>) -> Result<String> {
    let creds = Creds { password, passphrase: String::new() };
    let Some(setup) = setup else {
        return outcome(&run(ssh, conn, &creds, &format!("{COMMON}{CHECK}")).await?, "");
    };
    let mut local = tokio::fs::File::open(&setup.path).await?;
    let file = format!("sumunjang-push-{}.exe", std::process::id());
    let fs = Sftp::new(ssh.clone()).open_sftp(conn, &creds).await?;
    let uploaded = fs.upload(&mut local, &file, Arc::new(|_| {})).await;
    if uploaded.is_err() {
        // 반쯤 올라간 파일을 남기지 않는다. 연결이 끊겼으면 지울 수도 없다.
        let _ = fs.remove(&file, false).await;
    }
    fs.close().await;
    uploaded.map_err(|e| anyhow!("파일을 올리지 못했습니다(주인 계정이 Windows에 로그인돼 있어야 합니다): {e}"))?;
    outcome(&run(ssh, conn, &creds, &install_script(&file, setup)).await?, &setup.version)
}

fn install_script(file: &str, setup: &Setup) -> String {
    format!("{COMMON}{INSTALL}")
        .replace("@FILE@", file)
        .replace("@VERSION@", &setup.version)
        .replace("@SHA@", &setup.sha256)
}

fn command(script: &str) -> Result<String> {
    let utf16: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let line = format!(
        "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -OutputFormat Text -EncodedCommand {}",
        BASE64.encode(&utf16)
    );
    if line.len() > MAX_COMMAND {
        bail!("원격 명령이 너무 깁니다({}자)", line.len());
    }
    Ok(line)
}

/// 대상 PC에서 `script`를 돌리고 나온 글을 돌려준다.
async fn run(ssh: &Ssh, conn: &Conn, creds: &Creds, script: &str) -> Result<String> {
    let line = command(script)?;
    let connection = ssh.connect(conn, creds).await?;
    let mut out = Vec::new();
    let ran = async {
        let mut stream = connection.exec(&line).await?;
        // PowerShell이 표준 입력을 기다리지 않게 닫는다.
        let _ = stream.shutdown().await;
        // 설치가 원격 호스트를 멈추면 답을 다 보낸 뒤 연결이 끊길 수 있다. 그때까지 받은 것으로 판단한다.
        let _ = tokio::time::timeout(REPLY_TIMEOUT, stream.read_to_end(&mut out)).await;
        anyhow::Ok(())
    }
    .await;
    connection.close().await;
    ran?;
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// 마지막 답이 결과다(작업을 등록한 뒤 시작에 실패하면 `started` 다음에 `error`가 온다).
fn outcome(output: &str, version: &str) -> Result<String> {
    let reply = output.lines().rev().find_map(|l| l.trim_end().strip_prefix("SMJ "));
    let (state, text) = reply.and_then(|r| r.split_once(' ')).unwrap_or_default();
    let text = BASE64.decode(text.as_bytes()).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
    match state {
        "started" => Ok(format!("설치를 시작했습니다: {text} → {version}. 몇 분 뒤 --check로 확인하세요")),
        "current" => Ok(format!("건너뜀: 이미 {text}입니다")),
        "status" => {
            let or = |s: Option<&str>, none: &str| s.filter(|s| !s.is_empty()).unwrap_or(none).to_owned();
            let mut p = text.split('|');
            let (version, service, task) = (or(p.next(), "설치 안 됨"), or(p.next(), "없음"), or(p.next(), "없음"));
            Ok(format!("버전 {version}, 서비스 {service}, 설치 작업 {task}"))
        }
        "notadmin" => bail!("원격 호스트의 주인 계정이 관리자가 아닙니다"),
        "notinstalled" => bail!("이 PC에 Sumunjang이 설치돼 있지 않습니다"),
        "badhash" => bail!("올린 파일이 원본과 다릅니다"),
        "error" => bail!("{text}"),
        _ => bail!("원격 명령의 답을 받지 못했습니다(주인 계정이 Windows에 로그인돼 있어야 합니다)"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> Setup {
        Setup { path: String::new(), version: "10.20.30".into(), sha256: "ab".repeat(32) }
    }

    #[test]
    fn takes_only_setups_that_know_the_service_update_mode() {
        assert_eq!(setup_version("sumunjang-0.3.0-windows-x64-setup.exe").unwrap(), "0.3.0");
        assert_eq!(setup_version("sumunjang-0.10.0-windows-x64-setup.exe").unwrap(), "0.10.0");
        for bad in ["0.2.0", "0.1.9", "0.3", "0.3.0.1", "0.3.x", "0.3.0'"] {
            assert!(setup_version(&format!("sumunjang-{bad}-windows-x64-setup.exe")).is_err(), "{bad}");
        }
        assert!(setup_version("setup.exe").is_err());
    }

    #[test]
    fn reads_targets() {
        let list: Vec<_> = hosts("# 사무실\r\n PC\\kim@10.0.0.5 # 메모\r\n\nlee@pc2:2222").collect();
        assert_eq!(list, ["PC\\kim@10.0.0.5", "lee@pc2:2222"]);
        let c = target(&list[1]).unwrap();
        assert_eq!((c.user.as_str(), c.host.as_str(), c.port), ("lee", "pc2", 2222));
        assert!(target("pc2").is_err());
    }

    #[test]
    fn scripts_are_filled_in_and_fit_the_command_line() {
        let script = install_script("sumunjang-push-4294967295.exe", &setup());
        for left in ["@FILE@", "@VERSION@", "@SHA@"] {
            assert!(!script.contains(left), "{left}");
        }
        assert!(script.is_ascii());
        command(&script).unwrap();
        command(&format!("{COMMON}{CHECK}")).unwrap();
        assert!(command(&"x".repeat(4000)).is_err());
    }

    #[test]
    fn the_last_reply_decides() {
        let say = |s: &str, t: &str| format!("SMJ {s} {}\r\n", BASE64.encode(t.as_bytes()));
        let started = say("started", "0.1.0");
        assert!(outcome(&format!("noise\r\n{started}"), "0.2.0").unwrap().contains("0.1.0 → 0.2.0"));
        let e = outcome(&format!("{started}{}", say("error", "접근 거부")), "0.2.0").unwrap_err();
        assert_eq!(e.to_string(), "접근 거부");
        assert!(outcome(&say("status", "||"), "").unwrap().contains("설치 안 됨"));
        for refused in ["", "SMJ", "SMJ badhash \r\n", "SMJ notadmin \r\n"] {
            assert!(outcome(refused, "0.2.0").is_err(), "{refused:?}");
        }
    }
}
