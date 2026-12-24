//! Putting a verified agent program in place of the running one, and the build's side of signing one.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use term_remote::update::{self, Updater};

use crate::Env;

/// Replaces the program this process runs from, then restarts the Windows service that runs it.
pub struct ExeUpdater;

impl Updater for ExeUpdater {
    fn current_version(&self) -> String {
        env!("CARGO_PKG_VERSION").into()
    }

    fn install(&mut self, file: &Path) -> io::Result<()> {
        let exe = std::env::current_exe()?;
        replace_program(&exe, file)?;
        // The copy on PATH is a separate file; it follows the program, but a failure there must not undo the update.
        if let Some(cli) = exe.parent().zip(exe.file_name()).map(|(dir, name)| dir.join("cli").join(name)).filter(|p| p.exists()) {
            let _ = replace_program(&cli, file);
        }
        #[cfg(windows)]
        restart_service();
        Ok(())
    }
}

/// Windows lets a running program be renamed but not overwritten, so the old one is set aside as `name.old` (the
/// installer clears those on its next run) and the new one is copied to its name. A failed copy puts the old one back.
pub fn replace_program(target: &Path, new: &Path) -> io::Result<()> {
    let name = target.file_name().ok_or_else(|| io::Error::other("the program has no file name"))?.to_string_lossy().into_owned();
    let aside = (0..100)
        .map(|n| target.with_file_name(if n == 0 { format!("{name}.old") } else { format!("{name}.old{n}") }))
        .find(|p| !p.exists())
        .ok_or_else(|| io::Error::other("too many earlier versions are still set aside"))?;
    fs::rename(target, &aside)?;
    if let Err(e) = fs::copy(new, target) {
        let _ = fs::remove_file(target);
        let _ = fs::rename(&aside, target);
        return Err(e);
    }
    Ok(())
}

/// Restarts the Sumunjang service from the Task Scheduler. A process started here would die with the service's job when
/// it stops; a scheduled task does not belong to it. Without the service installed this does nothing.
#[cfg(windows)]
fn restart_service() {
    use std::process::{Command, Stdio};
    let name = crate::winsvc::SERVICE_NAME;
    if !Command::new("sc.exe").args(["query", name]).stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success()) {
        return;
    }
    const TASK: &str = "SumunjangTermRestart";
    let run = format!("cmd /c ping -n 3 127.0.0.1 >nul & net stop {name} & net start {name} & schtasks /Delete /TN {TASK} /F");
    let made = Command::new("schtasks.exe")
        .args(["/Create", "/TN", TASK, "/SC", "ONCE", "/ST", "00:00", "/RU", "SYSTEM", "/RL", "HIGHEST", "/F", "/TR", &run])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let started = made.is_ok_and(|s| s.success())
        && Command::new("schtasks.exe").args(["/Run", "/TN", TASK]).stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success());
    term_session::log::line("agent", format!("update: restarting the service {name}: {}", if started { "scheduled" } else { "could not schedule it" }));
}

// ---- the build's side ----

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex<const N: usize>(text: &str) -> Result<[u8; N]> {
    let text = text.trim();
    if text.len() != N * 2 {
        bail!("expected {} hex characters, found {}", N * 2, text.len());
    }
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).map_err(|_| anyhow!("not hexadecimal"))?;
    }
    Ok(out)
}

fn read_seed(path: &str) -> Result<[u8; 32]> {
    unhex(&fs::read_to_string(path).with_context(|| format!("reading {path}"))?)
}

/// `update-key SEEDFILE`: prints the public half of the release key as the bytes to build into the agent.
pub fn key(env: &mut Env, args: &[String]) -> Result<()> {
    let [seed] = args else { bail!("usage: term-cli update-key SEEDFILE") };
    let public = update::public_key(&read_seed(seed)?);
    writeln!(env.stdout, "{}", public.iter().map(|b| format!("{b:#04x}")).collect::<Vec<_>>().join(", "))?;
    Ok(())
}

/// `update-sign SEEDFILE VERSION PROGRAM`: writes `PROGRAM.update`, which a viewer reads to offer PROGRAM to an agent.
pub fn sign(env: &mut Env, args: &[String]) -> Result<()> {
    let [seed, version, program] = args else { bail!("usage: term-cli update-sign SEEDFILE VERSION PROGRAM") };
    let seed = read_seed(seed)?;
    let (sha256, size) = update::hash_file(Path::new(program)).with_context(|| format!("reading {program}"))?;
    let signature = update::sign(&seed, version, size, &sha256);
    let out = PathBuf::from(format!("{program}.update"));
    let json = format!("{{\"version\":\"{version}\",\"size\":{size},\"sha256\":\"{}\",\"signature\":\"{}\"}}\n", hex(&sha256), hex(&signature));
    fs::write(&out, json)?;
    writeln!(env.stdout, "{}", out.display())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replacing_sets_the_old_program_aside_and_a_failed_copy_puts_it_back() {
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("term-cli.exe");
        let new = dir.path().join("new.bin");
        fs::write(&exe, "old").unwrap();
        fs::write(&new, "new").unwrap();

        replace_program(&exe, &new).unwrap();
        assert_eq!(fs::read_to_string(&exe).unwrap(), "new");
        assert_eq!(fs::read_to_string(dir.path().join("term-cli.exe.old")).unwrap(), "old");

        // A second update does not overwrite the first set-aside file.
        replace_program(&exe, &new).unwrap();
        assert_eq!(fs::read_to_string(dir.path().join("term-cli.exe.old1")).unwrap(), "new");

        let before = fs::read_to_string(&exe).unwrap();
        assert!(replace_program(&exe, &dir.path().join("missing.bin")).is_err());
        assert_eq!(fs::read_to_string(&exe).unwrap(), before, "the program is back after a failed copy");
    }

    #[test]
    fn hex_round_trips_and_refuses_the_wrong_length() {
        let bytes = [0u8, 15, 16, 255];
        assert_eq!(unhex::<4>(&hex(&bytes)).unwrap(), bytes);
        assert!(unhex::<4>("00").is_err());
        assert!(unhex::<2>("zzzz").is_err());
    }

    #[test]
    fn a_program_signed_by_the_tool_verifies_against_the_key_the_tool_prints() {
        let dir = tempfile::tempdir().unwrap();
        let seed = dir.path().join("seed");
        fs::write(&seed, hex(&[9u8; 32])).unwrap();
        let program = dir.path().join("p.exe");
        fs::write(&program, "program bytes").unwrap();
        let mut out = Vec::new();
        let mut env = Env { dir: dir.path().into(), stdout: &mut out };
        sign(&mut env, &[seed.to_string_lossy().into(), "0.3.0".into(), program.to_string_lossy().into()]).unwrap();

        let json: serde_json::Value = serde_json::from_str(&fs::read_to_string(dir.path().join("p.exe.update")).unwrap()).unwrap();
        let sha: [u8; 32] = unhex(json["sha256"].as_str().unwrap()).unwrap();
        let signature: [u8; 64] = unhex(json["signature"].as_str().unwrap()).unwrap();
        assert_eq!(json["size"], 13);
        let key = ed25519_dalek::VerifyingKey::from_bytes(&update::public_key(&[9u8; 32])).unwrap();
        key.verify_strict(&update::signed_bytes("0.3.0", 13, &sha), &ed25519_dalek::Signature::from_bytes(&signature)).unwrap();
    }
}
