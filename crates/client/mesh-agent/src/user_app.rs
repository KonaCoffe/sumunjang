//! Windows: 사용자 영역에 깔린 앱(`%LOCALAPPDATA%\Programs\Sumunjang\sumunjang-app.exe`)을 서비스와 같은 판으로 맞춘다.
//!
//! 자동 업데이트(`/SERVICEUPDATE`)는 SYSTEM으로 돌아 사용자 폴더를 건드리지 않고, 새 앱을 `Program Files\Sumunjang\app`에만 둔다.
//! 서비스는 로그인한 사용자의 토큰으로 `mesh-agent apply-user-app`을 띄우고, 그 프로세스가 **사용자 권한으로** 복사한다
//! (SYSTEM이 사용자가 바꿀 수 있는 경로에 쓰면 링크로 다른 파일을 덮게 할 수 있다).

use std::path::Path;

pub const APP_EXE: &str = "sumunjang-app.exe";

/// `installed`가 있고 `staged`와 다르면 바꾼다. 바꿨으면 `true`.
///
/// 실행 중인 exe는 지울 수 없지만 이름은 바꿀 수 있다. 켜져 있는 앱은 그대로 두고, 다음에 켤 때 새 판이 뜬다.
pub fn replace(staged: &Path, installed: &Path) -> std::io::Result<bool> {
    // 앱을 깔지 않은 사용자에게는 새로 깔지 않는다.
    if !installed.exists() || std::fs::read(staged)? == std::fs::read(installed)? {
        return Ok(false);
    }
    let (new, old) = (installed.with_extension("exe.new"), installed.with_extension("exe.old"));
    std::fs::copy(staged, &new)?;
    // 앞서 바꾼 판이 아직 켜져 있으면 지울 수 없다. 다음 확인 때 다시 한다.
    if old.exists() {
        std::fs::remove_file(&old)?;
    }
    std::fs::rename(installed, &old)?;
    if let Err(e) = std::fs::rename(&new, installed) {
        let _ = std::fs::rename(&old, installed);
        return Err(e);
    }
    let _ = std::fs::remove_file(&old);
    Ok(true)
}

/// `mesh-agent apply-user-app`: 지금 사용자의 앱을 바꾼다.
#[cfg(windows)]
pub fn apply() -> anyhow::Result<()> {
    let exe = std::env::current_exe()?;
    let staged = exe.parent().ok_or_else(|| anyhow::anyhow!("실행 파일의 폴더를 알 수 없습니다"))?.join("app").join(APP_EXE);
    let local = std::env::var_os("LOCALAPPDATA").ok_or_else(|| anyhow::anyhow!("LOCALAPPDATA가 없습니다"))?;
    replace(&staged, &Path::new(&local).join("Programs").join("Sumunjang").join(APP_EXE))?;
    Ok(())
}

#[cfg(windows)]
pub use session::watch;

#[cfg(windows)]
mod session {
    use std::collections::HashSet;
    use std::ptr::{null, null_mut};
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
    use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
    use windows_sys::Win32::System::RemoteDesktop::{WTSActive, WTSDisconnected, WTSEnumerateSessionsW, WTSFreeMemory, WTSQueryUserToken, WTS_SESSION_INFOW};
    use windows_sys::Win32::System::Threading::{
        CreateProcessAsUserW, GetExitCodeProcess, WaitForSingleObject, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION, STARTUPINFOW,
    };

    const CHECK_EVERY: Duration = Duration::from_secs(60);

    struct Handle(HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: 우리가 연 핸들이고 한 번만 닫는다.
            unsafe { CloseHandle(self.0) };
        }
    }

    /// 로그인한 사용자 세션마다 한 번씩(성공할 때까지) 앱을 맞춘다. 서비스(SYSTEM)에서만 된다.
    pub async fn watch() {
        let mut done: HashSet<u32> = HashSet::new();
        loop {
            let seen = done.clone();
            if let Ok(d) = tokio::task::spawn_blocking(move || pass(seen)).await {
                done = d;
            }
            tokio::time::sleep(CHECK_EVERY).await;
        }
    }

    fn pass(mut done: HashSet<u32>) -> HashSet<u32> {
        let now = sessions();
        done.retain(|s| now.contains(s)); // 로그아웃하면 세션 번호가 다시 쓰일 수 있다.
        for s in now {
            if done.contains(&s) {
                continue;
            }
            match run_as_user(s) {
                Ok(0) => {
                    done.insert(s);
                }
                Ok(code) => tracing::warn!(session = s, code, "사용자 앱을 바꾸지 못했습니다. 다시 해 봅니다"),
                Err(e) => tracing::debug!(session = s, error = %e, "사용자 세션에서 실행하지 못했습니다"),
            }
        }
        done
    }

    fn sessions() -> Vec<u32> {
        let mut list: *mut WTS_SESSION_INFOW = null_mut();
        let mut n = 0u32;
        // SAFETY: 성공하면 list는 n개짜리 배열이고 WTSFreeMemory로 돌려준다.
        unsafe {
            if WTSEnumerateSessionsW(0, 0, 1, &mut list, &mut n) == 0 {
                return vec![];
            }
            let v = std::slice::from_raw_parts(list, n as usize)
                .iter()
                .filter(|s| s.SessionId != 0 && (s.State == WTSActive || s.State == WTSDisconnected))
                .map(|s| s.SessionId)
                .collect();
            WTSFreeMemory(list.cast());
            v
        }
    }

    fn last(what: &str) -> anyhow::Error {
        // SAFETY: 인자가 없는 호출이다.
        anyhow::anyhow!("{what}: 오류 {}", unsafe { GetLastError() })
    }

    fn run_as_user(session: u32) -> anyhow::Result<u32> {
        let exe = std::env::current_exe()?;
        let mut cmd: Vec<u16> = format!("\"{}\" apply-user-app", exe.display()).encode_utf16().chain([0]).collect();
        // SAFETY: 넘기는 포인터는 모두 호출 동안 살아 있고, 받은 핸들과 환경 블록은 아래에서 돌려준다.
        unsafe {
            let mut token: HANDLE = 0;
            if WTSQueryUserToken(session, &mut token) == 0 {
                return Err(last("WTSQueryUserToken"));
            }
            let token = Handle(token);
            let mut env = null_mut();
            if CreateEnvironmentBlock(&mut env, token.0, 0) == 0 {
                return Err(last("CreateEnvironmentBlock"));
            }
            let mut si: STARTUPINFOW = std::mem::zeroed();
            si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
            let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
            let ok = CreateProcessAsUserW(
                token.0,
                null(),
                cmd.as_mut_ptr(),
                null(),
                null(),
                0,
                CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
                env,
                null(),
                &si,
                &mut pi,
            );
            let err = last("CreateProcessAsUser");
            DestroyEnvironmentBlock(env);
            if ok == 0 {
                return Err(err);
            }
            let (process, _thread) = (Handle(pi.hProcess), Handle(pi.hThread));
            WaitForSingleObject(process.0, 60_000);
            let mut code = 1u32;
            GetExitCodeProcess(process.0, &mut code);
            Ok(code)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaces_only_an_installed_app_that_differs() {
        let tmp = tempfile::tempdir().unwrap();
        let (staged, app) = (tmp.path().join("staged.exe"), tmp.path().join(APP_EXE));
        std::fs::write(&staged, b"new").unwrap();
        assert!(!replace(&staged, &app).unwrap());
        assert!(!app.exists(), "깔지 않은 사용자에게는 깔지 않는다");
        std::fs::write(&app, b"old").unwrap();
        assert!(replace(&staged, &app).unwrap());
        assert_eq!(std::fs::read(&app).unwrap(), b"new");
        assert!(!replace(&staged, &app).unwrap());
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 2, "임시 파일을 남기지 않는다");
    }
}
