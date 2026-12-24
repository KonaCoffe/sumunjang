//! Asks the Sumunjang mesh agent on this PC about logins with a one-time key.
//!
//! One JSON line each way over the agent's local pipe. `mesh-agent`'s `ipc.rs` tests the same request shapes; change
//! both together. Any error, silence or answer this code does not know is a refusal.

use std::io;
use std::net::IpAddr;

use serde_json::{Value, json};
use term_session::BoxFuture;
use term_sshd::keylogin::{Alive, Device, KeyGate, KeyLogin, Verdict};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

const MAX_LINE: u64 = 64 * 1024;

fn check_request(login: &KeyLogin) -> Value {
    json!({ "cmd": "remote_host", "op": "sso_check", "public_key": login.public_key, "from": login.from, "to": login.to })
}

fn trust_request(ticket: &str) -> Value {
    json!({ "cmd": "remote_host", "op": "sso_trust", "ticket": ticket })
}

fn alive_request(from: IpAddr, device: &str) -> Value {
    json!({ "cmd": "remote_host", "op": "sso_alive", "from": from, "device": device })
}

/// The `data` of an answer that says `ok`.
fn data(answer: &Value) -> Option<&Value> {
    if answer["ok"] == Value::Bool(true) { answer.get("data") } else { None }
}

fn verdict(answer: &Value) -> Verdict {
    let Some(d) = data(answer) else { return Verdict::Refused };
    let text = |k: &str| d[k].as_str().filter(|s| !s.is_empty()).map(str::to_owned);
    let (Some(id), Some(name)) = (text("device"), text("name")) else { return Verdict::Refused };
    let device = Device { id, name };
    match d["verdict"].as_str() {
        Some("allowed") => Verdict::Allowed { device },
        Some("password") => text("ticket").map_or(Verdict::Refused, |ticket| Verdict::NeedsPassword { device, ticket }),
        _ => Verdict::Refused,
    }
}

fn alive(answer: &Value) -> Alive {
    match data(answer).map(|d| &d["alive"]) {
        Some(Value::Bool(true)) => Alive::Yes,
        Some(Value::Bool(false)) => Alive::No,
        _ => Alive::Unknown,
    }
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(mut pipe: S, request: &Value) -> io::Result<Value> {
    pipe.write_all(format!("{request}\n").as_bytes()).await?;
    pipe.flush().await?;
    let mut line = String::new();
    BufReader::new(pipe.take(MAX_LINE)).read_line(&mut line).await?;
    serde_json::from_str(&line).map_err(io::Error::other)
}

async fn ask(request: Value) -> io::Result<Value> {
    let answer = match connect().await {
        Ok(pipe) => exchange(pipe, &request).await,
        Err(e) => Err(e),
    };
    if let Err(e) = &answer {
        term_session::log::line("service", format!("cannot ask the mesh agent about {}: {e}", request["op"]));
    }
    answer
}

pub struct AgentGate;

impl KeyGate for AgentGate {
    fn check(&self, login: KeyLogin) -> BoxFuture<'_, Verdict> {
        Box::pin(async move { ask(check_request(&login)).await.map_or(Verdict::Refused, |a| verdict(&a)) })
    }

    fn trust<'a>(&'a self, ticket: &'a str) -> BoxFuture<'a, bool> {
        Box::pin(async move { ask(trust_request(ticket)).await.is_ok_and(|a| data(&a).is_some()) })
    }

    fn alive<'a>(&'a self, from: IpAddr, device: &'a str) -> BoxFuture<'a, Alive> {
        Box::pin(async move { ask(alive_request(from, device)).await.map_or(Alive::Unknown, |a| alive(&a)) })
    }
}

#[cfg(not(windows))]
async fn connect() -> io::Result<tokio::io::DuplexStream> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(windows)]
use win::connect;

#[cfg(windows)]
mod win {
    use std::io;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::ptr::null_mut;
    use std::time::Duration;

    use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};
    use windows_sys::Win32::Foundation::{ERROR_PIPE_BUSY, ERROR_SUCCESS, HANDLE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
    use windows_sys::Win32::Security::{
        GetTokenInformation, IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSID, TOKEN_QUERY, TOKEN_USER, TokenUser,
        WinBuiltinAdministratorsSid, WinLocalSystemSid,
    };
    use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
    use windows_sys::Win32::System::Threading::{OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION};

    const PIPE: &str = r"\\.\pipe\sumunjang";

    pub async fn connect() -> io::Result<NamedPipeClient> {
        let mut tries = 0;
        let pipe = loop {
            // The default options let the server identify this process but not act as it.
            match ClientOptions::new().open(PIPE) {
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && tries < 20 => {
                    tries += 1;
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                r => break r?,
            }
        };
        let handle = pipe.as_raw_handle() as HANDLE;
        // Any interactive user may add an instance to the agent's pipe, so the owner of the pipe object does not say
        // who answers. A pipe made before the agent started has its maker as owner. Both must be right.
        if owned_by_system(handle)? && served_by_system(handle)? {
            Ok(pipe)
        } else {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "the pipe does not belong to the mesh agent service"))
        }
    }

    fn owned_by_system(pipe: HANDLE) -> io::Result<bool> {
        let (mut owner, mut sd): (PSID, _) = (null_mut(), null_mut());
        // SAFETY: an open handle; the results go to `owner`, which points into `sd`.
        let r = unsafe {
            GetSecurityInfo(pipe, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, &mut owner, null_mut(), null_mut(), null_mut(), &mut sd)
        };
        if r != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(r as i32));
        }
        // SAFETY: `owner` is valid until `sd`, which GetSecurityInfo allocated, is freed.
        unsafe {
            // What SYSTEM creates belongs to the Administrators group by default.
            let ok = !owner.is_null() && (IsWellKnownSid(owner, WinLocalSystemSid) != 0 || IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0);
            LocalFree(sd);
            Ok(ok)
        }
    }

    /// Whether the process at the other end runs as SYSTEM.
    fn served_by_system(pipe: HANDLE) -> io::Result<bool> {
        let mut pid = 0;
        // SAFETY: a connected client end.
        if unsafe { GetNamedPipeServerProcessId(pipe, &mut pid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the returned handle is owned below.
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if process.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a handle opened just above, owned by nobody else.
        let process = unsafe { OwnedHandle::from_raw_handle(process) };
        let mut token: HANDLE = null_mut();
        // SAFETY: an open process handle.
        if unsafe { OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: as above.
        let token = unsafe { OwnedHandle::from_raw_handle(token) };
        // TOKEN_USER and the longest SID it can point to, aligned for the pointer inside.
        let mut buf = [0u64; 16];
        let mut len = 0;
        // SAFETY: `buf` has the size given.
        let ok = unsafe { GetTokenInformation(token.as_raw_handle(), TokenUser, buf.as_mut_ptr().cast(), size_of_val(&buf) as u32, &mut len) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a successful TokenUser query starts with a TOKEN_USER whose SID lies in `buf`.
        Ok(unsafe { IsWellKnownSid((*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid, WinLocalSystemSid) } != 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_have_the_shape_the_agent_reads() {
        let (from, to): (IpAddr, IpAddr) = ("100.64.0.2".parse().unwrap(), "100.64.0.1".parse().unwrap());
        assert_eq!(
            check_request(&KeyLogin { public_key: "k".into(), from, to }),
            json!({"cmd": "remote_host", "op": "sso_check", "public_key": "k", "from": "100.64.0.2", "to": "100.64.0.1"})
        );
        assert_eq!(trust_request("t"), json!({"cmd": "remote_host", "op": "sso_trust", "ticket": "t"}));
        assert_eq!(alive_request(from, "d"), json!({"cmd": "remote_host", "op": "sso_alive", "from": "100.64.0.2", "device": "d"}));
    }

    #[test]
    fn only_a_clear_answer_lets_anyone_in() {
        let device = Device { id: "d".into(), name: "n".into() };
        let ok = |d: Value| verdict(&json!({"ok": true, "data": d}));
        assert_eq!(ok(json!({"verdict": "allowed", "device": "d", "name": "n"})), Verdict::Allowed { device: device.clone() });
        assert_eq!(
            ok(json!({"verdict": "password", "device": "d", "name": "n", "ticket": "t"})),
            Verdict::NeedsPassword { device, ticket: "t".into() }
        );
        for d in [
            json!({"verdict": "password", "device": "d", "name": "n"}),
            json!({"verdict": "maybe", "device": "d", "name": "n"}),
            json!({"verdict": "allowed"}),
            json!({}),
            Value::Null,
        ] {
            assert_eq!(ok(d), Verdict::Refused);
        }
        let allowed = json!({"verdict": "allowed", "device": "d", "name": "n"});
        assert_eq!(verdict(&json!({"ok": false, "data": allowed})), Verdict::Refused);
        assert_eq!(verdict(&json!({"data": allowed})), Verdict::Refused);
        assert_eq!(alive(&json!({"ok": true, "data": {"alive": true}})), Alive::Yes);
        assert_eq!(alive(&json!({"ok": true, "data": {"alive": false}})), Alive::No);
        assert_eq!(alive(&json!({"ok": false, "error": "x"})), Alive::Unknown);
        assert_eq!(alive(&json!({"ok": true, "data": {}})), Alive::Unknown);
    }

    #[tokio::test]
    async fn one_line_each_way() {
        let (a, b) = tokio::io::duplex(1024);
        let agent = tokio::spawn(async move {
            let mut b = BufReader::new(b);
            let mut line = String::new();
            b.read_line(&mut line).await.unwrap();
            b.write_all(b"{\"ok\":true,\"data\":{}}\n").await.unwrap();
            line
        });
        assert!(data(&exchange(a, &trust_request("t")).await.unwrap()).is_some());
        assert_eq!(serde_json::from_str::<Value>(&agent.await.unwrap()).unwrap(), trust_request("t"));
        let (a, b) = tokio::io::duplex(1024);
        drop(b);
        assert!(exchange(a, &trust_request("t")).await.is_err(), "a closed pipe is no answer");
    }
}
