//! 로컬 IPC: 한 줄에 JSON 하나(요청 → 응답).
//!
//! - macOS: Unix socket `/var/run/sumunjang.sock`, root:admin 0660
//! - Windows: named pipe `\\.\pipe\sumunjang`. 대화형 사용자가 열 수 있고, 역할은 연결한 프로세스의 토큰으로 정한다
//!   (Administrators 그룹이면 admin — UAC로 권한을 낮춘 앱도 포함, 아니면 viewer). macOS의 root:admin 0660과 같은 경계다.
//!
//! 역할: viewer < operator < admin. 요청마다 필요한 역할이 정해져 있다.
//! 연결한 쪽의 역할은 리스너가 OS 정보로 정한다. macOS는 소켓을 열 수 있는 쪽이 admin 그룹뿐이라 admin을 준다.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};

pub const MAX_LINE: usize = 64 * 1024;

#[cfg(unix)]
pub const SOCKET_PATH: &str = "/var/run/sumunjang.sock";
#[cfg(windows)]
pub const PIPE_NAME: &str = r"\\.\pipe\sumunjang";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    Status,
    Connect,
    Disconnect,
    /// SSO access token으로 기기를 등록한다. `hostname`이 있으면 그 이름으로 등록을 요청한다(앱 첫 실행의 기기 이름).
    Login {
        token: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hostname: Option<String>,
    },
    /// 서버에 로그아웃을 알리고 기기 토큰을 지운다.
    Logout,
    /// 지금 쓰는 경로표(출구 규칙 포함).
    Routes,
    /// "이 주소는 어디로 가나?"
    Whereis { ip: IpAddr },
    /// 가져온 표준 WireGuard 설정 목록(비밀 없음)과 연결 상태.
    WgList,
    /// `.conf` 텍스트를 가져온다. 비밀키는 OS 비밀 저장소로만 간다. 0/0은 `options.allow_default_route` 없이는 거부.
    WgImport {
        name: String,
        conf: String,
        #[serde(default)]
        options: crate::wireguard::ImportOptions,
    },
    WgConnect { name: String },
    WgDisconnect { name: String },
    /// 가져온 설정과 그 비밀을 지운다.
    WgRemove { name: String },
    /// FortiGate 프로필 목록(비밀 없음)과 연결 상태.
    FortiList,
    /// FortiGate 프로필을 저장한다. 비밀번호는 OS 비밀 저장소로만 간다(같은 이름을 다시 가져올 때는 생략 가능).
    FortiImport {
        name: String,
        settings: crate::fortinet::FortiSettings,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<crate::fortinet::Secret>,
    },
    /// 로그인하고 터널을 연다. 게이트웨이가 2단계 인증을 요구하면 `otp`(저장하지 않는다).
    FortiConnect {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        otp: Option<crate::fortinet::Secret>,
    },
    FortiDisconnect { name: String },
    /// 프로필과 비밀번호를 지운다.
    FortiRemove { name: String },
    /// 서비스가 시작될 때 자동으로 연결할지 정한다.
    FortiSetAuto { name: String, enabled: bool },
    /// AXGate SSL VPN: `{"cmd":"axgate","op":"list|import|connect|disconnect|status|remove|set_auto",…}`.
    Axgate {
        #[serde(flatten)]
        op: crate::agent::axgate::AxgateOp,
    },
    /// Tailscale(tsnet 보조 프로그램): `{"cmd":"tailscale","op":"list|add|connect|disconnect|login|logout|remove",…}`.
    Tailscale {
        #[serde(flatten)]
        op: crate::agent::tailscale::TsOp,
    },
    /// 사용자 라우팅 규칙: `{"cmd":"user_routes","op":"list|put|remove|replace",…}`.
    UserRoutes {
        #[serde(flatten)]
        op: crate::agent::user_routes::UrOp,
    },
    /// 이 PC를 Sumunjang Remote로 원격 접속할 수 있게 하기: `{"cmd":"remote_host","op":"status|enable|disable|set_sso|forget|sso_check|sso_trust|sso_alive",…}`.
    RemoteHost {
        #[serde(flatten)]
        op: crate::agent::remote_host::RhOp,
    },
    /// 이 기기에서 접속할 수 있는 원격 대상 목록([`mesh_proto::desk::DeskCatalog`]).
    Desk,
    /// AnyConnect 호환 엔진(`ac_list`·`ac_import`·`ac_connect`·`ac_disconnect`·`ac_remove`·`ac_set_auto`). 태그 없는 갈래라 맨 뒤에 둔다.
    #[serde(untagged)]
    AnyConnect(crate::agent::anyconnect::AcRequest),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    None,
    Viewer,
    Operator,
    Admin,
}

impl Request {
    pub fn required_role(&self) -> Role {
        match self {
            Request::Status | Request::Desk | Request::Routes | Request::Whereis { .. } | Request::WgList | Request::FortiList => Role::Viewer,
            Request::Axgate { op } => op.required_role(),
            Request::Tailscale { op } => op.required_role(),
            Request::UserRoutes { op } => op.required_role(),
            Request::RemoteHost { op } => op.required_role(),
            Request::AnyConnect(r) => r.required_role(),
            Request::Connect
            | Request::Disconnect
            | Request::Login { .. }
            | Request::Logout
            | Request::WgImport { .. }
            | Request::WgConnect { .. }
            | Request::WgDisconnect { .. }
            | Request::WgRemove { .. }
            | Request::FortiImport { .. }
            | Request::FortiConnect { .. }
            | Request::FortiDisconnect { .. }
            | Request::FortiRemove { .. }
            | Request::FortiSetAuto { .. } => Role::Operator,
        }
    }

    /// 로그에 남길 이름(토큰은 남기지 않는다).
    pub fn name(&self) -> &'static str {
        match self {
            Request::Status => "status",
            Request::Desk => "desk",
            Request::Connect => "connect",
            Request::Disconnect => "disconnect",
            Request::Login { .. } => "login",
            Request::Logout => "logout",
            Request::Routes => "routes",
            Request::Whereis { .. } => "whereis",
            Request::WgList => "wg_list",
            Request::WgImport { .. } => "wg_import",
            Request::WgConnect { .. } => "wg_connect",
            Request::WgDisconnect { .. } => "wg_disconnect",
            Request::WgRemove { .. } => "wg_remove",
            Request::FortiList => "forti_list",
            Request::FortiImport { .. } => "forti_import",
            Request::FortiConnect { .. } => "forti_connect",
            Request::FortiDisconnect { .. } => "forti_disconnect",
            Request::FortiRemove { .. } => "forti_remove",
            Request::FortiSetAuto { .. } => "forti_set_auto",
            Request::AnyConnect(r) => r.name(),
            Request::Axgate { op } => op.name(),
            Request::Tailscale { op } => op.name(),
            Request::UserRoutes { op } => op.name(),
            Request::RemoteHost { op } => op.name(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Response {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Response {
    pub fn ok(data: impl Serialize) -> Self {
        match serde_json::to_value(data) {
            Ok(v) => Self { ok: true, data: Some(v), error: None },
            Err(e) => Self::err(format!("응답 직렬화 실패: {e}")),
        }
    }
    pub fn err(msg: impl Into<String>) -> Self {
        Self { ok: false, data: None, error: Some(msg.into()) }
    }
}

#[async_trait]
pub trait Handler: Send + Sync {
    async fn handle(&self, req: Request) -> Response;
}

/// 연결 하나를 처리한다. 연결이 닫힐 때까지 요청을 받는다.
pub async fn serve_conn<S>(stream: S, role: Role, handler: Arc<dyn Handler>) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (r, mut w) = tokio::io::split(stream);
    let mut reader = BufReader::new(r);
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = (&mut reader).take(MAX_LINE as u64 + 1).read_until(b'\n', &mut line).await?;
        if n == 0 {
            return Ok(());
        }
        if line.len() > MAX_LINE {
            let resp = Response::err("요청이 너무 깁니다");
            write_line(&mut w, &resp).await?;
            return Ok(());
        }
        let resp = match serde_json::from_slice::<Request>(&line) {
            Err(e) => Response::err(format!("요청을 읽지 못했습니다: {e}")),
            Ok(req) if role < req.required_role() => {
                tracing::warn!(cmd = req.name(), ?role, "권한 없는 요청");
                Response::err(format!("권한이 없습니다(필요: {:?})", req.required_role()))
            }
            Ok(req) => {
                tracing::debug!(cmd = req.name(), "IPC 요청");
                handler.handle(req).await
            }
        };
        write_line(&mut w, &resp).await?;
    }
}

async fn write_line<W: AsyncWrite + Unpin>(w: &mut W, resp: &Response) -> std::io::Result<()> {
    let mut b = serde_json::to_vec(resp).map_err(std::io::Error::other)?;
    b.push(b'\n');
    w.write_all(&b).await?;
    w.flush().await
}

/// 요청 하나를 보내고 응답을 받는다(CLI와 시험용).
pub async fn call<S>(stream: S, req: &Request) -> std::io::Result<Response>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (r, mut w) = tokio::io::split(stream);
    let mut b = serde_json::to_vec(req).map_err(std::io::Error::other)?;
    b.push(b'\n');
    w.write_all(&b).await?;
    w.flush().await?;
    let mut line = String::new();
    BufReader::new(r).read_line(&mut line).await?;
    serde_json::from_str(&line).map_err(std::io::Error::other)
}

#[cfg(unix)]
pub mod unix {
    use super::*;
    use tokio::net::{UnixListener, UnixStream};

    #[cfg(target_os = "macos")]
    const ADMIN_GID: libc::gid_t = 80;

    /// 소켓을 연다. root:admin 0660이라 연결할 수 있는 쪽은 root와 관리자 그룹뿐이다.
    pub fn listen(path: &str) -> std::io::Result<UnixListener> {
        let _ = std::fs::remove_file(path);
        let l = UnixListener::bind(path)?;
        #[cfg(target_os = "macos")]
        {
            use std::os::unix::fs::PermissionsExt;
            let c = std::ffi::CString::new(path).map_err(std::io::Error::other)?;
            // SAFETY: c는 NUL로 끝나는 경로다.
            if unsafe { libc::chown(c.as_ptr(), 0, ADMIN_GID) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
        }
        #[cfg(not(target_os = "macos"))]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(l)
    }

    /// 상대 프로세스의 역할. 소켓 권한으로 root·관리자만 들어오므로 admin.
    pub fn role_of(stream: &UnixStream) -> Role {
        match stream.peer_cred() {
            Ok(_) => Role::Admin,
            Err(_) => Role::None,
        }
    }

    pub async fn serve(listener: UnixListener, handler: Arc<dyn Handler>) {
        loop {
            match listener.accept().await {
                Ok((s, _)) => {
                    let role = role_of(&s);
                    let h = handler.clone();
                    tokio::spawn(async move {
                        if let Err(e) = serve_conn(s, role, h).await {
                            tracing::debug!(error = %e, "IPC 연결 오류");
                        }
                    });
                }
                Err(e) => {
                    tracing::warn!(error = %e, "IPC accept 실패");
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                }
            }
        }
    }

    pub async fn connect(path: &str) -> std::io::Result<UnixStream> {
        UnixStream::connect(path).await
    }
}

#[cfg(windows)]
pub mod pipe {
    use super::*;
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::io::AsRawHandle;
    use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions};
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, ERROR_PIPE_BUSY, FALSE, HANDLE, PSID};
    use windows_sys::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
    use windows_sys::Win32::Security::{
        CreateWellKnownSid, EqualSid, GetTokenInformation, TokenGroups, TokenUser, WinBuiltinAdministratorsSid, WinLocalSystemSid,
        PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, SID_AND_ATTRIBUTES, TOKEN_GROUPS, TOKEN_INFORMATION_CLASS, TOKEN_QUERY,
        TOKEN_USER, WELL_KNOWN_SID_TYPE,
    };
    use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
    use windows_sys::Win32::System::Threading::{OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION};

    /// SYSTEM·Administrators 전체, 대화형 사용자(IU) 읽기·쓰기. 네트워크 클라이언트는 `reject_remote_clients`로 막는다.
    /// 기본 보안 설명자는 Everyone에 읽기만 주어, UAC로 권한을 낮춘 앱(관리자 계정이어도)이 열지 못했다.
    const PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";

    /// LocalFree로 풀어야 하는 보안 설명자. 바꾸지 않고 읽기만 하므로 스레드 사이에 넘겨도 된다.
    struct Sd(PSECURITY_DESCRIPTOR);
    // SAFETY: 만든 뒤 바꾸지 않는 읽기 전용 메모리다.
    unsafe impl Send for Sd {}
    unsafe impl Sync for Sd {}
    impl Drop for Sd {
        fn drop(&mut self) {
            // SAFETY: ConvertStringSecurityDescriptorToSecurityDescriptorW가 LocalAlloc으로 만든 값이다.
            unsafe { LocalFree(self.0) };
        }
    }

    fn security_descriptor() -> io::Result<Sd> {
        let sddl: Vec<u16> = PIPE_SDDL.encode_utf16().chain(Some(0)).collect();
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: NUL로 끝나는 문자열, 결과는 sd에 받는다.
        let ok = unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Sd(sd))
    }

    fn create(sd: &Sd, first: bool) -> io::Result<NamedPipeServer> {
        let mut attrs = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: FALSE,
        };
        let mut o = ServerOptions::new();
        o.reject_remote_clients(true);
        if first {
            o.first_pipe_instance(true);
        }
        // SAFETY: attrs와 그 안의 보안 설명자는 이 호출 동안 살아 있다.
        unsafe { o.create_with_security_attributes_raw(PIPE_NAME, &mut attrs as *mut SECURITY_ATTRIBUTES as *mut c_void) }
    }

    pub async fn serve(handler: Arc<dyn Handler>) -> io::Result<()> {
        let sd = security_descriptor()?;
        let mut server = create(&sd, true)?;
        loop {
            server.connect().await?;
            let connected = server;
            server = create(&sd, false)?;
            let role = client_role(&connected);
            let h = handler.clone();
            tokio::spawn(async move {
                if let Err(e) = serve_conn(connected, role, h).await {
                    tracing::debug!(error = %e, "IPC 연결 오류");
                }
            });
        }
    }

    /// 연결한 프로세스의 토큰으로 역할을 정한다. SYSTEM이나 Administrators 그룹 구성원이면 admin(UAC로 낮춘
    /// 토큰에서는 그 그룹이 거부 전용으로 남지만 구성원임은 같다 — macOS admin 그룹과 같은 경계), 그 밖은 viewer.
    /// 토큰을 읽지 못하면 아무것도 허락하지 않는다(기본 거부).
    fn client_role(pipe: &NamedPipeServer) -> Role {
        match client_is_admin(pipe.as_raw_handle() as HANDLE) {
            Ok(true) => Role::Admin,
            Ok(false) => Role::Viewer,
            Err(e) => {
                tracing::warn!(error = %e, "IPC 클라이언트 토큰을 읽지 못해 거부합니다");
                Role::None
            }
        }
    }

    struct Handle(HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: 이 구조체가 가진 열린 핸들이다.
            unsafe { CloseHandle(self.0) };
        }
    }

    fn client_is_admin(pipe: HANDLE) -> io::Result<bool> {
        let mut pid = 0u32;
        // SAFETY: 연결된 파이프 핸들.
        if unsafe { GetNamedPipeClientProcessId(pipe, &mut pid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: 결과 핸들은 Handle이 닫는다.
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) };
        if process == 0 {
            return Err(io::Error::last_os_error());
        }
        let process = Handle(process);
        let mut token: HANDLE = 0;
        // SAFETY: 열린 프로세스 핸들, 결과는 token.
        if unsafe { OpenProcessToken(process.0, TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = Handle(token);
        let system = well_known_sid(WinLocalSystemSid)?;
        let admins = well_known_sid(WinBuiltinAdministratorsSid)?;
        let user = token_info(token.0, TokenUser)?;
        // SAFETY: TokenUser 버퍼는 TOKEN_USER로 시작한다.
        let user_sid = unsafe { (*(user.as_ptr() as *const TOKEN_USER)).User.Sid };
        if same_sid(user_sid, system.as_ptr() as PSID) {
            return Ok(true);
        }
        let groups = token_info(token.0, TokenGroups)?;
        // SAFETY: TokenGroups 버퍼는 TOKEN_GROUPS로 시작하고 GroupCount개의 항목이 뒤따른다.
        let list: &[SID_AND_ATTRIBUTES] = unsafe {
            let g = groups.as_ptr() as *const TOKEN_GROUPS;
            std::slice::from_raw_parts((*g).Groups.as_ptr(), (*g).GroupCount as usize)
        };
        Ok(list.iter().any(|g| same_sid(g.Sid, admins.as_ptr() as PSID)))
    }

    fn same_sid(a: PSID, b: PSID) -> bool {
        // SAFETY: 둘 다 올바른 SID를 가리킨다.
        unsafe { EqualSid(a, b) != 0 }
    }

    /// SECURITY_MAX_SID_SIZE(68바이트)면 잘 알려진 SID가 모두 들어간다.
    fn well_known_sid(kind: WELL_KNOWN_SID_TYPE) -> io::Result<[u8; 68]> {
        let mut buf = [0u8; 68];
        let mut size = buf.len() as u32;
        // SAFETY: buf에 size바이트를 쓸 수 있다.
        if unsafe { CreateWellKnownSid(kind, std::ptr::null_mut(), buf.as_mut_ptr() as PSID, &mut size) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(buf)
    }

    /// 토큰 정보를 8바이트 정렬 버퍼로 읽는다.
    fn token_info(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> io::Result<Vec<u64>> {
        let mut len = 0u32;
        // SAFETY: 크기만 묻는다.
        unsafe { GetTokenInformation(token, class, std::ptr::null_mut(), 0, &mut len) };
        if len == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        // SAFETY: buf에 len바이트 이상을 쓸 수 있다.
        if unsafe { GetTokenInformation(token, class, buf.as_mut_ptr() as *mut c_void, len, &mut len) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(buf)
    }

    /// 서버는 대기 인스턴스를 하나만 두고, 연결을 받은 뒤에야 다음 인스턴스를 만든다. 그 사이에 동시에 열면
    /// ERROR_PIPE_BUSY(231)가 나므로 잠깐씩 쉬며 다시 연다. 서비스가 없을 때(NotFound 등)는 바로 실패한다.
    pub async fn connect() -> io::Result<NamedPipeClient> {
        const BUSY_RETRY: Duration = Duration::from_millis(20);
        const BUSY_LIMIT: Duration = Duration::from_secs(5);
        let start = tokio::time::Instant::now();
        loop {
            match ClientOptions::new().open(PIPE_NAME) {
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && start.elapsed() < BUSY_LIMIT => {
                    tokio::time::sleep(BUSY_RETRY).await;
                }
                r => return r,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::axgate::AxgateOp;
    use crate::agent::remote_host::RhOp;
    use serde_json::json;

    #[test]
    fn request_json_shape() {
        let cases = [
            (Request::Status, json!({"cmd": "status"})),
            (Request::Connect, json!({"cmd": "connect"})),
            (Request::Disconnect, json!({"cmd": "disconnect"})),
            (Request::Login { token: "tok".into(), hostname: None }, json!({"cmd": "login", "token": "tok"})),
            (
                Request::Login { token: "tok".into(), hostname: Some("my-mac".into()) },
                json!({"cmd": "login", "token": "tok", "hostname": "my-mac"}),
            ),
            (Request::Logout, json!({"cmd": "logout"})),
            (Request::Routes, json!({"cmd": "routes"})),
            (Request::Whereis { ip: "203.0.113.5".parse().unwrap() }, json!({"cmd": "whereis", "ip": "203.0.113.5"})),
            (Request::WgList, json!({"cmd": "wg_list"})),
            (
                Request::WgImport { name: "office".into(), conf: "[Interface]".into(), options: Default::default() },
                json!({"cmd": "wg_import", "name": "office", "conf": "[Interface]", "options": {"allow_default_route": false, "routes": []}}),
            ),
            (Request::WgConnect { name: "office".into() }, json!({"cmd": "wg_connect", "name": "office"})),
            (Request::WgDisconnect { name: "office".into() }, json!({"cmd": "wg_disconnect", "name": "office"})),
            (Request::WgRemove { name: "office".into() }, json!({"cmd": "wg_remove", "name": "office"})),
            (Request::Axgate { op: AxgateOp::List }, json!({"cmd": "axgate", "op": "list"})),
            (Request::Axgate { op: AxgateOp::Connect { name: "office".into() } }, json!({"cmd": "axgate", "op": "connect", "name": "office"})),
            (Request::Axgate { op: AxgateOp::Remove { name: "office".into() } }, json!({"cmd": "axgate", "op": "remove", "name": "office"})),
            (Request::RemoteHost { op: RhOp::Status }, json!({"cmd": "remote_host", "op": "status"})),
            (Request::RemoteHost { op: RhOp::Enable { owner: "me".into(), port: None, password: None, windows_password: false } }, json!({"cmd": "remote_host", "op": "enable", "owner": "me", "windows_password": false})),
            (Request::RemoteHost { op: RhOp::Disable }, json!({"cmd": "remote_host", "op": "disable"})),
            (Request::RemoteHost { op: RhOp::SetSso { enabled: true } }, json!({"cmd": "remote_host", "op": "set_sso", "enabled": true})),
            (Request::Desk, json!({"cmd": "desk"})),
            // 아래 셋은 crates/term/term-cli/src/agent_ipc.rs가 보내는 모양이다. 함께 바꾼다.
            (
                Request::RemoteHost { op: RhOp::SsoCheck { public_key: "k".into(), from: "100.64.0.2".parse().unwrap(), to: "100.64.0.1".parse().unwrap() } },
                json!({"cmd": "remote_host", "op": "sso_check", "public_key": "k", "from": "100.64.0.2", "to": "100.64.0.1"}),
            ),
            (Request::RemoteHost { op: RhOp::SsoTrust { ticket: "t".into() } }, json!({"cmd": "remote_host", "op": "sso_trust", "ticket": "t"})),
            (
                Request::RemoteHost { op: RhOp::SsoAlive { from: "100.64.0.2".parse().unwrap(), device: "d".into() } },
                json!({"cmd": "remote_host", "op": "sso_alive", "from": "100.64.0.2", "device": "d"}),
            ),
        ];
        // AXGate 가져오기: 비밀은 secrets 아래로 받고, Debug(로그)에는 값이 나오지 않는다.
        let imp: Request = serde_json::from_value(json!({
            "cmd": "axgate", "op": "import", "name": "office",
            "profile": {"host": "vpn.example.com", "port": 10443, "username": "me"},
            "secrets": {"password": "hunter2", "vpn_key": "vk"}
        }))
        .unwrap();
        assert_eq!(imp.name(), "axgate_import");
        assert_eq!(imp.required_role(), Role::Operator);
        assert!(!format!("{imp:?}").contains("hunter2"));
        assert_eq!(serde_json::from_value::<Request>(serde_json::to_value(&imp).unwrap()).unwrap(), imp);
        assert_eq!(Request::Axgate { op: AxgateOp::Status { name: "x".into() } }.required_role(), Role::Viewer);
        assert!(serde_json::from_value::<Request>(json!({"cmd": "axgate", "op": "format"})).is_err());
        // options는 생략할 수 있다.
        assert_eq!(
            serde_json::from_value::<Request>(json!({"cmd": "wg_import", "name": "a", "conf": "x"})).unwrap(),
            Request::WgImport { name: "a".into(), conf: "x".into(), options: Default::default() }
        );
        for (req, want) in cases {
            assert_eq!(serde_json::to_value(&req).unwrap(), want);
            assert_eq!(serde_json::from_value::<Request>(want).unwrap(), req);
        }
        assert!(serde_json::from_value::<Request>(json!({"cmd": "whereis", "ip": "not-ip"})).is_err());
        assert!(serde_json::from_value::<Request>(json!({"cmd": "format_disk"})).is_err());
    }

    #[test]
    fn response_json_shape() {
        assert_eq!(serde_json::to_value(Response::ok(json!({"a": 1}))).unwrap(), json!({"ok": true, "data": {"a": 1}}));
        assert_eq!(serde_json::to_value(Response::err("x")).unwrap(), json!({"ok": false, "error": "x"}));
    }

    #[test]
    fn roles() {
        assert!(Role::Admin > Role::Operator && Role::Operator > Role::Viewer && Role::Viewer > Role::None);
        assert_eq!(Request::Status.required_role(), Role::Viewer);
        assert_eq!(Request::Login { token: String::new(), hostname: None }.required_role(), Role::Operator);
        assert_eq!(Request::WgList.required_role(), Role::Viewer);
        assert_eq!(Request::WgImport { name: String::new(), conf: String::new(), options: Default::default() }.required_role(), Role::Operator);
        assert_eq!(Request::WgConnect { name: String::new() }.required_role(), Role::Operator);
        // 원격 호스트는 LocalSystem 서비스와 방화벽을 바꾸므로 관리자만 켜고 끈다.
        assert_eq!(Request::RemoteHost { op: RhOp::Status }.required_role(), Role::Viewer);
        for op in [
            RhOp::SetSso { enabled: true },
            RhOp::Forget { node_key: String::new() },
            RhOp::SsoTrust { ticket: String::new() },
            RhOp::SsoAlive { from: "100.64.0.2".parse().unwrap(), device: String::new() },
        ] {
            assert_eq!(Request::RemoteHost { op }.required_role(), Role::Admin);
        }
        assert_eq!(Request::RemoteHost { op: RhOp::Enable { owner: "me".into(), port: None, password: None, windows_password: false } }.required_role(), Role::Admin);
        assert_eq!(Request::RemoteHost { op: RhOp::Disable }.required_role(), Role::Admin);
    }

    struct Echo;
    #[async_trait]
    impl Handler for Echo {
        async fn handle(&self, req: Request) -> Response {
            Response::ok(json!({ "cmd": req.name() }))
        }
    }

    #[tokio::test]
    async fn serve_and_call_over_stream() {
        let (client, server) = tokio::io::duplex(4096);
        tokio::spawn(serve_conn(server, Role::Viewer, Arc::new(Echo)));
        let (r, mut w) = tokio::io::split(client);
        let mut r = BufReader::new(r);
        let mut lines = vec![];
        for req in [r#"{"cmd":"status"}"#, r#"{"cmd":"connect"}"#, "garbage", r#"{"cmd":"whereis","ip":"10.0.0.1"}"#] {
            w.write_all(format!("{req}\n").as_bytes()).await.unwrap();
            let mut line = String::new();
            r.read_line(&mut line).await.unwrap();
            lines.push(serde_json::from_str::<Response>(&line).unwrap());
        }
        assert_eq!(lines[0], Response::ok(json!({"cmd": "status"})));
        assert!(!lines[1].ok && lines[1].error.as_ref().unwrap().contains("권한"), "viewer는 connect 불가");
        assert!(!lines[2].ok);
        assert!(lines[3].ok);
    }

    #[tokio::test]
    async fn call_helper_and_oversized_line() {
        let (client, server) = tokio::io::duplex(1 << 20);
        tokio::spawn(serve_conn(server, Role::Admin, Arc::new(Echo)));
        let resp = call(client, &Request::Routes).await.unwrap();
        assert_eq!(resp.data.unwrap()["cmd"], "routes");

        let (mut client, server) = tokio::io::duplex(1 << 20);
        tokio::spawn(serve_conn(server, Role::Admin, Arc::new(Echo)));
        let big = format!("{{\"cmd\":\"login\",\"token\":\"{}\"}}\n", "x".repeat(MAX_LINE + 10));
        client.write_all(big.as_bytes()).await.unwrap();
        let mut line = String::new();
        BufReader::new(client).read_line(&mut line).await.unwrap();
        assert!(line.contains("너무 깁니다"));
    }
}
