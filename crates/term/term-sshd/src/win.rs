//! Every Windows call the server makes, and the only unsafe code in the crate.

use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, PipeReader, PipeWriter};
use std::iter::once;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::Mutex;

use windows_sys::Win32::Foundation::{
    CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, LocalFree,
    SetHandleInformation, WAIT_FAILED,
};
use windows_sys::Win32::Security::Authentication::Identity::{GetUserNameExW, NameSamCompatible};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, LOGON32_LOGON_NETWORK, LOGON32_PROVIDER_DEFAULT, LogonUserW, PSECURITY_DESCRIPTOR,
    SECURITY_ATTRIBUTES, TOKEN_ELEVATION_TYPE, TOKEN_LINKED_TOKEN, TokenElevationType, TokenElevationTypeLimited,
    TokenLinkedToken,
};
use windows_sys::Win32::Storage::FileSystem::{CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL};
use windows_sys::Win32::System::Console::{
    COORD, ClosePseudoConsole, CreatePseudoConsole, HPCON, ResizePseudoConsole,
};
use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows_sys::Win32::System::RemoteDesktop::{
    WTS_CURRENT_SERVER_HANDLE, WTS_SESSION_INFOW, WTSActive, WTSDisconnected, WTSEnumerateSessionsW,
    WTSFreeMemory, WTSGetActiveConsoleSessionId, WTSQuerySessionInformationW, WTSQueryUserToken, WTSUserName,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, CreateProcessW,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, INFINITE,
    InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW,
    TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::GetUserProfileDirectoryW;

use crate::auth::{Account, Authenticator};

fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(once(0)).collect()
}

/// The account this process runs as.
pub fn current_account() -> io::Result<Account> {
    // A SAM name is at most a 15-character domain, a backslash and a 20-character user.
    let mut buf = [0u16; 256];
    let mut len = buf.len() as u32;
    // SAFETY: `buf` is writable for `len` UTF-16 units, and `len` is updated to the length written.
    if !unsafe { GetUserNameExW(NameSamCompatible, buf.as_mut_ptr(), &mut len) } {
        return Err(io::Error::last_os_error());
    }
    Ok(Account::parse(&String::from_utf16_lossy(
        &buf[..len as usize],
    )))
}

/// Checks passwords with `LogonUserW`, as a network logon: no profile is loaded and no session is created.
pub struct Logon;

impl Authenticator for Logon {
    fn verify(&self, account: &Account, password: &str) -> bool {
        let (user, domain, password) = (wide(&account.name), wide(&account.domain), wide(password));
        let mut token: HANDLE = null_mut();
        // SAFETY: the three strings are NUL-terminated and outlive the call; `token` is written only on success.
        let ok = unsafe {
            LogonUserW(
                user.as_ptr(),
                domain.as_ptr(),
                password.as_ptr(),
                LOGON32_LOGON_NETWORK,
                LOGON32_PROVIDER_DEFAULT,
                &mut token,
            )
        } != 0;
        if ok {
            // SAFETY: `token` is the handle LogonUserW just opened, and nothing else holds it.
            unsafe { CloseHandle(token) };
        }
        ok
    }
}

/// Creates a new file that only its owner and SYSTEM can open: protected from the folder's inherited ACL.
pub fn create_private_file(path: &Path) -> io::Result<File> {
    let sddl = wide("D:P(A;;FA;;;OW)(A;;FA;;;SY)");
    let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: `sddl` is NUL-terminated; on success `descriptor` holds a LocalAlloc'd descriptor freed below.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let path = wide(path);
    // SAFETY: `path` is NUL-terminated and `attributes` points at a valid descriptor for the whole call.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    let err = io::Error::last_os_error();
    // SAFETY: `descriptor` came from the conversion above and is not used after this.
    unsafe { LocalFree(descriptor) };
    if handle == INVALID_HANDLE_VALUE {
        return Err(err);
    }
    // SAFETY: `handle` is a file handle CreateFileW just opened, and the File becomes its only owner.
    Ok(unsafe { File::from_raw_handle(handle) })
}

fn coord(cols: u16, rows: u16) -> COORD {
    let clamp = |n: u16| n.clamp(1, i16::MAX as u16) as i16;
    COORD {
        X: clamp(cols),
        Y: clamp(rows),
    }
}

/// A ConPTY. Closing it ends the programs attached to it and lets reads of its output reach the end.
pub struct PseudoConsole(Mutex<Option<HPCON>>);

impl PseudoConsole {
    pub fn resize(&self, cols: u16, rows: u16) {
        if let Some(h) = *self.0.lock().unwrap() {
            // SAFETY: `h` is open: it leaves the mutex only when closed.
            unsafe { ResizePseudoConsole(h, coord(cols, rows)) };
        }
    }

    /// May wait until the output pipe is drained, so keep reading it and do not call this on an async thread.
    pub fn close(&self) {
        let taken = self.0.lock().unwrap().take();
        if let Some(h) = taken {
            // SAFETY: `h` was taken out of the mutex, so it is closed exactly once.
            unsafe { ClosePseudoConsole(h) };
        }
    }
}

impl Drop for PseudoConsole {
    fn drop(&mut self) {
        self.close();
    }
}

pub struct Process(OwnedHandle);

impl Process {
    /// Blocks until the process ends and returns its exit code.
    pub fn wait(&self) -> io::Result<u32> {
        let h = self.0.as_raw_handle();
        // SAFETY: `h` is a process handle owned by `self` for the whole call.
        if unsafe { WaitForSingleObject(h, INFINITE) } == WAIT_FAILED {
            return Err(io::Error::last_os_error());
        }
        let mut code = 0u32;
        // SAFETY: as above, and `code` is writable.
        if unsafe { GetExitCodeProcess(h, &mut code) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(code)
    }

    /// Ends the process; failing means it already ended.
    pub fn kill(&self) {
        // SAFETY: `self.0` is a process handle owned by `self` for the whole call.
        unsafe { TerminateProcess(self.0.as_raw_handle(), 1) };
    }
}

pub struct Spawned {
    pub console: PseudoConsole,
    /// Keystrokes for the console.
    pub input: PipeWriter,
    /// What the console draws, as VT sequences.
    pub output: PipeReader,
    pub process: Process,
}

/// A logged-in user that programs can be started as: their session's token, environment and profile folder.
pub struct User {
    token: OwnedHandle,
    /// The user's environment block, `KEY=value` strings each ending in NUL and the block in another NUL.
    env: Vec<u16>,
    pub home: std::path::PathBuf,
}

/// The owner as logged in to a Windows session on this machine: the console session first, then any other
/// active one, then a disconnected one. The server must run as SYSTEM (`WTSQueryUserToken` needs it).
/// For an administrator the elevated half of their logon is used, as OpenSSH for Windows does.
pub fn owner_session(owner: &Account) -> io::Result<User> {
    let session = owner_session_id(owner)?;
    let mut token: HANDLE = null_mut();
    // SAFETY: `token` receives a primary token handle that the OwnedHandle below closes.
    if unsafe { WTSQueryUserToken(session, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just opened for us.
    let token = elevated(unsafe { OwnedHandle::from_raw_handle(token) });
    let env = environment(&token)?;
    let home = profile_dir(&token).unwrap_or_else(|_| std::path::PathBuf::from("C:\\"));
    Ok(User { token, env, home })
}

fn owner_session_id(owner: &Account) -> io::Result<u32> {
    let mut info: *mut WTS_SESSION_INFOW = null_mut();
    let mut count = 0u32;
    // SAFETY: the list is allocated by the call, read within `count`, and freed with WTSFreeMemory.
    if unsafe { WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut info, &mut count) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: as above.
    let sessions: Vec<(u32, i32)> =
        unsafe { std::slice::from_raw_parts(info, count as usize) }.iter().map(|s| (s.SessionId, s.State)).collect();
    // SAFETY: allocated by WTSEnumerateSessionsW and not used after this.
    unsafe { WTSFreeMemory(info.cast()) };
    // SAFETY: no arguments.
    let console = unsafe { WTSGetActiveConsoleSessionId() };
    let rank = |&(id, state): &(u32, i32)| match () {
        _ if state == WTSActive && id == console => Some(0),
        _ if state == WTSActive => Some(1),
        _ if state == WTSDisconnected => Some(2),
        _ => None,
    };
    let mut candidates: Vec<(u8, u32)> =
        sessions.iter().filter_map(|s| rank(s).map(|r| (r, s.0))).filter(|&(_, id)| session_user(id).is_some_and(|u| owner.is_named_by(&u))).collect();
    candidates.sort();
    candidates.first().map(|&(_, id)| id).ok_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, format!("{} is not logged in to Windows on this PC", owner.name))
    })
}

fn session_user(session: u32) -> Option<String> {
    let mut buf: windows_sys::core::PWSTR = null_mut();
    let mut bytes = 0u32;
    // SAFETY: the buffer is allocated by the call, read within `bytes`, and freed with WTSFreeMemory.
    if unsafe { WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session, WTSUserName, &mut buf, &mut bytes) } == 0 {
        return None;
    }
    // SAFETY: as above; `bytes` counts the terminating NUL too.
    let name = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(buf, (bytes as usize / 2).saturating_sub(1)) });
    // SAFETY: allocated by WTSQuerySessionInformationW and not used after this.
    unsafe { WTSFreeMemory(buf.cast()) };
    (!name.is_empty()).then_some(name)
}

/// The elevated token linked to a UAC-filtered one; the token itself when it has none or it cannot be read.
fn elevated(token: OwnedHandle) -> OwnedHandle {
    let mut kind: TOKEN_ELEVATION_TYPE = 0;
    let mut len = 0u32;
    // SAFETY: `kind` is writable for the size given.
    let ok = unsafe {
        GetTokenInformation(token.as_raw_handle(), TokenElevationType, (&mut kind as *mut i32).cast(), 4, &mut len)
    } != 0;
    if !ok || kind != TokenElevationTypeLimited {
        return token;
    }
    let mut linked = TOKEN_LINKED_TOKEN { LinkedToken: null_mut() };
    // SAFETY: `linked` is writable for the size given; as SYSTEM the handle returned is a primary token.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenLinkedToken,
            (&mut linked as *mut TOKEN_LINKED_TOKEN).cast(),
            size_of::<TOKEN_LINKED_TOKEN>() as u32,
            &mut len,
        )
    } != 0;
    if ok && !linked.LinkedToken.is_null() {
        // SAFETY: just opened for us.
        unsafe { OwnedHandle::from_raw_handle(linked.LinkedToken) }
    } else {
        token
    }
}

fn environment(token: &OwnedHandle) -> io::Result<Vec<u16>> {
    let mut block: *mut core::ffi::c_void = null_mut();
    // SAFETY: the block is allocated by the call and freed with DestroyEnvironmentBlock below.
    if unsafe { CreateEnvironmentBlock(&mut block, token.as_raw_handle(), 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let start = block as *const u16;
    let mut len = 0usize;
    // SAFETY: the block ends with two NULs in a row; reading stops there.
    unsafe {
        while !(*start.add(len) == 0 && *start.add(len + 1) == 0) {
            len += 1;
        }
    }
    // SAFETY: `len + 2` units were just read.
    let env = unsafe { std::slice::from_raw_parts(start, len + 2) }.to_vec();
    // SAFETY: allocated by CreateEnvironmentBlock and not used after this.
    unsafe { DestroyEnvironmentBlock(block) };
    Ok(env)
}

fn profile_dir(token: &OwnedHandle) -> io::Result<std::path::PathBuf> {
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    // SAFETY: `buf` is writable for `len` units, and `len` is updated to the length written with its NUL.
    if unsafe { GetUserProfileDirectoryW(token.as_raw_handle(), buf.as_mut_ptr(), &mut len) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(std::path::PathBuf::from(String::from_utf16_lossy(&buf[..(len as usize).saturating_sub(1)])))
}

/// A process thread attribute list with room for `n` attributes, deleted when dropped.
struct Attributes {
    storage: Vec<usize>,
}

impl Attributes {
    fn new(n: u32) -> io::Result<Attributes> {
        let mut size = 0usize;
        // SAFETY: a null list only asks for the size it needs; the call fails by design and sets `size`.
        unsafe { InitializeProcThreadAttributeList(null_mut(), n, 0, &mut size) };
        // usize elements keep the list pointer-aligned.
        let mut storage = vec![0usize; size.div_ceil(size_of::<usize>())];
        // SAFETY: the storage holds `size` writable bytes and lives as long as `self`.
        if unsafe { InitializeProcThreadAttributeList(storage.as_mut_ptr().cast(), n, 0, &mut size) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Attributes { storage })
    }

    fn list(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.storage.as_mut_ptr().cast()
    }

    /// # Safety
    /// `value` must stay valid, at `size` bytes, until the process is created.
    unsafe fn set(&mut self, attribute: u32, value: *const core::ffi::c_void, size: usize) -> io::Result<()> {
        // SAFETY: the list is initialized; the caller keeps `value` alive.
        if unsafe { UpdateProcThreadAttribute(self.list(), 0, attribute as usize, value, size, null_mut(), null()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: initialized in `new`; any process created with it has its own copy.
        unsafe { DeleteProcThreadAttributeList(self.list()) };
    }
}

/// Creates the process for `si`: as `user` when given (on their interactive desktop, with their environment),
/// else as this process. `inherit` passes the handles `si`'s handle list names; with it the program gets no console
/// window of its own (a ConPTY program must not be given that flag).
fn create(command_line: &str, dir: &Path, user: Option<&User>, si: &mut STARTUPINFOEXW, inherit: bool) -> io::Result<Process> {
    let mut command_line = wide(command_line);
    let dir = wide(dir);
    let mut desktop = wide("winsta0\\default");
    let mut pi = PROCESS_INFORMATION::default();
    let flags = EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | if inherit { CREATE_NO_WINDOW } else { 0 };
    // SAFETY: the strings are NUL-terminated and `command_line` is mutable as both calls require; `si`, its
    // attribute list, the environment block and the token are valid for the call.
    let ok = unsafe {
        match user {
            Some(u) => {
                si.StartupInfo.lpDesktop = desktop.as_mut_ptr();
                CreateProcessAsUserW(
                    u.token.as_raw_handle(),
                    null(),
                    command_line.as_mut_ptr(),
                    null(),
                    null(),
                    inherit as i32,
                    flags,
                    u.env.as_ptr().cast(),
                    dir.as_ptr(),
                    &si.StartupInfo,
                    &mut pi,
                )
            }
            None => CreateProcessW(
                null(),
                command_line.as_mut_ptr(),
                null(),
                null(),
                inherit as i32,
                flags,
                null(),
                dir.as_ptr(),
                &si.StartupInfo,
                &mut pi,
            ),
        }
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: both handles were just opened for us; the thread handle is not needed.
    unsafe { CloseHandle(pi.hThread) };
    // SAFETY: the process handle is open and the OwnedHandle becomes its only owner.
    Ok(Process(unsafe { OwnedHandle::from_raw_handle(pi.hProcess) }))
}

/// Starts `command_line` in `dir` attached to a new ConPTY of the given size, as `user` when given.
pub fn spawn_in_console(
    command_line: &str,
    dir: &Path,
    cols: u16,
    rows: u16,
    user: Option<&User>,
) -> io::Result<Spawned> {
    let (console_in, input) = io::pipe()?;
    let (output, console_out) = io::pipe()?;
    let mut hpc: HPCON = 0;
    // SAFETY: both handles are open pipe ends; the console duplicates them, so ours may close afterwards.
    let hr = unsafe {
        CreatePseudoConsole(
            coord(cols, rows),
            console_in.as_raw_handle(),
            console_out.as_raw_handle(),
            0,
            &mut hpc,
        )
    };
    if hr < 0 {
        return Err(io::Error::from_raw_os_error(hr));
    }
    drop((console_in, console_out));
    let console = PseudoConsole(Mutex::new(Some(hpc)));

    let mut attributes = Attributes::new(1)?;
    // SAFETY: the pseudo console attribute takes the HPCON value itself, not a pointer to it.
    unsafe { attributes.set(PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, hpc as *const _, size_of::<HPCON>())? };
    let mut si = STARTUPINFOEXW::default();
    si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    // Without this the child inherits this process's own redirected stdio instead of the console.
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = INVALID_HANDLE_VALUE;
    si.StartupInfo.hStdOutput = INVALID_HANDLE_VALUE;
    si.StartupInfo.hStdError = INVALID_HANDLE_VALUE;
    si.lpAttributeList = attributes.list();
    let process = create(command_line, dir, user, &mut si, false)?;
    Ok(Spawned {
        console,
        input,
        output,
        process,
    })
}

/// A program whose standard handles are pipes.
pub struct Piped {
    pub stdin: PipeWriter,
    pub stdout: PipeReader,
    pub stderr: PipeReader,
    pub process: Process,
}

fn inheritable(h: &impl AsRawHandle) -> io::Result<()> {
    // SAFETY: `h` is an open handle for the whole call.
    if unsafe { SetHandleInformation(h.as_raw_handle(), HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Starts `command_line` in `dir` as `user` with piped stdin, stdout and stderr. Only those three handles are
/// inherited, whatever else this process has open.
pub fn spawn_piped(command_line: &str, dir: &Path, user: &User) -> io::Result<Piped> {
    let (child_in, stdin) = io::pipe()?;
    let (stdout, child_out) = io::pipe()?;
    let (stderr, child_err) = io::pipe()?;
    inheritable(&child_in)?;
    inheritable(&child_out)?;
    inheritable(&child_err)?;
    let handles = [child_in.as_raw_handle(), child_out.as_raw_handle(), child_err.as_raw_handle()];
    let mut attributes = Attributes::new(1)?;
    // SAFETY: `handles` lives until after the process is created.
    unsafe { attributes.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handles.as_ptr().cast(), size_of_val(&handles))? };
    let mut si = STARTUPINFOEXW::default();
    si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = handles[0];
    si.StartupInfo.hStdOutput = handles[1];
    si.StartupInfo.hStdError = handles[2];
    si.lpAttributeList = attributes.list();
    let process = create(command_line, dir, Some(user), &mut si, true)?;
    // The child has its copies; ours must close so reads see the end when it exits.
    drop((child_in, child_out, child_err));
    Ok(Piped { stdin, stdout, stderr, process })
}
