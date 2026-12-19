//! Every Windows call the SYSTEM service makes outside the sshd and the capture, and the only unsafe code for it:
//! the registry key, the service control manager, the helper's token and job, session queries and the pipe ACL.

use std::ffi::OsStr;
use std::io;
use std::iter::once;
use std::mem::{size_of, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    CloseHandle, HANDLE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    DuplicateTokenEx, GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, SecurityImpersonation,
    SetTokenInformation, TOKEN_ALL_ACCESS, TOKEN_ELEVATION, TOKEN_USER, TokenElevation, TokenPrimary, TokenSessionId,
    TokenUser,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectExtendedLimitInformation, SetInformationJobObject,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_BINARY, REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SZ, RegCloseKey,
    RegCreateKeyExW, RegDeleteKeyW, RegOpenKeyExW, RegQueryValueExW, RegSetKeySecurity, RegSetValueExW,
};
use windows_sys::Win32::System::RemoteDesktop::{WTSSESSION_NOTIFICATION, 
    WTSEnumerateSessionsW, WTSFreeMemory, WTSGetActiveConsoleSessionId, WTS_SESSION_INFOW, WTSDisconnected,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ControlService, CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW, QueryServiceStatus,
    SC_ACTION, SC_ACTION_RESTART, SC_MANAGER_ALL_ACCESS, SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CONFIG_FAILURE_ACTIONS,
    SERVICE_CONTROL_STOP, SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONSW, SERVICE_RUNNING, SERVICE_STATUS,
    SERVICE_STOPPED, SERVICE_WIN32_OWN_PROCESS, StartServiceW, ChangeServiceConfigW, ChangeServiceConfig2W,
    SERVICE_NO_CHANGE, RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SESSIONCHANGE, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
    SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SESSIONCHANGE, SERVICE_CONTROL_SHUTDOWN, SERVICE_START_PENDING,
    SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SetServiceStatus, StartServiceCtrlDispatcherW,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CreateProcessAsUserW, GetCurrentProcess, GetExitCodeProcess, OpenProcessToken, PROCESS_INFORMATION, STARTF_USESHOWWINDOW,
    STARTUPINFOW, OpenProcess, WaitForSingleObject,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

pub const SERVICE_NAME: &str = "SumunjangTermSshd";
const KEY_PATH: &str = r"SOFTWARE\SumunjangTerm\Service";
/// Administrators and SYSTEM only, with nothing inherited from above.
const ADMIN_ONLY_KEY: &str = "D:P(A;OICI;KA;;;SY)(A;OICI;KA;;;BA)";

pub fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(once(0)).collect()
}

/// Closes a handle when dropped.
pub struct Handle(pub HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle is owned by this value and closed once.
        unsafe { CloseHandle(self.0) };
    }
}

// SAFETY: a kernel handle may be used from any thread.
unsafe impl Send for Handle {}

fn last() -> io::Error {
    io::Error::last_os_error()
}

fn check(code: u32) -> io::Result<()> {
    if code == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(code as i32)) }
}

pub fn is_elevated() -> bool {
    let mut token: HANDLE = null_mut();
    // SAFETY: the current process pseudo handle is always valid; `token` is written on success and closed below.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), 0x0008 /* TOKEN_QUERY */, &mut token) == 0 {
            return false;
        }
        let token = Handle(token);
        let mut e: TOKEN_ELEVATION = zeroed();
        let mut len = 0u32;
        GetTokenInformation(token.0, TokenElevation, (&mut e as *mut TOKEN_ELEVATION).cast(), size_of::<TOKEN_ELEVATION>() as u32, &mut len) != 0
            && e.TokenIsElevated != 0
    }
}

/// A security descriptor from SDDL, freed on drop.
struct Sd(PSECURITY_DESCRIPTOR);

impl Sd {
    fn new(sddl: &str) -> io::Result<Sd> {
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        let s = wide(sddl);
        // SAFETY: `s` is NUL-terminated; `sd` is written on success and freed by `Drop`.
        if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(s.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()) } == 0 {
            return Err(last());
        }
        Ok(Sd(sd))
    }
}

impl Drop for Sd {
    fn drop(&mut self) {
        // SAFETY: allocated by the conversion call with LocalAlloc.
        unsafe { LocalFree(self.0) };
    }
}

/// The string form of the SID this process runs as.
fn current_user_sid() -> io::Result<String> {
    let mut token: HANDLE = null_mut();
    // SAFETY: as in `is_elevated`; the buffer is sized by the first call and filled by the second.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), 0x0008, &mut token) == 0 {
            return Err(last());
        }
        let token = Handle(token);
        let mut len = 0u32;
        GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut len);
        let mut buf = vec![0u8; len as usize];
        if GetTokenInformation(token.0, TokenUser, buf.as_mut_ptr().cast(), len, &mut len) == 0 {
            return Err(last());
        }
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut text: *mut u16 = null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut text) == 0 {
            return Err(last());
        }
        let n = (0..).take_while(|&i| *text.add(i) != 0).count();
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(text, n));
        LocalFree(text.cast());
        Ok(s)
    }
}

/// Who may open the capture pipe: SYSTEM alone when the helper runs as SYSTEM, otherwise the account running it
/// (for `service run --console` and tests). Never anyone else.
pub fn pipe_sddl(system_only: bool) -> io::Result<String> {
    if system_only {
        Ok("D:P(A;;GA;;;SY)".to_owned())
    } else {
        Ok(format!("D:P(A;;GA;;;SY)(A;;GA;;;{})", current_user_sid()?))
    }
}

/// Calls `f` with security attributes for `sddl`; the descriptor lives until `f` returns.
pub fn with_security<T>(sddl: &str, f: impl FnOnce(*mut SECURITY_ATTRIBUTES) -> T) -> io::Result<T> {
    let sd = Sd::new(sddl)?;
    let mut sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd.0, bInheritHandle: 0 };
    Ok(f(&mut sa))
}

// ---- registry -----------------------------------------------------------------------------------------------

pub struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: owned and closed once.
        unsafe { RegCloseKey(self.0) };
    }
}

impl Key {
    /// Creates the service key, or opens it, and in both cases locks its ACL down to SYSTEM and Administrators.
    pub fn create() -> io::Result<Key> {
        let path = wide(KEY_PATH);
        let mut key: HKEY = null_mut();
        let sd = Sd::new(ADMIN_ONLY_KEY)?;
        let mut sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd.0, bInheritHandle: 0 };
        // SAFETY: all pointers are valid for the call; `key` is written on success.
        unsafe {
            check(RegCreateKeyExW(HKEY_LOCAL_MACHINE, path.as_ptr(), 0, null(), REG_OPTION_NON_VOLATILE, KEY_READ | KEY_WRITE | 0x0004_0000 /* WRITE_DAC */, &mut sa, &mut key, null_mut()))?;
            let key = Key(key);
            // 4 = DACL_SECURITY_INFORMATION, 0x8000_0000 = PROTECTED_DACL_SECURITY_INFORMATION
            check(RegSetKeySecurity(key.0, 4 | 0x8000_0000, sd.0))?;
            Ok(key)
        }
    }

    pub fn open() -> io::Result<Key> {
        let path = wide(KEY_PATH);
        let mut key: HKEY = null_mut();
        // SAFETY: valid pointers; `key` is written on success.
        check(unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.as_ptr(), 0, KEY_READ, &mut key) })?;
        Ok(Key(key))
    }

    fn set(&self, name: &str, kind: u32, data: &[u8]) -> io::Result<()> {
        let n = wide(name);
        // SAFETY: `data` is valid for its length.
        check(unsafe { RegSetValueExW(self.0, n.as_ptr(), 0, kind, data.as_ptr(), data.len() as u32) })
    }

    pub fn set_str(&self, name: &str, v: &str) -> io::Result<()> {
        let bytes: Vec<u8> = wide(v).iter().flat_map(|c| c.to_le_bytes()).collect();
        self.set(name, REG_SZ, &bytes)
    }

    pub fn set_dword(&self, name: &str, v: u32) -> io::Result<()> {
        self.set(name, REG_DWORD, &v.to_le_bytes())
    }

    pub fn set_bytes(&self, name: &str, v: &[u8]) -> io::Result<()> {
        self.set(name, REG_BINARY, v)
    }

    fn get(&self, name: &str) -> io::Result<Vec<u8>> {
        let n = wide(name);
        let mut len = 0u32;
        // SAFETY: the first call sizes the buffer, the second fills it.
        unsafe {
            check(RegQueryValueExW(self.0, n.as_ptr(), null(), null_mut(), null_mut(), &mut len))?;
            let mut buf = vec![0u8; len as usize];
            check(RegQueryValueExW(self.0, n.as_ptr(), null(), null_mut(), buf.as_mut_ptr(), &mut len))?;
            buf.truncate(len as usize);
            Ok(buf)
        }
    }

    pub fn get_str(&self, name: &str) -> io::Result<String> {
        let b = self.get(name)?;
        let units: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&u| u != 0).collect();
        Ok(String::from_utf16_lossy(&units))
    }

    pub fn get_dword(&self, name: &str) -> io::Result<u32> {
        let b = self.get(name)?;
        b.as_slice().try_into().map(u32::from_le_bytes).map_err(|_| io::Error::other(format!("{name} is not a number")))
    }

    pub fn get_bytes(&self, name: &str) -> io::Result<Vec<u8>> {
        self.get(name)
    }
}

pub fn delete_key() -> io::Result<()> {
    let path = wide(KEY_PATH);
    // SAFETY: valid NUL-terminated path.
    match unsafe { RegDeleteKeyW(HKEY_LOCAL_MACHINE, path.as_ptr()) } {
        0 | 2 => Ok(()), // 2: already gone
        e => Err(io::Error::from_raw_os_error(e as i32)),
    }
}

// ---- service control manager ----------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    NotInstalled,
    Stopped,
    Running,
}

struct Sc(*mut core::ffi::c_void);

impl Drop for Sc {
    fn drop(&mut self) {
        // SAFETY: owned and closed once.
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn open_manager(access: u32) -> io::Result<Sc> {
    // SAFETY: null names mean the local machine and the active database.
    let m = unsafe { OpenSCManagerW(null(), null(), access) };
    if m.is_null() { Err(last()) } else { Ok(Sc(m)) }
}

fn open_service(m: &Sc, access: u32) -> io::Result<Option<Sc>> {
    let name = wide(SERVICE_NAME);
    // SAFETY: valid manager handle and NUL-terminated name.
    let s = unsafe { OpenServiceW(m.0, name.as_ptr(), access) };
    if !s.is_null() {
        return Ok(Some(Sc(s)));
    }
    match last().raw_os_error() {
        Some(1060) => Ok(None), // ERROR_SERVICE_DOES_NOT_EXIST
        _ => Err(last()),
    }
}

pub fn state() -> io::Result<State> {
    let m = open_manager(0x0001 /* SC_MANAGER_CONNECT */)?;
    let Some(s) = open_service(&m, 0x0004 /* SERVICE_QUERY_STATUS */)? else { return Ok(State::NotInstalled) };
    // SAFETY: a zeroed SERVICE_STATUS is valid output storage.
    let mut st: SERVICE_STATUS = unsafe { zeroed() };
    // SAFETY: valid handle and pointer.
    if unsafe { QueryServiceStatus(s.0, &mut st) } == 0 {
        return Err(last());
    }
    Ok(if st.dwCurrentState == SERVICE_STOPPED { State::Stopped } else { State::Running })
}

/// Registers the service, or updates its command line when it exists, and sets restart-on-failure.
pub fn install(command_line: &str, display: &str) -> io::Result<()> {
    let m = open_manager(SC_MANAGER_ALL_ACCESS)?;
    let (name, disp, cmd) = (wide(SERVICE_NAME), wide(display), wide(command_line));
    let service = match open_service(&m, SERVICE_ALL_ACCESS)? {
        Some(s) => {
            // SAFETY: valid handle and strings; SERVICE_NO_CHANGE keeps the other settings.
            if unsafe { ChangeServiceConfigW(s.0, SERVICE_NO_CHANGE, SERVICE_AUTO_START, SERVICE_NO_CHANGE, cmd.as_ptr(), null(), null_mut(), null(), null(), null(), disp.as_ptr()) } == 0 {
                return Err(last());
            }
            s
        }
        None => {
            // SAFETY: valid handle and NUL-terminated strings; null account means LocalSystem.
            let s = unsafe {
                CreateServiceW(m.0, name.as_ptr(), disp.as_ptr(), SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, cmd.as_ptr(), null(), null_mut(), null(), null(), null())
            };
            if s.is_null() {
                return Err(last());
            }
            Sc(s)
        }
    };
    let mut actions = [SC_ACTION { Type: SC_ACTION_RESTART, Delay: 5000 }; 3];
    let mut fa = SERVICE_FAILURE_ACTIONSW { dwResetPeriod: 86_400, lpRebootMsg: null_mut(), lpCommand: null_mut(), cActions: 3, lpsaActions: actions.as_mut_ptr() };
    // SAFETY: `fa` and `actions` outlive the call.
    if unsafe { ChangeServiceConfig2W(service.0, SERVICE_CONFIG_FAILURE_ACTIONS, (&mut fa as *mut SERVICE_FAILURE_ACTIONSW).cast()) } == 0 {
        return Err(last());
    }
    Ok(())
}

pub fn start() -> io::Result<()> {
    let m = open_manager(0x0001)?;
    let s = open_service(&m, 0x0010 /* SERVICE_START */)?.ok_or_else(|| io::Error::other("the service is not installed"))?;
    // SAFETY: valid handle, no arguments.
    if unsafe { StartServiceW(s.0, 0, null()) } == 0 && last().raw_os_error() != Some(1056) {
        return Err(last()); // 1056: already running
    }
    Ok(())
}

/// Asks the service to stop and waits up to ten seconds for it to do so.
pub fn stop() -> io::Result<()> {
    let m = open_manager(0x0001)?;
    let Some(s) = open_service(&m, 0x0020 | 0x0004 /* STOP | QUERY_STATUS */)? else { return Ok(()) };
    // SAFETY: a zeroed SERVICE_STATUS is valid output storage.
    let mut st: SERVICE_STATUS = unsafe { zeroed() };
    // SAFETY: valid handle and pointer.
    if unsafe { ControlService(s.0, SERVICE_CONTROL_STOP, &mut st) } == 0 && last().raw_os_error() != Some(1062) {
        return Err(last()); // 1062: not started
    }
    for _ in 0..100 {
        // SAFETY: valid handle and pointer.
        if unsafe { QueryServiceStatus(s.0, &mut st) } == 0 || st.dwCurrentState == SERVICE_STOPPED {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    Err(io::Error::other("the service did not stop within ten seconds"))
}

pub fn uninstall() -> io::Result<()> {
    let m = open_manager(0x0001)?;
    let Some(s) = open_service(&m, 0x0001_0000 /* DELETE */)? else { return Ok(()) };
    // SAFETY: valid handle.
    if unsafe { DeleteService(s.0) } == 0 { Err(last()) } else { Ok(()) }
}

// ---- sessions and the capture helper --------------------------------------------------------------------------

pub const NO_SESSION: u32 = 0xFFFF_FFFF;

pub fn console_session() -> u32 {
    // SAFETY: no preconditions.
    unsafe { WTSGetActiveConsoleSessionId() }
}

/// Whether `session` exists and is in the `Disconnected` state.
pub fn session_disconnected(session: u32) -> bool {
    let mut info: *mut WTS_SESSION_INFOW = null_mut();
    let mut count = 0u32;
    // SAFETY: the list is allocated by the call and freed with WTSFreeMemory; entries are read within `count`.
    unsafe {
        if WTSEnumerateSessionsW(null_mut(), 0, 1, &mut info, &mut count) == 0 {
            return false;
        }
        let found = std::slice::from_raw_parts(info, count as usize).iter().any(|s| s.SessionId == session && s.State == WTSDisconnected);
        WTSFreeMemory(info.cast());
        found
    }
}

/// A job whose processes all die when the last handle to it closes: the helper must not outlive the service.
pub struct Job(Handle);

impl Job {
    pub fn new() -> io::Result<Job> {
        // SAFETY: null attributes and name are allowed.
        let j = unsafe { CreateJobObjectW(null(), null()) };
        if j.is_null() {
            return Err(last());
        }
        let job = Job(Handle(j));
        // SAFETY: a zeroed struct with only the flag set; the size matches the class.
        unsafe {
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if SetInformationJobObject(j, JobObjectExtendedLimitInformation, (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(), size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32) == 0 {
                return Err(last());
            }
        }
        Ok(job)
    }

    pub fn adopt(&self, process: HANDLE) -> io::Result<()> {
        // SAFETY: both handles are valid.
        if unsafe { AssignProcessToJobObject((self.0).0, process) } == 0 { Err(last()) } else { Ok(()) }
    }
}

/// A running capture helper.
pub struct Process(Handle);

impl Process {
    /// The exit code once the process has ended, `None` while it runs.
    pub fn exit_code(&self) -> Option<u32> {
        let mut code = 0u32;
        // SAFETY: valid handle and pointer.
        let ok = unsafe { GetExitCodeProcess((self.0).0, &mut code) } != 0;
        // 259 is STILL_ACTIVE. A handle that cannot be queried must not read as an exit: that would start a second
        // helper on top of one that is running.
        if ok { (code != 259).then_some(code) } else { None }
    }

    pub fn raw(&self) -> HANDLE {
        (self.0).0
    }

    pub fn kill(&self) {
        // SAFETY: valid handle; failure means it already ended.
        unsafe { windows_sys::Win32::System::Threading::TerminateProcess((self.0).0, 1) };
    }
}

/// Starts `command_line` as this process's own identity (SYSTEM) in `session`, hidden, on the interactive desktop.
/// The token is a copy of the service's own with its session changed, so the helper keeps SYSTEM's rights there.
pub fn spawn_in_session(command_line: &str, desktop: &str, session: u32) -> io::Result<Process> {
    let mut own: HANDLE = null_mut();
    let mut dup: HANDLE = null_mut();
    // SAFETY: every handle is checked, closed on all paths, and the command line is a private mutable copy.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut own) == 0 {
            return Err(last());
        }
        let own = Handle(own);
        if DuplicateTokenEx(own.0, 0x0200_0000 /* MAXIMUM_ALLOWED */, null(), SecurityImpersonation, TokenPrimary, &mut dup) == 0 {
            return Err(last());
        }
        let dup = Handle(dup);
        if SetTokenInformation(dup.0, TokenSessionId, (&session as *const u32).cast(), 4) == 0 {
            return Err(last());
        }
        let mut desktop = wide(desktop);
        let mut si: STARTUPINFOW = zeroed();
        si.cb = size_of::<STARTUPINFOW>() as u32;
        si.lpDesktop = desktop.as_mut_ptr();
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE as u16;
        let mut cmd = wide(command_line);
        let mut pi: PROCESS_INFORMATION = zeroed();
        if CreateProcessAsUserW(dup.0, null(), cmd.as_mut_ptr(), null(), null(), 0, CREATE_NO_WINDOW, null(), null(), &si, &mut pi) == 0 {
            return Err(last());
        }
        CloseHandle(pi.hThread);
        // The handle CreateProcessAsUser returns can lack rights (waiting, job assignment) in another session; one
        // opened by id as SYSTEM has all of them.
        let full = OpenProcess(0x001F_FFFF /* PROCESS_ALL_ACCESS */, 0, pi.dwProcessId);
        if full.is_null() {
            Ok(Process(Handle(pi.hProcess)))
        } else {
            CloseHandle(pi.hProcess);
            Ok(Process(Handle(full)))
        }
    }
}

/// Ends this process when the process `pid` ends, so a helper never outlives the service that started it, even when
/// the job object could not be used.
pub fn exit_when_process_ends(pid: u32) {
    // SAFETY: a failed open means the parent is already gone, which is the signal to exit.
    let parent = unsafe { OpenProcess(0x0010_0000 /* SYNCHRONIZE */, 0, pid) };
    if parent.is_null() {
        std::process::exit(0);
    }
    let parent = Handle(parent);
    std::thread::spawn(move || {
        let parent = parent; // capture the whole Send wrapper, not its raw field
        // SAFETY: valid handle owned by this thread.
        unsafe { WaitForSingleObject(parent.0, 0xFFFF_FFFF) };
        std::process::exit(0);
    });
}

// ---- the SCM entry point --------------------------------------------------------------------------------------

/// What the service control manager asks of a running service.
pub enum Control {
    Stop,
    /// A `WTS_*` event code and the session it is about.
    Session(u32, u32),
}

type Entry = fn(std::sync::mpsc::Receiver<Control>) -> io::Result<()>;

static ENTRY: std::sync::OnceLock<Entry> = std::sync::OnceLock::new();
static SENDER: std::sync::OnceLock<std::sync::Mutex<std::sync::mpsc::Sender<Control>>> = std::sync::OnceLock::new();
static STATUS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn report(state: u32, accepted: u32, exit_code: u32) {
    let handle = STATUS.load(std::sync::atomic::Ordering::Relaxed) as *mut core::ffi::c_void;
    if handle.is_null() {
        return;
    }
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: accepted,
        dwWin32ExitCode: exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: if state == SERVICE_RUNNING || state == SERVICE_STOPPED { 0 } else { 10_000 },
    };
    // SAFETY: the handle came from RegisterServiceCtrlHandlerExW and `status` is fully initialised.
    unsafe { SetServiceStatus(handle, &status) };
}

unsafe extern "system" fn handler(control: u32, event_type: u32, event_data: *mut core::ffi::c_void, _: *mut core::ffi::c_void) -> u32 {
    let send = |c| {
        if let Some(tx) = SENDER.get() {
            let _ = tx.lock().map(|tx| tx.send(c));
        }
    };
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            report(SERVICE_STOP_PENDING, 0, 0);
            send(Control::Stop);
            0
        }
        SERVICE_CONTROL_SESSIONCHANGE if !event_data.is_null() => {
            // SAFETY: for this control the SCM passes a WTSSESSION_NOTIFICATION.
            let session = unsafe { (*(event_data as *const WTSSESSION_NOTIFICATION)).dwSessionId };
            send(Control::Session(event_type, session));
            0
        }
        SERVICE_CONTROL_INTERROGATE => 0,
        _ => 120, // ERROR_CALL_NOT_IMPLEMENTED
    }
}

unsafe extern "system" fn service_main(_: u32, _: *mut windows_sys::core::PWSTR) {
    let (tx, rx) = std::sync::mpsc::channel();
    let _ = SENDER.set(std::sync::Mutex::new(tx));
    let name = wide(SERVICE_NAME);
    // SAFETY: valid NUL-terminated name and a handler with the required signature.
    let handle = unsafe { RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(handler), null()) };
    if handle.is_null() {
        return;
    }
    STATUS.store(handle as usize, std::sync::atomic::Ordering::Relaxed);
    report(SERVICE_START_PENDING, 0, 0);
    report(SERVICE_RUNNING, SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_SESSIONCHANGE, 0);
    let result = ENTRY.get().map_or(Err(io::Error::other("no service entry")), |entry| entry(rx));
    report(SERVICE_STOPPED, 0, u32::from(result.is_err()));
}

/// Hands this process to the service control manager until the service stops. Fails at once when the process was
/// not started by the SCM.
pub fn dispatch(entry: Entry) -> io::Result<()> {
    let _ = ENTRY.set(entry);
    let mut name = wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW { lpServiceName: name.as_mut_ptr(), lpServiceProc: Some(service_main) },
        SERVICE_TABLE_ENTRYW { lpServiceName: null_mut(), lpServiceProc: None },
    ];
    // SAFETY: the table is terminated by a null entry and outlives the call, which blocks until the service ends.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 { Err(last()) } else { Ok(()) }
}
