//! `term-cli service ...`: runs the ssh server and the screen agent as a LocalSystem Windows service, so a login
//! works at the lock screen and after an RDP window closes. See `docs/SERVICE-DESIGN.md`.
//!
//! The service serves the desktop tunnel only. Shells, `exec` and sftp need the owner's logon token to run as the
//! owner, which the service does not have, and running them as SYSTEM is never acceptable, so they are refused.

use std::path::PathBuf;

use anyhow::{Result, anyhow, bail};
use clap::Parser;

use crate::Env;


#[derive(Parser, Debug)]
#[command(no_binary_name = true, disable_help_flag = true, disable_version_flag = true)]
struct InstallArgs {
    /// the one account that may log in, as `name` or `DOMAIN\name`
    #[arg(long)]
    owner: String,
    #[arg(long, default_value_t = 2222)]
    port: u16,
    #[arg(long, default_value_t = 7001)]
    agent_port: u16,
    /// the first line of this file is a separate password for the desktop tunnel, kept only as a salted hash
    #[arg(long, conflicts_with_all = ["password_stdin", "windows_password"])]
    password_file: Option<PathBuf>,
    /// like --password-file, but the line comes from stdin, so it never touches the disk
    #[arg(long, conflicts_with = "windows_password")]
    password_stdin: bool,
    /// forget a separate password set earlier and check the Windows password again
    #[arg(long)]
    windows_password: bool,
}

#[derive(Parser, Debug)]
#[command(no_binary_name = true, disable_help_flag = true, disable_version_flag = true)]
struct RunArgs {
    /// run in the foreground as the current user instead of under the service control manager
    #[arg(long)]
    console: bool,
    #[arg(long)]
    owner: Option<String>,
    #[arg(long, default_value_t = 2222)]
    port: u16,
    #[arg(long, default_value_t = 7001)]
    agent_port: u16,
    #[arg(long)]
    password_file: Option<PathBuf>,
}

fn parse<T: Parser>(args: &[String]) -> Result<T> {
    T::try_parse_from(args).map_err(|e| anyhow!("{}", e.render().to_string().trim_end()))
}

/// An owner name has to be something `LogonUserW` can take and the registry can hold: no control characters.
fn valid_owner(owner: &str) -> bool {
    !owner.trim().is_empty() && owner.len() <= 256 && !owner.chars().any(char::is_control)
}

fn read_password(path: &std::path::Path) -> Result<String> {
    let text = std::fs::read_to_string(path).map_err(|e| anyhow!("{}: {e}", path.display()))?;
    first_line(&text).ok_or_else(|| anyhow!("{} has no password on its first line", path.display()))
}

#[cfg_attr(not(windows), allow(dead_code))]
fn first_line(text: &str) -> Option<String> {
    text.lines().next().filter(|l| !l.is_empty()).map(str::to_owned)
}

/// Whether two owner names mean the same account: Windows ignores case, and a bare name is a local account.
#[cfg_attr(not(windows), allow(dead_code))]
fn same_owner(a: &str, b: &str) -> bool {
    let bare = |s: &str| s.trim().trim_start_matches(".\\").to_lowercase();
    bare(a) == bare(b)
}

const USAGE: &str = "usage: term-cli service install --owner USER [--port N] [--agent-port N] [--password-file PATH|--password-stdin|--windows-password]\n       \
    term-cli service uninstall|start|stop|status|config\n       \
    term-cli service run [--console --owner USER [--port N] [--agent-port N] [--password-file PATH]]";

pub fn service(env: &mut Env, args: &[String]) -> Result<()> {
    let Some((sub, rest)) = args.split_first() else { bail!(USAGE) };
    imp::dispatch(env, sub, rest)
}

#[cfg(not(windows))]
mod imp {
    use super::*;

    pub fn dispatch(_: &mut Env, _: &str, _: &[String]) -> Result<()> {
        bail!("the service runs only on Windows")
    }
}

#[cfg(windows)]
mod imp {
    use std::os::windows::io::AsRawHandle;
    use std::process::{Child, Command};
    use std::sync::Arc;
    use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
    use std::time::{Duration, Instant};

    use term_session::log::line;
    use term_sshd::service::{DEFAULT_DESKTOP, Debounce, PasswordHash, SessionEvent, react};
    use term_sshd::{Account, Authenticator, Config};

    use super::*;
    use crate::winsvc::{self, Control, Job, Key, NO_SESSION, State};

    const FIREWALL_RULE: &str = "SumunjangTerm-SSH";

    /// What the service needs to run, from the registry (service) or the command line (console).
    struct Settings {
        owner: String,
        port: u16,
        agent_port: u16,
        hash: Option<Vec<u8>>,
        host_key: PathBuf,
        pipe: String,
        as_service: bool,
    }

    pub fn dispatch(env: &mut Env, sub: &str, rest: &[String]) -> Result<()> {
        match sub {
            "status" => status(env),
            "config" => config(env),
            "install" => install(env, parse(rest)?),
            "uninstall" => uninstall(),
            "start" => elevated().and_then(|()| Ok(winsvc::start()?)),
            "stop" => elevated().and_then(|()| Ok(winsvc::stop()?)),
            "run" => run(env, parse(rest)?),
            _ => bail!(USAGE),
        }
    }

    fn elevated() -> Result<()> {
        if winsvc::is_elevated() {
            Ok(())
        } else {
            bail!("this needs an elevated prompt: run it as Administrator")
        }
    }

    /// `not-installed` exits 1, `stopped` 2, `running` 0: the contract the app's service check relied on.
    fn status(env: &mut Env) -> Result<()> {
        let (text, code) = match winsvc::state()? {
            State::NotInstalled => ("not-installed", 1),
            State::Stopped => ("stopped", 2),
            State::Running => ("running", 0),
        };
        writeln!(env.stdout, "{text}")?;
        env.stdout.flush()?;
        std::process::exit(code)
    }

    /// The registered settings as one JSON line, without the password hash. The key is readable by administrators only.
    fn config(env: &mut Env) -> Result<()> {
        let s = registry_settings()?;
        // Public: viewers check it before a login without a password. Empty until the service has run once.
        let host_key = term_sshd::public_host_key(&s.host_key)?.unwrap_or_default();
        let shown = serde_json::json!({ "owner": s.owner, "port": s.port, "has_password": s.hash.is_some(), "host_key": host_key });
        writeln!(env.stdout, "{shown}")?;
        Ok(())
    }

    /// The service binds only after `install` has returned, so a taken port would look like success. The port this
    /// service is already registered on is not checked: it may hold it itself, and an update must not stop half way.
    fn check_port(port: u16) -> Result<()> {
        let ours = winsvc::state()? != State::NotInstalled && registry_settings().is_ok_and(|s| s.port == port);
        if ours {
            return Ok(());
        }
        std::net::TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, port))
            .map(drop)
            .map_err(|e| anyhow!("port {port} is not free: {e}"))
    }

    fn netsh(args: &[&str]) -> Result<bool> {
        Ok(Command::new("netsh").args(args).output()?.status.success())
    }

    fn firewall_remove() -> Result<()> {
        // A missing rule makes netsh fail; that is the state we want.
        netsh(&["advfirewall", "firewall", "delete", "rule", &format!("name={FIREWALL_RULE}")])?;
        Ok(())
    }

    fn firewall_open(port: u16) -> Result<()> {
        firewall_remove()?;
        let ok = netsh(&[
            "advfirewall", "firewall", "add", "rule", &format!("name={FIREWALL_RULE}"), "dir=in", "action=allow",
            "protocol=TCP", &format!("localport={port}"),
        ])?;
        if !ok {
            bail!("could not add the firewall rule for port {port}");
        }
        Ok(())
    }

    fn install(env: &Env, a: InstallArgs) -> Result<()> {
        elevated()?;
        if !valid_owner(&a.owner) {
            bail!("--owner must be a user name");
        }
        if a.port == 0 || a.agent_port == 0 {
            bail!("ports run from 1 to 65535");
        }
        let password = match &a.password_file {
            Some(path) => Some(read_password(path)?),
            None if a.password_stdin => {
                let mut text = String::new();
                std::io::stdin().read_line(&mut text)?;
                Some(first_line(&text).ok_or_else(|| anyhow!("there is no password on stdin"))?)
            }
            None => None,
        };
        let hash = match &password {
            Some(p) => Some(PasswordHash::new(p).map_err(|e| anyhow!(e))?.to_bytes()),
            None => None,
        };
        check_port(a.port)?;
        // Installing again (an update, a new port) keeps a dedicated password set earlier. Dropping it would leave a
        // PC whose account has no Windows password reachable by nobody, since blank passwords are refused.
        let kept = if hash.is_some() || a.windows_password {
            None
        } else {
            let old = Key::open().ok();
            let kept = old.as_ref().and_then(|k| k.get_bytes("PasswordHash").ok()).filter(|h| !h.is_empty());
            // The old password was given out for the old account; it must not open another one.
            if kept.is_some() && old.and_then(|k| k.get_str("Owner").ok()).is_some_and(|o| !same_owner(&o, &a.owner)) {
                bail!("the account changed: give a new password or --windows-password");
            }
            kept
        };
        let key = Key::create()?;
        key.set_str("Owner", a.owner.trim())?;
        key.set_dword("Port", a.port.into())?;
        key.set_dword("AgentPort", a.agent_port.into())?;
        // An empty value means "check the Windows password".
        let stored = hash.or(kept);
        if stored.is_some() && password.is_none() {
            line("service", "kept the dedicated password set earlier");
        }
        key.set_bytes("PasswordHash", stored.as_deref().unwrap_or(&[]))?;
        // Keep this PC's identity: the service's own key file would otherwise differ from the one clients already
        // trust, and every saved host would fail with a host key mismatch.
        let service_key = service_data_dir()?.join("sshd_host_key");
        if term_sshd::import_host_key(&env.dir.join("sshd_host_key"), &service_key)? {
            line("service", "adopted this account's ssh host key");
        }
        // A running service keeps the old settings and the old exe; it starts again below with the new ones.
        winsvc::stop()?;
        let exe = std::env::current_exe()?;
        winsvc::install(&format!("\"{}\" service run", exe.display()), "Sumunjang Term SSH and remote desktop")?;
        firewall_open(a.port)?;
        winsvc::start()?;
        line("service", format!("installed for {:?} on port {}", a.owner.trim(), a.port));
        Ok(())
    }

    fn uninstall() -> Result<()> {
        elevated()?;
        winsvc::stop()?;
        winsvc::uninstall()?;
        firewall_remove()?;
        winsvc::delete_key()?;
        Ok(())
    }

    /// Where the service keeps its host key, created if missing.
    fn service_data_dir() -> Result<PathBuf> {
        let dir = PathBuf::from(std::env::var_os("ProgramData").ok_or_else(|| anyhow!("no ProgramData folder"))?).join("SumunjangTerm");
        std::fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    fn registry_settings() -> Result<Settings> {
        let key = Key::open().map_err(|e| anyhow!("the service is not configured (run `service install`): {e}"))?;
        let port = |name| -> Result<u16> {
            u16::try_from(key.get_dword(name)?).ok().filter(|&p| p != 0).ok_or_else(|| anyhow!("{name} is not a port"))
        };
        let dir = service_data_dir()?;
        let hash = key.get_bytes("PasswordHash")?;
        Ok(Settings {
            owner: key.get_str("Owner")?,
            port: port("Port")?,
            agent_port: port("AgentPort")?,
            hash: (!hash.is_empty()).then_some(hash),
            host_key: dir.join("sshd_host_key"),
            pipe: term_sshd::service::random_pipe_name(),
            as_service: true,
        })
    }

    fn run(env: &mut Env, a: RunArgs) -> Result<()> {
        if !a.console {
            // The service runs as SYSTEM, whose own log folder nobody can read: log where an administrator will look.
            let dir = service_data_dir()?;
            // SAFETY: this is the start of the process, before the service dispatcher or any thread exists.
            unsafe { std::env::set_var("SUMUNJANG_TERM_LOG", dir.join("service.log")) };
            return winsvc::dispatch(|rx| supervise(registry_settings().map_err(std::io::Error::other)?, rx).map_err(std::io::Error::other))
                .map_err(|e| anyhow!("not started by the service manager (use --console to test): {e}"));
        }
        let owner = a.owner.filter(|o| valid_owner(o)).ok_or_else(|| anyhow!("--console needs --owner USER"))?;
        let hash = match &a.password_file {
            Some(path) => Some(PasswordHash::new(&read_password(path)?).map_err(|e| anyhow!(e))?.to_bytes()),
            None => None,
        };
        let settings = Settings {
            owner,
            port: a.port,
            agent_port: a.agent_port,
            hash,
            host_key: env.dir.join("sshd_host_key"),
            pipe: term_sshd::service::random_pipe_name(),
            as_service: false,
        };
        // The sender stays alive so the supervisor runs until the process is killed; the job takes the helper along.
        let (_keep, rx) = mpsc::channel();
        supervise(settings, rx)
    }

    /// A capture helper and the session it was started for.
    struct Helper {
        process: Running,
        session: u32,
    }

    enum Running {
        System(winsvc::Process),
        User(Child),
    }

    impl Helper {
        /// The exit code once the helper has ended.
        fn exited(&mut self) -> Option<String> {
            match &mut self.process {
                Running::System(p) => p.exit_code().map(|c| format!("code {c:#x}")),
                Running::User(c) => c.try_wait().map_or(Some("unknown".into()), |s| s.map(|s| s.to_string())),
            }
        }

        fn kill(&mut self) {
            match &mut self.process {
                Running::System(p) => p.kill(),
                Running::User(c) => {
                    let _ = c.kill();
                }
            }
        }
    }

    fn start_helper(s: &Settings, job: &Job) -> Result<Helper> {
        let exe = std::env::current_exe()?;
        if s.as_service {
            let session = winsvc::console_session();
            if session == NO_SESSION {
                bail!("there is no console session yet");
            }
            let command = format!("\"{}\" agent --helper --pipe {} --parent {}", exe.display(), s.pipe, std::process::id());
            let process = winsvc::spawn_in_session(&command, DEFAULT_DESKTOP, session).map_err(|e| anyhow!("CreateProcessAsUser in session {session}: {e}"))?;
            // The helper also ends when this process does (--parent), so a refused job is not fatal.
            if let Err(e) = job.adopt(process.raw()) {
                line("service", format!("the helper is not in the job object: {e}"));
            }
            Ok(Helper { process: Running::System(process), session })
        } else {
            let child = Command::new(exe).args(["agent", "--helper", "--pipe", &s.pipe, "--as-user"]).spawn()?;
            job.adopt(child.as_raw_handle())?;
            Ok(Helper { process: Running::User(child), session: winsvc::console_session() })
        }
    }

    fn tscon(session: u32) {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let result = Command::new(format!(r"{root}\System32\tscon.exe")).arg(session.to_string()).arg("/dest:console").status();
        line("service", format!("tscon {session} /dest:console: {result:?}"));
    }

    fn supervise(s: Settings, rx: Receiver<Control>) -> Result<()> {
        let owner = Account::parse(&s.owner);
        let auth: Arc<dyn Authenticator> = match &s.hash {
            Some(bytes) => Arc::new(PasswordHash::from_bytes(bytes).ok_or_else(|| anyhow!("the stored password hash is damaged"))?),
            None => Arc::new(term_sshd::Logon),
        };
        let config = Config {
            port: s.port,
            agent_port: s.agent_port,
            host_key_path: s.host_key.clone(),
            password: None,
            agent_pipe: Some(s.pipe.clone()),
            // Shells, commands and sftp run as the owner in their Windows session, never as SYSTEM.
            programs: term_sshd::Programs::OwnerSession { helper: std::env::current_exe()? },
            // The console run is a test without the mesh agent's trust: keys stay refused there.
            keys: s.as_service.then(|| Arc::new(crate::agent_ipc::AgentGate) as Arc<dyn term_sshd::keylogin::KeyGate>),
        };
        let (died, died_rx) = mpsc::channel::<String>();
        std::thread::spawn(move || {
            let ended = tokio::runtime::Builder::new_multi_thread().enable_all().build().map_err(|e| e.to_string()).and_then(|rt| -> Result<(), String> {
                rt.block_on(async {
                    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::UNSPECIFIED, config.port))
                        .await
                        .map_err(|e| format!("cannot listen on port {}: {e}", config.port))?;
                    match term_sshd::serve(listener, &config, owner, auth).await {
                        Ok(never) => match never {},
                        Err(e) => Err(e.to_string()),
                    }
                })
            });
            let _ = died.send(ended.err().unwrap_or_default());
        });
        line("service", format!("started for {:?}, helper pipe {}", s.owner, s.pipe));
        std::thread::spawn(term_remote::win::serve_sas);

        let job = Job::new()?;
        let mut helper: Option<Helper> = None;
        let mut debounce = Debounce::default();
        let mut retry_at = Instant::now();
        loop {
            match rx.recv_timeout(Duration::from_millis(500)) {
                Ok(Control::Stop) | Err(RecvTimeoutError::Disconnected) => break,
                Ok(Control::Session(code, id)) => {
                    let event = SessionEvent::from_code(code);
                    let console = winsvc::console_session();
                    // The disconnect event itself says the state; it is checked again when the debounce fires.
                    let disconnected = event == SessionEvent::RemoteDisconnect || winsvc::session_disconnected(id);
                    let reaction = react(event, id, console, helper.as_ref().map(|h| h.session), disconnected);
                    line("service", format!("session {id}: {event:?}, console {console}, {reaction:?}"));
                    if reaction.restart_helper {
                        if let Some(mut h) = helper.take() {
                            h.kill();
                        }
                        retry_at = Instant::now();
                    }
                    if let Some(session) = reaction.tscon {
                        debounce.request(session, Instant::now());
                    }
                    if event == SessionEvent::RemoteConnect {
                        debounce.cancel(id);
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
            }
            if let Ok(reason) = died_rx.try_recv() {
                bail!("the ssh server stopped: {reason}");
            }
            let now = Instant::now();
            if let Some(how) = helper.as_mut().and_then(Helper::exited) {
                line("service", format!("the capture helper exited ({how})"));
                helper = None;
                retry_at = now + Duration::from_secs(2);
            }
            if helper.is_none() && now >= retry_at {
                match start_helper(&s, &job) {
                    Ok(h) => {
                        line("service", format!("capture helper started in session {}", h.session));
                        helper = Some(h);
                    }
                    Err(e) => {
                        line("service", format!("cannot start the capture helper: {e}"));
                        retry_at = now + Duration::from_secs(5);
                    }
                }
            }
            if let Some(session) = debounce.due(now)
                && session != winsvc::console_session()
                && winsvc::session_disconnected(session)
            {
                tscon(session);
            }
        }
        line("service", "stopping");
        if let Some(mut h) = helper {
            h.kill();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &[&str]) -> Vec<String> {
        s.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn install_needs_an_owner_and_has_defaults() {
        assert!(parse::<InstallArgs>(&args(&[])).is_err());
        let a = parse::<InstallArgs>(&args(&["--owner", r"PC\me"])).unwrap();
        assert_eq!((a.port, a.agent_port), (2222, 7001));
        assert!(a.password_file.is_none());
        assert!(parse::<InstallArgs>(&args(&["--owner", "me", "--port", "70000"])).is_err());
        assert!(parse::<InstallArgs>(&args(&["--owner", "me", "--password-stdin"])).unwrap().password_stdin);
        assert!(parse::<InstallArgs>(&args(&["--owner", "me", "--password-stdin", "--windows-password"])).is_err());
        assert!(parse::<InstallArgs>(&args(&["--owner", "me", "--password-file", "x", "--windows-password"])).is_err());
    }

    #[test]
    fn run_console_is_off_by_default() {
        assert!(!parse::<RunArgs>(&args(&[])).unwrap().console);
        assert!(parse::<RunArgs>(&args(&["--console", "--owner", "me"])).unwrap().console);
    }

    #[test]
    fn owners_are_plain_names() {
        assert!(valid_owner("me") && valid_owner(r"PC\me"));
        assert!(!valid_owner("") && !valid_owner("  ") && !valid_owner("a\nb"));
    }

    #[test]
    fn owners_compare_like_windows_does() {
        assert!(same_owner(r"PC\Me", r"pc\me") && same_owner(r".\me", "ME"));
        assert!(!same_owner(r"PC\me", r"PC\you") && !same_owner(r"CORP\me", "me"));
    }

    #[test]
    fn the_password_comes_from_the_first_line_only() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("pw");
        std::fs::write(&f, "hunter2hunter2\nsecond\n").unwrap();
        assert_eq!(read_password(&f).unwrap(), "hunter2hunter2");
        std::fs::write(&f, "\n").unwrap();
        assert!(read_password(&f).is_err());
    }
}
