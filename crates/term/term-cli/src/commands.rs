use anyhow::{Result, anyhow, bail};
use clap::Parser;
use term_model::{Conn, Kind, Node, Protocol};

use crate::{Env, usage_error};

/// Splits `user@host[:port]`. The user and port may be empty.
pub(crate) fn parse_target(s: &str) -> Result<(String, String, i64)> {
    let (user, rest) = match s.rfind('@') {
        Some(i) => (&s[..i], &s[i + 1..]),
        None => ("", s),
    };
    let (host, port) = match split_host_port(rest) {
        Some((h, p)) => (h, p.parse::<i64>().map_err(|_| anyhow!("bad port {p:?}"))?),
        None => (rest, 0),
    };
    if host.is_empty() {
        bail!("host is required");
    }
    Ok((user.to_owned(), host.to_owned(), port))
}

/// Only `host:port` and `[v6]:port` split; anything else is a bare host.
fn split_host_port(s: &str) -> Option<(&str, &str)> {
    let i = s.rfind(':')?;
    let (host, host_end) = if let Some(inner) = s.strip_prefix('[') {
        let end = inner.find(']')? + 1;
        if end + 1 != i {
            return None;
        }
        (&s[1..end], end + 1)
    } else {
        let host = &s[..i];
        if host.contains(':') {
            return None;
        }
        (host, i)
    };
    let from = if s.starts_with('[') { 1 } else { 0 };
    if s[from..].contains('[') || s[host_end..].contains(']') {
        return None;
    }
    Some((host, &s[i + 1..]))
}

pub fn list(env: &mut Env, _args: &[String]) -> Result<()> {
    let mut s = env.open_store()?;
    s.root.sort_children();
    let mut lines = Vec::new();
    s.root.walk(&mut |path, n| {
        let mut line = format!("{}{}", "  ".repeat(path.len()), n.name);
        match (&n.kind, &n.conn) {
            (Kind::Session, Some(c)) => {
                let at = if c.user.is_empty() {
                    c.host.clone()
                } else {
                    format!("{}@{}", c.user, c.host)
                };
                line += &format!("  {}://{}:{}", c.protocol, at, c.effective_port());
            }
            _ => line.push('/'),
        }
        lines.push(format!("{:<16} {line}", n.id));
    });
    for l in lines {
        writeln!(env.stdout, "{l}")?;
    }
    Ok(())
}

/// The CLI takes single-dash flags such as `-parent`; clap only knows `--parent`.
const ADD_FLAGS: [&str; 6] = ["parent", "folder", "protocol", "port", "user", "key"];

#[derive(Parser)]
#[command(
    no_binary_name = true,
    disable_help_flag = true,
    disable_version_flag = true
)]
struct AddArgs {
    /// id of the parent folder
    #[arg(long, default_value = "root")]
    parent: String,
    /// create a folder
    #[arg(long)]
    folder: bool,
    /// ssh, sftp, ftp, rdp or vnc
    #[arg(long, default_value = "ssh")]
    protocol: String,
    /// port, default per protocol
    #[arg(long, default_value_t = 0, allow_hyphen_values = true)]
    port: i64,
    #[arg(long, default_value = "")]
    user: String,
    /// private key file
    #[arg(long, default_value = "")]
    key: String,
    rest: Vec<String>,
}

pub(crate) fn double_dash_known_flags(args: &[String], flags: &[&str]) -> Vec<String> {
    let mut after_terminator = false;
    args.iter()
        .map(|a| {
            if after_terminator || a == "--" {
                after_terminator = true;
                return a.clone();
            }
            let name = a.strip_prefix('-').and_then(|r| r.split('=').next());
            match name {
                Some(n) if flags.contains(&n) => format!("-{a}"),
                _ => a.clone(),
            }
        })
        .collect()
}

pub fn add(env: &mut Env, args: &[String]) -> Result<()> {
    let a = AddArgs::try_parse_from(double_dash_known_flags(args, &ADD_FLAGS))
        .map_err(|e| anyhow!("{}", e.render().to_string().trim_end()))?;
    let rest = &a.rest;
    if rest.is_empty() || rest.len() > 2 || (a.folder && rest.len() != 1) {
        return Err(usage_error());
    }
    let mut node = Node {
        id: String::new(),
        name: rest[0].clone(),
        kind: Kind::Folder,
        note: String::new(),
        color: String::new(),
        conn: None,
        children: vec![],
    };
    if !a.folder {
        let Some(target) = rest.get(1) else {
            bail!("a session needs user@host[:port] after the name");
        };
        let (mut user, host, mut port) = parse_target(target)?;
        if user.is_empty() {
            user = a.user;
        }
        if port == 0 {
            port = a.port;
        }
        node.kind = Kind::Session;
        node.conn = Some(Conn {
            protocol: a.protocol.parse::<Protocol>()?,
            host,
            port,
            user,
            key_file: a.key,
            options: Default::default(),
        });
    }
    let mut s = env.open_store()?;
    let id = s.add(&a.parent, node)?;
    s.save()?;
    writeln!(env.stdout, "{id}")?;
    Ok(())
}

pub fn remove(env: &mut Env, args: &[String]) -> Result<()> {
    let [id] = args else {
        return Err(usage_error());
    };
    let mut s = env.open_store()?;
    s.remove(id)?;
    s.save()?;
    Ok(())
}

pub fn export(env: &mut Env, args: &[String]) -> Result<()> {
    let [path] = args else {
        return Err(usage_error());
    };
    env.open_store()?.export(path)?;
    Ok(())
}

pub fn import(env: &mut Env, args: &[String]) -> Result<()> {
    let (path, folder) = match args {
        [path] => (path, "Imported"),
        [path, folder] => (path, folder.as_str()),
        _ => return Err(usage_error()),
    };
    let mut s = env.open_store()?;
    s.import(path, folder)?;
    s.save()?;
    Ok(())
}

/// Shares this machine's screen with one viewer at a time. Without arguments it talks over stdin and stdout, which
/// is how Sumunjang starts it through SSH, so nothing but protocol bytes may reach stdout. With `--listen PORT` it
/// instead waits on that loopback port, for an agent that stays running on the desktop of a signed-in user; SSH
/// then forwards to the port. Windows asks for the signed-in desktop either way: a service or an SSH logon session
/// cannot capture the screen.
pub fn agent(_env: &mut Env, args: &[String]) -> Result<()> {
    if let [helper, pipe_flag, name, rest @ ..] = args {
        let (as_user, parent) = match rest {
            [] => (false, None),
            [flag] if flag == "--as-user" => (true, None),
            [flag, pid] if flag == "--parent" => (false, Some(pid.parse::<u32>().map_err(|_| anyhow!("--parent needs a process id"))?)),
            _ => bail!("usage: term-cli agent --helper --pipe NAME [--as-user | --parent PID]"),
        };
        if helper == "--helper" && pipe_flag == "--pipe" {
            #[cfg(windows)]
            {
                if let Some(pid) = parent {
                    crate::winsvc::exit_when_process_ends(pid);
                }
                let ended = crate::helper::run(name, !as_user);
                // The helper has no console: whatever stopped it has to reach the log.
                if let Err(e) = &ended {
                    term_session::log::line("agent", format!("helper stopped: {e:#}"));
                }
                return ended;
            }
            #[cfg(not(windows))]
            {
                let _ = (name, as_user, parent);
                bail!("the remote desktop agent is only available on Windows")
            }
        }
    }
    let listen = match args {
        [] => None,
        [flag, port] if flag == "--listen" => Some(
            port.parse::<u16>()
                .ok()
                .filter(|&p| p != 0)
                .ok_or_else(|| anyhow!("--listen needs a port from 1 to 65535, not {port:?}"))?,
        ),
        _ => bail!("usage: term-cli agent [--listen PORT | --helper --pipe NAME [--as-user]]"),
    };
    #[cfg(windows)]
    {
        use term_remote::win::{GdiScreen, SendInputs};
        // About 30 frames a second at most; the viewer's acknowledgements hold it back on a slow link.
        let interval = std::time::Duration::from_millis(33);
        let Some(port) = listen else {
            term_remote::agent::run_updatable(GdiScreen::new(), SendInputs::default(), term_remote::win::WinClipboard::new(), std::io::stdin(), std::io::stdout(), interval, Box::new(crate::updater::ExeUpdater))?;
            return Ok(());
        };
        // Loopback only: reaching it takes a login on this machine or an SSH forward from a user who has one.
        let socket = std::net::TcpListener::bind(("127.0.0.1", port))?;
        // A newer viewer replaces the one before it: a viewer whose link died without a close would otherwise
        // hold the screen, and every later attempt would wait forever for a first frame.
        let mut current: Option<std::net::TcpStream> = None;
        term_session::log::line("agent", format!("listening on 127.0.0.1:{port}"));
        for viewer in socket.incoming() {
            let Ok(viewer) = viewer else { continue };
            term_session::log::line("agent", format!("viewer connected from {:?}", viewer.peer_addr()));
            let (Ok(reader), Ok(handle)) = (viewer.try_clone(), viewer.try_clone()) else { continue };
            if let Some(old) = current.replace(handle) {
                term_session::log::line("agent", "replacing the viewer before it");
                let _ = old.shutdown(std::net::Shutdown::Both);
            }
            // One viewer ending, however badly, must not end the agent.
            std::thread::spawn(move || {
                let ended = term_remote::agent::run_updatable(LoggedScreen::new(GdiScreen::new()), SendInputs::default(), term_remote::win::WinClipboard::new(), reader, viewer, interval, Box::new(crate::updater::ExeUpdater));
                term_session::log::line("agent", format!("viewer ended: {ended:?}"));
            });
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = listen;
        bail!("the remote desktop agent is only available on Windows")
    }
}

#[derive(Parser)]
#[command(
    no_binary_name = true,
    disable_help_flag = true,
    disable_version_flag = true
)]
struct SshdArgs {
    #[arg(long, default_value_t = 2222)]
    port: u16,
    /// the only port a tunnel may reach, on 127.0.0.1: the screen-sharing agent
    #[arg(long, default_value_t = 7001)]
    agent_port: u16,
    /// read one line from stdin and accept it as the password instead of the Windows one
    #[arg(long)]
    password_stdin: bool,
}

/// An SSH server on every interface, so this PC is reachable without Windows' OpenSSH Server. Only the account
/// running it may log in. Runs until killed and writes diagnostics to stderr.
pub fn sshd(env: &mut Env, args: &[String]) -> Result<()> {
    let a = SshdArgs::try_parse_from(args)
        .map_err(|e| anyhow!("{}", e.render().to_string().trim_end()))?;
    let config = term_sshd::Config {
        port: a.port,
        agent_port: a.agent_port,
        host_key_path: env.dir.join("sshd_host_key"),
        agent_pipe: None,
        programs: term_sshd::Programs::Own,
        keys: None,
        password: if a.password_stdin {
            let mut line = String::new();
            std::io::stdin().read_line(&mut line)?;
            let password = line.trim_end_matches(['\r', '\n']).to_owned();
            if password.is_empty() {
                bail!("--password-stdin got no password");
            }
            Some(password)
        } else {
            None
        },
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    match runtime.block_on(term_sshd::run(config))? {}
}

/// Serves sftp over stdin and stdout in this account's home folder. The SYSTEM service runs it as the owner for
/// an sftp request, so files are reached with the owner's rights and never as SYSTEM.
pub fn sftp_server(_: &mut Env, args: &[String]) -> Result<()> {
    if !args.is_empty() {
        bail!("usage: term-cli sftp-server");
    }
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    runtime.block_on(term_sshd::serve_sftp_stdio());
    Ok(())
}

/// Logs the first screen grab: a grab that starts and never finishes is a viewer stuck on "Connecting".
#[cfg(windows)]
pub(crate) struct LoggedScreen<S> {
    inner: S,
    grabbed: bool,
}

#[cfg(windows)]
impl<S> LoggedScreen<S> {
    pub(crate) fn new(inner: S) -> Self {
        LoggedScreen { inner, grabbed: false }
    }
}

#[cfg(windows)]
impl<S: term_remote::agent::Screen> term_remote::agent::Screen for LoggedScreen<S> {
    fn cursor(&mut self) -> Option<term_remote::agent::CursorState> {
        self.inner.cursor()
    }

    fn cursor_image(&mut self, shape: u64) -> Option<term_remote::wire::CursorImage> {
        self.inner.cursor_image(shape)
    }

    fn monitors(&mut self) -> (Vec<term_remote::wire::Monitor>, String) {
        self.inner.monitors()
    }

    fn select_monitor(&mut self, name: &str) {
        self.inner.select_monitor(name)
    }

    fn origin(&self) -> (i32, i32) {
        self.inner.origin()
    }

    fn grab(&mut self) -> std::io::Result<term_remote::agent::Capture> {
        if self.grabbed {
            return self.inner.grab();
        }
        term_session::log::line("agent", "first screen grab starting");
        let started = std::time::Instant::now();
        let result = self.inner.grab();
        match &result {
            Ok(c) => term_session::log::line("agent", format!("first screen grab done in {:?}: {}x{}", started.elapsed(), c.width, c.height)),
            Err(e) => term_session::log::line("agent", format!("first screen grab failed after {:?}: {e}", started.elapsed())),
        }
        self.grabbed = true;
        result
    }
}

/// JSON lines on the process's stdin and stdout until stdin closes. Arguments are ignored.
pub fn serve(env: &mut Env, _args: &[String]) -> Result<()> {
    let store = env.open_store()?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(term_serve::run(
        tokio::io::stdin(),
        tokio::io::stdout(),
        term_serve::table(),
        store,
        env.registry(),
    ))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(s: &str) -> Result<(String, String, i64), String> {
        parse_target(s).map_err(|e| e.to_string())
    }

    #[test]
    fn parse_target_matches_go() {
        let ok = |u: &str, h: &str, p| Ok((u.to_owned(), h.to_owned(), p));
        assert_eq!(t("host"), ok("", "host", 0));
        assert_eq!(t("ops@host"), ok("ops", "host", 0));
        assert_eq!(t("ops@host:2222"), ok("ops", "host", 2222));
        assert_eq!(t("a@b@host:22"), ok("a@b", "host", 22));
        assert_eq!(t("[::1]:22"), ok("", "::1", 22));
        assert_eq!(t("[::1]"), ok("", "[::1]", 0));
        assert_eq!(t("a:b:c"), ok("", "a:b:c", 0));
        assert_eq!(t("host:"), Err(r#"bad port """#.into()));
        assert_eq!(t("host:x"), Err(r#"bad port "x""#.into()));
        assert_eq!(t("host:-5"), ok("", "host", -5));
        assert_eq!(t("ops@"), Err("host is required".into()));
        assert_eq!(t(":22"), Err("host is required".into()));
        assert_eq!(t(""), Err("host is required".into()));
    }

    #[test]
    fn single_dash_flags_reach_clap() {
        let args: Vec<String> = ["-parent=x", "-port", "-5", "-key", "k", "n", "--", "-user"]
            .map(String::from)
            .into();
        assert_eq!(
            double_dash_known_flags(&args, &ADD_FLAGS),
            [
                "--parent=x",
                "--port",
                "-5",
                "--key",
                "k",
                "n",
                "--",
                "-user"
            ]
        );
    }
}

/// `clip-files OUTFILE`: writes the paths of the files copied in Explorer. The agent runs this as the signed-in user,
/// because only that user can open what Explorer put on the clipboard.
pub fn clip_files(_env: &mut Env, args: &[String]) -> Result<()> {
    let [out] = args else { bail!("usage: term-cli clip-files OUTFILE") };
    #[cfg(windows)]
    {
        term_remote::win::write_clipboard_files(std::path::Path::new(out))?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = out;
        bail!("clip-files is only available on Windows")
    }
}
