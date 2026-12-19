//! `term-cli ssh`: a saved node or `user@host[:port]` wired to the local terminal.

use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use clap::Parser;
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::terminal;
use term_model::{Conn, Kind, Protocol};
use term_session::{Creds, OpenError, Size, Stream};
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;

use crate::commands::{double_dash_known_flags, parse_target};
use crate::{Env, usage_error};

#[derive(Parser)]
#[command(
    no_binary_name = true,
    disable_help_flag = true,
    disable_version_flag = true
)]
struct ConnectArgs {
    /// password; prompted when omitted
    #[arg(long, default_value = "")]
    pw: String,
    /// private key file
    #[arg(long = "i", default_value = "")]
    key: String,
    target: Vec<String>,
}

/// The connection and credentials `ssh` and `sftp` take from their arguments, prompting for a
/// password when there is neither one nor a key file.
pub(crate) fn connection_args(
    env: &Env,
    args: &[String],
    protocol: Protocol,
) -> Result<(Conn, Creds)> {
    let a = ConnectArgs::try_parse_from(double_dash_known_flags(args, &["pw", "i"]))
        .map_err(|e| anyhow!("{}", e.render().to_string().trim_end()))?;
    let [target] = a.target.as_slice() else {
        return Err(usage_error());
    };
    let mut conn = resolve(env, target, protocol)?;
    if !a.key.is_empty() {
        conn.key_file = a.key;
    }
    let mut creds = Creds {
        password: a.pw,
        passphrase: String::new(),
    };
    if creds.password.is_empty() && conn.key_file.is_empty() {
        creds.password = prompt_secret(&format!("{}@{} password: ", conn.user, conn.host))?;
    }
    Ok((conn, creds))
}

pub fn ssh(env: &mut Env, args: &[String]) -> Result<()> {
    let (conn, mut creds) = connection_args(env, args, Protocol::Ssh)?;
    let registry = env.registry();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let size = terminal_size();
        let stream = match registry.open(&conn, &creds, size).await {
            Err(OpenError::NeedsPassphrase { .. }) => {
                creds.passphrase = prompt_secret("key passphrase: ")?;
                registry.open(&conn, &creds, size).await
            }
            other => other,
        }?;
        attach(stream).await
    })
}

/// A saved session by name or id, else `user@host[:port]`, as a connection for `protocol`.
fn resolve(env: &Env, target: &str, protocol: Protocol) -> Result<Conn> {
    let store = env.open_store()?;
    let mut found = None;
    store.root.walk(&mut |_, n| {
        if found.is_none() && n.kind == Kind::Session && (n.name == target || n.id == target) {
            found = n.conn.clone();
        }
    });
    if let Some(mut c) = found {
        c.protocol = protocol;
        return Ok(c);
    }
    let (mut user, host, port) = parse_target(target)?;
    if user.is_empty() {
        user = local_user();
    }
    Ok(Conn {
        protocol,
        host,
        port,
        user,
        key_file: String::new(),
        options: Default::default(),
    })
}

/// The login name without a Windows domain prefix.
fn local_user() -> String {
    let name = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_default();
    match name.rfind('\\') {
        Some(i) => name[i + 1..].to_owned(),
        None => name,
    }
}

pub(crate) fn prompt_secret(label: &str) -> Result<String> {
    eprint!("{label}");
    io::stderr().flush()?;
    let secret = if io::stdin().is_terminal() {
        read_hidden()
    } else {
        // Through the shared stdin buffer, so bytes after the line still reach the session.
        let mut line = String::new();
        io::stdin().lock().read_line(&mut line)?;
        if line.is_empty() {
            Err(anyhow!("no password given; pass -pw or run in a terminal"))
        } else {
            Ok(line.trim_end_matches(['\r', '\n']).to_owned())
        }
    };
    eprintln!();
    secret
}

fn read_hidden() -> Result<String> {
    terminal::enable_raw_mode()?;
    let read = || -> Result<String> {
        let mut s = String::new();
        loop {
            let Event::Key(k) = event::read()? else {
                continue;
            };
            if k.kind != KeyEventKind::Press {
                continue;
            }
            match k.code {
                KeyCode::Enter => return Ok(s),
                KeyCode::Backspace => {
                    s.pop();
                }
                KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                    bail!("interrupted")
                }
                KeyCode::Char(c) => s.push(c),
                _ => {}
            }
        }
    };
    let secret = read();
    terminal::disable_raw_mode()?;
    secret
}

fn terminal_size() -> Size {
    match terminal::size() {
        Ok((cols, rows)) if cols > 0 && rows > 0 => Size {
            cols: cols.into(),
            rows: rows.into(),
        },
        _ => Size { cols: 80, rows: 24 },
    }
}

/// Wires the local terminal to `st` until the remote side ends.
async fn attach(st: Stream) -> Result<()> {
    let interactive = io::stdin().is_terminal();
    // crossterm would enter raw mode on piped stdin too, since it opens the console directly.
    let _console = console::Modes::enter(interactive)?;

    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(16);
    // A plain thread: a blocking stdin read cannot be cancelled, and the process exits under it.
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n @ 1..) = io::stdin().read(&mut buf) {
            if tx.blocking_send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    let control = st.control.clone();
    tokio::spawn(async move {
        while let Some(bytes) = rx.recv().await {
            if control.write(&bytes).await.is_err() {
                break;
            }
        }
    });
    if interactive {
        let control = st.control.clone();
        // Windows has no SIGWINCH, so poll for size changes.
        tokio::spawn(async move {
            let mut size = terminal_size();
            let mut tick = tokio::time::interval(Duration::from_millis(300));
            loop {
                tick.tick().await;
                let now = terminal_size();
                if now != size {
                    size = now;
                    let _ = control.resize(now).await;
                }
            }
        });
    }

    let mut out = console::Output::new();
    let mut output = st.output;
    let mut buf = vec![0u8; 32 * 1024];
    let copied = loop {
        match output.read(&mut buf).await {
            Ok(0) => break Ok(()),
            Ok(n) => out.write(&buf[..n])?,
            Err(e) => break Err(e.into()),
        }
    };
    st.control.close().await;
    copied
}

mod console {
    #[cfg(windows)]
    use std::io::IsTerminal;
    use std::io::{self, Write};

    /// Raw input when stdin is a console, escape sequence processing for output. Restored on drop.
    pub struct Modes {
        raw: bool,
        #[cfg(windows)]
        saved: Vec<(windows::Handle, u32)>,
    }

    impl Modes {
        pub fn enter(raw: bool) -> io::Result<Modes> {
            #[cfg(windows)]
            let saved = windows::save();
            if raw {
                crossterm::terminal::enable_raw_mode()?;
            }
            #[cfg(windows)]
            windows::enable_vt(raw);
            Ok(Modes {
                raw,
                #[cfg(windows)]
                saved,
            })
        }
    }

    impl Drop for Modes {
        fn drop(&mut self) {
            if self.raw {
                let _ = crossterm::terminal::disable_raw_mode();
            }
            #[cfg(windows)]
            windows::restore(&self.saved);
        }
    }

    /// Writes session output to stdout.
    pub struct Output {
        #[cfg(windows)]
        text: Option<super::ConsoleText>,
    }

    impl Output {
        pub fn new() -> Output {
            Output {
                #[cfg(windows)]
                text: io::stdout().is_terminal().then(super::ConsoleText::default),
            }
        }

        pub fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
            let mut out = io::stdout().lock();
            #[cfg(windows)]
            if let Some(text) = &mut self.text {
                out.write_all(text.feed(bytes).as_bytes())?;
                return out.flush();
            }
            out.write_all(bytes)?;
            out.flush()
        }
    }

    #[cfg(windows)]
    mod windows {
        use windows_sys::Win32::System::Console::{
            CONSOLE_MODE, ENABLE_VIRTUAL_TERMINAL_INPUT, ENABLE_VIRTUAL_TERMINAL_PROCESSING,
            GetConsoleMode, GetStdHandle, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetConsoleMode,
        };

        pub type Handle = windows_sys::Win32::Foundation::HANDLE;

        fn mode(h: Handle) -> Option<CONSOLE_MODE> {
            let mut m = 0;
            // SAFETY: `h` comes from GetStdHandle and `m` outlives the call.
            (unsafe { GetConsoleMode(h, &mut m) } != 0).then_some(m)
        }

        fn std_handles() -> [Handle; 2] {
            // SAFETY: GetStdHandle has no preconditions.
            unsafe {
                [
                    GetStdHandle(STD_INPUT_HANDLE),
                    GetStdHandle(STD_OUTPUT_HANDLE),
                ]
            }
        }

        pub fn save() -> Vec<(Handle, u32)> {
            std_handles()
                .into_iter()
                .filter_map(|h| mode(h).map(|m| (h, m)))
                .collect()
        }

        /// crossterm's raw mode leaves out VT input, so arrow and function keys would not arrive
        /// as escape sequences without it.
        pub fn enable_vt(raw: bool) {
            let [input, output] = std_handles();
            if let (true, Some(m)) = (raw, mode(input)) {
                // SAFETY: a console handle and a mode word.
                unsafe { SetConsoleMode(input, m | ENABLE_VIRTUAL_TERMINAL_INPUT) };
            }
            if let Some(m) = mode(output) {
                // SAFETY: as above.
                unsafe { SetConsoleMode(output, m | ENABLE_VIRTUAL_TERMINAL_PROCESSING) };
            }
        }

        pub fn restore(saved: &[(Handle, u32)]) {
            for &(h, m) in saved {
                // SAFETY: handles and modes read by `save`.
                unsafe { SetConsoleMode(h, m) };
            }
        }
    }
}

/// Session bytes as text for a Windows console, which refuses to write bytes that are not UTF-8.
/// Invalid bytes become U+FFFD and a character split across reads waits for the rest.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Default)]
struct ConsoleText {
    tail: Vec<u8>,
}

#[cfg_attr(not(windows), allow(dead_code))]
impl ConsoleText {
    fn feed(&mut self, bytes: &[u8]) -> String {
        let mut data = std::mem::take(&mut self.tail);
        data.extend_from_slice(bytes);
        let mut out = String::new();
        let mut rest = data.as_slice();
        loop {
            match std::str::from_utf8(rest) {
                Ok(s) => {
                    out.push_str(s);
                    return out;
                }
                Err(e) => {
                    let (good, bad) = rest.split_at(e.valid_up_to());
                    out.push_str(std::str::from_utf8(good).expect("checked prefix"));
                    match e.error_len() {
                        Some(n) => {
                            out.push(char::REPLACEMENT_CHARACTER);
                            rest = &bad[n..];
                        }
                        None => {
                            self.tail = bad.to_vec();
                            return out;
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn console_text_carries_split_characters_and_replaces_invalid_bytes() {
        let mut t = ConsoleText::default();
        let e_acute = "\u{e9}".as_bytes();
        assert_eq!(t.feed(&[b'a', e_acute[0]]), "a");
        assert_eq!(t.feed(&[e_acute[1], b'b']), "\u{e9}b");
        assert_eq!(t.feed(&[b'x', 0xff, b'y']), "x\u{fffd}y");
        assert_eq!(t.feed(&[0xe2, 0x82]), "");
        assert_eq!(t.feed(&[0xac]), "\u{20ac}");
    }
}
