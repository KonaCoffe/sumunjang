//! Manages the connection tree and opens terminal and file sessions.

#[cfg_attr(not(windows), allow(dead_code))]
mod agent_ipc;
mod commands;
mod connect;
#[cfg(windows)]
mod helper;
mod push;
mod service;
mod sftp;
mod updater;
#[cfg(windows)]
mod winsvc;

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Result, anyhow};

/// Everything a subcommand touches outside its arguments, so tests can swap it.
pub struct Env<'a> {
    pub dir: PathBuf,
    pub stdout: &'a mut dyn Write,
}

impl Env<'_> {
    fn open_store(&self) -> Result<term_store::Store, term_store::StoreError> {
        term_store::Store::open(self.dir.join("connections.json"))
    }

    /// Every protocol this binary ships. Later phases add theirs here.
    fn registry(&self) -> term_session::Registry {
        let ssh = term_proto_ssh::Ssh::new(self.dir.join("known_hosts"));
        let ftp = term_proto_ftp::Ftp::new(self.dir.join("ftp_pins"));
        term_session::Registry::new()
            .terminal(term_model::Protocol::Ssh, ssh.clone())
            .remote(
                term_model::Protocol::Sumunjang,
                term_proto_remote::Remote::new(ssh.clone()),
            )
            .files(
                term_model::Protocol::Sftp,
                term_proto_sftp::Sftp::new(ssh),
            )
            .files(term_model::Protocol::Ftp, ftp)
            .external(term_model::Protocol::Rdp, term_proto_rdp::Rdp::new())
            .external(term_model::Protocol::Vnc, term_proto_vnc::Vnc)
    }
}

type Handler = fn(&mut Env, &[String]) -> Result<()>;

/// Sorted by name: the usage text lists them in this order.
const COMMANDS: [(&str, &str, Handler); 16] = [
    ("agent", "agent [--listen PORT | --helper --pipe NAME [--as-user]]", commands::agent),
    (
        "add",
        "add [-parent ID] [-folder] [-protocol P] [-port N] [-user U] [-key FILE] NAME [user@host[:port]]",
        commands::add,
    ),
    ("export", "export FILE", commands::export),
    ("import", "import FILE [FOLDER]", commands::import),
    ("list", "list", commands::list),
    (
        "push-setup",
        "push-setup [--hosts FILE] SETUP.exe|--check [user@host[:port] ...]",
        push::push_setup,
    ),
    ("rm", "rm ID", commands::remove),
    ("serve", "serve", commands::serve),
    (
        "sftp",
        "sftp [-pw PASSWORD] [-i KEYFILE] NAME|user@host[:port]",
        sftp::sftp,
    ),
    (
        "ssh",
        "ssh [-pw PASSWORD] [-i KEYFILE] NAME|user@host[:port]",
        connect::ssh,
    ),
    (
        "service",
        "service install|uninstall|start|stop|status|run ...",
        service::service,
    ),
    ("sshd", "sshd [--port N] [--agent-port N]", commands::sshd),
    ("sftp-server", "sftp-server", commands::sftp_server),
    ("clip-files", "clip-files OUTFILE", commands::clip_files),
    ("update-key", "update-key SEEDFILE", updater::key),
    ("update-sign", "update-sign SEEDFILE VERSION PROGRAM", updater::sign),
];

pub fn usage_error() -> anyhow::Error {
    let mut msg = String::from("usage:");
    for (_, usage, _) in COMMANDS {
        msg.push_str("\n  term-cli ");
        msg.push_str(usage);
    }
    anyhow!(msg)
}

fn run(env: &mut Env, args: &[String]) -> Result<()> {
    let name = args.first().ok_or_else(usage_error)?;
    let (_, _, handler) = COMMANDS
        .iter()
        .find(|(n, _, _)| n == name)
        .ok_or_else(usage_error)?;
    handler(env, &args[1..])
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Not locked for the whole run: `serve` writes stdout from tokio's blocking threads, and a
    // lock held here would deadlock them.
    let mut stdout = std::io::stdout();
    let mut env = Env {
        dir: term_store::config_dir(),
        stdout: &mut stdout,
    };
    let result = run(&mut env, &args);
    let flushed = stdout.flush();
    match result.and(flushed.map_err(Into::into)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("term-cli: {e}");
            ExitCode::FAILURE
        }
    }
}
