//! `agent --helper --pipe NAME`: the screen agent behind a named pipe instead of a TCP port, for the SYSTEM service.
//! The pipe is only open to SYSTEM (or, when run by hand, to the account running it), never to other local users.

use std::io::{Read, Write};
use std::time::Duration;

use anyhow::{Result, bail};
use term_remote::win::{DesktopInput, DesktopScreen, GdiScreen, SendInputs};
use term_session::log::line;
use term_sshd::service::{pipe_path, valid_pipe_name};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::commands::LoggedScreen;
use crate::winsvc;

const INTERVAL: Duration = Duration::from_millis(33);

/// Serves viewers on the pipe until killed. A newer viewer replaces the one before it, as with `--listen`.
pub fn run(name: &str, system_only: bool) -> Result<()> {
    if !valid_pipe_name(name) {
        bail!("--pipe needs a name of letters, digits, - and _ (at most 64), not {name:?}");
    }
    let sddl = winsvc::pipe_sddl(system_only)?;
    let path = pipe_path(name);
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    runtime.block_on(async move {
        let mut current: Option<(JoinHandle<()>, oneshot::Sender<()>)> = None;
        let mut first = true;
        line("agent", format!("helper listening on {path}"));
        loop {
            let server = winsvc::with_security(&sddl, |sa| {
                let mut options = ServerOptions::new();
                options.first_pipe_instance(first).reject_remote_clients(true);
                // SAFETY: `sa` points at a valid descriptor for the duration of this call.
                unsafe { options.create_with_security_attributes_raw(&path, sa.cast()) }
            })??;
            first = false;
            server.connect().await?;
            line("agent", "helper: viewer connected");
            let (end, ended) = oneshot::channel();
            if let Some((old, end_old)) = current.replace((tokio::spawn(viewer(server, ended)), end)) {
                line("agent", "helper: replacing the viewer before it");
                // The viewer before it is told, so it knows the screen was taken and does not take it back at once. A viewer that
                // does not leave in a moment is cut off.
                let _ = end_old.send(());
                tokio::spawn(async move {
                    if tokio::time::timeout(Duration::from_secs(3), old).await.is_err() {
                        line("agent", "helper: the replaced viewer did not leave; cutting it off");
                    }
                });
            }
        }
    })
}

/// Bridges one pipe client to `agent::run`, which wants blocking `Read` and `Write`.
async fn viewer(pipe: NamedPipeServer, mut ended: oneshot::Receiver<()>) {
    let Ok((from_viewer, mut to_agent)) = std::io::pipe() else { return };
    let Ok((mut from_agent, to_viewer)) = std::io::pipe() else { return };
    std::thread::spawn(move || {
        let ended = term_remote::agent::run_updatable(
            DesktopScreen::new(LoggedScreen::new(GdiScreen::new())),
            DesktopInput::new(SendInputs::default()),
            term_remote::win::WinClipboard::new(),
            from_viewer,
            to_viewer,
            INTERVAL,
            Box::new(crate::updater::ExeUpdater),
        );
        line("agent", format!("helper: viewer ended: {ended:?}"));
    });
    let (chunks, mut outgoing) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    std::thread::spawn(move || {
        let mut buf = [0u8; 16 * 1024];
        while let Ok(n) = from_agent.read(&mut buf) {
            if n == 0 || chunks.send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    let (mut read, mut write) = tokio::io::split(pipe);
    // Ends when the viewer leaves or is replaced. `to_agent` goes with it, which the agent sees as the viewer closing: it ends
    // the session with a goodbye.
    let up = async move {
        let mut buf = [0u8; 4096];
        loop {
            let n = tokio::select! {
                r = read.read(&mut buf) => match r { Ok(n) => n, Err(_) => break },
                _ = &mut ended => break,
            };
            if n == 0 || tokio::task::block_in_place(|| to_agent.write_all(&buf[..n])).is_err() {
                break;
            }
        }
    };
    let down = async move {
        while let Some(chunk) = outgoing.recv().await {
            if write.write_all(&chunk).await.is_err() {
                break;
            }
        }
    };
    tokio::pin!(down);
    tokio::select! {
        () = up => {
            // The goodbye the agent writes on its way out still has to reach the viewer.
            let _ = tokio::time::timeout(Duration::from_secs(2), &mut down).await;
        }
        () = &mut down => {}
    }
}
