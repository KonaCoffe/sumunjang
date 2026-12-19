//! Interactive shells under ConPTY.

pub use imp::shell;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Size {
    pub cols: u16,
    pub rows: u16,
}

impl Size {
    pub const DEFAULT: Size = Size { cols: 80, rows: 24 };

    pub fn new(cols: u32, rows: u32) -> Size {
        let fit = |n: u32, default: u16| match n {
            0 => default,
            n => u16::try_from(n).unwrap_or(u16::MAX),
        };
        Size {
            cols: fit(cols, Size::DEFAULT.cols),
            rows: fit(rows, Size::DEFAULT.rows),
        }
    }
}

#[cfg(windows)]
mod imp {
    use std::io::{Read, Write};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use russh::server::Msg;
    use russh::{Channel, ChannelMsg};
    use tokio::io::AsyncWriteExt;
    use tokio::sync::{mpsc, oneshot};

    use super::Size;
    use crate::exec::{failed, finish};
    use crate::owner::User;
    use crate::win::{PseudoConsole, spawn_in_console};

    /// Windows PowerShell when it is installed, else cmd.
    fn command_line() -> String {
        let root = std::env::var_os("SystemRoot")
            .map_or_else(|| PathBuf::from("C:\\Windows"), PathBuf::from);
        let powershell = root.join("System32\\WindowsPowerShell\\v1.0\\powershell.exe");
        if powershell.is_file() {
            return format!("\"{}\" -NoLogo", powershell.display());
        }
        let cmd = std::env::var_os("ComSpec")
            .map_or_else(|| root.join("System32\\cmd.exe"), PathBuf::from);
        format!("\"{}\"", cmd.display())
    }

    /// Closing the console can wait for its output to drain, so it never runs on an async thread.
    async fn close(console: &Arc<PseudoConsole>) {
        let console = console.clone();
        let _ = tokio::task::spawn_blocking(move || console.close()).await;
    }

    /// Runs a shell in `dir`, as `user` when given, else as this process.
    pub async fn shell(channel: Channel<Msg>, size: Size, dir: &Path, user: Option<User>) {
        let (mut read, write) = channel.split();
        let spawned = match spawn_in_console(&command_line(), dir, size.cols, size.rows, user.as_ref()) {
            Ok(s) => s,
            Err(e) => return failed(&write, "cannot start a shell", e).await,
        };
        let console = Arc::new(spawned.console);

        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(16);
        let mut output = spawned.output;
        std::thread::spawn(move || {
            let mut buf = [0u8; 16 * 1024];
            let mut forward = true;
            // Keeps draining after the client is gone: closing the console waits for the pipe to empty.
            while let Ok(n @ 1..) = output.read(&mut buf) {
                forward = forward && out_tx.blocking_send(buf[..n].to_vec()).is_ok();
            }
        });

        let (exit_tx, exit_rx) = oneshot::channel();
        let process = spawned.process;
        let exiting = console.clone();
        std::thread::spawn(move || {
            let code = process.wait().unwrap_or(1);
            exiting.close();
            let _ = exit_tx.send(code);
        });

        let (in_tx, in_rx) = std::sync::mpsc::channel::<Vec<u8>>();
        let mut input = spawned.input;
        std::thread::spawn(move || {
            for data in in_rx {
                if input.write_all(&data).is_err() {
                    return;
                }
            }
        });

        let mut screen = write.make_writer();
        let exited = loop {
            tokio::select! {
                data = out_rx.recv() => match data {
                    Some(d) => {
                        if screen.write_all(&d).await.is_err() {
                            break false;
                        }
                    }
                    None => break true,
                },
                msg = read.wait() => match msg {
                    Some(ChannelMsg::Data { data }) => {
                        let _ = in_tx.send(data.to_vec());
                    }
                    Some(ChannelMsg::WindowChange { col_width, row_height, .. }) => {
                        let s = Size::new(col_width, row_height);
                        console.resize(s.cols, s.rows);
                    }
                    Some(_) => {}
                    None => break false,
                },
            }
        };
        if !exited {
            // The client is gone: closing the console ends the shell.
            drop(out_rx);
            close(&console).await;
            return;
        }
        finish(&write, exit_rx.await.unwrap_or(1)).await;
    }
}

#[cfg(not(windows))]
mod imp {
    use std::path::Path;

    use russh::Channel;
    use russh::server::Msg;

    use super::Size;
    use crate::owner::User;

    pub async fn shell(channel: Channel<Msg>, _: Size, _: &Path, _: Option<User>) {
        let (_, write) = channel.split();
        let e = std::io::Error::new(std::io::ErrorKind::Unsupported, "shells need Windows");
        crate::exec::failed(&write, "cannot start a shell", e).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_sizes_fall_back_and_huge_ones_clamp() {
        assert_eq!(Size::new(0, 0), Size::DEFAULT);
        assert_eq!(
            Size::new(120, 40),
            Size {
                cols: 120,
                rows: 40
            }
        );
        assert_eq!(
            Size::new(1 << 20, 30),
            Size {
                cols: u16::MAX,
                rows: 30
            }
        );
    }
}
