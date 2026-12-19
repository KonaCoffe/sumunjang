//! `exec` requests: one command with its output streamed back and its exit status reported.

use std::path::Path;
use std::process::Stdio;

use russh::server::Msg;
use russh::{Channel, ChannelMsg, ChannelReadHalf, ChannelWriteHalf};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

/// Reports how a channel's program ended and closes the channel.
pub async fn finish(write: &ChannelWriteHalf<Msg>, status: u32) {
    // Each fails only when the client is already gone.
    let _ = write.exit_status(status).await;
    let _ = write.eof().await;
    let _ = write.close().await;
}

pub async fn failed(write: &ChannelWriteHalf<Msg>, what: &str, e: std::io::Error) {
    let _ = write
        .extended_data_bytes(1, format!("term-cli sshd: {what}: {e}\r\n"))
        .await;
    finish(write, 127).await;
}

#[cfg(windows)]
fn command(line: &str) -> Command {
    let mut c = Command::new("cmd.exe");
    // cmd parses its own command line; Rust's argument quoting would change what the client sent.
    c.raw_arg("/c").raw_arg(line);
    c
}

#[cfg(not(windows))]
fn command(line: &str) -> Command {
    let mut c = Command::new("sh");
    c.arg("-c").arg(line);
    c
}

pub async fn exec(channel: Channel<Msg>, line: String, dir: &Path) {
    let (mut read, write) = channel.split();
    let child = command(&line)
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => return failed(&write, "cannot run the command", e).await,
    };
    let (Some(mut stdout), Some(mut stderr), Some(stdin)) =
        (child.stdout.take(), child.stderr.take(), child.stdin.take())
    else {
        unreachable!("all three were piped");
    };
    let mut out = write.make_writer();
    let mut err = write.make_writer_ext(Some(1));
    let ran = async {
        let _ = tokio::join!(
            tokio::io::copy(&mut stdout, &mut out),
            tokio::io::copy(&mut stderr, &mut err)
        );
        child.wait().await
    };
    tokio::pin!(ran);
    let input = feed(&mut read, stdin);
    let status = tokio::select! {
        status = &mut ran => status,
        open = input => match open {
            true => ran.await,
            // Nobody is left to read the output; returning drops the child, which kills it.
            false => return,
        },
    };
    let code = status.ok().and_then(|s| s.code()).unwrap_or(1);
    finish(&write, code as u32).await;
}

/// Copies what the client sends to the program until EOF, then returns true; false if the channel closed first.
/// The program's stdin closes when this returns.
pub(crate) async fn feed(read: &mut ChannelReadHalf, mut stdin: impl tokio::io::AsyncWrite + Unpin) -> bool {
    while let Some(msg) = read.wait().await {
        match msg {
            ChannelMsg::Data { data } => {
                // A program that stopped reading still owes its output and exit status.
                if stdin.write_all(&data).await.is_ok() {
                    let _ = stdin.flush().await;
                }
            }
            ChannelMsg::Eof => return true,
            _ => {}
        }
    }
    false
}
