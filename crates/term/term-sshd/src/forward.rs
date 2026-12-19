//! `direct-tcpip` channels, limited to the screen-sharing agent on this machine's loopback.

use std::net::Ipv4Addr;

use russh::server::{ChannelOpenHandle, Msg};
use russh::{Channel, ChannelOpenFailure};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

/// Only the agent may be reached: anything else would turn a login here into a way into the whole network.
pub fn allowed(host: &str, port: u32, agent_port: u16) -> bool {
    port == u32::from(agent_port) && (host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost"))
}

/// Connects first, so a stopped agent shows as a refused channel rather than one that closes at once. With a
/// `pipe` the agent is reached over that named pipe instead of a TCP port.
pub async fn relay(channel: Channel<Msg>, reply: ChannelOpenHandle, agent_port: u16, pipe: Option<String>) {
    match pipe {
        None => match TcpStream::connect((Ipv4Addr::LOCALHOST, agent_port)).await {
            Ok(tcp) => {
                let _ = tcp.set_nodelay(true);
                note!("term-cli sshd: tunnel to the agent on 127.0.0.1:{agent_port} open");
                pump(channel, reply, tcp).await
            }
            Err(e) => {
                note!("term-cli sshd: the agent on 127.0.0.1:{agent_port} refused the tunnel: {e}");
                reply.reject(ChannelOpenFailure::ConnectFailed).await
            }
        },
        Some(name) => relay_pipe(channel, reply, &name).await,
    }
}

/// Opens the helper's pipe, waiting a few seconds for it: the helper starts after the service does and again whenever
/// the console session changes, and a viewer that arrives in that gap should wait rather than fail.
#[cfg(windows)]
async fn open_pipe(path: &str) -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeClient> {
    use tokio::net::windows::named_pipe::ClientOptions;
    let mut waited = 0;
    loop {
        match ClientOptions::new().open(path) {
            // 2: the helper has not created the pipe yet. 231: every instance is busy for an instant.
            Err(e) if matches!(e.raw_os_error(), Some(2 | 231)) && waited < 50 => {
                waited += 1;
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            other => return other,
        }
    }
}

/// Bridges an `exec` channel that asked for the screen agent to the helper's pipe. No program runs.
#[cfg(windows)]
pub async fn attach(channel: Channel<Msg>, name: &str) {
    let path = crate::service::pipe_path(name);
    let mut pipe = match open_pipe(&path).await {
        Ok(pipe) => pipe,
        Err(e) => {
            note!("term-cli sshd: the agent on {path} refused the exec: {e}");
            let _ = channel.exit_status(1).await;
            let _ = channel.close().await;
            return;
        }
    };
    note!("term-cli sshd: exec bridged to the agent on {path}");
    let mut stream = channel.into_stream();
    match tokio::io::copy_bidirectional(&mut stream, &mut pipe).await {
        Ok((to_agent, from_agent)) => note!("term-cli sshd: exec closed, {to_agent} bytes to the agent and {from_agent} from it"),
        Err(e) => note!("term-cli sshd: exec ended: {e}"),
    }
}

#[cfg(not(windows))]
pub async fn attach(_: Channel<Msg>, _: &str) {}

#[cfg(windows)]
async fn relay_pipe(channel: Channel<Msg>, reply: ChannelOpenHandle, name: &str) {
    let path = crate::service::pipe_path(name);
    match open_pipe(&path).await {
        Ok(pipe) => {
            note!("term-cli sshd: tunnel to the agent on {path} open");
            pump(channel, reply, pipe).await
        }
        Err(e) => {
            note!("term-cli sshd: the agent on {path} refused the tunnel: {e}");
            reply.reject(ChannelOpenFailure::ConnectFailed).await
        }
    }
}

#[cfg(not(windows))]
async fn relay_pipe(_: Channel<Msg>, reply: ChannelOpenHandle, _: &str) {
    note!("term-cli sshd: named pipes exist only on Windows");
    reply.reject(ChannelOpenFailure::ConnectFailed).await
}

async fn pump<S: AsyncRead + AsyncWrite + Unpin>(channel: Channel<Msg>, reply: ChannelOpenHandle, mut agent: S) {
    reply.accept().await;
    let mut stream = channel.into_stream();
    match tokio::io::copy_bidirectional(&mut stream, &mut agent).await {
        Ok((to_agent, from_agent)) => note!("term-cli sshd: tunnel closed, {to_agent} bytes to the agent and {from_agent} from it"),
        Err(e) => note!("term-cli sshd: tunnel ended: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_agent_port_on_loopback_is_allowed() {
        assert!(allowed("127.0.0.1", 7001, 7001));
        assert!(allowed("localhost", 7001, 7001));
        assert!(allowed("LocalHost", 7001, 7001));
        assert!(!allowed("127.0.0.1", 7002, 7001));
        assert!(!allowed("127.0.0.1", 7001 + 65536, 7001));
        assert!(!allowed("10.0.0.1", 7001, 7001));
        assert!(!allowed("::1", 7001, 7001));
        assert!(!allowed("127.0.0.2", 7001, 7001));
        assert!(!allowed("localhost.evil.com", 7001, 7001));
    }
}
