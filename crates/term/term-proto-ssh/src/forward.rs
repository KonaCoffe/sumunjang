//! Port forwards that live as long as one shell: local and SOCKS listeners on 127.0.0.1 here,
//! remote listeners on the server.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use term_session::OpenError;
use russh::Channel;
use russh::client::{Handle, Msg};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::AbortHandle;

use crate::Client;
use crate::options::{Forward, ForwardKind};

/// The connection side of an `R:` forward: where to connect when the server hands over a channel.
#[derive(Clone)]
pub struct RemoteTarget {
    pub bind: u16,
    pub host: String,
    pub port: u16,
}

/// Background tasks that end with the session, also when it is dropped without `close`.
#[derive(Default)]
pub struct Tasks(Vec<AbortHandle>);

impl Tasks {
    pub fn abort(&self) {
        for t in &self.0 {
            t.abort();
        }
    }
}

impl Drop for Tasks {
    fn drop(&mut self) {
        self.abort();
    }
}

/// The local and SOCKS listeners, bound before dialing so a taken port fails fast.
pub struct Bound(Vec<(ForwardKind, TcpListener)>);

pub async fn bind(forwards: &[Forward]) -> Result<Bound, OpenError> {
    let mut out = Vec::new();
    for f in forwards {
        let port = match f.kind {
            ForwardKind::Local { bind, .. } | ForwardKind::Dynamic { bind } => bind,
            ForwardKind::Remote { .. } => continue,
        };
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, port))
            .await
            .map_err(|e| OpenError::Failed(format!("{f}: listen on 127.0.0.1:{port}: {e}")))?;
        out.push((f.kind.clone(), l));
    }
    Ok(Bound(out))
}

pub fn remote_targets(forwards: &[Forward]) -> Vec<RemoteTarget> {
    forwards
        .iter()
        .filter_map(|f| match &f.kind {
            ForwardKind::Remote { bind, host, port } => Some(RemoteTarget {
                bind: *bind,
                host: host.clone(),
                port: *port,
            }),
            _ => None,
        })
        .collect()
}

/// Asks the server to listen for every `R:` forward.
pub async fn request_remote(h: &Handle<Client>, forwards: &[Forward]) -> Result<(), OpenError> {
    for f in forwards {
        if let ForwardKind::Remote { bind, .. } = f.kind {
            h.tcpip_forward("127.0.0.1", u32::from(bind))
                .await
                .map_err(|e| {
                    OpenError::Failed(format!(
                        "{f}: the server refused to listen on port {bind}: {e}"
                    ))
                })?;
        }
    }
    Ok(())
}

/// Starts accepting on every bound listener.
pub fn serve(h: Arc<Handle<Client>>, bound: Bound) -> Tasks {
    Tasks(
        bound
            .0
            .into_iter()
            .map(|(kind, l)| tokio::spawn(accept(h.clone(), kind, l)).abort_handle())
            .collect(),
    )
}

async fn accept(h: Arc<Handle<Client>>, kind: ForwardKind, l: TcpListener) {
    while let Ok((sock, peer)) = l.accept().await {
        let h = h.clone();
        let kind = kind.clone();
        tokio::spawn(async move {
            match kind {
                ForwardKind::Local { host, port, .. } => {
                    if let Ok(ch) = open(&h, &host, port, peer).await {
                        pipe(sock, ch).await;
                    }
                }
                ForwardKind::Dynamic { .. } => socks5(&h, sock, peer).await,
                ForwardKind::Remote { .. } => {}
            }
        });
    }
}

async fn open(
    h: &Handle<Client>,
    host: &str,
    port: u16,
    peer: SocketAddr,
) -> Result<Channel<Msg>, russh::Error> {
    h.channel_open_direct_tcpip(
        host,
        u32::from(port),
        peer.ip().to_string(),
        u32::from(peer.port()),
    )
    .await
}

pub async fn pipe(mut sock: impl AsyncRead + AsyncWrite + Unpin, ch: Channel<Msg>) {
    let mut ch = ch.into_stream();
    // Either side closing ends both; the error says only which one it was.
    let _ = copy_bidirectional(&mut sock, &mut ch).await;
}

/// Connects an `R:` channel the server opened to its target from here.
pub fn connect_remote(target: RemoteTarget, ch: Channel<Msg>) {
    tokio::spawn(async move {
        if let Ok(sock) = TcpStream::connect((target.host.as_str(), target.port)).await {
            pipe(sock, ch).await;
        }
    });
}

/// SOCKS5 without authentication, CONNECT only (RFC 1928).
async fn socks5(h: &Handle<Client>, mut sock: TcpStream, peer: SocketAddr) {
    let Ok((host, port)) = socks5_request(&mut sock).await else {
        return;
    };
    match open(h, &host, port, peer).await {
        Ok(ch) => {
            if socks5_reply(&mut sock, 0).await.is_ok() {
                pipe(sock, ch).await;
            }
        }
        // 5: connection refused, the closest reply to "the server would not open it".
        Err(_) => {
            let _ = socks5_reply(&mut sock, 5).await;
        }
    }
}

async fn socks5_request(s: &mut TcpStream) -> std::io::Result<(String, u16)> {
    let invalid = || std::io::Error::from(std::io::ErrorKind::InvalidData);
    let mut head = [0u8; 2];
    s.read_exact(&mut head).await?;
    let mut methods = vec![0u8; usize::from(head[1])];
    s.read_exact(&mut methods).await?;
    if head[0] != 5 || !methods.contains(&0) {
        s.write_all(&[5, 0xff]).await?;
        return Err(invalid());
    }
    s.write_all(&[5, 0]).await?;
    let mut req = [0u8; 4];
    s.read_exact(&mut req).await?;
    if req[0] != 5 || req[1] != 1 {
        // 7: command not supported.
        socks5_reply(s, 7).await?;
        return Err(invalid());
    }
    let host = match req[3] {
        1 => {
            let mut a = [0u8; 4];
            s.read_exact(&mut a).await?;
            Ipv4Addr::from(a).to_string()
        }
        3 => {
            let n = s.read_u8().await?;
            let mut name = vec![0u8; usize::from(n)];
            s.read_exact(&mut name).await?;
            String::from_utf8(name).map_err(|_| invalid())?
        }
        4 => {
            let mut a = [0u8; 16];
            s.read_exact(&mut a).await?;
            Ipv6Addr::from(a).to_string()
        }
        _ => {
            // 8: address type not supported.
            socks5_reply(s, 8).await?;
            return Err(invalid());
        }
    };
    let port = s.read_u16().await?;
    Ok((host, port))
}

async fn socks5_reply(s: &mut TcpStream, code: u8) -> std::io::Result<()> {
    s.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await
}
