//! `session.*` and the `session.data` and `session.closed` events.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use data_encoding::BASE64;
use term_model::{Conn, Kind as NodeKind};
use term_session::{BoxFuture, Control, Creds, Kind, Size, Stream};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};
use tokio::task::AbortHandle;

use crate::dispatch::{Ctx, Empty, Mode, ServeError, Sink, Table, Then};

pub fn register(t: &mut Table) {
    // Dialing blocks on the network, so it must not hold up the read loop. The rest run in
    // arrival order, which keeps the writes to one session ordered.
    t.add_then("session.open", Mode::Detached, open);
    t.add("session.write", Mode::Inline, write);
    t.add("session.resize", Mode::Inline, resize);
    t.add("session.close", Mode::Inline, close);
}

struct Live {
    control: Arc<dyn Control>,
    /// Set by `session.close`, so the end of the session reads "closed" rather than "eof".
    closing: AtomicBool,
    pump: Mutex<Option<AbortHandle>>,
}

/// The open terminal sessions by sid.
#[derive(Clone, Default)]
pub struct Sessions(Arc<Mutex<HashMap<String, Arc<Live>>>>);

impl Sessions {
    fn map(&self) -> std::sync::MutexGuard<'_, HashMap<String, Arc<Live>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn get(&self, sid: &str) -> Result<Arc<Live>, ServeError> {
        self.map()
            .get(sid)
            .cloned()
            .ok_or_else(|| {
                ServeError::coded(
                    "no_open_session",
                    vec![sid.to_owned()],
                    format!("no open session {sid:?}"),
                )
            })
    }

    /// Closes every session and stops its pump. Called when stdin ends.
    pub async fn close_all(&self) {
        let all: Vec<_> = self.map().drain().map(|(_, l)| l).collect();
        for l in all {
            l.closing.store(true, Ordering::SeqCst);
            l.control.close().await;
            if let Some(pump) = l.pump.lock().unwrap_or_else(PoisonError::into_inner).take() {
                pump.abort();
            }
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct OpenParams {
    node_id: String,
    password: String,
    passphrase: String,
    cols: i64,
    rows: i64,
}

#[derive(Serialize)]
struct Opened {
    sid: String,
    kind: &'static str,
}

fn cells(n: i64) -> u32 {
    n.clamp(1, i64::from(u32::MAX)) as u32
}

pub(super) fn session_conn(ctx: &Ctx, id: &str) -> Result<Conn, ServeError> {
    let store = ctx.store.lock().unwrap_or_else(PoisonError::into_inner);
    match store.root.find(id) {
        Some(n) if n.kind == NodeKind::Session => n.conn.clone(),
        _ => None,
    }
    .ok_or_else(|| {
        ServeError::coded(
            "no_session",
            vec![id.to_owned()],
            format!("no session with id {id:?}"),
        )
    })
}

async fn open(ctx: Ctx, p: OpenParams) -> Result<(Opened, Option<Then>), ServeError> {
    let conn = session_conn(&ctx, &p.node_id)?;
    term_session::log::line("session", format!("open {:?} {}:{}", conn.protocol, conn.host, conn.effective_port()));
    let creds = Creds {
        password: p.password,
        passphrase: p.passphrase,
    };
    let kind = ctx.registry.kind(conn.protocol);
    let stream = match kind {
        Kind::Terminal | Kind::Remote => {
            let size = Size {
                cols: cells(p.cols),
                rows: cells(p.rows),
            };
            ctx.registry
                .open(&conn, &creds, size)
                .await
                .map_err(ServeError::from)?
        }
        // A viewer window is tracked like a session, so the tab learns when the window closes
        // and can close it.
        Kind::External => {
            let viewer = ctx
                .registry
                .launch(&conn, &creds)
                .await
                .map_err(ServeError::from)?;
            Stream {
                output: Box::new(UntilExit(Some(viewer.exited))),
                control: Arc::new(Viewer(viewer.stop)),
            }
        }
        Kind::Files => {
            return Ok((
                Opened {
                    sid: String::new(),
                    kind: kind.as_str(),
                },
                None,
            ));
        }
        Kind::Unsupported => {
            return Err(format!("protocol {:?} is not supported", conn.protocol.as_str()).into());
        }
    };
    let sid = term_store::new_id();
    let live = Arc::new(Live {
        control: stream.control,
        closing: AtomicBool::new(false),
        pump: Mutex::new(None),
    });
    ctx.sessions.map().insert(sid.clone(), live.clone());
    let opened = Opened {
        sid: sid.clone(),
        kind: kind.as_str(),
    };
    let output = stream.output;
    let then: Then = Box::new(move || {
        let task = tokio::spawn(pump(ctx.sink, ctx.sessions, sid, output, live.clone()));
        *live.pump.lock().unwrap_or_else(PoisonError::into_inner) = Some(task.abort_handle());
    });
    Ok((opened, Some(then)))
}

/// The control of a viewer window: it takes no input, and closing the session closes the window.
struct Viewer(Arc<dyn Fn() + Send + Sync>);

impl Control for Viewer {
    fn write<'a>(&'a self, _: &'a [u8]) -> BoxFuture<'a, std::io::Result<()>> {
        Box::pin(async { Ok(()) })
    }
    fn resize(&self, _: Size) -> BoxFuture<'_, std::io::Result<()>> {
        Box::pin(async { Ok(()) })
    }
    fn close(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move { (self.0)() })
    }
}

/// Produces no bytes and reaches end of file when the viewer has exited.
struct UntilExit(Option<tokio::sync::oneshot::Receiver<()>>);

impl AsyncRead for UntilExit {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::future::Future;
        let Some(rx) = self.0.as_mut() else {
            return std::task::Poll::Ready(Ok(()));
        };
        match std::pin::Pin::new(rx).poll(cx) {
            std::task::Poll::Pending => std::task::Poll::Pending,
            std::task::Poll::Ready(_) => {
                self.0 = None;
                std::task::Poll::Ready(Ok(()))
            }
        }
    }
}

#[derive(Serialize)]
struct Data<'a> {
    sid: &'a str,
    data: String,
}

#[derive(Serialize)]
struct Closed<'a> {
    sid: &'a str,
    reason: String,
}

/// Forwards output as events and reports the end of the session exactly once.
async fn pump(
    sink: Sink,
    sessions: Sessions,
    sid: String,
    mut output: Box<dyn AsyncRead + Send + Unpin>,
    live: Arc<Live>,
) {
    let mut buf = vec![0u8; 32 * 1024];
    let mut first = true;
    let end = loop {
        match output.read(&mut buf).await {
            Ok(0) => break Ok(()),
            Ok(n) => {
                if first {
                    first = false;
                    term_session::log::line("session", format!("{sid}: first {n} bytes of output"));
                }
                sink.event(
                "session.data",
                Data {
                    sid: &sid,
                    data: BASE64.encode(&buf[..n]),
                },
                )
            }
            Err(e) => break Err(e),
        }
    };
    sessions.map().remove(&sid);
    live.control.close().await;
    let reason = match end {
        _ if live.closing.load(Ordering::SeqCst) => "closed".to_owned(),
        Ok(()) => "eof".to_owned(),
        Err(e) => e.to_string(),
    };
    term_session::log::line("session", format!("{sid}: ended: {reason}"));
    sink.event("session.closed", Closed { sid: &sid, reason });
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct WriteParams {
    sid: String,
    data: String,
}

async fn write(ctx: Ctx, p: WriteParams) -> Result<Empty, ServeError> {
    let live = ctx.sessions.get(&p.sid)?;
    let data = BASE64
        .decode(p.data.as_bytes())
        .map_err(|e| format!("data is not base64: {e}"))?;
    live.control.write(&data).await.map_err(|e| e.to_string())?;
    Ok(Empty {})
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct ResizeParams {
    sid: String,
    cols: i64,
    rows: i64,
}

async fn resize(ctx: Ctx, p: ResizeParams) -> Result<Empty, ServeError> {
    let live = ctx.sessions.get(&p.sid)?;
    let size = Size {
        cols: cells(p.cols),
        rows: cells(p.rows),
    };
    live.control.resize(size).await.map_err(|e| e.to_string())?;
    Ok(Empty {})
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct CloseParams {
    sid: String,
}

async fn close(ctx: Ctx, p: CloseParams) -> Result<Empty, ServeError> {
    let live = ctx.sessions.get(&p.sid)?;
    live.closing.store(true, Ordering::SeqCst);
    live.control.close().await;
    Ok(Empty {})
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use term_model::Protocol;
    use term_session::{BoxFuture, Launched, Launcher, OpenError, Opener, Registry, Stream};
    use term_store::Store;
    use serde_json::{Value, json};
    use tokio::io::{
        AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, Lines, ReadBuf, duplex,
    };
    use tokio::sync::Mutex as AsyncMutex;

    use super::*;

    /// Echoes writes back, reports resizes as `CxR`, ends on `exit`. Says hello at once, so a
    /// pump started too early would beat the open response.
    struct Echo;
    struct EchoControl(AsyncMutex<Option<DuplexStream>>);

    impl Opener for Echo {
        fn open<'a>(
            &'a self,
            _: &'a Conn,
            cr: &'a Creds,
            size: Size,
        ) -> BoxFuture<'a, Result<Stream, OpenError>> {
            Box::pin(async move {
                if cr.password != "pw" {
                    return Err(OpenError::failed("wrong password"));
                }
                let (out, mut remote) = duplex(1 << 16);
                remote
                    .write_all(format!("hello {}x{}", size.cols, size.rows).as_bytes())
                    .await
                    .unwrap();
                Ok(Stream {
                    output: Box::new(out),
                    control: Arc::new(EchoControl(AsyncMutex::new(Some(remote)))),
                })
            })
        }
    }

    impl Control for EchoControl {
        fn write<'a>(&'a self, data: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
            Box::pin(async move {
                let mut w = self.0.lock().await;
                if data == b"exit" {
                    w.take();
                    return Ok(());
                }
                match w.as_mut() {
                    Some(w) => w.write_all(data).await,
                    None => Err(io::Error::other("session ended")),
                }
            })
        }
        fn resize(&self, s: Size) -> BoxFuture<'_, io::Result<()>> {
            Box::pin(async move {
                let text = format!("{}x{}", s.cols, s.rows);
                self.write(text.as_bytes()).await
            })
        }
        fn close(&self) -> BoxFuture<'_, ()> {
            Box::pin(async move {
                self.0.lock().await.take();
            })
        }
    }

    /// Launches only with the right password, standing in for an rdp or vnc viewer.
    /// The password "pw" opens a viewer that stays until stopped; "gone" opens one that has
    /// already closed itself.
    struct Viewer;
    impl Launcher for Viewer {
        fn launch<'a>(
            &'a self,
            _: &'a Conn,
            cr: &'a Creds,
        ) -> BoxFuture<'a, Result<Launched, OpenError>> {
            Box::pin(async move {
                if !matches!(cr.password.as_str(), "pw" | "gone") {
                    return Err(OpenError::failed("viewer refused"));
                }
                let (tx, rx) = tokio::sync::oneshot::channel();
                let tx = Arc::new(Mutex::new(Some(tx)));
                let stop = {
                    let tx = tx.clone();
                    move || {
                        if let Some(tx) = tx.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                    }
                };
                if cr.password == "gone" {
                    stop();
                }
                Ok(Launched {
                    exited: rx,
                    stop: Arc::new(stop),
                })
            })
        }
    }

    struct Broken;
    struct BrokenOutput;
    impl AsyncRead for BrokenOutput {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::other("link lost")))
        }
    }
    impl Opener for Broken {
        fn open<'a>(
            &'a self,
            _: &'a Conn,
            _: &'a Creds,
            _: Size,
        ) -> BoxFuture<'a, Result<Stream, OpenError>> {
            Box::pin(async {
                Ok(Stream {
                    output: Box::new(BrokenOutput),
                    control: Arc::new(EchoControl(AsyncMutex::new(None))),
                })
            })
        }
    }

    struct Client {
        input: Option<DuplexStream>,
        lines: Lines<BufReader<DuplexStream>>,
        server: tokio::task::JoinHandle<io::Result<()>>,
        next: u64,
        _dir: tempfile::TempDir,
    }

    impl Client {
        fn start() -> Client {
            let (input, server_in) = duplex(1 << 16);
            let (server_out, output) = duplex(1 << 16);
            let dir = tempfile::tempdir().unwrap();
            let mut store = Store::open(dir.path().join("c.json")).unwrap();
            let nodes = [
                ("echo", "ssh"),
                ("broken", "sftp"),
                ("viewer", "vnc"),
                ("files", "ftp"),
            ];
            for (name, protocol) in nodes {
                let node = json!({"name": name, "kind": "session", "conn": {"protocol": protocol, "host": "h"}});
                store
                    .add("root", serde_json::from_value(node).unwrap())
                    .unwrap();
            }
            let registry = Registry::new()
                .terminal(Protocol::Ssh, Echo)
                .terminal(Protocol::Sftp, Broken)
                .external(Protocol::Vnc, Viewer);
            let t = crate::handlers::table();
            let server = tokio::spawn(crate::run(server_in, server_out, t, store, registry));
            Client {
                input: Some(input),
                lines: BufReader::new(output).lines(),
                server,
                next: 0,
                _dir: dir,
            }
        }

        async fn send(&mut self, method: &str, params: Value) -> u64 {
            self.next += 1;
            let line =
                json!({"id": self.next, "method": method, "params": params}).to_string() + "\n";
            let input = self.input.as_mut().unwrap();
            input.write_all(line.as_bytes()).await.unwrap();
            self.next
        }

        async fn read(&mut self) -> Value {
            let line = self.lines.next_line().await.unwrap().expect("serve ended");
            serde_json::from_str(&line).unwrap()
        }

        /// Sends a request; the next line must be its response.
        async fn reply(&mut self, method: &str, params: Value) -> Value {
            let id = self.send(method, params).await;
            let r = self.read().await;
            assert_eq!(r["id"], id, "{r}");
            r
        }

        async fn node(&mut self, name: &str) -> String {
            let tree = self.reply("tree.get", Value::Null).await;
            let nodes = tree["result"]["children"].as_array().unwrap().clone();
            let n = nodes.iter().find(|n| n["name"] == name).unwrap();
            n["id"].as_str().unwrap().to_owned()
        }

        async fn finish(mut self) {
            drop(self.input.take());
            while self.lines.next_line().await.unwrap().is_some() {}
            self.server.await.unwrap().unwrap();
        }
    }

    fn decoded(event: &Value) -> String {
        let data = BASE64
            .decode(event["data"].as_str().unwrap().as_bytes())
            .unwrap();
        String::from_utf8(data).unwrap()
    }

    fn sid(r: &Value) -> String {
        r["result"]["sid"].as_str().unwrap().to_owned()
    }

    #[tokio::test]
    async fn the_open_response_comes_before_the_first_data_event() {
        let mut c = Client::start();
        let id = c.node("echo").await;
        let r = c
            .reply(
                "session.open",
                json!({"nodeId": id, "password": "pw", "cols": 0, "rows": 24}),
            )
            .await;
        let sid = sid(&r);
        assert_eq!(r["result"]["kind"], "terminal");
        assert_eq!(sid.len(), 16);
        let data = c.read().await;
        assert_eq!(data["event"], "session.data");
        assert_eq!(data["sid"], sid.as_str());
        assert_eq!(
            decoded(&data),
            "hello 1x24",
            "a zero size is clamped to one cell"
        );
        c.finish().await;
    }

    #[tokio::test]
    async fn write_resize_and_close_reach_the_stream_in_order() {
        let mut c = Client::start();
        let id = c.node("echo").await;
        let r = c
            .reply("session.open", json!({"nodeId": id, "password": "pw"}))
            .await;
        let sid = sid(&r);
        assert!(decoded(&c.read().await).starts_with("hello"));

        let w = c
            .reply("session.write", json!({"sid": sid, "data": "aGk="}))
            .await;
        assert_eq!(w["result"], json!({}));
        assert_eq!(decoded(&c.read().await), "hi");
        let rs = c
            .reply(
                "session.resize",
                json!({"sid": sid, "cols": 120, "rows": 40}),
            )
            .await;
        assert_eq!(rs["result"], json!({}));
        assert_eq!(decoded(&c.read().await), "120x40");

        let bad = c
            .reply("session.write", json!({"sid": sid, "data": "!!"}))
            .await;
        let text = bad["error"].as_str().unwrap();
        assert!(text.starts_with("data is not base64: "), "{bad}");

        let cl = c.reply("session.close", json!({"sid": sid})).await;
        assert_eq!(cl["result"], json!({}));
        assert_eq!(
            c.read().await,
            json!({"event": "session.closed", "sid": sid, "reason": "closed"})
        );
        let gone = c
            .reply("session.write", json!({"sid": sid, "data": "aGk="}))
            .await;
        assert_eq!(gone["error"], format!("no open session {sid:?}"));
        c.finish().await;
    }

    #[tokio::test]
    async fn the_end_reason_is_eof_or_the_read_error() {
        let mut c = Client::start();
        let echo = c.node("echo").await;
        let r = c
            .reply("session.open", json!({"nodeId": echo, "password": "pw"}))
            .await;
        let s = sid(&r);
        c.read().await;
        let exit = BASE64.encode(b"exit");
        c.reply("session.write", json!({"sid": s, "data": exit}))
            .await;
        assert_eq!(
            c.read().await,
            json!({"event": "session.closed", "sid": s, "reason": "eof"})
        );

        let broken = c.node("broken").await;
        let r = c.reply("session.open", json!({"nodeId": broken})).await;
        let s = sid(&r);
        assert_eq!(
            c.read().await,
            json!({"event": "session.closed", "sid": s, "reason": "link lost"})
        );
        c.finish().await;
    }

    #[tokio::test]
    async fn open_errors_name_the_node_the_protocol_or_the_opener_failure() {
        let mut c = Client::start();
        let r = c.reply("session.open", json!({"nodeId": "nope"})).await;
        assert_eq!(r["error"], "no session with id \"nope\"");
        let r = c.reply("session.open", json!({"nodeId": "root"})).await;
        assert_eq!(r["error"], "no session with id \"root\"");
        let files = c.node("files").await;
        let r = c.reply("session.open", json!({"nodeId": files})).await;
        assert_eq!(r["error"], "protocol \"ftp\" is not supported");
        let echo = c.node("echo").await;
        let r = c
            .reply("session.open", json!({"nodeId": echo, "password": "bad"}))
            .await;
        assert_eq!(r["error"], "wrong password");
        for m in ["session.write", "session.resize", "session.close"] {
            let r = c.reply(m, json!({"sid": "x"})).await;
            assert_eq!(r["error"], "no open session \"x\"", "{m}");
        }
        c.finish().await;
    }

    #[tokio::test]
    async fn external_protocols_launch_as_a_session() {
        let mut c = Client::start();
        let viewer = c.node("viewer").await;
        let r = c
            .reply("session.open", json!({"nodeId": viewer, "password": "pw"}))
            .await;
        assert_eq!(r["result"]["kind"], "external");
        let sid = r["result"]["sid"].as_str().expect("a sid").to_owned();
        assert!(!sid.is_empty());
        let r = c.reply("session.open", json!({"nodeId": viewer})).await;
        assert_eq!(r["error"], "viewer refused");
        c.finish().await;
    }

    #[tokio::test]
    async fn a_viewer_that_exits_closes_its_session() {
        let mut c = Client::start();
        let viewer = c.node("viewer").await;
        let r = c
            .reply("session.open", json!({"nodeId": viewer, "password": "gone"}))
            .await;
        let sid = r["result"]["sid"].as_str().unwrap().to_owned();
        let e = c.read().await;
        assert_eq!(e["event"], "session.closed", "{e}");
        assert_eq!(e, json!({"event": "session.closed", "sid": sid, "reason": "eof"}));
        c.finish().await;
    }

    #[tokio::test]
    async fn closing_the_session_closes_the_viewer() {
        let mut c = Client::start();
        let viewer = c.node("viewer").await;
        let r = c
            .reply("session.open", json!({"nodeId": viewer, "password": "pw"}))
            .await;
        let sid = r["result"]["sid"].as_str().unwrap().to_owned();
        c.reply("session.close", json!({"sid": sid})).await;
        let e = c.read().await;
        assert_eq!(e["event"], "session.closed", "{e}");
        assert_eq!(e, json!({"event": "session.closed", "sid": sid, "reason": "closed"}));
        c.finish().await;
    }

    #[tokio::test]
    async fn stdin_eof_closes_open_sessions() {
        let mut c = Client::start();
        let id = c.node("echo").await;
        let r = c
            .reply("session.open", json!({"nodeId": id, "password": "pw"}))
            .await;
        assert!(r["result"]["sid"].is_string());
        c.read().await;
        let done = tokio::time::timeout(std::time::Duration::from_secs(5), c.finish()).await;
        assert!(
            done.is_ok(),
            "serve returns once stdin ends, with the session closed"
        );
    }
}
