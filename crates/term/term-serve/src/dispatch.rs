//! The method table, the JSON line framing and the loop that feeds one from the other.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use term_session::Registry;
use term_store::Store;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::value::{RawValue, to_raw_value};

use crate::handlers::fs::Files;
use crate::handlers::session::Sessions;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

/// What a handler hands back: the serialized result, or the error the client sees.
pub type Reply = Result<Box<RawValue>, ServeError>;

/// A failed request. `message` is English and always set; `code` and `args` let a client word it in its own language.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServeError {
    pub message: String,
    pub code: Option<&'static str>,
    pub args: Vec<String>,
}

impl ServeError {
    pub fn coded(code: &'static str, args: Vec<String>, message: String) -> Self {
        ServeError {
            message,
            code: Some(code),
            args,
        }
    }
}

impl std::fmt::Display for ServeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl From<String> for ServeError {
    fn from(message: String) -> Self {
        ServeError {
            message,
            code: None,
            args: vec![],
        }
    }
}

impl From<&str> for ServeError {
    fn from(message: &str) -> Self {
        message.to_owned().into()
    }
}

impl From<term_store::StoreError> for ServeError {
    fn from(e: term_store::StoreError) -> Self {
        match e.code() {
            Some(code) => ServeError::coded(code, e.args(), e.to_string()),
            None => e.to_string().into(),
        }
    }
}

impl From<term_session::OpenError> for ServeError {
    fn from(e: term_session::OpenError) -> Self {
        match &e {
            term_session::OpenError::NeedsPassphrase { path } => {
                ServeError::coded("needs_passphrase", vec![path.clone()], e.to_string())
            }
            term_session::OpenError::Failed(_) => e.to_string().into(),
        }
    }
}

type Params = Option<Box<RawValue>>;
type Run = Box<
    dyn Fn(Ctx, Params) -> Pin<Box<dyn Future<Output = (Reply, Option<Then>)> + Send>>
        + Send
        + Sync,
>;

/// Work a handler leaves for after its response is queued, so nothing it starts can reach the
/// client before the response does.
pub type Then = Box<dyn FnOnce() + Send>;

/// Params for methods that take none. Unknown keys are ignored.
#[derive(Debug, Default, Deserialize)]
pub struct NoParams {}

/// The `{}` result of methods that return nothing.
#[derive(Debug, Serialize)]
pub struct Empty {}

/// Whether the read loop waits for a handler before it reads the next request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Runs to completion first, so requests take effect in arrival order.
    Inline,
    /// Runs on its own task, for handlers that may block on the network. The response then
    /// arrives whenever it is ready, possibly after the responses to later requests.
    Detached,
}

/// What every handler can reach. Cheap to clone.
#[derive(Clone)]
pub struct Ctx {
    pub store: Arc<Mutex<Store>>,
    pub registry: Arc<Registry>,
    pub sessions: Sessions,
    pub files: Files,
    pub sink: Sink,
}

/// The only way onto stdout. One writer task drains it, so lines never interleave.
#[derive(Clone)]
pub struct Sink(mpsc::UnboundedSender<String>);

impl Sink {
    fn line(&self, line: String) {
        // The writer is gone only when stdout broke, and then there is nobody to tell.
        let _ = self.0.send(line);
    }

    /// Writes `{"event": name, ...data}`. `data` must serialize to an object.
    pub fn event<T: Serialize>(&self, name: &str, data: T) {
        #[derive(Serialize)]
        struct Event<'a, T> {
            event: &'a str,
            #[serde(flatten)]
            data: T,
        }
        if let Ok(line) = serde_json::to_string(&Event { event: name, data }) {
            self.line(line);
        }
    }
}

struct Method {
    mode: Mode,
    run: Run,
}

/// Every method the core answers, by name.
#[derive(Default)]
pub struct Table(HashMap<&'static str, Method>);

impl Table {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a handler whose params are parsed into `P`. Absent or `null` params give
    /// `P::default()`. Panics on a duplicate name: two phases claiming one method is a bug.
    pub fn add<P, R, F, Fut>(&mut self, name: &'static str, mode: Mode, f: F)
    where
        P: DeserializeOwned + Default + Send + 'static,
        R: Serialize,
        F: Fn(Ctx, P) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<R, ServeError>> + Send + 'static,
    {
        self.add_then(name, mode, move |ctx, p| {
            let fut = f(ctx, p);
            async move { fut.await.map(|r| (r, None)) }
        });
    }

    /// Like [`add`](Self::add), and the handler may return a [`Then`] to run once the response
    /// is queued.
    pub fn add_then<P, R, F, Fut>(&mut self, name: &'static str, mode: Mode, f: F)
    where
        P: DeserializeOwned + Default + Send + 'static,
        R: Serialize,
        F: Fn(Ctx, P) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(R, Option<Then>), ServeError>> + Send + 'static,
    {
        self.insert(name, mode, move |ctx, raw| {
            let parsed = match raw {
                Some(raw) => {
                    serde_json::from_str::<P>(raw.get()).map_err(|e| {
                        ServeError::coded("bad_params", vec![e.to_string()], format!("bad params: {e}"))
                    })
                }
                None => Ok(P::default()),
            };
            let fut = parsed.map(|p| f(ctx, p));
            async move {
                let (out, then) = match fut {
                    Ok(fut) => match fut.await {
                        Ok(done) => done,
                        Err(e) => return (Err(e), None),
                    },
                    Err(e) => return (Err(e), None),
                };
                (to_raw_value(&out).map_err(|e| e.to_string().into()), then)
            }
        });
    }

    /// Like [`add`](Self::add) with the params left unparsed.
    pub fn add_raw<F, Fut>(&mut self, name: &'static str, mode: Mode, f: F)
    where
        F: Fn(Ctx, Params) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Reply> + Send + 'static,
    {
        self.insert(name, mode, move |ctx, raw| {
            let fut = f(ctx, raw);
            async move { (fut.await, None) }
        });
    }

    fn insert<F, Fut>(&mut self, name: &'static str, mode: Mode, f: F)
    where
        F: Fn(Ctx, Params) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = (Reply, Option<Then>)> + Send + 'static,
    {
        let run: Run = Box::new(move |ctx, raw| Box::pin(f(ctx, raw)));
        let previous = self.0.insert(name, Method { mode, run });
        assert!(previous.is_none(), "method {name:?} is registered twice");
    }
}

#[derive(Deserialize)]
struct Request {
    #[serde(default)]
    id: Option<Box<RawValue>>,
    method: String,
    #[serde(default)]
    params: Params,
}

#[derive(Serialize)]
struct Response<'a> {
    // Always present: a malformed request has no id to echo, and the client reads null.
    id: Option<&'a RawValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<&'a RawValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'a str>,
    /// Present with `error` when the failure has a stable name; see [`ServeError`].
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<&'static str>,
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    args: &'a [String],
}

fn response_line(id: Option<&RawValue>, reply: &Reply) -> String {
    let (result, error, code, args) = match reply {
        Ok(v) => (Some(v.as_ref()), None, None, &[][..]),
        Err(e) => (None, Some(e.message.as_str()), e.code, e.args.as_slice()),
    };
    serde_json::to_string(&Response {
        id,
        result,
        error,
        code,
        args,
    }).expect("response always serializes")
}

/// Reads requests from `input` until it ends, answering on `output`.
///
/// Inline requests are handled in arrival order. When `input` ends, detached handlers still
/// running are dropped, which cancels them, and every open session is closed.
pub async fn run<R, W>(
    input: R,
    output: W,
    table: Table,
    store: Store,
    registry: Registry,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (tx, rx) = mpsc::unbounded_channel();
    let writer = tokio::spawn(write_lines(rx, output));
    let ctx = Ctx {
        store: Arc::new(Mutex::new(store)),
        registry: Arc::new(registry),
        sessions: Sessions::default(),
        files: Files::default(),
        sink: Sink(tx),
    };
    let mut detached = JoinSet::new();
    let mut input = BufReader::new(input);
    let mut buf = Vec::new();
    let read = loop {
        buf.clear();
        match input.read_until(b'\n', &mut buf).await {
            Ok(0) => break Ok(()),
            Ok(_) => dispatch(&table, &ctx, &mut detached, &buf).await,
            Err(e) => break Err(e),
        }
    };
    detached.shutdown().await;
    ctx.sessions.close_all().await;
    ctx.files.close_all().await;
    drop(ctx);
    let written = writer.await.expect("writer task does not panic");
    read.and(written)
}

async fn dispatch(table: &Table, ctx: &Ctx, detached: &mut JoinSet<()>, line: &[u8]) {
    if line.trim_ascii().is_empty() {
        return;
    }
    let req = std::str::from_utf8(line)
        .map_err(|e| e.to_string())
        .and_then(|s| serde_json::from_str::<Request>(s).map_err(|e| e.to_string()));
    let req = match req {
        Ok(r) => r,
        Err(e) => {
            ctx.sink
                .line(response_line(
                    None,
                    &Err(ServeError::coded(
                        "bad_request",
                        vec![e.to_string()],
                        format!("bad request: {e}"),
                    )),
                ));
            return;
        }
    };
    let Some(method) = table.0.get(req.method.as_str()) else {
        let err = Err(ServeError::coded(
            "unknown_method",
            vec![req.method.clone()],
            format!("unknown method {:?}", req.method),
        ));
        ctx.sink.line(response_line(req.id.as_deref(), &err));
        return;
    };
    let fut = (method.run)(ctx.clone(), req.params);
    let sink = ctx.sink.clone();
    let id = req.id;
    let answer = async move {
        let (reply, then) = fut.await;
        sink.line(response_line(id.as_deref(), &reply));
        if let Some(then) = then {
            then();
        }
    };
    match method.mode {
        Mode::Inline => answer.await,
        Mode::Detached => {
            detached.spawn(answer);
        }
    }
}

async fn write_lines<W: AsyncWrite + Unpin>(
    mut rx: mpsc::UnboundedReceiver<String>,
    mut out: W,
) -> io::Result<()> {
    while let Some(mut line) = rx.recv().await {
        line.push('\n');
        out.write_all(line.as_bytes()).await?;
        out.flush().await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, duplex};

    use super::*;

    fn test_table() -> Table {
        #[derive(Deserialize, Default)]
        struct Echo {
            #[serde(default)]
            text: String,
            #[serde(default)]
            delay_ms: u64,
        }
        async fn echo(_: Ctx, p: Echo) -> Result<String, ServeError> {
            tokio::time::sleep(Duration::from_millis(p.delay_ms)).await;
            Ok(p.text)
        }
        async fn fail(_: Ctx, _: NoParams) -> Result<(), ServeError> {
            Err("nope".into())
        }
        async fn coded(_: Ctx, _: NoParams) -> Result<(), ServeError> {
            Err(term_store::StoreError::NoNode("abc".into()).into())
        }
        async fn emit(ctx: Ctx, _: NoParams) -> Result<(), ServeError> {
            ctx.sink.event("ping", json!({"sid": "s1", "n": 2}));
            Ok(())
        }
        let mut t = Table::new();
        t.add("echo", Mode::Inline, echo);
        t.add("echo.detached", Mode::Detached, echo);
        t.add("fail", Mode::Inline, fail);
        t.add("coded", Mode::Inline, coded);
        t.add("emit", Mode::Inline, emit);
        t.add_then("then", Mode::Detached, |ctx: Ctx, _: NoParams| async move {
            let sink = ctx.sink.clone();
            let then: Then = Box::new(move || sink.event("after", json!({"sid": "s"})));
            Ok(((), Some(then)))
        });
        t.add_raw("raw", Mode::Inline, |_, raw| async move {
            Ok(raw.unwrap_or_else(|| RawValue::from_string("null".into()).unwrap()))
        });
        t
    }

    /// Feeds `lines` to a server, closes its input once `expect` lines came back, returns them.
    async fn exchange(lines: &[&str], expect: usize) -> Vec<Value> {
        let (mut client_in, server_in) = duplex(1 << 16);
        let (server_out, mut client_out) = duplex(1 << 16);
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("c.json")).unwrap();
        let server = tokio::spawn(run(
            server_in,
            server_out,
            test_table(),
            store,
            Registry::new(),
        ));
        for l in lines {
            client_in.write_all(l.as_bytes()).await.unwrap();
            client_in.write_all(b"\n").await.unwrap();
        }
        let mut got = Vec::new();
        let mut pending = String::new();
        while got.len() < expect {
            let mut chunk = [0u8; 4096];
            let n = client_out.read(&mut chunk).await.unwrap();
            assert!(n > 0, "server closed early; got {got:?}");
            pending.push_str(std::str::from_utf8(&chunk[..n]).unwrap());
            while let Some(i) = pending.find('\n') {
                got.push(serde_json::from_str(&pending[..i]).unwrap());
                pending.drain(..=i);
            }
        }
        drop(client_in);
        server.await.unwrap().unwrap();
        got
    }

    #[tokio::test]
    async fn echoes_the_id_as_the_raw_json_value() {
        let got = exchange(
            &[
                r#"{"id":7,"method":"echo","params":{"text":"a"}}"#,
                r#"{"id":"s-1","method":"echo"}"#,
                r#"{"id":{"k":[1.50,null]},"method":"echo"}"#,
                r#"{"id":null,"method":"echo"}"#,
                r#"{"method":"echo"}"#,
            ],
            5,
        )
        .await;
        assert_eq!(got[0], json!({"id": 7, "result": "a"}));
        assert_eq!(got[1], json!({"id": "s-1", "result": ""}));
        assert_eq!(got[2]["id"], json!({"k": [1.5, null]}));
        assert_eq!(got[3]["id"], Value::Null);
        assert_eq!(got[4], json!({"id": null, "result": ""}));
    }

    #[tokio::test]
    async fn id_bytes_are_not_reformatted() {
        let (mut client_in, server_in) = duplex(4096);
        let (server_out, mut client_out) = duplex(4096);
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("c.json")).unwrap();
        let server = tokio::spawn(run(
            server_in,
            server_out,
            test_table(),
            store,
            Registry::new(),
        ));
        client_in
            .write_all(b"{\"id\":1.50,\"method\":\"fail\"}\n")
            .await
            .unwrap();
        drop(client_in);
        let mut text = String::new();
        client_out.read_to_string(&mut text).await.unwrap();
        server.await.unwrap().unwrap();
        assert_eq!(text, "{\"id\":1.50,\"error\":\"nope\"}\n");
    }

    #[tokio::test]
    async fn malformed_lines_answer_with_a_null_id_and_do_not_stop_the_loop() {
        let got = exchange(
            &[
                "not json",
                r#"{"id":2,"method":5}"#,
                r#"{"id":3}"#,
                "[1]",
                r#"{"id":4,"method":"echo","params":{"text":"after"}}"#,
            ],
            5,
        )
        .await;
        for bad in &got[..4] {
            assert_eq!(bad["id"], Value::Null, "{bad}");
            assert!(bad["error"].as_str().unwrap().starts_with("bad request: "));
            assert!(bad.get("result").is_none());
        }
        assert_eq!(got[4], json!({"id": 4, "result": "after"}));
    }

    #[tokio::test]
    async fn unknown_method_and_handler_errors_echo_the_id() {
        let got = exchange(
            &[
                r#"{"id":1,"method":"no.such"}"#,
                r#"{"id":2,"method":"fail"}"#,
                r#"{"id":3,"method":"echo","params":"oops"}"#,
            ],
            3,
        )
        .await;
        assert_eq!(
            got[0],
            json!({"id": 1, "error": "unknown method \"no.such\"", "code": "unknown_method", "args": ["no.such"]})
        );
        assert_eq!(got[1], json!({"id": 2, "error": "nope"}));
        assert_eq!(got[2]["id"], 3);
        assert!(
            got[2]["error"]
                .as_str()
                .unwrap()
                .starts_with("bad params: ")
        );
    }

    #[tokio::test]
    async fn typed_errors_carry_a_code_and_their_values() {
        let got = exchange(&[r#"{"id":1,"method":"coded"}"#], 1).await;
        assert_eq!(
            got[0],
            json!({"id": 1, "error": "no node with id \"abc\"", "code": "no_node", "args": ["abc"]})
        );
    }

    #[tokio::test]
    async fn null_and_absent_params_use_the_default() {
        let got = exchange(
            &[
                r#"{"id":1,"method":"echo","params":null}"#,
                r#"{"id":2,"method":"fail","params":{"ignored":true}}"#,
                r#"{"id":3,"method":"raw","params":[1, 2]}"#,
            ],
            3,
        )
        .await;
        assert_eq!(got[0], json!({"id": 1, "result": ""}));
        assert_eq!(got[1]["error"], "nope");
        assert_eq!(got[2]["result"], json!([1, 2]));
    }

    #[tokio::test]
    async fn inline_requests_answer_in_arrival_order_even_when_the_first_is_slow() {
        let got = exchange(
            &[
                r#"{"id":1,"method":"echo","params":{"text":"slow","delay_ms":60}}"#,
                r#"{"id":2,"method":"echo","params":{"text":"fast"}}"#,
                r#"{"id":3,"method":"fail"}"#,
            ],
            3,
        )
        .await;
        let ids: Vec<_> = got.iter().map(|r| r["id"].as_i64().unwrap()).collect();
        assert_eq!(ids, [1, 2, 3]);
    }

    #[tokio::test]
    async fn detached_handlers_do_not_hold_up_later_requests() {
        let got = exchange(
            &[
                r#"{"id":1,"method":"echo.detached","params":{"text":"slow","delay_ms":150}}"#,
                r#"{"id":2,"method":"echo","params":{"text":"fast"}}"#,
            ],
            2,
        )
        .await;
        let ids: Vec<_> = got.iter().map(|r| r["id"].as_i64().unwrap()).collect();
        assert_eq!(ids, [2, 1]);
        assert_eq!(got[1]["result"], "slow");
    }

    #[tokio::test]
    async fn events_are_flat_objects_without_an_id() {
        let got = exchange(&[r#"{"id":1,"method":"emit"}"#], 2).await;
        assert_eq!(got[0], json!({"event": "ping", "sid": "s1", "n": 2}));
        assert_eq!(got[1], json!({"id": 1, "result": null}));
    }

    #[tokio::test]
    async fn work_left_for_after_the_reply_runs_after_the_reply() {
        let got = exchange(&[r#"{"id":1,"method":"then"}"#], 2).await;
        assert_eq!(got[0], json!({"id": 1, "result": null}));
        assert_eq!(got[1], json!({"event": "after", "sid": "s"}));
    }

    #[tokio::test]
    async fn a_last_line_without_a_newline_and_blank_lines_are_handled() {
        let (mut client_in, server_in) = duplex(4096);
        let (server_out, mut client_out) = duplex(4096);
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path().join("c.json")).unwrap();
        let server = tokio::spawn(run(
            server_in,
            server_out,
            test_table(),
            store,
            Registry::new(),
        ));
        client_in
            .write_all(b"\n  \r\n{\"id\":1,\"method\":\"fail\"}\r\n{\"id\":2,\"method\":\"fail\"}")
            .await
            .unwrap();
        drop(client_in);
        let mut text = String::new();
        client_out.read_to_string(&mut text).await.unwrap();
        server.await.unwrap().unwrap();
        assert_eq!(text.lines().count(), 2, "{text}");
    }

    #[test]
    #[should_panic(expected = "registered twice")]
    fn a_duplicate_method_name_panics() {
        let mut t = Table::new();
        t.add_raw("x", Mode::Inline, |_, _| async { Err("a".into()) });
        t.add_raw("x", Mode::Inline, |_, _| async { Err("b".into()) });
    }
}
