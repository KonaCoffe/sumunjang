//! OpenTelemetry tracing: one SERVER span per request, exported over OTLP/HTTP (JSON) to a collector.
//!
//! The span joins the caller's trace (W3C `traceparent`) or starts a new one, and its ids are put in a
//! task-local so outbound calls (`metrics::Outbound`) continue the same trace. Export is best effort: spans go
//! through a bounded queue to a background batch worker; when the collector is slow or down spans are dropped
//! (counted in `sumunjang_trace_spans_total`) instead of slowing requests. Off unless `tracing.enabled`.

use super::*;
use mesh_common::TracingConfig;
use prometheus::IntCounterVec;
use tokio::sync::mpsc;

const QUEUE_CAPACITY: usize = 4096;
const MAX_BATCH: usize = 256;

/// Trace position of the request being handled.
#[derive(Clone)]
pub(crate) struct TraceCtx {
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub sampled: bool,
}

tokio::task_local! {
    pub(crate) static CURRENT_TRACE: TraceCtx;
}

pub(crate) struct SpanData {
    ctx: TraceCtx,
    name: String,
    start_ns: u64,
    end_ns: u64,
    method: String,
    route: String,
    path: String,
    status: u16,
    request_id: String,
}

pub(crate) struct Tracer {
    tx: mpsc::Sender<SpanData>,
    rx: std::sync::Mutex<Option<mpsc::Receiver<SpanData>>>,
    spans: IntCounterVec,
    instance_id: String,
}

fn hex_ok(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit()) && s.bytes().any(|b| b != b'0')
}

/// `00-<trace>-<span>-<flags>` -> (trace id, parent span id, sampled)
fn parse_traceparent(v: &str) -> Option<(String, String, bool)> {
    let p: Vec<&str> = v.trim().split('-').collect();
    if p.len() < 4 || p[0].len() != 2 || !hex_ok(p[1], 32) || !hex_ok(p[2], 16) || p[3].len() != 2 {
        return None;
    }
    let flags = u8::from_str_radix(p[3], 16).ok()?;
    Some((p[1].to_ascii_lowercase(), p[2].to_ascii_lowercase(), flags & 1 == 1))
}

fn new_span_id() -> String {
    Uuid::new_v4().simple().to_string().chars().take(16).collect()
}

fn trace_id_from_request_id(rid: &str) -> String {
    if hex_ok(rid, 32) {
        rid.to_ascii_lowercase()
    } else {
        Sha256::digest(rid.as_bytes()).iter().take(16).map(|b| format!("{:02x}", b)).collect()
    }
}

/// Joins the caller's trace (parent-based sampling) or starts one (sampled by `sample_ratio`).
pub(crate) fn begin(headers: &HeaderMap, rid: &str, cfg: &TracingConfig) -> TraceCtx {
    let inbound = headers.get("traceparent").and_then(|v| v.to_str().ok()).and_then(parse_traceparent);
    let ratio_hit = || cfg.sample_ratio >= 1.0 || (cfg.sample_ratio > 0.0 && ((Uuid::new_v4().as_u128() % 10_000) as f64) < cfg.sample_ratio * 10_000.0);
    match inbound {
        Some((trace_id, parent, sampled)) => TraceCtx { trace_id, span_id: new_span_id(), parent_span_id: Some(parent), sampled },
        None => TraceCtx { trace_id: trace_id_from_request_id(rid), span_id: new_span_id(), parent_span_id: None, sampled: ratio_hit() },
    }
}

pub(crate) fn validate(t: &TracingConfig) -> Result<(), String> {
    if !(0.0..=1.0).contains(&t.sample_ratio) {
        return Err("tracing.sample_ratio must be between 0 and 1".into());
    }
    if t.service_name.trim().is_empty() || t.service_name.len() > 128 {
        return Err("tracing.service_name must be 1-128 characters".into());
    }
    if t.enabled {
        let u = reqwest::Url::parse(t.otlp_endpoint.trim()).map_err(|_| "tracing.otlp_endpoint must be an http(s) URL".to_string())?;
        if !matches!(u.scheme(), "http" | "https") || u.host_str().is_none() {
            return Err("tracing.otlp_endpoint must be an http(s) URL".into());
        }
    }
    for (k, v) in &t.headers {
        if reqwest::header::HeaderName::from_bytes(k.as_bytes()).is_err() || reqwest::header::HeaderValue::from_str(v).is_err() {
            return Err(format!("tracing.headers: invalid header '{}'", k));
        }
    }
    Ok(())
}

impl Tracer {
    pub(crate) fn new(spans: IntCounterVec) -> Self {
        let (tx, rx) = mpsc::channel(QUEUE_CAPACITY);
        Self { tx, rx: std::sync::Mutex::new(Some(rx)), spans, instance_id: Uuid::new_v4().to_string() }
    }

    /// Queues a finished request span (never blocks; full queue -> dropped).
    pub(crate) fn record(&self, ctx: &TraceCtx, method: &str, route: &str, path: &str, status: u16, request_id: &str, start_ns: u64, elapsed: std::time::Duration) {
        let span = SpanData {
            ctx: ctx.clone(),
            name: format!("{} {}", method, route),
            start_ns,
            end_ns: start_ns + elapsed.as_nanos() as u64,
            method: method.to_string(),
            route: route.to_string(),
            path: path.to_string(),
            status,
            request_id: request_id.to_string(),
        };
        if self.tx.try_send(span).is_err() {
            self.spans.with_label_values(&["dropped"]).inc();
        }
    }
}

fn sattr(k: &str, v: &str) -> serde_json::Value {
    serde_json::json!({"key": k, "value": {"stringValue": v}})
}
fn iattr(k: &str, v: i64) -> serde_json::Value {
    serde_json::json!({"key": k, "value": {"intValue": v.to_string()}})
}

fn encode_batch(cfg: &TracingConfig, instance_id: &str, tenant: Option<&str>, batch: &[SpanData]) -> serde_json::Value {
    let mut res = vec![
        sattr("service.name", &cfg.service_name),
        sattr("service.version", env!("CARGO_PKG_VERSION")),
        sattr("service.instance.id", instance_id),
    ];
    if let Some(t) = tenant {
        res.push(sattr("sumunjang.tenant", t));
    }
    let spans: Vec<serde_json::Value> = batch
        .iter()
        .map(|s| {
            let mut o = serde_json::json!({
                "traceId": s.ctx.trace_id,
                "spanId": s.ctx.span_id,
                "name": s.name,
                "kind": 2,
                "startTimeUnixNano": s.start_ns.to_string(),
                "endTimeUnixNano": s.end_ns.to_string(),
                "attributes": [
                    sattr("http.request.method", &s.method),
                    sattr("http.route", &s.route),
                    sattr("url.path", &s.path),
                    iattr("http.response.status_code", s.status as i64),
                    sattr("sumunjang.request_id", &s.request_id),
                ],
                "status": if s.status >= 500 { serde_json::json!({"code": 2}) } else { serde_json::json!({"code": 1}) },
            });
            if let Some(p) = &s.ctx.parent_span_id {
                o["parentSpanId"] = serde_json::Value::String(p.clone());
            }
            o
        })
        .collect();
    serde_json::json!({
        "resourceSpans": [{
            "resource": {"attributes": res},
            "scopeSpans": [{"scope": {"name": "sumunjang-auth-server", "version": env!("CARGO_PKG_VERSION")}, "spans": spans}]
        }]
    })
}

/// Background batch exporter; ends when the instance stops. Call once per instance.
pub(crate) fn spawn_exporter(state: &Arc<AppState>, tenant: Option<String>) {
    let Some(mut rx) = state.tracer.rx.lock().ok().and_then(|mut g| g.take()) else { return };
    let weak = Arc::downgrade(state);
    tokio::spawn(async move {
        let client = reqwest::Client::builder().timeout(std::time::Duration::from_secs(5)).build().unwrap_or_default();
        let mut last_warn = std::time::Instant::now() - std::time::Duration::from_secs(60);
        loop {
            let first = tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv()).await;
            let Some(st) = weak.upgrade() else { break };
            let mut batch = Vec::new();
            match first {
                Ok(Some(s)) => batch.push(s),
                Ok(None) => break,
                Err(_) => {
                    if st.stopped.load(std::sync::atomic::Ordering::Relaxed) {
                        break;
                    }
                    continue;
                }
            }
            // a short linger lets a burst fill one batch
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            while batch.len() < MAX_BATCH {
                match rx.try_recv() {
                    Ok(s) => batch.push(s),
                    Err(_) => break,
                }
            }
            let cfg = st.db.current_config().tracing.clone();
            let n = batch.len() as u64;
            if !cfg.enabled || cfg.otlp_endpoint.trim().is_empty() {
                continue;
            }
            let body = encode_batch(&cfg, &st.tracer.instance_id, tenant.as_deref(), &batch);
            let url = format!("{}/v1/traces", cfg.otlp_endpoint.trim().trim_end_matches('/'));
            let mut rb = client.post(&url).json(&body);
            for (k, v) in &cfg.headers {
                rb = rb.header(k.as_str(), v.as_str());
            }
            let result = match rb.send().await {
                Ok(r) if r.status().is_success() => Ok(()),
                Ok(r) => Err(format!("collector answered {}", r.status())),
                Err(e) => Err(format!("{}", e.without_url())),
            };
            match result {
                Ok(()) => st.tracer.spans.with_label_values(&["exported"]).inc_by(n),
                Err(e) => {
                    st.tracer.spans.with_label_values(&["failed"]).inc_by(n);
                    if last_warn.elapsed() > std::time::Duration::from_secs(30) {
                        last_warn = std::time::Instant::now();
                        tracing::warn!("trace export failed ({} spans dropped): {}", n, e);
                    }
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(ratio: f64) -> TracingConfig {
        TracingConfig { enabled: true, otlp_endpoint: "http://localhost:4318".into(), sample_ratio: ratio, ..Default::default() }
    }

    #[test]
    fn joins_inbound_trace_and_honours_its_sampling_flag() {
        let mut h = HeaderMap::new();
        h.insert("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00".parse().unwrap());
        let c = begin(&h, "rid", &cfg(1.0));
        assert_eq!(c.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(c.parent_span_id.as_deref(), Some("00f067aa0ba902b7"));
        assert!(!c.sampled);
        assert_ne!(c.span_id, "00f067aa0ba902b7");
        assert_eq!(c.span_id.len(), 16);
    }

    #[test]
    fn new_trace_uses_ratio_and_request_id() {
        let h = HeaderMap::new();
        assert!(begin(&h, "abc", &cfg(1.0)).sampled);
        assert!(!begin(&h, "abc", &cfg(0.0)).sampled);
        let c = begin(&h, "4bf92f3577b34da6a3ce929d0e0e4736", &cfg(1.0));
        assert_eq!(c.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert!(c.parent_span_id.is_none());
        assert_eq!(begin(&h, "x-1", &cfg(1.0)).trace_id.len(), 32);
    }

    #[test]
    fn rejects_malformed_traceparent() {
        assert!(parse_traceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01").is_none());
        assert!(parse_traceparent("garbage").is_none());
    }

    #[test]
    fn validates_config() {
        assert!(validate(&TracingConfig::default()).is_ok());
        assert!(validate(&cfg(1.0)).is_ok());
        assert!(validate(&cfg(1.5)).is_err());
        assert!(validate(&TracingConfig { enabled: true, ..Default::default() }).is_err());
        assert!(validate(&TracingConfig { enabled: true, otlp_endpoint: "ftp://x".into(), ..Default::default() }).is_err());
        let mut bad = cfg(1.0);
        bad.headers.insert("bad header".into(), "v".into());
        assert!(validate(&bad).is_err());
    }

    #[test]
    fn encodes_otlp_json() {
        let ctx = TraceCtx { trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".into(), span_id: "1111111111111111".into(), parent_span_id: Some("2222222222222222".into()), sampled: true };
        let s = SpanData { ctx, name: "GET /x".into(), start_ns: 10, end_ns: 20, method: "GET".into(), route: "/x".into(), path: "/x".into(), status: 503, request_id: "r".into() };
        let v = encode_batch(&cfg(1.0), "inst", Some("t1"), &[s]);
        let sp = &v["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
        assert_eq!(sp["parentSpanId"], "2222222222222222");
        assert_eq!(sp["status"]["code"], 2);
        assert_eq!(sp["startTimeUnixNano"], "10");
        assert_eq!(v["resourceSpans"][0]["resource"]["attributes"][0]["value"]["stringValue"], "sumunjang-identity");
    }
}
