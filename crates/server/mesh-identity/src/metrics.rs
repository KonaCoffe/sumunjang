//! Observability: Prometheus metrics (`/metrics`) and request correlation IDs.
//!
//! Every request gets a correlation id (`X-Request-Id` when the caller sent a sane one, else the trace-id of a
//! W3C `traceparent`, else a fresh UUID). It is echoed in the response, attached to a tracing span (so every
//! log line of the request carries `request_id`, in JSON logs as a field) and appended to audit entries
//! (`rid=…`), so one id ties the access log, application logs and the audit trail together.

use super::*;
use axum::extract::{MatchedPath, Request};
use axum::middleware::Next;
use prometheus::{Encoder, HistogramOpts, HistogramVec, IntCounterVec, IntGauge, IntGaugeVec, Opts, Registry, TextEncoder};
use std::sync::atomic::{AtomicU64, Ordering};
use tracing::Instrument;

/// Process-wide: `store_unavailable` has no access to the app state.
pub(crate) static STORE_ERRORS: AtomicU64 = AtomicU64::new(0);

pub(crate) const REQUEST_ID_HEADER: &str = "x-request-id";

pub(crate) struct Metrics {
    registry: Registry,
    http_requests: IntCounterVec,
    http_duration: HistogramVec,
    in_flight: IntGauge,
    pub audit_events: IntCounterVec,
    sse_tunnels: IntGauge,
    snapshot_users: IntGauge,
    signing_key_age: IntGauge,
    retired_keys: IntGauge,
    build_info: IntGaugeVec,
    pub trace_spans: IntCounterVec,
}

impl Metrics {
    pub(crate) fn new(tenant: Option<&str>) -> Self {
        let labels = tenant.map(|t| [("tenant".to_string(), t.to_string())].into_iter().collect());
        let registry = Registry::new_custom(Some("sumunjang".to_string()), labels).expect("registry");
        let http_requests = IntCounterVec::new(Opts::new("http_requests_total", "HTTP requests by matched route and status"), &["method", "route", "status"]).expect("metric");
        let http_duration = HistogramVec::new(
            HistogramOpts::new("http_request_duration_seconds", "Time to produce the response head")
                .buckets(vec![0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0]),
            &["method", "route"],
        )
        .expect("metric");
        let in_flight = IntGauge::new("http_requests_in_flight", "Requests currently being handled").expect("metric");
        let audit_events = IntCounterVec::new(Opts::new("audit_events_total", "Audit log events by type (logins, failures, lockouts, risk, consent, ...)"), &["event_type"]).expect("metric");
        let sse_tunnels = IntGauge::new("sse_tunnels_active", "Connected Tray SSE tunnels").expect("metric");
        let snapshot_users = IntGauge::new("user_snapshot_users", "Users in the in-memory snapshot").expect("metric");
        let signing_key_age = IntGauge::new("signing_key_age_seconds", "Age of the active ES256 signing key").expect("metric");
        let retired_keys = IntGauge::new("signing_keys_retired", "Retired signing keys still published in the JWKS").expect("metric");
        let build_info = IntGaugeVec::new(Opts::new("build_info", "Build information (value is always 1)"), &["version"]).expect("metric");
        let trace_spans = IntCounterVec::new(Opts::new("trace_spans_total", "OpenTelemetry request spans by export result (exported|failed|dropped)"), &["result"]).expect("metric");
        for c in [
            Box::new(trace_spans.clone()) as Box<dyn prometheus::core::Collector>,
            Box::new(http_requests.clone()),
            Box::new(http_duration.clone()),
            Box::new(in_flight.clone()),
            Box::new(audit_events.clone()),
            Box::new(sse_tunnels.clone()),
            Box::new(snapshot_users.clone()),
            Box::new(signing_key_age.clone()),
            Box::new(retired_keys.clone()),
            Box::new(build_info.clone()),
        ] {
            registry.register(c).expect("register metric");
        }
        build_info.with_label_values(&[env!("CARGO_PKG_VERSION")]).set(1);
        Self { registry, http_requests, http_duration, in_flight, audit_events, sse_tunnels, snapshot_users, signing_key_age, retired_keys, build_info, trace_spans }
    }

    /// Audit events are a bounded vocabulary of constants; anything else is folded into `OTHER`.
    pub(crate) fn count_audit_event(counter: &IntCounterVec, event_type: &str) {
        let ok = !event_type.is_empty() && event_type.len() <= 48 && event_type.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
        counter.with_label_values(&[if ok { event_type } else { "OTHER" }]).inc();
    }

    fn render(&self, extra: &str) -> String {
        let mut buf = Vec::new();
        let _ = TextEncoder::new().encode(&self.registry.gather(), &mut buf);
        let mut out = String::from_utf8(buf).unwrap_or_default();
        out.push_str(&format!(
            "# HELP term_store_errors_total Session store failures (process-wide)\n# TYPE term_store_errors_total counter\nterm_store_errors_total {}\n",
            STORE_ERRORS.load(Ordering::Relaxed)
        ));
        let _ = &self.build_info;
        out.push_str(extra);
        out
    }
}

/// Accepts a caller-supplied id only if it is short and made of safe characters (it ends up in logs and headers).
fn sane_request_id(v: &str) -> bool {
    !v.is_empty() && v.len() <= 64 && v.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// `00-<32 hex trace-id>-<16 hex span-id>-<2 hex flags>` -> the trace id.
fn trace_id_from_traceparent(v: &str) -> Option<String> {
    let parts: Vec<&str> = v.trim().split('-').collect();
    let hex = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit());
    (parts.len() == 4 && hex(parts[0], 2) && hex(parts[1], 32) && hex(parts[2], 16) && hex(parts[3], 2) && parts[1] != "0".repeat(32)).then(|| parts[1].to_ascii_lowercase())
}

pub(crate) fn request_id_from(headers: &HeaderMap) -> String {
    headers
        .get(REQUEST_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| sane_request_id(v))
        .map(str::to_string)
        .or_else(|| headers.get("traceparent").and_then(|v| v.to_str().ok()).and_then(trace_id_from_traceparent))
        .unwrap_or_else(|| Uuid::new_v4().simple().to_string())
}

/// Correlation to forward to a service we call on behalf of the current request: `X-Request-Id` plus a W3C
/// `traceparent` that keeps the caller's trace id (a UUID-shaped request id doubles as the trace id).
#[derive(Clone)]
pub(crate) struct Outbound {
    request_id: String,
    trace_id: String,
    span_id: String,
    sampled: bool,
}

impl Outbound {
    /// Reads the id of the request being handled. Call it **before** spawning a task (task-locals do not
    /// cross `tokio::spawn`) and move the value into the task.
    pub(crate) fn current() -> Option<Outbound> {
        let rid = crate::dynamic_db::CURRENT_REQUEST_ID.try_with(|r| r.clone()).ok()?;
        if let Ok((t, s, sampled)) = crate::otel::CURRENT_TRACE.try_with(|c| (c.trace_id.clone(), c.span_id.clone(), c.sampled)) {
            return Some(Outbound { request_id: rid, trace_id: t, span_id: s, sampled });
        }
        let trace_id = if rid.len() == 32 && rid.bytes().all(|b| b.is_ascii_hexdigit()) && rid != "0".repeat(32) {
            rid.to_ascii_lowercase()
        } else {
            Sha256::digest(rid.as_bytes()).iter().take(16).map(|b| format!("{:02x}", b)).collect()
        };
        Some(Outbound { request_id: rid, trace_id, span_id: Uuid::new_v4().simple().to_string().chars().take(16).collect(), sampled: true })
    }

    pub(crate) fn apply(&self, rb: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        rb.header(REQUEST_ID_HEADER, &self.request_id).header("traceparent", format!("00-{}-{}-{}", self.trace_id, self.span_id, if self.sampled { "01" } else { "00" }))
    }
}

/// `Some(ctx)` -> add the correlation headers; `None` (no request context) -> unchanged.
pub(crate) fn with_ctx(rb: reqwest::RequestBuilder, ctx: &Option<Outbound>) -> reqwest::RequestBuilder {
    match ctx {
        Some(c) => c.apply(rb),
        None => rb,
    }
}

struct InFlight<'a>(&'a IntGauge);
impl<'a> InFlight<'a> {
    fn new(g: &'a IntGauge) -> Self {
        g.inc();
        Self(g)
    }
}
impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.dec();
    }
}

/// Outermost middleware: correlation id, tracing span, access log, request metrics.
pub(crate) async fn observability_mw(State(state): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    let started = std::time::Instant::now();
    let rid = request_id_from(req.headers());
    let method = req.method().to_string();
    // The path only: query strings carry authorization codes, tickets and session ids.
    let path = req.uri().path().to_string();
    let span = tracing::info_span!("req", request_id = %rid, method = %method, path = %path);
    let _in_flight = InFlight::new(&state.metrics.in_flight);
    // The route template (not the raw path) keeps label cardinality bounded.
    let route = req.extensions().get::<MatchedPath>().map(|m| m.as_str().to_string()).unwrap_or_else(|| "unmatched".to_string());

    let tcfg = state.db.current_config().tracing.clone();
    let tctx = crate::otel::begin(req.headers(), &rid, &tcfg);
    let start_ns = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0);
    let mut resp = crate::otel::CURRENT_TRACE
        .scope(
            tctx.clone(),
            crate::dynamic_db::CURRENT_REQUEST_ID.scope(rid.clone(), next.run(req).instrument(span.clone())),
        )
        .await;

    let status = resp.status().as_u16();
    let elapsed = started.elapsed();
    state.metrics.http_requests.with_label_values(&[&method, &route, &status.to_string()]).inc();
    state.metrics.http_duration.with_label_values(&[&method, &route]).observe(elapsed.as_secs_f64());
    if tcfg.enabled && tctx.sampled && path != "/health" && path != "/metrics" {
        state.tracer.record(&tctx, &method, &route, &path, status, &rid, start_ns, elapsed);
    }
    span.in_scope(|| {
        if path == "/health" || path == "/metrics" {
            tracing::debug!(target: "sumunjang_auth_server::access", status, latency_ms = elapsed.as_millis() as u64, route = %route, "request");
        } else {
            tracing::info!(target: "sumunjang_auth_server::access", status, latency_ms = elapsed.as_millis() as u64, route = %route, "request");
        }
    });
    if let Ok(hv) = header::HeaderValue::from_str(&rid) {
        resp.headers_mut().insert(REQUEST_ID_HEADER, hv);
    }
    resp
}

/// `GET /metrics` — Prometheus text exposition. Off unless `metrics.enabled`; needs the bearer token
/// (and, if set, a client IP inside `metrics.allowed_cidrs`).
pub(crate) async fn metrics_handler(State(state): State<Arc<AppState>>, ConnectInfo(addr): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    let cfg = state.db.current_config();
    let m = &cfg.metrics;
    if !m.enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    let unauthorized = || {
        let mut r = StatusCode::UNAUTHORIZED.into_response();
        r.headers_mut().insert(header::WWW_AUTHENTICATE, header::HeaderValue::from_static("Bearer"));
        r
    };
    if !m.allowed_cidrs.is_empty() {
        let ip: Option<std::net::IpAddr> = extract_client_ip(&headers, addr, &cfg.login_protection).parse().ok();
        if !ip.map(|ip| m.allowed_cidrs.iter().any(|c| crate::access_policy::ip_matches(c, ip))).unwrap_or(false) {
            return StatusCode::FORBIDDEN.into_response();
        }
    }
    let provided = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).unwrap_or("");
    if m.bearer_token.len() < 16 || !mesh_common::secrets_equal(provided, &m.bearer_token) {
        return unauthorized();
    }

    // Gauges that are cheap to compute are refreshed on every scrape.
    let mx = &state.metrics;
    mx.sse_tunnels.set(tunnels::list_all(&state).await.len() as i64);
    mx.snapshot_users.set(state.db.current_snapshot().by_username.len() as i64);
    let keys = state.keys.snapshot();
    mx.signing_key_age.set((Utc::now().timestamp() - keys.active.created_at).max(0));
    mx.retired_keys.set(keys.retired.len() as i64);

    let mirror = state.db.audit_mirror.stats();
    let extra = format!(
        "# HELP sumunjang_audit_mirror_pending Audit rows queued for the external Admin DBMS\n# TYPE sumunjang_audit_mirror_pending gauge\nsumunjang_audit_mirror_pending {}\n\
         # HELP sumunjang_audit_mirror_mirrored_total Audit rows written to the external Admin DBMS\n# TYPE sumunjang_audit_mirror_mirrored_total counter\nsumunjang_audit_mirror_mirrored_total {}\n\
         # HELP sumunjang_audit_mirror_failures_total Failed attempts to write to the external Admin DBMS\n# TYPE sumunjang_audit_mirror_failures_total counter\nsumunjang_audit_mirror_failures_total {}\n\
         # HELP sumunjang_audit_mirror_dropped_total External audit copies dropped (queue full or rejected row); the local audit log still has them\n# TYPE sumunjang_audit_mirror_dropped_total counter\nsumunjang_audit_mirror_dropped_total {}\n",
        mirror.pending, mirror.mirrored, mirror.failures, mirror.dropped
    );
    let mut resp = mx.render(&extra).into_response();
    resp.headers_mut().insert(header::CONTENT_TYPE, header::HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"));
    resp.headers_mut().insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
    resp
}

/// Config-save validation.
pub(crate) fn validate(m: &mesh_common::MetricsConfig) -> Result<(), String> {
    if m.enabled && m.bearer_token.len() < 16 {
        return Err("metrics.enabled에는 16자 이상의 bearer_token이 필요합니다(`openssl rand -hex 24`).".to_string());
    }
    for c in &m.allowed_cidrs {
        let ok = match c.trim().split_once('/') {
            Some((n, b)) => n.parse::<std::net::IpAddr>().ok().zip(b.parse::<u32>().ok()).map(|(n, b)| b <= if n.is_ipv4() { 32 } else { 128 }).unwrap_or(false),
            None => c.trim().parse::<std::net::IpAddr>().is_ok(),
        };
        if !ok {
            return Err(format!("metrics.allowed_cidrs: 잘못된 IP/CIDR '{}'", c));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_id_rules() {
        let mut h = HeaderMap::new();
        assert_eq!(request_id_from(&h).len(), 32, "generated when absent");
        h.insert("x-request-id", "abc-123_X.y".parse().unwrap());
        assert_eq!(request_id_from(&h), "abc-123_X.y");
        h.insert("x-request-id", "bad id\u{7f}".parse().unwrap_or_else(|_| "bad id".parse().unwrap()));
        assert_ne!(request_id_from(&h), "bad id", "unsafe ids are replaced");
        h.insert("x-request-id", "x".repeat(65).parse().unwrap());
        assert_eq!(request_id_from(&h).len(), 32, "over-long ids are replaced");
        h.remove("x-request-id");
        h.insert("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".parse().unwrap());
        assert_eq!(request_id_from(&h), "4bf92f3577b34da6a3ce929d0e0e4736");
        h.insert("traceparent", "00-00000000000000000000000000000000-00f067aa0ba902b7-01".parse().unwrap());
        assert_eq!(request_id_from(&h).len(), 32, "all-zero trace id is invalid");
    }

    #[test]
    fn audit_event_labels_are_bounded() {
        let m = Metrics::new(None);
        Metrics::count_audit_event(&m.audit_events, "SESSION_LOGIN");
        Metrics::count_audit_event(&m.audit_events, "weird event with user input");
        let text = m.render("");
        assert!(text.contains("sumunjang_audit_events_total{event_type=\"SESSION_LOGIN\"} 1"), "{}", text);
        assert!(text.contains("event_type=\"OTHER\""));
        assert!(text.contains("sumunjang_build_info{version="));
        assert!(text.contains("term_store_errors_total"));
    }

    #[test]
    fn tenant_label_and_validation() {
        assert!(Metrics::new(Some("acme")).render("").contains("tenant=\"acme\""));
        let mut m = mesh_common::MetricsConfig::default();
        assert!(validate(&m).is_ok());
        m.enabled = true;
        assert!(validate(&m).is_err(), "token required");
        m.bearer_token = "0123456789abcdef".into();
        assert!(validate(&m).is_ok());
        m.allowed_cidrs = vec!["10.0.0.0/33".into()];
        assert!(validate(&m).is_err());
    }
}
