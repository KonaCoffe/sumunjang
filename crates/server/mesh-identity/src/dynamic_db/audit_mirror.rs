//! Mirror of the audit trail into an external Admin DBMS (`admin_auth.storage_mode` = `dedicated_db` /
//! `share_user_db`), off the request path.
//!
//! The embedded SQLite row is always written synchronously and stays the source of truth. The external copy
//! used to be a blocking network round trip inside every `log_audit` call; it now goes through a bounded
//! in-memory queue drained by one worker thread:
//!  * rows are written in order, a batch per wake-up (the driver abstraction has no multi-row/transaction API,
//!    so each row is still its own statement);
//!  * when the DBMS is unreachable (a ping fails) the worker backs off 0.5 s → 30 s and keeps the queue; rows are
//!    not counted against a retry limit during an outage;
//!  * when the DBMS answers but rejects one specific row, that row is retried 3 times and then dropped, so it can
//!    never wedge the queue;
//!  * the queue holds at most `MAX_QUEUE` rows; beyond that new rows are dropped and counted
//!    (`sumunjang_audit_mirror_dropped_total`) — the local SQLite copy still has them;
//!  * a graceful shutdown flushes what is left (bounded wait).
//! A crash loses at most the queued, not-yet-mirrored rows of the *external copy*.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};

pub(crate) const MAX_QUEUE: usize = 10_000;
const BATCH: usize = 100;
const POISON_ATTEMPTS: u32 = 3;
const BACKOFF_START: Duration = Duration::from_millis(500);
const BACKOFF_MAX: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub(crate) struct MirrorRow {
    pub created_at: String,
    pub event_type: String,
    pub username: String,
    pub sub_id: String,
    pub detail: String,
    attempts: u32,
}

/// Where rows go. Blocking, called only from the worker thread.
pub(crate) trait Sink: Send + Sync {
    fn insert(&self, row: &MirrorRow) -> anyhow::Result<()>;
    /// `true` when the DBMS is reachable (distinguishes an outage from a bad row)
    fn reachable(&self) -> bool;
    /// Re-establish the connection (a restarted DBMS leaves a dead client behind). `true` = usable again.
    fn reconnect(&self) -> bool {
        false
    }
}

const INSERT_TIMEOUT: Duration = Duration::from_secs(15);
const PING_TIMEOUT: Duration = Duration::from_secs(5);

/// `UniversalDbPool` driven from the worker thread through a private runtime. The mirror owns its connection
/// (a clone of the engine's pool at start, replaced on `reconnect`), so a DBMS restart heals itself without
/// touching the engine's own pool.
/// A private runtime that may be dropped from inside another runtime's worker thread (process shutdown):
/// a plain drop would block there and panic, so it is shut down in the background instead.
pub(crate) struct OwnedRuntime(Option<tokio::runtime::Runtime>);

impl std::ops::Deref for OwnedRuntime {
    type Target = tokio::runtime::Runtime;
    fn deref(&self) -> &Self::Target {
        self.0.as_ref().expect("runtime present until drop")
    }
}

impl Drop for OwnedRuntime {
    fn drop(&mut self) {
        if let Some(rt) = self.0.take() {
            rt.shutdown_background();
        }
    }
}

pub(crate) struct PoolSink {
    pool: Mutex<crate::db_drivers::UniversalDbPool>,
    connect_timeout_ms: u64,
    rt: Arc<OwnedRuntime>,
}

impl PoolSink {
    fn current(&self) -> crate::db_drivers::UniversalDbPool {
        self.pool.lock().unwrap().clone()
    }
}

impl Sink for PoolSink {
    fn insert(&self, row: &MirrorRow) -> anyhow::Result<()> {
        let pool = self.current();
        self.rt.block_on(async {
            tokio::time::timeout(
                INSERT_TIMEOUT,
                pool.execute_dml(
                    "INSERT INTO SSO_AUDIT_LOGS (CREATED_AT, EVENT_TYPE, USERNAME, SUB_ID, DETAIL) VALUES (:created_at, :event_type, :username, :sub_id, :detail)",
                    &[
                        ("created_at", &row.created_at),
                        ("event_type", &row.event_type),
                        ("username", &row.username),
                        ("sub_id", &row.sub_id),
                        ("detail", &row.detail),
                    ],
                ),
            )
            .await
            .map_err(|_| anyhow::anyhow!("insert timed out after {}s", INSERT_TIMEOUT.as_secs()))?
            .map(|_| ())
        })
    }

    fn reachable(&self) -> bool {
        let pool = self.current();
        self.rt.block_on(async { tokio::time::timeout(PING_TIMEOUT, pool.ping_and_version()).await.map(|r| r.is_ok()).unwrap_or(false) })
    }

    fn reconnect(&self) -> bool {
        let old = self.current();
        let (driver, conn_str) = (old.driver_type(), old.connection_string().to_string());
        let fresh = self.rt.block_on(async {
            tokio::time::timeout(Duration::from_millis(self.connect_timeout_ms.max(1000)), crate::db_drivers::UniversalDbPool::connect(driver, &conn_str, self.connect_timeout_ms))
                .await
                .ok()
                .and_then(|r| r.ok())
        });
        match fresh {
            Some(p) => {
                *self.pool.lock().unwrap() = p;
                tracing::info!("audit mirror: reconnected to the external Admin DBMS");
                true
            }
            None => false,
        }
    }
}

#[derive(Default)]
pub(crate) struct MirrorStats {
    pub pending: u64,
    pub mirrored: u64,
    pub failures: u64,
    pub dropped: u64,
}

pub(crate) struct AuditMirror {
    queue: Mutex<VecDeque<MirrorRow>>,
    wake: Condvar,
    sink: RwLock<Option<Arc<dyn Sink>>>,
    rt: Arc<OwnedRuntime>,
    stop: AtomicBool,
    /// Rows the worker has taken off the queue and not yet settled (mirrored, dropped or put back).
    /// Changed only under the queue lock, so `queue.len() + inflight` never skips a row.
    inflight: AtomicU64,
    mirrored: AtomicU64,
    failures: AtomicU64,
    dropped: AtomicU64,
    worker: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl AuditMirror {
    pub(crate) fn new() -> Arc<Self> {
        // One worker thread of its own: connection driver tasks (tokio-postgres) keep running between calls.
        let rt = Arc::new(OwnedRuntime(Some(
            tokio::runtime::Builder::new_multi_thread().worker_threads(1).thread_name("audit-mirror-rt").enable_all().build().expect("audit mirror runtime"),
        )));
        let m = Arc::new(Self {
            queue: Mutex::new(VecDeque::new()),
            wake: Condvar::new(),
            sink: RwLock::new(None),
            rt,
            stop: AtomicBool::new(false),
            inflight: AtomicU64::new(0),
            mirrored: AtomicU64::new(0),
            failures: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            worker: Mutex::new(None),
        });
        let w = Arc::clone(&m);
        let handle = std::thread::Builder::new().name("audit-mirror".into()).spawn(move || w.run()).expect("spawn audit mirror");
        *m.worker.lock().unwrap() = Some(handle);
        m
    }

    /// Points the mirror at a pool (`None` turns it off and discards anything still queued).
    pub(crate) fn set_pool(&self, pool: Option<crate::db_drivers::UniversalDbPool>, connect_timeout_ms: u64) {
        self.set_sink(pool.map(|p| {
            Arc::new(PoolSink { pool: Mutex::new(p), connect_timeout_ms, rt: Arc::clone(&self.rt) }) as Arc<dyn Sink>
        }));
    }

    pub(crate) fn set_sink(&self, sink: Option<Arc<dyn Sink>>) {
        let off = sink.is_none();
        *self.sink.write().unwrap() = sink;
        if off {
            self.queue.lock().unwrap().clear();
        }
        self.wake.notify_all();
    }

    pub(crate) fn enabled(&self) -> bool {
        self.sink.read().map(|s| s.is_some()).unwrap_or(false)
    }

    /// Non-blocking; the request path never waits on the external DBMS.
    pub(crate) fn enqueue(&self, created_at: &str, event_type: &str, username: &str, sub_id: &str, detail: &str) {
        if !self.enabled() {
            return;
        }
        let mut q = self.queue.lock().unwrap();
        if q.len() >= MAX_QUEUE {
            if self.dropped.fetch_add(1, Ordering::Relaxed) % 1000 == 0 {
                tracing::warn!("audit mirror queue full ({}): dropping external copies (local audit log is unaffected)", MAX_QUEUE);
            }
            return;
        }
        q.push_back(MirrorRow {
            created_at: created_at.to_string(),
            event_type: event_type.to_string(),
            username: username.to_string(),
            sub_id: sub_id.to_string(),
            detail: detail.to_string(),
            attempts: 0,
        });
        drop(q);
        self.wake.notify_one();
    }

    pub(crate) fn stats(&self) -> MirrorStats {
        MirrorStats {
            pending: self.pending(),
            mirrored: self.mirrored.load(Ordering::Relaxed),
            failures: self.failures.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
        }
    }

    /// Queued rows plus the batch the worker holds: a row is pending until it is mirrored or dropped.
    fn pending(&self) -> u64 {
        self.queue.lock().map(|q| q.len() as u64 + self.inflight.load(Ordering::Relaxed)).unwrap_or(0)
    }

    /// One row of the batch in hand is settled (mirrored or dropped).
    fn settle_one(&self) {
        let _q = self.queue.lock().unwrap();
        self.inflight.fetch_sub(1, Ordering::Relaxed);
    }

    fn run(self: Arc<Self>) {
        let mut backoff = BACKOFF_START;
        let mut outage_logged = false;
        loop {
            // Wait for work (or a stop request).
            let batch: Vec<MirrorRow> = {
                let mut q = self.queue.lock().unwrap();
                while q.is_empty() && !self.stop.load(Ordering::Relaxed) {
                    let (g, _) = self.wake.wait_timeout(q, Duration::from_secs(1)).unwrap();
                    q = g;
                }
                if q.is_empty() && self.stop.load(Ordering::Relaxed) {
                    return;
                }
                let n = q.len().min(BATCH);
                self.inflight.store(n as u64, Ordering::Relaxed);
                q.drain(..n).collect()
            };
            let Some(sink) = self.sink.read().unwrap().clone() else {
                // Turned off: the batch is discarded like the rest of the queue.
                let _q = self.queue.lock().unwrap();
                self.inflight.store(0, Ordering::Relaxed);
                continue;
            };

            let mut done = 0usize;
            let mut rows = batch.into_iter();
            let mut leftover: Vec<MirrorRow> = Vec::new();
            while let Some(mut row) = rows.next() {
                let mut result = sink.insert(&row);
                if result.is_err() {
                    // A dead client (DBMS restarted, connection dropped): reconnect once and retry the same row.
                    if !sink.reachable() && sink.reconnect() {
                        result = sink.insert(&row);
                    }
                }
                match result {
                    Ok(()) => {
                        done += 1;
                        self.mirrored.fetch_add(1, Ordering::Relaxed);
                        self.settle_one();
                    }
                    Err(e) => {
                        self.failures.fetch_add(1, Ordering::Relaxed);
                        if !sink.reachable() {
                            // Outage: keep this row and everything after it, in order; do not burn retries.
                            if !outage_logged {
                                tracing::warn!("audit mirror: external Admin DBMS unreachable ({}); queueing and retrying", e);
                                outage_logged = true;
                            }
                            leftover.push(row);
                            leftover.extend(rows.by_ref());
                            break;
                        }
                        row.attempts += 1;
                        if row.attempts >= POISON_ATTEMPTS {
                            self.dropped.fetch_add(1, Ordering::Relaxed);
                            self.settle_one();
                            tracing::warn!("audit mirror: dropping a row the DBMS keeps rejecting ({} {}): {}", row.event_type, row.created_at, e);
                        } else {
                            leftover.push(row);
                        }
                    }
                }
            }
            if done > 0 && outage_logged && leftover.is_empty() {
                tracing::info!("audit mirror: external Admin DBMS reachable again");
                outage_logged = false;
            }
            if !leftover.is_empty() {
                {
                    // Back to the front, original order, ahead of anything enqueued meanwhile.
                    let mut q = self.queue.lock().unwrap();
                    for row in leftover.into_iter().rev() {
                        q.push_front(row);
                    }
                    self.inflight.store(0, Ordering::Relaxed);
                }
                if self.stop.load(Ordering::Relaxed) {
                    return;
                }
                std::thread::sleep(backoff);
                backoff = (backoff * 2).min(BACKOFF_MAX);
            } else {
                backoff = BACKOFF_START;
            }
        }
    }

    /// Graceful shutdown: give the worker up to `wait` to drain, then stop it.
    pub(crate) fn flush_and_stop(&self, wait: Duration) {
        let deadline = Instant::now() + wait;
        while self.enabled() && self.pending() > 0 && Instant::now() < deadline {
            self.wake.notify_all();
            std::thread::sleep(Duration::from_millis(20));
        }
        self.stop.store(true, Ordering::Relaxed);
        self.wake.notify_all();
        if let Some(h) = self.worker.lock().unwrap().take() {
            let _ = h.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    /// Fake DBMS: `down` = unreachable, `reject` = event types it refuses while reachable.
    struct Fake {
        rows: Mutex<Vec<String>>,
        down: AtomicBool,
        reject: Mutex<Vec<String>>,
        calls: AtomicUsize,
        /// connection is dead until `reconnect()` (a restarted DBMS); `reconnects` counts those calls
        dead: AtomicBool,
        reconnects: AtomicUsize,
    }
    impl Fake {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                rows: Mutex::new(vec![]),
                down: AtomicBool::new(false),
                reject: Mutex::new(vec![]),
                calls: AtomicUsize::new(0),
                dead: AtomicBool::new(false),
                reconnects: AtomicUsize::new(0),
            })
        }
    }
    impl Sink for Fake {
        fn insert(&self, row: &MirrorRow) -> anyhow::Result<()> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            if self.down.load(Ordering::Relaxed) || self.dead.load(Ordering::Relaxed) {
                anyhow::bail!("connection refused");
            }
            if self.reject.lock().unwrap().contains(&row.event_type) {
                anyhow::bail!("value too long");
            }
            self.rows.lock().unwrap().push(format!("{}:{}", row.event_type, row.detail));
            Ok(())
        }
        fn reachable(&self) -> bool {
            !self.down.load(Ordering::Relaxed) && !self.dead.load(Ordering::Relaxed)
        }
        fn reconnect(&self) -> bool {
            self.reconnects.fetch_add(1, Ordering::Relaxed);
            if self.down.load(Ordering::Relaxed) {
                return false;
            }
            self.dead.store(false, Ordering::Relaxed);
            true
        }
    }

    fn wait_for(cond: impl Fn() -> bool) -> bool {
        for _ in 0..400 {
            if cond() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        false
    }

    #[test]
    fn delivers_in_order_and_never_blocks_the_caller() {
        let m = AuditMirror::new();
        let fake = Fake::new();
        m.set_sink(Some(fake.clone()));
        let t = Instant::now();
        for i in 0..500 {
            m.enqueue("t", "EV", "u", "s", &i.to_string());
        }
        assert!(t.elapsed() < Duration::from_millis(500), "enqueue must be non-blocking");
        assert!(wait_for(|| fake.rows.lock().unwrap().len() == 500));
        let rows = fake.rows.lock().unwrap().clone();
        assert_eq!(rows.first().unwrap(), "EV:0");
        assert_eq!(rows.last().unwrap(), "EV:499");
        assert!(rows.windows(2).all(|w| w[0].split(':').nth(1).unwrap().parse::<i32>().unwrap() < w[1].split(':').nth(1).unwrap().parse::<i32>().unwrap()));
        assert_eq!(m.stats().mirrored, 500);
        m.flush_and_stop(Duration::from_secs(1));
    }

    #[test]
    fn outage_queues_then_recovers_without_loss_or_reordering() {
        let m = AuditMirror::new();
        let fake = Fake::new();
        fake.down.store(true, Ordering::Relaxed);
        m.set_sink(Some(fake.clone()));
        for i in 0..20 {
            m.enqueue("t", "EV", "u", "s", &i.to_string());
        }
        assert!(wait_for(|| m.stats().failures > 0), "worker noticed the outage");
        assert!(fake.rows.lock().unwrap().is_empty());
        assert_eq!(m.stats().pending, 20, "nothing is lost while the DBMS is down");
        assert_eq!(m.stats().dropped, 0, "an outage does not burn per-row retries");
        fake.down.store(false, Ordering::Relaxed);
        assert!(wait_for(|| fake.rows.lock().unwrap().len() == 20), "drained after recovery (backoff <= 30s but starts at 0.5s)");
        let rows = fake.rows.lock().unwrap().clone();
        let order: Vec<i32> = rows.iter().map(|r| r.split(':').nth(1).unwrap().parse().unwrap()).collect();
        assert_eq!(order, (0..20).collect::<Vec<_>>());
        m.flush_and_stop(Duration::from_secs(1));
    }

    #[test]
    fn a_dead_client_is_replaced_and_the_same_row_is_retried_without_loss() {
        let m = AuditMirror::new();
        let fake = Fake::new();
        m.set_sink(Some(fake.clone()));
        m.enqueue("t", "EV", "u", "s", "1");
        assert!(wait_for(|| fake.rows.lock().unwrap().len() == 1));
        fake.dead.store(true, Ordering::Relaxed); // DBMS restarted: the old client is useless
        m.enqueue("t", "EV", "u", "s", "2");
        m.enqueue("t", "EV", "u", "s", "3");
        assert!(wait_for(|| fake.rows.lock().unwrap().len() == 3), "rows arrive after the automatic reconnect");
        assert_eq!(fake.rows.lock().unwrap().clone(), vec!["EV:1", "EV:2", "EV:3"]);
        assert!(fake.reconnects.load(Ordering::Relaxed) >= 1);
        assert_eq!(m.stats().dropped, 0, "a dead connection must not count as a rejected row");
        m.flush_and_stop(Duration::from_secs(1));
    }

    #[test]
    fn a_poison_row_is_dropped_after_retries_without_blocking_the_rest() {
        let m = AuditMirror::new();
        let fake = Fake::new();
        fake.reject.lock().unwrap().push("BAD".to_string());
        m.set_sink(Some(fake.clone()));
        m.enqueue("t", "A", "u", "s", "1");
        m.enqueue("t", "BAD", "u", "s", "2");
        m.enqueue("t", "C", "u", "s", "3");
        assert!(wait_for(|| fake.rows.lock().unwrap().len() == 2 && m.stats().dropped == 1));
        assert_eq!(fake.rows.lock().unwrap().clone(), vec!["A:1", "C:3"]);
        m.flush_and_stop(Duration::from_secs(1));
    }

    #[test]
    fn queue_is_bounded_and_disabled_mirror_is_free() {
        let m = AuditMirror::new();
        m.enqueue("t", "EV", "u", "s", "x"); // no sink: ignored
        assert_eq!(m.stats().pending, 0);
        let fake = Fake::new();
        fake.down.store(true, Ordering::Relaxed);
        m.set_sink(Some(fake));
        for i in 0..(MAX_QUEUE + 50) {
            m.enqueue("t", "EV", "u", "s", &i.to_string());
        }
        let st = m.stats();
        assert!(st.pending as usize <= MAX_QUEUE && st.dropped >= 50, "pending={} dropped={}", st.pending, st.dropped);
        m.set_sink(None);
        assert_eq!(m.stats().pending, 0, "turning the mirror off discards the backlog");
        m.flush_and_stop(Duration::from_secs(1));
    }

    #[test]
    fn graceful_stop_flushes_what_is_left() {
        let m = AuditMirror::new();
        let fake = Fake::new();
        m.set_sink(Some(fake.clone()));
        for i in 0..300 {
            m.enqueue("t", "EV", "u", "s", &i.to_string());
        }
        m.flush_and_stop(Duration::from_secs(5));
        assert_eq!(fake.rows.lock().unwrap().len(), 300);
    }
}
