use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use kf_engine::engine::RunEvent;
use kf_wire::{run_cancel_channel, RUN_WAKE_CHANNEL};
use redis::aio::MultiplexedConnection;
use redis::{AsyncCommands, Client, Script};
use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot, watch, Notify};
use uuid::Uuid;

use crate::logging::{SampledErrorLogger, WorkerLogger};

pub const RATE_LIMIT_ALERT_CHANNEL: &str = "kf:rateLimit.alertHigh";
pub const ALERT_DEBOUNCE_TTL_SECONDS: u64 = 900;

/// Run a Redis async operation under `timeout_ms` (`0` disables timeout).
pub async fn with_redis_timeout<T, E, Fut>(
    timeout_ms: u64,
    op_name: &str,
    fut: Fut,
) -> Result<T, String>
where
    Fut: std::future::Future<Output = Result<T, E>>,
    E: std::fmt::Display,
{
    if timeout_ms == 0 {
        return fut.await.map_err(|e| format!("{op_name}: {e}"));
    }
    match tokio::time::timeout(Duration::from_millis(timeout_ms), fut).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(format!("{op_name}: {e}")),
        Err(_) => Err(format!("{op_name}: timed out after {timeout_ms}ms")),
    }
}

/// Open a `redis::Client` supporting `rediss://` TLS and optional `NODE_EXTRA_CA_CERTS` PEM bytes.
pub fn open_redis_client(url: &str, extra_ca_pem: Option<&[u8]>) -> Result<Client, String> {
    if url.starts_with("rediss://") {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        if let Some(pem) = extra_ca_pem {
            return Client::build_with_tls(
                url,
                redis::TlsCertificates {
                    client_tls: None,
                    root_cert: Some(pem.to_vec()),
                },
            )
            .map_err(|e| e.to_string());
        }
    }
    Client::open(url).map_err(|e| e.to_string())
}

/// Connect to Redis using `extra_ca_pem` when set, falling back to `fallback_ca_pem`
/// (public webpki roots when `None`) if TLS connection fails against `extra_ca_pem` on `rediss://`.
async fn connect_redis_with_ca_fallback<T, F, Fut>(
    url: &str,
    extra_ca_pem: Option<&[u8]>,
    fallback_ca_pem: Option<&[u8]>,
    timeout_ms: u64,
    label: &'static str,
    mut connect: F,
) -> Result<T, String>
where
    F: FnMut(Client) -> Fut,
    Fut: std::future::Future<Output = Result<T, redis::RedisError>>,
{
    let client = open_redis_client(url, extra_ca_pem)?;
    match with_redis_timeout(timeout_ms, label, connect(client)).await {
        Ok(v) => Ok(v),
        Err(first_err) if extra_ca_pem.is_some() && url.starts_with("rediss://") => {
            let fallback_client =
                open_redis_client(url, fallback_ca_pem).map_err(|_| first_err.clone())?;
            with_redis_timeout(timeout_ms, label, connect(fallback_client))
                .await
                .map_err(|_| first_err)
        }
        Err(err) => Err(err),
    }
}

/// Optional Redis client holder supporting lazy connection recovery when Redis goes away and back.
#[derive(Clone)]
pub struct RedisHandle {
    url: String,
    command_timeout_ms: u64,
    extra_ca_pem: Option<Arc<Vec<u8>>>,
    fallback_ca_pem: Option<Arc<Vec<u8>>>,
    manager: Arc<tokio::sync::Mutex<Option<MultiplexedConnection>>>,
}

impl RedisHandle {
    pub fn new(url: impl Into<String>, command_timeout_ms: u64) -> Self {
        Self {
            url: url.into(),
            command_timeout_ms,
            extra_ca_pem: None,
            fallback_ca_pem: None,
            manager: Arc::new(tokio::sync::Mutex::new(None)),
        }
    }

    pub fn with_extra_ca(mut self, pem: Option<Vec<u8>>) -> Self {
        self.extra_ca_pem = pem.map(Arc::new);
        self
    }

    #[doc(hidden)]
    pub fn with_fallback_ca(mut self, pem: Option<Vec<u8>>) -> Self {
        self.fallback_ca_pem = pem.map(Arc::new);
        self
    }

    pub fn extra_ca_pem(&self) -> Option<&[u8]> {
        self.extra_ca_pem.as_deref().map(Vec::as_slice)
    }

    pub fn fallback_ca_pem(&self) -> Option<&[u8]> {
        self.fallback_ca_pem.as_deref().map(Vec::as_slice)
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    pub fn command_timeout_ms(&self) -> u64 {
        self.command_timeout_ms
    }

    pub async fn get_conn(&self) -> Result<MultiplexedConnection, String> {
        {
            let guard = self.manager.lock().await;
            if let Some(ref mgr) = *guard {
                return Ok(mgr.clone());
            }
        }
        let mgr = connect_redis_with_ca_fallback(
            self.url.as_str(),
            self.extra_ca_pem(),
            self.fallback_ca_pem(),
            self.command_timeout_ms.max(500),
            "redis.connect",
            |c| async move { c.get_multiplexed_async_connection().await },
        )
        .await?;
        let mut guard = self.manager.lock().await;
        *guard = Some(mgr.clone());
        Ok(mgr)
    }

    pub async fn ping(&self) -> Result<(), String> {
        let mut conn = self.get_conn().await?;
        let _: String = with_redis_timeout(
            self.command_timeout_ms,
            "redis.ping",
            redis::cmd("PING").query_async(&mut conn),
        )
        .await?;
        Ok(())
    }

    /// Force reconnection attempt on next command (useful after severe transport errors).
    pub async fn reset(&self) {
        *self.manager.lock().await = None;
    }
}

/// Tracks billable compute time for kept vertices (`runner/src/worker/keptTime.ts`).
#[derive(Default)]
pub struct KeptTime {
    started: HashMap<String, Instant>,
    ran: HashMap<String, (Instant, Instant)>,
}

impl KeptTime {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn observe(&mut self, ev: &RunEvent) {
        if ev.loop_vertex_id.is_some() {
            return;
        }
        let Some(ref vid) = ev.vertex_id else {
            return;
        };
        match ev.event_type.as_str() {
            "vertex-started" => {
                self.started.insert(vid.clone(), Instant::now());
            }
            "vertex-built" => {
                if let Some(from) = self.started.get(vid).copied() {
                    self.ran.insert(vid.clone(), (from, Instant::now()));
                }
            }
            _ => {}
        }
    }

    pub fn ms_of(&self, vertex_ids: &[String]) -> u64 {
        let mut spans: Vec<(Instant, Instant)> = vertex_ids
            .iter()
            .filter_map(|id| self.ran.get(id).copied())
            .collect();
        spans.sort_by_key(|(from, _)| *from);
        let mut total = Duration::ZERO;
        let mut until: Option<Instant> = None;
        for (from, to) in spans {
            let start = match until {
                Some(u) if u > from => u,
                _ => from,
            };
            if to > start {
                total += to.duration_since(start);
            }
            until = Some(match until {
                Some(u) if u > to => u,
                _ => to,
            });
        }
        total.as_millis() as u64
    }
}

/// Suppresses engine-emitted `run-finished` until the worker commits terminal status
/// (`runner/src/worker/runFinishedGate.ts`).
pub struct RunFinishedGate {
    decided: bool,
    flow_run_id: String,
    handled: HashSet<String>,
    handled_in_loops: HashSet<String>,
}

impl RunFinishedGate {
    pub fn new(flow_run_id: impl Into<String>) -> Self {
        Self {
            decided: false,
            flow_run_id: flow_run_id.into(),
            handled: HashSet::new(),
            handled_in_loops: HashSet::new(),
        }
    }

    /// Returns `true` if the event should be forwarded downstream; suppresses `run-finished`.
    pub fn filter(&mut self, ev: &RunEvent) -> bool {
        if ev.event_type == "vertex-failed-handled" {
            if let Some(ref loop_id) = ev.loop_vertex_id {
                self.handled_in_loops.insert(loop_id.clone());
            } else if let Some(ref vid) = ev.vertex_id {
                self.handled.insert(vid.clone());
            }
        }
        ev.event_type != "run-finished"
    }

    pub fn handled_failures(&self) -> (Vec<String>, Vec<String>) {
        (
            self.handled.iter().cloned().collect(),
            self.handled_in_loops.iter().cloned().collect(),
        )
    }

    /// Emit the single authoritative `run-finished` event for this run.
    pub fn release(&mut self, status: &str) -> Option<RunEvent> {
        if self.decided {
            return None;
        }
        self.decided = true;
        Some(RunEvent {
            event_type: "run-finished".to_string(),
            run_id: self.flow_run_id.clone(),
            vertex_id: None,
            ts: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            status: Some(status.to_string()),
            reason: None,
            reused_from_run_id: None,
            error: None,
            loop_vertex_id: None,
            iteration_index: None,
            iteration_total: None,
            loop_iteration_path: None,
            attempt: None,
            max_tries: None,
            output_summary: None,
            usage: None,
            dropped_usage: None,
            category: "terminal",
        })
    }

    pub fn drop_event(&mut self) {
        self.decided = true;
    }
}

pub const DEFAULT_EVENT_QUEUE_LIMIT: usize = 4_096;
const RECONNECT_RETRY_DELAY_MS: u64 = 150;

struct QueuedEvent {
    payload: String,
    event_id: Option<String>,
    ack: Option<oneshot::Sender<Result<(), String>>>,
}

struct EventQueueState {
    queue: VecDeque<QueuedEvent>,
    closed: bool,
}

struct EventQueue {
    state: Mutex<EventQueueState>,
    max_queued: usize,
    dropped_shown_only: AtomicU64,
    notify: Notify,
}

impl EventQueue {
    fn new(max_queued: usize) -> Self {
        Self {
            state: Mutex::new(EventQueueState {
                queue: VecDeque::new(),
                closed: false,
            }),
            max_queued: max_queued.max(1),
            dropped_shown_only: AtomicU64::new(0),
            notify: Notify::new(),
        }
    }

    /// Enqueue an event enforcing Job 31.8:
    /// - When at capacity, drop shown-only events (`event_id.is_none()`: texts/content/logs) first
    ///   and count them.
    /// - Step/run events (`event_id.is_some()`) are NEVER dropped.
    fn push(
        &self,
        item: QueuedEvent,
        log: &WorkerLogger,
        sampled: &SampledErrorLogger,
        stream_key: &str,
    ) -> Result<(), String> {
        let mut dropped_ack: Option<oneshot::Sender<Result<(), String>>> = None;
        let mut dropped_count: Option<u64> = None;
        let mut qlen = 0usize;
        {
            let mut st = self.state.lock().expect("event queue lock");
            if st.closed {
                if let Some(ack) = item.ack {
                    let _ = ack.send(Err("run event emitter channel closed".to_string()));
                }
                return Err("run event emitter channel closed".to_string());
            }
            if st.queue.len() >= self.max_queued {
                if item.event_id.is_none() {
                    let count = self.dropped_shown_only.fetch_add(1, Ordering::Relaxed) + 1;
                    let qlen = st.queue.len();
                    if let Some(ack) = item.ack {
                        let _ = ack.send(Err(
                            "event queue full; dropped shown-only event".to_string(),
                        ));
                    }
                    drop(st);
                    sampled.log_warn(
                        log,
                        "run_event_queue_dropped_shown_only",
                        "run_event_queue_dropped_shown_only",
                        json!({
                            "stream": stream_key,
                            "dropped": count,
                            "queueLen": qlen,
                        }),
                    );
                    return Err("event queue full; dropped shown-only event".to_string());
                }
                if let Some(idx) = st.queue.iter().position(|q| q.event_id.is_none()) {
                    if let Some(evicted) = st.queue.remove(idx) {
                        dropped_ack = evicted.ack;
                        dropped_count =
                            Some(self.dropped_shown_only.fetch_add(1, Ordering::Relaxed) + 1);
                    }
                }
                // Even if queue contains only step/run events, never drop them.
                st.queue.push_back(item);
                qlen = st.queue.len();
            } else {
                st.queue.push_back(item);
            }
        }
        if let Some(ack) = dropped_ack {
            let _ = ack.send(Err(
                "event queue full; dropped shown-only event".to_string(),
            ));
        }
        if let Some(count) = dropped_count {
            sampled.log_warn(
                log,
                "run_event_queue_dropped_shown_only",
                "run_event_queue_dropped_shown_only",
                json!({
                    "stream": stream_key,
                    "dropped": count,
                    "queueLen": qlen,
                }),
            );
        }
        self.notify.notify_one();
        Ok(())
    }

    async fn pop_batch(&self, max_batch: usize) -> Vec<QueuedEvent> {
        loop {
            let notified = self.notify.notified();
            {
                let mut st = self.state.lock().expect("event queue lock");
                if !st.queue.is_empty() {
                    let take = st.queue.len().min(max_batch);
                    return st.queue.drain(..take).collect();
                }
                if st.closed {
                    return Vec::new();
                }
            }
            notified.await;
        }
    }

    fn len(&self) -> usize {
        self.state.lock().expect("event queue lock").queue.len()
    }
}

fn event_id_for_json(event_json: &str) -> Option<String> {
    let parsed = serde_json::from_str::<Value>(event_json).ok();
    let ev_type = parsed
        .as_ref()
        .and_then(|v| v.get("type").and_then(Value::as_str))
        .unwrap_or_default();
    let category = parsed
        .as_ref()
        .and_then(|v| v.get("category").and_then(Value::as_str))
        .unwrap_or_default();
    // Exact match to `runner/src/worker/runEventEmitter.ts::xaddRunEvent`:
    // content parts and log lines carry no `id`; every event that svc stores or bills carries one.
    let shown_only = category == "content" || ev_type.starts_with("log");
    if shown_only {
        None
    } else {
        Some(Uuid::new_v4().to_string())
    }
}

/// Redis Stream `XADD` emitter with bounded queue (drops shown-only texts/logs first, never
/// step/run events) and reconnect/resend for ID'd events (Jobs 31.7 & 31.8).
#[derive(Clone)]
pub struct RedisRunEventEmitter {
    stream_key: String,
    command_timeout_ms: u64,
    log: WorkerLogger,
    sampled: Arc<SampledErrorLogger>,
    queue: Arc<EventQueue>,
}

impl RedisRunEventEmitter {
    pub fn start(
        redis: RedisHandle,
        stream_key: String,
        maxlen: u64,
        log: WorkerLogger,
    ) -> Self {
        Self::start_with_queue_limit(redis, stream_key, maxlen, DEFAULT_EVENT_QUEUE_LIMIT, log)
    }

    pub fn start_with_queue_limit(
        redis: RedisHandle,
        stream_key: String,
        maxlen: u64,
        max_queued: usize,
        log: WorkerLogger,
    ) -> Self {
        let command_timeout_ms = redis.command_timeout_ms();
        let sampled = Arc::new(SampledErrorLogger::default());
        let queue = Arc::new(EventQueue::new(max_queued));
        let q_clone = Arc::clone(&queue);
        let r_clone = redis.clone();
        let sk = stream_key.clone();
        let l_clone = log.clone();
        let s_clone = Arc::clone(&sampled);

        tokio::spawn(async move {
            loop {
                let batch = q_clone.pop_batch(128).await;
                if batch.is_empty() {
                    break;
                }
                match xadd_events_batch(&r_clone, &sk, maxlen, &batch).await {
                    Ok(()) => {
                        for item in batch {
                            if let Some(ack) = item.ack {
                                let _ = ack.send(Ok(()));
                            }
                        }
                    }
                    Err(first_err) => {
                        // Job 31.7: `xadd_events_batch` already reset the connection; never resend
                        // shown-only texts/logs (`event_id.is_none()`), DO reconnect & resend ID'd
                        // step/run events (preserving their exact `event_id` for svc deduplication).
                        let mut retryable: Vec<QueuedEvent> = Vec::new();
                        for item in batch {
                            if item.event_id.is_some() {
                                retryable.push(item);
                            } else if let Some(ack) = item.ack {
                                let _ = ack.send(Err(first_err.clone()));
                            }
                        }
                        if retryable.is_empty() {
                            s_clone.log_warn(
                                &l_clone,
                                "run_event_xadd_failed",
                                "run_event_xadd_failed",
                                json!({ "stream": sk, "err": first_err }),
                            );
                        } else {
                            let mut retry_res =
                                xadd_events_batch(&r_clone, &sk, maxlen, &retryable).await;
                            if retry_res.is_err() {
                                tokio::time::sleep(Duration::from_millis(RECONNECT_RETRY_DELAY_MS))
                                    .await;
                                retry_res =
                                    xadd_events_batch(&r_clone, &sk, maxlen, &retryable).await;
                            }
                            if let Err(ref err) = retry_res {
                                s_clone.log_warn(
                                    &l_clone,
                                    "run_event_xadd_failed",
                                    "run_event_xadd_failed",
                                    json!({
                                        "stream": sk,
                                        "err": err,
                                        "droppedIds": retryable.len(),
                                    }),
                                );
                            }
                            for item in retryable {
                                if let Some(ack) = item.ack {
                                    let _ = ack.send(retry_res.clone());
                                }
                            }
                        }
                    }
                }
            }
        });

        Self {
            stream_key,
            command_timeout_ms,
            log,
            sampled,
            queue,
        }
    }

    pub fn dropped_shown_only(&self) -> u64 {
        self.queue.dropped_shown_only.load(Ordering::Relaxed)
    }

    pub fn queued_len(&self) -> usize {
        self.queue.len()
    }

    /// Queue a `RunEvent` (secret-redacted before serialization). Never blocks or fails a run.
    pub fn emit(&self, ev: &RunEvent, log_redactor: &WorkerLogger) {
        if let Ok(raw) = serde_json::to_string(ev) {
            let redacted = log_redactor.redact_text(&raw);
            let event_id = event_id_for_json(&redacted);
            let _ = self.queue.push(
                QueuedEvent {
                    payload: redacted,
                    event_id,
                    ack: None,
                },
                &self.log,
                &self.sampled,
                &self.stream_key,
            );
        }
    }

    /// Queue a raw JSON event (e.g. `vertex-content-block`, `log`, `log_truncated`)
    /// through the SAME ordered FIFO channel as lifecycle `RunEvent`s.
    pub fn emit_raw_json(&self, ev: &Value, log_redactor: &WorkerLogger) {
        if let Ok(raw) = serde_json::to_string(ev) {
            let redacted = log_redactor.redact_text(&raw);
            let event_id = event_id_for_json(&redacted);
            let _ = self.queue.push(
                QueuedEvent {
                    payload: redacted,
                    event_id,
                    ack: None,
                },
                &self.log,
                &self.sampled,
                &self.stream_key,
            );
        }
    }

    /// Queue a `RunEvent` through the same ordered FIFO channel and wait for it
    /// (and all previously queued events) to be committed to Redis.
    pub async fn emit_sync(&self, ev: &RunEvent, log_redactor: &WorkerLogger) -> Result<(), String> {
        let raw = serde_json::to_string(ev).map_err(|e| e.to_string())?;
        let redacted = log_redactor.redact_text(&raw);
        let event_id = event_id_for_json(&redacted);
        let (ack_tx, ack_rx) = oneshot::channel();
        self.queue.push(
            QueuedEvent {
                payload: redacted,
                event_id,
                ack: Some(ack_tx),
            },
            &self.log,
            &self.sampled,
            &self.stream_key,
        )?;
        let res = if self.command_timeout_ms == 0 {
            ack_rx
                .await
                .map_err(|_| "run event emitter dropped ack".to_string())?
        } else {
            match tokio::time::timeout(Duration::from_millis(self.command_timeout_ms), ack_rx).await
            {
                Ok(Ok(r)) => r,
                Ok(Err(_)) => Err("run event emitter dropped ack".to_string()),
                Err(_) => Err(format!(
                    "run event emit_sync timed out after {}ms",
                    self.command_timeout_ms
                )),
            }
        };
        if let Err(ref err) = res {
            self.sampled.log_warn(
                &self.log,
                "run_event_xadd_failed",
                "run_event_xadd_failed",
                json!({ "stream": self.stream_key, "err": err }),
            );
        }
        res
    }
}

async fn xadd_events_batch(
    redis_handle: &RedisHandle,
    stream_key: &str,
    maxlen: u64,
    batch: &[QueuedEvent],
) -> Result<(), String> {
    if batch.is_empty() {
        return Ok(());
    }
    let mut conn = redis_handle.get_conn().await?;
    let mut pipe = redis::pipe();
    for item in batch {
        let cmd = pipe.cmd("XADD");
        cmd.arg(stream_key)
            .arg("MAXLEN")
            .arg("~")
            .arg(maxlen)
            .arg("*")
            .arg("event")
            .arg(item.payload.as_str());
        if let Some(ref id) = item.event_id {
            cmd.arg("id").arg(id.as_str());
        }
    }
    let res: Result<Vec<String>, String> = with_redis_timeout(
        redis_handle.command_timeout_ms(),
        "redis.xadd",
        pipe.query_async(&mut conn),
    )
    .await;
    if res.is_err() {
        redis_handle.reset().await;
    }
    res.map(|_| ())
}

/// Process-level worker heartbeat written to `<prefix>:<workerId>` every 10s with 30s TTL.
pub struct ProcessHeartbeatHandle {
    stop_tx: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl ProcessHeartbeatHandle {
    pub fn start(
        redis: RedisHandle,
        key_prefix: String,
        worker_id: String,
        payload: Value,
        interval: Duration,
        ttl_seconds: u64,
        failed: &'static str,
        log: WorkerLogger,
    ) -> Self {
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let key = format!("{key_prefix}:{worker_id}");
        let value = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string());
        let sampled = SampledErrorLogger::default();

        let task = tokio::spawn(async move {
            loop {
                let res = async {
                    let mut conn = redis.get_conn().await?;
                    let _: () = with_redis_timeout(
                        redis.command_timeout_ms(),
                        "redis.process_heartbeat",
                        conn.set_ex(&key, &value, ttl_seconds),
                    )
                    .await?;
                    Ok::<(), String>(())
                }
                .await;
                if let Err(err) = res {
                    redis.reset().await;
                    sampled.log_warn(
                        &log,
                        failed,
                        failed,
                        json!({ "key": key, "err": err }),
                    );
                }
                tokio::select! {
                    _ = tokio::time::sleep(interval) => {}
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        });

        Self {
            stop_tx,
            task: Some(task),
        }
    }

    pub async fn stop(&mut self) {
        let _ = self.stop_tx.send(true);
        if let Some(t) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), t).await;
        }
    }
}

/// Shared ref-counted Redis Pub/Sub cancel subscriber with automatic reconnect and
/// `GET kf:run:cancel-requested:<flowRunId>` re-check on subscribe and after every reconnect.
/// Keyed by `(flow_run_id, enqueue_nonce)` so an old attempt finishing late cannot cancel Stop
/// for a newer attempt of the same run (Job 31.6).
#[derive(Clone)]
pub struct CancelSubscriber {
    redis: RedisHandle,
    cancel_key_prefix: String,
    targets: Arc<Mutex<HashMap<String, HashMap<String, watch::Sender<bool>>>>>,
    cmd_tx: mpsc::UnboundedSender<SubCmd>,
    stop_tx: Arc<watch::Sender<bool>>,
}

enum SubCmd {
    Subscribe(String),
    Unsubscribe(String),
}

impl CancelSubscriber {
    pub fn start(redis: RedisHandle, cancel_key_prefix: String, log: WorkerLogger) -> Self {
        let targets: Arc<Mutex<HashMap<String, HashMap<String, watch::Sender<bool>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<SubCmd>();
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let stop_tx = Arc::new(stop_tx);

        let t_clone = Arc::clone(&targets);
        let r_clone = redis.clone();
        let prefix = cancel_key_prefix.clone();

        tokio::spawn(async move {
            let sampled = SampledErrorLogger::default();
            loop {
                if *stop_rx.borrow() {
                    break;
                }
                let mut pubsub = match connect_redis_with_ca_fallback(
                    r_clone.url(),
                    r_clone.extra_ca_pem(),
                    r_clone.fallback_ca_pem(),
                    r_clone.command_timeout_ms().max(1000),
                    "cancel_sub.connect",
                    |c| async move { c.get_async_pubsub().await },
                )
                .await
                {
                    Ok(ps) => ps,
                    Err(e) => {
                        sampled.log_warn(
                            &log,
                            "cancel_sub_connect_failed",
                            "cancel_sub_connect_failed",
                            json!({ "err": e }),
                        );
                        tokio::select! {
                            _ = tokio::time::sleep(Duration::from_millis(250)) => continue,
                            _ = stop_rx.changed() => break,
                        }
                    }
                };

                // Re-subscribe all currently active runs and immediately check their cancel keys.
                let active_ids: Vec<String> = {
                    t_clone.lock().expect("cancel targets lock").keys().cloned().collect()
                };
                let mut broken = false;
                for run_id in active_ids {
                    if pubsub.subscribe(run_cancel_channel(&run_id)).await.is_err() {
                        broken = true;
                        break;
                    }
                    check_cancel_key(&r_clone, &prefix, &run_id, &t_clone).await;
                }
                if broken {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                }

                let mut msg_stream = pubsub.on_message();
                loop {
                    tokio::select! {
                        _ = stop_rx.changed() => {
                            if *stop_rx.borrow() {
                                return;
                            }
                        }
                        cmd = cmd_rx.recv() => {
                            match cmd {
                                Some(SubCmd::Subscribe(run_id)) => {
                                    drop(msg_stream);
                                    if pubsub.subscribe(run_cancel_channel(&run_id)).await.is_err() {
                                        break;
                                    }
                                    check_cancel_key(&r_clone, &prefix, &run_id, &t_clone).await;
                                    msg_stream = pubsub.on_message();
                                }
                                Some(SubCmd::Unsubscribe(run_id)) => {
                                    drop(msg_stream);
                                    let _ = pubsub.unsubscribe(run_cancel_channel(&run_id)).await;
                                    msg_stream = pubsub.on_message();
                                }
                                None => return,
                            }
                        }
                        next_msg = msg_stream.next() => {
                            match next_msg {
                                Some(msg) => {
                                    let chan = msg.get_channel_name();
                                    if let Some(run_id) = chan
                                        .strip_prefix("run:")
                                        .and_then(|s| s.strip_suffix(":cancel"))
                                    {
                                        fire_cancel(&t_clone, run_id);
                                    }
                                }
                                None => {
                                    // Connection dropped; reconnect outer loop.
                                    break;
                                }
                            }
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        });

        Self {
            redis,
            cancel_key_prefix,
            targets,
            cmd_tx,
            stop_tx,
        }
    }

    /// Register a `(flow_run_id, enqueue_nonce)` attempt for cancel notifications and
    /// immediately check the persistent cancel key.
    pub async fn register_attempt(
        &self,
        flow_run_id: &str,
        enqueue_nonce: &str,
    ) -> watch::Receiver<bool> {
        let (tx, rx) = watch::channel(false);
        let first = {
            let mut map = self.targets.lock().expect("cancel targets lock");
            let entry = map.entry(flow_run_id.to_string()).or_default();
            let first = entry.is_empty();
            entry.insert(enqueue_nonce.to_string(), tx);
            first
        };
        if first {
            let _ = self.cmd_tx.send(SubCmd::Subscribe(flow_run_id.to_string()));
        }
        // Always check immediately so a cancel written before subscribe is never missed.
        check_cancel_key(&self.redis, &self.cancel_key_prefix, flow_run_id, &self.targets).await;
        rx
    }

    /// Unregister a single `(flow_run_id, enqueue_nonce)` attempt, unsubscribing from Redis
    /// only when no attempts remain for `flow_run_id`.
    pub fn unregister_attempt(&self, flow_run_id: &str, enqueue_nonce: &str) {
        let empty = {
            let mut map = self.targets.lock().expect("cancel targets lock");
            if let Some(entry) = map.get_mut(flow_run_id) {
                entry.remove(enqueue_nonce);
                if entry.is_empty() {
                    map.remove(flow_run_id);
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        if empty {
            let _ = self.cmd_tx.send(SubCmd::Unsubscribe(flow_run_id.to_string()));
        }
    }

    /// Register a run for cancel notifications (empty nonce convenience wrapper).
    pub async fn register(&self, flow_run_id: &str) -> watch::Receiver<bool> {
        self.register_attempt(flow_run_id, "").await
    }

    pub fn unregister(&self, flow_run_id: &str) {
        self.unregister_attempt(flow_run_id, "");
    }

    pub fn stop(&self) {
        let _ = self.stop_tx.send(true);
    }
}

fn fire_cancel(
    targets: &Arc<Mutex<HashMap<String, HashMap<String, watch::Sender<bool>>>>>,
    flow_run_id: &str,
) {
    let map = targets.lock().expect("cancel targets lock");
    if let Some(senders) = map.get(flow_run_id) {
        for tx in senders.values() {
            let _ = tx.send(true);
        }
    }
}

async fn check_cancel_key(
    redis: &RedisHandle,
    prefix: &str,
    flow_run_id: &str,
    targets: &Arc<Mutex<HashMap<String, HashMap<String, watch::Sender<bool>>>>>,
) {
    let key = format!("{prefix}{flow_run_id}");
    if let Ok(mut conn) = redis.get_conn().await {
        let res: Result<Option<String>, String> = with_redis_timeout(
            redis.command_timeout_ms(),
            "redis.get_cancel_key",
            conn.get(&key),
        )
        .await;
        match res {
            Ok(Some(_)) => fire_cancel(targets, flow_run_id),
            Ok(None) => {}
            Err(_) => redis.reset().await,
        }
    }
}

/// Best-effort publish to `kf:run-wake` so idle workers serving `tiers` look right away
/// (`runner/src/worker/wakeWorkers.ts`).
pub async fn wake_workers(redis: &RedisHandle, tiers: &[String], log: &WorkerLogger) {
    let mut conn = match redis.get_conn().await {
        Ok(c) => c,
        Err(err) => {
            log.warn(
                "the workers will find the waiting runs a little later",
                json!({ "err": err }),
            );
            return;
        }
    };
    for tier in tiers {
        let tier_upper = tier.to_ascii_uppercase();
        let res: Result<i64, String> = with_redis_timeout(
            redis.command_timeout_ms(),
            "redis.publish_wake",
            conn.publish(RUN_WAKE_CHANNEL, &tier_upper),
        )
        .await;
        if let Err(err) = res {
            log.warn(
                "the workers will find the waiting runs a little later",
                json!({ "tier": tier_upper, "err": err }),
            );
            redis.reset().await;
            return;
        }
    }
}

/// Non-blocking subscriber for `kf:run-wake` (`runner/src/worker/wakeWorkers.ts`).
/// Never blocks boot; signals a wake-up on matching tier messages AND on (re)connect.
pub struct WakeSubscriber {
    notify: Arc<Notify>,
    heard: Arc<AtomicBool>,
    stop_tx: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl WakeSubscriber {
    pub fn start(redis_url: String, tiers: Vec<String>, log: WorkerLogger) -> Self {
        Self::start_with_extra_ca(redis_url, tiers, None, log)
    }

    pub fn start_with_extra_ca(
        redis_url: String,
        tiers: Vec<String>,
        extra_ca_pem: Option<Vec<u8>>,
        log: WorkerLogger,
    ) -> Self {
        Self::start_with_extra_ca_and_fallback(redis_url, tiers, extra_ca_pem, None, log)
    }

    #[doc(hidden)]
    pub fn start_with_extra_ca_and_fallback(
        redis_url: String,
        tiers: Vec<String>,
        extra_ca_pem: Option<Vec<u8>>,
        fallback_ca_pem: Option<Vec<u8>>,
        log: WorkerLogger,
    ) -> Self {
        let notify = Arc::new(Notify::new());
        let heard = Arc::new(AtomicBool::new(false));
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let allowed_tiers: HashSet<String> =
            tiers.into_iter().map(|t| t.to_ascii_uppercase()).collect();

        let n_clone = Arc::clone(&notify);
        let h_clone = Arc::clone(&heard);
        let task = tokio::spawn(async move {
            let sampled = SampledErrorLogger::default();
            let mut backoff_ms = 250u64;
            loop {
                if *stop_rx.borrow() {
                    break;
                }
                let mut pubsub = match connect_redis_with_ca_fallback(
                    redis_url.as_str(),
                    extra_ca_pem.as_deref(),
                    fallback_ca_pem.as_deref(),
                    2_000,
                    "wake_sub.connect",
                    |c| async move { c.get_async_pubsub().await },
                )
                .await
                {
                    Ok(ps) => ps,
                    Err(e) => {
                        sampled.log_warn(
                            &log,
                            "wake_sub_connect_failed",
                            "this worker hears no wake-ups; it finds its runs by looking for them",
                            json!({ "err": e }),
                        );
                        tokio::select! {
                            _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
                            _ = stop_rx.changed() => break,
                        }
                        backoff_ms = (backoff_ms * 2).min(5_000);
                        continue;
                    }
                };
                if let Err(e) = pubsub.subscribe(RUN_WAKE_CHANNEL).await {
                    sampled.log_warn(
                        &log,
                        "wake_sub_subscribe_failed",
                        "this worker hears no wake-ups; it finds its runs by looking for them",
                        json!({ "err": e.to_string() }),
                    );
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
                        _ = stop_rx.changed() => break,
                    }
                    backoff_ms = (backoff_ms * 2).min(5_000);
                    continue;
                }
                backoff_ms = 250;
                // Messages published while disconnected reached nobody: treat (re)connect as a wake-up.
                h_clone.store(true, Ordering::SeqCst);
                n_clone.notify_one();

                let mut msg_stream = pubsub.on_message();
                loop {
                    tokio::select! {
                        _ = stop_rx.changed() => {
                            if *stop_rx.borrow() {
                                return;
                            }
                        }
                        next_msg = msg_stream.next() => {
                            match next_msg {
                                Some(msg) => {
                                    if msg.get_channel_name() == RUN_WAKE_CHANNEL {
                                        if let Ok(payload) = msg.get_payload::<String>() {
                                            if allowed_tiers.contains(&payload.trim().to_ascii_uppercase()) {
                                                h_clone.store(true, Ordering::SeqCst);
                                                n_clone.notify_one();
                                            }
                                        }
                                    }
                                }
                                None => break,
                            }
                        }
                    }
                }
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(200)) => {}
                    _ = stop_rx.changed() => break,
                }
            }
        });

        Self {
            notify,
            heard,
            stop_tx,
            task: Some(task),
        }
    }

    pub fn notify(&self) -> Arc<Notify> {
        Arc::clone(&self.notify)
    }

    pub fn heard_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.heard)
    }

    pub fn stop(&mut self) {
        let _ = self.stop_tx.send(true);
        if let Some(t) = self.task.take() {
            t.abort();
        }
    }
}

impl Drop for WakeSubscriber {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Sliding-window rate-limit catalog entry.
#[derive(Debug, Clone)]
pub struct RateLimitCatalogEntry {
    pub max_requests: u64,
    pub window_seconds: u64,
    pub alert_threshold_pct: u64,
}

/// Phase-1A hardcoded catalog matching `runner/src/worker/rateLimitCatalog.ts` (`RATE_LIMIT_CATALOG_V1`).
/// Tracking-only in v1 (records sliding-window counters & 80% alerts; never blocks).
pub fn default_rate_limit_catalog(
    log: &WorkerLogger,
) -> HashMap<(String, String), RateLimitCatalogEntry> {
    let mut map = HashMap::new();
    map.insert(
        ("adp".to_string(), "core".to_string()),
        RateLimitCatalogEntry {
            max_requests: 120,
            window_seconds: 60,
            alert_threshold_pct: 80,
        },
    );
    log.warn(
        "rateLimit.catalog: using hardcoded Phase-1A catalog (spec §7.3/§10 reader pending)",
        json!({
            "coveredTuples": ["adp:core"],
            "note": "tracking-only (no enforcement); live svc /rate-limits/catalog reader not yet wired",
        }),
    );
    map
}

#[derive(Debug, Clone)]
pub struct RateLimitReading {
    pub current: u64,
    pub max: Option<u64>,
    pub utilization_pct: Option<u64>,
    pub remaining: Option<u64>,
    pub window_seconds: Option<u64>,
    pub observed_at_ms: u64,
}

impl RateLimitReading {
    pub fn unknown(now_ms: u64) -> Self {
        Self {
            current: 0,
            max: None,
            utilization_pct: None,
            remaining: None,
            window_seconds: None,
            observed_at_ms: now_ms,
        }
    }
}

const SLIDING_WINDOW_CONSUME_LUA: &str = r#"
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local member = ARGV[3]
local ttl = tonumber(ARGV[4])
redis.call('ZREMRANGEBYSCORE', key, '-inf', now - window)
redis.call('ZADD', key, now, member)
local count = redis.call('ZCARD', key)
redis.call('EXPIRE', key, ttl)
return count
"#;

/// Per-vendor Redis sliding-window rate limiter with debounced `kf:rateLimit.alertHigh` alerts.
#[derive(Clone)]
pub struct RedisRateLimiter {
    redis: RedisHandle,
    catalog: Arc<HashMap<(String, String), RateLimitCatalogEntry>>,
    log: WorkerLogger,
    consume_script: Script,
}

impl RedisRateLimiter {
    pub fn new(
        redis: RedisHandle,
        catalog: HashMap<(String, String), RateLimitCatalogEntry>,
        log: WorkerLogger,
    ) -> Self {
        Self {
            redis,
            catalog: Arc::new(catalog),
            log,
            consume_script: Script::new(SLIDING_WINDOW_CONSUME_LUA),
        }
    }

    pub async fn consume(
        &self,
        organization_id: &str,
        vendor: &str,
        limit_name: &str,
    ) -> RateLimitReading {
        let now_ms = chrono::Utc::now().timestamp_millis() as u64;
        let lookup_key = (vendor.to_ascii_lowercase(), limit_name.to_ascii_lowercase());
        let Some(entry) = self.catalog.get(&lookup_key) else {
            self.log.warn(
                "rateLimit.consume: unknown (vendor, limitName); not in catalog",
                json!({ "organizationId": organization_id, "vendor": vendor, "limitName": limit_name }),
            );
            return RateLimitReading::unknown(now_ms);
        };
        let key = format!(
            "rl:{}:{}:{}",
            organization_id.to_ascii_lowercase(),
            vendor.to_ascii_lowercase(),
            limit_name.to_ascii_lowercase()
        );
        let window_ms = entry.window_seconds * 1000;
        let ttl_seconds = entry.window_seconds * 2;
        let member = format!("{now_ms}:{:08x}", rand::random::<u32>());

        let mut conn = match self.redis.get_conn().await {
            Ok(c) => c,
            Err(err) => {
                self.log.warn(
                    "rateLimit.consume: redis call failed; returning UNKNOWN_READING",
                    json!({ "err": err, "vendor": vendor, "limitName": limit_name }),
                );
                return RateLimitReading::unknown(now_ms);
            }
        };
        let count_res: Result<u64, String> = with_redis_timeout(
            self.redis.command_timeout_ms(),
            "rateLimit.consume",
            self.consume_script
                .key(&key)
                .arg(now_ms)
                .arg(window_ms)
                .arg(&member)
                .arg(ttl_seconds)
                .invoke_async(&mut conn),
        )
        .await;
        let count = match count_res {
            Ok(c) => c,
            Err(err) => {
                self.redis.reset().await;
                self.log.warn(
                    "rateLimit.consume: redis call failed; returning UNKNOWN_READING",
                    json!({ "err": err, "vendor": vendor, "limitName": limit_name }),
                );
                return RateLimitReading::unknown(now_ms);
            }
        };
        let pct = if entry.max_requests > 0 {
            Some((count * 100) / entry.max_requests)
        } else {
            None
        };
        let reading = RateLimitReading {
            current: count,
            max: Some(entry.max_requests),
            utilization_pct: pct,
            remaining: Some(entry.max_requests.saturating_sub(count)),
            window_seconds: Some(entry.window_seconds),
            observed_at_ms: now_ms,
        };
        if let Some(u) = pct {
            if u >= entry.alert_threshold_pct {
                self.maybe_emit_alert(organization_id, vendor, limit_name, &reading, now_ms)
                    .await;
            }
        }
        reading
    }

    async fn maybe_emit_alert(
        &self,
        organization_id: &str,
        vendor: &str,
        limit_name: &str,
        reading: &RateLimitReading,
        now_ms: u64,
    ) {
        let debounce_key = format!(
            "rl:lastalert:{}:{}:{}",
            organization_id.to_ascii_lowercase(),
            vendor.to_ascii_lowercase(),
            limit_name.to_ascii_lowercase()
        );
        let Ok(mut conn) = self.redis.get_conn().await else {
            return;
        };
        let set_res: Result<Option<String>, String> = with_redis_timeout(
            self.redis.command_timeout_ms(),
            "rateLimit.alertDebounce",
            redis::cmd("SET")
                .arg(&debounce_key)
                .arg(now_ms.to_string())
                .arg("EX")
                .arg(ALERT_DEBOUNCE_TTL_SECONDS)
                .arg("NX")
                .query_async(&mut conn),
        )
        .await;
        if !matches!(set_res, Ok(Some(ref ok)) if ok == "OK") {
            return;
        }
        let payload = json!({
            "organizationId": organization_id,
            "vendor": vendor,
            "limitName": limit_name,
            "utilizationPct": reading.utilization_pct.unwrap_or(0),
            "current": reading.current,
            "max": reading.max.unwrap_or(0),
            "observedAt": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        });
        let _: Result<i64, String> = with_redis_timeout(
            self.redis.command_timeout_ms(),
            "rateLimit.alertPublish",
            conn.publish(RATE_LIMIT_ALERT_CHANNEL, payload.to_string()),
        )
        .await;
    }
}

/// Per-provider LLM circuit breaker (`runner/src/worker/redisCircuitBreaker.ts`): one for all runs of a worker.
#[derive(Clone)]
pub struct RedisCircuitBreaker {
    redis: RedisHandle,
    key_prefix: String,
    threshold: u64,
    window_sec: u64,
    cooldown_sec: u64,
    log: WorkerLogger,
    state: Arc<Mutex<BreakerState>>,
}

#[derive(Default)]
struct BreakerState {
    /// Every provider ever heard of, so that what another worker has found out arrives here too.
    known: HashSet<String>,
    tripped: HashSet<String>,
    /// Reports on their way to Redis.
    pending: Vec<tokio::task::JoinHandle<()>>,
}

impl RedisCircuitBreaker {
    pub fn new(
        redis: RedisHandle,
        key_prefix: String,
        threshold: u64,
        window_sec: u64,
        cooldown_sec: u64,
        log: WorkerLogger,
    ) -> Self {
        Self {
            redis,
            key_prefix,
            threshold,
            window_sec,
            cooldown_sec,
            log,
            state: Arc::new(Mutex::new(BreakerState::default())),
        }
    }

    fn fails_key(&self, provider: &str) -> String {
        format!("{}:fails:{provider}", self.key_prefix)
    }

    fn tripped_key(&self, provider: &str) -> String {
        format!("{}:tripped:{provider}", self.key_prefix)
    }

    fn state(&self) -> std::sync::MutexGuard<'_, BreakerState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Tripped providers move to the back.
    pub fn healthy_first<T>(&self, candidates: Vec<T>, provider_of: impl Fn(&T) -> &str) -> Vec<T> {
        let mut state = self.state();
        let (mut healthy, demoted): (Vec<T>, Vec<T>) = candidates.into_iter().partition(|candidate| {
            let provider = provider_of(candidate).to_ascii_lowercase();
            let works = !state.tripped.contains(&provider);
            state.known.insert(provider);
            works
        });
        healthy.extend(demoted);
        healthy
    }

    pub async fn record_failure(&self, provider: &str, kind: &str) {
        let provider = provider.to_ascii_lowercase();
        self.state().known.insert(provider.clone());
        let fails_key = self.fails_key(&provider);
        let result = async {
            let mut conn = self.redis.get_conn().await?;
            let mut pipe = redis::pipe();
            pipe.atomic().incr(&fails_key, 1u64).cmd("EXPIRE").arg(&fails_key).arg(self.window_sec).arg("NX");
            let (count, _): (u64, i64) = with_redis_timeout(self.redis.command_timeout_ms(), "circuitBreaker.recordFailure", pipe.query_async(&mut conn)).await?;
            if count >= self.threshold {
                let _: () = with_redis_timeout(self.redis.command_timeout_ms(), "circuitBreaker.trip", conn.set_ex(self.tripped_key(&provider), "1", self.cooldown_sec)).await?;
                self.state().tripped.insert(provider.clone());
            }
            Ok::<_, String>(())
        }
        .await;
        if let Err(err) = result {
            self.log.warn("circuitBreaker.reportFailure: redis call failed; continuing", json!({ "err": err, "provider": provider, "kind": kind }));
        }
    }

    pub async fn record_success(&self, provider: &str) {
        let provider = provider.to_ascii_lowercase();
        self.state().known.insert(provider.clone());
        let result = async {
            let mut conn = self.redis.get_conn().await?;
            with_redis_timeout::<u64, _, _>(self.redis.command_timeout_ms(), "circuitBreaker.clearFailureCount", conn.del(self.fails_key(&provider))).await
        }
        .await;
        if let Err(err) = result {
            self.log.warn("circuitBreaker.reportSuccess: redis call failed; continuing", json!({ "err": err, "provider": provider }));
        }
    }

    /// A step doesn't wait for Redis.
    fn report(&self, write: impl std::future::Future<Output = ()> + Send + 'static) {
        let mut state = self.state();
        state.pending.retain(|report| !report.is_finished());
        state.pending.push(tokio::spawn(write));
    }

    /// Takes over what all workers have found out. While Redis is away, every provider counts as healthy.
    pub async fn refresh(&self) {
        let pending = std::mem::take(&mut self.state().pending);
        for report in pending {
            let _ = report.await;
        }
        let providers: Vec<String> = self.state().known.iter().cloned().collect();
        if providers.is_empty() {
            return;
        }
        let keys: Vec<String> = providers.iter().map(|provider| self.tripped_key(provider)).collect();
        let found = async {
            let mut conn = self.redis.get_conn().await?;
            with_redis_timeout::<Vec<Option<String>>, _, _>(self.redis.command_timeout_ms(), "circuitBreaker.mget", redis::cmd("MGET").arg(&keys).query_async(&mut conn)).await
        }
        .await;
        let tripped = match found {
            Ok(found) => providers.into_iter().zip(found).filter_map(|(provider, tripped)| tripped.map(|_| provider)).collect(),
            Err(err) => {
                self.redis.reset().await;
                self.log.warn("circuitBreaker.refresh: redis call failed; treating all providers healthy", json!({ "err": err }));
                HashSet::new()
            }
        };
        self.state().tripped = tripped;
    }
}

impl kf_engine::models::CircuitBreaker for RedisCircuitBreaker {
    fn pick_healthy_order(&self, candidates: Vec<kf_engine::models::ResolvedCandidate>) -> Vec<kf_engine::models::ResolvedCandidate> {
        self.healthy_first(candidates, |candidate| &candidate.provider)
    }

    fn report_success(&self, provider: &str) {
        let (breaker, provider) = (self.clone(), provider.to_string());
        self.report(async move { breaker.record_success(&provider).await });
    }

    fn report_failure(&self, provider: &str, kind: &'static str) {
        let (breaker, provider) = (self.clone(), provider.to_string());
        self.report(async move { breaker.record_failure(&provider, kind).await });
    }

    /// Nothing else tells us that a model of a tier has been missing since its key was changed.
    fn report_skipped(&self, provider: &str, tier_key: &str, reason: &str) {
        self.log.warn("tier_model_skipped", json!({ "provider": provider, "tierKey": tier_key, "reason": reason }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn emit_sync_uses_single_command_timeout_when_redis_hangs() {
        // Accept TCP connections and never reply so every Redis command waits for its timeout.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind blackhole");
        let addr = listener.local_addr().expect("local addr");
        let server = tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                match listener.accept().await {
                    Ok((sock, _)) => held.push(sock),
                    Err(_) => break,
                }
            }
        });

        let timeout_ms = 250u64;
        let redis = RedisHandle::new(format!("redis://{addr}/"), timeout_ms);
        let log = WorkerLogger::stdout();
        let emitter = RedisRunEventEmitter::start(redis, "kf:test:events".to_string(), 1000, log.clone());

        // Enqueue 500 events (4 batches of 128) ahead of run-finished.
        for _ in 0..500 {
            let ev = RunEvent {
                event_type: "vertex-started".to_string(),
                run_id: "run-1".to_string(),
                vertex_id: Some("v1".to_string()),
                ts: "2026-01-01T00:00:00.000Z".to_string(),
                status: None,
                reason: None,
                reused_from_run_id: None,
                error: None,
                loop_vertex_id: None,
                iteration_index: None,
                iteration_total: None,
                loop_iteration_path: None,
                attempt: None,
                max_tries: None,
                output_summary: None,
                usage: None,
                dropped_usage: None,
                category: "lifecycle",
            };
            emitter.emit(&ev, &log);
        }

        let finished = RunEvent {
            event_type: "run-finished".to_string(),
            run_id: "run-1".to_string(),
            vertex_id: None,
            ts: "2026-01-01T00:00:00.000Z".to_string(),
            status: Some("SUCCEEDED".to_string()),
            reason: None,
            reused_from_run_id: None,
            error: None,
            loop_vertex_id: None,
            iteration_index: None,
            iteration_total: None,
            loop_iteration_path: None,
            attempt: None,
            max_tries: None,
            output_summary: None,
            usage: None,
            dropped_usage: None,
            category: "terminal",
        };
        let started = Instant::now();
        let res = emitter.emit_sync(&finished, &log).await;
        let elapsed = started.elapsed();

        server.abort();
        assert!(res.is_err(), "emit_sync must fail when Redis hangs: {res:?}");
        assert!(
            res.as_ref().unwrap_err().contains("timed out"),
            "expected timeout error, got: {res:?}"
        );
        assert!(
            elapsed < Duration::from_millis(timeout_ms * 2 + 150),
            "emit_sync waited {elapsed:?}, expected single ~{timeout_ms}ms timeout instead of per-batch waits"
        );
    }
}
