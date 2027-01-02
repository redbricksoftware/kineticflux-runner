use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use kf_worker::config::WorkerConfig;
use kf_worker::fallback::{
    drain_terminal_fallback_once, FallbackBackoffMap, HttpRunTerminalNotifier,
};
use kf_worker::handler::{handle_claimed_run, HandlerDeps};
use kf_worker::lifecycle::{RunningAttempts, WorkerEnd};
use kf_worker::logging::{MemoryLogSink, WorkerLogger};
use kf_worker::metrics::WorkerMetrics;
use kf_worker::pg_run_source::PostgresRunSource;
use kf_worker::redis_runtime::{CancelSubscriber, RedisHandle};
use kf_worker::run_source::{
    ClaimedRun, FinishRunResult, FlowRunRecord, InMemoryRunSource, RunSource, RunSourceError,
    SecretRefRecord, TerminalOutcome,
};
use kf_worker::svc_client::{ConnectorInstanceResolver, SvcInternalClient, TerminalEventBody};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{watch, Notify};
use tokio_postgres::NoTls;
use uuid::Uuid;

fn pg_admin_url() -> String {
    std::env::var("KF_TEST_PG_ADMIN_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            "postgres://kf_admin:kf_admin_pw@127.0.0.1:15435/kf_d2_test?sslmode=disable".to_string()
        })
}

fn pg_worker_url() -> String {
    std::env::var("KF_TEST_PG_WORKER_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            "postgres://kf_worker_user:kf_worker_pw@127.0.0.1:15435/kf_d2_test?sslmode=disable"
                .to_string()
        })
}

fn redis_url() -> String {
    std::env::var("KF_TEST_REDIS_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "redis://127.0.0.1:16399".to_string())
}

fn term_dir() -> PathBuf {
    std::env::var("TERMINAL_FALLBACK_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp/kf-a2-j31p2-term"))
}

fn art_dir() -> PathBuf {
    std::env::var("ARTIFACT_FALLBACK_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp/kf-a2-j31p2-art"))
}

fn base_config(fallback_term: &std::path::Path) -> WorkerConfig {
    let map = HashMap::from([
        (
            "INTERNAL_SERVICE_TOKEN".to_string(),
            "test-internal-token-32-chars-min!".to_string(),
        ),
        (
            "SVC_INTERNAL_URL".to_string(),
            "http://127.0.0.1:19999".to_string(),
        ),
        ("REDIS_URL".to_string(), redis_url()),
        (
            "TERMINAL_FALLBACK_DIR".to_string(),
            fallback_term.display().to_string(),
        ),
        (
            "ARTIFACT_FALLBACK_DIR".to_string(),
            art_dir().display().to_string(),
        ),
    ]);
    let mut cfg = WorkerConfig::from_lookup(|k| map.get(k).cloned()).expect("base config");
    cfg.allow_insecure_http = true;
    cfg.allow_private_ips = true;
    cfg.heartbeat_interval_s = 1;
    cfg.abort_grace_ms = 250;
    cfg
}

fn make_deps(
    run_source: Arc<dyn RunSource>,
    cut_off_rx: watch::Receiver<Option<WorkerEnd>>,
) -> (HandlerDeps, Arc<MemoryLogSink>) {
    let sink = Arc::new(MemoryLogSink::default());
    let log = WorkerLogger::with_sink("j31p2-worker:1".to_string(), sink.clone());
    let redis = RedisHandle::new(&redis_url(), 2000);
    let cancel_subscriber =
        CancelSubscriber::start(redis, "kf:j31p2:cancel:".to_string(), log.clone());
    let deps = HandlerDeps {
        config: base_config(&term_dir()),
        worker_id: "j31p2-worker:1".to_string(),
        log,
        metrics: WorkerMetrics::new(4),
        run_source,
        svc_client: None,
        connector_resolver: None,
        terminal_notifier: None,
        event_emitter: None,
        cancel_subscriber,
        running_attempts: RunningAttempts::new(),
        cut_off_rx,
        artifact_store: None,
        tier_model_resolver: None,
        circuit_breaker: None,
        conversation_store: None,
        rate_limiter: None,
        manifest_secret_inputs: None,
        heartbeat_max_silence_ms: None,
        wake_redis: None,
    };
    (deps, sink)
}

#[derive(Default)]
struct RetryCall {
    seed: Option<Value>,
    _delay_ms: u64,
    kept_compute_ms: u64,
}

struct RecordingSource {
    inner: InMemoryRunSource,
    retries: Mutex<Vec<RetryCall>>,
}

impl RecordingSource {
    fn new(run: FlowRunRecord) -> Self {
        let inner = InMemoryRunSource::new();
        inner.enqueue(run, "USER");
        Self {
            inner,
            retries: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl RunSource for RecordingSource {
    async fn require_functions(&self) -> Result<(), RunSourceError> {
        self.inner.require_functions().await
    }
    async fn register_worker(
        &self,
        worker_id: &str,
        tiers: &[String],
        steps: &[String],
        runner_version: Option<&str>,
        runner_instance_id: Option<&str>,
    ) -> Result<(), RunSourceError> {
        self.inner
            .register_worker(worker_id, tiers, steps, runner_version, runner_instance_id)
            .await
    }
    async fn beat_worker(&self, worker_id: &str) -> Result<bool, RunSourceError> {
        self.inner.beat_worker(worker_id).await
    }
    async fn claim_next_run(
        &self,
        worker_id: &str,
        runner_version: &str,
        runner_instance_id: &str,
        nonce: &str,
    ) -> Result<Option<ClaimedRun>, RunSourceError> {
        self.inner
            .claim_next_run(worker_id, runner_version, runner_instance_id, nonce)
            .await
    }
    async fn claimed_run(
        &self,
        worker_id: &str,
        nonce: &str,
    ) -> Result<Option<ClaimedRun>, RunSourceError> {
        self.inner.claimed_run(worker_id, nonce).await
    }
    async fn load_run(
        &self,
        flow_run_id: &str,
        enqueue_nonce: &str,
    ) -> Result<Option<FlowRunRecord>, RunSourceError> {
        self.inner.load_run(flow_run_id, enqueue_nonce).await
    }
    async fn get_secret_refs(
        &self,
        flow_run_id: &str,
        enqueue_nonce: &str,
        ref_ids: &[String],
    ) -> Result<Vec<SecretRefRecord>, RunSourceError> {
        self.inner
            .get_secret_refs(flow_run_id, enqueue_nonce, ref_ids)
            .await
    }
    async fn get_platform_setting(&self, key: &str) -> Result<Option<String>, RunSourceError> {
        self.inner.get_platform_setting(key).await
    }
    async fn times_lost(
        &self,
        flow_run_id: &str,
        enqueue_nonce: &str,
    ) -> Result<u32, RunSourceError> {
        self.inner.times_lost(flow_run_id, enqueue_nonce).await
    }
    async fn record_first_write(
        &self,
        flow_run_id: &str,
        enqueue_nonce: &str,
        harmless: bool,
    ) -> Result<bool, RunSourceError> {
        self.inner
            .record_first_write(flow_run_id, enqueue_nonce, harmless)
            .await
    }
    async fn record_stop(&self, attempts: &[(String, String)]) -> Result<u64, RunSourceError> {
        self.inner.record_stop(attempts).await
    }
    async fn heartbeat(
        &self,
        flow_run_id: &str,
        enqueue_nonce: &str,
    ) -> Result<bool, RunSourceError> {
        self.inner.heartbeat(flow_run_id, enqueue_nonce).await
    }
    async fn persist_vertex_config_hashes(
        &self,
        flow_run_id: &str,
        enqueue_nonce: &str,
        hashes: &std::collections::BTreeMap<String, String>,
    ) -> Result<bool, RunSourceError> {
        self.inner
            .persist_vertex_config_hashes(flow_run_id, enqueue_nonce, hashes)
            .await
    }
    async fn finish_run(
        &self,
        outcome: TerminalOutcome,
    ) -> Result<Option<FinishRunResult>, RunSourceError> {
        self.inner.finish_run(outcome).await
    }
    async fn reset_for_retry(
        &self,
        flow_run_id: &str,
        expected_nonce: &str,
        seed_outputs: Option<Value>,
        retry_after_ms: u64,
        kept_compute_ms: u64,
    ) -> Result<Option<u32>, RunSourceError> {
        self.retries.lock().unwrap().push(RetryCall {
            seed: seed_outputs.clone(),
            _delay_ms: retry_after_ms,
            kept_compute_ms,
        });
        self.inner
            .reset_for_retry(
                flow_run_id,
                expected_nonce,
                seed_outputs,
                retry_after_ms,
                kept_compute_ms,
            )
            .await
    }
    async fn give_back_run(
        &self,
        flow_run_id: &str,
        enqueue_nonce: &str,
        as_new_attempt: bool,
    ) -> Result<bool, RunSourceError> {
        self.inner
            .give_back_run(flow_run_id, enqueue_nonce, as_new_attempt)
            .await
    }
}

fn make_run(snap: Value, timeout_seconds: Option<u64>, auto_retry: bool, max_retries: u32) -> FlowRunRecord {
    FlowRunRecord {
        flow_run_id: Uuid::new_v4().to_string(),
        organization_id: Uuid::new_v4().to_string(),
        flow_id: Uuid::new_v4().to_string(),
        flow_name: Some("j31p2-flow".into()),
        status: "QUEUED".into(),
        attempt: 1,
        max_retries,
        auto_retry,
        inputs: json!({}),
        flow_snapshot: snap,
        timeout_seconds,
        actor_user_id: None,
        session_id: None,
        principal_id: None,
        kind: None,
        target_vertex_id: None,
        seed_outputs: None,
        parent_flow_run_id: None,
        enqueue_nonce: Uuid::new_v4().to_string(),
        execution_target_agent_id: None,
        organization_is_active: Some(true),
        prepared_steps: None,
        prepared_graph: None,
        cancel_requested_at: None,
    }
}

async fn spawn_http_mock() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let path = first.split_whitespace().nth(1).unwrap_or("/");
                let (status, reason, body) = match path {
                    "/fast" => {
                        tokio::time::sleep(Duration::from_millis(60)).await;
                        (200, "OK", r#"{"ok":true}"#)
                    }
                    "/slow" => {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        (200, "OK", r#"{"ok":true}"#)
                    }
                    "/write" => (200, "OK", r#"{"written":true}"#),
                    "/a500" => (500, "Internal Server Error", r#"{"error":"boom"}"#),
                    "/fb" => (200, "OK", r#"{"fb":true}"#),
                    "/c503" => {
                        tokio::time::sleep(Duration::from_millis(120)).await;
                        (503, "Service Unavailable", r#"{"error":"temp"}"#)
                    }
                    _ => (200, "OK", r#"{"ok":true}"#),
                };
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    format!("http://127.0.0.1:{port}")
}

#[tokio::test]
async fn timed_out_readonly_retries_without_kept_outputs() {
    let origin = spawn_http_mock().await;
    let snap = json!({
        "nodes": [
            {
                "id": "fast_get",
                "componentId": "kineticflux.http_request",
                "componentVersion": 10,
                "data": { "method": "GET", "url": format!("{origin}/fast") }
            },
            {
                "id": "slow_get",
                "componentId": "kineticflux.http_request",
                "componentVersion": 10,
                "data": { "method": "GET", "url": format!("{origin}/slow") }
            }
        ],
        "edges": [
            { "source": "fast_get", "sourceHandle": "response", "target": "slow_get", "targetHandle": "trigger" }
        ]
    });
    let src = Arc::new(RecordingSource::new(make_run(snap, Some(1), true, 2)));
    let claimed = src.inner.claim("j31p2-worker:1", "USER", "default", &[]).await.unwrap().unwrap();
    let (_tx, rx) = watch::channel(None);
    let (deps, _sink) = make_deps(src.clone(), rx);

    let st = handle_claimed_run(&deps, claimed).await;
    assert_eq!(st, "RETRIED", "logs:\n{}", _sink.lines().join("\n"));
    let retries = src.retries.lock().unwrap();
    assert_eq!(retries.len(), 1);
    assert!(retries[0].seed.is_none(), "TIMED_OUT retry must not keep seed outputs: {:?}", retries[0].seed);
    assert_eq!(retries[0].kept_compute_ms, 0, "TIMED_OUT retry must reset kept_compute_ms to 0");
}

#[tokio::test]
async fn timed_out_unsafe_does_not_retry() {
    let origin = spawn_http_mock().await;
    let snap = json!({
        "nodes": [
            {
                "id": "post_step",
                "componentId": "kineticflux.http_request",
                "componentVersion": 10,
                "data": { "method": "POST", "url": format!("{origin}/write"), "bodyType": "json", "body": {} }
            },
            {
                "id": "slow_get",
                "componentId": "kineticflux.http_request",
                "componentVersion": 10,
                "data": { "method": "GET", "url": format!("{origin}/slow") }
            }
        ],
        "edges": [
            { "source": "post_step", "sourceHandle": "response", "target": "slow_get", "targetHandle": "trigger" }
        ]
    });
    let src = Arc::new(RecordingSource::new(make_run(snap, Some(1), true, 2)));
    let claimed = src.inner.claim("j31p2-worker:1", "USER", "default", &[]).await.unwrap().unwrap();
    let (_tx, rx) = watch::channel(None);
    let (deps, sink) = make_deps(src.clone(), rx);

    let st = handle_claimed_run(&deps, claimed).await;
    assert_eq!(st, "TIMED_OUT", "logs:\n{}", sink.lines().join("\n"));
    assert!(src.retries.lock().unwrap().is_empty(), "must not retry when write step ran before timeout");
    let logs = sink.lines().join("\n");
    assert!(logs.contains("skipping_retry_would_repeat_writes"), "expected would_repeat log:\n{logs}");
}

#[tokio::test]
async fn fallback_has_written_blocks_retry_but_readonly_fallback_allows_it() {
    let origin = spawn_http_mock().await;

    // 1. Write fallback (POST /fb) behind handled error edge of fail_a -> blocks retry of unhandled 503 fail_c.
    let snap_write = json!({
        "nodes": [
            { "id": "t", "componentId": "generic.webhook_trigger", "componentVersion": 1, "data": {} },
            {
                "id": "fail_a",
                "componentId": "kineticflux.http_request",
                "componentVersion": 10,
                "data": { "method": "GET", "url": format!("{origin}/a500"), "retryOnFail": false }
            },
            {
                "id": "fallback_b",
                "componentId": "kineticflux.http_request",
                "componentVersion": 10,
                "data": { "method": "POST", "url": format!("{origin}/fb"), "bodyType": "json", "body": {} }
            },
            {
                "id": "fail_c",
                "componentId": "kineticflux.http_request",
                "componentVersion": 10,
                "data": { "method": "GET", "url": format!("{origin}/c503"), "retryOnFail": false }
            }
        ],
        "edges": [
            { "source": "t", "sourceHandle": "payload", "target": "fail_a", "targetHandle": "trigger" },
            { "source": "fail_a", "sourceHandle": "__error__", "kind": "ERROR", "target": "fallback_b", "targetHandle": "trigger" },
            { "source": "fallback_b", "sourceHandle": "response", "target": "fail_c", "targetHandle": "trigger" }
        ]
    });
    let src_w = Arc::new(RecordingSource::new(make_run(snap_write, Some(15), true, 2)));
    let claimed_w = src_w.inner.claim("j31p2-worker:1", "USER", "default", &[]).await.unwrap().unwrap();
    let (_tx_w, rx_w) = watch::channel(None);
    let (deps_w, sink_w) = make_deps(src_w.clone(), rx_w);

    let st_w = handle_claimed_run(&deps_w, claimed_w).await;
    assert_eq!(st_w, "FAILED", "write fallback behind handled error must block auto-retry; logs:\n{}", sink_w.lines().join("\n"));
    assert!(src_w.retries.lock().unwrap().is_empty(), "logs:\n{}", sink_w.lines().join("\n"));
    let logs_w = sink_w.lines().join("\n");
    assert!(
        logs_w.contains("skipping_retry_fallback_has_written"),
        "expected skipping_retry_fallback_has_written log:\n{logs_w} (all entries: {:?})",
        sink_w.lines()
    );

    // 2. Control: read-only fallback (GET /fb) -> retry IS allowed.
    let snap_ro = json!({
        "nodes": [
            { "id": "t", "componentId": "generic.webhook_trigger", "componentVersion": 1, "data": {} },
            {
                "id": "fail_a",
                "componentId": "kineticflux.http_request",
                "componentVersion": 10,
                "data": { "method": "GET", "url": format!("{origin}/a500"), "retryOnFail": false }
            },
            {
                "id": "fallback_b",
                "componentId": "kineticflux.http_request",
                "componentVersion": 10,
                "data": { "method": "GET", "url": format!("{origin}/fb") }
            },
            {
                "id": "fail_c",
                "componentId": "kineticflux.http_request",
                "componentVersion": 10,
                "data": { "method": "GET", "url": format!("{origin}/c503"), "retryOnFail": false }
            }
        ],
        "edges": [
            { "source": "t", "sourceHandle": "payload", "target": "fail_a", "targetHandle": "trigger" },
            { "source": "fail_a", "sourceHandle": "__error__", "kind": "ERROR", "target": "fallback_b", "targetHandle": "trigger" },
            { "source": "fallback_b", "sourceHandle": "response", "target": "fail_c", "targetHandle": "trigger" }
        ]
    });
    let src_ro = Arc::new(RecordingSource::new(make_run(snap_ro, Some(15), true, 2)));
    let claimed_ro = src_ro.inner.claim("j31p2-worker:1", "USER", "default", &[]).await.unwrap().unwrap();
    let (_tx_ro, rx_ro) = watch::channel(None);
    let (deps_ro, _sink_ro) = make_deps(src_ro.clone(), rx_ro);

    let st_ro = handle_claimed_run(&deps_ro, claimed_ro).await;
    assert_eq!(st_ro, "RETRIED", "read-only fallback must not block auto-retry");
    assert_eq!(src_ro.retries.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn terminal_fallback_written_before_post_survives_abort_and_deletes_on_ok_or_400() {
    let dir = std::env::temp_dir().join(format!("kf-a2-j31p5-{}", Uuid::new_v4()));
    tokio::fs::create_dir_all(&dir).await.unwrap();
    let sink = Arc::new(MemoryLogSink::default());
    let log = WorkerLogger::with_sink("j31p5:1".into(), sink.clone());

    let body = TerminalEventBody {
        organization_id: Uuid::new_v4().to_string(),
        flow_id: Uuid::new_v4().to_string(),
        flow_name: Some("j31p5-flow".into()),
        status: "FAILED".into(),
        error_type: Some("Error".into()),
        error_message: Some("boom".into()),
        finished_at: "2027-01-01T00:00:00.000Z".into(),
        run_finished_sent: Some(true),
    };

    // 1. Hanging svc: file must exist BEFORE the POST responds, and survive task abort.
    let hang_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hang_port = hang_listener.local_addr().unwrap().port();
    let accepted = Arc::new(Notify::new());
    let accepted_c = Arc::clone(&accepted);
    let _hang_srv = tokio::spawn(async move {
        let mut sockets = Vec::new();
        while let Ok((s, _)) = hang_listener.accept().await {
            accepted_c.notify_waiters();
            sockets.push(s);
        }
    });
    let hang_svc = SvcInternalClient::new(
        &format!("http://127.0.0.1:{hang_port}"),
        "test-internal-token-32-chars-min!",
    )
    .unwrap()
    .with_retry_delays_ms(vec![0]);
    let notifier = HttpRunTerminalNotifier::new(hang_svc, dir.clone(), log.clone())
        .with_retry_delays_ms(vec![0, 0]);
    let run_id = Uuid::new_v4().to_string();
    let expected_file = dir.join(format!("{run_id}.json"));

    let task = tokio::spawn({
        let n = notifier.clone();
        let rid = run_id.clone();
        let b = body.clone();
        async move {
            n.post_terminal(&rid, &b).await;
        }
    });

    tokio::time::timeout(Duration::from_secs(2), accepted.notified())
        .await
        .expect("hanging svc should accept POST");
    assert!(
        expected_file.exists(),
        "fallback file must already be written to disk while POST is in flight"
    );

    // Simulate shutdown aborting the hanging POST task.
    task.abort();
    let _ = task.await;
    assert!(
        expected_file.exists(),
        "fallback file must survive shutdown abort of hanging POST"
    );
    let raw = tokio::fs::read_to_string(&expected_file).await.unwrap();
    let parsed: Value = serde_json::from_str(&raw).expect("valid fallback JSON");
    assert_eq!(parsed["flowRunId"], run_id);

    // 2. Drain against healthy svc (200 OK): delivered and deleted from disk.
    let ok_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ok_port = ok_listener.local_addr().unwrap().port();
    let delivered = Arc::new(AtomicUsize::new(0));
    let delivered_c = Arc::clone(&delivered);
    let respond_400 = Arc::new(AtomicBool::new(false));
    let respond_400_c = Arc::clone(&respond_400);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = ok_listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 8192];
            let _ = sock.read(&mut buf).await;
            delivered_c.fetch_add(1, Ordering::SeqCst);
            let resp = if respond_400_c.load(Ordering::SeqCst) {
                "HTTP/1.1 400 Bad Request\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}"
            } else {
                "HTTP/1.1 204 No Content\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
            };
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });
    let ok_svc = SvcInternalClient::new(
        &format!("http://127.0.0.1:{ok_port}"),
        "test-internal-token-32-chars-min!",
    )
    .unwrap()
    .with_retry_delays_ms(vec![0]);
    let backoff = FallbackBackoffMap::default();
    drain_terminal_fallback_once(&dir, &ok_svc, &log, &backoff).await;
    assert_eq!(delivered.load(Ordering::SeqCst), 1);
    assert!(
        !expected_file.exists(),
        "drained fallback file must be deleted; logs:\n{}",
        sink.lines().join("\n")
    );

    // 3. Direct post_terminal on 200 OK and 400 Bad Request leave 0 files on disk.
    let ok_notifier = HttpRunTerminalNotifier::new(ok_svc, dir.clone(), log)
        .with_retry_delays_ms(vec![0]);
    let rid_ok = Uuid::new_v4().to_string();
    ok_notifier.post_terminal(&rid_ok, &body).await;
    assert!(!dir.join(format!("{rid_ok}.json")).exists());

    respond_400.store(true, Ordering::SeqCst);
    let rid_400 = Uuid::new_v4().to_string();
    ok_notifier.post_terminal(&rid_400, &body).await;
    assert!(!dir.join(format!("{rid_400}.json")).exists());

    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn cleanup_keyed_by_run_and_nonce_preserves_new_attempt_cancel() {
    let url = redis_url();
    let redis = RedisHandle::new(&url, 2000);
    let log = WorkerLogger::with_sink("j31p6:1".into(), Arc::new(MemoryLogSink::default()));
    let sub = CancelSubscriber::start(redis.clone(), "kf:j31p6:cancel:".into(), log);
    let attempts = RunningAttempts::new();

    let run_id = Uuid::new_v4().to_string();
    let n1 = "nonce-1";
    let n2 = "nonce-2";

    assert!(!attempts.insert(run_id.clone(), n1.to_string()));
    assert!(!attempts.insert(run_id.clone(), n2.to_string()));

    let rx1 = sub.register_attempt(&run_id, n1).await;
    let mut rx2 = sub.register_attempt(&run_id, n2).await;

    // Wait briefly for Redis Pub/Sub subscribe command to take effect.
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Old attempt finishes and cleans up.
    sub.unregister_attempt(&run_id, n1);
    attempts.remove_attempt(&run_id, n1);
    tokio::time::sleep(Duration::from_millis(100)).await;

    assert!(attempts.has_run(&run_id), "new attempt must remain tracked");
    let snap = attempts.snapshot();
    assert_eq!(snap, vec![(run_id.clone(), n2.to_string())]);

    // Publish cancel on real Redis channel; new attempt must still receive it!
    let client = redis::Client::open(url).expect("redis client");
    let mut conn = client.get_multiplexed_async_connection().await.expect("redis conn");
    let _: i64 = redis::cmd("PUBLISH")
        .arg(format!("run:{run_id}:cancel"))
        .arg("1")
        .query_async(&mut conn)
        .await
        .expect("publish cancel");

    let t = Instant::now();
    tokio::time::timeout(Duration::from_secs(2), rx2.changed())
        .await
        .expect("new attempt must still receive Redis cancel after old attempt unregistered")
        .unwrap();
    assert!(*rx2.borrow(), "rx2 should be true (took {:?})", t.elapsed());
    assert!(!*rx1.borrow(), "unregistered old attempt rx1 must not be notified");

    sub.unregister_attempt(&run_id, n2);
    attempts.remove_attempt(&run_id, n2);
    assert!(!attempts.has_run(&run_id));
    sub.stop();
}

#[tokio::test]
async fn pg_terminal_fallback_survives_hanging_svc_shutdown_abort() {
    let (admin, conn) = tokio_postgres::connect(&pg_admin_url(), NoTls)
        .await
        .expect("connect admin postgres (kf-ext-a2-pg)");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let pg = Arc::new(PostgresRunSource::new(pg_worker_url()).expect("PostgresRunSource"));
    let worker_id = format!("j31p5-pg-{}", Uuid::new_v4());
    let steps = kf_engine::engine::supported_step_specs();
    pg.register_worker(
        &worker_id,
        &["HIGH".to_string(), "DEFAULT".to_string(), "LOW".to_string()],
        &steps,
        Some("0.1.0"),
        Some(&worker_id),
    )
    .await
    .expect("register worker");

    let snap = json!({
        "nodes": [
            { "id": "t", "componentId": "generic.webhook_trigger", "componentVersion": 1, "data": {} }
        ],
        "edges": []
    });
    let org_id: Uuid = admin
        .query_one(
            r#"INSERT INTO organizations (name, slug, "runsMaxConcurrent", "isActive")
               VALUES ('j31p5-org', gen_random_uuid()::text, 5, true)
               RETURNING "organizationId""#,
            &[],
        )
        .await
        .expect("insert org")
        .get(0);
    let flow_id: Uuid = admin
        .query_one(
            r#"INSERT INTO flows ("organizationId", name) VALUES ($1, 'j31p5-flow') RETURNING "flowId""#,
            &[&org_id],
        )
        .await
        .expect("insert flow")
        .get(0);
    let inserted_id: Uuid = admin
        .query_one(
            r#"INSERT INTO flow_runs (
                 "organizationId", "flowId", status, "triggeredBy", "priorityTier",
                 "flowSnapshot", inputs, "enqueueNonce", "stepSetId", attempt, "enqueuedAt"
               )
               VALUES ($1, $2, 'QUEUED', 'API', 'DEFAULT'::public.run_priority_tier_enum,
                       $3::jsonb, '{}'::jsonb, gen_random_uuid(),
                       runner_v1.step_set(ARRAY['generic.webhook_trigger@1']::text[]), 1, now())
               RETURNING "flowRunId""#,
            &[&org_id, &flow_id, &snap],
        )
        .await
        .expect("insert queued run")
        .get(0);
    // Cancel any leftover QUEUED rows from earlier tests in the shared PG DB so we claim our run.
    let _ = admin
        .execute(
            r#"UPDATE flow_runs SET status = 'CANCELLED' WHERE status = 'QUEUED' AND "flowRunId" <> $1"#,
            &[&inserted_id],
        )
        .await;
    let claim_nonce = Uuid::new_v4().to_string();
    let claimed = pg
        .claim_next_run(&worker_id, "0.1.0", &worker_id, &claim_nonce)
        .await
        .expect("claim_next_run")
        .expect("expected a claimed run");
    assert_eq!(claimed.flow_run_id, inserted_id.to_string());
    let run_id = claimed.flow_run_id.clone();

    let dir = std::env::temp_dir().join(format!("kf-a2-j31p5-pg-{}", Uuid::new_v4()));
    tokio::fs::create_dir_all(&dir).await.unwrap();

    // Hanging svc accepts POST and holds socket open forever.
    let hang_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hang_port = hang_listener.local_addr().unwrap().port();
    let accepted = Arc::new(Notify::new());
    let accepted_c = Arc::clone(&accepted);
    let _hang_srv = tokio::spawn(async move {
        let mut sockets = Vec::new();
        while let Ok((s, _)) = hang_listener.accept().await {
            accepted_c.notify_waiters();
            sockets.push(s);
        }
    });

    let (_cut_tx, cut_rx) = watch::channel(None);
    let (mut deps, _sink) = make_deps(pg.clone(), cut_rx);
    deps.worker_id = worker_id.clone();
    let hang_svc = SvcInternalClient::new(
        &format!("http://127.0.0.1:{hang_port}"),
        "test-internal-token-32-chars-min!",
    )
    .unwrap()
    .with_retry_delays_ms(vec![0]);
    deps.terminal_notifier = Some(HttpRunTerminalNotifier::new(
        hang_svc,
        dir.clone(),
        deps.log.clone(),
    ));

    let deps = Arc::new(deps);
    let task = tokio::spawn({
        let d = Arc::clone(&deps);
        async move { handle_claimed_run(&d, claimed).await }
    });

    tokio::time::timeout(Duration::from_secs(5), accepted.notified())
        .await
        .expect("hanging svc must receive terminal POST");

    // Verify Postgres row is already SUCCEEDED and fallback file is already on disk.
    let run_uuid = Uuid::parse_str(&run_id).expect("valid uuid");
    let row_status: String = admin
        .query_one(
            r#"SELECT status::text FROM flow_runs WHERE "flowRunId" = $1"#,
            &[&run_uuid],
        )
        .await
        .expect("query flow_runs status")
        .get(0);
    assert_eq!(row_status, "SUCCEEDED");
    let expected_file = dir.join(format!("{run_id}.json"));
    assert!(
        expected_file.exists(),
        "fallback file must exist on disk while hanging svc holds terminal POST"
    );

    // Abort handler task (simulating shutdown timeout cutting off runtime.rs:743).
    task.abort();
    let _ = task.await;
    assert!(
        expected_file.exists(),
        "fallback file must survive handler shutdown abort"
    );

    // Drain against healthy mock svc -> delivered once & file deleted.
    let ok_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ok_port = ok_listener.local_addr().unwrap().port();
    let delivered = Arc::new(AtomicUsize::new(0));
    let delivered_c = Arc::clone(&delivered);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = ok_listener.accept().await {
            let mut buf = vec![0u8; 8192];
            let _ = sock.read(&mut buf).await;
            delivered_c.fetch_add(1, Ordering::SeqCst);
            let resp = b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
            let _ = sock.write_all(resp).await;
        }
    });
    let ok_svc = SvcInternalClient::new(
        &format!("http://127.0.0.1:{ok_port}"),
        "test-internal-token-32-chars-min!",
    )
    .unwrap()
    .with_retry_delays_ms(vec![0]);
    let backoff = FallbackBackoffMap::default();
    drain_terminal_fallback_once(&dir, &ok_svc, &deps.log, &backoff).await;
    assert_eq!(delivered.load(Ordering::SeqCst), 1);
    assert!(!expected_file.exists(), "drained fallback file must be deleted");

    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn timed_out_after_grace_with_prior_post_sends_only_one_post() {
    // Target server counts POST /charge calls.
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target_listener.local_addr().unwrap().port();
    let post_count = Arc::new(AtomicUsize::new(0));
    let post_count_c = Arc::clone(&post_count);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = target_listener.accept().await {
            let pc = Arc::clone(&post_count_c);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("POST /charge") {
                    pc.fetch_add(1, Ordering::SeqCst);
                }
                let resp = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 11\r\nconnection: close\r\n\r\n{\"ok\":true}";
                let _ = sock.write_all(resp).await;
            });
        }
    });

    // Hanging svc ignores abort_rx on /resolved-credentials so abort_grace_ms MUST abort the run mid-step.
    let hang_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hang_port = hang_listener.local_addr().unwrap().port();
    let _hang_srv = tokio::spawn(async move {
        let mut sockets = Vec::new();
        while let Ok((mut s, _)) = hang_listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let n = s.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            if req.contains("/resolved-credentials") {
                sockets.push(s);
            } else {
                let _ = s
                    .write_all(b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                    .await;
            }
        }
    });

    let conn_id = "01a2cc6f-61a1-7008-a9e7-076f74d5f633";
    let snap = json!({
        "nodes": [
            {
                "id": "post_charge",
                "componentId": "kineticflux.http_request",
                "componentVersion": 10,
                "data": { "method": "POST", "url": format!("http://127.0.0.1:{target_port}/charge"), "bodyType": "json", "body": {} }
            },
            {
                "id": "hang_slack",
                "componentId": "slack.slack_list_channels",
                "componentVersion": 1,
                "data": { "connectorInstanceId": conn_id }
            }
        ],
        "edges": [
            { "source": "post_charge", "sourceHandle": "response", "target": "hang_slack", "targetHandle": "trigger" }
        ]
    });

    let src = Arc::new(RecordingSource::new(make_run(snap, Some(1), true, 2)));
    let claimed = src.inner.claim("j31p2-worker:1", "USER", "default", &[]).await.unwrap().unwrap();
    let (_tx, rx) = watch::channel(None);
    let (mut deps, sink) = make_deps(src.clone(), rx);
    deps.config.abort_grace_ms = 120;
    let svc = SvcInternalClient::new(
        &format!("http://127.0.0.1:{hang_port}"),
        "test-internal-token-32-chars-min!",
    )
    .unwrap()
    .with_retry_delays_ms(vec![0]);
    deps.svc_client = Some(svc.clone());
    deps.connector_resolver = Some(ConnectorInstanceResolver::new(svc, true));

    let st = handle_claimed_run(&deps, claimed).await;
    assert_eq!(st, "TIMED_OUT", "logs:\n{}", sink.lines().join("\n"));
    assert!(src.retries.lock().unwrap().is_empty(), "must not retry after prior POST even when aborted after grace");
    assert_eq!(post_count.load(Ordering::SeqCst), 1, "prior POST must only be sent once");
    let logs = sink.lines().join("\n");
    assert!(logs.contains("run_aborted_after_grace"), "expected grace abort log:\n{logs}");
    assert!(logs.contains("skipping_retry_would_repeat_writes"), "expected would_repeat log:\n{logs}");
}

#[tokio::test]
async fn stop_after_grace_preserves_finished_step_outputs() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target_listener.local_addr().unwrap().port();
    let fast_done = Arc::new(Notify::new());
    let fast_done_c = Arc::clone(&fast_done);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = target_listener.accept().await {
            let fd = Arc::clone(&fast_done_c);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let _ = sock.read(&mut buf).await;
                let resp = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 19\r\nconnection: close\r\n\r\n{\"saved\":\"yes-123\"}";
                let _ = sock.write_all(resp).await;
                fd.notify_one();
            });
        }
    });

    let hang_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hang_port = hang_listener.local_addr().unwrap().port();
    let hang_hit = Arc::new(Notify::new());
    let hang_hit_c = Arc::clone(&hang_hit);
    let _hang_srv = tokio::spawn(async move {
        let mut sockets = Vec::new();
        while let Ok((mut s, _)) = hang_listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let n = s.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            if req.contains("/resolved-credentials") {
                hang_hit_c.notify_one();
                sockets.push(s);
            } else {
                let _ = s
                    .write_all(b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                    .await;
            }
        }
    });

    let conn_id = "01a2cc6f-61a1-7008-a9e7-076f74d5f633";
    let snap = json!({
        "nodes": [
            {
                "id": "fast_get",
                "componentId": "kineticflux.http_request",
                "componentVersion": 10,
                "data": { "method": "GET", "url": format!("http://127.0.0.1:{target_port}/fast") }
            },
            {
                "id": "hang_slack",
                "componentId": "slack.slack_list_channels",
                "componentVersion": 1,
                "data": { "connectorInstanceId": conn_id }
            }
        ],
        "edges": [
            { "source": "fast_get", "sourceHandle": "response", "target": "hang_slack", "targetHandle": "trigger" }
        ]
    });

    let run = make_run(snap, Some(30), false, 0);
    let run_id = run.flow_run_id.clone();
    let src = Arc::new(RecordingSource::new(run));
    let claimed = src.inner.claim("j31p2-worker:1", "USER", "default", &[]).await.unwrap().unwrap();
    let (_tx, rx) = watch::channel(None);
    let (mut deps, _sink) = make_deps(src.clone(), rx);
    deps.config.abort_grace_ms = 120;
    let svc = SvcInternalClient::new(
        &format!("http://127.0.0.1:{hang_port}"),
        "test-internal-token-32-chars-min!",
    )
    .unwrap()
    .with_retry_delays_ms(vec![0]);
    deps.svc_client = Some(svc.clone());
    deps.connector_resolver = Some(ConnectorInstanceResolver::new(svc, true));

    let deps = Arc::new(deps);
    let task = tokio::spawn({
        let d = Arc::clone(&deps);
        async move { handle_claimed_run(&d, claimed).await }
    });

    // Wait until fast_get finished and hang_slack is stuck on svc, then ensure Redis pubsub
    // subscription is active before sending Stop via Redis.
    tokio::time::timeout(Duration::from_secs(5), fast_done.notified()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), hang_hit.notified()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;

    let client = redis::Client::open(redis_url()).expect("redis client");
    let mut conn = client.get_multiplexed_async_connection().await.expect("redis conn");
    let _: i64 = redis::cmd("PUBLISH")
        .arg(format!("run:{run_id}:cancel"))
        .arg("1")
        .query_async(&mut conn)
        .await
        .expect("publish cancel");

    let st = tokio::time::timeout(Duration::from_secs(5), task).await.unwrap().unwrap();
    assert_eq!(st, "CANCELLED");
    let outcome = src
        .inner
        .get_state(&run_id)
        .unwrap()
        .last_outcome
        .expect("terminal outcome must be stored");
    let res = outcome.result.expect("CANCELLED result must preserve completed step outputs");
    let body = &res["outputs"]["fast_get"]["body"];
    assert_eq!(body["saved"], "yes-123", "expected fast_get output preserved in: {res}");
}
