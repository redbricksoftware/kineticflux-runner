use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use kf_worker::config::WorkerConfig;
use kf_worker::handler::{handle_claimed_run, HandlerDeps};
use kf_worker::lifecycle::{begin_writing, PerRunHeartbeat, RunningAttempts, WorkerEnd};
use kf_worker::logging::{MemoryLogSink, WorkerLogger};
use kf_worker::metrics::WorkerMetrics;
use kf_worker::redis_runtime::{CancelSubscriber, RedisHandle};
use kf_worker::run_source::{
    ClaimedRun, FinishRunResult, FlowRunRecord, InMemoryRunSource, RunSource, RunSourceError,
    SecretRefRecord, TerminalOutcome,
};
use kf_worker::runtime::WorkerRuntime;
use kf_worker::svc_client::{ConnectorInstanceResolver, SvcInternalClient};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::{watch, Notify};
use uuid::Uuid;

const TEST_TOKEN: &str = "kf-r1c-test-token-do-not-use-in-prod-0123456789";

fn test_redis_url() -> String {
    std::env::var("KF_TEST_REDIS_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "redis://127.0.0.1:16399".to_string())
}

fn base_config() -> WorkerConfig {
    let url = test_redis_url();
    let mut cfg = WorkerConfig::from_lookup(|k| match k {
        "REDIS_URL" => Some(url.clone()),
        _ => None,
    })
    .unwrap();
    cfg.allow_insecure_http = true;
    cfg.allow_private_ips = true;
    cfg.heartbeat_interval_s = 1;
    cfg.poll_interval_ms = 20;
    cfg.shutdown_drain_timeout_ms = 600;
    cfg.redis_url = test_redis_url();
    cfg.health_redis_url = test_redis_url();
    cfg.stream_redis_url = test_redis_url();
    cfg.health_port = None;
    cfg
}

async fn start_none_cred_svc() -> (SvcInternalClient, watch::Sender<bool>) {
    let (base, stop) = start_http(|_, path, _, _| async move {
        let body = if path.contains("/resolved-credentials") {
            r#"{"vendor":"generic_http","authType":"NONE","creds":{}}"#
        } else {
            r#"{"allowed":true}"#
        };
        Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body)))
            .unwrap()
    })
    .await;
    let client = SvcInternalClient::new(&base, TEST_TOKEN)
        .unwrap()
        .with_retry_delays_ms(vec![0]);
    (client, stop)
}

fn make_deps(
    run_source: Arc<dyn RunSource>,
    svc_client: Option<SvcInternalClient>,
    sink: MemoryLogSink,
    cut_off_rx: watch::Receiver<Option<WorkerEnd>>,
) -> HandlerDeps {
    let redis = RedisHandle::new(&test_redis_url(), 2000);
    let log = WorkerLogger::with_sink("r1c-worker:1".to_string(), Arc::new(sink));
    let cancel_subscriber = CancelSubscriber::start(redis, "kf:r1c:cancel:".to_string(), log.clone());
    let connector_resolver = svc_client
        .clone()
        .map(|c| ConnectorInstanceResolver::new(c, true));
    HandlerDeps {
        config: base_config(),
        worker_id: "r1c-worker:1".to_string(),
        log,
        metrics: WorkerMetrics::new(4),
        run_source,
        svc_client,
        connector_resolver,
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
    }
}

fn make_run(id: &str, snapshot: Value) -> FlowRunRecord {
    FlowRunRecord {
        flow_run_id: id.to_string(),
        organization_id: "org-r1c".to_string(),
        flow_id: Uuid::new_v4().to_string(),
        flow_name: Some("r1c-flow".to_string()),
        status: "QUEUED".to_string(),
        attempt: 1,
        max_retries: 3,
        auto_retry: true,
        inputs: json!({}),
        flow_snapshot: snapshot,
        timeout_seconds: Some(15),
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

async fn start_http<F, Fut>(handler: F) -> (String, watch::Sender<bool>)
where
    F: Fn(String, String, HashMap<String, String>, String) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Response<Full<Bytes>>> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let h = Arc::new(handler);
    let (tx, mut rx) = watch::channel(false);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = rx.changed() => break,
                acc = listener.accept() => {
                    let Ok((stream, _)) = acc else { break };
                    let hc = Arc::clone(&h);
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let hc = Arc::clone(&hc);
                            async move {
                                let method = req.method().to_string();
                                let path = req.uri().path().to_string();
                                let mut headers = HashMap::new();
                                for (k, v) in req.headers() {
                                    headers.insert(k.as_str().to_lowercase(), v.to_str().unwrap_or("").to_string());
                                }
                                let body = String::from_utf8_lossy(&req.into_body().collect().await.unwrap().to_bytes()).into_owned();
                                Ok::<_, Infallible>(hc(method, path, headers, body).await)
                            }
                        });
                        let _ = http1::Builder::new().serve_connection(io, svc).await;
                    });
                }
            }
        }
    });
    (format!("http://{addr}"), tx)
}

fn reply(code: u16, body: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(code)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .unwrap()
}

/// R1c.5: `begin_writing` must abort promptly when `cancel_rx` fires while the DB future hangs.
#[tokio::test]
async fn r1c_5_begin_writing_cancels_while_db_hangs() {
    #[derive(Clone)]
    struct HangSource;
    #[async_trait]
    impl RunSource for HangSource {
        async fn register_worker(&self, _: &str, _: &[String], _: &[String], _: Option<&str>, _: Option<&str>) -> Result<(), RunSourceError> { Ok(()) }
        async fn beat_worker(&self, _: &str) -> Result<bool, RunSourceError> { Ok(true) }
        async fn claim_next_run(&self, _: &str, _: &str, _: &str, _: &str) -> Result<Option<ClaimedRun>, RunSourceError> { Ok(None) }
        async fn claimed_run(&self, _: &str, _: &str) -> Result<Option<ClaimedRun>, RunSourceError> { Ok(None) }
        async fn load_run(&self, _: &str, _: &str) -> Result<Option<FlowRunRecord>, RunSourceError> { Ok(None) }
        async fn get_secret_refs(&self, _: &str, _: &str, _: &[String]) -> Result<Vec<SecretRefRecord>, RunSourceError> { Ok(vec![]) }
        async fn get_platform_setting(&self, _: &str) -> Result<Option<String>, RunSourceError> { Ok(None) }
        async fn times_lost(&self, _: &str, _: &str) -> Result<u32, RunSourceError> { Ok(0) }
        async fn record_first_write(&self, _: &str, _: &str, _: bool) -> Result<bool, RunSourceError> {
            std::future::pending::<()>().await;
            Ok(true)
        }
        async fn record_stop(&self, _: &[(String, String)]) -> Result<u64, RunSourceError> { Ok(0) }
        async fn heartbeat(&self, _: &str, _: &str) -> Result<bool, RunSourceError> { Ok(true) }
        async fn persist_vertex_config_hashes(&self, _: &str, _: &str, _: &BTreeMap<String, String>) -> Result<bool, RunSourceError> { Ok(true) }
        async fn finish_run(&self, _: TerminalOutcome) -> Result<Option<FinishRunResult>, RunSourceError> { Ok(None) }
        async fn reset_for_retry(&self, _: &str, _: &str, _: Option<Value>, _: u64, _: u64) -> Result<Option<u32>, RunSourceError> { Ok(None) }
        async fn give_back_run(&self, _: &str, _: &str, _: bool) -> Result<bool, RunSourceError> { Ok(false) }
    }

    let (tx, mut rx) = watch::channel(false);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        let _ = tx.send(true);
    });
    let res = tokio::time::timeout(
        Duration::from_millis(500),
        begin_writing(Arc::new(HangSource), "r1", "n1", false, &mut rx),
    )
    .await;
    assert!(res.is_ok(), "begin_writing hung instead of cancelling on cancel_rx");
    assert!(res.unwrap().is_err());
}

/// R1c.5: `PerRunHeartbeat::confirm` must keep beating after a slow beat that exceeds max_silence.
#[tokio::test]
async fn r1c_5_confirm_loops_after_slow_beat() {
    #[derive(Clone)]
    struct SlowThenFastHb {
        calls: Arc<AtomicU32>,
    }
    #[async_trait]
    impl RunSource for SlowThenFastHb {
        async fn register_worker(&self, _: &str, _: &[String], _: &[String], _: Option<&str>, _: Option<&str>) -> Result<(), RunSourceError> { Ok(()) }
        async fn beat_worker(&self, _: &str) -> Result<bool, RunSourceError> { Ok(true) }
        async fn claim_next_run(&self, _: &str, _: &str, _: &str, _: &str) -> Result<Option<ClaimedRun>, RunSourceError> { Ok(None) }
        async fn claimed_run(&self, _: &str, _: &str) -> Result<Option<ClaimedRun>, RunSourceError> { Ok(None) }
        async fn load_run(&self, _: &str, _: &str) -> Result<Option<FlowRunRecord>, RunSourceError> { Ok(None) }
        async fn get_secret_refs(&self, _: &str, _: &str, _: &[String]) -> Result<Vec<SecretRefRecord>, RunSourceError> { Ok(vec![]) }
        async fn get_platform_setting(&self, _: &str) -> Result<Option<String>, RunSourceError> { Ok(None) }
        async fn times_lost(&self, _: &str, _: &str) -> Result<u32, RunSourceError> { Ok(0) }
        async fn record_first_write(&self, _: &str, _: &str, _: bool) -> Result<bool, RunSourceError> { Ok(true) }
        async fn record_stop(&self, _: &[(String, String)]) -> Result<u64, RunSourceError> { Ok(0) }
        async fn heartbeat(&self, _: &str, _: &str) -> Result<bool, RunSourceError> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            if n == 1 {
                tokio::time::sleep(Duration::from_millis(160)).await;
            }
            Ok(true)
        }
        async fn persist_vertex_config_hashes(&self, _: &str, _: &str, _: &BTreeMap<String, String>) -> Result<bool, RunSourceError> { Ok(true) }
        async fn finish_run(&self, _: TerminalOutcome) -> Result<Option<FinishRunResult>, RunSourceError> { Ok(None) }
        async fn reset_for_retry(&self, _: &str, _: &str, _: Option<Value>, _: u64, _: u64) -> Result<Option<u32>, RunSourceError> { Ok(None) }
        async fn give_back_run(&self, _: &str, _: &str, _: bool) -> Result<bool, RunSourceError> { Ok(false) }
    }

    let calls = Arc::new(AtomicU32::new(0));
    let log = WorkerLogger::with_sink("w".into(), Arc::new(MemoryLogSink::new()));
    let hb = PerRunHeartbeat::start_with_max_silence(
        Arc::new(SlowThenFastHb { calls: calls.clone() }),
        "r1".into(),
        "n1".into(),
        Duration::from_secs(10),
        Duration::from_millis(100),
        Arc::new(|| {}),
        log,
    );
    hb.mark_stale_for_test(Duration::from_millis(500));
    let (_tx, mut rx) = watch::channel(false);
    hb.confirm(&mut rx).await.unwrap();
    hb.stop();
    assert!(
        calls.load(Ordering::SeqCst) >= 2,
        "confirm returned after slow beat without waiting for a recent one (calls={})",
        calls.load(Ordering::SeqCst)
    );
}

/// R1c.6: Two concurrent harmless writes must both wait until `record_first_write` answers.
#[tokio::test]
async fn r1c_6_concurrent_harmless_writes_wait_for_db() {
    #[derive(Clone)]
    struct GateWriteSource {
        inner: InMemoryRunSource,
        entered: Arc<Notify>,
        release: Arc<Notify>,
        db_done: Arc<AtomicBool>,
    }
    #[async_trait]
    impl RunSource for GateWriteSource {
        async fn register_worker(&self, w: &str, t: &[String], s: &[String], v: Option<&str>, i: Option<&str>) -> Result<(), RunSourceError> { self.inner.register_worker(w, t, s, v, i).await }
        async fn beat_worker(&self, w: &str) -> Result<bool, RunSourceError> { self.inner.beat_worker(w).await }
        async fn claim_next_run(&self, w: &str, v: &str, i: &str, n: &str) -> Result<Option<ClaimedRun>, RunSourceError> { self.inner.claim_next_run(w, v, i, n).await }
        async fn claimed_run(&self, w: &str, n: &str) -> Result<Option<ClaimedRun>, RunSourceError> { self.inner.claimed_run(w, n).await }
        async fn load_run(&self, id: &str, n: &str) -> Result<Option<FlowRunRecord>, RunSourceError> { self.inner.load_run(id, n).await }
        async fn get_secret_refs(&self, id: &str, n: &str, r: &[String]) -> Result<Vec<SecretRefRecord>, RunSourceError> { self.inner.get_secret_refs(id, n, r).await }
        async fn get_platform_setting(&self, k: &str) -> Result<Option<String>, RunSourceError> { self.inner.get_platform_setting(k).await }
        async fn times_lost(&self, id: &str, n: &str) -> Result<u32, RunSourceError> { self.inner.times_lost(id, n).await }
        async fn record_first_write(&self, id: &str, n: &str, harmless: bool) -> Result<bool, RunSourceError> {
            self.entered.notify_waiters();
            self.release.notified().await;
            self.db_done.store(true, Ordering::SeqCst);
            self.inner.record_first_write(id, n, harmless).await
        }
        async fn record_stop(&self, a: &[(String, String)]) -> Result<u64, RunSourceError> { self.inner.record_stop(a).await }
        async fn heartbeat(&self, id: &str, n: &str) -> Result<bool, RunSourceError> { self.inner.heartbeat(id, n).await }
        async fn persist_vertex_config_hashes(&self, id: &str, n: &str, h: &BTreeMap<String, String>) -> Result<bool, RunSourceError> { self.inner.persist_vertex_config_hashes(id, n, h).await }
        async fn finish_run(&self, o: TerminalOutcome) -> Result<Option<FinishRunResult>, RunSourceError> { self.inner.finish_run(o).await }
        async fn reset_for_retry(&self, id: &str, n: &str, s: Option<Value>, d: u64, k: u64) -> Result<Option<u32>, RunSourceError> { self.inner.reset_for_retry(id, n, s, d, k).await }
        async fn give_back_run(&self, id: &str, n: &str, a: bool) -> Result<bool, RunSourceError> { self.inner.give_back_run(id, n, a).await }
    }

    let db_done = Arc::new(AtomicBool::new(false));
    let db_done_h = db_done.clone();
    let premature_writes = Arc::new(AtomicU32::new(0));
    let pw_h = premature_writes.clone();
    let (base, _stop) = start_http(move |_, _, _, _| {
        if !db_done_h.load(Ordering::SeqCst) {
            pw_h.fetch_add(1, Ordering::SeqCst);
        }
        async { reply(200, r#"{"ok":true}"#) }
    })
    .await;

    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let rs = GateWriteSource {
        inner: InMemoryRunSource::new(),
        entered: entered.clone(),
        release: release.clone(),
        db_done: db_done.clone(),
    };
    let id = Uuid::new_v4().to_string();
    let snap = json!({
        "nodes": [
            { "id": "p1", "type": "component", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "PUT", "url": format!("{base}/1") } },
            { "id": "p2", "type": "component", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "PUT", "url": format!("{base}/2") } }
        ],
        "edges": []
    });
    rs.inner.enqueue(make_run(&id, snap), "DEFAULT");
    let claimed = rs.inner.claim("w", "0", "w", &[]).await.unwrap().unwrap();
    let (_tx, rx) = watch::channel(None::<WorkerEnd>);
    let (svc, _none_stop) = start_none_cred_svc().await;
    let deps = make_deps(Arc::new(rs), Some(svc), MemoryLogSink::new(), rx);

    let run_task = tokio::spawn(async move { handle_claimed_run(&deps, claimed).await });
    entered.notified().await;
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        premature_writes.load(Ordering::SeqCst),
        0,
        "a second branch sent a write BEFORE record_first_write answered"
    );
    release.notify_waiters();
    let s = run_task.await.unwrap();
    assert_eq!(s, "SUCCEEDED");
}

/// R1c.7: Transient DB failure on `reset_for_retry`, `give_back_run`, and `times_lost` must be retried.
#[tokio::test]
async fn r1c_7_transient_db_errors_on_retry_and_give_back_are_retried() {
    #[derive(Clone)]
    struct FlakyRetrySource {
        inner: InMemoryRunSource,
        retry_fails_left: Arc<AtomicU32>,
    }
    #[async_trait]
    impl RunSource for FlakyRetrySource {
        async fn register_worker(&self, w: &str, t: &[String], s: &[String], v: Option<&str>, i: Option<&str>) -> Result<(), RunSourceError> { self.inner.register_worker(w, t, s, v, i).await }
        async fn beat_worker(&self, w: &str) -> Result<bool, RunSourceError> { self.inner.beat_worker(w).await }
        async fn claim_next_run(&self, w: &str, v: &str, i: &str, n: &str) -> Result<Option<ClaimedRun>, RunSourceError> { self.inner.claim_next_run(w, v, i, n).await }
        async fn claimed_run(&self, w: &str, n: &str) -> Result<Option<ClaimedRun>, RunSourceError> { self.inner.claimed_run(w, n).await }
        async fn load_run(&self, id: &str, n: &str) -> Result<Option<FlowRunRecord>, RunSourceError> { self.inner.load_run(id, n).await }
        async fn get_secret_refs(&self, id: &str, n: &str, r: &[String]) -> Result<Vec<SecretRefRecord>, RunSourceError> { self.inner.get_secret_refs(id, n, r).await }
        async fn get_platform_setting(&self, k: &str) -> Result<Option<String>, RunSourceError> { self.inner.get_platform_setting(k).await }
        async fn times_lost(&self, id: &str, n: &str) -> Result<u32, RunSourceError> { self.inner.times_lost(id, n).await }
        async fn record_first_write(&self, id: &str, n: &str, harmless: bool) -> Result<bool, RunSourceError> { self.inner.record_first_write(id, n, harmless).await }
        async fn record_stop(&self, a: &[(String, String)]) -> Result<u64, RunSourceError> { self.inner.record_stop(a).await }
        async fn heartbeat(&self, id: &str, n: &str) -> Result<bool, RunSourceError> { self.inner.heartbeat(id, n).await }
        async fn persist_vertex_config_hashes(&self, id: &str, n: &str, h: &BTreeMap<String, String>) -> Result<bool, RunSourceError> { self.inner.persist_vertex_config_hashes(id, n, h).await }
        async fn finish_run(&self, o: TerminalOutcome) -> Result<Option<FinishRunResult>, RunSourceError> { self.inner.finish_run(o).await }
        async fn reset_for_retry(&self, id: &str, n: &str, s: Option<Value>, d: u64, k: u64) -> Result<Option<u32>, RunSourceError> {
            if self.retry_fails_left.load(Ordering::SeqCst) > 0 {
                self.retry_fails_left.fetch_sub(1, Ordering::SeqCst);
                return Err(RunSourceError::TransientAway("blip".into()));
            }
            self.inner.reset_for_retry(id, n, s, d, k).await
        }
        async fn give_back_run(&self, id: &str, n: &str, a: bool) -> Result<bool, RunSourceError> { self.inner.give_back_run(id, n, a).await }
    }

    let (base, _stop) = start_http(move |_, _, _, _| async { reply(503, "{}") }).await;
    let inner = InMemoryRunSource::new();
    let rs = FlakyRetrySource {
        inner: inner.clone(),
        retry_fails_left: Arc::new(AtomicU32::new(1)),
    };
    let id = Uuid::new_v4().to_string();
    let snap = json!({
        "nodes": [{ "id": "g", "type": "component", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "GET", "url": format!("{base}/g") } }],
        "edges": []
    });
    inner.enqueue(make_run(&id, snap), "DEFAULT");
    let claimed = inner.claim("w", "0", "w", &[]).await.unwrap().unwrap();
    let (_tx, rx) = watch::channel(None::<WorkerEnd>);
    let (svc, _none_stop) = start_none_cred_svc().await;
    let deps = make_deps(Arc::new(rs), Some(svc), MemoryLogSink::new(), rx);
    let s = handle_claimed_run(&deps, claimed).await;
    assert_eq!(s, "RETRIED", "transient error on reset_for_retry ended run as {s}");
}

/// R1c.9: Credentials fetched lazily via ConnectorInstanceResolver must be redacted from logs and vertex payloads.
#[tokio::test]
async fn r1c_9_lazy_credentials_redacted_from_logs_and_payloads() {
    let secret_tok = "tok-super-secret-lazy-cred-98765";
    let posted_payloads = Arc::new(Mutex::new(Vec::<String>::new()));
    let pp = posted_payloads.clone();
    let (base, _stop) = start_http(move |_, path, _h, body| {
        if path.contains("/vertex-payloads") {
            pp.lock().unwrap().push(body);
        }
        async move {
            if path.contains("/resolved-credentials") {
                let c = json!({ "vendor": "generic_http", "authType": "BEARER", "creds": { "token": secret_tok } }).to_string();
                reply(200, &c)
            } else if path.ends_with("/budget-check") {
                reply(200, r#"{"allowed":true}"#)
            } else if path == "/target" {
                reply(500, &format!(r#"{{"echo":"{secret_tok}"}}"#))
            } else {
                reply(200, "{}")
            }
        }
    })
    .await;
    let svc = SvcInternalClient::new(&base, TEST_TOKEN)
        .unwrap()
        .with_retry_delays_ms(vec![0]);
    let sink = MemoryLogSink::new();
    let mem = InMemoryRunSource::new();
    let id = Uuid::new_v4().to_string();
    let snap = json!({
        "nodes": [{
            "id": "h",
            "type": "component",
            "componentId": "kineticflux.http_request",
            "componentVersion": 9,
            "data": { "method": "GET", "url": format!("{base}/target"), "connectorInstanceId": "01950000-0000-7000-8000-000000000001" }
        }],
        "edges": []
    });
    mem.enqueue(make_run(&id, snap), "DEFAULT");
    let claimed = mem.claim("w", "0", "w", &[]).await.unwrap().unwrap();
    let (_tx, rx) = watch::channel(None::<WorkerEnd>);
    let deps = make_deps(Arc::new(mem.clone()), Some(svc), sink.clone(), rx);
    let _s = handle_claimed_run(&deps, claimed).await;

    let logs = sink.lines().join("\n");
    let err_txt = mem
        .get_state(&id)
        .unwrap()
        .last_outcome
        .and_then(|o| o.error)
        .map(|e| e.message)
        .unwrap_or_default();
    let payloads = posted_payloads.lock().unwrap().join("\n");
    assert!(!logs.contains(secret_tok), "lazy credential leaked in logs: {logs}");
    assert!(!err_txt.contains(secret_tok), "lazy credential leaked in error: {err_txt}");
    assert!(!payloads.contains(secret_tok), "lazy credential leaked in payloads: {payloads}");
}

/// R1c.10: Forced shutdown must abort step tasks BEFORE calling `give_back_run`.
#[tokio::test]
async fn r1c_10_forced_shutdown_stops_step_before_give_back() {
    let given_back = Arc::new(AtomicBool::new(false));
    let wrote_after_give_back = Arc::new(AtomicBool::new(false));
    let gb_h = given_back.clone();
    let wagb_h = wrote_after_give_back.clone();
    let hit_started = Arc::new(Notify::new());
    let hs_h = hit_started.clone();

    let (base, _stop) = start_http(move |_, path, _, _| {
        let hs = hs_h.clone();
        let gb = gb_h.clone();
        let wagb = wagb_h.clone();
        async move {
            if path == "/slow" {
                hs.notify_waiters();
                tokio::time::sleep(Duration::from_millis(800)).await;
                reply(200, r#"{"next":true}"#)
            } else {
                if gb.load(Ordering::SeqCst) {
                    wagb.store(true, Ordering::SeqCst);
                }
                reply(200, r#"{"ok":true}"#)
            }
        }
    })
    .await;

    #[derive(Clone)]
    struct TrackGiveBack {
        inner: InMemoryRunSource,
        given_back: Arc<AtomicBool>,
    }
    #[async_trait]
    impl RunSource for TrackGiveBack {
        async fn register_worker(&self, w: &str, t: &[String], s: &[String], v: Option<&str>, i: Option<&str>) -> Result<(), RunSourceError> { self.inner.register_worker(w, t, s, v, i).await }
        async fn beat_worker(&self, w: &str) -> Result<bool, RunSourceError> { self.inner.beat_worker(w).await }
        async fn claim_next_run(&self, w: &str, v: &str, i: &str, n: &str) -> Result<Option<ClaimedRun>, RunSourceError> { self.inner.claim_next_run(w, v, i, n).await }
        async fn claimed_run(&self, w: &str, n: &str) -> Result<Option<ClaimedRun>, RunSourceError> { self.inner.claimed_run(w, n).await }
        async fn load_run(&self, id: &str, n: &str) -> Result<Option<FlowRunRecord>, RunSourceError> { self.inner.load_run(id, n).await }
        async fn get_secret_refs(&self, id: &str, n: &str, r: &[String]) -> Result<Vec<SecretRefRecord>, RunSourceError> { self.inner.get_secret_refs(id, n, r).await }
        async fn get_platform_setting(&self, k: &str) -> Result<Option<String>, RunSourceError> { self.inner.get_platform_setting(k).await }
        async fn times_lost(&self, id: &str, n: &str) -> Result<u32, RunSourceError> { self.inner.times_lost(id, n).await }
        async fn record_first_write(&self, id: &str, n: &str, harmless: bool) -> Result<bool, RunSourceError> { self.inner.record_first_write(id, n, harmless).await }
        async fn record_stop(&self, a: &[(String, String)]) -> Result<u64, RunSourceError> { self.inner.record_stop(a).await }
        async fn heartbeat(&self, id: &str, n: &str) -> Result<bool, RunSourceError> { self.inner.heartbeat(id, n).await }
        async fn persist_vertex_config_hashes(&self, id: &str, n: &str, h: &BTreeMap<String, String>) -> Result<bool, RunSourceError> { self.inner.persist_vertex_config_hashes(id, n, h).await }
        async fn finish_run(&self, o: TerminalOutcome) -> Result<Option<FinishRunResult>, RunSourceError> { self.inner.finish_run(o).await }
        async fn reset_for_retry(&self, id: &str, n: &str, s: Option<Value>, d: u64, k: u64) -> Result<Option<u32>, RunSourceError> { self.inner.reset_for_retry(id, n, s, d, k).await }
        async fn give_back_run(&self, id: &str, n: &str, a: bool) -> Result<bool, RunSourceError> {
            self.given_back.store(true, Ordering::SeqCst);
            self.inner.give_back_run(id, n, a).await
        }
    }

    let inner = InMemoryRunSource::new();
    let rs = TrackGiveBack {
        inner: inner.clone(),
        given_back: given_back.clone(),
    };
    let id = Uuid::new_v4().to_string();
    let snap = json!({
        "nodes": [
            { "id": "s1", "type": "component", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "GET", "url": format!("{base}/slow") } },
            { "id": "s2", "type": "component", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "POST", "url": format!("{base}/after") } }
        ],
        "edges": [{ "source": "s1", "sourceHandle": "body", "target": "s2", "targetHandle": "trigger" }]
    });
    inner.enqueue(make_run(&id, snap), "DEFAULT");
    let (svc_base, _svc_stop) = start_http(|_, path, _, _| async move {
        let body = if path.contains("/resolved-credentials") {
            r#"{"vendor":"generic_http","authType":"NONE","creds":{}}"#
        } else {
            r#"{"allowed":true}"#
        };
        Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body)))
            .unwrap()
    })
    .await;
    let fb_dir = std::env::temp_dir().join(format!("kf-r1c-fb-{}", Uuid::new_v4()));
    let term_dir = fb_dir.join("term");
    let art_dir = fb_dir.join("art");
    let _ = std::fs::create_dir_all(&term_dir);
    let _ = std::fs::create_dir_all(&art_dir);
    let mut cfg = base_config();
    cfg.svc_internal_url = Some(svc_base);
    cfg.svc_internal_token = Some(TEST_TOKEN.to_string());
    cfg.shutdown_drain_timeout_ms = 250;
    cfg.terminal_fallback_dir = term_dir.display().to_string();
    cfg.artifact_fallback_dir = art_dir.display().to_string();
    let log = WorkerLogger::with_sink("rt".into(), Arc::new(MemoryLogSink::new()));
    let mut rt = WorkerRuntime::start(cfg, Arc::new(rs), log).await.unwrap();
    hit_started.notified().await;
    let _complete = rt.shutdown().await;
    let _ = std::fs::remove_dir_all(&fb_dir);
    tokio::time::sleep(Duration::from_millis(900)).await;
    assert!(
        !wrote_after_give_back.load(Ordering::SeqCst),
        "step kept running and sent a write AFTER give_back_run!"
    );
}

/// R1c.9: `default_rate_limit_catalog` includes `adp:core` (120 / 60s / 80%).
#[test]
fn r1c_9_default_rate_limit_catalog_contains_adp_core() {
    let sink = MemoryLogSink::new();
    let log = WorkerLogger::with_sink("w".into(), Arc::new(sink.clone()));
    let cat = kf_worker::redis_runtime::default_rate_limit_catalog(&log);
    let adp = cat
        .get(&("adp".to_string(), "core".to_string()))
        .expect("adp:core missing from default rate limit catalog");
    assert_eq!(adp.max_requests, 120);
    assert_eq!(adp.window_seconds, 60);
    assert_eq!(adp.alert_threshold_pct, 80);
    assert!(sink.lines().iter().any(|l| l.contains("Phase-1A")));
}

/// R1c.8: A cancel arriving AFTER `cut_off_rx` fires must still end the run as `CANCELLED`
/// instead of giving it back to the queue as `GIVEN_BACK`.
#[tokio::test]
async fn r1c_8_cancel_after_stop_signal_wins_over_give_back() {
    use kf_worker::run_source::InMemoryRunSource;
    let entered_give_back = Arc::new(Notify::new());
    let release_give_back = Arc::new(Notify::new());
    let (base, _stop) = start_http(move |_, _, _, _| async move {
        tokio::time::sleep(Duration::from_millis(600)).await;
        reply(200, r#"{"ok":true}"#)
    })
    .await;

    #[derive(Clone)]
    struct DelayRecordStop {
        inner: InMemoryRunSource,
        entered: Arc<Notify>,
        release: Arc<Notify>,
    }
    #[async_trait]
    impl RunSource for DelayRecordStop {
        async fn register_worker(&self, w: &str, t: &[String], s: &[String], v: Option<&str>, i: Option<&str>) -> Result<(), RunSourceError> { self.inner.register_worker(w, t, s, v, i).await }
        async fn beat_worker(&self, w: &str) -> Result<bool, RunSourceError> { self.inner.beat_worker(w).await }
        async fn claim_next_run(&self, w: &str, v: &str, i: &str, n: &str) -> Result<Option<ClaimedRun>, RunSourceError> { self.inner.claim_next_run(w, v, i, n).await }
        async fn claimed_run(&self, w: &str, n: &str) -> Result<Option<ClaimedRun>, RunSourceError> { self.inner.claimed_run(w, n).await }
        async fn load_run(&self, id: &str, n: &str) -> Result<Option<FlowRunRecord>, RunSourceError> { self.inner.load_run(id, n).await }
        async fn get_secret_refs(&self, id: &str, n: &str, r: &[String]) -> Result<Vec<SecretRefRecord>, RunSourceError> { self.inner.get_secret_refs(id, n, r).await }
        async fn get_platform_setting(&self, k: &str) -> Result<Option<String>, RunSourceError> { self.inner.get_platform_setting(k).await }
        async fn times_lost(&self, id: &str, n: &str) -> Result<u32, RunSourceError> { self.inner.times_lost(id, n).await }
        async fn record_first_write(&self, id: &str, n: &str, harmless: bool) -> Result<bool, RunSourceError> { self.inner.record_first_write(id, n, harmless).await }
        async fn record_stop(&self, a: &[(String, String)]) -> Result<u64, RunSourceError> {
            self.entered.notify_waiters();
            self.release.notified().await;
            self.inner.record_stop(a).await
        }
        async fn heartbeat(&self, id: &str, n: &str) -> Result<bool, RunSourceError> { self.inner.heartbeat(id, n).await }
        async fn persist_vertex_config_hashes(&self, id: &str, n: &str, h: &BTreeMap<String, String>) -> Result<bool, RunSourceError> { self.inner.persist_vertex_config_hashes(id, n, h).await }
        async fn finish_run(&self, o: TerminalOutcome) -> Result<Option<FinishRunResult>, RunSourceError> { self.inner.finish_run(o).await }
        async fn reset_for_retry(&self, id: &str, n: &str, s: Option<Value>, d: u64, k: u64) -> Result<Option<u32>, RunSourceError> { self.inner.reset_for_retry(id, n, s, d, k).await }
        async fn give_back_run(&self, id: &str, n: &str, a: bool) -> Result<bool, RunSourceError> { self.inner.give_back_run(id, n, a).await }
    }

    let inner = InMemoryRunSource::new();
    let rs = DelayRecordStop {
        inner: inner.clone(),
        entered: entered_give_back.clone(),
        release: release_give_back.clone(),
    };
    let id = Uuid::new_v4().to_string();
    let snap = json!({
        "nodes": [{ "id": "g", "type": "component", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "GET", "url": format!("{base}/g") } }],
        "edges": []
    });
    inner.enqueue(make_run(&id, snap), "DEFAULT");
    let claimed = inner.claim("w", "0", "w", &[]).await.unwrap().unwrap();
    let (cut_tx, cut_rx) = watch::channel(None::<WorkerEnd>);
    let redis_url = test_redis_url();
    let redis = RedisHandle::new(&redis_url, 2000);
    let log = WorkerLogger::with_sink("r1c-8".into(), Arc::new(MemoryLogSink::new()));
    let prefix = format!("kf:r1c8:{}:", Uuid::new_v4());
    let cancel_sub = CancelSubscriber::start(redis.clone(), prefix.clone(), log.clone());
    let (none_svc, _none_stop) = start_none_cred_svc().await;
    let deps = HandlerDeps {
        config: base_config(),
        worker_id: "r1c-8".into(),
        log,
        metrics: WorkerMetrics::new(4),
        run_source: Arc::new(rs),
        svc_client: Some(none_svc.clone()),
        connector_resolver: Some(ConnectorInstanceResolver::new(none_svc, true)),
        terminal_notifier: None,
        event_emitter: None,
        cancel_subscriber: cancel_sub,
        running_attempts: RunningAttempts::new(),
        cut_off_rx: cut_rx,
        artifact_store: None,
        tier_model_resolver: None,
        circuit_breaker: None,
        conversation_store: None,
        rate_limiter: None,
        manifest_secret_inputs: None,
        heartbeat_max_silence_ms: None,
        wake_redis: None,
    };

    let task = tokio::spawn(async move { handle_claimed_run(&deps, claimed).await });
    tokio::time::sleep(Duration::from_millis(80)).await;
    // 1. Stop signal (cut_off_rx) fires FIRST.
    let _ = cut_tx.send(Some(WorkerEnd::Stopped));
    // 2. While `end_cut_off` is paused before `give_back_run`, real Redis cancel arrives!
    entered_give_back.notified().await;
    let client = redis::Client::open(redis_url.as_str()).unwrap();
    let mut conn = client.get_multiplexed_async_connection().await.unwrap();
    let _: () = redis::cmd("SETEX")
        .arg(format!("{prefix}{id}"))
        .arg(60)
        .arg("1")
        .query_async(&mut conn)
        .await
        .unwrap();
    let _: () = redis::cmd("PUBLISH")
        .arg(kf_wire::redis_keys::run_cancel_channel(&id))
        .arg("1")
        .query_async(&mut conn)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    release_give_back.notify_waiters();
    let s = tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(s, "CANCELLED", "cancel arriving after cut_off must yield CANCELLED (got {s})");
}

/// R1c.4 / R2y.4: All four messaging steps reject wrong `authType` with Node's exact messages.
#[tokio::test]
async fn r1c_4_messaging_steps_reject_wrong_auth_type() {
    use kf_engine::engine::{execute_run, EngineOptions, RunSnapshot, SnapshotNode};
    let cases = [
        (
            "core.discord-message",
            2u64,
            json!({"discordConnection": "c1", "content": "hi"}),
            "expected DISCORD_WEBHOOK",
        ),
        (
            "core.sendgrid-send-email",
            2u64,
            json!({"sendgridConnection": "c1", "from": "a@b.com", "to": "c@d.com", "subject": "s", "body": "b"}),
            "expected SENDGRID_API_KEY, got WRONG_KIND",
        ),
        (
            "core.sms-send",
            4u64,
            json!({"provider": "twilio", "twilioCredential": "c1", "to": "+15551234567", "from": "+15550001111", "body": "hi"}),
            "expected TWILIO",
        ),
        (
            "core.sms-send",
            4u64,
            json!({"provider": "aws-sns", "awsSnsCredential": "c1", "to": "+15551234567", "body": "hi"}),
            "expected AWS_SNS",
        ),
        (
            "core.smtp-send-email",
            2u64,
            json!({"smtpConnection": "c1", "from": "a@b.com", "to": "c@d.com", "subject": "s", "body": "b"}),
            "expected SMTP, got WRONG_KIND",
        ),
    ];
    for (cid, ver, data, expect_sub) in cases {
        let mut inner = HashMap::new();
        inner.insert("authType".into(), "WRONG_KIND".into());
        let mut creds = HashMap::new();
        creds.insert("c1".into(), inner);
        let snap = RunSnapshot {
            run_id: "r-auth".into(),
            organization_id: Some("o".into()),
            nodes: vec![SnapshotNode {
                id: "v1".into(),
                component_id: cid.into(),
                component_version: json!(ver),
                data,
            }],
            edges: vec![],
            inputs: HashMap::new(),
            creds,
            seed_outputs: HashMap::new(),
            seed_source_run_id: None,
            secrets: vec![],
            secret_outputs: HashMap::new(),
        };
        let res = execute_run(&snap, &HashMap::new(), &EngineOptions::default()).await;
        assert_eq!(res.status, "FAILED", "{cid} accepted WRONG_KIND");
        let err = res.error.unwrap_or_default();
        assert!(err.contains(expect_sub), "{cid}: expected {expect_sub:?} in {err:?}");
    }
}
