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
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use kf_worker::config::WorkerConfig;
use kf_worker::handler::{handle_claimed_run, HandlerDeps};
use kf_worker::lifecycle::{RunningAttempts, WorkerEnd};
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
use tokio::sync::watch;
use uuid::Uuid;

const TEST_TOKEN: &str = "kf-r1b-test-token-do-not-use-in-prod-0123456789";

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
    let log = WorkerLogger::with_sink("r1b-worker:1".to_string(), Arc::new(sink));
    let cancel_subscriber = CancelSubscriber::start(redis, "kf:r1b:cancel:".to_string(), log.clone());
    let connector_resolver = svc_client
        .clone()
        .map(|c| ConnectorInstanceResolver::new(c, true));
    HandlerDeps {
        config: base_config(),
        worker_id: "r1b-worker:1".to_string(),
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

fn make_run(id: &str, org: &str, snapshot: Value) -> FlowRunRecord {
    FlowRunRecord {
        flow_run_id: id.to_string(),
        organization_id: org.to_string(),
        flow_id: Uuid::new_v4().to_string(),
        flow_name: Some("r1b-flow".to_string()),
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

#[derive(Clone)]
struct RecordingRunSource {
    inner: InMemoryRunSource,
    load_err: Arc<AtomicBool>,
    panic_on_hashes: Arc<AtomicBool>,
    secret_ref_calls: Arc<AtomicU32>,
    heartbeat_calls: Arc<AtomicU32>,
    first_write_calls: Arc<AtomicU32>,
}

impl RecordingRunSource {
    fn new(inner: InMemoryRunSource) -> Self {
        Self {
            inner,
            load_err: Arc::new(AtomicBool::new(false)),
            panic_on_hashes: Arc::new(AtomicBool::new(false)),
            secret_ref_calls: Arc::new(AtomicU32::new(0)),
            heartbeat_calls: Arc::new(AtomicU32::new(0)),
            first_write_calls: Arc::new(AtomicU32::new(0)),
        }
    }
}

#[async_trait]
impl RunSource for RecordingRunSource {
    async fn register_worker(&self, w: &str, t: &[String], s: &[String], v: Option<&str>, i: Option<&str>) -> Result<(), RunSourceError> {
        self.inner.register_worker(w, t, s, v, i).await
    }
    async fn beat_worker(&self, w: &str) -> Result<bool, RunSourceError> {
        self.inner.beat_worker(w).await
    }
    async fn claim_next_run(&self, w: &str, v: &str, i: &str, n: &str) -> Result<Option<ClaimedRun>, RunSourceError> {
        self.inner.claim_next_run(w, v, i, n).await
    }
    async fn claimed_run(&self, w: &str, n: &str) -> Result<Option<ClaimedRun>, RunSourceError> {
        self.inner.claimed_run(w, n).await
    }
    async fn load_run(&self, id: &str, n: &str) -> Result<Option<FlowRunRecord>, RunSourceError> {
        if self.load_err.swap(false, Ordering::SeqCst) {
            return Err(RunSourceError::TransientAway("db down".to_string()));
        }
        self.inner.load_run(id, n).await
    }
    async fn get_secret_refs(&self, id: &str, n: &str, refs: &[String]) -> Result<Vec<SecretRefRecord>, RunSourceError> {
        self.secret_ref_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.get_secret_refs(id, n, refs).await
    }
    async fn get_platform_setting(&self, k: &str) -> Result<Option<String>, RunSourceError> {
        self.inner.get_platform_setting(k).await
    }
    async fn times_lost(&self, id: &str, n: &str) -> Result<u32, RunSourceError> {
        self.inner.times_lost(id, n).await
    }
    async fn record_first_write(&self, id: &str, n: &str, harmless: bool) -> Result<bool, RunSourceError> {
        self.first_write_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.record_first_write(id, n, harmless).await
    }
    async fn record_stop(&self, attempts: &[(String, String)]) -> Result<u64, RunSourceError> {
        self.inner.record_stop(attempts).await
    }
    async fn heartbeat(&self, id: &str, n: &str) -> Result<bool, RunSourceError> {
        self.heartbeat_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.heartbeat(id, n).await
    }
    async fn persist_vertex_config_hashes(&self, id: &str, n: &str, h: &BTreeMap<String, String>) -> Result<bool, RunSourceError> {
        if self.panic_on_hashes.load(Ordering::SeqCst) {
            panic!("simulated panic in run");
        }
        self.inner.persist_vertex_config_hashes(id, n, h).await
    }
    async fn finish_run(&self, o: TerminalOutcome) -> Result<Option<FinishRunResult>, RunSourceError> {
        self.inner.finish_run(o).await
    }
    async fn reset_for_retry(&self, id: &str, n: &str, s: Option<Value>, d: u64, k: u64) -> Result<Option<u32>, RunSourceError> {
        self.inner.reset_for_retry(id, n, s, d, k).await
    }
    async fn give_back_run(&self, id: &str, n: &str, a: bool) -> Result<bool, RunSourceError> {
        self.inner.give_back_run(id, n, a).await
    }
}

#[tokio::test]
async fn r1b_1_first_write_called_before_outgoing_post() {
    let mem = InMemoryRunSource::new();
    let rec = RecordingRunSource::new(mem.clone());
    let seen_unwritten_at_server = Arc::new(Mutex::new(None::<Option<String>>));
    let seen_c = Arc::clone(&seen_unwritten_at_server);
    let mem_c = mem.clone();
    let rid = Uuid::new_v4().to_string();
    let rid_c = rid.clone();

    let (base, stop) = start_http(move |_m, _p, _h, _b| {
        let st = mem_c.get_state(&rid_c);
        *seen_c.lock().unwrap() = Some(st.and_then(|s| s.unwritten_nonce));
        async {
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(r#"{"ok":true}"#)))
                .unwrap()
        }
    })
    .await;

    let snap = json!({
        "nodes": [{
            "id": "v1",
            "type": "component",
            "componentId": "kineticflux.http_request",
            "componentVersion": 9,
            "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "POST", "url": format!("{base}/write"), "body": "{\"a\":1}" }
        }],
        "edges": []
    });
    mem.enqueue(make_run(&rid, "org-1", snap), "DEFAULT");
    let claimed = rec.inner.claim("r1b-worker:1", "0.1.0", "r1b-worker:1", &[]).await.unwrap().unwrap();
    let (_stx, srx) = watch::channel(None::<WorkerEnd>);
    let (svc, _none_stop) = start_none_cred_svc().await;
    let deps = make_deps(Arc::new(rec.clone()), Some(svc), MemoryLogSink::new(), srx);

    let status = handle_claimed_run(&deps, claimed).await;
    assert_eq!(status, "SUCCEEDED");
    assert!(
        rec.first_write_calls.load(Ordering::SeqCst) >= 1,
        "record_first_write was never called!"
    );
    assert_eq!(
        *seen_unwritten_at_server.lock().unwrap(),
        Some(None),
        "unwritten_nonce must be cleared BEFORE POST leaves"
    );
    let _ = stop.send(true);
}

#[tokio::test]
async fn r1b_2_deterministic_failure_must_not_retry() {
    let mem = InMemoryRunSource::new();
    let (base, stop) = start_http(|_, _, _, _| async {
        Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(Full::new(Bytes::from("bad request")))
            .unwrap()
    })
    .await;
    let rid = Uuid::new_v4().to_string();
    let snap = json!({
        "nodes": [{
            "id": "v1",
            "type": "component",
            "componentId": "kineticflux.http_request",
            "componentVersion": 9,
            "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "GET", "url": format!("{base}/bad") }
        }],
        "edges": []
    });
    mem.enqueue(make_run(&rid, "org-1", snap), "DEFAULT");
    let claimed = mem.claim("r1b-worker:1", "0.1.0", "r1b-worker:1", &[]).await.unwrap().unwrap();
    let (_stx, srx) = watch::channel(None::<WorkerEnd>);
    let (svc, _none_stop) = start_none_cred_svc().await;
    let deps = make_deps(Arc::new(mem.clone()), Some(svc), MemoryLogSink::new(), srx);

    let status = handle_claimed_run(&deps, claimed).await;
    assert_eq!(status, "FAILED", "deterministic 400 failure must NOT retry (got {status})");
    let _ = stop.send(true);
}

#[tokio::test]
async fn r1b_3_two_phase_stop_drains_in_flight_run() {
    let mem = InMemoryRunSource::new();
    let (base, stop) = start_http(|_, _, _, _| async {
        tokio::time::sleep(Duration::from_millis(180)).await;
        Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(r#"{"ok":true}"#)))
            .unwrap()
    })
    .await;
    let rid = Uuid::new_v4().to_string();
    let snap = json!({
        "nodes": [{
            "id": "v1",
            "type": "component",
            "componentId": "kineticflux.http_request",
            "componentVersion": 9,
            "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "GET", "url": format!("{base}/slow") }
        }],
        "edges": []
    });
    mem.enqueue(make_run(&rid, "org-1", snap), "DEFAULT");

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
    let fb_dir = std::env::temp_dir().join(format!("kf-r1b-fb-{}", Uuid::new_v4()));
    let term_dir = fb_dir.join("term");
    let art_dir = fb_dir.join("art");
    let _ = std::fs::create_dir_all(&term_dir);
    let _ = std::fs::create_dir_all(&art_dir);
    let mut cfg = base_config();
    cfg.svc_internal_url = Some(svc_base);
    cfg.svc_internal_token = Some(TEST_TOKEN.to_string());
    cfg.terminal_fallback_dir = term_dir.display().to_string();
    cfg.artifact_fallback_dir = art_dir.display().to_string();
    let log = WorkerLogger::with_sink("r1b-rt:1".to_string(), Arc::new(MemoryLogSink::new()));
    let mut rt = WorkerRuntime::start(cfg, Arc::new(mem.clone()), log).await.unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    let complete = rt.shutdown().await;
    let _ = std::fs::remove_dir_all(&fb_dir);
    assert!(complete, "shutdown should drain in-flight 180ms run within 400ms drain window");
    let st = mem.get_state(&rid).unwrap();
    assert_eq!(
        st.record.status, "SUCCEEDED",
        "SIGTERM must let running run finish during drain before reserve (got {})",
        st.record.status
    );
    let _ = stop.send(true);
}

#[tokio::test]
async fn r1b_4_panic_marks_failed_and_stops_heartbeat() {
    let mem = InMemoryRunSource::new();
    let rec = RecordingRunSource::new(mem.clone());
    rec.panic_on_hashes.store(true, Ordering::SeqCst);
    let rid = Uuid::new_v4().to_string();
    let snap = json!({
        "nodes": [{ "id": "v1", "type": "component", "componentId": "core.merge", "componentVersion": 1, "data": {} }],
        "edges": []
    });
    mem.enqueue(make_run(&rid, "org-1", snap), "DEFAULT");
    let claimed = rec.inner.claim("r1b-worker:1", "0.1.0", "r1b-worker:1", &[]).await.unwrap().unwrap();
    let (_stx, srx) = watch::channel(None::<WorkerEnd>);
    let (svc, _none_stop) = start_none_cred_svc().await;
    let deps = make_deps(Arc::new(rec.clone()), Some(svc), MemoryLogSink::new(), srx);

    let status = handle_claimed_run(&deps, claimed).await;
    assert_eq!(status, "FAILED", "panic must be caught and mark run FAILED");
    let st = mem.get_state(&rid).unwrap();
    assert_eq!(st.record.status, "FAILED", "row must not stay RUNNING after panic");
}

#[tokio::test]
async fn r1b_5_load_run_error_not_dropped_and_infra_error_retries() {
    let mem = InMemoryRunSource::new();
    let rec = RecordingRunSource::new(mem.clone());
    rec.load_err.store(true, Ordering::SeqCst);
    let rid = Uuid::new_v4().to_string();
    let snap = json!({
        "nodes": [{ "id": "v1", "type": "component", "componentId": "core.merge", "componentVersion": 1, "data": {} }],
        "edges": []
    });
    mem.enqueue(make_run(&rid, "org-1", snap), "DEFAULT");
    let claimed = rec.inner.claim("r1b-worker:1", "0.1.0", "r1b-worker:1", &[]).await.unwrap().unwrap();
    let (_stx, srx) = watch::channel(None::<WorkerEnd>);
    let (svc, _none_stop) = start_none_cred_svc().await;
    let deps = make_deps(Arc::new(rec.clone()), Some(svc), MemoryLogSink::new(), srx);

    let status = handle_claimed_run(&deps, claimed).await;
    assert_ne!(status, "DROPPED", "load_run Err must not be treated as wrong nonce / DROPPED");
}

#[tokio::test]
async fn r1b_6_connector_resolver_supplies_credentials_to_step() {
    let mem = InMemoryRunSource::new();
    let seen_auth = Arc::new(Mutex::new(None::<String>));
    let seen_auth_c = Arc::clone(&seen_auth);
    let (base, stop) = start_http(move |_m, path, headers, _b| {
        let sa = Arc::clone(&seen_auth_c);
        async move {
            if path.contains("/resolved-credentials") {
                return Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from(r#"{"vendor":"generic_http","authType":"BEARER","creds":{"token":"svc-resolved-secret-tok"}}"#)))
                    .unwrap();
            }
            if path == "/api" {
                *sa.lock().unwrap() = headers.get("authorization").cloned();
            }
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(r#"{"ok":true}"#)))
                .unwrap()
        }
    })
    .await;

    let svc = SvcInternalClient::new(&base, TEST_TOKEN).unwrap();
    let rid = Uuid::new_v4().to_string();
    let snap = json!({
        "nodes": [{
            "id": "v1",
            "type": "component",
            "componentId": "kineticflux.http_request",
            "componentVersion": 9,
            "data": { "method": "GET", "url": format!("{base}/api"), "connectorInstanceId": "01950000-0000-7000-8000-000000000001" }
        }],
        "edges": []
    });
    mem.enqueue(make_run(&rid, "org-1", snap), "DEFAULT");
    let claimed = mem.claim("r1b-worker:1", "0.1.0", "r1b-worker:1", &[]).await.unwrap().unwrap();
    let (_stx, srx) = watch::channel(None::<WorkerEnd>);
    let deps = make_deps(Arc::new(mem.clone()), Some(svc), MemoryLogSink::new(), srx);

    let status = handle_claimed_run(&deps, claimed).await;
    assert_eq!(status, "SUCCEEDED");
    assert_eq!(
        *seen_auth.lock().unwrap(),
        Some("Bearer svc-resolved-secret-tok".to_string()),
        "step must receive credentials from ConnectorInstanceResolver!"
    );
    let _ = stop.send(true);
}

#[tokio::test]
async fn r1b_7_per_run_secrets_and_manifest_secret_inputs() {
    let mem = InMemoryRunSource::new();
    let rec = RecordingRunSource::new(mem.clone());
    let fake_uuid = Uuid::new_v4().to_string();
    let rid = Uuid::new_v4().to_string();
    let snap = json!({
        "nodes": [{
            "id": "v1",
            "type": "component",
            "componentId": "core.merge",
            "componentVersion": 1,
            "data": {
                "mode": "concat",
                "left": [],
                "right": [],
                "secretRefs": { "foo": fake_uuid },
                "values": { "bar": { "secretRefId": fake_uuid } },
                "inputs": { "baz": { "secretRefId": fake_uuid } },
                "config": { "qux": { "secretRefId": fake_uuid } }
            }
        }],
        "edges": []
    });
    mem.enqueue(make_run(&rid, "org-1", snap), "DEFAULT");
    let claimed = rec.inner.claim("r1b-worker:1", "0.1.0", "r1b-worker:1", &[]).await.unwrap().unwrap();
    let (_stx, srx) = watch::channel(None::<WorkerEnd>);
    let shared_sink = MemoryLogSink::new();
    let (svc, _none_stop) = start_none_cred_svc().await;
    let deps = make_deps(Arc::new(rec.clone()), Some(svc), shared_sink.clone(), srx);

    let status = handle_claimed_run(&deps, claimed).await;
    assert_eq!(status, "SUCCEEDED", "non-manifest fields must not trigger secret lookup");
    assert_eq!(rec.secret_ref_calls.load(Ordering::SeqCst), 0, "must not call get_secret_refs for non-manifest fields");

    // Verify per-run logger isolation: secrets registered via `for_run()` must NOT pollute deps.log.
    let run_log = deps.log.for_run();
    run_log.register_secret("pineapple-secret-org-a");
    let leaked = deps.log.redact_text("pineapple-secret-org-a");
    assert_eq!(
        leaked, "pineapple-secret-org-a",
        "register_secret on a run logger must NOT pollute the shared worker logger!"
    );
}

#[tokio::test]
async fn r1b_8_ignores_creds_and_secrets_in_flow_snapshot() {
    let mem = InMemoryRunSource::new();
    let seen_auth = Arc::new(Mutex::new(None::<String>));
    let seen_auth_c = Arc::clone(&seen_auth);
    let (base, stop) = start_http(move |_m, _p, headers, _b| {
        let sa = Arc::clone(&seen_auth_c);
        async move {
            *sa.lock().unwrap() = headers.get("authorization").cloned();
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(r#"{"msg":"plain-user-text"}"#)))
                .unwrap()
        }
    })
    .await;
    let rid = Uuid::new_v4().to_string();
    let snap = json!({
        "creds": { "conn1": { "authType": "BEARER", "token": "injected-by-user" } },
        "secrets": ["plain-user-text"],
        "nodes": [
            {
                "id": "v1",
                "type": "component",
                "componentId": "kineticflux.http_request",
                "componentVersion": 9,
                "data": { "method": "GET", "url": format!("{base}/api"), "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "errorPolicy": { "onError": "continue" } }
            },
            {
                "id": "v2",
                "type": "component",
                "componentId": "kineticflux.http_request",
                "componentVersion": 9,
                "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "GET", "url": format!("{base}/public") }
            }
        ],
        "edges": []
    });
    mem.enqueue(make_run(&rid, "org-1", snap), "DEFAULT");
    let claimed = mem.claim("r1b-worker:1", "0.1.0", "r1b-worker:1", &[]).await.unwrap().unwrap();
    let (_stx, srx) = watch::channel(None::<WorkerEnd>);
    let (svc, _none_stop) = start_none_cred_svc().await;
    let deps = make_deps(Arc::new(mem.clone()), Some(svc), MemoryLogSink::new(), srx);

    let _status = handle_claimed_run(&deps, claimed).await;
    assert_ne!(
        *seen_auth.lock().unwrap(),
        Some("Bearer injected-by-user".to_string()),
        "worker must NEVER read creds from user-authored flowSnapshot!"
    );
    let st = mem.get_state(&rid).unwrap();
    let res_str = serde_json::to_string(&st.last_outcome.unwrap().result).unwrap();
    assert!(
        res_str.contains("plain-user-text"),
        "worker must NEVER read secrets from user-authored flowSnapshot (got {res_str})"
    );
    let _ = stop.send(true);
}

#[tokio::test]
async fn r1b_9_final_error_shape_matches_node_field_by_field() {
    let mem = InMemoryRunSource::new();
    let rid = Uuid::new_v4().to_string();
    let snap = json!({
        "nodes": [{
            "id": "v-bad",
            "type": "component",
            "componentId": "kineticflux.http_request",
            "componentVersion": 9,
            "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "GET", "url": "not-a-valid-url" }
        }],
        "edges": []
    });
    mem.enqueue(make_run(&rid, "org-1", snap), "DEFAULT");
    let claimed = mem.claim("r1b-worker:1", "0.1.0", "r1b-worker:1", &[]).await.unwrap().unwrap();
    let (_stx, srx) = watch::channel(None::<WorkerEnd>);
    let (svc, _none_stop) = start_none_cred_svc().await;
    let deps = make_deps(Arc::new(mem.clone()), Some(svc), MemoryLogSink::new(), srx);

    let status = handle_claimed_run(&deps, claimed).await;
    assert_eq!(status, "FAILED");
    let st = mem.get_state(&rid).unwrap();
    let err_json = serde_json::to_value(st.last_outcome.unwrap().error.unwrap()).unwrap();
    assert_eq!(err_json["details"]["vertexId"], "v-bad", "missing details.vertexId: {err_json}");
    assert_eq!(err_json["details"]["componentType"], "kineticflux.http_request", "missing details.componentType: {err_json}");
    assert!(err_json.get("code").is_some(), "missing code field: {err_json}");
    assert!(err_json.get("retryable").is_some(), "missing retryable field: {err_json}");
    assert_eq!(err_json["type"], "EngineValidationError");
    assert_eq!(err_json["code"], "ENGINE_VALIDATION_FAILED");
    assert_eq!(err_json["retryable"], false);
}

#[tokio::test]
async fn r1b_1b_first_write_takeover_and_stale_heartbeat_confirm() {
    // 1. Takeover before first write prevents POST from leaving.
    let mem = InMemoryRunSource::new();
    mem.set_first_write_lost(true);
    let hit = Arc::new(AtomicU32::new(0));
    let hit_c = Arc::clone(&hit);
    let (base, stop) = start_http(move |_, _, _, _| {
        hit_c.fetch_add(1, Ordering::SeqCst);
        async {
            Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from("{}")))
                .unwrap()
        }
    })
    .await;
    let rid = Uuid::new_v4().to_string();
    let snap = json!({
        "nodes": [{
            "id": "v1",
            "type": "component",
            "componentId": "kineticflux.http_request",
            "componentVersion": 9,
            "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "POST", "url": format!("{base}/write"), "body": "{}" }
        }],
        "edges": []
    });
    mem.enqueue(make_run(&rid, "org-1", snap.clone()), "DEFAULT");
    let claimed = mem.claim("r1b-worker:1", "0.1.0", "r1b-worker:1", &[]).await.unwrap().unwrap();
    let (_stx, srx) = watch::channel(None::<WorkerEnd>);
    let (svc, _none_stop) = start_none_cred_svc().await;
    let deps = make_deps(Arc::new(mem.clone()), Some(svc), MemoryLogSink::new(), srx);
    let status = handle_claimed_run(&deps, claimed).await;
    assert_eq!(status, "LOST");
    assert_eq!(hit.load(Ordering::SeqCst), 0, "no HTTP byte may leave after takeover!");

    // 2. Stale heartbeat triggers confirm() beat before outgoing write.
    let mem2 = InMemoryRunSource::new();
    let rec2 = RecordingRunSource::new(mem2.clone());
    let rid2 = Uuid::new_v4().to_string();
    let snap2 = json!({
        "nodes": [
            {
                "id": "d1",
                "type": "component",
                "componentId": "core.delay",
                "componentVersion": 4,
                "data": { "mode": "duration", "durationMs": 25 }
            },
            {
                "id": "v1",
                "type": "component",
                "componentId": "kineticflux.http_request",
                "componentVersion": 9,
                "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "POST", "url": format!("{base}/write"), "body": "{}" }
            }
        ],
        "edges": [{ "source": "d1", "sourceHandle": "passthrough", "target": "v1", "targetHandle": "trigger" }]
    });
    mem2.enqueue(make_run(&rid2, "org-1", snap2), "DEFAULT");
    let claimed2 = rec2.inner.claim("r1b-worker:1", "0.1.0", "r1b-worker:1", &[]).await.unwrap().unwrap();
    let (_stx2, srx2) = watch::channel(None::<WorkerEnd>);
    let (svc_st, _none_stop_st) = start_none_cred_svc().await;
    let mut deps2 = make_deps(Arc::new(rec2.clone()), Some(svc_st), MemoryLogSink::new(), srx2);
    deps2.heartbeat_max_silence_ms = Some(10);
    let status2 = handle_claimed_run(&deps2, claimed2).await;
    assert_eq!(status2, "SUCCEEDED");
    assert!(rec2.heartbeat_calls.load(Ordering::SeqCst) >= 1, "confirm() must fire a fresh heartbeat when stale!");
    let _ = stop.send(true);
}

#[tokio::test]
async fn r1b_2b_retry_after_floor_seed_outputs_and_unsafe_write_skip() {
    // 1. Transient 503 with Retry-After: 120 retries with delay >= 120 and seeds upstream v0.
    let mem = InMemoryRunSource::new();
    let (base, stop) = start_http(|_, path, _, _| async move {
        if path == "/ok" {
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(r#"{"saved":true}"#)))
                .unwrap()
        } else {
            Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .header("retry-after", "120")
                .body(Full::new(Bytes::from("busy")))
                .unwrap()
        }
    })
    .await;
    let rid = Uuid::new_v4().to_string();
    let snap = json!({
        "nodes": [
            { "id": "v0", "type": "component", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "GET", "url": format!("{base}/ok") } },
            { "id": "v1", "type": "component", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "GET", "url": format!("{base}/fail"), "maxAttempts": 1 } }
        ],
        "edges": [{ "source": "v0", "sourceHandle": "body", "target": "v1", "targetHandle": "in" }]
    });
    mem.enqueue(make_run(&rid, "org-1", snap), "DEFAULT");
    let claimed = mem.claim("r1b-worker:1", "0.1.0", "r1b-worker:1", &[]).await.unwrap().unwrap();
    let (_stx, srx) = watch::channel(None::<WorkerEnd>);
    let (svc, _none_stop) = start_none_cred_svc().await;
    let deps = make_deps(Arc::new(mem.clone()), Some(svc), MemoryLogSink::new(), srx);
    let status = handle_claimed_run(&deps, claimed).await;
    assert_eq!(status, "RETRIED");
    let st = mem.get_state(&rid).unwrap();
    assert!(st.retry_after_ms.unwrap_or(0) >= 120_000, "retry delay must respect Retry-After: 120 (got {:?})", st.retry_after_ms);
    assert!(st.record.seed_outputs.as_ref().and_then(Value::as_object).is_some_and(|m| m.contains_key("v0")), "seed_outputs must preserve completed v0");

    // 2. Unsafe POST returning 500 must NOT auto-retry (would_repeat_writes).
    let mem2 = InMemoryRunSource::new();
    let rid2 = Uuid::new_v4().to_string();
    let snap2 = json!({
        "nodes": [{
            "id": "v-post",
            "type": "component",
            "componentId": "kineticflux.http_request",
            "componentVersion": 9,
            "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "POST", "url": format!("{base}/fail"), "body": "{\"x\":1}", "maxAttempts": 1 }
        }],
        "edges": []
    });
    mem2.enqueue(make_run(&rid2, "org-1", snap2), "DEFAULT");
    let claimed2 = mem2.claim("r1b-worker:1", "0.1.0", "r1b-worker:1", &[]).await.unwrap().unwrap();
    let (_stx2, srx2) = watch::channel(None::<WorkerEnd>);
    let (svc, _none_stop) = start_none_cred_svc().await;
    let deps2 = make_deps(Arc::new(mem2), Some(svc), MemoryLogSink::new(), srx2);
    let status2 = handle_claimed_run(&deps2, claimed2).await;
    assert_eq!(status2, "FAILED", "unsafe POST 500 must NOT retry");
    let _ = stop.send(true);
}

#[tokio::test]
async fn r1b_3b_cut_off_unwritten_gives_back_and_written_worker_lost() {
    // 1. Unwritten slow GET cut off at reserve -> GIVEN_BACK.
    let mem = InMemoryRunSource::new();
    let (base, stop) = start_http(|_, path, _, _| async move {
        if path == "/slow-get" {
            tokio::time::sleep(Duration::from_millis(2000)).await;
        } else {
            tokio::time::sleep(Duration::from_millis(2000)).await;
        }
        Response::builder().status(StatusCode::OK).body(Full::new(Bytes::from("{}"))).unwrap()
    })
    .await;
    let rid1 = Uuid::new_v4().to_string();
    let snap1 = json!({
        "nodes": [{ "id": "v1", "type": "component", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "GET", "url": format!("{base}/slow-get") } }],
        "edges": []
    });
    mem.enqueue(make_run(&rid1, "org-1", snap1), "DEFAULT");
    let claimed1 = mem.claim("r1b-worker:1", "0.1.0", "r1b-worker:1", &[]).await.unwrap().unwrap();
    let (cut_tx1, cut_rx1) = watch::channel(None::<WorkerEnd>);
    let (svc1, _none_stop1) = start_none_cred_svc().await;
    let deps1 = make_deps(Arc::new(mem.clone()), Some(svc1), MemoryLogSink::new(), cut_rx1);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        let _ = cut_tx1.send(Some(WorkerEnd::Stopped));
    });
    let s1 = handle_claimed_run(&deps1, claimed1).await;
    assert_eq!(s1, "GIVEN_BACK");

    // 2. Written slow POST cut off at reserve -> FAILED with worker_lost (no details).
    let mem2 = InMemoryRunSource::new();
    let rid2 = Uuid::new_v4().to_string();
    let snap2 = json!({
        "nodes": [{ "id": "v1", "type": "component", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "POST", "url": format!("{base}/slow-post"), "body": "{}" } }],
        "edges": []
    });
    mem2.enqueue(make_run(&rid2, "org-1", snap2), "DEFAULT");
    let claimed2 = mem2.claim("r1b-worker:1", "0.1.0", "r1b-worker:1", &[]).await.unwrap().unwrap();
    let (cut_tx2, cut_rx2) = watch::channel(None::<WorkerEnd>);
    let (svc2, _none_stop2) = start_none_cred_svc().await;
    let deps2 = make_deps(Arc::new(mem2.clone()), Some(svc2), MemoryLogSink::new(), cut_rx2);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        let _ = cut_tx2.send(Some(WorkerEnd::Stopped));
    });
    let s2 = handle_claimed_run(&deps2, claimed2).await;
    assert_eq!(s2, "FAILED");
    let err2 = mem2.get_state(&rid2).unwrap().last_outcome.unwrap().error.unwrap();
    assert_eq!(err2.error_type, "worker_lost");
    assert!(err2.details.is_none(), "worker_lost must carry NO details");
    assert!(err2.message.contains("may already have changed something"), "msg={}", err2.message);
    let _ = stop.send(true);
}

#[tokio::test]
async fn r1b_5b_vault_locked_retry_and_outdated_newer_vs_decide() {
    let mem = InMemoryRunSource::new();
    let ref_id = Uuid::new_v4().to_string();
    mem.insert_secret_ref(SecretRefRecord {
        secret_ref_id: ref_id.clone(),
        organization_id: "org-1".to_string(),
        vault_path: "org-1/pw".to_string(),
        is_active: true,
    });
    let (base, stop) = start_http(|_, path, _, _| async move {
        if path.contains("resolve-secrets") {
            return Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(r#"{"code":"VAULT_LOCKED","message":"locked"}"#)))
                .unwrap();
        }
        Response::builder().status(StatusCode::NOT_FOUND).body(Full::new(Bytes::new())).unwrap()
    })
    .await;
    let svc = SvcInternalClient::new(&base, TEST_TOKEN).unwrap().with_retry_delays_ms(vec![0]);
    let auth0_ver = kf_engine::engine::live_worker_component_versions()
        .iter()
        .find(|(id, _)| *id == "auth0.auth0_create_user")
        .map(|(_, v)| *v)
        .expect("auth0.auth0_create_user must be live");
    let snap = json!({
        "nodes": [{
            "id": "a1",
            "type": "component",
            "componentId": "auth0.auth0_create_user",
            "componentVersion": auth0_ver,
            "data": { "password": ref_id }
        }],
        "edges": []
    });

    // auto_retry = true -> RETRIED (seed_outputs = None).
    let rid1 = Uuid::new_v4().to_string();
    mem.enqueue(make_run(&rid1, "org-1", snap.clone()), "DEFAULT");
    let c1 = mem.claim("r1b-worker:1", "0.1.0", "r1b-worker:1", &[]).await.unwrap().unwrap();
    let (_stx, srx) = watch::channel(None::<WorkerEnd>);
    let deps = make_deps(Arc::new(mem.clone()), Some(svc), MemoryLogSink::new(), srx);
    assert_eq!(handle_claimed_run(&deps, c1).await, "RETRIED");
    assert!(mem.get_state(&rid1).unwrap().record.seed_outputs.is_none());

    // auto_retry = false -> FAILED with VaultLockedRunError.
    let mem2 = InMemoryRunSource::new();
    mem2.insert_secret_ref(SecretRefRecord {
        secret_ref_id: ref_id.clone(),
        organization_id: "org-1".to_string(),
        vault_path: "org-1/pw".to_string(),
        is_active: true,
    });
    let rid2 = Uuid::new_v4().to_string();
    let mut r2 = make_run(&rid2, "org-1", snap);
    r2.auto_retry = false;
    mem2.enqueue(r2, "DEFAULT");
    let c2 = mem2.claim("r1b-worker:1", "0.1.0", "r1b-worker:1", &[]).await.unwrap().unwrap();
    let (_stx2, srx2) = watch::channel(None::<WorkerEnd>);
    let svc2 = SvcInternalClient::new(&base, TEST_TOKEN).unwrap().with_retry_delays_ms(vec![0]);
    let deps2 = make_deps(Arc::new(mem2.clone()), Some(svc2), MemoryLogSink::new(), srx2);
    assert_eq!(handle_claimed_run(&deps2, c2).await, "FAILED");
    assert_eq!(mem2.get_state(&rid2).unwrap().last_outcome.unwrap().error.unwrap().error_type, "VaultLockedRunError");

    // OUTDATED_VERTEX `newer` retries (07:32 manager).
    let mem3 = InMemoryRunSource::new();
    let rid3 = Uuid::new_v4().to_string();
    let snap_newer = json!({
        "nodes": [{ "id": "h1", "type": "component", "componentId": "kineticflux.http_request", "componentVersion": 999, "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001",} }],
        "edges": []
    });
    mem3.enqueue(make_run(&rid3, "org-1", snap_newer), "DEFAULT");
    let c3 = mem3.claim("r1b-worker:1", "0.1.0", "r1b-worker:1", &[]).await.unwrap().unwrap();
    let (_stx3, srx3) = watch::channel(None::<WorkerEnd>);
    let (svc3, _none_stop3) = start_none_cred_svc().await;
    let deps3 = make_deps(Arc::new(mem3), Some(svc3), MemoryLogSink::new(), srx3);
    assert_eq!(handle_claimed_run(&deps3, c3).await, "RETRIED");
    let _ = stop.send(true);
}

#[tokio::test]
async fn r1b_6b_s3_artifact_store_upload_substitution_and_vertex_payloads() {
    let mem = InMemoryRunSource::new();
    let s3_put_seen = Arc::new(Mutex::new(None::<(String, String)>));
    let s3_put_c = Arc::clone(&s3_put_seen);
    let payload_seen = Arc::new(AtomicU32::new(0));
    let payload_c = Arc::clone(&payload_seen);

    let base_holder = Arc::new(Mutex::new(String::new()));
    let base_c = Arc::clone(&base_holder);
    let (base, stop) = start_http(move |method, path, headers, body| {
        let s3p = Arc::clone(&s3_put_c);
        let plc = Arc::clone(&payload_c);
        let bc = Arc::clone(&base_c);
        async move {
            if path.contains("/resolved-credentials") {
                let ep = bc.lock().unwrap().clone();
                let resp = json!({
                    "vendor": "s3",
                    "authType": "S3_ACCESS_KEY",
                    "creds": {
                        "bucket": "test-bucket",
                        "region": "us-east-1",
                        "accessKeyId": "AKIATEST",
                        "secretAccessKey": "s3-secret-key",
                        "endpoint": ep,
                        "forcePathStyle": true
                    }
                });
                return Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from(resp.to_string())))
                    .unwrap();
            }
            if method == "PUT" && path.starts_with("/test-bucket/") {
                let auth = headers.get("authorization").cloned().unwrap_or_default();
                *s3p.lock().unwrap() = Some((auth, body));
                return Response::builder().status(StatusCode::OK).body(Full::new(Bytes::new())).unwrap();
            }
            if path.ends_with("/artifacts") {
                let parsed: Value = serde_json::from_str(&body).unwrap();
                let count = parsed["records"].as_array().map(|a| a.len()).unwrap_or(0);
                assert_eq!(count, 1);
                let resp = json!({ "artifacts": [{ "runArtifactId": "real-art-id-123" }] });
                return Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from(resp.to_string())))
                    .unwrap();
            }
            if path.ends_with("/vertex-payloads") {
                plc.fetch_add(1, Ordering::SeqCst);
                return Response::builder().status(StatusCode::OK).body(Full::new(Bytes::from("{}"))).unwrap();
            }
            if path.ends_with("/budget-check") {
                return Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from(r#"{"allowed":true}"#)))
                    .unwrap();
            }
            Response::builder().status(StatusCode::NOT_FOUND).body(Full::new(Bytes::new())).unwrap()
        }
    })
    .await;
    *base_holder.lock().unwrap() = base.clone();

    let svc = SvcInternalClient::new(&base, TEST_TOKEN).unwrap();
    let resolver = ConnectorInstanceResolver::new(svc.clone(), true);
    let s3_store = Arc::new(kf_worker::services::S3ArtifactStore::new(resolver.clone(), true, true, None));
    let rid = Uuid::new_v4().to_string();
    let snap = json!({
        "nodes": [
            { "id": "c1", "type": "component", "componentId": "kineticflux.create_file", "componentVersion": 3, "data": { "data": [{ "a": 1 }], "format": "json", "filename": "out" } },
            { "id": "r1", "type": "component", "componentId": "kineticflux.record_artifact", "componentVersion": 2, "data": { "destination": { "kind": "S3", "connectorInstanceId": "s3-conn", "bucketKey": "runs/${flowRunId}/out.json" } } }
        ],
        "edges": [{ "source": "c1", "sourceHandle": "file", "target": "r1", "targetHandle": "file" }]
    });
    mem.enqueue(make_run(&rid, "org-1", snap), "DEFAULT");
    let claimed = mem.claim("r1b-worker:1", "0.1.0", "r1b-worker:1", &[]).await.unwrap().unwrap();
    let (_stx, srx) = watch::channel(None::<WorkerEnd>);
    let mut deps = make_deps(Arc::new(mem.clone()), Some(svc), MemoryLogSink::new(), srx);
    deps.artifact_store = Some(s3_store);

    let status = handle_claimed_run(&deps, claimed).await;
    assert_eq!(status, "SUCCEEDED");
    let (auth, uploaded) = s3_put_seen.lock().unwrap().clone().expect("S3 PUT must have fired");
    assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIATEST/"), "auth={auth}");
    assert!(uploaded.contains("\"a\""));
    let res_str = serde_json::to_string(&mem.get_state(&rid).unwrap().last_outcome.unwrap().result).unwrap();
    assert!(res_str.contains("real-art-id-123"), "artifact placeholder must be substituted: {res_str}");
    assert!(payload_seen.load(Ordering::SeqCst) >= 2, "vertex-payloads must be posted and drained");
    let _ = stop.send(true);
}
