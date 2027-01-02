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
use kf_worker::lifecycle::{RunningAttempts, WorkerEnd};
use kf_worker::logging::{MemoryLogSink, WorkerLogger};
use kf_worker::metrics::WorkerMetrics;
use kf_worker::redis_runtime::{CancelSubscriber, RedisHandle};
use kf_worker::run_source::{
    ClaimedRun, FinishRunResult, FlowRunRecord, InMemoryRunSource, RunSource, RunSourceError,
    SecretRefRecord, TerminalOutcome,
};
use kf_worker::svc_client::{ConnectorInstanceResolver, SvcInternalClient};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::watch;
use uuid::Uuid;

const TEST_TOKEN: &str = "kf-r1b-test-token-do-not-use-in-prod-0123456789";

async fn start_none_cred_svc() -> (SvcInternalClient, watch::Sender<bool>) {
    let (base, stop) = start_http(|_, path, _, _| async move {
        if path.contains("/resolved-credentials") {
            reply(200, r#"{"vendor":"generic_http","authType":"NONE","creds":{}}"#)
        } else {
            reply(200, r#"{"allowed":true}"#)
        }
    })
    .await;
    let client = SvcInternalClient::new(&base, TEST_TOKEN)
        .unwrap()
        .with_retry_delays_ms(vec![0]);
    (client, stop)
}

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

#[allow(dead_code)]
#[derive(Clone)]
struct RecordingRunSource {
    inner: InMemoryRunSource,
    load_err: Arc<AtomicBool>,
    panic_on_hashes: Arc<AtomicBool>,
    secret_ref_calls: Arc<AtomicU32>,
    heartbeat_calls: Arc<AtomicU32>,
    first_write_calls: Arc<AtomicU32>,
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
        if self.load_err.load(Ordering::SeqCst) {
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

fn reply(code: u16, body: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(code)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .unwrap()
}

async fn go(
    mem: &InMemoryRunSource,
    run: FlowRunRecord,
    svc: Option<SvcInternalClient>,
    tweak: impl FnOnce(&mut HandlerDeps),
) -> String {
    mem.enqueue(run, "DEFAULT");
    let claimed = mem.claim("w", "0", "w", &[]).await.unwrap().unwrap();
    let (_tx, rx) = watch::channel(None::<WorkerEnd>);
    let (fallback_svc, fallback_stop) = if svc.is_none() {
        let (c, s) = start_none_cred_svc().await;
        (Some(c), Some(s))
    } else {
        (None, None)
    };
    let mut deps = make_deps(Arc::new(mem.clone()), svc.or(fallback_svc), MemoryLogSink::new(), rx);
    let _keep = fallback_stop;
    tweak(&mut deps);
    tokio::time::timeout(Duration::from_secs(20), handle_claimed_run(&deps, claimed))
        .await
        .unwrap_or("HANGS".into())
}

fn http(id: &str, method: &str, url: String) -> Value {
    json!({
        "id": id,
        "type": "component",
        "componentId": "kineticflux.http_request",
        "componentVersion": 9,
        "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": method, "url": url }
    })
}

#[tokio::test]
async fn loop_with_writes_is_not_repeated() {
    let posts = Arc::new(AtomicU32::new(0));
    let p = posts.clone();
    let (base, _stop) = start_http(move |m, path, _, _| {
        if m == "POST" {
            p.fetch_add(1, Ordering::SeqCst);
        }
        async move {
            if path == "/items" {
                reply(200, r#"[{"id":1},{"id":2},{"id":3}]"#)
            } else if path == "/get/3" {
                reply(503, "{}")
            } else {
                reply(200, r#"{"ok":true}"#)
            }
        }
    })
    .await;
    let mem = InMemoryRunSource::new();
    let id = Uuid::new_v4().to_string();
    let snap = json!({
        "nodes": [
            http("src", "GET", format!("{base}/items")),
            { "id": "l1", "type": "component", "componentId": "core.loop", "componentVersion": 3, "data": { "itemsPath": "", "errorMode": "fail-fast", "endVertexId": "le1", "concurrency": 1 } },
            http("h", "POST", format!("{base}/post")),
            http("g", "GET", format!("{base}/get/{{{{$loop.item.id}}}}")),
            { "id": "le1", "type": "component", "componentId": "core.loop-end", "componentVersion": 2, "data": { "loopId": "l1" } }
        ],
        "edges": [
            { "source": "src", "sourceHandle": "body", "target": "l1", "targetHandle": "items" },
            { "source": "l1", "sourceHandle": "item", "target": "h", "targetHandle": "trigger" },
            { "source": "h", "sourceHandle": "body", "target": "g", "targetHandle": "trigger" },
            { "source": "g", "sourceHandle": "body", "target": "le1", "targetHandle": "bodyResult" }
        ]
    });
    let s = go(&mem, make_run(&id, "o", snap), None, |_| {}).await;
    assert_eq!(s, "FAILED", "loop with unsafe writes must NOT be retried (got {s})");
    assert_eq!(posts.load(Ordering::SeqCst), 3, "expected exactly 3 POSTs");
}

#[tokio::test]
async fn write_then_failure_after_it() {
    let (base, _stop) = start_http(move |_, path, _, _| async move {
        if path == "/post" {
            reply(200, "{\"a\":\"x\\u0000y\"}")
        } else {
            reply(503, "{}")
        }
    })
    .await;
    let mem = InMemoryRunSource::new();
    let id = Uuid::new_v4().to_string();
    let snap = json!({
        "nodes": [http("h", "POST", format!("{base}/post")), http("g", "GET", format!("{base}/g"))],
        "edges": [{ "source": "h", "sourceHandle": "body", "target": "g", "targetHandle": "trigger" }]
    });
    let s = go(&mem, make_run(&id, "o", snap), None, |_| {}).await;
    assert_eq!(s, "FAILED", "write whose output cannot be kept in seeds must NOT be retried (got {s})");
}

#[tokio::test]
async fn artifact_record_is_kept_when_svc_fails() {
    let (base, _stop) = start_http(move |_, path, _, _| async move {
        if path.ends_with("/budget-check") {
            reply(200, r#"{"allowed":true}"#)
        } else {
            reply(500, "{}")
        }
    })
    .await;
    let svc = SvcInternalClient::new(&base, TEST_TOKEN)
        .unwrap()
        .with_retry_delays_ms(vec![0]);
    let dir = std::env::temp_dir().join(format!("mgr-art-{}", Uuid::new_v4()));
    let d = dir.to_string_lossy().to_string();
    let mem = InMemoryRunSource::new();
    let id = Uuid::new_v4().to_string();
    let snap = json!({
        "nodes": [
            { "id": "c1", "type": "component", "componentId": "kineticflux.create_file", "componentVersion": 3, "data": { "data": [{ "a": 1 }], "format": "json", "filename": "out" } },
            { "id": "r1", "type": "component", "componentId": "kineticflux.record_artifact", "componentVersion": 2, "data": { "destination": { "kind": "S3", "connectorInstanceId": "c", "bucketKey": "k" } } }
        ],
        "edges": [{ "source": "c1", "sourceHandle": "file", "target": "r1", "targetHandle": "file" }]
    });
    let s = go(&mem, make_run(&id, "o", snap), Some(svc), |deps| {
        deps.config.artifact_fallback_dir = d;
        deps.artifact_store = Some(Arc::new(
            kf_engine::components::r2a_steps::MemoryArtifactStore::default(),
        ));
    })
    .await;
    let kept = std::fs::read_dir(&dir).map(|r| r.count()).unwrap_or(0);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(s, "SUCCEEDED");
    assert_eq!(kept, 1, "expected fallback artifact file persisted when svc fails");
}

#[tokio::test]
async fn time_limit_of_the_run() {
    let (base, _stop) = start_http(move |_, _, _, _| async move {
        tokio::time::sleep(Duration::from_secs(4)).await;
        reply(200, "{}")
    })
    .await;
    let mem = InMemoryRunSource::new();
    let id = Uuid::new_v4().to_string();
    let mut run = make_run(&id, "o", json!({ "nodes": [http("h", "GET", format!("{base}/x"))], "edges": [] }));
    run.timeout_seconds = Some(1);
    run.auto_retry = false;
    let s = go(&mem, run, None, |_| {}).await;
    let err = mem
        .get_state(&id)
        .unwrap()
        .last_outcome
        .and_then(|o| o.error)
        .map(|e| (e.error_type, e.message));
    assert_eq!(s, "TIMED_OUT", "expected TIMED_OUT, got {s} ({err:?})");
    assert_eq!(err, Some(("timeout".to_string(), "exceeded 1s".to_string())));
}

#[tokio::test]
async fn sign_in_kinds() {
    for (kind, creds, expect_status, expect_auth) in [
        (
            "OAUTH2_CLIENT_CREDENTIALS",
            json!({ "accessToken": "tok-123456" }),
            "SUCCEEDED",
            vec!["Bearer tok-123456".to_string()],
        ),
        ("SOMETHING_NEW", json!({ "x": "y" }), "FAILED", vec![]),
        ("BEARER", json!({}), "FAILED", vec![]),
    ] {
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let sc = seen.clone();
        let (base, _stop) = start_http(move |_, path, h, _| {
            if path == "/target" {
                sc.lock()
                    .unwrap()
                    .push(h.get("authorization").cloned().unwrap_or("NONE".into()));
            }
            let c = json!({ "vendor": "generic_http", "authType": kind, "creds": creds }).to_string();
            async move {
                if path.contains("/resolved-credentials") {
                    reply(200, &c)
                } else if path.ends_with("/budget-check") {
                    reply(200, r#"{"allowed":true}"#)
                } else {
                    reply(200, "{}")
                }
            }
        })
        .await;
        let svc = SvcInternalClient::new(&base, TEST_TOKEN)
            .unwrap()
            .with_retry_delays_ms(vec![0]);
        let mem = InMemoryRunSource::new();
        let id = Uuid::new_v4().to_string();
        let mut n = http("h", "GET", format!("{base}/target"));
        n["data"]["connectorInstanceId"] = json!("01950000-0000-7000-8000-000000000001");
        let s = go(
            &mem,
            make_run(&id, "o", json!({ "nodes": [n], "edges": [] })),
            Some(svc),
            |_| {},
        )
        .await;
        assert_eq!(s, expect_status, "sign-in {kind}: wrong status {s}");
        assert_eq!(*seen.lock().unwrap(), expect_auth, "sign-in {kind}: wrong auth sent");
    }
}
