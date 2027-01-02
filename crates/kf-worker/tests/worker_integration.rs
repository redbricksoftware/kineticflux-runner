use std::collections::{BTreeMap, HashMap, HashSet};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use kf_engine::engine::{RunEvent, SnapshotEdge, SnapshotNode};
use kf_engine::raw_json::{RawJson, DEFAULT_MAX_DEPTH};
use kf_worker::config::{assert_safe_svc_internal_url, assert_svc_internal_config_with, WorkerConfig};
use kf_worker::fallback::{
    drain_artifact_fallback_once, drain_terminal_fallback_once, persist_artifact_fallback,
    persist_terminal_fallback, FallbackBackoffMap, HttpRunTerminalNotifier,
};
use kf_worker::handler::{handle_claimed_run, HandlerDeps};
use kf_worker::health::HealthServer;
use kf_worker::lifecycle::{reserve_of, write_terminal_with_retry, RunningAttempts, WorkerEnd};
use kf_worker::logging::{MemoryLogSink, WorkerLogger};
use kf_worker::metrics::WorkerMetrics;
use kf_worker::redis_runtime::{
    CancelSubscriber, KeptTime, RateLimitCatalogEntry, RedisCircuitBreaker, RedisHandle,
    RedisRateLimiter, RedisRunEventEmitter, RunFinishedGate,
};
use kf_worker::retry::{build_retry_seed_outputs, compute_backoff_seconds, should_auto_retry};
use kf_worker::run_source::{
    FlowRunRecord, InMemoryRunSource, RunSource, SecretRefRecord,
};
use kf_worker::runtime::WorkerRuntime;
use kf_worker::snapshot::{
    is_storable_unchanged, load_snapshot_for_run, slice_upstream,
    with_storable_text, SnapshotPrepOutcome,
};
use kf_worker::svc_client::{
    sign_internal_request_v2, within_audit_limit, ArtifactRecordEntry, ConnectorInstanceResolver,
    HttpConversationStore, ResolveTierNeeds, ResolveTierRequest, SvcInternalClient,
    TerminalEventBody, VertexPayloadDto,
};
use redis::AsyncCommands;
use serde_json::{json, Map, Value};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use uuid::Uuid;

const TEST_TOKEN: &str = "kf-test-internal-token-do-not-use-in-prod-012345";

fn test_redis_url() -> Option<String> {
    std::env::var("KF_TEST_REDIS_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
}

fn require_redis_url() -> String {
    test_redis_url().expect("KF_TEST_REDIS_URL must be set: see tools/test-servers.sh")
}

#[derive(Clone, Default)]
struct SvcMockState {
    token: String,
    seen_nonces: HashSet<String>,
    verified_requests: Vec<(String, String)>,
    sig_failures: Vec<String>,
    secrets: HashMap<String, String>,
    connector_creds: HashMap<String, Value>,
    terminal_events: Vec<(String, Value)>,
    artifacts: Vec<(String, Value)>,
    reconciles: Vec<(String, Value)>,
    vertex_payloads: Vec<(String, Value)>,
    force_nonce_replay_once: bool,
    resolve_secrets_status: Option<u16>,
    budget_status: Option<u16>,
    budget_delay_ms: u64,
    terminal_status: Option<u16>,
    artifact_status: Option<u16>,
}

struct MockSvcServer {
    url: String,
    state: Arc<Mutex<SvcMockState>>,
    shutdown_tx: watch::Sender<bool>,
}

impl MockSvcServer {
    async fn start(initial: SvcMockState) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(initial));
        let st_clone = Arc::clone(&state);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    acc = listener.accept() => {
                        let Ok((stream, _)) = acc else { break };
                        let st = Arc::clone(&st_clone);
                        tokio::spawn(async move {
                            let io = TokioIo::new(stream);
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let st = Arc::clone(&st);
                                async move { Ok::<_, Infallible>(handle_mock_svc(req, st).await) }
                            });
                            let _ = http1::Builder::new().serve_connection(io, svc).await;
                        });
                    }
                }
            }
        });

        Self {
            url: format!("http://{addr}"),
            state,
            shutdown_tx,
        }
    }

    fn stop(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

async fn handle_mock_svc(req: Request<Incoming>, state: Arc<Mutex<SvcMockState>>) -> Response<Full<Bytes>> {
    let method = req.method().as_str().to_string();
    let path = req.uri().path().to_string();
    let headers = req.headers().clone();
    let body_bytes = req.into_body().collect().await.unwrap().to_bytes();
    let body_str = String::from_utf8_lossy(&body_bytes).into_owned();

    // Verify v2 HMAC signature strictly.
    let (token, replay_check, delay_ms) = {
        let mut st = state.lock().unwrap();
        let auth = headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("");
        let sig_ver = headers.get("x-internal-sig-version").and_then(|v| v.to_str().ok()).unwrap_or("");
        let ts = headers.get("x-internal-timestamp").and_then(|v| v.to_str().ok()).unwrap_or("");
        let nonce = headers.get("x-internal-nonce").and_then(|v| v.to_str().ok()).unwrap_or("");
        let sig = headers.get("x-internal-signature").and_then(|v| v.to_str().ok()).unwrap_or("");

        let expected_auth = format!("Bearer {}", st.token);
        let expected_sig = sign_internal_request_v2(&st.token, &method, &path, ts, nonce, &body_str);
        if auth != expected_auth || sig_ver != "2" || nonce.len() < 16 || sig != expected_sig {
            let reason = format!("bad sig on {method} {path}: auth_ok={} ver={sig_ver} nonce_len={} sig_ok={}", auth == expected_auth, nonce.len(), sig == expected_sig);
            st.sig_failures.push(reason.clone());
            return json_resp(StatusCode::UNAUTHORIZED, json!({ "error": reason }));
        }
        let now_s = chrono::Utc::now().timestamp();
        let req_ts = ts.parse::<i64>().unwrap_or(0);
        if (now_s - req_ts).abs() > 60 {
            st.sig_failures.push(format!("stale ts on {method} {path}"));
            return json_resp(StatusCode::UNAUTHORIZED, json!({ "error": "stale timestamp" }));
        }
        if !st.seen_nonces.insert(nonce.to_string()) {
            return json_resp(StatusCode::CONFLICT, json!({ "code": "NONCE_REPLAYED" }));
        }
        st.verified_requests.push((method.clone(), path.clone()));

        let force_replay = if path.ends_with("/resolve-secrets") && st.force_nonce_replay_once {
            st.force_nonce_replay_once = false;
            true
        } else {
            false
        };
        let delay = if path.ends_with("/budget-check") { st.budget_delay_ms } else { 0 };
        (st.token.clone(), force_replay, delay)
    };
    let _ = token;
    if delay_ms > 0 {
        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
    }
    if replay_check {
        return json_resp(StatusCode::CONFLICT, json!({ "code": "NONCE_REPLAYED" }));
    }

    let mut st = state.lock().unwrap();
    if path.ends_with("/resolve-secrets") {
        if let Some(code) = st.resolve_secrets_status {
            return json_resp(StatusCode::from_u16(code).unwrap(), json!({ "error": "forced" }));
        }
        let parsed: Value = serde_json::from_str(&body_str).unwrap_or_default();
        let mut out = Map::new();
        if let Some(ids) = parsed.get("secretRefIds").and_then(Value::as_array) {
            for id in ids.iter().filter_map(Value::as_str) {
                if let Some(val) = st.secrets.get(id) {
                    out.insert(id.to_string(), Value::String(val.clone()));
                }
            }
        }
        return json_resp(StatusCode::OK, json!({ "secrets": out }));
    }
    if path.ends_with("/budget-check") {
        if let Some(code) = st.budget_status {
            return json_resp(StatusCode::from_u16(code).unwrap(), json!({ "error": "forced" }));
        }
        return json_resp(StatusCode::OK, json!({ "canProceed": true }));
    }
    if path.ends_with("/resolve-tier") {
        return json_resp(StatusCode::OK, json!({ "candidates": [{ "provider": "mock", "model": "mock-v1" }] }));
    }
    if path.ends_with("/resolved-credentials") {
        let id = path
            .trim_start_matches("/internal/connector-instances/")
            .trim_end_matches("/resolved-credentials");
        if let Some(val) = st.connector_creds.get(id) {
            return json_resp(StatusCode::OK, val.clone());
        }
        if id == "01950000-0000-7000-8000-000000000001" {
            return json_resp(
                StatusCode::OK,
                json!({ "vendor": "generic_http", "authType": "NONE", "creds": {} }),
            );
        }
        return json_resp(StatusCode::NOT_FOUND, json!({ "error": "not found" }));
    }
    if path.ends_with("/terminal") {
        if let Some(code) = st.terminal_status {
            return json_resp(StatusCode::from_u16(code).unwrap(), json!({ "error": "forced" }));
        }
        let parsed: Value = serde_json::from_str(&body_str).unwrap_or_default();
        st.terminal_events.push((path, parsed));
        return Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(Full::new(Bytes::new()))
            .unwrap();
    }
    if path.ends_with("/artifacts") {
        if let Some(code) = st.artifact_status {
            return json_resp(StatusCode::from_u16(code).unwrap(), json!({ "error": "forced" }));
        }
        let parsed: Value = serde_json::from_str(&body_str).unwrap_or_default();
        let count = parsed.get("records").and_then(Value::as_array).map(|a| a.len()).unwrap_or(0);
        st.artifacts.push((path, parsed));
        let rows: Vec<Value> = (0..count).map(|_| json!({ "runArtifactId": Uuid::new_v4().to_string() })).collect();
        return json_resp(StatusCode::CREATED, json!({ "artifacts": rows }));
    }
    if path.ends_with("/reconcile-artifacts") {
        let parsed: Value = serde_json::from_str(&body_str).unwrap_or_default();
        st.reconciles.push((path, parsed));
        return json_resp(StatusCode::OK, json!({ "ok": true }));
    }
    if path.ends_with("/vertex-payloads") {
        let parsed: Value = serde_json::from_str(&body_str).unwrap_or_default();
        st.vertex_payloads.push((path, parsed));
        return json_resp(StatusCode::CREATED, json!({ "ok": true }));
    }
    if path.starts_with("/internal/conversations/") {
        return json_resp(StatusCode::OK, json!({ "conversationId": Uuid::new_v4().to_string(), "messages": [], "hasMore": false, "summary": null, "summarizedThroughSeq": 0, "appendedSeqs": [1] }));
    }
    json_resp(StatusCode::NOT_FOUND, json!({ "error": "unknown route" }))
}

fn json_resp(status: StatusCode, body: Value) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .unwrap()
}

async fn http_get(url: &str) -> (u16, String) {
    let parsed = url::Url::parse(url).unwrap();
    let host = parsed.host_str().unwrap();
    let port = parsed.port().unwrap();
    let path = parsed.path();
    let tcp = TcpStream::connect((host, port)).await.unwrap();
    let io = TokioIo::new(tcp);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method(Method::GET)
        .uri(path)
        .header("host", format!("{host}:{port}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let res = sender.send_request(req).await.unwrap();
    let status = res.status().as_u16();
    let body = String::from_utf8_lossy(&res.into_body().collect().await.unwrap().to_bytes()).into_owned();
    (status, body)
}

async fn start_slow_or_echo_server(delay_ms: u64, echo_body: String) -> (String, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = watch::channel(false);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = rx.changed() => break,
                acc = listener.accept() => {
                    let Ok((stream, _)) = acc else { break };
                    let eb = echo_body.clone();
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |_req: Request<Incoming>| {
                            let eb = eb.clone();
                            async move {
                                if delay_ms > 0 {
                                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                                }
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header("content-type", "application/json")
                                        .body(Full::new(Bytes::from(eb)))
                                        .unwrap(),
                                )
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

async fn start_status_echo_server(status: u16, body: String) -> (String, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = watch::channel(false);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = rx.changed() => break,
                acc = listener.accept() => {
                    let Ok((stream, _)) = acc else { break };
                    let b = body.clone();
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |_req: Request<Incoming>| {
                            let b = b.clone();
                            async move {
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::from_u16(status).unwrap())
                                        .header("content-type", "application/json")
                                        .body(Full::new(Bytes::from(b)))
                                        .unwrap(),
                                )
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

fn temp_dir(label: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("kf-worker-test-{label}-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn make_base_config(redis_url: &str, svc_url: &str, term_dir: &PathBuf, art_dir: &PathBuf) -> WorkerConfig {
    let mut env_map = HashMap::new();
    env_map.insert("REDIS_URL", redis_url.to_string());
    env_map.insert("SVC_INTERNAL_URL", svc_url.to_string());
    env_map.insert("SVC_INTERNAL_TOKEN", TEST_TOKEN.to_string());
    env_map.insert("WORKER_CONCURRENCY", "2".to_string());
    env_map.insert("WORKER_HEARTBEAT_INTERVAL_S", "1".to_string());
    env_map.insert("WORKER_MAX_RUN_TIMEOUT_S", "30".to_string());
    env_map.insert("WORKER_SHUTDOWN_DRAIN_TIMEOUT_S", "5".to_string());
    env_map.insert("TERMINAL_FALLBACK_DIR", term_dir.display().to_string());
    env_map.insert("ARTIFACT_FALLBACK_DIR", art_dir.display().to_string());
    env_map.insert("REDIS_COMMAND_TIMEOUT_MS", "1500".to_string());
    env_map.insert("WORKER_POLL_INTERVAL_MS", "50".to_string());
    env_map.insert("RUN_EVENTS_STREAM_KEY", format!("kf:run-events:test:{}", Uuid::new_v4()));
    let mut cfg = WorkerConfig::from_lookup(|k| env_map.get(k).cloned()).unwrap();
    cfg.allow_insecure_http = true;
    cfg.allow_private_ips = true;
    cfg
}

async fn read_stream_events(redis_url: &str, stream_key: &str) -> Vec<String> {
    let client = redis::Client::open(redis_url).unwrap();
    let mut conn = client.get_multiplexed_async_connection().await.unwrap();
    let raw: Vec<(String, Vec<(String, String)>)> = redis::cmd("XRANGE")
        .arg(stream_key)
        .arg("-")
        .arg("+")
        .query_async(&mut conn)
        .await
        .unwrap_or_default();
    raw.into_iter()
        .flat_map(|(_id, fields)| fields.into_iter().filter(|(k, _)| k == "event").map(|(_, v)| v))
        .collect()
}

// ---------------------------------------------------------------------------
// 1. Full end-to-end prepared snapshot with real Redis + signed svc stand-in
// ---------------------------------------------------------------------------
#[tokio::test]
async fn e2e_prepared_snapshot_with_real_redis_and_signed_svc() {
    let redis_url = require_redis_url();
    let secret_ref_id = Uuid::new_v4().to_string();
    let secret_val = "kf-test-secret-alpha-918273645";
    let conn_id = Uuid::new_v4().to_string();

    let mut mock_state = SvcMockState {
        token: TEST_TOKEN.to_string(),
        ..Default::default()
    };
    mock_state.secrets.insert(secret_ref_id.clone(), secret_val.to_string());
    mock_state.connector_creds.insert(
        conn_id.clone(),
        json!({
            "vendor": "generic_http",
            "authType": "BEARER",
            "creds": { "token": "kf-test-conn-token-564738291" },
            "expiresAt": (chrono::Utc::now() + chrono::Duration::minutes(10)).to_rfc3339(),
        }),
    );
    let svc = MockSvcServer::start(mock_state).await;
    let (target_url, stop_target) = start_slow_or_echo_server(0, r#"{"hello":"world"}"#.to_string()).await;

    let term_dir = temp_dir("e2e-term");
    let art_dir = temp_dir("e2e-art");
    let cfg = make_base_config(&redis_url, &svc.url, &term_dir, &art_dir);
    let stream_key = cfg.run_events_stream_key.clone();

    let sink = Arc::new(MemoryLogSink::new());
    let log = WorkerLogger::with_sink("test-worker:1".to_string(), sink.clone());
    let metrics = WorkerMetrics::new(2);
    let svc_client = SvcInternalClient::new(&svc.url, TEST_TOKEN)
        .unwrap()
        .with_observability(log.clone(), metrics.clone());

    // Exercise connector creds resolver, tier resolve, conversation store, payload shrinking, and artifacts.
    let resolver = ConnectorInstanceResolver::new(svc_client.clone(), true);
    let creds = resolver.resolve(&conn_id, "run-e2e").await.unwrap();
    assert_eq!(creds["authType"], "BEARER");
    resolver.evict_run("run-e2e");

    let tier = svc_client
        .resolve_tier(
            "run-e2e",
            &ResolveTierRequest {
                tier_key: "FOCUS".to_string(),
                version_pin: None,
                needs: ResolveTierNeeds {
                    tools: false,
                    vision: false,
                    structured_output: false,
                    estimated_prompt_tokens: 100,
                },
            },
        )
        .await
        .unwrap();
    assert!(tier.get("candidates").is_some());

    let conv = HttpConversationStore::new(svc_client.clone());
    let _ = conv.load_window(&json!({ "flowRunId": "run-e2e", "sessionId": "s1", "flowId": "f1", "n": 10, "order": "DESC" })).await.unwrap();
    let _ = conv.append(&json!({ "flowRunId": "run-e2e", "sessionId": "s1", "flowId": "f1", "channelKind": "web", "channelRef": {}, "messages": [] }), Some("idem-1")).await.unwrap();
    let _ = conv.save_summary(&json!({ "flowRunId": "run-e2e", "conversationId": Uuid::new_v4().to_string(), "summary": "ok", "summarizedThroughSeq": 1 })).await.unwrap();

    let mut big_out = Map::new();
    big_out.insert("huge".to_string(), Value::String("x".repeat(1_100_000)));
    svc_client
        .post_vertex_payload(
            "run-e2e",
            &VertexPayloadDto {
                vertex_id: "n1".to_string(),
                iteration_index: None,
                loop_iteration_path: None,
                input_payload: None,
                output_payload: Some(big_out),
            },
        )
        .await;

    let subs = svc_client
        .post_artifacts(
            "run-e2e",
            &[ArtifactRecordEntry {
                placeholder_id: "ph-1".to_string(),
                vertex_id: "n1".to_string(),
                destination_kind: "S3".to_string(),
                destination_ref: json!({ "key": "a.txt" }),
                destination: json!({ "kind": "S3" }),
                filename: "a.txt".to_string(),
                mime_type: "text/plain".to_string(),
                size_bytes: 5,
                checksum: "abc".to_string(),
                metadata: None,
            }],
        )
        .await
        .unwrap();
    assert_eq!(subs.len(), 1);
    svc_client.reconcile_artifacts("run-e2e", &subs).await.unwrap();

    // Run full snapshot through handler + real Redis event stream + real signed svc.
    let run_id = Uuid::new_v4().to_string();
    let nonce = Uuid::new_v4().to_string();
    let source = InMemoryRunSource::new();
    source.insert_secret_ref(SecretRefRecord {
        secret_ref_id: secret_ref_id.clone(),
        organization_id: "org-1".to_string(),
        vault_path: "secret/org-1/key".to_string(),
        is_active: true,
    });
    source.enqueue(
        FlowRunRecord {
            flow_run_id: run_id.clone(),
            organization_id: "org-1".to_string(),
            flow_id: "flow-1".to_string(),
            flow_name: Some("E2E Flow".to_string()),
            status: "QUEUED".to_string(),
            attempt: 1,
            max_retries: 0,
            auto_retry: false,
            inputs: json!({}),
            flow_snapshot: json!({
                "nodes": [
                    {
                        "id": "n1",
                        "type": "component",
                        "componentId": "kineticflux.http_request",
                        "componentVersion": 9,
                        "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001",
                            "url": target_url,
                            "method": "GET",
                            "token": secret_ref_id,
                        }
                    }
                ],
                "edges": []
            }),
            timeout_seconds: Some(15),
            actor_user_id: None,
            session_id: None,
            principal_id: None,
            kind: None,
            target_vertex_id: None,
            seed_outputs: None,
            parent_flow_run_id: None,
            enqueue_nonce: nonce.clone(),
            execution_target_agent_id: None,
            organization_is_active: Some(true),
            prepared_steps: None,
            prepared_graph: None,
            cancel_requested_at: None,
        },
        "HIGH",
    );
    let claimed = source.claim("test-worker:1", "0.1.0", "test-worker:1", &["HIGH".to_string()]).await.unwrap().unwrap();
    let main_redis = RedisHandle::new(&redis_url, 1500);
    let emitter = RedisRunEventEmitter::start(main_redis.clone(), stream_key.clone(), 1000, log.clone());
    let cancel_sub = CancelSubscriber::start(main_redis, cfg.cancel_request_key_prefix.clone(), log.clone());
    let (_stx, srx) = watch::channel(None::<WorkerEnd>);
    let mut msi = HashMap::new();
    msi.insert("kineticflux.http_request".to_string(), vec!["token".to_string()]);
    let deps = HandlerDeps {
        config: cfg.clone(),
        worker_id: "test-worker:1".to_string(),
        log: log.clone(),
        metrics: metrics.clone(),
        run_source: Arc::new(source.clone()),
        svc_client: Some(svc_client.clone()),
        connector_resolver: Some(resolver),
        terminal_notifier: Some(HttpRunTerminalNotifier::new(svc_client, term_dir.clone(), log.clone())),
        event_emitter: Some(emitter),
        cancel_subscriber: cancel_sub.clone(),
        running_attempts: RunningAttempts::new(),
        cut_off_rx: srx,
        artifact_store: None,
        tier_model_resolver: None,
        circuit_breaker: None,
        conversation_store: None,
        rate_limiter: None,
        manifest_secret_inputs: Some(msi),
        heartbeat_max_silence_ms: None,
        wake_redis: None,
    };

    let status = handle_claimed_run(&deps, claimed).await;
    assert_eq!(status, "SUCCEEDED");
    let final_st = source.get_state(&run_id).unwrap();
    assert_eq!(final_st.record.status, "SUCCEEDED");
    assert!(final_st.vertex_config_hashes.contains_key("n1"));

    // Allow async fire-and-forget XADD tasks to flush.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let events = read_stream_events(&redis_url, &stream_key).await;
    assert!(events.iter().any(|e| e.contains("run-started")), "missing run-started in {events:?}");
    assert!(events.iter().any(|e| e.contains("run-finished") && e.contains("SUCCEEDED")), "missing run-finished in {events:?}");

    {
        let st = svc.state.lock().unwrap();
        assert!(st.sig_failures.is_empty(), "HMAC signature failures: {:?}", st.sig_failures);
        assert_eq!(st.terminal_events.len(), 1);
        assert_eq!(st.vertex_payloads.len(), 2); // 1 manual + 1 real run payload from handle_claimed_run
        assert!(st.vertex_payloads[0].1["outputPayload"]["huge"]["truncated"] == true);
        assert_eq!(st.artifacts.len(), 1);
        assert_eq!(st.reconciles.len(), 1);
    }

    // Verify health server transitions 200 -> 503.
    let ready = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let r_clone = Arc::clone(&ready);
    let mut hs = HealthServer::start("127.0.0.1", 0, Arc::new(move || r_clone.load(std::sync::atomic::Ordering::SeqCst)), log).await.unwrap();
    assert_eq!(http_get(&format!("http://127.0.0.1:{}/healthz", hs.port)).await.0, 200);
    assert_eq!(http_get(&format!("http://127.0.0.1:{}/readyz", hs.port)).await.0, 200);
    ready.store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(http_get(&format!("http://127.0.0.1:{}/readyz", hs.port)).await.0, 503);
    hs.close().await;

    cancel_sub.stop();
    let _ = stop_target.send(true);
    svc.stop();
    let _ = std::fs::remove_dir_all(&term_dir);
    let _ = std::fs::remove_dir_all(&art_dir);
}

// ---------------------------------------------------------------------------
// 2. svc away, slow, 500, NONCE_REPLAYED retry, and fallback drain recovery
// ---------------------------------------------------------------------------
#[tokio::test]
async fn svc_away_slow_and_500_with_fallback_drain() {
    let secret_ref_id = Uuid::new_v4().to_string();
    let mut mock_state = SvcMockState {
        token: TEST_TOKEN.to_string(),
        force_nonce_replay_once: true,
        budget_status: Some(500),
        terminal_status: Some(500),
        ..Default::default()
    };
    mock_state.secrets.insert(secret_ref_id.clone(), "replayed-nonce-ok-secret".to_string());
    let svc = MockSvcServer::start(mock_state).await;

    let sink = Arc::new(MemoryLogSink::new());
    let log = WorkerLogger::with_sink("test-worker:2".to_string(), sink);
    let metrics = WorkerMetrics::new(1);
    let client = SvcInternalClient::new(&svc.url, TEST_TOKEN)
        .unwrap()
        .with_observability(log.clone(), metrics.clone())
        .with_timeouts(500, 500, 150)
        .with_retry_delays_ms(vec![20, 20]);

    // 409 NONCE_REPLAYED once -> retries with fresh nonce and succeeds.
    let resolved = client.resolve_secrets("r-replay", &[secret_ref_id.clone()]).await.unwrap();
    assert_eq!(resolved.get(&secret_ref_id).map(String::as_str), Some("replayed-nonce-ok-secret"));

    // 500 on budget-check -> fails open + metric.
    assert!(client.check_budget("r-budget").await);
    assert_eq!(metrics.budget_check_fail_open_count("http_500"), 1);

    // Slow timeout on budget-check -> fails open + transport metric.
    {
        let mut st = svc.state.lock().unwrap();
        st.budget_status = None;
        st.budget_delay_ms = 400;
    }
    assert!(client.check_budget("r-budget-slow").await);
    assert_eq!(metrics.budget_check_fail_open_count("transport"), 1);

    // Terminal POST returns 500 -> inline retries exhaust -> spills to disk fallback dir.
    let term_dir = temp_dir("svc-500-term");
    let run_id = Uuid::new_v4().to_string();
    let notifier = HttpRunTerminalNotifier::new(client.clone(), term_dir.clone(), log.clone())
        .with_retry_delays_ms(vec![0, 20]);
    let body = TerminalEventBody {
        organization_id: "org-1".to_string(),
        flow_id: "flow-1".to_string(),
        flow_name: None,
        status: "FAILED".to_string(),
        error_type: Some("EngineError".to_string()),
        error_message: Some("boom".to_string()),
        finished_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        run_finished_sent: Some(true),
    };
    notifier.post_terminal(&run_id, &body).await;
    let fallback_file = term_dir.join(format!("{run_id}.json"));
    assert!(fallback_file.exists(), "terminal fallback file should be written on 500");

    // svc recovers -> drain delivers with valid v2 HMAC and unlinks fallback file.
    svc.state.lock().unwrap().terminal_status = None;
    let backoff = FallbackBackoffMap::new();
    drain_terminal_fallback_once(&term_dir, &client, &log, &backoff).await;
    assert!(!fallback_file.exists(), "fallback file should be unlinked after recovery drain");
    assert_eq!(svc.state.lock().unwrap().terminal_events.len(), 1);

    // 500 on resolve-secrets exhausts retries and fails deterministically.
    svc.state.lock().unwrap().resolve_secrets_status = Some(500);
    let err = client.resolve_secrets("r-fail", &[secret_ref_id]).await.unwrap_err();
    assert_eq!(err.status(), 500);

    // svc completely away (connection refused) -> terminal spills to fallback.
    let svc_url_dead = svc.url.clone();
    svc.stop();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let dead_client = SvcInternalClient::new(&svc_url_dead, TEST_TOKEN)
        .unwrap()
        .with_timeouts(200, 200, 200);
    let dead_run_id = Uuid::new_v4().to_string();
    let dead_notifier = HttpRunTerminalNotifier::new(dead_client, term_dir.clone(), log)
        .with_retry_delays_ms(vec![0, 10]);
    dead_notifier.post_terminal(&dead_run_id, &body).await;
    assert!(term_dir.join(format!("{dead_run_id}.json")).exists());

    let _ = std::fs::remove_dir_all(&term_dir);
}

// ---------------------------------------------------------------------------
// 3. Redis away & back: true TCP drop & reconnect against real Redis container
// ---------------------------------------------------------------------------
struct TcpForwarder {
    stop_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl TcpForwarder {
    async fn start(listen_addr: SocketAddr, upstream: SocketAddr) -> Self {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_reuseaddr(true).unwrap();
        socket.bind(listen_addr).unwrap();
        let listener = socket.listen(64).unwrap();
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            let mut conns = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            conns.abort_all();
                            break;
                        }
                    }
                    acc = listener.accept() => {
                        let Ok((mut inbound, _)) = acc else { break };
                        let mut crx = stop_rx.clone();
                        conns.spawn(async move {
                            let Ok(mut outbound) = TcpStream::connect(upstream).await else { return };
                            tokio::select! {
                                _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound) => {}
                                _ = crx.changed() => {}
                            }
                        });
                    }
                }
            }
        });
        Self { stop_tx, task }
    }

    async fn stop(self) {
        let _ = self.stop_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), self.task).await;
    }
}

#[tokio::test]
async fn redis_away_and_back() {
    let real_redis_url = require_redis_url();
    let parsed_real = url::Url::parse(&real_redis_url).unwrap();
    let upstream: SocketAddr = format!(
        "{}:{}",
        parsed_real.host_str().unwrap(),
        parsed_real.port().unwrap_or(6379)
    )
    .parse()
    .unwrap();

    // Pick a free loopback port P for our controllable TCP forwarder (never 6379).
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fwd_addr = probe.local_addr().unwrap();
    drop(probe);
    let fwd = TcpForwarder::start(fwd_addr, upstream).await;
    let fwd_redis_url = format!("redis://{fwd_addr}");

    let sink = Arc::new(MemoryLogSink::new());
    let log = WorkerLogger::with_sink("test-worker:3".to_string(), sink);
    let metrics = WorkerMetrics::new(1);

    let (target_url, stop_target) = start_slow_or_echo_server(0, r#"{"ok":true}"#.to_string()).await;
    let term_dir = temp_dir("redis-away-term");
    let art_dir = temp_dir("redis-away-art");
    let cfg = make_base_config(&fwd_redis_url, "http://127.0.0.1:1", &term_dir, &art_dir);
    let stream_key = cfg.run_events_stream_key.clone();

    let handle = RedisHandle::new(&fwd_redis_url, 300);
    let emitter = RedisRunEventEmitter::start(handle.clone(), stream_key.clone(), 1000, log.clone());
    let cancel_sub = CancelSubscriber::start(handle.clone(), cfg.cancel_request_key_prefix.clone(), log.clone());

    // Register cancel_run_id while connected and verify initial event lands on real Redis.
    let cancel_run_id = Uuid::new_v4().to_string();
    let cancel_rx = cancel_sub.register(&cancel_run_id).await;
    assert!(!*cancel_rx.borrow());
    let init_ev = RunEvent {
        event_type: "run-started".into(),
        run_id: "init-before-outage".into(),
        vertex_id: None,
        ts: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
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
    emitter.emit_sync(&init_ev, &log).await.unwrap();

    // DROP the forwarder: Redis is now AWAY on port P!
    fwd.stop().await;

    // Rate limiter fails open; circuit breaker treats all healthy.
    let mut catalog = HashMap::new();
    catalog.insert(("stripe".to_string(), "api".to_string()), RateLimitCatalogEntry { max_requests: 5, window_seconds: 60, alert_threshold_pct: 50 });
    let rl = RedisRateLimiter::new(handle.clone(), catalog, log.clone());
    let reading = rl.consume("org-1", "stripe", "api").await;
    assert!(reading.max.is_none(), "expected UNKNOWN_READING when Redis is away");
    let cb = RedisCircuitBreaker::new(handle, "kf:llm-breaker:test".to_string(), 2, 60, 60, log.clone());
    cb.record_failure("openai", "error").await;
    cb.refresh().await;
    assert_eq!(cb.healthy_first(vec!["openai".to_string(), "anthropic".to_string()], |provider| provider), vec!["openai", "anthropic"]);

    // Full run still succeeds while Redis is away.
    let run_id = Uuid::new_v4().to_string();
    let nonce = Uuid::new_v4().to_string();
    let source = InMemoryRunSource::new();
    source.enqueue(
        FlowRunRecord {
            flow_run_id: run_id.clone(),
            organization_id: "org-1".to_string(),
            flow_id: "flow-1".to_string(),
            flow_name: None,
            status: "QUEUED".to_string(),
            attempt: 1,
            max_retries: 0,
            auto_retry: false,
            inputs: json!({}),
            flow_snapshot: json!({
                "nodes": [{ "id": "n1", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "url": target_url, "method": "GET" } }],
                "edges": []
            }),
            timeout_seconds: Some(10),
            actor_user_id: None,
            session_id: None,
            principal_id: None,
            kind: None,
            target_vertex_id: None,
            seed_outputs: None,
            parent_flow_run_id: None,
            enqueue_nonce: nonce,
            execution_target_agent_id: None,
            organization_is_active: Some(true),
            prepared_steps: None,
            prepared_graph: None,
            cancel_requested_at: None,
        },
        "DEFAULT",
    );
    let claimed = source.claim("test-worker:3", "0.1.0", "test-worker:3", &[]).await.unwrap().unwrap();
    let (_stx, srx) = watch::channel(None::<WorkerEnd>);
    let svc = MockSvcServer::start(SvcMockState {
        token: TEST_TOKEN.to_string(),
        ..Default::default()
    })
    .await;
    let svc_client = SvcInternalClient::new(&svc.url, TEST_TOKEN).unwrap();
    let deps = HandlerDeps {
        config: cfg.clone(),
        worker_id: "test-worker:3".to_string(),
        log: log.clone(),
        metrics,
        run_source: Arc::new(source),
        svc_client: Some(svc_client.clone()),
        connector_resolver: Some(ConnectorInstanceResolver::new(svc_client, true)),
        terminal_notifier: None,
        event_emitter: Some(emitter.clone()),
        cancel_subscriber: cancel_sub.clone(),
        running_attempts: RunningAttempts::new(),
        cut_off_rx: srx,
        artifact_store: None,
        tier_model_resolver: None,
        circuit_breaker: None,
        conversation_store: None,
        rate_limiter: None,
        manifest_secret_inputs: None,
        heartbeat_max_silence_ms: None,
        wake_redis: None,
    };
    let status = handle_claimed_run(&deps, claimed).await;
    assert_eq!(status, "SUCCEEDED");
    svc.stop();
    let _ = stop_target.send(true);

    // While Redis is away on port P, write the cancel key directly to real Redis!
    let direct_client = redis::Client::open(real_redis_url.as_str()).unwrap();
    let mut direct_conn = direct_client.get_multiplexed_async_connection().await.unwrap();
    let _: () = direct_conn
        .set_ex(format!("{}{}", cfg.cancel_request_key_prefix, cancel_run_id), "1", 30)
        .await
        .unwrap();

    // RESTORE the forwarder on the exact same port P: Redis is BACK!
    let fwd_back = TcpForwarder::start(fwd_addr, upstream).await;

    // Wait up to 3s for the SAME CancelSubscriber instance to auto-reconnect and catch up!
    let mut caught_cancel = false;
    for _ in 0..30 {
        if *cancel_rx.borrow() {
            caught_cancel = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(caught_cancel, "CancelSubscriber failed to reconnect and catch cancel key set while disconnected");

    // Emit a new event on the SAME RedisRunEventEmitter instance and verify it lands on real Redis.
    let after_ev = RunEvent {
        event_type: "run-started".into(),
        run_id: "after-reconnect".into(),
        ..init_ev
    };
    emitter.emit_sync(&after_ev, &log).await.unwrap();
    let events = read_stream_events(&real_redis_url, &stream_key).await;
    assert!(events.iter().any(|e| e.contains("after-reconnect")), "missing post-reconnect event in {events:?}");

    cancel_sub.unregister(&cancel_run_id);
    cancel_sub.stop();
    fwd_back.stop().await;
    let _ = std::fs::remove_dir_all(&term_dir);
    let _ = std::fs::remove_dir_all(&art_dir);
}

#[tokio::test]
async fn outdated_and_prepared_steps_refused_before_secrets() {
    let metrics = WorkerMetrics::new(1);
    let svc = MockSvcServer::start(SvcMockState {
        token: TEST_TOKEN.to_string(),
        ..Default::default()
    })
    .await;
    let svc_client = SvcInternalClient::new(&svc.url, TEST_TOKEN).unwrap();
    let src = InMemoryRunSource::new();
    let mut run = FlowRunRecord {
        flow_run_id: Uuid::new_v4().to_string(),
        organization_id: "org-1".into(),
        flow_id: "f1".into(),
        flow_name: None,
        status: "RUNNING".into(),
        attempt: 1,
        max_retries: 0,
        auto_retry: false,
        inputs: json!({}),
        flow_snapshot: json!({
            "nodes": [{
                "id": "h1",
                "componentId": "kineticflux.http_request",
                "componentVersion": 1,
                "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001",
                    "authType": "BEARER",
                    "authBearerToken": "legacy-tok",
                    "secretRefs": { "token": Uuid::new_v4().to_string() }
                }
            }],
            "edges": []
        }),
        timeout_seconds: None,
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
    };
    let outcome = load_snapshot_for_run(&run, &src, Some(&svc_client), &metrics).await;
    assert!(matches!(outcome, SnapshotPrepOutcome::InfraError { code: "OUTDATED_VERTEX", retryable: false, .. }));
    assert!(svc.state.lock().unwrap().verified_requests.is_empty(), "svc must NOT be called before refusal");

    // S2 prepared_steps `decide` refuses with COMPONENT_UPGRADE (non-retryable) before secrets.
    run.flow_snapshot = json!({
        "nodes": [{ "id": "h1", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001",} }],
        "edges": []
    });
    run.prepared_steps = Some(json!([
        { "vertexId": "h1", "componentId": "kineticflux.http_request", "version": 9, "status": "decide", "reason": "pick connection" }
    ]));
    let outcome2 = load_snapshot_for_run(&run, &src, Some(&svc_client), &metrics).await;
    assert!(matches!(outcome2, SnapshotPrepOutcome::InfraError { code: "COMPONENT_UPGRADE", retryable: false, .. }));

    // Reused vertex in seed_outputs skips the COMPONENT_UPGRADE refusal.
    run.seed_outputs = Some(json!({ "h1": { "body": { "ok": true } } }));
    let outcome3 = load_snapshot_for_run(&run, &src, Some(&svc_client), &metrics).await;
    assert!(matches!(outcome3, SnapshotPrepOutcome::Ready(_)));

    // `newer` with version == worker live version is ignored (07:32 manager).
    run.seed_outputs = None;
    run.prepared_steps = Some(json!([
        { "vertexId": "h1", "componentId": "kineticflux.http_request", "version": 9, "status": "newer" }
    ]));
    let outcome4 = load_snapshot_for_run(&run, &src, Some(&svc_client), &metrics).await;
    assert!(matches!(outcome4, SnapshotPrepOutcome::Ready(_)));

    // `newer` with version != worker live version is retryable.
    run.prepared_steps = Some(json!([
        { "vertexId": "h1", "componentId": "kineticflux.http_request", "version": 99, "status": "newer" }
    ]));
    let outcome5 = load_snapshot_for_run(&run, &src, Some(&svc_client), &metrics).await;
    assert!(matches!(outcome5, SnapshotPrepOutcome::InfraError { code: "COMPONENT_UPGRADE", retryable: true, .. }));
    svc.stop();
}

// ---------------------------------------------------------------------------
// 4. Cancel mid-run via real Redis pub/sub + cancel key
// ---------------------------------------------------------------------------
#[tokio::test]
async fn cancel_mid_run_via_redis() {
    let redis_url = require_redis_url();
    let svc = MockSvcServer::start(SvcMockState {
        token: TEST_TOKEN.to_string(),
        ..Default::default()
    })
    .await;
    // Slow HTTP target blocks 10s unless cancelled promptly.
    let (slow_url, stop_slow) = start_slow_or_echo_server(10_000, r#"{"slow":true}"#.to_string()).await;

    let term_dir = temp_dir("cancel-term");
    let art_dir = temp_dir("cancel-art");
    let cfg = make_base_config(&redis_url, &svc.url, &term_dir, &art_dir);
    let stream_key = cfg.run_events_stream_key.clone();

    let sink = Arc::new(MemoryLogSink::new());
    let log = WorkerLogger::with_sink("test-worker:4".to_string(), sink);
    let metrics = WorkerMetrics::new(1);
    let svc_client = SvcInternalClient::new(&svc.url, TEST_TOKEN).unwrap();
    let main_redis = RedisHandle::new(&redis_url, 1500);
    let emitter = RedisRunEventEmitter::start(main_redis.clone(), stream_key.clone(), 1000, log.clone());
    let cancel_sub = CancelSubscriber::start(main_redis.clone(), cfg.cancel_request_key_prefix.clone(), log.clone());

    let run_id = Uuid::new_v4().to_string();
    let nonce = Uuid::new_v4().to_string();
    let source = InMemoryRunSource::new();
    source.enqueue(
        FlowRunRecord {
            flow_run_id: run_id.clone(),
            organization_id: "org-1".to_string(),
            flow_id: "flow-cancel".to_string(),
            flow_name: None,
            status: "QUEUED".to_string(),
            attempt: 1,
            max_retries: 0,
            auto_retry: false,
            inputs: json!({}),
            flow_snapshot: json!({
                "nodes": [{ "id": "n1", "componentId": "kineticflux.http_request", "componentVersion": 9, "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "url": slow_url, "method": "GET" } }],
                "edges": []
            }),
            timeout_seconds: Some(25),
            actor_user_id: None,
            session_id: None,
            principal_id: None,
            kind: None,
            target_vertex_id: None,
            seed_outputs: None,
            parent_flow_run_id: None,
            enqueue_nonce: nonce,
            execution_target_agent_id: None,
            organization_is_active: Some(true),
            prepared_steps: None,
            prepared_graph: None,
            cancel_requested_at: None,
        },
        "HIGH",
    );
    let claimed = source.claim("test-worker:4", "0.1.0", "test-worker:4", &[]).await.unwrap().unwrap();
    let (_stx, srx) = watch::channel(None::<WorkerEnd>);
    let deps = HandlerDeps {
        config: cfg.clone(),
        worker_id: "test-worker:4".to_string(),
        log: log.clone(),
        metrics,
        run_source: Arc::new(source.clone()),
        svc_client: Some(svc_client.clone()),
        connector_resolver: Some(ConnectorInstanceResolver::new(svc_client.clone(), true)),
        terminal_notifier: Some(HttpRunTerminalNotifier::new(svc_client, term_dir.clone(), log)),
        event_emitter: Some(emitter),
        cancel_subscriber: cancel_sub.clone(),
        running_attempts: RunningAttempts::new(),
        cut_off_rx: srx,
        artifact_store: None,
        tier_model_resolver: None,
        circuit_breaker: None,
        conversation_store: None,
        rate_limiter: None,
        manifest_secret_inputs: None,
        heartbeat_max_silence_ms: None,
        wake_redis: None,
    };

    // Publish cancel after 250ms while the HTTP step is blocked.
    let cancel_url = redis_url.clone();
    let cancel_prefix = cfg.cancel_request_key_prefix.clone();
    let rid_c = run_id.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(250)).await;
        let client = redis::Client::open(cancel_url).unwrap();
        let mut conn = client.get_multiplexed_async_connection().await.unwrap();
        let _: () = conn.set_ex(format!("{cancel_prefix}{rid_c}"), "1", 30).await.unwrap();
        let _: i64 = conn.publish(kf_wire::run_cancel_channel(&rid_c), "cancel").await.unwrap();
    });

    let start = std::time::Instant::now();
    let status = handle_claimed_run(&deps, claimed).await;
    assert_eq!(status, "CANCELLED");
    assert!(start.elapsed() < Duration::from_secs(4), "cancel took too long: {:?}", start.elapsed());
    assert_eq!(source.get_state(&run_id).unwrap().record.status, "CANCELLED");

    let events = read_stream_events(&redis_url, &stream_key).await;
    assert!(events.iter().any(|e| e.contains("run-finished") && e.contains("CANCELLED")));

    cancel_sub.stop();
    let _ = stop_slow.send(true);
    svc.stop();
    let _ = std::fs::remove_dir_all(&term_dir);
    let _ = std::fs::remove_dir_all(&art_dir);
}

// ---------------------------------------------------------------------------
// 5. Real kf-worker binary SIGTERM clean stop + Redis process heartbeat
// ---------------------------------------------------------------------------
#[tokio::test]
async fn sigterm_real_worker_binary_clean_stop() {
    let redis_url = require_redis_url();
    let tmp_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let health_port = tmp_l.local_addr().unwrap().port();
    drop(tmp_l);
    let stable_id = format!("kf-test-bin-{}", Uuid::new_v4());
    let term_dir = temp_dir("bin-term");
    let art_dir = temp_dir("bin-art");
    let bin = env!("CARGO_BIN_EXE_kf-worker");
    let pg_worker_url = std::env::var("KF_TEST_PG_WORKER_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .expect("KF_TEST_PG_WORKER_URL must be set for sigterm_real_worker_binary_clean_stop");
    let mut child = Command::new(bin)
        .env("DATABASE_URL", pg_worker_url)
        .env("REDIS_URL", &redis_url)
        .env("WORKER_HEALTH_PORT", health_port.to_string())
        .env("WORKER_STABLE_ID", &stable_id)
        .env("TERMINAL_FALLBACK_DIR", &term_dir)
        .env("ARTIFACT_FALLBACK_DIR", &art_dir)
        .env("NODE_ENV", "test")
        .env("SVC_INTERNAL_URL", "http://127.0.0.1:1")
        .env("SVC_INTERNAL_TOKEN", TEST_TOKEN)
        .spawn()
        .expect("spawn kf-worker binary");

    // Wait for /healthz 200 and /readyz 200 (debug builds compile qjs-wasi.wasm ~10s before ready).
    let mut ready = false;
    for _ in 0..300 {
        let addr: SocketAddr = format!("127.0.0.1:{health_port}").parse().unwrap();
        if TcpStream::connect(addr).await.is_ok() {
            let (s1, _) = http_get(&format!("http://127.0.0.1:{health_port}/healthz")).await;
            let (s2, _) = http_get(&format!("http://127.0.0.1:{health_port}/readyz")).await;
            if s1 == 200 && s2 == 200 {
                ready = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "kf-worker binary did not become ready on port {health_port}");

    // Verify process heartbeat landed in real Redis (bounded poll for async initial SETEX).
    let client = redis::Client::open(redis_url.as_str()).unwrap();
    let mut conn = client.get_multiplexed_async_connection().await.unwrap();
    let hb_key = format!("kf:health:worker:{stable_id}:{}", child.id());
    let mut hb_val: Option<String> = None;
    for _ in 0..20 {
        hb_val = conn.get(&hb_key).await.unwrap();
        if hb_val.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(hb_val.is_some(), "expected process heartbeat key {hb_key} in Redis");

    // Send SIGTERM and assert clean exit code 0.
    let pid = child.id().to_string();
    let kill_status = Command::new("kill").args(["-TERM", &pid]).status().unwrap();
    assert!(kill_status.success());

    let mut exited = None;
    for _ in 0..50 {
        if let Some(st) = child.try_wait().unwrap() {
            exited = Some(st);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let exit_status = exited.unwrap_or_else(|| {
        let _ = child.kill();
        let _ = std::fs::remove_dir_all(&term_dir);
        let _ = std::fs::remove_dir_all(&art_dir);
        panic!("kf-worker did not exit cleanly after SIGTERM");
    });
    let _ = std::fs::remove_dir_all(&term_dir);
    let _ = std::fs::remove_dir_all(&art_dir);
    assert!(exit_status.success(), "expected exit code 0, got {exit_status}");
}

// ---------------------------------------------------------------------------
// 6. Zero secret leakage across logs, Redis stream events, FlowRun.error, fallback
// ---------------------------------------------------------------------------
#[tokio::test]
async fn zero_secret_leakage_across_logs_events_errors_and_fallback() {
    let redis_url = require_redis_url();
    let secret_a = "kf-super-secret-value-alpha-918273645";
    let secret_b = "kf-super-secret-token-beta-564738291";
    let ref_id = Uuid::new_v4().to_string();
    let ref_id_b = Uuid::new_v4().to_string();

    let mut mock_state = SvcMockState {
        token: TEST_TOKEN.to_string(),
        terminal_status: Some(500), // force fallback file spill!
        ..Default::default()
    };
    mock_state.secrets.insert(ref_id.clone(), secret_a.to_string());
    mock_state.secrets.insert(ref_id_b.clone(), secret_b.to_string());
    let svc = MockSvcServer::start(mock_state).await;
    let (echo_url, stop_echo) = start_status_echo_server(
        500,
        format!(r#"{{"error":"upstream rejected {secret_a} and {secret_b}"}}"#),
    )
    .await;

    let term_dir = temp_dir("leak-term");
    let art_dir = temp_dir("leak-art");
    let cfg = make_base_config(&redis_url, &svc.url, &term_dir, &art_dir);
    let stream_key = cfg.run_events_stream_key.clone();

    let sink = Arc::new(MemoryLogSink::new());
    let log = WorkerLogger::with_sink("test-worker:leak".to_string(), sink.clone());
    log.register_secret(secret_b);
    log.info("secret_key_check", json!({ "apiKey": secret_b, "nested": { "authorization": format!("Bearer {secret_a}") } }));

    let metrics = WorkerMetrics::new(1);
    let svc_client = SvcInternalClient::new(&svc.url, TEST_TOKEN).unwrap();
    let main_redis = RedisHandle::new(&redis_url, 1500);
    let emitter = RedisRunEventEmitter::start(main_redis.clone(), stream_key.clone(), 1000, log.clone());
    let cancel_sub = CancelSubscriber::start(main_redis, cfg.cancel_request_key_prefix.clone(), log.clone());

    let run_id = Uuid::new_v4().to_string();
    let nonce = Uuid::new_v4().to_string();
    let source = InMemoryRunSource::new();
    source.insert_secret_ref(SecretRefRecord {
        secret_ref_id: ref_id.clone(),
        organization_id: "org-leak".to_string(),
        vault_path: "secret/leak".to_string(),
        is_active: true,
    });
    source.insert_secret_ref(SecretRefRecord {
        secret_ref_id: ref_id_b.clone(),
        organization_id: "org-leak".to_string(),
        vault_path: "secret/leak-b".to_string(),
        is_active: true,
    });
    source.enqueue(
        FlowRunRecord {
            flow_run_id: run_id.clone(),
            organization_id: "org-leak".to_string(),
            flow_id: "flow-leak".to_string(),
            flow_name: None,
            status: "QUEUED".to_string(),
            attempt: 1,
            max_retries: 0,
            auto_retry: false,
            inputs: json!({}),
            flow_snapshot: json!({
                "nodes": [{
                    "id": "n1",
                    "type": "component",
                    "componentId": "kineticflux.http_request",
                    "componentVersion": 9,
                    "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001",
                        "url": echo_url,
                        "method": "GET",
                        "key": ref_id,
                        "keyB": ref_id_b
                    }
                }],
                "edges": []
            }),
            timeout_seconds: Some(15),
            actor_user_id: None,
            session_id: None,
            principal_id: None,
            kind: None,
            target_vertex_id: None,
            seed_outputs: None,
            parent_flow_run_id: None,
            enqueue_nonce: nonce,
            execution_target_agent_id: None,
            organization_is_active: Some(true),
            prepared_steps: None,
            prepared_graph: None,
            cancel_requested_at: None,
        },
        "HIGH",
    );
    let claimed = source.claim("test-worker:leak", "0.1.0", "test-worker:leak", &[]).await.unwrap().unwrap();
    let (_stx, srx) = watch::channel(None::<WorkerEnd>);
    let mut msi = HashMap::new();
    msi.insert("kineticflux.http_request".to_string(), vec!["key".to_string(), "keyB".to_string()]);
    let deps = HandlerDeps {
        config: cfg.clone(),
        worker_id: "test-worker:leak".to_string(),
        log: log.clone(),
        metrics,
        run_source: Arc::new(source.clone()),
        svc_client: Some(svc_client.clone()),
        connector_resolver: Some(ConnectorInstanceResolver::new(svc_client.clone(), true)),
        terminal_notifier: Some(HttpRunTerminalNotifier::new(svc_client, term_dir.clone(), log).with_retry_delays_ms(vec![0])),
        event_emitter: Some(emitter),
        cancel_subscriber: cancel_sub.clone(),
        running_attempts: RunningAttempts::new(),
        cut_off_rx: srx,
        artifact_store: None,
        tier_model_resolver: None,
        circuit_breaker: None,
        conversation_store: None,
        rate_limiter: None,
        manifest_secret_inputs: Some(msi),
        heartbeat_max_silence_ms: None,
        wake_redis: None,
    };

    let _ = handle_claimed_run(&deps, claimed).await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    // 1. Audit ALL log lines.
    let logs = sink.lines();
    for line in &logs {
        assert!(!line.contains(secret_a), "secret_a leaked in log: {line}");
        assert!(!line.contains(secret_b), "secret_b leaked in log: {line}");
    }
    // 2. Audit ALL Redis stream events.
    let events = read_stream_events(&redis_url, &stream_key).await;
    for ev in &events {
        assert!(!ev.contains(secret_a), "secret_a leaked in stream event: {ev}");
        assert!(!ev.contains(secret_b), "secret_b leaked in stream event: {ev}");
    }
    // 3. Audit FlowRun.error in RunSource.
    let run_err = serde_json::to_string(&source.get_state(&run_id).unwrap().last_outcome).unwrap();
    assert!(!run_err.contains(secret_a), "secret_a leaked in FlowRun outcome: {run_err}");
    assert!(!run_err.contains(secret_b), "secret_b leaked in FlowRun outcome: {run_err}");
    // 4. Audit ALL fallback files on disk.
    let fallback_raw = std::fs::read_to_string(term_dir.join(format!("{run_id}.json"))).unwrap();
    assert!(!fallback_raw.contains(secret_a), "secret_a leaked in fallback file: {fallback_raw}");
    assert!(!fallback_raw.contains(secret_b), "secret_b leaked in fallback file: {fallback_raw}");

    cancel_sub.stop();
    let _ = stop_echo.send(true);
    svc.stop();
    let _ = std::fs::remove_dir_all(&term_dir);
    let _ = std::fs::remove_dir_all(&art_dir);
}

// ---------------------------------------------------------------------------
// 7. Real Redis rate limiter & circuit breaker + pure helper unit tests
// ---------------------------------------------------------------------------
#[tokio::test]
async fn real_redis_rate_limiter_and_circuit_breaker() {
    let redis_url = require_redis_url();
    let log = WorkerLogger::with_sink("test-worker:rl".to_string(), Arc::new(MemoryLogSink::new()));
    let handle = RedisHandle::new(&redis_url, 1500);
    let org = format!("org-{}", Uuid::new_v4());
    let mut catalog = HashMap::new();
    catalog.insert(("vendorx".to_string(), "calls".to_string()), RateLimitCatalogEntry { max_requests: 4, window_seconds: 30, alert_threshold_pct: 50 });
    let rl = RedisRateLimiter::new(handle.clone(), catalog, log.clone());
    let r1 = rl.consume(&org, "vendorx", "calls").await;
    let r2 = rl.consume(&org, "vendorx", "calls").await;
    assert_eq!(r1.current, 1);
    assert_eq!(r2.current, 2);
    assert_eq!(r2.utilization_pct, Some(50));

    let prefix = format!("kf:llm-breaker:test:{}", Uuid::new_v4());
    let cb = RedisCircuitBreaker::new(handle, prefix, 2, 60, 60, log);
    let p_a = "prov-a".to_string();
    let p_b = "prov-b".to_string();
    assert_eq!(cb.healthy_first(vec![p_a.clone(), p_b.clone()], |provider| provider), vec![p_a.clone(), p_b.clone()]);
    cb.record_failure(&p_a, "error").await;
    cb.record_failure(&p_a, "error").await;
    cb.refresh().await;
    assert_eq!(cb.healthy_first(vec![p_a.clone(), p_b.clone()], |provider| provider), vec![p_b, p_a]);
}

#[tokio::test]
async fn unit_helpers_and_fallback_quarantine() {
    // URL check.
    assert!(assert_safe_svc_internal_url("https://svc.internal:3000").is_ok());
    assert!(assert_safe_svc_internal_url("http://127.0.0.1:3000").is_ok());
    assert!(assert_safe_svc_internal_url("http://localhost:3000").is_ok());
    assert!(assert_safe_svc_internal_url("http://svc.internal:3000").is_err());

    let empty_env = |_: &str| None;
    assert!(assert_svc_internal_config_with(None, empty_env).is_err());

    // slice_upstream.
    let nodes = vec![
        SnapshotNode { id: "a".into(), component_id: "c".into(), component_version: json!(1), data: json!({}) },
        SnapshotNode { id: "b".into(), component_id: "c".into(), component_version: json!(1), data: json!({}) },
        SnapshotNode { id: "c".into(), component_id: "c".into(), component_version: json!(1), data: json!({}) },
    ];
    let edges = vec![
        SnapshotEdge { source: "a".into(), source_handle: "out".into(), target: "b".into(), target_handle: "in".into(), kind: None },
    ];
    let (sn, se) = slice_upstream(&nodes, &edges, "b").unwrap();
    assert_eq!(sn.len(), 2);
    assert_eq!(se.len(), 1);
    assert!(slice_upstream(&nodes, &edges, "missing").is_err());

    // storable_json.
    assert!(is_storable_unchanged(&json!({"a": "ok"})));
    assert!(!is_storable_unchanged(&json!({"a": "bad\0val"})));
    assert_eq!(with_storable_text(&json!({"a\0b": "x\0y"})), json!({"a\u{FFFD}b": "x\u{FFFD}y"}));

    // retry & backoff.
    assert!(should_auto_retry(true, 1, 3));
    assert!(!should_auto_retry(true, 10, 99));
    assert!(compute_backoff_seconds(2, 0.1, Some(120_000.0)) >= 120);
    let mut outs: BTreeMap<String, BTreeMap<String, RawJson>> = BTreeMap::new();
    let mut h = BTreeMap::new();
    h.insert("out".to_string(), RawJson::from_string("42".to_string(), DEFAULT_MAX_DEPTH).unwrap());
    outs.insert("n1".to_string(), h);
    let seed = build_retry_seed_outputs(&outs, &HashSet::new(), &HashSet::new(), &[]).unwrap();
    assert_eq!(seed["n1"]["out"], 42);

    // KeptTime & RunFinishedGate & reserve_of.
    let mut kt = KeptTime::new();
    let ev_s = RunEvent { event_type: "vertex-started".into(), run_id: "r".into(), vertex_id: Some("n1".into()), ts: "".into(), status: None, reason: None, reused_from_run_id: None, error: None, loop_vertex_id: None, iteration_index: None, iteration_total: None, loop_iteration_path: None, attempt: None, max_tries: None, output_summary: None, usage: None, dropped_usage: None, category: "node" };
    let ev_b = RunEvent { event_type: "vertex-built".into(), ..ev_s.clone() };
    kt.observe(&ev_s);
    kt.observe(&ev_b);
    let _ = kt.ms_of(&["n1".into()]);
    let mut gate = RunFinishedGate::new("r");
    let ev_fin = RunEvent { event_type: "run-finished".into(), status: Some("SUCCEEDED".into()), ..ev_s };
    assert!(!gate.filter(&ev_fin));
    assert!(gate.release("SUCCEEDED").is_some());
    assert!(gate.release("FAILED").is_none());
    assert_eq!(reserve_of(30_000), 8_000);
    assert_eq!(reserve_of(6_000), 2_000);

    // within_audit_limit.
    let mut big = Map::new();
    big.insert("k".to_string(), Value::String("a".repeat(1_100_000)));
    let shrunk = within_audit_limit(VertexPayloadDto { vertex_id: "n".into(), iteration_index: None, loop_iteration_path: None, input_payload: None, output_payload: Some(big) });
    assert_eq!(shrunk.output_payload.unwrap()["k"]["truncated"], true);

    // Terminal fallback quarantine on 400.
    let svc = MockSvcServer::start(SvcMockState {
        token: TEST_TOKEN.to_string(),
        terminal_status: Some(400),
        artifact_status: Some(400),
        ..Default::default()
    })
    .await;
    let client = SvcInternalClient::new(&svc.url, TEST_TOKEN).unwrap();
    let log = WorkerLogger::with_sink("t".into(), Arc::new(MemoryLogSink::new()));
    let dir = temp_dir("quarantine");
    let rid = Uuid::new_v4().to_string();
    let f = persist_terminal_fallback(
        &dir,
        &rid,
        &TerminalEventBody {
            organization_id: "o".into(),
            flow_id: "f".into(),
            flow_name: None,
            status: "FAILED".into(),
            error_type: None,
            error_message: None,
            finished_at: "2026-12-31T00:00:00Z".into(),
            run_finished_sent: None,
        },
    )
    .await
    .unwrap();
    assert!(persist_terminal_fallback(&dir, "../other", &TerminalEventBody { organization_id: "o".into(), flow_id: "f".into(), flow_name: None, status: "FAILED".into(), error_type: None, error_message: None, finished_at: "2026-12-31T00:00:00Z".into(), run_finished_sent: None }).await.is_err());
    drain_terminal_fallback_once(&dir, &client, &log, &FallbackBackoffMap::new()).await;
    assert!(!f.exists());
    let entries: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    assert!(entries.iter().any(|n| n.contains(".quarantined-permanent-")), "entries: {entries:?}");

    // Artifact fallback quarantine on 400.
    let adir = temp_dir("art-quarantine");
    let af = persist_artifact_fallback(
        &adir,
        &rid,
        "org-1",
        &[ArtifactRecordEntry {
            placeholder_id: "p".into(),
            vertex_id: "v".into(),
            destination_kind: "S3".into(),
            destination_ref: json!({}),
            destination: json!({}),
            filename: "a".into(),
            mime_type: "text/plain".into(),
            size_bytes: 1,
            checksum: "c".into(),
            metadata: None,
        }],
    )
    .await
    .unwrap();
    drain_artifact_fallback_once(&adir, &client, &log, &FallbackBackoffMap::new()).await;
    assert!(!af.exists());

    // terminal write retry recovers from transient away error.
    let src = InMemoryRunSource::new();
    src.inject_transient_finish_failures(2);
    let r = write_terminal_with_retry(
        || async { src.finish_run(kf_worker::run_source::TerminalOutcome { flow_run_id: "x".into(), enqueue_nonce: "n".into(), status: "SUCCEEDED".into(), finished_at: "2026-12-31T00:00:00Z".into(), result: None, error: None, kept_compute_ms: 0, ended_ms_ago: 0 }).await },
        &log,
        "x",
        &[10, 10],
    )
    .await
    .unwrap();
    assert!(r.is_none()); // run doesn't exist, CAS returns None after 2 retries succeeded in reaching source!

    // WorkerRuntime clean start/stop.
    if let Some(redis_url) = test_redis_url() {
        let cfg = make_base_config(&redis_url, &svc.url, &dir, &adir);
        let mut rt = WorkerRuntime::start(cfg, Arc::new(InMemoryRunSource::new()), log).await.unwrap();
        assert!(rt.is_ready());
        assert!(rt.shutdown().await);
        assert!(!rt.is_ready());
    }

    svc.stop();
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&adir);
}
