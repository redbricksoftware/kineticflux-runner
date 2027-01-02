use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};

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
use kf_worker::run_source::{FlowRunRecord, InMemoryRunSource};
use kf_worker::svc_client::{ConnectorInstanceResolver, SvcInternalClient};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::watch;
use uuid::Uuid;

const TEST_TOKEN: &str = "kf-r1d-test-svc-token-0123456789abcdef";
const CONN_UUID: &str = "01950000-0000-7000-8000-000000000001";

#[derive(Clone)]
struct MockReply {
    status: u16,
    body: String,
    retry_after: Option<String>,
}

async fn start_mock_server(
    replies: Arc<Mutex<HashMap<String, MockReply>>>,
    hits: Arc<Mutex<HashMap<String, usize>>>,
    conn_payloads: Arc<Mutex<HashMap<String, Value>>>,
    default_conn: Value,
) -> (String, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (tx, mut rx) = watch::channel(false);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = rx.changed() => break,
                acc = listener.accept() => {
                    let Ok((stream, _)) = acc else { break };
                    let reps = Arc::clone(&replies);
                    let hs = Arc::clone(&hits);
                    let cps = Arc::clone(&conn_payloads);
                    let cp = default_conn.clone();
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let reps = Arc::clone(&reps);
                            let hs = Arc::clone(&hs);
                            let cps = Arc::clone(&cps);
                            let cp = cp.clone();
                            async move {
                                let path = req.uri().path().to_string();
                                let _ = req.into_body().collect().await;
                                if let Some(rest) = path.strip_prefix("/internal/connector-instances/") {
                                    let cid = rest.strip_suffix("/resolved-credentials").unwrap_or(rest);
                                    let chosen = cps.lock().unwrap().get(cid).cloned().unwrap_or(cp);
                                    return Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(StatusCode::OK)
                                            .header("content-type", "application/json")
                                            .body(Full::new(Bytes::from(chosen.to_string())))
                                            .unwrap(),
                                    );
                                }
                                if path.ends_with("/budget-check") {
                                    return Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(StatusCode::OK)
                                            .header("content-type", "application/json")
                                            .body(Full::new(Bytes::from(r#"{"allowed":true}"#)))
                                            .unwrap(),
                                    );
                                }
                                if let Some(rep) = reps.lock().unwrap().get(&path).cloned() {
                                    *hs.lock().unwrap().entry(path).or_insert(0) += 1;
                                    let mut b = Response::builder()
                                        .status(rep.status)
                                        .header("content-type", "application/json");
                                    if let Some(ra) = rep.retry_after {
                                        b = b.header("retry-after", ra);
                                    }
                                    return Ok::<_, Infallible>(
                                        b.body(Full::new(Bytes::from(rep.body))).unwrap(),
                                    );
                                }
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::NO_CONTENT)
                                        .body(Full::new(Bytes::new()))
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
    (format!("http://127.0.0.1:{}", addr.port()), tx)
}

async fn run_flow(
    base: &str,
    flow: Value,
    inputs: Value,
    auto_retry: bool,
    max_retries: u32,
) -> (String, kf_worker::run_source::InMemoryRunState) {
    let svc = SvcInternalClient::new(base, TEST_TOKEN)
        .unwrap()
        .with_retry_delays_ms(vec![0]);
    let resolver = ConnectorInstanceResolver::new(svc.clone(), true);
    let mem = Arc::new(InMemoryRunSource::new());
    let id = Uuid::new_v4().to_string();
    let nonce = Uuid::new_v4().to_string();
    mem.enqueue(
        FlowRunRecord {
            flow_run_id: id.clone(),
            organization_id: "org-r1d".to_string(),
            flow_id: "flow-r1d".to_string(),
            flow_name: Some("r1d-test".to_string()),
            status: "QUEUED".to_string(),
            attempt: 1,
            max_retries,
            auto_retry,
            inputs,
            flow_snapshot: flow,
            timeout_seconds: Some(20),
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
    let claimed = mem
        .claim("r1d-w", "0.1.0", "r1d-inst", &["DEFAULT".to_string()])
        .await
        .unwrap()
        .unwrap();
    let cfg = WorkerConfig::from_lookup(|k| match k {
        "REDIS_URL" => Some("redis://127.0.0.1:1".to_string()),
        "KINETICFLUX_ALLOW_PRIVATE_IPS" => Some("1".to_string()),
        "KINETICFLUX_ALLOW_INSECURE_HTTP" => Some("1".to_string()),
        _ => None,
    })
    .unwrap();
    let log = WorkerLogger::with_sink("r1d-w".to_string(), Arc::new(MemoryLogSink::new()));
    let redis = RedisHandle::new("redis://127.0.0.1:1", 500);
    let cancel_sub = CancelSubscriber::start(redis, "kf:r1d:cancel:".to_string(), log.clone());
    let (_tx, cut_off_rx) = watch::channel(None::<WorkerEnd>);
    let deps = HandlerDeps {
        config: cfg,
        worker_id: "r1d-w".to_string(),
        log,
        metrics: WorkerMetrics::new(2),
        run_source: mem.clone(),
        svc_client: Some(svc),
        connector_resolver: Some(resolver),
        terminal_notifier: None,
        event_emitter: None,
        cancel_subscriber: cancel_sub,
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
    let status = handle_claimed_run(&deps, claimed).await;
    let snap = mem.get_state(&id).unwrap();
    (status, snap)
}

#[tokio::test]
async fn r1d_5_structured_error_evidence_ignores_error_text() {
    let replies = Arc::new(Mutex::new(HashMap::new()));
    let hits = Arc::new(Mutex::new(HashMap::new()));
    // Server returns HTTP 500 (ambiguous write failure!) whose body contains every
    // magic substring that old string-matching heuristics looked for.
    replies.lock().unwrap().insert(
        "/write".to_string(),
        MockReply {
            status: 500,
            body: r#"{"error":"429 rate limit connection refused dns lookup invalid url pre-response transport error"}"#.to_string(),
            retry_after: None,
        },
    );
    let (base, _stop) = start_mock_server(
        replies,
        Arc::clone(&hits),
        Arc::new(Mutex::new(HashMap::new())),
        json!({ "vendor": "generic_http", "authType": "NONE", "creds": {} }),
    )
    .await;

    let flow = json!({
        "nodes": [{
            "id": "n1",
            "type": "component",
            "data": {
                "componentId": "kineticflux.http_request",
                "componentVersion": 9,
                "method": "POST",
                "url": format!("{base}/write"),
                "bodyType": "json",
                "body": { "x": 1 },
                "connectorInstanceId": CONN_UUID,
                "maxAttempts": 3
            }
        }],
        "edges": []
    });
    let (status, snap) = run_flow(&base, flow, json!({}), true, 2).await;
    assert_eq!(status, "FAILED", "HTTP 500 POST must NOT retry even if message contains '429 rate limit connection refused': {snap:?}");
    assert_eq!(hits.lock().unwrap().get("/write").copied().unwrap_or(0), 1);

    // Also verify EffectScope with an unsafe step + default ErrorEvidence from text-only message:
    let root = kf_engine::repeat_safety::EffectScope::root();
    let (child, guard) = root.begin_step("ins", kf_engine::repeat_safety::RepeatSafety::Unsafe);
    // An INSERT error whose DB message mentions 429/connection refused has NO structured proof.
    let ev = kf_engine::repeat_safety::ErrorEvidence::default();
    assert!(!ev.proves_not_applied());
    assert!(!child.may_repeat_after(&ev, kf_engine::repeat_safety::RepeatWhen::Later));
    guard.finish_err(&ev);
    assert!(root.unsafe_steps().contains("ins"));
}

#[tokio::test]
async fn r1d_6_r2a_and_r2b_report_http_to_effect_scope() {
    let replies = Arc::new(Mutex::new(HashMap::new()));
    let hits = Arc::new(Mutex::new(HashMap::new()));
    replies.lock().unwrap().insert(
        "/discord-429".to_string(),
        MockReply {
            status: 429,
            body: r#"{"message":"rate limited"}"#.to_string(),
            retry_after: Some("1".to_string()),
        },
    );
    replies.lock().unwrap().insert(
        "/discord-503".to_string(),
        MockReply {
            status: 503,
            body: r#"{"message":"down"}"#.to_string(),
            retry_after: None,
        },
    );
    replies.lock().unwrap().insert(
        "/upload-429".to_string(),
        MockReply {
            status: 429,
            body: r#"{"message":"rate limited"}"#.to_string(),
            retry_after: Some("1".to_string()),
        },
    );
    replies.lock().unwrap().insert(
        "/upload-503".to_string(),
        MockReply {
            status: 503,
            body: r#"{"message":"down"}"#.to_string(),
            retry_after: None,
        },
    );
    let _counter = AtomicUsize::new(0);
    let conn_map = Arc::new(Mutex::new(HashMap::new()));
    let (base, _stop) = start_mock_server(
        replies,
        hits,
        Arc::clone(&conn_map),
        json!({ "vendor": "generic_http", "authType": "NONE", "creds": {} }),
    )
    .await;
    conn_map.lock().unwrap().insert(
        "discord-429".to_string(),
        json!({ "authType": "DISCORD_WEBHOOK", "creds": { "webhookUrl": format!("{base}/discord-429") } }),
    );
    conn_map.lock().unwrap().insert(
        "discord-503".to_string(),
        json!({ "authType": "DISCORD_WEBHOOK", "creds": { "webhookUrl": format!("{base}/discord-503") } }),
    );

    // 1. Real guarded_fetch_in_scope against local HTTP 429 and 503 (same path used by
    //    discord-message, sendgrid-send-email, sms-send whose production URLs are pinned to vendor hosts).
    let witness = kf_engine::http_guard::EffectWitness::default();
    let h_opts = kf_engine::http_guard::HttpGuardOptions {
        allow_insecure_http: true,
        allow_private_ips: true,
        ..Default::default()
    };
    let dscope_429 = kf_engine::repeat_safety::EffectScope::root();
    let (dw429, dg429) = dscope_429.begin_step("discord_429", kf_engine::repeat_safety::RepeatSafety::Unsafe);
    let r429 = kf_engine::http_guard::guarded_fetch_in_scope(
        &format!("{base}/discord-429"),
        "POST",
        HashMap::new(),
        Some(Bytes::from(r#"{"content":"hi"}"#)),
        &h_opts,
        &witness,
        Some(&dw429),
        kf_engine::repeat_safety::RequestKind::Write,
        true,
    )
    .await
    .unwrap();
    assert_eq!(r429.status, 429);
    let ev429 = kf_engine::http_guard::error_evidence_of_http_status(r429.status);
    assert!(dw429.may_repeat_after(&ev429, kf_engine::repeat_safety::RepeatWhen::Later));
    dg429.finish_err(&ev429);
    assert!(!dscope_429.unsafe_steps().contains("discord_429"));

    let dscope_503 = kf_engine::repeat_safety::EffectScope::root();
    let (dw503, dg503) = dscope_503.begin_step("discord_503", kf_engine::repeat_safety::RepeatSafety::Unsafe);
    let r503 = kf_engine::http_guard::guarded_fetch_in_scope(
        &format!("{base}/discord-503"),
        "POST",
        HashMap::new(),
        Some(Bytes::from(r#"{"content":"hi"}"#)),
        &h_opts,
        &witness,
        Some(&dw503),
        kf_engine::repeat_safety::RequestKind::Write,
        true,
    )
    .await
    .unwrap();
    assert_eq!(r503.status, 503);
    let ev503 = kf_engine::http_guard::error_evidence_of_http_status(r503.status);
    assert!(!dw503.may_repeat_after(&ev503, kf_engine::repeat_safety::RepeatWhen::Later));
    dg503.finish_err(&ev503);
    assert!(dscope_503.unsafe_steps().contains("discord_503"));

    // 2. core.file-upload@7 POST through real handle_claimed_run -> 429 MUST be RETRIED; 503 MUST be FAILED.
    let file_obj = json!({
        "handleType": "file",
        "filename": "test.txt",
        "mimeType": "text/plain",
        "sizeBytes": 5,
        "bytes": "aGVsbG8="
    });
    let u429 = json!({
        "nodes": [{
            "id": "u1",
            "type": "component",
            "data": {
                "componentId": "core.file-upload",
                "componentVersion": 7,
                "url": format!("{base}/upload-429"),
                "httpConnection": CONN_UUID,
                "method": "POST",
                "file": file_obj
            }
        }],
        "edges": []
    });
    let (st, snap) = run_flow(&base, u429, json!({}), true, 2).await;
    assert_eq!(st, "RETRIED", "file-upload 429 must be retried, got {st} err={:?}", snap.last_outcome);

    let u503 = json!({
        "nodes": [{
            "id": "u2",
            "type": "component",
            "data": {
                "componentId": "core.file-upload",
                "componentVersion": 7,
                "url": format!("{base}/upload-503"),
                "httpConnection": CONN_UUID,
                "method": "POST",
                "file": file_obj
            }
        }],
        "edges": []
    });
    let (st, snap) = run_flow(&base, u503, json!({}), true, 2).await;
    assert_eq!(st, "FAILED", "file-upload 503 must NOT be retried, got {st} err={:?}", snap.last_outcome);

    // 4. Verify structured EffectScope status semantics for Twilio/SendGrid-style writes
    //    (cannot hit api.twilio.com / api.sendgrid.com directly in offline tests).
    let scope_429 = kf_engine::repeat_safety::EffectScope::root();
    let (w429, g429) = scope_429.begin_step("twilio_429", kf_engine::repeat_safety::RepeatSafety::Unsafe);
    let a1 = w429.record_http_start(kf_engine::repeat_safety::RequestKind::Write, true);
    w429.record_http_status(kf_engine::repeat_safety::RequestKind::Write, 429, a1);
    let ev429 = kf_engine::http_guard::error_evidence_of_http_status(429);
    assert!(w429.may_repeat_after(&ev429, kf_engine::repeat_safety::RepeatWhen::Later));
    g429.finish_err(&ev429);
    assert!(!scope_429.unsafe_steps().contains("twilio_429"));

    let scope_503 = kf_engine::repeat_safety::EffectScope::root();
    let (w503, g503) = scope_503.begin_step("twilio_503", kf_engine::repeat_safety::RepeatSafety::Unsafe);
    let a2 = w503.record_http_start(kf_engine::repeat_safety::RequestKind::Write, true);
    w503.record_http_status(kf_engine::repeat_safety::RequestKind::Write, 503, a2);
    let ev503 = kf_engine::http_guard::error_evidence_of_http_status(503);
    assert!(!w503.may_repeat_after(&ev503, kf_engine::repeat_safety::RepeatWhen::Later));
    g503.finish_err(&ev503);
    assert!(scope_503.unsafe_steps().contains("twilio_503"));
}

#[tokio::test]
async fn r1d_7_strict_input_validation_on_engine_steps() {
    let replies = Arc::new(Mutex::new(HashMap::new()));
    let hits = Arc::new(Mutex::new(HashMap::new()));
    let (base, _stop) = start_mock_server(
        replies,
        hits,
        Arc::new(Mutex::new(HashMap::new())),
        json!({ "vendor": "generic_http", "authType": "NONE", "creds": {} }),
    )
    .await;

    let cases = vec![
        ("http missing connectorInstanceId", json!({
            "componentId": "kineticflux.http_request", "componentVersion": 9,
            "method": "GET", "url": format!("{base}/ok")
        })),
        ("http non-uuid connectorInstanceId", json!({
            "componentId": "kineticflux.http_request", "componentVersion": 9,
            "method": "GET", "url": format!("{base}/ok"), "connectorInstanceId": "not-a-uuid"
        })),
        ("http invalid method", json!({
            "componentId": "kineticflux.http_request", "componentVersion": 9,
            "method": "BOGUS", "url": format!("{base}/ok"), "connectorInstanceId": CONN_UUID
        })),
        ("http invalid url", json!({
            "componentId": "kineticflux.http_request", "componentVersion": 9,
            "method": "GET", "url": "not-a-url", "connectorInstanceId": CONN_UUID
        })),
        ("http timeoutSeconds out of range", json!({
            "componentId": "kineticflux.http_request", "componentVersion": 9,
            "method": "GET", "url": format!("{base}/ok"), "connectorInstanceId": CONN_UUID, "timeoutSeconds": 0
        })),
        ("http maxAttempts out of range", json!({
            "componentId": "kineticflux.http_request", "componentVersion": 9,
            "method": "GET", "url": format!("{base}/ok"), "connectorInstanceId": CONN_UUID, "maxAttempts": 99
        })),
        ("http json text body with json bodyType", json!({
            "componentId": "kineticflux.http_request", "componentVersion": 9,
            "method": "POST", "url": format!("{base}/ok"), "connectorInstanceId": CONN_UUID,
            "bodyType": "json", "body": "{\"a\":1}"
        })),
        ("db invalid provider", json!({
            "componentId": "core.database-query", "componentVersion": 7,
            "provider": "oracle", "operation": "query", "sql": "SELECT 1"
        })),
        ("db invalid operation", json!({
            "componentId": "core.database-query", "componentVersion": 7,
            "provider": "postgres", "operation": "bogus", "sql": "SELECT 1"
        })),
        ("db empty sql", json!({
            "componentId": "core.database-query", "componentVersion": 7,
            "provider": "postgres", "operation": "query", "sql": ""
        })),
        ("loop missing endVertexId", json!({
            "componentId": "core.loop", "componentVersion": 3,
            "items": [1, 2]
        })),
        ("loop concurrency 11", json!({
            "componentId": "core.loop", "componentVersion": 3,
            "items": [1, 2], "endVertexId": "end", "concurrency": 11
        })),
        ("loop invalid errorMode", json!({
            "componentId": "core.loop", "componentVersion": 3,
            "items": [1, 2], "endVertexId": "end", "errorMode": "bogus"
        })),
        ("merge invalid mode", json!({
            "componentId": "core.merge", "componentVersion": 1,
            "left": [], "right": [], "mode": "bogus"
        })),
        ("merge inner missing keys", json!({
            "componentId": "core.merge", "componentVersion": 1,
            "left": [], "right": [], "mode": "inner"
        })),
        ("if-then-split invalid predicate operator", json!({
            "componentId": "core.if-then-split", "componentVersion": 2,
            "data": {}, "predicate": { "field": "a", "operator": "bogus", "value": 1 }
        })),
        ("halt non-string reason", json!({
            "componentId": "core.halt", "componentVersion": 2,
            "reason": 123
        })),
        ("error-handler invalid caughtError", json!({
            "componentId": "core.error-handler", "componentVersion": 1,
            "caughtError": "not-an-object"
        })),
    ];

    let mut failures = Vec::new();
    for (label, data) in cases {
        let flow = json!({
            "nodes": [{ "id": "n1", "type": "component", "data": data }],
            "edges": []
        });
        let (status, snap) = run_flow(&base, flow, json!({}), false, 0).await;
        let err = snap.last_outcome.and_then(|o| o.error);
        let code = err.as_ref().and_then(|e| e.code.as_ref().and_then(|c| c.as_deref()));
        let etype = err.as_ref().map(|e| e.error_type.as_str());
        if status != "FAILED" || code != Some("ENGINE_VALIDATION_FAILED") || etype != Some("EngineValidationError") {
            failures.push(format!("{label}: status={status} type={etype:?} code={code:?} msg={:?}", err.as_ref().map(|e| &e.message)));
        }
    }
    assert!(failures.is_empty(), "R1d.7 validation failures:\n{}", failures.join("\n"));
}
