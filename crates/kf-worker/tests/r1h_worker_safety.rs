use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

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
use kf_worker::run_source::{FlowRunRecord, InMemoryRunSource};
use kf_worker::svc_client::{ConnectorInstanceResolver, SvcInternalClient};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::watch;
use uuid::Uuid;

const TEST_TOKEN: &str = "kf-r1h-test-token-do-not-use-in-prod-0123456789";
const FLOW_PATH: &str =
    concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/webhook-mapper-http.json");

fn find_graph(v: &Value) -> Option<Value> {
    match v {
        Value::Object(o) if o.get("nodes").is_some_and(Value::is_array) => Some(v.clone()),
        Value::Object(o) => o.values().find_map(find_graph),
        _ => None,
    }
}

fn reply(status: u16, body: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .unwrap()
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
                                    headers.insert(
                                        k.as_str().to_lowercase(),
                                        v.to_str().unwrap_or("").to_string(),
                                    );
                                }
                                let body = String::from_utf8_lossy(
                                    &req.into_body().collect().await.unwrap().to_bytes(),
                                )
                                .into_owned();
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

async fn run_one(mem: &InMemoryRunSource, mut run: FlowRunRecord, svc: Option<SvcInternalClient>) -> String {
    let rid = run.flow_run_id.clone();
    run.max_retries = 2;
    run.auto_retry = true;
    mem.enqueue(run, "DEFAULT");
    let claimed = mem
        .claim("r1h-w", "0.1.0", "r1h-inst", &["DEFAULT".to_string()])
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
    let log = WorkerLogger::with_sink("r1h-w".to_string(), Arc::new(MemoryLogSink::new()));
    let redis = RedisHandle::new("redis://127.0.0.1:1", 500);
    let cancel_sub = CancelSubscriber::start(redis, "kf:r1h:cancel:".to_string(), log.clone());
    let (_tx, cut_off_rx) = watch::channel(None::<WorkerEnd>);
    let resolver = svc
        .clone()
        .map(|c| ConnectorInstanceResolver::new(c, true));
    let deps = HandlerDeps {
        config: cfg,
        worker_id: "r1h-w".to_string(),
        log,
        metrics: WorkerMetrics::new(4),
        run_source: Arc::new(mem.clone()),
        svc_client: svc,
        connector_resolver: resolver,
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
    assert_eq!(mem.get_state(&rid).unwrap().record.status, status);
    status
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mgr_deep_flow_caps_at_512_without_crashing() {
    kf_engine::js_sandbox::warm_js_sandbox()
        .await
        .expect("warm js sandbox");
    let all: Value = serde_json::from_str(&std::fs::read_to_string(FLOW_PATH).unwrap()).unwrap();
    let got = Arc::new(Mutex::new(Vec::<String>::new()));
    let g2 = Arc::clone(&got);
    let (base, _stop) = start_http(move |m, path, h, b| {
        if path == "/post" {
            g2.lock()
                .unwrap()
                .push(format!("{m} {:?} {b}", h.get("content-type")));
        }
        async move {
            if path.contains("/resolved-credentials") {
                reply(200, r#"{"vendor":"generic_http","authType":"NONE","creds":{}}"#)
            } else if path.ends_with("/budget-check") {
                reply(200, r#"{"allowed":true}"#)
            } else if path == "/post" {
                let v: Value = serde_json::from_str(&b).unwrap_or(Value::Null);
                reply(200, &json!({ "json": v }).to_string())
            } else {
                reply(200, "{}")
            }
        }
    })
    .await;

    for depth in [100usize, 400, 500, 600, 1000, 2000] {
        let mut graph = find_graph(&all["data"]).unwrap();
        for n in graph["nodes"].as_array_mut().unwrap() {
            if n["data"]["componentId"] == "kineticflux.http_request" {
                n["data"]["url"] = json!(format!("{base}/post"));
            }
            if n["data"]["componentId"] == "core.data-mapper" {
                n["data"]["config"]["target"]["inferred"]["fields"]["newField"] =
                    json!({"kind": "object", "fields": {}, "optional": true});
                n["data"]["config"]["mappings"][1]["transforms"][0]["source"] = json!(format!(
                    "let d = {{}}; for (let i = 0; i < {depth}; i++) d = {{ d }}; return d"
                ));
            }
        }
        let mut inputs = all["inputs"].clone();
        for v in inputs.as_object_mut().unwrap().values_mut() {
            v["body"]["totals"]["subtotal"] = json!(depth);
        }
        let svc = SvcInternalClient::new(&base, TEST_TOKEN)
            .unwrap()
            .with_retry_delays_ms(vec![0]);
        let mem = InMemoryRunSource::new();
        let id = Uuid::new_v4().to_string();
        let run = FlowRunRecord {
            flow_run_id: id.clone(),
            organization_id: "org-r1h".to_string(),
            flow_id: "flow-r1h".to_string(),
            flow_name: None,
            status: "QUEUED".to_string(),
            attempt: 1,
            max_retries: 2,
            auto_retry: true,
            inputs,
            flow_snapshot: graph,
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
        };
        let status = run_one(&mem, run, Some(svc)).await;
        let sent = got.lock().unwrap().drain(..).map(|x| x.len()).sum::<usize>();
        let err_msg = mem
            .get_state(&id)
            .and_then(|s| s.last_outcome)
            .and_then(|o| o.error)
            .map(|e| e.message)
            .unwrap_or_default();
        println!("DEEP {depth}: {status} sent={sent} err={err_msg}");
        if depth <= 500 {
            assert_eq!(status, "SUCCEEDED", "depth={depth} should succeed: {err_msg}");
        } else {
            assert_eq!(status, "FAILED", "depth={depth} should fail non-retryably");
            assert!(
                err_msg.contains("JSON nesting exceeds maximum depth (512)"),
                "depth={depth} unexpected error: {err_msg}"
            );
        }
    }
}

fn make_nested_value(depth: usize) -> Value {
    let mut v = json!(1);
    for _ in 0..depth {
        let mut m = serde_json::Map::new();
        m.insert("d".to_string(), v);
        v = Value::Object(m);
    }
    v
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn json_nested_100k_refused_across_worker_ingress() {
    let mut oversized = String::with_capacity(200_001);
    for _ in 0..100_000 {
        oversized.push('[');
    }
    oversized.push('1');
    for _ in 0..100_000 {
        oversized.push(']');
    }
    let oversized_http = oversized.clone();
    let oversized_svc = oversized.clone();
    let oversized_conn_id = "01950000-0000-7000-8000-0000000000bb";
    let ok_conn_id = "01950000-0000-7000-8000-0000000000aa";
    let (base, _stop) = start_http(move |_m, path, _h, _b| {
        let b_http = oversized_http.clone();
        let b_svc = oversized_svc.clone();
        async move {
            if path.contains(oversized_conn_id) || path.contains("r1h-oversized") {
                reply(200, &b_svc)
            } else if path.contains("/resolved-credentials") {
                reply(200, r#"{"vendor":"generic_http","authType":"NONE","creds":{}}"#)
            } else if path.ends_with("/budget-check") {
                reply(200, r#"{"allowed":true}"#)
            } else if path == "/oversized" {
                reply(200, &b_http)
            } else {
                reply(200, "{}")
            }
        }
    })
    .await;

    // 1. Bounded parser + RawJson refuse 100k-level webhook/input JSON without stack overflow.
    assert_eq!(
        kf_engine::raw_json::parse_json_value_bounded(&oversized, 512).unwrap_err(),
        kf_engine::raw_json::RawJsonError::MaxDepthExceeded(512)
    );
    assert_eq!(
        kf_engine::raw_json::RawJson::from_string(oversized.clone(), 512).unwrap_err(),
        kf_engine::raw_json::RawJsonError::MaxDepthExceeded(512)
    );

    // 2. Redis event JSON / serde_json default limit refuses 100k-level JSON without stack overflow.
    let ev_err = serde_json::from_str::<Value>(&oversized).unwrap_err();
    assert!(
        ev_err.to_string().contains("recursion limit"),
        "expected recursion limit error on 100k event JSON, got: {ev_err}"
    );

    // 3. svc JSON response (/resolved-credentials & /budget-check) refuses 100k-deep JSON cleanly.
    let svc_oversized = SvcInternalClient::new(&base, TEST_TOKEN)
        .unwrap()
        .with_retry_delays_ms(vec![0]);
    assert!(svc_oversized.check_budget("r1h-oversized").await, "budget-check must fail open on 100k-deep JSON");
    let cred_err = svc_oversized
        .fetch_connector_credentials(oversized_conn_id, "r1h-oversized")
        .await
        .expect_err("fetch_connector_credentials must reject 100k-deep JSON cleanly");
    assert!(!cred_err.to_string().is_empty());

    // 4. HTTP response body (kineticflux.http_request) refuses 100k-deep JSON cleanly.
    let graph = json!({
        "nodes": [
            { "id": "t1", "type": "custom", "data": { "componentId": "generic.manual_trigger", "componentVersion": 1 } },
            {
                "id": "h1",
                "type": "custom",
                "data": {
                    "componentId": "kineticflux.http_request",
                    "componentVersion": 9,
                    "method": "GET",
                    "connectorInstanceId": ok_conn_id,
                    "url": format!("{base}/oversized")
                }
            }
        ],
        "edges": [{ "id": "e1", "source": "t1", "target": "h1" }]
    });
    let svc_ok = SvcInternalClient::new(&base, TEST_TOKEN)
        .unwrap()
        .with_retry_delays_ms(vec![0]);
    let mem = InMemoryRunSource::new();
    let id_http = Uuid::new_v4().to_string();
    let run_http = FlowRunRecord {
        flow_run_id: id_http.clone(),
        organization_id: "org-r1h".to_string(),
        flow_id: "flow-r1h".to_string(),
        flow_name: None,
        status: "QUEUED".to_string(),
        attempt: 1,
        max_retries: 2,
        auto_retry: true,
        inputs: json!({}),
        flow_snapshot: graph.clone(),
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
    };
    let st_http = run_one(&mem, run_http, Some(svc_ok)).await;
    let err_http = mem
        .get_state(&id_http)
        .and_then(|s| s.last_outcome)
        .and_then(|o| o.error)
        .map(|e| e.message)
        .unwrap_or_default();
    println!("NESTED HTTP: {st_http} err={err_http}");
    assert_eq!(st_http, "FAILED");
    assert!(
        err_http.contains("response had JSON Content-Type but body did not parse"),
        "unexpected http error: {err_http}"
    );

    // 5. Deep webhook input (depth 600) & deep seed_outputs (depth 600) refused non-retryably.
    let deep_val = make_nested_value(600);
    for (label, inputs, seed_outputs) in [
        ("inputs", json!({ "t1": deep_val.clone() }), None),
        ("seed_outputs", json!({}), Some(json!({ "t1": { "data": deep_val } }))),
    ] {
        let mem_d = InMemoryRunSource::new();
        let id_d = Uuid::new_v4().to_string();
        let run_d = FlowRunRecord {
            flow_run_id: id_d.clone(),
            organization_id: "org-r1h".to_string(),
            flow_id: "flow-r1h".to_string(),
            flow_name: None,
            status: "QUEUED".to_string(),
            attempt: 1,
            max_retries: 2,
            auto_retry: true,
            inputs,
            flow_snapshot: graph.clone(),
            timeout_seconds: Some(15),
            actor_user_id: None,
            session_id: None,
            principal_id: None,
            kind: None,
            target_vertex_id: None,
            seed_outputs,
            parent_flow_run_id: None,
            enqueue_nonce: Uuid::new_v4().to_string(),
            execution_target_agent_id: None,
            organization_is_active: Some(true),
            prepared_steps: None,
            prepared_graph: None,
            cancel_requested_at: None,
        };
        let st_d = run_one(&mem_d, run_d, None).await;
        let err_d = mem_d
            .get_state(&id_d)
            .and_then(|s| s.last_outcome)
            .and_then(|o| o.error)
            .map(|e| e.message)
            .unwrap_or_default();
        println!("DEEP {label}: {st_d} err={err_d}");
        assert_eq!(st_d, "FAILED", "{label} should fail non-retryably");
        assert!(
            err_d.contains("JSON nesting exceeds maximum depth (512)"),
            "{label} unexpected error: {err_d}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aborted_handle_claimed_run_decrements_active_runs() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _hold = stream;
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            });
        }
    });
    let (svc_base, _stop_svc) = start_http(move |_m, path, _h, _b| async move {
        if path.contains("/resolved-credentials") {
            reply(200, r#"{"vendor":"generic_http","authType":"NONE","creds":{}}"#)
        } else if path.ends_with("/budget-check") {
            reply(200, r#"{"allowed":true}"#)
        } else {
            reply(200, "{}")
        }
    })
    .await;
    let svc = SvcInternalClient::new(&svc_base, TEST_TOKEN)
        .unwrap()
        .with_retry_delays_ms(vec![0]);
    let resolver = ConnectorInstanceResolver::new(svc.clone(), true);
    let mem = InMemoryRunSource::new();
    let run = FlowRunRecord {
        flow_run_id: Uuid::new_v4().to_string(),
        organization_id: "org-r1h".to_string(),
        flow_id: "flow-r1h".to_string(),
        flow_name: None,
        status: "QUEUED".to_string(),
        attempt: 1,
        max_retries: 0,
        auto_retry: false,
        inputs: json!({}),
        flow_snapshot: json!({
            "nodes": [
                { "id": "t1", "type": "custom", "data": { "componentId": "generic.manual_trigger", "componentVersion": 1 } },
                { "id": "h1", "type": "custom", "data": { "componentId": "kineticflux.http_request", "componentVersion": 9, "method": "GET", "connectorInstanceId": "01950000-0000-7000-8000-0000000000aa", "url": format!("http://{addr}/hang") } }
            ],
            "edges": [{ "id": "e1", "source": "t1", "target": "h1" }]
        }),
        timeout_seconds: Some(30),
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
    mem.enqueue(run, "DEFAULT");
    let claimed = mem
        .claim("r1h-w", "0.1.0", "r1h-inst", &["DEFAULT".to_string()])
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
    let log = WorkerLogger::with_sink("r1h-w".to_string(), Arc::new(MemoryLogSink::new()));
    let redis = RedisHandle::new("redis://127.0.0.1:1", 500);
    let cancel_sub = CancelSubscriber::start(redis, "kf:r1h:cancel2:".to_string(), log.clone());
    let (_tx, cut_off_rx) = watch::channel(None::<WorkerEnd>);
    let metrics = WorkerMetrics::new(4);
    let deps = Arc::new(HandlerDeps {
        config: cfg,
        worker_id: "r1h-w".to_string(),
        log,
        metrics: metrics.clone(),
        run_source: Arc::new(mem),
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
    });
    let d2 = Arc::clone(&deps);
    let task = tokio::spawn(async move { handle_claimed_run(&d2, claimed).await });
    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
    assert_eq!(metrics.snapshot()["kf.run.active"], json!(1));
    task.abort();
    let _ = task.await;
    assert_eq!(metrics.snapshot()["kf.run.active"], json!(0));
}
