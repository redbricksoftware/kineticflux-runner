use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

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
use kf_worker::run_source::{FlowRunRecord, InMemoryRunSource, RunSource};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::watch;
use uuid::Uuid;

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
    cut_off_rx: watch::Receiver<Option<WorkerEnd>>,
    svc_base: &str,
) -> HandlerDeps {
    let redis = RedisHandle::new(&test_redis_url(), 2000);
    let log = WorkerLogger::with_sink("r1d-worker:1".to_string(), Arc::new(MemoryLogSink::new()));
    let cancel_subscriber = CancelSubscriber::start(redis, "kf:r1d:cancel:".to_string(), log.clone());
    let svc = kf_worker::svc_client::SvcInternalClient::new(svc_base, "kf-r1d-none-token-0123456789abcdef")
        .unwrap()
        .with_retry_delays_ms(vec![0]);
    let resolver = kf_worker::svc_client::ConnectorInstanceResolver::new(svc.clone(), true);
    HandlerDeps {
        config: base_config(),
        worker_id: "r1d-worker:1".to_string(),
        log,
        metrics: WorkerMetrics::new(4),
        run_source,
        svc_client: Some(svc),
        connector_resolver: Some(resolver),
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
        organization_id: "org-r1d".to_string(),
        flow_id: Uuid::new_v4().to_string(),
        flow_name: Some("r1d-flow".to_string()),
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
                                let uri = req.uri().path_and_query().map(|pq| pq.as_str().to_string()).unwrap_or_else(|| req.uri().path().to_string());
                                let mut headers = HashMap::new();
                                for (k, v) in req.headers() {
                                    headers.insert(k.as_str().to_lowercase(), v.to_str().unwrap_or("").to_string());
                                }
                                let body = String::from_utf8_lossy(&req.into_body().collect().await.unwrap().to_bytes()).into_owned();
                                Ok::<_, Infallible>(hc(method, uri, headers, body).await)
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

fn http_node(id: &str, method: &str, url: String) -> Value {
    json!({
        "id": id,
        "type": "component",
        "componentId": "kineticflux.http_request",
        "componentVersion": 9,
        "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": method, "url": url }
    })
}

async fn run_one(mem: &InMemoryRunSource, snapshot: Value) -> (String, Option<Value>) {
    let (svc_base, _svc_stop) = start_http(|_, path, _, _| async move {
        if path.contains("/resolved-credentials") {
            Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(
                    r#"{"vendor":"generic_http","authType":"NONE","creds":{}}"#,
                )))
                .unwrap()
        } else {
            Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(r#"{"allowed":true}"#)))
                .unwrap()
        }
    })
    .await;
    let id = Uuid::new_v4().to_string();
    mem.enqueue(make_run(&id, snapshot), "DEFAULT");
    let claimed = mem.claim("w", "0", "w", &[]).await.unwrap().unwrap();
    let (_tx, rx) = watch::channel(None::<WorkerEnd>);
    let deps = make_deps(Arc::new(mem.clone()), rx, &svc_base);
    let outcome = tokio::time::timeout(Duration::from_secs(15), handle_claimed_run(&deps, claimed))
        .await
        .expect("run timed out");
    let err = mem
        .get_state(&id)
        .and_then(|s| s.last_outcome)
        .and_then(|o| o.error);
    let res = mem
        .get_state(&id)
        .and_then(|s| s.last_outcome)
        .and_then(|o| o.result);
    if outcome != "SUCCEEDED" {
        eprintln!("run_one {outcome}: err={err:?}");
    }
    (outcome, res)
}

#[tokio::test]
async fn r1d_1_wired_inputs_on_http_and_engine_steps() {
    let seen = Arc::new(Mutex::new(Vec::<(String, String, HashMap<String, String>, String)>::new()));
    let sc = Arc::clone(&seen);
    let (base, _stop) = start_http(move |m, uri, h, b| {
        if uri.starts_with("/to") {
            sc.lock().unwrap().push((m.clone(), uri.clone(), h.clone(), b.clone()));
        }
        let wired_url = format!("/to-wired");
        let _ = wired_url;
        async move {
            match uri.as_str() {
                "/src-obj" => reply(200, r#"{"a":1}"#),
                "/src-method" => reply(200, r#""PUT""#),
                "/src-headers" => reply(200, r#"{"X-Wired":"yes"}"#),
                "/src-qp" => reply(200, r#"{"k":"v"}"#),
                _ => reply(200, r#"{"ok":true}"#),
            }
        }
    })
    .await;

    // Also add an endpoint returning the dynamic URL itself.
    let seen2 = Arc::clone(&seen);
    let (base2, _stop2) = start_http(move |m, uri, h, b| {
        if uri.starts_with("/to") {
            seen2.lock().unwrap().push((m.clone(), uri.clone(), h.clone(), b.clone()));
        }
        let full = format!("{}/to-wired", h.get("x-echo-base").map(String::as_str).unwrap_or(""));
        async move {
            if uri == "/src-url" {
                reply(200, &serde_json::to_string(&full).unwrap())
            } else {
                reply(200, r#"{"ok":true}"#)
            }
        }
    })
    .await;

    let mem = InMemoryRunSource::new();

    // 1. Wired body with no literal
    seen.lock().unwrap().clear();
    let snap1 = json!({
        "nodes": [
            http_node("src", "GET", format!("{base}/src-obj")),
            { "id": "h", "type": "component", "componentId": "kineticflux.http_request", "componentVersion": 9,
              "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "POST", "bodyType": "json", "url": format!("{base}/to-1") } }
        ],
        "edges": [{ "source": "src", "sourceHandle": "body", "target": "h", "targetHandle": "body" }]
    });
    let (st1, _) = run_one(&mem, snap1).await;
    assert_eq!(st1, "SUCCEEDED");
    let got1 = seen.lock().unwrap().clone();
    assert_eq!(got1.len(), 1);
    assert_eq!(got1[0].3, r#"{"a":1}"#, "case 1: wired body must reach POST body");

    // 2. Wired body overrides literal body
    seen.lock().unwrap().clear();
    let snap2 = json!({
        "nodes": [
            http_node("src", "GET", format!("{base}/src-obj")),
            { "id": "h", "type": "component", "componentId": "kineticflux.http_request", "componentVersion": 9,
              "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "POST", "bodyType": "json", "body": { "lit": 1 }, "url": format!("{base}/to-2") } }
        ],
        "edges": [{ "source": "src", "sourceHandle": "body", "target": "h", "targetHandle": "body" }]
    });
    let (st2, _) = run_one(&mem, snap2).await;
    assert_eq!(st2, "SUCCEEDED");
    let got2 = seen.lock().unwrap().clone();
    assert_eq!(got2[0].3, r#"{"a":1}"#, "case 2: wired body must override literal body");

    // 3a. Wired URL overrides literal URL
    seen.lock().unwrap().clear();
    let mut src_url = http_node("src", "GET", format!("{base2}/src-url"));
    src_url["data"]["headers"] = json!({ "X-Echo-Base": base2 });
    let snap3a = json!({
        "nodes": [
            src_url,
            { "id": "h", "type": "component", "componentId": "kineticflux.http_request", "componentVersion": 9,
              "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "POST", "bodyType": "none", "url": format!("{base2}/to-literal") } }
        ],
        "edges": [{ "source": "src", "sourceHandle": "body", "target": "h", "targetHandle": "url" }]
    });
    let (st3a, _) = run_one(&mem, snap3a).await;
    assert_eq!(st3a, "SUCCEEDED");
    let got3a = seen.lock().unwrap().clone();
    assert_eq!(got3a.len(), 1);
    assert_eq!(got3a[0].1, "/to-wired", "case 3a: wired URL must override literal URL");

    // 3b. Wired object coerced to STRING for `url` fails URL validation instead of hitting literal URL
    seen.lock().unwrap().clear();
    let snap3b = json!({
        "nodes": [
            http_node("src", "GET", format!("{base}/src-obj")),
            { "id": "h", "type": "component", "componentId": "kineticflux.http_request", "componentVersion": 9,
              "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "POST", "bodyType": "none", "url": format!("{base}/to-literal") } }
        ],
        "edges": [{ "source": "src", "sourceHandle": "body", "target": "h", "targetHandle": "url" }]
    });
    let (st3b, _) = run_one(&mem, snap3b).await;
    assert_eq!(st3b, "FAILED", "case 3b: wired object to url must fail validation, not hit literal");
    assert!(seen.lock().unwrap().is_empty(), "case 3b: literal URL must NOT be called");

    // 4. Inline template beats wired edge targeting same input
    seen.lock().unwrap().clear();
    let snap4 = json!({
        "nodes": [
            http_node("src", "GET", format!("{base}/src-obj")),
            { "id": "h", "type": "component", "componentId": "kineticflux.http_request", "componentVersion": 9,
              "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "POST", "bodyType": "json", "body": "{{src.body}}", "url": format!("{base}/to-4") } }
        ],
        "edges": [{ "source": "src", "sourceHandle": "body", "target": "h", "targetHandle": "body" }]
    });
    let (st4, _) = run_one(&mem, snap4).await;
    assert_eq!(st4, "SUCCEEDED");
    let got4 = seen.lock().unwrap().clone();
    assert_eq!(got4[0].3, r#"{"a":1}"#, "case 4: inline template must send src.body");

    // 5. Wired method, headers, queryParams all reach HTTP server
    seen.lock().unwrap().clear();
    let snap5 = json!({
        "nodes": [
            http_node("sm", "GET", format!("{base}/src-method")),
            http_node("sh", "GET", format!("{base}/src-headers")),
            http_node("sq", "GET", format!("{base}/src-qp")),
            { "id": "h", "type": "component", "componentId": "kineticflux.http_request", "componentVersion": 9,
              "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "GET", "bodyType": "none", "url": format!("{base}/to-5") } }
        ],
        "edges": [
            { "source": "sm", "sourceHandle": "body", "target": "h", "targetHandle": "method" },
            { "source": "sh", "sourceHandle": "body", "target": "h", "targetHandle": "headers" },
            { "source": "sq", "sourceHandle": "body", "target": "h", "targetHandle": "queryParams" }
        ]
    });
    let (st5, _) = run_one(&mem, snap5).await;
    assert_eq!(st5, "SUCCEEDED");
    let got5 = seen.lock().unwrap().clone();
    assert_eq!(got5.len(), 1);
    assert_eq!(got5[0].0, "PUT", "case 5: wired method must reach server");
    assert_eq!(got5[0].1, "/to-5?k=v", "case 5: wired queryParams must reach server");
    assert_eq!(
        got5[0].2.get("x-wired").map(String::as_str),
        Some("yes"),
        "case 5: wired headers must reach server"
    );

    // 6. `data` is a connection point: as in Node, a variable typed there stays text, and no field of it matches
    let snap6 = json!({
        "nodes": [
            http_node("src", "GET", format!("{base}/src-obj")),
            { "id": "sp", "type": "component", "componentId": "core.if-then-split", "componentVersion": 2,
              "data": { "data": "{{src.body}}", "predicate": { "field": "a", "operator": "eq", "value": 1 } } }
        ],
        "edges": [{ "source": "src", "sourceHandle": "body", "target": "sp", "targetHandle": "trigger" }]
    });
    let (st6, res6) = run_one(&mem, snap6).await;
    assert_eq!(st6, "SUCCEEDED");
    assert_eq!(res6.unwrap()["outputs"]["sp"]["then"], json!({"__kfBranchNotTaken": true}));

    // 7. core.halt accepts wired reason (observable via loop result)
    let snap7 = json!({
        "nodes": [
            http_node("src_r", "GET", format!("{base}/src-method")),
            { "id": "l1", "type": "component", "componentId": "core.loop", "componentVersion": 3,
              "data": { "items": [1], "itemsPath": "", "errorMode": "fail-fast", "endVertexId": "le1", "concurrency": 1 } },
            { "id": "halt1", "type": "component", "componentId": "core.halt", "componentVersion": 2,
              "data": { "reason": "literal-reason" } },
            { "id": "le1", "type": "component", "componentId": "core.loop-end", "componentVersion": 2,
              "data": { "loopId": "l1" } }
        ],
        "edges": [
            { "source": "src_r", "sourceHandle": "body", "target": "l1", "targetHandle": "trigger" },
            { "source": "l1", "sourceHandle": "item", "target": "halt1", "targetHandle": "trigger" },
            { "source": "src_r", "sourceHandle": "body", "target": "halt1", "targetHandle": "reason" },
            { "source": "halt1", "sourceHandle": "trigger", "target": "le1", "targetHandle": "bodyResult" }
        ]
    });
    let (st7, res7) = run_one(&mem, snap7).await;
    assert_eq!(st7, "SUCCEEDED");
    assert_eq!(
        res7.unwrap()["outputs"]["l1"]["done"]["results"][0],
        json!({ "halted": true, "step": "halt1", "reason": "PUT" }),
        "case 7: wired reason must reach core.halt"
    );

    // 8. core.flow_return: the fields of a flow take their value from a wire only, as in Node
    let snap8 = json!({
        "nodes": [
            http_node("src", "GET", format!("{base}/src-obj")),
            http_node("sm", "GET", format!("{base}/src-method")),
            { "id": "ret", "type": "component", "componentId": "core.flow_return", "componentVersion": 2,
              "data": { "__fields": [{ "name": "out", "type": "string", "required": true }], "out": "{{src.body}}" } }
        ],
        "edges": [
            { "source": "src", "sourceHandle": "body", "target": "ret", "targetHandle": "trigger" },
            { "source": "sm", "sourceHandle": "body", "target": "ret", "targetHandle": "out" }
        ]
    });
    let (st8, res8) = run_one(&mem, snap8).await;
    assert_eq!(st8, "SUCCEEDED");
    let res8_val = res8.unwrap();
    assert_eq!(res8_val["kind"], "FLOW_OUTPUTS");
    assert_eq!(
        res8_val["outputs"]["out"],
        json!("PUT"),
        "case 8: the wire brings the value of a declared field"
    );
}

#[tokio::test]
async fn r1d_2_repeat_safety_judges_effective_inputs() {
    let mem = InMemoryRunSource::new();

    // Case A: loop with GET + queryParams._method = DELETE, followed by 503 on item 3.
    let del_hits = Arc::new(AtomicU32::new(0));
    let dh = Arc::clone(&del_hits);
    let (base_a, _stop_a) = start_http(move |_, uri, _, _| {
        if uri.starts_with("/del") {
            dh.fetch_add(1, Ordering::SeqCst);
        }
        async move {
            if uri == "/items" {
                reply(200, r#"[{"id":1},{"id":2},{"id":3}]"#)
            } else if uri == "/get/3" {
                reply(503, "{}")
            } else {
                reply(200, r#"{"ok":true}"#)
            }
        }
    })
    .await;
    let snap_a = json!({
        "nodes": [
            http_node("src", "GET", format!("{base_a}/items")),
            { "id": "l1", "type": "component", "componentId": "core.loop", "componentVersion": 3,
              "data": { "itemsPath": "", "errorMode": "fail-fast", "endVertexId": "le1", "concurrency": 1 } },
            { "id": "h", "type": "component", "componentId": "kineticflux.http_request", "componentVersion": 9,
              "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "GET", "url": format!("{base_a}/del"), "queryParams": { "_method": "DELETE" } } },
            http_node("g", "GET", format!("{base_a}/get/{{{{$loop.item.id}}}}")),
            { "id": "le1", "type": "component", "componentId": "core.loop-end", "componentVersion": 2,
              "data": { "loopId": "l1" } }
        ],
        "edges": [
            { "source": "src", "sourceHandle": "body", "target": "l1", "targetHandle": "items" },
            { "source": "l1", "sourceHandle": "item", "target": "h", "targetHandle": "trigger" },
            { "source": "h", "sourceHandle": "body", "target": "g", "targetHandle": "trigger" },
            { "source": "g", "sourceHandle": "body", "target": "le1", "targetHandle": "bodyResult" }
        ]
    });
    let (st_a, _) = run_one(&mem, snap_a).await;
    assert_eq!(st_a, "FAILED", "Case A: GET with queryParams._method=DELETE in loop must NOT be retried (got {st_a})");
    assert_eq!(del_hits.load(Ordering::SeqCst), 3, "Case A: expected exactly 3 _method=DELETE requests");

    // Case B: wired method=POST overriding literal method=GET inside a loop, followed by 503.
    let post_hits_b = Arc::new(AtomicU32::new(0));
    let pb = Arc::clone(&post_hits_b);
    let (base_b, _stop_b) = start_http(move |m, uri, _, _| {
        if uri == "/write" && m == "POST" {
            pb.fetch_add(1, Ordering::SeqCst);
        }
        async move {
            match uri.as_str() {
                "/items" => reply(200, r#"[{"id":1},{"id":2}]"#),
                "/m" => reply(200, r#""POST""#),
                "/after/2" => reply(503, "{}"),
                _ => reply(200, r#"{"ok":true}"#),
            }
        }
    })
    .await;
    let snap_b = json!({
        "nodes": [
            http_node("src_items", "GET", format!("{base_b}/items")),
            { "id": "l1", "type": "component", "componentId": "core.loop", "componentVersion": 3,
              "data": { "itemsPath": "", "errorMode": "fail-fast", "endVertexId": "le1", "concurrency": 1 } },
            http_node("src_m", "GET", format!("{base_b}/m")),
            { "id": "h", "type": "component", "componentId": "kineticflux.http_request", "componentVersion": 9,
              "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "GET", "url": format!("{base_b}/write"), "bodyType": "none" } },
            http_node("after", "GET", format!("{base_b}/after/{{{{$loop.item.id}}}}")),
            { "id": "le1", "type": "component", "componentId": "core.loop-end", "componentVersion": 2,
              "data": { "loopId": "l1" } }
        ],
        "edges": [
            { "source": "src_items", "sourceHandle": "body", "target": "l1", "targetHandle": "items" },
            { "source": "l1", "sourceHandle": "item", "target": "src_m", "targetHandle": "trigger" },
            { "source": "src_m", "sourceHandle": "body", "target": "h", "targetHandle": "method" },
            { "source": "h", "sourceHandle": "body", "target": "after", "targetHandle": "trigger" },
            { "source": "after", "sourceHandle": "body", "target": "le1", "targetHandle": "bodyResult" }
        ]
    });
    let (st_b, _) = run_one(&mem, snap_b).await;
    assert_eq!(st_b, "FAILED", "Case B: wired POST overriding GET in loop must NOT be retried (got {st_b})");
    assert_eq!(post_hits_b.load(Ordering::SeqCst), 2, "Case B: expected exactly 2 POSTs");

    // Case C: a selection takes no variable, as in Node: method="{{src_m.body.m}}" is refused before anything is sent.
    let post_hits_c = Arc::new(AtomicU32::new(0));
    let pc = Arc::clone(&post_hits_c);
    let (base_c, _stop_c) = start_http(move |m, uri, _, _| {
        if uri == "/write" && m == "POST" {
            pc.fetch_add(1, Ordering::SeqCst);
        }
        async move {
            match uri.as_str() {
                "/items" => reply(200, r#"[{"id":1},{"id":2}]"#),
                "/m" => reply(200, r#"{"m":"POST"}"#),
                "/after/2" => reply(503, "{}"),
                _ => reply(200, r#"{"ok":true}"#),
            }
        }
    })
    .await;
    let snap_c = json!({
        "nodes": [
            http_node("src_items", "GET", format!("{base_c}/items")),
            { "id": "l1", "type": "component", "componentId": "core.loop", "componentVersion": 3,
              "data": { "itemsPath": "", "errorMode": "fail-fast", "endVertexId": "le1", "concurrency": 1 } },
            http_node("src_m", "GET", format!("{base_c}/m")),
            { "id": "h", "type": "component", "componentId": "kineticflux.http_request", "componentVersion": 9,
              "data": { "connectorInstanceId": "01950000-0000-7000-8000-000000000001", "method": "{{src_m.body.m}}", "url": format!("{base_c}/write"), "bodyType": "none" } },
            http_node("after", "GET", format!("{base_c}/after/{{{{$loop.item.id}}}}")),
            { "id": "le1", "type": "component", "componentId": "core.loop-end", "componentVersion": 2,
              "data": { "loopId": "l1" } }
        ],
        "edges": [
            { "source": "src_items", "sourceHandle": "body", "target": "l1", "targetHandle": "items" },
            { "source": "l1", "sourceHandle": "item", "target": "src_m", "targetHandle": "trigger" },
            { "source": "src_m", "sourceHandle": "body", "target": "h", "targetHandle": "trigger" },
            { "source": "h", "sourceHandle": "body", "target": "after", "targetHandle": "trigger" },
            { "source": "after", "sourceHandle": "body", "target": "le1", "targetHandle": "bodyResult" }
        ]
    });
    let (st_c, _) = run_one(&mem, snap_c).await;
    assert_eq!(st_c, "FAILED");
    assert_eq!(post_hits_c.load(Ordering::SeqCst), 0, "Case C: nothing may be sent");
}
