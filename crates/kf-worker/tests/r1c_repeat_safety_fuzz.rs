use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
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
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::watch;
use uuid::Uuid;

fn reply(code: u16, body: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(code)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .unwrap()
}

fn make_deps(run_source: Arc<dyn RunSource>) -> HandlerDeps {
    let url = std::env::var("KF_TEST_REDIS_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "redis://127.0.0.1:16399".to_string());
    let mut cfg = WorkerConfig::from_lookup(|k| match k {
        "REDIS_URL" => Some(url.clone()),
        _ => None,
    })
    .unwrap();
    cfg.allow_insecure_http = true;
    cfg.allow_private_ips = true;
    cfg.heartbeat_interval_s = 1;
    cfg.redis_url = url.clone();
    cfg.health_redis_url = url.clone();
    cfg.stream_redis_url = url.clone();
    cfg.health_port = None;

    let redis = RedisHandle::new(&url, 1000);
    let log = WorkerLogger::with_sink("fuzz-w".into(), Arc::new(MemoryLogSink::new()));
    let cancel_subscriber = CancelSubscriber::start(redis, "kf:fuzz:cancel:".into(), log.clone());
    let (_tx, cut_off_rx) = watch::channel(None::<WorkerEnd>);
    HandlerDeps {
        config: cfg,
        worker_id: "fuzz-w".into(),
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
    }
}

fn make_run(id: &str, snapshot: Value) -> FlowRunRecord {
    FlowRunRecord {
        flow_run_id: id.to_string(),
        organization_id: "org-fuzz".to_string(),
        flow_id: Uuid::new_v4().to_string(),
        flow_name: Some("fuzz-flow".to_string()),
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

/// R1c.1 randomized repeat-safety fuzz test:
/// 40 seeded random graphs mixing reads (GET), idempotent writes (PUT), unsafe writes (POST),
/// loops, error branches (`onError: continue`), NUL-byte outputs, 422 refusals, and 503 failures.
/// Executes BOTH attempt 1 and attempt 2 (whenever `handle_claimed_run` returns `"RETRIED"`)
/// and asserts NO unsafe POST path is ever received more than once!
#[tokio::test]
async fn randomized_graphs_never_repeat_an_unsafe_write() {
    let seen_posts: Arc<Mutex<HashMap<String, usize>>> = Arc::new(Mutex::new(HashMap::new()));
    let fail_map: Arc<Mutex<HashMap<String, (u16, String)>>> = Arc::new(Mutex::new(HashMap::new()));
    let sp_h = seen_posts.clone();
    let fm_h = fail_map.clone();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let (stop_tx, mut stop_rx) = watch::channel(false);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_rx.changed() => break,
                acc = listener.accept() => {
                    let Ok((stream, _)) = acc else { break };
                    let sp = sp_h.clone();
                    let fm = fm_h.clone();
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let sp = sp.clone();
                            let fm = fm.clone();
                            async move {
                                let method = req.method().to_string();
                                let path = req.uri().path().to_string();
                                let custom = fm.lock().unwrap().get(&path).cloned();
                                let (status, body) = match custom {
                                    Some((st, bd)) => (st, bd),
                                    None => (200, r#"{"ok":true}"#.to_string()),
                                };
                                if method == "POST" {
                                    // RFC refusal statuses (e.g. 422, 429) provably did not apply the write.
                                    if !kf_engine::repeat_safety::is_refusal_status(status) {
                                        *sp.lock().unwrap().entry(path).or_insert(0) += 1;
                                    }
                                }
                                Ok::<_, Infallible>(reply(status, &body))
                            }
                        });
                        let _ = http1::Builder::new().serve_connection(io, svc).await;
                    });
                }
            }
        }
    });

    let mut rng = StdRng::seed_from_u64(0x5EED_CAFE_2026);
    let mut retried_count = 0usize;
    let mut blocked_repeat_count = 0usize;

    for g in 0..40 {
        let mut nodes = Vec::new();
        let mut edges = Vec::new();
        let use_loop = rng.gen_bool(0.5);
        let fail_step = rng.gen_range(0..3);
        let fail_kind = rng.gen_range(0..4); // 0=503, 1=429, 2=NUL-output+later-503, 3=422-refusal

        let prefix = format!("/g{g}");
        if use_loop {
            let items_path = format!("{prefix}/items");
            fail_map.lock().unwrap().insert(
                items_path.clone(),
                (200, r#"[{"id":1},{"id":2},{"id":3}]"#.to_string()),
            );
            nodes.push(json!({
                "id": "src",
                "type": "component",
                "componentId": "kineticflux.http_request",
                "componentVersion": 9,
                "data": { "method": "GET", "url": format!("{base}{items_path}") }
            }));
            nodes.push(json!({
                "id": "l1",
                "type": "component",
                "componentId": "core.loop",
                "componentVersion": 3,
                "data": { "itemsPath": "", "errorMode": "fail-fast", "endVertexId": "le1", "concurrency": 1 }
            }));
            edges.push(json!({ "source": "src", "sourceHandle": "body", "target": "l1", "targetHandle": "items" }));

            let mut prev = ("l1".to_string(), "item".to_string());
            for s in 0..3 {
                let id = format!("s{s}");
                let method = match rng.gen_range(0..3) {
                    0 => "GET",
                    1 => "PUT",
                    _ => "POST",
                };
                let p = format!("{prefix}/{id}/{{{{$loop.item.id}}}}");
                let concrete_fail = format!("{prefix}/{id}/2");
                if s == fail_step {
                    let (st, bd) = match fail_kind {
                        0 => (503, "{}".to_string()),
                        1 => (429, "{}".to_string()),
                        2 => (200, "{\"x\":\"a\\u0000b\"}".to_string()),
                        _ => (422, "{}".to_string()),
                    };
                    fail_map.lock().unwrap().insert(concrete_fail, (st, bd));
                }
                let mut data = json!({ "method": method, "url": format!("{base}{p}") });
                if rng.gen_bool(0.25) && s < 2 {
                    data["errorPolicy"] = json!({ "onError": "continue" });
                }
                nodes.push(json!({
                    "id": id,
                    "type": "component",
                    "componentId": "kineticflux.http_request",
                    "componentVersion": 9,
                    "data": data
                }));
                edges.push(json!({ "source": prev.0, "sourceHandle": prev.1, "target": id, "targetHandle": "trigger" }));
                prev = (id, "body".to_string());
            }
            if fail_kind == 2 {
                let tail = format!("{prefix}/tail/2");
                fail_map.lock().unwrap().insert(tail, (503, "{}".to_string()));
                nodes.push(json!({
                    "id": "tail",
                    "type": "component",
                    "componentId": "kineticflux.http_request",
                    "componentVersion": 9,
                    "data": { "method": "GET", "url": format!("{base}{prefix}/tail/{{{{$loop.item.id}}}}") }
                }));
                edges.push(json!({ "source": prev.0, "sourceHandle": prev.1, "target": "tail", "targetHandle": "trigger" }));
                prev = ("tail".to_string(), "body".to_string());
            }
            nodes.push(json!({
                "id": "le1",
                "type": "component",
                "componentId": "core.loop-end",
                "componentVersion": 2,
                "data": { "loopId": "l1" }
            }));
            edges.push(json!({ "source": prev.0, "sourceHandle": prev.1, "target": "le1", "targetHandle": "bodyResult" }));
        } else {
            let mut prev: Option<String> = None;
            for s in 0..3 {
                let id = format!("s{s}");
                let method = match rng.gen_range(0..3) {
                    0 => "GET",
                    1 => "PUT",
                    _ => "POST",
                };
                let p = format!("{prefix}/{id}");
                if s == fail_step {
                    let (st, bd) = match fail_kind {
                        0 => (503, "{}".to_string()),
                        1 => (429, "{}".to_string()),
                        2 => (200, "{\"x\":\"a\\u0000b\"}".to_string()),
                        _ => (422, "{}".to_string()),
                    };
                    fail_map.lock().unwrap().insert(p.clone(), (st, bd));
                }
                let mut data = json!({ "method": method, "url": format!("{base}{p}") });
                if rng.gen_bool(0.25) && s < 2 {
                    data["errorPolicy"] = json!({ "onError": "continue" });
                }
                nodes.push(json!({
                    "id": id,
                    "type": "component",
                    "componentId": "kineticflux.http_request",
                    "componentVersion": 9,
                    "data": data
                }));
                if let Some(p_id) = prev.take() {
                    edges.push(json!({ "source": p_id, "sourceHandle": "body", "target": id, "targetHandle": "trigger" }));
                }
                prev = Some(id);
            }
            if fail_kind == 2 {
                let tail = format!("{prefix}/tail");
                fail_map.lock().unwrap().insert(tail.clone(), (503, "{}".to_string()));
                nodes.push(json!({
                    "id": "tail",
                    "type": "component",
                    "componentId": "kineticflux.http_request",
                    "componentVersion": 9,
                    "data": { "method": "GET", "url": format!("{base}{tail}") }
                }));
                edges.push(json!({ "source": prev.unwrap(), "sourceHandle": "body", "target": "tail", "targetHandle": "trigger" }));
            }
        }

        let mem = InMemoryRunSource::new();
        let id = Uuid::new_v4().to_string();
        mem.enqueue(make_run(&id, json!({ "nodes": nodes, "edges": edges })), "DEFAULT");
        let deps = make_deps(Arc::new(mem.clone()));

        let c1 = mem.claim("w", "0", "w", &[]).await.unwrap().unwrap();
        let s1 = tokio::time::timeout(Duration::from_secs(10), handle_claimed_run(&deps, c1))
            .await
            .expect("attempt 1 hung");
        if s1 == "RETRIED" {
            retried_count += 1;
            let c2 = mem.claim("w", "0", "w", &[]).await.unwrap().unwrap();
            let _s2 = tokio::time::timeout(Duration::from_secs(10), handle_claimed_run(&deps, c2))
                .await
                .expect("attempt 2 hung");
        } else if s1 == "FAILED" {
            blocked_repeat_count += 1;
        }
    }

    let _ = stop_tx.send(true);
    let duplicates: Vec<(String, usize)> = seen_posts
        .lock()
        .unwrap()
        .iter()
        .filter(|&(_, &count)| count > 1)
        .map(|(k, &v)| (k.clone(), v))
        .collect();
    assert!(
        duplicates.is_empty(),
        "UNSAFE POST repeated across retries: {duplicates:?}"
    );
    println!(
        "FUZZ R1c.1: 40 random graphs passed (retried={retried_count}, failed_no_repeat={blocked_repeat_count}, unique_posts={})",
        seen_posts.lock().unwrap().len()
    );
}
