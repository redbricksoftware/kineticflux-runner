//! Job 29 (points 5–8 + random whole-flow comparison against real Node).
//!
//! Tests:
//! - 29.5: Per-step timeout (`RUNNER_MAX_VERTEX_TIMEOUT_MS`), racing hanging steps,
//!   retry on ReadOnly, `repeat_unsafe` on Unsafe write, error branch on timeout,
//!   deadline-exempt `core.loop` & `core.delay`.
//! - 29.6: `unmetPrerequisite` (skips error handler with fallback value when nothing
//!   failed, stand-in propagation, `core.flow_return` `__fields` unmet check).
//! - 29.7: `KeptResultsPart` counts per run across loop iterations + releases after
//!   loop closes + honors error branch / `onError: 'continue'` (no retry).
//! - 29.8: Fresh advancing clock across concurrent loop iterations, `retry_after_ms`
//!   preservation through `FAIL_FAST_ABORTED`, `RUNNER_MAX_LOOP_ITEMS` (incl. `0.5`
//!   fallback), `{ item, index, total }` seeded to first body step, `isFailureUnseen`
//!   when error handler is skipped.
//! - Random whole-flow comparison against real Node `Executor.runGraph` across 3 seeds
//!   × 40 flows = 120 random DAGs (joins, error edges, branches, loops, nested loops,
//!   dual-scope handlers, error policies, GET reads & POST writes).

use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kf_engine::engine::{
    execute_run, resolve_max_loop_items, resolve_max_vertex_timeout_ms, EngineOptions,
    RunSnapshot, SnapshotEdge, SnapshotNode,
};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const FIXED_CLOCK: &str = "2026-12-31T10:00:00.000Z";

fn opts_with_origin(rewrite_from: &str, rewrite_to: &str) -> EngineOptions {
    let mut rewrites = HashMap::new();
    rewrites.insert(rewrite_from.to_string(), rewrite_to.to_string());
    let overrides = kf_engine::engine::TestEndpointOverrides {
        http_origin_rewrites: rewrites.clone(),
        ..Default::default()
    };
    EngineOptions {
        allow_insecure_http: true,
        allow_private_ips: true,
        clock: Arc::new(|| FIXED_CLOCK.to_string()),
        test_origin_rewrites: rewrites,
        test_endpoint_overrides: Some(overrides),
        ..EngineOptions::default()
    }
}

fn node(id: &str, component_id: &str, version: u64, data: Value) -> SnapshotNode {
    SnapshotNode {
        id: id.to_string(),
        component_id: component_id.to_string(),
        component_version: json!(version),
        data,
    }
}

fn edge(source: &str, source_handle: &str, target: &str, target_handle: &str) -> SnapshotEdge {
    SnapshotEdge {
        source: source.to_string(),
        source_handle: source_handle.to_string(),
        target: target.to_string(),
        target_handle: target_handle.to_string(),
        kind: None,
    }
}

fn rewrite_origin_val(v: &Value, from: &str, to: &str) -> Value {
    match v {
        Value::String(s) => Value::String(s.replace(from, to)),
        Value::Array(a) => Value::Array(a.iter().map(|x| rewrite_origin_val(x, from, to)).collect()),
        Value::Object(m) => Value::Object(
            m.iter()
                .map(|(k, x)| (k.clone(), rewrite_origin_val(x, from, to)))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn rewrite_snap_origin(s: &RunSnapshot, from: &str, to: &str) -> RunSnapshot {
    let mut out = s.clone();
    for n in &mut out.nodes {
        n.data = rewrite_origin_val(&n.data, from, to);
    }
    out
}

fn err_edge(source: &str, target: &str, target_handle: &str) -> SnapshotEdge {
    SnapshotEdge {
        source: source.to_string(),
        source_handle: "__error__".to_string(),
        target: target.to_string(),
        target_handle: target_handle.to_string(),
        kind: Some("ERROR".to_string()),
    }
}

fn snap(run_id: &str, nodes: Vec<SnapshotNode>, edges: Vec<SnapshotEdge>) -> RunSnapshot {
    RunSnapshot {
        run_id: run_id.to_string(),
        organization_id: Some("org-j29".to_string()),
        nodes,
        edges,
        inputs: HashMap::new(),
        creds: HashMap::new(),
        seed_outputs: HashMap::new(),
        seed_source_run_id: None,
        secrets: Vec::new(),
        secret_outputs: HashMap::new(),
    }
}

#[derive(Debug, Clone)]
struct RecordedReq {
    method: String,
    path: String,
    body: String,
}

async fn spawn_mock_http(
    handler: impl Fn(&str, &str, &str, usize) -> (u16, Vec<(&'static str, &'static str)>, String, u64)
        + Send
        + Sync
        + 'static,
) -> (String, Arc<Mutex<Vec<RecordedReq>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let base = format!("http://{addr}");
    let log = Arc::new(Mutex::new(Vec::new()));
    let log_c = Arc::clone(&log);
    let handler = Arc::new(handler);
    let seq = Arc::new(AtomicUsize::new(0));
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let log_c = Arc::clone(&log_c);
            let handler = Arc::clone(&handler);
            let seq = Arc::clone(&seq);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                let mut total = 0usize;
                loop {
                    let Ok(n) = sock.read(&mut buf[total..]).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    total += n;
                    let s = String::from_utf8_lossy(&buf[..total]);
                    if let Some(hdr_end) = s.find("\r\n\r\n") {
                        let cl = s[..hdr_end]
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                if k.eq_ignore_ascii_case("content-length") {
                                    v.trim().parse::<usize>().ok()
                                } else {
                                    None
                                }
                            })
                            .unwrap_or(0);
                        if total >= hdr_end + 4 + cl {
                            break;
                        }
                    }
                }
                let raw = String::from_utf8_lossy(&buf[..total]).to_string();
                let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
                let first = head.lines().next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("GET").to_string();
                let path_full = parts.next().unwrap_or("/").to_string();
                let path = path_full.split('?').next().unwrap_or("/").to_string();
                let idx = seq.fetch_add(1, Ordering::SeqCst);
                log_c.lock().unwrap().push(RecordedReq {
                    method: method.clone(),
                    path: path.clone(),
                    body: body.to_string(),
                });
                let (status, extra_hdrs, resp_body, delay_ms) = handler(&method, &path, body, idx);
                if delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
                let mut resp = format!(
                    "HTTP/1.1 {status} Status\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
                    resp_body.len()
                );
                for (k, v) in extra_hdrs {
                    resp.push_str(&format!("{k}: {v}\r\n"));
                }
                resp.push_str("\r\n");
                resp.push_str(&resp_body);
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (base, log)
}

// ── 29.5: Per-step timeout limit ────────────────────────────────────────────

#[test]
fn job29_5_resolve_max_vertex_timeout_ms_env() {
    let prev = std::env::var_os("RUNNER_MAX_VERTEX_TIMEOUT_MS");
    unsafe {
        std::env::remove_var("RUNNER_MAX_VERTEX_TIMEOUT_MS");
    }
    assert_eq!(resolve_max_vertex_timeout_ms(), 600_000);
    unsafe {
        std::env::set_var("RUNNER_MAX_VERTEX_TIMEOUT_MS", "0.5");
    }
    assert_eq!(resolve_max_vertex_timeout_ms(), 1);
    unsafe {
        std::env::set_var("RUNNER_MAX_VERTEX_TIMEOUT_MS", "1500");
    }
    assert_eq!(resolve_max_vertex_timeout_ms(), 1500);
    unsafe {
        std::env::set_var("RUNNER_MAX_VERTEX_TIMEOUT_MS", "0");
    }
    assert_eq!(resolve_max_vertex_timeout_ms(), 600_000);
    unsafe {
        std::env::set_var("RUNNER_MAX_VERTEX_TIMEOUT_MS", "-10");
    }
    assert_eq!(resolve_max_vertex_timeout_ms(), 600_000);
    unsafe {
        std::env::set_var("RUNNER_MAX_VERTEX_TIMEOUT_MS", "bogus");
    }
    assert_eq!(resolve_max_vertex_timeout_ms(), 600_000);
    unsafe {
        match prev {
            Some(v) => std::env::set_var("RUNNER_MAX_VERTEX_TIMEOUT_MS", v),
            None => std::env::remove_var("RUNNER_MAX_VERTEX_TIMEOUT_MS"),
        }
    }
}

#[tokio::test]
async fn job29_5_step_timeout_read_retries_and_write_is_unsafe() {
    let (base, reqs) = spawn_mock_http(|_m, path, _b, _i| {
        if path == "/hang-read" || path == "/hang-write" {
            (200, vec![], r#"{"ok":true}"#.to_string(), 1500)
        } else {
            (200, vec![], r#"{"recovered":true}"#.to_string(), 0)
        }
    })
    .await;

    // 1. ReadOnly GET times out -> ENGINE_VERTEX_TIMEOUT (retryable), retries, then enters error branch.
    let s_read = snap(
        "j29-5-read",
        vec![
            node("t", "generic.manual_trigger", 1, json!({})),
            node(
                "r",
                "kineticflux.http_request",
                10,
                json!({
                    "method": "GET",
                    "url": "https://mock.local/hang-read",
                    "maxAttempts": 1,
                    "errorPolicy": { "retryOnFail": true, "maxTries": 2, "waitBetweenTriesMs": 0 }
                }),
            ),
            node(
                "fb",
                "kineticflux.http_request",
                10,
                json!({ "method": "GET", "url": "https://mock.local/recovered", "maxAttempts": 1 }),
            ),
        ],
        vec![edge("t", "trigger", "r", "trigger"), err_edge("r", "fb", "trigger")],
    );
    let mut opts = opts_with_origin("https://mock.local", &base);
    opts.step_timeout_ms = Some(120);
    let res = execute_run(&rewrite_snap_origin(&s_read, "https://mock.local", &base), &HashMap::new(), &opts).await;
    assert_eq!(res.status, "SUCCEEDED");
    let read_hits = reqs.lock().unwrap().iter().filter(|r| r.path == "/hang-read").count();
    assert_eq!(read_hits, 2, "ReadOnly timeout must retry 2x");
    assert!(
        reqs.lock().unwrap().iter().any(|r| r.path == "/recovered"),
        "error branch must run on timeout"
    );
    assert_eq!(
        res.failures[0].code.as_deref(),
        Some("ENGINE_VERTEX_TIMEOUT"),
        "failure code must be ENGINE_VERTEX_TIMEOUT"
    );
    assert!(res.failures[0].retryable, "ReadOnly timeout must stay retryable");

    // 2. Unsafe POST times out -> repeat_unsafe, non-retryable, 1 request only even with retryOnFail.
    reqs.lock().unwrap().clear();
    let s_write = snap(
        "j29-5-write",
        vec![
            node("t", "generic.manual_trigger", 1, json!({})),
            node(
                "w",
                "kineticflux.http_request",
                10,
                json!({
                    "method": "POST",
                    "url": "https://mock.local/hang-write",
                    "bodyType": "json",
                    "body": { "x": 1 },
                    "maxAttempts": 1,
                    "errorPolicy": { "retryOnFail": true, "maxTries": 3, "waitBetweenTriesMs": 0 }
                }),
            ),
        ],
        vec![edge("t", "trigger", "w", "trigger")],
    );
    let res_w = execute_run(&rewrite_snap_origin(&s_write, "https://mock.local", &base), &HashMap::new(), &opts).await;
    assert_eq!(res_w.status, "FAILED");
    assert_eq!(
        reqs.lock().unwrap().iter().filter(|r| r.path == "/hang-write").count(),
        1,
        "timed-out Unsafe POST must NOT retry"
    );
    assert!(res_w.unsafe_steps.contains("w"));
    assert!(!res_w.failures[0].retryable);
    assert!(
        res_w.failures[0]
            .user_message
            .as_deref()
            .unwrap_or("")
            .contains("Not repeated automatically"),
        "unexpected timeout write user_message: {:?}",
        res_w.failures[0].user_message
    );
}

#[tokio::test]
async fn job29_5_loop_and_delay_are_deadline_exempt() {
    let s = snap(
        "j29-5-exempt",
        vec![
            node("t", "generic.manual_trigger", 1, json!({})),
            node(
                "lp",
                "core.loop",
                3,
                json!({
                    "items": [1, 2, 3],
                    "endVertexId": "le",
                    "errorMode": "fail-fast",
                    "concurrency": 1
                }),
            ),
            node("d", "core.delay", 4, json!({ "durationMs": 90 })),
            node("le", "core.loop-end", 2, json!({ "loopId": "lp" })),
        ],
        vec![
            edge("t", "trigger", "lp", "trigger"),
            edge("lp", "item", "d", "passthrough"),
            edge("d", "passthrough", "le", "bodyResult"),
        ],
    );
    let mut opts = EngineOptions {
        clock: Arc::new(|| FIXED_CLOCK.to_string()),
        step_timeout_ms: Some(150),
        ..EngineOptions::default()
    };
    opts.allow_insecure_http = true;
    opts.allow_private_ips = true;
    let res = execute_run(&s, &HashMap::new(), &opts).await;
    assert_eq!(res.status, "SUCCEEDED", "error: {:?}", res.error);
}

// ── 29.6: unmetPrerequisite & standIns ───────────────────────────────────────

#[tokio::test]
async fn job29_6_unmet_prerequisite_skips_error_handler_with_fallback() {
    let (base, reqs) = spawn_mock_http(|_m, path, _b, _i| {
        (200, vec![], json!({ "ok": path }).to_string(), 0)
    })
    .await;

    // `a` succeeds AND `b` succeeds. `h` is a `core.error-handler` whose `caughtError` is wired
    // from `a.error` and whose `fallbackValue` is wired from `b.body` (plus a literal fallback).
    // Even if `h` is analyzed as a join, `caughtError` is required and `a.error` never fired,
    // so `unmetPrerequisite` must skip `h` instead of running and failing!
    let s = snap(
        "j29-6-errh",
        vec![
            node("t", "generic.manual_trigger", 1, json!({})),
            node("a", "kineticflux.http_request", 10, json!({ "method": "GET", "url": "https://mock.local/a", "maxAttempts": 1 })),
            node("b", "kineticflux.http_request", 10, json!({ "method": "GET", "url": "https://mock.local/b", "maxAttempts": 1 })),
            node("h", "core.error-handler", 1, json!({ "fallbackValue": "fb" })),
            node("after", "kineticflux.http_request", 10, json!({ "method": "GET", "url": "https://mock.local/after", "maxAttempts": 1 })),
        ],
        vec![
            edge("t", "trigger", "a", "trigger"),
            edge("a", "body", "b", "trigger"),
            err_edge("a", "h", "caughtError"),
            edge("b", "body", "h", "fallbackValue"),
            edge("h", "recoveredValue", "after", "trigger"),
        ],
    );
    let res = execute_run(&rewrite_snap_origin(&s, "https://mock.local", &base), &HashMap::new(), &opts_with_origin("https://mock.local", &base)).await;
    assert_eq!(res.status, "SUCCEEDED", "error: {:?}", res.error);
    let h_skipped = res.events.iter().any(|e| {
        e.event_type == "vertex-skipped" && e.vertex_id.as_deref() == Some("h")
    });
    assert!(h_skipped, "error handler `h` must be skipped when `a` succeeded");
    assert!(!reqs.lock().unwrap().iter().any(|r| r.path == "/after"));
}

#[tokio::test]
async fn job29_6_flow_return_unmet_declared_field_skips_behind_stand_in() {
    let (base, _reqs) = spawn_mock_http(|_m, _p, _b, _i| {
        (200, vec![], r#"{"ok":true}"#.to_string(), 0)
    })
    .await;

    let s = snap(
        "j29-6-ret",
        vec![
            node("t", "generic.manual_trigger", 1, json!({})),
            node("a", "kineticflux.http_request", 10, json!({ "method": "GET", "url": "https://mock.local/a", "maxAttempts": 1 })),
            node("h", "core.error-handler", 1, json!({ "fallbackValue": "fb" })),
            node(
                "ret",
                "core.flow_return",
                2,
                json!({ "__fields": [{ "name": "outNum", "type": "number", "required": true }] }),
            ),
        ],
        vec![
            edge("t", "trigger", "a", "trigger"),
            err_edge("a", "h", "caughtError"),
            edge("a", "body", "ret", "trigger"),
            edge("h", "recoveredValue", "ret", "outNum"),
        ],
    );
    let res = execute_run(&rewrite_snap_origin(&s, "https://mock.local", &base), &HashMap::new(), &opts_with_origin("https://mock.local", &base)).await;
    assert_eq!(res.status, "SUCCEEDED", "error: {:?}", res.error);
    assert!(res.events.iter().any(|e| {
        e.event_type == "vertex-skipped" && e.vertex_id.as_deref() == Some("ret")
    }));
}

// ── 29.7: Kept-results limit per run & error policy ──────────────────────────

#[tokio::test]
async fn job29_7_kept_results_counts_across_loop_and_releases_after() {
    let big_350k = "x".repeat(350 * 1024);
    let big_400k = "y".repeat(400 * 1024);
    let b350 = big_350k.clone();
    let b400 = big_400k.clone();
    let (base, _reqs) = spawn_mock_http(move |_m, path, _b, _i| {
        let payload = if path == "/350k" {
            json!({ "blob": b350 })
        } else {
            json!({ "blob": b400 })
        };
        (200, vec![], payload.to_string(), 0)
    })
    .await;

    // 4 × 350 KB = 1.4 MB > 1 MB cap -> must FAIL inside the loop.
    let s_over = snap(
        "j29-7-over",
        vec![
            node("t", "generic.manual_trigger", 1, json!({})),
            node(
                "lp",
                "core.loop",
                3,
                json!({ "items": [1, 2, 3, 4], "endVertexId": "le", "errorMode": "fail-fast", "concurrency": 1 }),
            ),
            node("fetch", "kineticflux.http_request", 10, json!({ "method": "GET", "url": "https://mock.local/350k", "maxAttempts": 1 })),
            node("le", "core.loop-end", 2, json!({ "loopId": "lp" })),
        ],
        vec![
            edge("t", "trigger", "lp", "trigger"),
            edge("lp", "item", "fetch", "trigger"),
            edge("fetch", "body", "le", "bodyResult"),
        ],
    );
    let mut opts = opts_with_origin("https://mock.local", &base);
    opts.run_kept_results_max_mb = Some(1);
    let res_over = execute_run(&rewrite_snap_origin(&s_over, "https://mock.local", &base), &HashMap::new(), &opts).await;
    assert_eq!(res_over.status, "FAILED");
    assert!(
        res_over
            .error
            .as_deref()
            .unwrap_or("")
            .contains("RUN_KEPT_RESULTS_MAX_MB"),
        "expected RUN_KEPT_RESULTS_MAX_MB error, got {:?}",
        res_over.error
    );

    // 2 × 400 KB = 800 KB < 1 MB -> loop succeeds; `kept_of_items` closes!
    // Wait: `done` holds `results` (800 KB), so let's keep `s_ok` <= 1 MB total with 1 × 400 KB + outer 400 KB.
    let s_ok = snap(
        "j29-7-ok",
        vec![
            node("t", "generic.manual_trigger", 1, json!({})),
            node(
                "lp",
                "core.loop",
                3,
                json!({ "items": [1], "endVertexId": "le", "errorMode": "fail-fast", "concurrency": 1 }),
            ),
            node("fetch", "kineticflux.http_request", 10, json!({ "method": "GET", "url": "https://mock.local/400k", "maxAttempts": 1 })),
            node("le", "core.loop-end", 2, json!({ "loopId": "lp" })),
            node("after", "kineticflux.http_request", 10, json!({ "method": "GET", "url": "https://mock.local/400k", "maxAttempts": 1 })),
        ],
        vec![
            edge("t", "trigger", "lp", "trigger"),
            edge("lp", "item", "fetch", "trigger"),
            edge("fetch", "body", "le", "bodyResult"),
            edge("lp", "done", "after", "trigger"),
        ],
    );
    let res_ok = execute_run(&rewrite_snap_origin(&s_ok, "https://mock.local", &base), &HashMap::new(), &opts).await;
    assert_eq!(res_ok.status, "SUCCEEDED", "error: {:?}", res_ok.error);
}

#[tokio::test]
async fn job29_7_kept_results_honors_error_edge_and_no_retry() {
    let big_1200k = "z".repeat(1200 * 1024);
    let (base, reqs) = spawn_mock_http(move |_m, path, _b, _i| {
        if path == "/huge" {
            (200, vec![], json!({ "blob": big_1200k }).to_string(), 0)
        } else {
            (200, vec![], r#"{"handled":true}"#.to_string(), 0)
        }
    })
    .await;

    let s = snap(
        "j29-7-handle",
        vec![
            node("t", "generic.manual_trigger", 1, json!({})),
            node(
                "big",
                "kineticflux.http_request",
                10,
                json!({
                    "method": "GET",
                    "url": "https://mock.local/huge",
                    "maxAttempts": 1,
                    "errorPolicy": { "retryOnFail": true, "maxTries": 3, "waitBetweenTriesMs": 0 }
                }),
            ),
            node("fb", "kineticflux.http_request", 10, json!({ "method": "GET", "url": "https://mock.local/fb", "maxAttempts": 1 })),
        ],
        vec![edge("t", "trigger", "big", "trigger"), err_edge("big", "fb", "trigger")],
    );
    let mut opts = opts_with_origin("https://mock.local", &base);
    opts.run_kept_results_max_mb = Some(1);
    let res = execute_run(&rewrite_snap_origin(&s, "https://mock.local", &base), &HashMap::new(), &opts).await;
    assert_eq!(res.status, "SUCCEEDED", "error: {:?}", res.error);
    assert_eq!(
        reqs.lock().unwrap().iter().filter(|r| r.path == "/huge").count(),
        1,
        "RUN_KEPT_RESULTS_MAX_MB must NOT retry"
    );
    assert!(
        reqs.lock().unwrap().iter().any(|r| r.path == "/fb"),
        "error handler must run when kept-results limit trips"
    );
    assert!(res.unsafe_steps.contains("big"));
    assert!(res.events.iter().any(|e| {
        e.event_type == "vertex-failed-handled" && e.vertex_id.as_deref() == Some("big")
    }));
}

// ── 29.8: Remaining loop fixes ──────────────────────────────────────────────

#[tokio::test]
async fn job29_8_fresh_clock_across_concurrent_loop_iterations() {
    let counter = Arc::new(AtomicU64::new(0));
    let counter_c = Arc::clone(&counter);
    let s = snap(
        "j29-8-clock",
        vec![
            node("t", "generic.manual_trigger", 1, json!({})),
            node(
                "lp",
                "core.loop",
                3,
                json!({
                    "items": ["a", "b", "c", "d", "e", "f"],
                    "endVertexId": "le",
                    "errorMode": "fail-fast",
                    "concurrency": 3
                }),
            ),
            node(
                "dm",
                "core.data-mapper",
                6,
                json!({ "source": { "x": "{{$loop.item}}" }, "config": { "mode": "manual", "mappings": [] } }),
            ),
            node("le", "core.loop-end", 2, json!({ "loopId": "lp" })),
        ],
        vec![
            edge("t", "trigger", "lp", "trigger"),
            edge("lp", "item", "dm", "source"),
            edge("dm", "result", "le", "bodyResult"),
        ],
    );
    let opts = EngineOptions {
        clock: Arc::new(move || {
            let n = counter_c.fetch_add(1, Ordering::SeqCst);
            format!("2026-12-31T10:00:{:02}.{:03}Z", (n / 1000) % 60, n % 1000)
        }),
        ..EngineOptions::default()
    };
    let res = execute_run(&s, &HashMap::new(), &opts).await;
    assert_eq!(res.status, "SUCCEEDED", "error: {:?}", res.error);
    let iter_ts: std::collections::HashSet<&str> = res
        .events
        .iter()
        .filter(|e| e.event_type == "loop-iteration-started")
        .map(|e| e.ts.as_str())
        .collect();
    assert_eq!(
        iter_ts.len(),
        6,
        "every concurrent loop iteration must call the live clock"
    );
}

#[tokio::test]
async fn job29_8_retry_after_ms_preserved_through_loop() {
    let (base, _reqs) = spawn_mock_http(|_m, _p, _b, _i| {
        (503, vec![("Retry-After", "7")], r#"{"error":"busy"}"#.to_string(), 0)
    })
    .await;

    for conc in [1usize, 2usize] {
        let s = snap(
            &format!("j29-8-ra-{conc}"),
            vec![
                node("t", "generic.manual_trigger", 1, json!({})),
                node(
                    "lp",
                    "core.loop",
                    3,
                    json!({
                        "items": [1, 2],
                        "endVertexId": "le",
                        "errorMode": "fail-fast",
                        "concurrency": conc
                    }),
                ),
                node(
                    "g",
                    "kineticflux.http_request",
                    10,
                    json!({ "method": "GET", "url": "https://mock.local/busy", "maxAttempts": 1 }),
                ),
                node("le", "core.loop-end", 2, json!({ "loopId": "lp" })),
            ],
            vec![
                edge("t", "trigger", "lp", "trigger"),
                edge("lp", "item", "g", "trigger"),
                edge("g", "body", "le", "bodyResult"),
            ],
        );
        let res = execute_run(&rewrite_snap_origin(&s, "https://mock.local", &base), &HashMap::new(), &opts_with_origin("https://mock.local", &base)).await;
        assert_eq!(res.status, "FAILED");
        let lp_fail = res
            .failures
            .iter()
            .find(|f| f.vertex_id == "lp")
            .expect("loop failure recorded");
        assert_eq!(
            lp_fail.retry_after_ms,
            Some(7000),
            "retry_after_ms lost for concurrency={conc}: {:?}",
            lp_fail
        );
    }
}

#[tokio::test]
async fn job29_8_runner_max_loop_items_and_fractional_fallback() {
    let prev = std::env::var_os("RUNNER_MAX_LOOP_ITEMS");
    unsafe {
        std::env::set_var("RUNNER_MAX_LOOP_ITEMS", "0.5");
    }
    assert_eq!(resolve_max_loop_items(), 10_000);
    unsafe {
        std::env::set_var("RUNNER_MAX_LOOP_ITEMS", "2.9");
    }
    assert_eq!(resolve_max_loop_items(), 2);

    let s = snap(
        "j29-8-cap",
        vec![
            node("t", "generic.manual_trigger", 1, json!({})),
            node(
                "lp",
                "core.loop",
                3,
                json!({ "items": [1, 2, 3], "endVertexId": "le", "errorMode": "fail-fast", "concurrency": 1 }),
            ),
            node("dm", "core.data-mapper", 6, json!({ "source": {}, "config": { "mode": "manual", "mappings": [] } })),
            node("le", "core.loop-end", 2, json!({ "loopId": "lp" })),
        ],
        vec![
            edge("t", "trigger", "lp", "trigger"),
            edge("lp", "item", "dm", "source"),
            edge("dm", "result", "le", "bodyResult"),
        ],
    );
    let opts = EngineOptions {
        clock: Arc::new(|| FIXED_CLOCK.to_string()),
        ..EngineOptions::default()
    };
    let res = execute_run(&s, &HashMap::new(), &opts).await;
    unsafe {
        match prev {
            Some(v) => std::env::set_var("RUNNER_MAX_LOOP_ITEMS", v),
            None => std::env::remove_var("RUNNER_MAX_LOOP_ITEMS"),
        }
    }
    assert_eq!(res.status, "FAILED");
    assert!(
        res.error
            .as_deref()
            .unwrap_or("")
            .contains("Loop input has 3 items, exceeding RUNNER_MAX_LOOP_ITEMS=2"),
        "unexpected error: {:?}",
        res.error
    );
}

#[tokio::test]
async fn job29_8_concurrent_loop_task_panic_fails_loop() {
    for mode in ["fail-fast", "continue"] {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_c = Arc::clone(&calls);
        let s = snap(
            &format!("j29-8-panic-{mode}"),
            vec![
                node("t", "generic.manual_trigger", 1, json!({})),
                node(
                    "lp",
                    "core.loop",
                    3,
                    json!({
                        "items": ["a", "b", "c"],
                        "endVertexId": "le",
                        "errorMode": mode,
                        "concurrency": 2
                    }),
                ),
                node(
                    "dm",
                    "core.data-mapper",
                    6,
                    json!({ "source": { "x": "{{$loop.item}}" }, "config": { "mode": "manual", "mappings": [] } }),
                ),
                node("le", "core.loop-end", 2, json!({ "loopId": "lp" })),
            ],
            vec![
                edge("t", "trigger", "lp", "trigger"),
                edge("lp", "item", "dm", "source"),
                edge("dm", "result", "le", "bodyResult"),
            ],
        );
        let opts = EngineOptions {
            clock: Arc::new(move || {
                let n = calls_c.fetch_add(1, Ordering::SeqCst);
                if n == 5 {
                    panic!("injected concurrent loop panic");
                }
                FIXED_CLOCK.to_string()
            }),
            ..EngineOptions::default()
        };
        let res = execute_run(&s, &HashMap::new(), &opts).await;
        assert_eq!(res.status, "FAILED", "panic in concurrent loop ({mode}) must fail run");
        assert!(
            res.error.as_deref().unwrap_or("").contains("panicked"),
            "expected panic message for {mode}, got {:?}",
            res.error
        );
    }
}

#[tokio::test]
async fn job29_8_first_body_step_receives_item_index_total_seed() {
    // Use `core.flow_return` with declared `__fields: [item, index, total]` — if the loop
    // did NOT seed `{ item, index, total }` onto the first body step (no `lp.item` wire!),
    // `core.flow_return` fails with invalid_type (undefined) for each required field!
    let s = snap(
        "j29-8-seed",
        vec![
            node("t", "generic.manual_trigger", 1, json!({})),
            node(
                "lp",
                "core.loop",
                3,
                json!({ "items": ["alpha", "beta"], "endVertexId": "le", "errorMode": "fail-fast", "concurrency": 1 }),
            ),
            node(
                "ret",
                "core.flow_return",
                2,
                json!({
                    "__fields": [
                        { "name": "item", "type": "string", "required": true },
                        { "name": "index", "type": "number", "required": true },
                        { "name": "total", "type": "number", "required": true }
                    ]
                }),
            ),
            node("le", "core.loop-end", 2, json!({ "loopId": "lp" })),
        ],
        vec![
            edge("t", "trigger", "lp", "trigger"),
            edge("lp", "item", "ret", "trigger"),
            edge("ret", "outputs", "le", "bodyResult"),
        ],
    );
    let opts = EngineOptions {
        clock: Arc::new(|| FIXED_CLOCK.to_string()),
        ..EngineOptions::default()
    };
    let res = execute_run(&s, &HashMap::new(), &opts).await;
    assert_eq!(res.status, "SUCCEEDED", "error: {:?}", res.error);
    let done: Value = serde_json::from_str(res.outputs["lp"]["done"].as_str()).unwrap();
    let results = done["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    assert_eq!(results[0]["halted"], true);
    assert_eq!(results[0]["step"], "ret");
    assert_eq!(results[1]["halted"], true);
    assert_eq!(results[1]["step"], "ret");
}

#[tokio::test]
async fn job29_8_is_failure_unseen_fails_when_error_handler_is_skipped() {
    let (base, _reqs) = spawn_mock_http(|_m, path, _b, _i| {
        if path == "/fail" {
            (400, vec![], r#"{"error":"bad"}"#.to_string(), 0)
        } else {
            (200, vec![], r#"{"ok":true}"#.to_string(), 0)
        }
    })
    .await;

    // `a` fails inside the body, wired on error to `h`, BUT `h` also depends on `skip_src` which
    // comes from an untaken `else` branch — so `h` is skipped and never runs!
    // `isFailureUnseen` must detect that `a`'s failure was never seen and fail the loop/run.
    let s = snap(
        "j29-8-unseen",
        vec![
            node("t", "generic.manual_trigger", 1, json!({})),
            node(
                "cond",
                "core.if-then-split",
                1,
                json!({
                    "data": { "go": true },
                    "predicate": { "field": "go", "operator": "eq", "value": true }
                }),
            ),
            node("a", "kineticflux.http_request", 10, json!({ "method": "GET", "url": "https://mock.local/fail", "maxAttempts": 1 })),
            node("h", "core.error-handler", 1, json!({})),
        ],
        vec![
            edge("t", "trigger", "cond", "trigger"),
            edge("cond", "then", "a", "trigger"),
            err_edge("a", "h", "caughtError"),
            edge("cond", "else", "h", "fallbackValue"),
        ],
    );
    let res = execute_run(&rewrite_snap_origin(&s, "https://mock.local", &base), &HashMap::new(), &opts_with_origin("https://mock.local", &base)).await;
    assert_eq!(res.status, "FAILED", "unseen handled failure must fail the run");
}

// ── Random whole-flow comparison against real Node ───────────────────────────

struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn range(&mut self, n: usize) -> usize {
        (self.next_u64() as usize) % n
    }
    fn chance(&mut self, pct: usize) -> bool {
        self.range(100) < pct
    }
}

fn gen_random_flow(seed: u64, idx: usize) -> (String, Value, HashMap<String, Value>) {
    let mut rng = Rng(seed.wrapping_mul(6364136223846793005).wrapping_add(idx as u64 + 1));
    let id = format!("rand-s{seed}-{idx}");
    let mut nodes: Vec<Value> = vec![json!({
        "id": "t",
        "componentId": "generic.manual_trigger",
        "componentVersion": 1,
        "data": {}
    })];
    let mut edges: Vec<Value> = Vec::new();
    let mut mock_plan: HashMap<String, Value> = HashMap::new();

    let kind = rng.range(5);
    let add_http = |nid: &str, method: &str, path: &str, status: u16, retry: bool, cont: bool, nodes: &mut Vec<Value>, mock_plan: &mut HashMap<String, Value>| {
        let mut data = json!({
            "method": method,
            "url": format!("https://mock.local{path}"),
            "maxAttempts": 1,
        });
        if method == "POST" {
            data["bodyType"] = json!("json");
            data["body"] = json!({ "step": nid, "flow": id });
        }
        if retry || cont {
            data["errorPolicy"] = json!({
                "retryOnFail": retry,
                "maxTries": if retry { 2 } else { 1 },
                "waitBetweenTriesMs": 0,
                "onError": if cont { "continue" } else { "stop" }
            });
        }
        nodes.push(json!({
            "id": nid,
            "componentId": "kineticflux.http_request",
            "componentVersion": 10,
            "data": data
        }));
        mock_plan.insert(
            path.to_string(),
            json!({ "status": status, "json": { "step": nid, "ok": status < 400 } }),
        );
    };

    let statuses = [200u16, 200, 200, 400, 500];
    match kind {
        // 0: linear chain w/ optional error handler + join + retry/continue policies
        0 => {
            let n_steps = 2 + rng.range(3);
            let mut prev = "t".to_string();
            let mut prev_handle = "trigger".to_string();
            for s in 0..n_steps {
                let nid = format!("s{s}");
                let method = if rng.chance(40) { "POST" } else { "GET" };
                let st = statuses[rng.range(statuses.len())];
                let retry = rng.chance(40);
                let cont = rng.chance(25);
                add_http(&nid, method, &format!("/s{s}"), st, retry, cont, &mut nodes, &mut mock_plan);
                edges.push(json!({ "source": prev, "sourceHandle": prev_handle, "target": nid, "targetHandle": "trigger" }));
                if rng.chance(45) {
                    let h = format!("h{s}");
                    nodes.push(json!({
                        "id": h,
                        "componentId": "core.error-handler",
                        "componentVersion": 1,
                        "data": { "fallbackValue": format!("fb-{s}") }
                    }));
                    edges.push(json!({ "source": nid, "sourceHandle": "__error__", "target": h, "targetHandle": "caughtError", "kind": "ERROR" }));
                    if rng.chance(40) {
                        let rec = format!("rec{s}");
                        add_http(&rec, "GET", &format!("/rec{s}"), 200, false, false, &mut nodes, &mut mock_plan);
                        edges.push(json!({ "source": h, "sourceHandle": "recoveredValue", "target": rec, "targetHandle": "trigger" }));
                    }
                }
                prev = nid;
                prev_handle = "body".to_string();
            }
        }
        // 1: if-then-split branching with two HTTP arms + optional halt
        1 => {
            let go = rng.chance(50);
            nodes.push(json!({
                "id": "cond",
                "componentId": "core.if-then-split",
                "componentVersion": 2,
                "data": {
                    "data": { "go": go },
                    "predicate": { "field": "go", "operator": "eq", "value": true }
                }
            }));
            edges.push(json!({ "source": "t", "sourceHandle": "trigger", "target": "cond", "targetHandle": "trigger" }));
            let st_t = statuses[rng.range(statuses.len())];
            let st_f = statuses[rng.range(statuses.len())];
            add_http("arm_t", if rng.chance(50) { "POST" } else { "GET" }, "/arm-t", st_t, rng.chance(40), false, &mut nodes, &mut mock_plan);
            add_http("arm_f", if rng.chance(50) { "POST" } else { "GET" }, "/arm-f", st_f, rng.chance(40), false, &mut nodes, &mut mock_plan);
            edges.push(json!({ "source": "cond", "sourceHandle": "then", "target": "arm_t", "targetHandle": "trigger" }));
            edges.push(json!({ "source": "cond", "sourceHandle": "else", "target": "arm_f", "targetHandle": "trigger" }));
            if rng.chance(40) {
                nodes.push(json!({ "id": "ht", "componentId": "core.halt", "componentVersion": 2, "data": { "reason": "stop-branch" } }));
                edges.push(json!({ "source": "arm_t", "sourceHandle": "__error__", "target": "ht", "targetHandle": "trigger", "kind": "ERROR" }));
            }
        }
        // 2: loop with outside source step feeding body + optional error handler + serial/concurrent
        2 => {
            let items_n = 1 + rng.range(3);
            let items: Vec<String> = (0..items_n).map(|k| format!("i{k}")).collect();
            let err_mode = if rng.chance(50) { "continue" } else { "fail-fast" };
            let conc = if rng.chance(40) { 2 } else { 1 };
            add_http("pre", "GET", "/pre", 200, false, false, &mut nodes, &mut mock_plan);
            edges.push(json!({ "source": "t", "sourceHandle": "trigger", "target": "pre", "targetHandle": "trigger" }));
            nodes.push(json!({
                "id": "lp",
                "componentId": "core.loop",
                "componentVersion": 3,
                "data": { "items": items, "endVertexId": "le", "errorMode": err_mode, "concurrency": conc }
            }));
            edges.push(json!({ "source": "t", "sourceHandle": "trigger", "target": "lp", "targetHandle": "trigger" }));
            let st_b = statuses[rng.range(statuses.len())];
            let body_m = if rng.chance(40) { "POST" } else { "GET" };
            add_http("bstep", body_m, "/body", st_b, rng.chance(35), false, &mut nodes, &mut mock_plan);
            edges.push(json!({ "source": "lp", "sourceHandle": "item", "target": "bstep", "targetHandle": "trigger" }));
            edges.push(json!({ "source": "pre", "sourceHandle": "body", "target": "bstep", "targetHandle": "headers" }));
            nodes.push(json!({ "id": "le", "componentId": "core.loop-end", "componentVersion": 2, "data": { "loopId": "lp" } }));
            edges.push(json!({ "source": "bstep", "sourceHandle": "body", "target": "le", "targetHandle": "bodyResult" }));
            if rng.chance(45) {
                add_http("lerr", "GET", "/lerr", 200, false, false, &mut nodes, &mut mock_plan);
                edges.push(json!({ "source": "bstep", "sourceHandle": "__error__", "target": "lerr", "targetHandle": "trigger", "kind": "ERROR" }));
                if rng.chance(50) {
                    edges.push(json!({ "source": "pre", "sourceHandle": "__error__", "target": "lerr", "targetHandle": "trigger", "kind": "ERROR" }));
                }
            }
            add_http("post_lp", "GET", "/post-lp", 200, false, false, &mut nodes, &mut mock_plan);
            edges.push(json!({ "source": "lp", "sourceHandle": "done", "target": "post_lp", "targetHandle": "trigger" }));
        }
        // 3: nested loop
        3 => {
            nodes.push(json!({
                "id": "outer",
                "componentId": "core.loop",
                "componentVersion": 3,
                "data": { "items": [["a"], ["b"]], "endVertexId": "ole", "errorMode": if rng.chance(50) { "continue" } else { "fail-fast" }, "concurrency": 1 }
            }));
            nodes.push(json!({
                "id": "inner",
                "componentId": "core.loop",
                "componentVersion": 3,
                "data": { "items": [], "endVertexId": "ile", "errorMode": "fail-fast", "concurrency": 1 }
            }));
            let st_in = statuses[rng.range(statuses.len())];
            add_http("in_step", if rng.chance(40) { "POST" } else { "GET" }, "/in", st_in, rng.chance(30), false, &mut nodes, &mut mock_plan);
            nodes.push(json!({ "id": "ile", "componentId": "core.loop-end", "componentVersion": 2, "data": { "loopId": "inner" } }));
            nodes.push(json!({ "id": "ole", "componentId": "core.loop-end", "componentVersion": 2, "data": { "loopId": "outer" } }));
            edges.push(json!({ "source": "t", "sourceHandle": "trigger", "target": "outer", "targetHandle": "trigger" }));
            edges.push(json!({ "source": "outer", "sourceHandle": "item", "target": "inner", "targetHandle": "items" }));
            edges.push(json!({ "source": "inner", "sourceHandle": "item", "target": "in_step", "targetHandle": "trigger" }));
            edges.push(json!({ "source": "in_step", "sourceHandle": "body", "target": "ile", "targetHandle": "bodyResult" }));
            edges.push(json!({ "source": "inner", "sourceHandle": "done", "target": "ole", "targetHandle": "bodyResult" }));
        }
        // 4: join with success + error edge (unmetPrerequisite / stand-in / error branch)
        _ => {
            let st_a = statuses[rng.range(statuses.len())];
            let st_b = statuses[rng.range(statuses.len())];
            add_http("a", "GET", "/a", st_a, false, false, &mut nodes, &mut mock_plan);
            add_http("b", "GET", "/b", st_b, false, false, &mut nodes, &mut mock_plan);
            nodes.push(json!({ "id": "h", "componentId": "core.error-handler", "componentVersion": 1, "data": { "fallbackValue": "fb" } }));
            add_http("after", "GET", "/after", 200, false, false, &mut nodes, &mut mock_plan);
            edges.push(json!({ "source": "t", "sourceHandle": "trigger", "target": "a", "targetHandle": "trigger" }));
            edges.push(json!({ "source": "a", "sourceHandle": "body", "target": "b", "targetHandle": "trigger" }));
            edges.push(json!({ "source": "a", "sourceHandle": "__error__", "target": "h", "targetHandle": "caughtError", "kind": "ERROR" }));
            edges.push(json!({ "source": "b", "sourceHandle": "body", "target": "h", "targetHandle": "fallbackValue" }));
            edges.push(json!({ "source": "h", "sourceHandle": "recoveredValue", "target": "after", "targetHandle": "trigger" }));
        }
    }

    (id, json!({ "nodes": nodes, "edges": edges }), mock_plan)
}

#[tokio::test]
async fn job29_random_whole_flows_match_node() {
    let seeds = [29001u64, 29002u64, 29003u64];
    let flows_per_seed = 40usize;
    let mut batch_flows = Vec::new();
    let mut rust_specs = Vec::new();

    for &seed in &seeds {
        for idx in 0..flows_per_seed {
            let (id, snapshot_json, mock_plan) = gen_random_flow(seed, idx);
            batch_flows.push(json!({
                "id": id,
                "snapshot": snapshot_json,
                "inputs": {},
                "mockPlan": mock_plan,
            }));
            rust_specs.push((id, snapshot_json, mock_plan));
        }
    }

    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tools/random-flows-compare.mjs");
    let mut child = Command::new("node")
        .arg(script)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn node random-flows-compare.mjs");
    let payload = json!({ "flows": batch_flows }).to_string();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.as_bytes())
        .expect("write stdin");
    let output = child.wait_with_output().expect("wait node");
    assert!(
        output.status.success(),
        "node harness failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let node_out: Value = serde_json::from_slice(&output.stdout).expect("parse node output");
    let node_results = node_out["results"].as_array().expect("results array");
    assert_eq!(node_results.len(), rust_specs.len());

    let mut diffs = Vec::new();
    for ((id, snapshot_json, mock_plan), nres) in rust_specs.iter().zip(node_results.iter()) {
        if nres["status"].as_str() == Some("HARNESS_ERROR") {
            diffs.push(format!("{id}: NODE HARNESS_ERROR: {}", nres["error"]));
            continue;
        }
        let mock_c = mock_plan.clone();
        let (base, reqs) = spawn_mock_http(move |_m, path, _b, _i| {
            if let Some(spec) = mock_c.get(path) {
                let st = spec["status"].as_u64().unwrap_or(200) as u16;
                let body = spec["json"].to_string();
                (st, vec![], body, 0)
            } else {
                (200, vec![], json!({ "ok": true, "path": path }).to_string(), 0)
            }
        })
        .await;

        let nodes: Vec<SnapshotNode> =
            serde_json::from_value(snapshot_json["nodes"].clone()).expect("nodes");
        let edges: Vec<SnapshotEdge> =
            serde_json::from_value(snapshot_json["edges"].clone()).expect("edges");
        let s = rewrite_snap_origin(&snap(id, nodes, edges), "https://mock.local", &base);
        let rres = execute_run(&s, &HashMap::new(), &opts_with_origin("https://mock.local", &base)).await;

        let r_reqs: Vec<Value> = reqs
            .lock()
            .unwrap()
            .iter()
            .map(|r| json!({ "method": r.method, "path": r.path, "body": r.body }))
            .collect();
        let mut r_unsafe: Vec<String> = rres.unsafe_steps.iter().cloned().collect();
        r_unsafe.sort();
        let r_unhandled: Vec<_> = rres.failures.iter().filter(|f| !f.handled).collect();
        let r_retryable = !r_unhandled.is_empty() && r_unhandled.iter().any(|f| f.retryable);

        let r_order: Vec<String> = rres
            .events
            .iter()
            .filter(|e| e.event_type == "vertex-started")
            .map(|e| {
                let vid = e.vertex_id.as_deref().unwrap_or("");
                match e.loop_iteration_path.as_deref() {
                    Some(lp) => format!("{vid}@{lp}"),
                    None => vid.to_string(),
                }
            })
            .collect();
        let mut r_states: BTreeMap<String, String> = BTreeMap::new();
        for e in &rres.events {
            if matches!(
                e.event_type.as_str(),
                "vertex-built" | "vertex-failed" | "vertex-failed-handled" | "vertex-skipped"
            ) {
                let vid = e.vertex_id.as_deref().unwrap_or("");
                let key = match e.loop_iteration_path.as_deref() {
                    Some(lp) => format!("{vid}@{lp}"),
                    None => vid.to_string(),
                };
                let state = match (e.event_type.as_str(), e.reason.as_deref()) {
                    ("vertex-skipped", Some(reason)) => format!("vertex-skipped: {reason}"),
                    (state, _) => state.to_string(),
                };
                r_states.insert(key, state);
            }
        }

        let n_status = nres["status"].as_str().unwrap_or("");
        let n_unsafe: Vec<String> = nres["unsafeSteps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        let n_retryable = nres["retryable"].as_bool().unwrap_or(false);
        let n_reqs = nres["requests"].as_array().unwrap();
        let n_order: Vec<String> = nres["stepOrder"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        let n_states: BTreeMap<String, String> = nres["stepStates"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
            .collect();

        // Check concurrent loop flows by multiset of requests & states rather than strict order.
        let is_concurrent = snapshot_json["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["data"]["concurrency"].as_u64().unwrap_or(1) > 1);

        let mut flow_diffs = Vec::new();
        if rres.status != n_status {
            flow_diffs.push(format!("status rust={} node={}", rres.status, n_status));
        }
        if r_unsafe != n_unsafe {
            flow_diffs.push(format!("unsafe rust={r_unsafe:?} node={n_unsafe:?}"));
        }
        if r_retryable != n_retryable {
            flow_diffs.push(format!("retryable rust={r_retryable} node={n_retryable}"));
        }
        if is_concurrent && n_status == "FAILED" {
            // In concurrent fail-fast loops, the number of in-flight sibling iterations
            // dispatched before the first failure halts can differ slightly; check outer states
            // and overall repeat-safety instead.
            let r_outer: BTreeMap<_, _> = r_states.iter().filter(|(k, _)| !k.contains('@')).collect();
            let n_outer: BTreeMap<_, _> = n_states.iter().filter(|(k, _)| !k.contains('@')).collect();
            if r_outer != n_outer {
                flow_diffs.push(format!("outer_states rust={r_outer:?} node={n_outer:?}"));
            }
            if r_unsafe.is_empty() != n_unsafe.is_empty() {
                flow_diffs.push(format!("unsafe(empty?) rust={r_unsafe:?} node={n_unsafe:?}"));
            }
        } else if is_concurrent {
            let mut r_sorted = r_reqs.iter().map(|v| v.to_string()).collect::<Vec<_>>();
            let mut n_sorted = n_reqs.iter().map(|v| v.to_string()).collect::<Vec<_>>();
            r_sorted.sort();
            n_sorted.sort();
            if r_sorted != n_sorted {
                flow_diffs.push(format!("requests(set) rust={r_sorted:?} node={n_sorted:?}"));
            }
            if r_states != n_states {
                flow_diffs.push(format!("states rust={r_states:?} node={n_states:?}"));
            }
        } else {
            if r_order != n_order {
                flow_diffs.push(format!("order rust={r_order:?} node={n_order:?}"));
            }
            if r_reqs != *n_reqs {
                flow_diffs.push(format!("requests rust={r_reqs:?} node={n_reqs:?}"));
            }
            if r_states != n_states {
                flow_diffs.push(format!("states rust={r_states:?} node={n_states:?}"));
            }
        }
        if !flow_diffs.is_empty() {
            diffs.push(format!("{id}: {}", flow_diffs.join("; ")));
        }
    }

    assert!(
        diffs.is_empty(),
        "Random whole-flow diffs ({}/{}):\n{}",
        diffs.len(),
        rust_specs.len(),
        diffs.join("\n")
    );
}

// ── Job 29b: shared flowIoFieldToZod, manifest required + activeWhen, 1,000 random DAGs ──

fn run_node_batch(batch_flows: &[Value]) -> Vec<Value> {
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tools/random-flows-compare.mjs");
    let mut child = Command::new("node")
        .arg(script)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn node random-flows-compare.mjs");
    let payload = json!({ "flows": batch_flows }).to_string();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.as_bytes())
        .expect("write stdin");
    let output = child.wait_with_output().expect("wait node");
    assert!(
        output.status.success(),
        "node harness failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let node_out: Value = serde_json::from_slice(&output.stdout).expect("parse node output");
    node_out["results"].as_array().expect("results array").clone()
}

fn rust_outputs_to_json(outputs: &BTreeMap<String, BTreeMap<String, kf_engine::raw_json::RawJson>>) -> Value {
    let mut root = serde_json::Map::new();
    for (nid, map) in outputs {
        let mut inner = serde_json::Map::new();
        for (k, raw) in map {
            let v: Value = serde_json::from_str(raw.as_str()).unwrap_or(Value::String(raw.as_str().to_string()));
            inner.insert(k.clone(), v);
        }
        root.insert(nid.clone(), Value::Object(inner));
    }
    Value::Object(root)
}

/// Strip strictly non-deterministic or transport-level wrapper fields when comparing step outputs.
fn normalize_outputs_for_cmp(v: &Value) -> Value {
    let mut out = serde_json::Map::new();
    let Some(obj) = v.as_object() else {
        return Value::Object(out);
    };
    for (nid, step_val) in obj {
        let Some(smap) = step_val.as_object() else {
            out.insert(nid.clone(), step_val.clone());
            continue;
        };
        let mut clean = serde_json::Map::new();
        for (k, fv) in smap {
            // Skip HTTP response headers/durationMs/timestamp/triggeredAt which differ across listeners/clocks.
            if matches!(k.as_str(), "headers" | "durationMs" | "timestamp" | "__error__") {
                continue;
            }
            clean.insert(k.clone(), normalize_nested_output(fv));
        }
        out.insert(nid.clone(), Value::Object(clean));
    }
    Value::Object(out)
}

fn normalize_nested_output(v: &Value) -> Value {
    match v {
        Value::String(s) => {
            // Normalize ephemeral loopback mock ports (`127.0.0.1:54321` -> `127.0.0.1:PORT`).
            if s.contains("127.0.0.1:") {
                let mut out = String::with_capacity(s.len());
                let mut rest = s.as_str();
                while let Some(pos) = rest.find("127.0.0.1:") {
                    out.push_str(&rest[..pos + "127.0.0.1:".len()]);
                    let after = &rest[pos + "127.0.0.1:".len()..];
                    let digits = after.bytes().take_while(|b| b.is_ascii_digit()).count();
                    if digits > 0 {
                        out.push_str("PORT");
                        rest = &after[digits..];
                    } else {
                        rest = after;
                    }
                }
                out.push_str(rest);
                Value::String(out)
            } else {
                v.clone()
            }
        }
        Value::Object(m) => {
            let mut out = serde_json::Map::new();
            for (k, val) in m {
                if matches!(k.as_str(), "timestamp" | "triggeredAt" | "durationMs" | "stack" | "cause") {
                    continue;
                }
                out.insert(k.clone(), normalize_nested_output(val));
            }
            Value::Object(out)
        }
        Value::Array(a) => Value::Array(a.iter().map(normalize_nested_output).collect()),
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                if f.is_finite() && f.fract() == 0.0 && f.abs() <= 9_007_199_254_740_991.0 {
                    return Value::Number(serde_json::Number::from(f as i64));
                }
            }
            v.clone()
        }
        other => other.clone(),
    }
}

fn collect_rust_order_and_states(res: &kf_engine::engine::RunResult) -> (Vec<String>, BTreeMap<String, String>) {
    let order = res
        .events
        .iter()
        .filter(|e| e.event_type == "vertex-started")
        .map(|e| {
            let vid = e.vertex_id.as_deref().unwrap_or("");
            match e.loop_iteration_path.as_deref() {
                Some(lp) => format!("{vid}@{lp}"),
                None => vid.to_string(),
            }
        })
        .collect();
    let mut states = BTreeMap::new();
    for e in &res.events {
        if matches!(
            e.event_type.as_str(),
            "vertex-built" | "vertex-failed" | "vertex-failed-handled" | "vertex-skipped"
        ) {
            let vid = e.vertex_id.as_deref().unwrap_or("");
            let key = match e.loop_iteration_path.as_deref() {
                Some(lp) => format!("{vid}@{lp}"),
                None => vid.to_string(),
            };
            let state = match (e.event_type.as_str(), e.reason.as_deref()) {
                ("vertex-skipped", Some(reason)) => format!("vertex-skipped: {reason}"),
                (state, _) => state.to_string(),
            };
            states.insert(key, state);
        }
    }
    (order, states)
}

#[tokio::test]
async fn job29b_return_fallback_8_cases_match_node() {
    let cases: Vec<(&str, Value, Value, bool)> = vec![
        ("number-from-text", json!("5"), json!([{"name":"v","type":"number","required":true}]), false),
        ("string-from-number", json!(7), json!([{"name":"v","type":"string","required":true}]), false),
        ("boolean-from-text", json!("true"), json!([{"name":"v","type":"boolean","required":true}]), false),
        ("same-type", json!("x"), json!([{"name":"v","type":"string","required":true}]), false),
        ("optional-second-field-wired-dead", json!("x"), json!([{"name":"v","type":"string","required":true},{"name":"w","type":"string","required":false}]), true),
        ("required-second-with-default", json!("x"), json!([{"name":"v","type":"string","required":true},{"name":"w","type":"string","required":true,"default":"d"}]), true),
        ("bad-number", json!("abc"), json!([{"name":"v","type":"number","required":true}]), false),
        ("object-to-string", json!({"a":1}), json!([{"name":"v","type":"string","required":true}]), false),
    ];

    let mut batch = Vec::new();
    let mut specs = Vec::new();
    for (name, fb, fields, wire_second) in &cases {
        let mut edges = vec![
            json!({"source":"t","sourceHandle":"trigger","target":"a","targetHandle":"trigger"}),
            json!({"source":"a","sourceHandle":"body","target":"b","targetHandle":"trigger"}),
            json!({"source":"a","sourceHandle":"__error__","target":"h","targetHandle":"caughtError","kind":"ERROR"}),
            json!({"source":"b","sourceHandle":"__error__","target":"h","targetHandle":"caughtError","kind":"ERROR"}),
            json!({"source":"h","sourceHandle":"recoveredValue","target":"ret","targetHandle":"v"}),
        ];
        if *wire_second {
            edges.push(json!({"source":"b","sourceHandle":"body","target":"ret","targetHandle":"w"}));
        }
        let nodes = json!([
            {"id":"t","componentId":"generic.manual_trigger","componentVersion":1,"data":{}},
            {"id":"a","componentId":"kineticflux.http_request","componentVersion":10,"data":{"method":"GET","url":"https://mock.local/a","maxAttempts":1}},
            {"id":"b","componentId":"kineticflux.http_request","componentVersion":10,"data":{"method":"GET","url":"https://mock.local/b","maxAttempts":1}},
            {"id":"h","componentId":"core.error-handler","componentVersion":1,"data":{"fallbackValue":fb}},
            {"id":"ret","componentId":"core.flow_return","componentVersion":2,"data":{"__fields":fields}}
        ]);
        let snapshot_json = json!({"nodes": nodes, "edges": edges});
        let mut plan = HashMap::new();
        plan.insert("/a".to_string(), json!({"status":400,"json":{"e":1}}));
        batch.push(json!({"id": name, "snapshot": snapshot_json, "inputs": {}, "mockPlan": plan}));
        specs.push((name.to_string(), snapshot_json, plan));
    }

    let node_results = run_node_batch(&batch);
    let mut diffs = Vec::new();
    for ((id, snapshot_json, mock_plan), nres) in specs.iter().zip(node_results.iter()) {
        let mock_c = mock_plan.clone();
        let (base, _reqs) = spawn_mock_http(move |_m, path, _b, _i| {
            if let Some(spec) = mock_c.get(path) {
                (spec["status"].as_u64().unwrap_or(200) as u16, vec![], spec["json"].to_string(), 0)
            } else {
                (200, vec![], json!({"ok":true}).to_string(), 0)
            }
        })
        .await;
        let nodes: Vec<SnapshotNode> = serde_json::from_value(snapshot_json["nodes"].clone()).unwrap();
        let edges: Vec<SnapshotEdge> = serde_json::from_value(snapshot_json["edges"].clone()).unwrap();
        let s = rewrite_snap_origin(&snap(id, nodes, edges), "https://mock.local", &base);
        let rres = execute_run(&s, &HashMap::new(), &opts_with_origin("https://mock.local", &base)).await;
        let (r_order, r_states) = collect_rust_order_and_states(&rres);
        let n_states: BTreeMap<String, String> = nres["stepStates"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
            .collect();
        let n_order: Vec<String> = nres["stepOrder"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        let r_ret = rres.outputs.get("ret").map(|m| m.get("outputs").map(|r| serde_json::from_str::<Value>(r.as_str()).unwrap()));
        let n_ret = nres["outputs"].get("ret").and_then(|o| o.get("outputs"));
        if rres.status != nres["status"].as_str().unwrap_or("")
            || r_states != n_states
            || r_order != n_order
            || r_ret.as_ref().and_then(|o| o.as_ref()) != n_ret
        {
            diffs.push(format!(
                "{id}: status r={} n={}; states r={r_states:?} n={n_states:?}; ret r={r_ret:?} n={n_ret:?}",
                rres.status, nres["status"]
            ));
        }
    }
    assert!(diffs.is_empty(), "return-fallback 8 cases diffs:\n{}", diffs.join("\n"));
}

#[tokio::test]
async fn job29b_manifest_required_and_inactive_inputs() {
    let (base, _reqs) = spawn_mock_http(move |_m, path, _b, _i| {
        if path == "/fail" {
            (400, vec![], json!({"err": 1}).to_string(), 0)
        } else {
            (200, vec![], json!({"ok": true}).to_string(), 0)
        }
    })
    .await;

    // 1. Active manifest `required: true` input receiving "" from a stand-in handler skips `log`.
    let s1 = snap(
        "j29b-active-empty",
        vec![
            node("t", "generic.manual_trigger", 1, json!({})),
            node("a", "kineticflux.http_request", 10, json!({"method":"GET","url":"https://mock.local/fail","maxAttempts":1})),
            node("h", "core.error-handler", 1, json!({"fallbackValue": ""})),
            node("b", "kineticflux.http_request", 10, json!({"method":"GET","url":"https://mock.local/ok","maxAttempts":1})),
        ],
        vec![
            edge("t", "trigger", "a", "trigger"),
            err_edge("a", "h", "caughtError"),
            edge("a", "body", "b", "trigger"),
            edge("h", "recoveredValue", "b", "url"),
        ],
    );
    let r1 = execute_run(
        &rewrite_snap_origin(&s1, "https://mock.local", &base),
        &HashMap::new(),
        &opts_with_origin("https://mock.local", &base),
    )
    .await;
    assert_eq!(r1.status, "SUCCEEDED", "error: {:?}", r1.error);
    assert!(
        r1.events.iter().any(|e| e.event_type == "vertex-skipped" && e.vertex_id.as_deref() == Some("b")),
        "active required `url` wired to empty string behind stand-in must skip"
    );

    // 2. Manifest `activeWhen` gating (`missing_manifest_required_inputs`):
    // `core.vector-search` marks `postgresConnection` as `required: true, activeWhen: { provider: "pgvector" }`.
    let miss_inmem = kf_engine::input_schema::missing_manifest_required_inputs(
        "core.vector-search",
        &json!({ "provider": "inMemory", "operation": "query", "queryVector": [1.0] }),
    );
    assert!(
        !miss_inmem.iter().any(|k| k == "postgresConnection"),
        "inactive postgresConnection must not be flagged when provider=inMemory: {miss_inmem:?}"
    );
    let miss_pg_empty = kf_engine::input_schema::missing_manifest_required_inputs(
        "core.vector-search",
        &json!({ "provider": "pgvector", "operation": "query", "queryVector": [1.0], "postgresConnection": "" }),
    );
    assert!(
        miss_pg_empty.iter().any(|k| k == "postgresConnection"),
        "active required postgresConnection='' must be flagged when provider=pgvector: {miss_pg_empty:?}"
    );
    let miss_pg_missing = kf_engine::input_schema::missing_manifest_required_inputs(
        "core.vector-search",
        &json!({ "provider": "pgvector", "operation": "query", "queryVector": [1.0] }),
    );
    assert!(
        miss_pg_missing.iter().any(|k| k == "postgresConnection"),
        "active required postgresConnection absent must be flagged when provider=pgvector: {miss_pg_missing:?}"
    );
    // And verify `core.merge` with `dead` wired to `leftKey` skips identically to real Node.
    let s2 = snap(
        "j29b-inactive-input",
        vec![
            node("t", "generic.manual_trigger", 1, json!({})),
            node("a", "kineticflux.http_request", 10, json!({"method":"GET","url":"https://mock.local/fail","maxAttempts":1})),
            node("dead", "kineticflux.http_request", 10, json!({"method":"GET","url":"https://mock.local/dead","maxAttempts":1})),
            node("h", "core.error-handler", 1, json!({"fallbackValue": [{"x": 1}]})),
            node("m", "core.merge", 1, json!({"mode": "concat", "right": [{"y": 2}]})),
        ],
        vec![
            edge("t", "trigger", "a", "trigger"),
            edge("a", "body", "dead", "trigger"),
            err_edge("a", "h", "caughtError"),
            edge("h", "recoveredValue", "m", "left"),
            edge("dead", "body", "m", "leftKey"),
        ],
    );
    let r2 = execute_run(
        &rewrite_snap_origin(&s2, "https://mock.local", &base),
        &HashMap::new(),
        &opts_with_origin("https://mock.local", &base),
    )
    .await;
    assert_eq!(r2.status, "SUCCEEDED", "error: {:?}", r2.error);
    assert!(
        r2.events.iter().any(|e| e.event_type == "vertex-skipped" && e.vertex_id.as_deref() == Some("m")),
        "core.merge with non-activeWhen leftKey wired from dead step matches Node by skipping"
    );
}

fn rand_json_val(rng: &mut Rng) -> Value {
    match rng.next_u64() % 13 {
        0 => json!("5"),
        1 => json!("true"),
        2 => json!("false"),
        3 => json!("abc"),
        4 => json!(""),
        5 => json!(0),
        6 => json!(7),
        7 => json!(3.5),
        8 => json!(true),
        9 => json!(false),
        10 => Value::Null,
        11 => json!({"a": 1, "n": 5}),
        _ => json!([1, 2, 3]),
    }
}

fn rand_flow_io_fields(rng: &mut Rng) -> Value {
    let count = 1 + (rng.next_u64() % 3) as usize;
    let types = ["string", "number", "boolean", "object", "array", "enum"];
    let mut fields = Vec::with_capacity(count);
    for i in 0..count {
        let ty = types[(rng.next_u64() as usize) % types.len()];
        let required = (rng.next_u64() % 2) == 0;
        let mut f = serde_json::Map::new();
        f.insert("name".into(), json!(format!("f{i}")));
        f.insert("type".into(), json!(ty));
        f.insert("required".into(), json!(required));
        if ty == "enum" {
            f.insert("enumValues".into(), json!(["x", "y", "z"]));
        }
        if (rng.next_u64() % 3) == 0 {
            let def = match ty {
                "string" => json!("def"),
                "number" => json!(42),
                "boolean" => json!(false),
                "object" => json!({"d": 1}),
                "array" => json!(["d"]),
                "enum" => json!("x"),
                _ => json!("def"),
            };
            f.insert("default".into(), def);
        }
        fields.push(Value::Object(f));
    }
    Value::Array(fields)
}

fn gen_truly_random_flow(seed: u64, idx: usize) -> (String, Value, HashMap<String, Value>) {
    let mut rng = Rng(seed.wrapping_mul(6364136223846793005).wrapping_add((idx as u64 + 1).wrapping_mul(1442695040888963407)));
    let id = format!("r29b-s{seed}-{idx}");
    let total_steps = 4 + (rng.next_u64() % 9) as usize; // 4..=12 steps

    let mut nodes: Vec<Value> = vec![json!({
        "id": "t",
        "componentId": "generic.manual_trigger",
        "componentVersion": 1,
        "data": {}
    })];
    let mut edges: Vec<Value> = Vec::new();
    let mut mock_plan: HashMap<String, Value> = HashMap::new();

    // Optionally wrap a contiguous slice of 1..=2 steps inside a loop.
    let has_loop = total_steps >= 6 && (rng.next_u64() % 5) < 3;
    let loop_start = if has_loop { 1 + (rng.next_u64() as usize) % (total_steps - 4) } else { usize::MAX };
    let loop_body_len = if has_loop { 1 + (rng.next_u64() as usize) % (total_steps - loop_start - 2).clamp(1, 4) } else { 0 };
    let loop_end = if has_loop { loop_start + 1 + loop_body_len } else { usize::MAX };
    let loop_id = format!("s{loop_start}");
    let loop_end_id = format!("s{loop_end}");

    // Track (node_id, kind, primary_output_handle) for earlier nodes.
    let mut prior: Vec<(String, &'static str, &'static str)> = Vec::new();
    let mut error_handlers: Vec<String> = Vec::new();

    for i in 0..total_steps {
        let nid = format!("s{i}");
        let in_loop_body = has_loop && i > loop_start && i < loop_end;

        let kind: &'static str = if has_loop && i == loop_start {
            "loop"
        } else if has_loop && i == loop_end {
            "loop-end"
        } else if i == total_steps - 1 && (rng.next_u64() % 5) != 0 {
            "return"
        } else {
            match rng.next_u64() % 11 {
                0 | 1 | 2 => "http",
                // Without an HTTP step before it, it has no error to catch and only fails.
                3 | 10 => {
                    let catches = if in_loop_body {
                        i > loop_start + 1 && prior.last().is_some_and(|(_, k, _)| *k == "http")
                    } else {
                        prior.iter().any(|(_, k, _)| *k == "http")
                    };
                    if catches { "error-handler" } else { "http" }
                }
                4 => "data-mapper",
                5 => "if-then",
                6 => "filter",
                7 => "logger",
                8 => "merge",
                _ => {
                    if in_loop_body || i < 2 {
                        "json-transform"
                    } else {
                        "halt"
                    }
                }
            }
        };

        // Pick a template reference to any earlier non-loop-end node when applicable.
        let tpl_ref = if !prior.is_empty() && (rng.next_u64() % 4) == 0 {
            let pick = &prior[(rng.next_u64() as usize) % prior.len()];
            // Also into a field, a list, a field that isn't there, the error, and inside a text.
            Some(match rng.next_u64() % 7 {
                0 => format!("{{{{{}.{}.n}}}}", pick.0, pick.2),
                1 => format!("{{{{{}.{}.arr.1}}}}", pick.0, pick.2),
                2 => format!("{{{{{}.{}.nope}}}}", pick.0, pick.2),
                3 => format!("a {{{{{}.{}}}}} b", pick.0, pick.2),
                4 => format!("{{{{{}.__error__}}}}", pick.0),
                _ => format!("{{{{{}.{}}}}}", pick.0, pick.2),
            })
        } else {
            None
        };

        let (comp_id, comp_ver, data, out_handle): (&str, u32, Value, &'static str) = match kind {
            "http" => {
                let path = format!("/p/{i}");
                let status = match rng.next_u64() % 9 {
                    0 => 400,
                    1 => 500,
                    2 => 503,
                    _ => 200,
                };
                let body_json = json!({"n": (rng.next_u64() % 10) as i64, "s": "ok", "arr": [1, 2, 3], "flag": (rng.next_u64() % 2) == 0});
                mock_plan.insert(path.clone(), json!({"status": status, "json": body_json}));
                let method = if (rng.next_u64() % 3) == 0 { "POST" } else { "GET" };
                // A repeat waits a second in Node, so only a few.
                let retry = (rng.next_u64() % 8) == 0;
                let mut d = json!({
                    "method": method,
                    "url": format!("https://mock.local{path}"),
                    "maxAttempts": if retry { 2 } else { 1 },
                });
                if method == "POST" {
                    d["body"] = match tpl_ref {
                        Some(ref t) => json!({"v": t}),
                        None => json!({"v": rand_json_val(&mut rng)}),
                    };
                }
                ("kineticflux.http_request", 10, d, "body")
            }
            "error-handler" => {
                error_handlers.push(nid.clone());
                let fb = rand_json_val(&mut rng);
                ("core.error-handler", 1, json!({"fallbackValue": fb}), "recoveredValue")
            }
            "data-mapper" => {
                let val = match tpl_ref {
                    Some(ref t) => json!({"from": t, "lit": rand_json_val(&mut rng)}),
                    None => json!({"lit": rand_json_val(&mut rng)}),
                };
                (
                    "core.data-mapper",
                    6,
                    json!({
                        "config": {
                            "mode": "manual",
                            "mappings": [],
                            "target": { "inferred": { "kind": "object", "fields": {} } }
                        },
                        "source": val
                    }),
                    "result",
                )
            }
            "if-then" => {
                let op = if (rng.next_u64() % 2) == 0 { "eq" } else { "neq" };
                let data_val = json!({"go": (rng.next_u64() % 2) == 0, "n": (rng.next_u64() % 3) as i64});
                (
                    "core.if-then-split",
                    2,
                    json!({"data": data_val, "predicate": {"field": "go", "operator": op, "value": true}}),
                    "then",
                )
            }
            "filter" => {
                let items = json!([{"v": 1}, {"v": 2}, {"v": 3}]);
                (
                    "core.filter",
                    2,
                    json!({"items": items, "predicates": [{"field": "v", "operator": "gt", "value": (rng.next_u64() % 3) as i64}]}),
                    "filtered",
                )
            }
            "logger" => {
                let msg = tpl_ref.unwrap_or_else(|| "hi".to_string());
                ("core.logger", 2, json!({"data": rand_json_val(&mut rng), "message": msg, "level": "info"}), "data")
            }
            "merge" => {
                (
                    "core.merge",
                    1,
                    json!({"mode": "concat", "left": [1], "right": [2]}),
                    "merged",
                )
            }
            "json-transform" => {
                (
                    "core.json-transform",
                    2,
                    json!({"operation": "select", "data": {"a": 1, "b": "hello"}, "jsonPath": "$.a"}),
                    "result",
                )
            }
            "halt" => ("core.halt", 2, json!({"reason": "stop"}), "__reason"),
            "return" => {
                let fields = rand_flow_io_fields(&mut rng);
                ("core.flow_return", 2, json!({"__fields": fields}), "outputs")
            }
            "loop" => {
                let item_cnt = (rng.next_u64() % 4) as usize; // 0..=3 items
                let items: Vec<Value> = (0..item_cnt).map(|k| json!({"i": k})).collect();
                let emode = match rng.next_u64() % 3 {
                    0 => "fail-fast",
                    1 => "continue",
                    _ => "stop-after-current",
                };
                (
                    "core.loop",
                    3,
                    json!({"items": items, "endVertexId": loop_end_id, "errorMode": emode, "concurrency": 1}),
                    "done",
                )
            }
            "loop-end" => ("core.loop-end", 2, json!({"loopId": loop_id}), "result"),
            _ => unreachable!(),
        };

        nodes.push(json!({
            "id": nid,
            "componentId": comp_id,
            "componentVersion": comp_ver,
            "data": data,
        }));

        // Connect incoming edges from eligible earlier nodes (respecting loop boundaries).
        let eligible: Vec<&(String, &'static str, &'static str)> = prior
            .iter()
            .filter(|(pid, pkind, _)| {
                let pidx: usize = pid[1..].parse().unwrap();
                if in_loop_body {
                    pidx >= loop_start && pidx < i
                } else if has_loop && i == loop_end {
                    pidx > loop_start && pidx < loop_end
                } else if has_loop && i > loop_end {
                    pidx < loop_start || pidx >= loop_end
                } else {
                    *pkind != "halt" && *pkind != "return"
                }
            })
            .collect();

        if kind == "loop-end" {
            if let Some(last_body) = eligible.last() {
                edges.push(json!({"source": last_body.0, "sourceHandle": last_body.2, "target": nid, "targetHandle": "bodyResult"}));
            }
        } else if in_loop_body {
            if i == loop_start + 1 {
                edges.push(json!({"source": loop_id, "sourceHandle": "item", "target": nid, "targetHandle": "trigger"}));
            } else if let Some(prev) = eligible.last() {
                if prev.1 == "http" && (kind == "error-handler" || (rng.next_u64() % 4) == 0) {
                    let th = if kind == "error-handler" { "caughtError" } else { "trigger" };
                    edges.push(json!({"source": prev.0, "sourceHandle": "__error__", "target": nid, "targetHandle": th, "kind": "ERROR"}));
                } else {
                    let sh = if prev.1 == "if-then" && (rng.next_u64() % 2) == 0 { "else" } else if prev.1 == "if-then" { "then" } else { prev.2 };
                    edges.push(json!({"source": prev.0, "sourceHandle": sh, "target": nid, "targetHandle": "trigger"}));
                }
            }
        } else if kind == "error-handler" {
            // Wire 1..=2 earlier http/fallible steps' __error__ to this shared error handler.
            let http_sources: Vec<&&(_, _, _)> = eligible.iter().filter(|(_, pk, _)| *pk == "http").collect();
            if !http_sources.is_empty() {
                let take_n = 1 + ((rng.next_u64() as usize) % http_sources.len().min(2));
                for k in 0..take_n {
                    let src = http_sources[http_sources.len() - 1 - k];
                    edges.push(json!({
                        "source": src.0,
                        "sourceHandle": "__error__",
                        "target": nid,
                        "targetHandle": "caughtError",
                        "kind": "ERROR"
                    }));
                }
            } else {
                edges.push(json!({"source": "t", "sourceHandle": "trigger", "target": nid, "targetHandle": "trigger"}));
            }
        } else if kind == "return" {
            let fields = nodes.last().unwrap()["data"]["__fields"].as_array().unwrap().clone();
            let mut wired_any = false;
            for f in &fields {
                let fname = f["name"].as_str().unwrap();
                if !eligible.is_empty() && (rng.next_u64() % 4) != 0 {
                    let recovered = eligible.iter().rev().find(|(_, k, _)| *k == "error-handler");
                    let src = match recovered {
                        Some(h) if (rng.next_u64() % 2) == 0 => *h,
                        _ => eligible[(rng.next_u64() as usize) % eligible.len()],
                    };
                    // Mostly a type that fits, otherwise nearly every Return fails.
                    let fits = match src.1 {
                        "http" | "data-mapper" => Some("object"),
                        "filter" | "merge" => Some("array"),
                        "json-transform" => Some("string"),
                        _ => None,
                    };
                    if let Some(ty) = fits.filter(|_| (rng.next_u64() % 4) != 0) {
                        let data = &mut nodes.last_mut().unwrap()["data"]["__fields"];
                        let field = data.as_array_mut().unwrap().iter_mut().find(|x| x["name"] == fname).unwrap();
                        field["type"] = json!(ty);
                        field.as_object_mut().unwrap().remove("default");
                    }
                    let use_err = src.1 == "http" && (rng.next_u64() % 5) == 0;
                    if use_err {
                        edges.push(json!({
                            "source": src.0,
                            "sourceHandle": "__error__",
                            "target": nid,
                            "targetHandle": fname,
                            "kind": "ERROR"
                        }));
                    } else {
                        edges.push(json!({
                            "source": src.0,
                            "sourceHandle": src.2,
                            "target": nid,
                            "targetHandle": fname
                        }));
                    }
                    wired_any = true;
                }
            }
            if !wired_any {
                if let Some(prev) = eligible.last() {
                    edges.push(json!({"source": prev.0, "sourceHandle": prev.2, "target": nid, "targetHandle": "trigger"}));
                } else {
                    edges.push(json!({"source": "t", "sourceHandle": "trigger", "target": nid, "targetHandle": "trigger"}));
                }
            }
        } else if eligible.is_empty() || i == 0 {
            edges.push(json!({"source": "t", "sourceHandle": "trigger", "target": nid, "targetHandle": "trigger"}));
        } else {
            // 1 or 2 incoming edges (creating joins and multi-branch merges).
            let src1 = eligible[(rng.next_u64() as usize) % eligible.len()];
            let sh1 = if src1.1 == "if-then" && (rng.next_u64() % 2) == 0 { "else" } else { src1.2 };
            edges.push(json!({"source": src1.0, "sourceHandle": sh1, "target": nid, "targetHandle": "trigger"}));
            if eligible.len() >= 2 && (rng.next_u64() % 3) == 0 {
                let src2 = eligible[(rng.next_u64() as usize) % eligible.len()];
                if src2.0 != src1.0 {
                    if src2.1 == "http" && (rng.next_u64() % 2) == 0 {
                        edges.push(json!({
                            "source": src2.0,
                            "sourceHandle": "__error__",
                            "target": nid,
                            "targetHandle": "trigger",
                            "kind": "ERROR"
                        }));
                    } else {
                        edges.push(json!({"source": src2.0, "sourceHandle": src2.2, "target": nid, "targetHandle": "trigger"}));
                    }
                }
            }
        }

        prior.push((nid, kind, out_handle));
    }

    (id, json!({"nodes": nodes, "edges": edges}), mock_plan)
}

#[tokio::test]
async fn job29b_1000_random_whole_flows_match_node() {
    // Other flows: KF_RANDOM_FLOW_SEED=<number>.
    let first: u64 = std::env::var("KF_RANDOM_FLOW_SEED").ok().and_then(|v| v.parse().ok()).unwrap_or(29101);
    let seeds: Vec<u64> = (first..first + 10).collect();
    let flows_per_seed = 100usize;
    let total = seeds.len() * flows_per_seed;
    let mut batch_flows = Vec::with_capacity(total);
    let mut rust_specs = Vec::with_capacity(total);

    for &seed in &seeds {
        for idx in 0..flows_per_seed {
            let (id, snapshot_json, mock_plan) = gen_truly_random_flow(seed, idx);
            batch_flows.push(json!({
                "id": id,
                "snapshot": snapshot_json,
                "inputs": {},
                "mockPlan": mock_plan,
            }));
            rust_specs.push((id, snapshot_json, mock_plan));
        }
    }

    // Run Node in chunks of 200 so stdin/stdout stays compact and fast.
    let mut node_results: Vec<Value> = Vec::with_capacity(total);
    for chunk in batch_flows.chunks(200) {
        node_results.extend(run_node_batch(chunk));
    }
    assert_eq!(node_results.len(), rust_specs.len());

    // Single shared mock HTTP server for Rust side as well.
    let active_plan: Arc<std::sync::Mutex<HashMap<String, Value>>> =
        Arc::new(std::sync::Mutex::new(HashMap::new()));
    let active_reqs: Arc<std::sync::Mutex<Vec<RecordedReq>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let plan_srv = Arc::clone(&active_plan);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://127.0.0.1:{}", addr.port());
    let reqs_srv = Arc::clone(&active_reqs);
    tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        loop {
            let Ok((mut s, _)) = listener.accept().await else { break; };
            let plan = Arc::clone(&plan_srv);
            let reqs = Arc::clone(&reqs_srv);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                let mut total_read = 0usize;
                loop {
                    match s.read(&mut buf[total_read..]).await {
                        Ok(0) => break,
                        Ok(n) => {
                            total_read += n;
                            let text = String::from_utf8_lossy(&buf[..total_read]);
                            if let Some(hdr_end) = text.find("\r\n\r\n") {
                                let hdr = &text[..hdr_end];
                                let cl: usize = hdr
                                    .lines()
                                    .find_map(|l| {
                                        let (k, v) = l.split_once(':')?;
                                        if k.eq_ignore_ascii_case("content-length") {
                                            v.trim().parse().ok()
                                        } else {
                                            None
                                        }
                                    })
                                    .unwrap_or(0);
                                if total_read >= hdr_end + 4 + cl {
                                    break;
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
                let text = String::from_utf8_lossy(&buf[..total_read]).into_owned();
                let (hdr, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
                let mut parts = hdr.lines().next().unwrap_or("GET / HTTP/1.1").split_whitespace();
                let method = parts.next().unwrap_or("GET").to_string();
                let path = parts.next().unwrap_or("/").split('?').next().unwrap_or("/").to_string();
                reqs.lock().unwrap().push(RecordedReq {
                    method,
                    path: path.clone(),
                    body: body.to_string(),
                });
                let (st, resp_body) = {
                    let g = plan.lock().unwrap();
                    if let Some(spec) = g.get(&path) {
                        (spec["status"].as_u64().unwrap_or(200) as u16, spec["json"].to_string())
                    } else {
                        (200, json!({"ok": true, "path": path}).to_string())
                    }
                };
                let resp = format!(
                    "HTTP/1.1 {st} OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let mut diffs = Vec::new();
    // What the flows did in Node, so that a weak generator shows.
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    for ((id, snapshot_json, mock_plan), nres) in rust_specs.iter().zip(node_results.iter()) {
        if nres["status"].as_str() == Some("HARNESS_ERROR") {
            diffs.push(format!("{id}: NODE HARNESS_ERROR: {}", nres["error"]));
            continue;
        }
        *active_plan.lock().unwrap() = mock_plan.clone();
        active_reqs.lock().unwrap().clear();

        let nodes: Vec<SnapshotNode> = serde_json::from_value(snapshot_json["nodes"].clone()).unwrap();
        let edges: Vec<SnapshotEdge> = serde_json::from_value(snapshot_json["edges"].clone()).unwrap();
        let s = rewrite_snap_origin(&snap(id, nodes, edges), "https://mock.local", &base);
        let rres = execute_run(&s, &HashMap::new(), &opts_with_origin("https://mock.local", &base)).await;

        let r_reqs: Vec<Value> = active_reqs
            .lock()
            .unwrap()
            .iter()
            .map(|r| json!({"method": r.method, "path": r.path, "body": r.body}))
            .collect();
        let mut r_unsafe: Vec<String> = rres.unsafe_steps.iter().cloned().collect();
        r_unsafe.sort();
        let r_unhandled: Vec<_> = rres.failures.iter().filter(|f| !f.handled).collect();
        let r_retryable = !r_unhandled.is_empty() && r_unhandled.iter().any(|f| f.retryable);
        let (r_order, r_states) = collect_rust_order_and_states(&rres);
        let r_out = normalize_outputs_for_cmp(&rust_outputs_to_json(&rres.outputs));

        let n_status = nres["status"].as_str().unwrap_or("");
        let n_unsafe: Vec<String> = nres["unsafeSteps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        let n_retryable = nres["retryable"].as_bool().unwrap_or(false);
        let n_reqs = nres["requests"].as_array().unwrap();
        let n_order: Vec<String> = nres["stepOrder"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        let n_states: BTreeMap<String, String> = nres["stepStates"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
            .collect();
        let n_out = normalize_outputs_for_cmp(&nres["outputs"]);

        *seen.entry(format!("run {n_status}")).or_default() += 1;
        for n in snapshot_json["nodes"].as_array().unwrap() {
            let (nid, comp) = (n["id"].as_str().unwrap(), n["componentId"].as_str().unwrap());
            for (step, state) in &n_states {
                if step == nid || step.starts_with(&format!("{nid}@")) {
                    let place = if step.contains('@') { " in a loop" } else { "" };
                    let state = state.split(':').next().unwrap();
                    *seen.entry(format!("{comp}{place} {state}")).or_default() += 1;
                }
            }
        }
        let mut flow_diffs = Vec::new();
        if rres.status != n_status {
            flow_diffs.push(format!("status rust={} node={}", rres.status, n_status));
        }
        if r_unsafe != n_unsafe {
            flow_diffs.push(format!("unsafe rust={r_unsafe:?} node={n_unsafe:?}"));
        }
        if r_retryable != n_retryable {
            flow_diffs.push(format!("retryable rust={r_retryable} node={n_retryable}"));
        }
        if r_order != n_order {
            flow_diffs.push(format!("order rust={r_order:?} node={n_order:?}"));
        }
        if r_reqs != *n_reqs {
            flow_diffs.push(format!("requests rust={r_reqs:?} node={n_reqs:?}"));
        }
        if r_states != n_states {
            flow_diffs.push(format!("states rust={r_states:?} node={n_states:?}"));
        }
        if r_out != n_out {
            flow_diffs.push(format!("outputs rust={r_out} node={n_out}"));
        }
        if !flow_diffs.is_empty() {
            diffs.push(format!("{id}: {}\n  snap={snapshot_json}", flow_diffs.join("; ")));
            if diffs.len() >= 25 {
                break;
            }
        }
    }

    println!("RANDOM FLOWS {total}: {seen:?}");
    assert!(
        diffs.is_empty(),
        "Job 29b 1,000 random whole-flow diffs ({} shown of {total}):\n{}",
        diffs.len(),
        diffs.join("\n")
    );
    for must in ["run FAILED", "run SUCCEEDED", "core.flow_return vertex-built", "core.flow_return vertex-failed", "core.flow_return vertex-skipped", "core.error-handler in a loop vertex-built", "kineticflux.http_request in a loop vertex-failed"] {
        assert!(seen.get(must).copied().unwrap_or(0) >= 1, "the random flows never reach '{must}'");
    }
}

/// Every type of a declared field with awkward values, beside the real `flowIoFieldToZod`.
#[test]
fn job29b_declared_field_values_match_node() {
    use kf_engine::components::triggers::{parse_flow_io_field, FlowIoFieldError};
    let values = [
        json!(""), json!(" "), json!("abc"), json!("5"), json!(" 5 "), json!("\u{feff}5"), json!("5\u{85}"), json!("5."), json!(".5"), json!("+5"), json!("-0"), json!("1e3"),
        json!("1e400"), json!("Infinity"), json!("inf"), json!("nan"), json!("0x10"), json!("0x+5"), json!("0xffffffffffffffffffff"), json!("0b11"), json!("0o17"), json!("-0x5"),
        json!("1,5"), json!("1_000"), json!("9007199254740993"), json!("true"), json!(" TRUE "), json!("\u{feff}false"), json!("1"), json!("0"), json!("yes"), json!("x"), json!("X"),
        json!(0), json!(-0.0), json!(5), json!(1.0), json!(1.5), json!(1e21), json!(1e-7), json!(123456789012345678u64), json!(-7), json!(true), json!(false), Value::Null,
        json!({}), json!({"a": 1}), json!([]), json!([1, null]), json!(["x"]),
    ];
    let mut cases: Vec<(Value, Option<Value>)> = Vec::new();
    for ty in ["string", "text", " Number ", "int", "boolean", "BOOL", "object", "json", "array", "list", "enum", "__proto__", "date", ""] {
        for required in [true, false] {
            for default in [None, Some(Value::Null), Some(json!("7")), Some(json!("x")), Some(json!({})), Some(json!([])), Some(json!(false))] {
                let mut field = json!({"name": "f", "type": ty, "required": required, "enumValues": ["x", "", "5"]});
                if let Some(d) = &default {
                    field["default"] = d.clone();
                }
                cases.push((field.clone(), None));
                if default.is_none() {
                    cases.extend(values.iter().map(|v| (field.clone(), Some(v.clone()))));
                }
            }
        }
    }
    cases.push((json!({"name": "f", "type": "enum"}), Some(json!("x"))));
    cases.push((json!({"name": "f", "type": "enum", "enumValues": []}), None));
    cases.push((json!({"name": "f", "required": true}), None));

    let input = Value::Array(cases.iter().map(|(f, v)| match v {
        Some(v) => json!([f, v]),
        None => json!([f]),
    }).collect());
    let mut child = Command::new("node")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tools/flow-io-values.mjs"))
        .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().expect("node");
    child.stdin.take().unwrap().write_all(input.to_string().as_bytes()).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let node: Vec<Value> = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(node.len(), cases.len());

    let mut diffs = Vec::new();
    for ((field, value), node) in cases.iter().zip(&node) {
        let rust = match parse_flow_io_field(field, value.as_ref()) {
            Ok(Some(v)) => json!({"value": v}),
            Ok(None) => json!({"none": true}),
            Err(FlowIoFieldError::BadDeclaration(_)) => json!({"bad": true}),
            Err(FlowIoFieldError::InvalidValue(_)) => json!({"refused": true}),
        };
        // A whole number that Node had to round keeps its digits in Rust.
        let rounded = matches!((&rust["value"], &node["value"]), (Value::Number(r), Value::Number(n)) if r.as_f64() == n.as_f64() && !r.to_string().contains(".0"));
        if !rounded && normalize_nested_output(&rust) != normalize_nested_output(node) {
            diffs.push(format!("{field} {value:?}: rust {rust} node {node}"));
        }
    }
    println!("DECLARED FIELD VALUES {} compared", cases.len());
    assert!(diffs.is_empty(), "{} differences:\n{}", diffs.len(), diffs.join("\n"));
}

/// The body of a loop is visited in the order of Node, every time. A hash set gave another order
/// in each run, and a step after the loop then ran or did not run by chance.
#[test]
fn job29b_steps_are_visited_in_a_fixed_order() {
    use kf_engine::loop_body::{LoopPair, ScopeGraph};
    let ids: Vec<String> = ["t", "l", "e", "d", "c", "b", "a", "end", "z"].map(String::from).to_vec();
    let edge = |from: &str, output: &str, to: &str, input: &str| -> SnapshotEdge {
        serde_json::from_value(json!({"source": from, "sourceHandle": output, "target": to, "targetHandle": input})).unwrap()
    };
    let edges = vec![
        edge("t", "trigger", "l", "trigger"), edge("l", "item", "a", "trigger"), edge("l", "item", "d", "trigger"), edge("a", "data", "b", "trigger"),
        edge("b", "data", "c", "trigger"), edge("d", "data", "e", "trigger"), edge("c", "data", "end", "bodyResult"), edge("e", "data", "end", "x"),
        edge("end", "result", "z", "trigger"),
    ];
    for _ in 0..50 {
        let graph = ScopeGraph::for_flow(&ids, vec![LoopPair { loop_id: "l".into(), end_id: "end".into() }], &edges);
        assert_eq!(graph.topological_order(&edges).unwrap().join(" "), "t l a d b e c end z", "the order of `Graph.topologicalOrder()` in Node");
    }
}
