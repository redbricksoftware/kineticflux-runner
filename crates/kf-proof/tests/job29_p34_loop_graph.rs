//! Job 29 points 3 & 4 (plus cycle detection from point 8) verification:
//! - Case 3 (`tools/engine-trial.rs`): step fed from a loop body AND from outside runs
//!   outside (e.g. `/alert` called when outer step `a` fails).
//! - Case 3b: both outer step `a` and loop item 1 fail -> `/alert` runs once outside
//!   and once inside item 1, NOT for item 0.
//! - Case 3c: late error handler inside a loop body runs late once when loop has 0 items.
//! - Case 3d: step fed by two loops runs once per item of each with distinct `L<sha12>.<path>`
//!   `loop_iteration_path` idempotency keys.
//! - Case 4 (`tools/engine-trial.rs`): outside step needed by a loop body runs BEFORE the loop,
//!   and body requests receive its output payload.
//! - Case 4b: outside step needed only by an INNER loop's body runs BEFORE the OUTER loop.
//! - Case 4c: both case 3 and case 4 pass with `parallel_branches: true`.
//! - Cycle detection: outer cycle and in-body cycle fail loudly with `ENGINE_CYCLE_DETECTED`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use kf_engine::engine::{execute_run, EngineOptions, RunSnapshot, SnapshotEdge, SnapshotNode};
use kf_engine::runtime_services::{CredentialResolver, ResolvedConnectorCreds};

#[derive(Clone, Debug)]
struct CapturedReq {
    path: String,
    headers: HashMap<String, String>,
    body: String,
}

#[derive(Clone)]
struct MockReply {
    status: u16,
    body: String,
}

impl MockReply {
    fn json(status: u16, val: Value) -> Self {
        Self {
            status,
            body: val.to_string(),
        }
    }
}

async fn spawn_mock<F>(handler: F) -> (String, Arc<Mutex<Vec<CapturedReq>>>)
where
    F: Fn(&CapturedReq) -> MockReply + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let origin = format!("http://127.0.0.1:{port}");
    let log = Arc::new(Mutex::new(Vec::<CapturedReq>::new()));
    let log_c = Arc::clone(&log);
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let log_i = Arc::clone(&log_c);
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let mut buf = Vec::with_capacity(4096);
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    let Ok(n) = sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
                let mut lines = head.split("\r\n");
                let req_line = lines.next().unwrap_or("");
                let path = req_line.split_whitespace().nth(1).unwrap_or("/").to_string();
                let mut headers = HashMap::new();
                let mut content_len = 0usize;
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        let kl = k.trim().to_ascii_lowercase();
                        let vt = v.trim().to_string();
                        if kl == "content-length" {
                            content_len = vt.parse::<usize>().unwrap_or(0);
                        }
                        headers.insert(kl, vt);
                    }
                }
                let body_start = header_end + 4;
                while buf.len() < body_start + content_len {
                    let Ok(n) = sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let body = String::from_utf8_lossy(
                    &buf[body_start..(body_start + content_len).min(buf.len())],
                )
                .to_string();
                let req = CapturedReq {
                    path,
                    headers,
                    body,
                };
                log_i.lock().unwrap().push(req.clone());
                let reply = h(&req);
                let resp = format!(
                    "HTTP/1.1 {} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    reply.status,
                    reply.body.len(),
                    reply.body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (origin, log)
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

fn http(id: &str, origin: &str, method: &str, path: &str, body: Option<Value>) -> SnapshotNode {
    let mut data = json!({
        "method": method,
        "url": format!("{origin}/{path}"),
        "maxAttempts": 1
    });
    if let Some(b) = body {
        data["bodyType"] = json!("json");
        data["body"] = b;
    }
    SnapshotNode {
        id: id.to_string(),
        component_id: "kineticflux.http_request".to_string(),
        component_version: json!(10),
        data,
    }
}

fn loop_node(id: &str, end_id: &str, error_mode: &str) -> SnapshotNode {
    SnapshotNode {
        id: id.to_string(),
        component_id: "core.loop".to_string(),
        component_version: json!(3),
        data: json!({
            "itemsPath": "",
            "errorMode": error_mode,
            "endVertexId": end_id,
            "concurrency": 1
        }),
    }
}

fn loop_end(id: &str, loop_id: &str) -> SnapshotNode {
    SnapshotNode {
        id: id.to_string(),
        component_id: "core.loop-end".to_string(),
        component_version: json!(2),
        data: json!({ "loopId": loop_id }),
    }
}

fn edge(from: &str, out: &str, to: &str, inp: &str, is_err: bool) -> SnapshotEdge {
    SnapshotEdge {
        source: from.to_string(),
        source_handle: out.to_string(),
        target: to.to_string(),
        target_handle: inp.to_string(),
        kind: if is_err { Some("ERROR".to_string()) } else { None },
    }
}

fn base_opts(parallel_branches: bool) -> EngineOptions {
    EngineOptions {
        allow_insecure_http: true,
        allow_private_ips: true,
        collect_events: true,
        parallel_branches,
        ..Default::default()
    }
}

struct MockPayPal;

#[async_trait]
impl CredentialResolver for MockPayPal {
    async fn resolve(
        &self,
        _id: &str,
        _flow_run_id: &str,
    ) -> Result<ResolvedConnectorCreds, kf_engine::runtime_services::CredentialError> {
        Ok(ResolvedConnectorCreds {
            vendor: Some("paypal".to_string()),
            auth_type: "PAYPAL_OAUTH2".to_string(),
            creds: json!({"environment": "sandbox", "clientId": "pp", "accessToken": "pp_tok"}),
        })
    }
}

// ── Case 3: Step fed from a loop body AND from outside runs outside ──────────

#[tokio::test]
async fn job29_3_error_handler_fed_from_loop_body_and_outside() {
    for par in [false, true] {
        let (origin, log) = spawn_mock(|req| {
            if req.path == "/bad" {
                MockReply::json(400, json!({"e": 1}))
            } else if req.path == "/fine" {
                MockReply::json(200, json!(["ok1", "ok2"]))
            } else {
                MockReply::json(200, json!({"ok": true}))
            }
        })
        .await;

        let s = snap(
            "r-j29-3",
            vec![
                http("a", &origin, "GET", "bad", None),
                http("src", &origin, "GET", "fine", None),
                loop_node("l1", "le1", "fail-fast"),
                http("h", &origin, "GET", "in-{{$loop.item}}", None),
                loop_end("le1", "l1"),
                http("alert", &origin, "GET", "alert", None),
            ],
            vec![
                edge("src", "body", "l1", "items", false),
                edge("l1", "item", "h", "trigger", false),
                edge("h", "body", "le1", "bodyResult", false),
                edge("a", "error", "alert", "trigger", true),
                edge("h", "error", "alert", "trigger", true),
            ],
        );

        let res = execute_run(&s, &HashMap::new(), &base_opts(par)).await;
        let paths: Vec<String> = log.lock().unwrap().iter().map(|r| r.path.clone()).collect();
        assert_eq!(res.status, "SUCCEEDED", "par={par} err={:?}", res.error);
        assert_eq!(
            paths.iter().filter(|p| p.as_str() == "/alert").count(),
            1,
            "par={par}: /alert must run once for outer failure a, paths={paths:?}"
        );
        assert_eq!(paths.iter().filter(|p| p.as_str() == "/in-ok1").count(), 1);
        assert_eq!(paths.iter().filter(|p| p.as_str() == "/in-ok2").count(), 1);
    }
}

#[tokio::test]
async fn job29_3b_both_outer_and_body_item_fail_calls_alert_twice() {
    let (origin, log) = spawn_mock(|req| {
        if req.path == "/bad" || req.path == "/in-bad2" {
            MockReply::json(400, json!({"e": 1}))
        } else if req.path == "/items" {
            MockReply::json(200, json!(["ok1", "bad2"]))
        } else {
            MockReply::json(200, json!({"ok": true}))
        }
    })
    .await;

    let s = snap(
        "r-j29-3b",
        vec![
            http("a", &origin, "GET", "bad", None),
            http("src", &origin, "GET", "items", None),
            loop_node("l1", "le1", "fail-fast"),
            http("h", &origin, "GET", "in-{{$loop.item}}", None),
            loop_end("le1", "l1"),
            http("alert", &origin, "GET", "alert", None),
        ],
        vec![
            edge("src", "body", "l1", "items", false),
            edge("l1", "item", "h", "trigger", false),
            edge("h", "body", "le1", "bodyResult", false),
            edge("a", "error", "alert", "trigger", true),
            edge("h", "error", "alert", "trigger", true),
        ],
    );

    let res = execute_run(&s, &HashMap::new(), &base_opts(false)).await;
    let paths: Vec<String> = log.lock().unwrap().iter().map(|r| r.path.clone()).collect();
    assert_eq!(res.status, "SUCCEEDED", "err={:?}", res.error);
    assert_eq!(
        paths.iter().filter(|p| p.as_str() == "/alert").count(),
        2,
        "/alert must run once for outer a AND once for item bad2, paths={paths:?}"
    );
}

#[tokio::test]
async fn job29_3c_late_handler_runs_when_loop_has_zero_items() {
    let (origin, log) = spawn_mock(|req| {
        if req.path == "/bad" {
            MockReply::json(400, json!({"e": 1}))
        } else if req.path == "/empty" {
            MockReply::json(200, json!([]))
        } else {
            MockReply::json(200, json!({"ok": true}))
        }
    })
    .await;

    // `h_err` is inside `l1` (receives data from `h.body`? No, error edge from `a` AND `h`
    // where `h_err` also sits between item and end so rule 7 places it ONLY in `l1` -> runs late!).
    let s = snap(
        "r-j29-3c",
        vec![
            http("a", &origin, "GET", "bad", None),
            http("src", &origin, "GET", "empty", None),
            loop_node("l1", "le1", "fail-fast"),
            http("h", &origin, "GET", "in-{{$loop.item}}", None),
            http("h_err", &origin, "GET", "late-alert", None),
            loop_end("le1", "l1"),
        ],
        vec![
            edge("src", "body", "l1", "items", false),
            edge("l1", "item", "h", "trigger", false),
            edge("h", "body", "le1", "bodyResult", false),
            edge("h", "error", "h_err", "trigger", true),
            edge("a", "error", "h_err", "trigger", true),
            edge("h_err", "body", "le1", "bodyResult", false),
        ],
    );

    let res = execute_run(&s, &HashMap::new(), &base_opts(false)).await;
    let paths: Vec<String> = log.lock().unwrap().iter().map(|r| r.path.clone()).collect();
    assert_eq!(res.status, "SUCCEEDED", "err={:?}", res.error);
    assert_eq!(
        paths.iter().filter(|p| p.as_str() == "/late-alert").count(),
        1,
        "late handler inside empty loop must still run once for outer failure a, paths={paths:?}"
    );
}

#[tokio::test]
async fn job29_3d_step_in_two_loops_gets_distinct_tagged_idempotency_keys() {
    let (origin, log) = spawn_mock(|req| {
        if req.path == "/items" {
            MockReply::json(200, json!(["1.00"]))
        } else {
            MockReply::json(201, json!({"id": "ORD-1", "status": "CREATED", "links": []}))
        }
    })
    .await;

    let pp_step = SnapshotNode {
        id: "pp".to_string(),
        component_id: "paypal.paypal-create-order".to_string(),
        component_version: json!(2),
        data: json!({
            "connectorInstanceId": "c-pp",
            "amount": "10.00",
            "currencyCode": "USD"
        }),
    };

    let s = snap(
        "r-j29-3d",
        vec![
            http("src", &origin, "GET", "items", None),
            loop_node("l1", "le1", "fail-fast"),
            http("h1", &origin, "GET", "h1-{{$loop.item}}", None),
            loop_end("le1", "l1"),
            loop_node("l2", "le2", "fail-fast"),
            http("h2", &origin, "GET", "h2-{{$loop.item}}", None),
            loop_end("le2", "l2"),
            pp_step,
        ],
        vec![
            edge("src", "body", "l1", "items", false),
            edge("l1", "item", "h1", "trigger", false),
            edge("h1", "body", "le1", "bodyResult", false),
            edge("src", "body", "l2", "items", false),
            edge("l2", "item", "h2", "trigger", false),
            edge("h2", "body", "le2", "bodyResult", false),
            edge("h1", "body", "pp", "trigger", false),
            edge("h2", "body", "pp", "trigger", false),
        ],
    );

    let mut opts = base_opts(false);
    opts.credential_resolver = Some(Arc::new(MockPayPal));
    opts.test_origin_rewrites
        .insert("https://api-m.sandbox.paypal.com".to_string(), origin);

    let res = execute_run(&s, &HashMap::new(), &opts).await;
    assert_eq!(res.status, "SUCCEEDED", "err={:?}", res.error);
    let keys: Vec<String> = log
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.path.contains("/v2/checkout/orders"))
        .map(|r| r.headers.get("paypal-request-id").cloned().unwrap_or_default())
        .collect();
    assert_eq!(keys.len(), 2, "pp must run once in each loop, got {keys:?}");
    assert_ne!(keys[0], keys[1], "dual-loop idempotency keys must differ: {keys:?}");
    assert!(keys[0].contains(":L") && keys[0].ends_with(".0"), "expected L<hash>.0, got {}", keys[0]);
    assert!(keys[1].contains(":L") && keys[1].ends_with(".0"), "expected L<hash>.0, got {}", keys[1]);
}

// ── Case 4: Outside step needed by loop body runs BEFORE the loop ────────────

#[tokio::test]
async fn job29_4_outside_step_runs_before_loop_and_nested_loop() {
    for par in [false, true] {
        let (origin, log) = spawn_mock(|req| {
            if req.path == "/fine" {
                MockReply::json(200, json!(["ok1", "ok2"]))
            } else if req.path == "/outside" {
                MockReply::json(200, json!({"token": "out-42"}))
            } else {
                MockReply::json(200, json!({"ok": true}))
            }
        })
        .await;

        let s = snap(
            "r-j29-4",
            vec![
                http("src", &origin, "GET", "fine", None),
                loop_node("l1", "le1", "fail-fast"),
                http("h", &origin, "POST", "in-{{$loop.item}}", Some(json!({"from": "{{zz.body.token}}"}))),
                loop_end("le1", "l1"),
                http("zz", &origin, "GET", "outside", None),
            ],
            vec![
                edge("src", "body", "l1", "items", false),
                edge("src", "body", "zz", "trigger", false),
                edge("l1", "item", "h", "trigger", false),
                edge("zz", "body", "h", "body", false),
                edge("h", "body", "le1", "bodyResult", false),
            ],
        );

        let res = execute_run(&s, &HashMap::new(), &base_opts(par)).await;
        let reqs = log.lock().unwrap().clone();
        assert_eq!(res.status, "SUCCEEDED", "par={par} err={:?}", res.error);
        let paths: Vec<&str> = reqs.iter().map(|r| r.path.as_str()).collect();
        let pos_out = paths.iter().position(|&p| p == "/outside").expect("/outside missing");
        let pos_ok1 = paths.iter().position(|&p| p == "/in-ok1").expect("/in-ok1 missing");
        let pos_ok2 = paths.iter().position(|&p| p == "/in-ok2").expect("/in-ok2 missing");
        assert!(
            pos_out < pos_ok1 && pos_out < pos_ok2,
            "par={par}: /outside must run before loop body items: {paths:?}"
        );
        for target in ["/in-ok1", "/in-ok2"] {
            let r = reqs.iter().find(|r| r.path == target).unwrap();
            assert!(
                r.body.contains("out-42"),
                "par={par}: {target} must receive zz output, got body={}",
                r.body
            );
        }
    }
}

#[tokio::test]
async fn job29_4b_outside_step_used_only_by_inner_loop_runs_before_outer_loop() {
    let (origin, log) = spawn_mock(|req| {
        if req.path == "/items" {
            MockReply::json(200, json!([["a"]]))
        } else if req.path == "/outside-inner" {
            MockReply::json(200, json!({"v": "inner-99"}))
        } else {
            MockReply::json(200, json!({"ok": true}))
        }
    })
    .await;

    let s = snap(
        "r-j29-4b",
        vec![
            http("src", &origin, "GET", "items", None),
            loop_node("outer", "outer_end", "fail-fast"),
            loop_node("inner", "inner_end", "fail-fast"),
            http("h", &origin, "POST", "nested-{{$loop.item}}", Some(json!({"v": "{{zz.body.v}}"}))),
            loop_end("inner_end", "inner"),
            loop_end("outer_end", "outer"),
            http("zz", &origin, "GET", "outside-inner", None),
        ],
        vec![
            edge("src", "body", "outer", "items", false),
            edge("src", "body", "zz", "trigger", false),
            edge("outer", "item", "inner", "items", false),
            edge("inner", "item", "h", "trigger", false),
            edge("zz", "body", "h", "body", false),
            edge("h", "body", "inner_end", "bodyResult", false),
            edge("inner", "done", "outer_end", "bodyResult", false),
        ],
    );

    let res = execute_run(&s, &HashMap::new(), &base_opts(false)).await;
    let reqs = log.lock().unwrap().clone();
    assert_eq!(res.status, "SUCCEEDED", "err={:?}", res.error);
    let paths: Vec<&str> = reqs.iter().map(|r| r.path.as_str()).collect();
    let pos_out = paths.iter().position(|&p| p == "/outside-inner").unwrap();
    let pos_n = paths.iter().position(|&p| p == "/nested-a").unwrap();
    assert!(pos_out < pos_n, "paths={paths:?}");
    let body = &reqs[pos_n].body;
    assert!(body.contains("inner-99"), "body={body}");
}

// ── Cycle detection (from Job 29 point 8) ────────────────────────────────────

#[tokio::test]
async fn job29_8_cycles_fail_loudly_with_engine_cycle_detected() {
    let (origin, _) = spawn_mock(|_| MockReply::json(200, json!(["x"]))).await;

    // 1. Outer cycle: a -> b -> a
    let s1 = snap(
        "r-j29-cyc1",
        vec![
            http("a", &origin, "GET", "a", None),
            http("b", &origin, "GET", "b", None),
        ],
        vec![
            edge("a", "body", "b", "trigger", false),
            edge("b", "body", "a", "trigger", false),
        ],
    );
    let r1 = execute_run(&s1, &HashMap::new(), &base_opts(false)).await;
    assert_eq!(r1.status, "FAILED");
    assert_eq!(r1.failures[0].code.as_deref(), Some("ENGINE_CYCLE_DETECTED"));

    // 2. Cycle inside loop body: h1 -> h2 -> h1
    let s2 = snap(
        "r-j29-cyc2",
        vec![
            http("src", &origin, "GET", "items", None),
            loop_node("l1", "le1", "fail-fast"),
            http("h1", &origin, "GET", "h1", None),
            http("h2", &origin, "GET", "h2", None),
            loop_end("le1", "l1"),
        ],
        vec![
            edge("src", "body", "l1", "items", false),
            edge("l1", "item", "h1", "trigger", false),
            edge("h1", "body", "h2", "trigger", false),
            edge("h2", "body", "h1", "trigger", false),
            edge("h2", "body", "le1", "bodyResult", false),
        ],
    );
    let r2 = execute_run(&s2, &HashMap::new(), &base_opts(false)).await;
    assert_eq!(r2.status, "FAILED");
    assert!(
        r2.error.as_deref().unwrap_or("").contains("cycle detected"),
        "err={:?}",
        r2.error
    );
}
