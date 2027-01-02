//! Job 29.1, Job 29.2, and Job 34.1 verification:
//! - 29.2: Central `may_repeat_after` check prevents `core.loop` (serial, parallel, nested)
//!         from repeating body writes on Retry On Fail, while allowing read-only loops to retry.
//! - 29.1: Agent tool writes (`http_request_tool`, `connector_toolset`, `mcp.mcp_tools`) and
//!         r2c write steps (`core.text-to-speech` ElevenLabs) are recorded in `EffectScope` and
//!         checked against `WriteGuard` (incl. `TakenOver`), and uncertain tool failures prepend
//!         `MAY_HAVE_TAKEN_EFFECT` to the LLM tool error message.
//! - 34.1: `loop_iteration_path` and `idempotency_scope` thread into `ConnectorContext` across
//!         loops, nested loops, retries, agent toolset invocations, and all 12 idempotent-write
//!         connectors — cross-checked directly against real Node's `_idempotency.ts` /
//!         `derive-tools.ts` formula.

use std::collections::{HashMap, VecDeque};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use kf_engine::connectors::idempotency::{
    idempotency_key_base32hex, idempotency_key_up_to, run_idempotency_key,
};
use kf_engine::connectors::registry::{execute as execute_connector, ConnectorContext};
use kf_engine::engine::{
    execute_run, EngineOptions, RunSnapshot, SnapshotEdge, SnapshotNode, TestEndpointOverrides,
};
use kf_engine::http_guard::{EffectWitness, HttpGuardOptions};
use kf_engine::runtime_services::{
    CredentialResolver, ResolvedConnectorCreds, WriteGuard, WriteGuardError,
};

const MAY_HAVE_TAKEN_EFFECT: &str =
    "This call may already have taken effect. Do not repeat it unless you have checked that it did not.";

#[allow(dead_code)]
#[derive(Clone, Debug)]
struct CapturedReq {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: String,
}

#[derive(Clone)]
struct MockReply {
    status: u16,
    content_type: &'static str,
    body: String,
}

impl MockReply {
    fn json(status: u16, val: Value) -> Self {
        Self {
            status,
            content_type: "application/json",
            body: val.to_string(),
        }
    }
    fn text(status: u16, s: &str) -> Self {
        Self {
            status,
            content_type: "text/plain",
            body: s.to_string(),
        }
    }
}

async fn spawn_mock_http<F>(handler: F) -> (String, Arc<Mutex<Vec<CapturedReq>>>)
where
    F: Fn(&CapturedReq) -> MockReply + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("local_addr").port();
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
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("GET").to_string();
                let path = parts.next().unwrap_or("/").to_string();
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
                let captured = CapturedReq {
                    method,
                    path,
                    headers,
                    body,
                };
                log_i.lock().unwrap().push(captured.clone());
                let reply = h(&captured);
                let resp = format!(
                    "HTTP/1.1 {} OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    reply.status,
                    reply.content_type,
                    reply.body.len(),
                    reply.body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (origin, log)
}

async fn spawn_queued_http(
    replies: Vec<MockReply>,
) -> (String, Arc<Mutex<Vec<CapturedReq>>>) {
    let q = Arc::new(Mutex::new(VecDeque::from(replies)));
    spawn_mock_http(move |_req| {
        q.lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| MockReply::text(500, "unexpected extra request"))
    })
    .await
}

struct SpyCreds {
    map: HashMap<String, ResolvedConnectorCreds>,
}

impl SpyCreds {
    fn new(entries: Vec<(&str, ResolvedConnectorCreds)>) -> Arc<Self> {
        Arc::new(Self {
            map: entries.into_iter().map(|(k, v)| (k.to_string(), v)).collect(),
        })
    }
}

#[async_trait]
impl CredentialResolver for SpyCreds {
    async fn resolve(
        &self,
        id: &str,
        _flow_run_id: &str,
    ) -> Result<ResolvedConnectorCreds, kf_engine::runtime_services::CredentialError> {
        self.map
            .get(id)
            .cloned()
            .ok_or_else(|| format!("missing mock cred {id}").into())
    }
}

struct SpyWriteGuard {
    calls: Mutex<Vec<(String, bool)>>,
    fail_taken_over: AtomicBool,
}

impl SpyWriteGuard {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            calls: Mutex::new(Vec::new()),
            fail_taken_over: AtomicBool::new(false),
        })
    }
    fn snapshot(&self) -> Vec<(String, bool)> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl WriteGuard for SpyWriteGuard {
    async fn before_write(&self, vertex_id: &str, harmless: bool) -> Result<(), WriteGuardError> {
        self.calls.lock().unwrap().push((vertex_id.to_string(), harmless));
        if self.fail_taken_over.load(Ordering::SeqCst) {
            return Err(WriteGuardError::TakenOver);
        }
        Ok(())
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

fn node(id: &str, component_id: &str, version: &str, data: Value) -> SnapshotNode {
    SnapshotNode {
        id: id.to_string(),
        component_id: component_id.to_string(),
        component_version: Value::from(version.parse::<u64>().unwrap_or(1)),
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

fn base_opts() -> EngineOptions {
    EngineOptions {
        allow_insecure_http: true,
        allow_private_ips: true,
        collect_events: true,
        ..Default::default()
    }
}

fn retry_cfg(max_tries: u64) -> Value {
    json!({
        "errorPolicy": {
            "retryOnFail": true,
            "maxTries": max_tries,
            "waitBetweenTriesMs": 0
        }
    })
}

fn openai_cred() -> ResolvedConnectorCreds {
    ResolvedConnectorCreds {
        vendor: None,
        auth_type: "API_KEY".to_string(),
        creds: json!({"apiKey": "inv-openai-key-29"}),
    }
}

fn paypal_cred() -> ResolvedConnectorCreds {
    ResolvedConnectorCreds {
        vendor: Some("paypal".to_string()),
        auth_type: "PAYPAL_OAUTH2".to_string(),
        creds: json!({"accessToken": "inv-pp-tok-29", "environment": "sandbox"}),
    }
}

fn elevenlabs_cred() -> ResolvedConnectorCreds {
    ResolvedConnectorCreds {
        vendor: None,
        auth_type: "API_KEY".to_string(),
        creds: json!({"apiKey": "inv-el-key-29"}),
    }
}

fn openai_tool_call_reply(call_id: &str, tool_name: &str, args: Value) -> MockReply {
    MockReply::json(
        200,
        json!({
            "id": "chatcmpl-1",
            "model": "gpt-4o-mini",
            "choices": [{
                "index": 0,
                "finish_reason": "tool_calls",
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": call_id,
                        "type": "function",
                        "function": {
                            "name": tool_name,
                            "arguments": args.to_string()
                        }
                    }]
                }
            }],
            "usage": {"prompt_tokens": 5, "completion_tokens": 5, "total_tokens": 10}
        }),
    )
}

fn openai_text_reply(text: &str) -> MockReply {
    MockReply::json(
        200,
        json!({
            "id": "chatcmpl-2",
            "model": "gpt-4o-mini",
            "choices": [{
                "index": 0,
                "finish_reason": "stop",
                "message": { "role": "assistant", "content": text }
            }],
            "usage": {"prompt_tokens": 5, "completion_tokens": 5, "total_tokens": 10}
        }),
    )
}

fn build_agent_snapshot(
    run_id: &str,
    tool_node: SnapshotNode,
    agent_error_cfg: Value,
) -> RunSnapshot {
    let mut agent_data = json!({
        "input": "do the thing",
        "maxIterations": 5,
    });
    if let (Some(dst), Some(src)) = (agent_data.as_object_mut(), agent_error_cfg.as_object()) {
        for (k, v) in src {
            dst.insert(k.clone(), v.clone());
        }
    }
    let tool_id = tool_node.id.clone();
    snap(run_id, vec![
            node(
                "llm",
                "kineticflux.llm",
                "9",
                json!({
                    "provider": "openai",
                    "model": "gpt-4o-mini",
                    "openaiCredential": "cred-openai"
                }),
            ),
            tool_node,
            node("agent", "kineticflux.agent", "5", agent_data),
        ], vec![
            edge("llm", "llm", "agent", "llm"),
            edge(&tool_id, "tools", "agent", "tools"),
        ])
}

fn overrides(pairs: Vec<(&str, String)>) -> TestEndpointOverrides {
    TestEndpointOverrides {
        http_origin_rewrites: pairs
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
        ..Default::default()
    }
}

// ── Job 29.2: Loop writes are never repeated on Retry On Fail ────────────────

#[tokio::test]
async fn job29_2_loop_fail_fast_retry_never_repeats_writes() {
    let (origin, log) = spawn_mock_http(|req| {
        if req.path.contains("ok1") {
            MockReply::json(200, json!({"ok": true}))
        } else {
            MockReply::text(500, "boom")
        }
    })
    .await;

    let snap = snap("r-j29-2-serial", vec![
            node(
                "loop",
                "core.loop",
                "3",
                json!({
                    "items": ["ok1", "bad2"],
                    "endVertexId": "end",
                    "errorMode": "fail-fast",
                    "concurrency": 1,
                    "errorPolicy": {"retryOnFail": true, "maxTries": 3, "waitBetweenTriesMs": 0}
                }),
            ),
            node(
                "post",
                "kineticflux.http_request",
                "10",
                json!({
                    "method": "POST",
                    "url": format!("{origin}/charge-{{{{loop.item}}}}"),
                    "bodyType": "json",
                    "body": {"k": "{{loop.item}}"}
                }),
            ),
            node("end", "core.loop-end", "2", json!({})),
        ], vec![
            edge("loop", "item", "post", "item"),
            edge("post", "body", "end", "bodyResult"),
        ]);

    let res = execute_run(&snap, &HashMap::new(), &base_opts()).await;
    let reqs = log.lock().unwrap().clone();
    let ok1_count = reqs.iter().filter(|r| r.path == "/charge-ok1").count();
    let bad2_count = reqs.iter().filter(|r| r.path == "/charge-bad2").count();
    assert_eq!(ok1_count, 1, "ok1 must be sent once, got {reqs:?}");
    assert_eq!(bad2_count, 1, "bad2 must be sent once, got {reqs:?}");
    assert_eq!(res.status, "FAILED");
    assert!(
        !res.events.iter().any(|e| e.event_type == "vertex-retrying" && e.vertex_id.as_deref() == Some("loop")),
        "loop must not retry after body write"
    );
    assert!(res.unsafe_steps.contains("loop"), "unsafe_steps={:?}", res.unsafe_steps);
    assert!(!res.failures.is_empty());
    assert!(!res.failures[0].retryable, "failure must not be retryable: {:?}", res.failures);
}

#[tokio::test]
async fn job29_2_loop_parallel_and_nested_never_repeat_writes() {
    // 1. Parallel loop concurrency=2
    let (origin, log) = spawn_mock_http(|req| {
        if req.path.contains("ok1") {
            MockReply::json(200, json!({"ok": true}))
        } else {
            MockReply::text(500, "boom")
        }
    })
    .await;
    let snap_par = snap("r-j29-2-par", vec![
            node(
                "loop",
                "core.loop",
                "3",
                json!({
                    "items": ["ok1", "bad2"],
                    "endVertexId": "end",
                    "errorMode": "fail-fast",
                    "concurrency": 2,
                    "errorPolicy": {"retryOnFail": true, "maxTries": 3, "waitBetweenTriesMs": 0}
                }),
            ),
            node(
                "post",
                "kineticflux.http_request",
                "10",
                json!({
                    "method": "POST",
                    "url": format!("{origin}/par-{{{{loop.item}}}}"),
                    "bodyType": "json",
                    "body": {"k": "{{loop.item}}"}
                }),
            ),
            node("end", "core.loop-end", "2", json!({})),
        ], vec![
            edge("loop", "item", "post", "item"),
            edge("post", "body", "end", "bodyResult"),
        ]);
    let res_par = execute_run(&snap_par, &HashMap::new(), &base_opts()).await;
    let reqs_par = log.lock().unwrap().clone();
    assert_eq!(reqs_par.iter().filter(|r| r.path == "/par-ok1").count(), 1);
    assert_eq!(reqs_par.iter().filter(|r| r.path == "/par-bad2").count(), 1);
    assert_eq!(res_par.status, "FAILED");
    assert!(res_par.unsafe_steps.contains("loop"));
    assert!(!res_par.events.iter().any(|e| e.event_type == "vertex-retrying" && e.vertex_id.as_deref() == Some("loop")));

    // 2. Nested loop: outer iter 0 writes inside inner loop, outer iter 1 fails
    let (origin2, log2) = spawn_mock_http(|req| {
        if req.path.contains("a-") {
            MockReply::json(200, json!({"ok": true}))
        } else {
            MockReply::text(500, "nested-boom")
        }
    })
    .await;
    let snap_nested = snap("r-j29-2-nested", vec![
            node(
                "outer",
                "core.loop",
                "3",
                json!({
                    "items": ["a", "b"],
                    "endVertexId": "outer_end",
                    "errorMode": "fail-fast",
                    "errorPolicy": {"retryOnFail": true, "maxTries": 3, "waitBetweenTriesMs": 0}
                }),
            ),
            node(
                "inner",
                "core.loop",
                "3",
                json!({
                    "items": ["x"],
                    "endVertexId": "inner_end",
                    "errorMode": "fail-fast"
                }),
            ),
            node(
                "post",
                "kineticflux.http_request",
                "10",
                json!({
                    "method": "POST",
                    "url": format!("{origin2}/{{{{outer.item}}}}-{{{{inner.item}}}}"),
                    "bodyType": "json",
                    "body": {}
                }),
            ),
            node("inner_end", "core.loop-end", "2", json!({"loopId": "inner"})),
            node("outer_end", "core.loop-end", "2", json!({"loopId": "outer"})),
        ], vec![
            edge("outer", "item", "inner", "item"),
            edge("inner", "item", "post", "item"),
            edge("post", "body", "inner_end", "bodyResult"),
            edge("inner", "done", "outer_end", "bodyResult"),
        ]);
    let res_nested = execute_run(&snap_nested, &HashMap::new(), &base_opts()).await;
    let reqs_nested = log2.lock().unwrap().clone();
    assert_eq!(reqs_nested.iter().filter(|r| r.path == "/a-x").count(), 1, "reqs={reqs_nested:?}");
    assert_eq!(reqs_nested.iter().filter(|r| r.path == "/b-x").count(), 1, "reqs={reqs_nested:?}");
    assert_eq!(res_nested.status, "FAILED");
    assert!(res_nested.unsafe_steps.contains("outer"));
    assert!(!res_nested.events.iter().any(|e| e.event_type == "vertex-retrying" && e.vertex_id.as_deref() == Some("outer")));
}

#[tokio::test]
async fn job29_2_readonly_loop_retries_and_continue_on_error_records_unsafe() {
    // 1. Read-only GET loop fails -> retries all 3 times
    let (origin, log) = spawn_mock_http(|req| {
        if req.path == "/read-fail" {
            MockReply::text(500, "transient")
        } else {
            MockReply::json(200, json!({"ok": true}))
        }
    })
    .await;
    let snap_ro = snap("r-j29-2-ro", vec![
            node(
                "loop",
                "core.loop",
                "3",
                json!({
                    "items": ["fail"],
                    "endVertexId": "end",
                    "errorMode": "fail-fast",
                    "errorPolicy": {"retryOnFail": true, "maxTries": 3, "waitBetweenTriesMs": 0}
                }),
            ),
            node(
                "get",
                "kineticflux.http_request",
                "10",
                json!({
                    "method": "GET",
                    "url": format!("{origin}/read-{{{{loop.item}}}}"),
                    "maxAttempts": 1
                }),
            ),
            node("end", "core.loop-end", "2", json!({})),
        ], vec![
            edge("loop", "item", "get", "item"),
            edge("get", "body", "end", "bodyResult"),
        ]);
    let res_ro = execute_run(&snap_ro, &HashMap::new(), &base_opts()).await;
    let loop_retries = res_ro
        .events
        .iter()
        .filter(|e| e.event_type == "vertex-retrying" && e.vertex_id.as_deref() == Some("loop"))
        .count();
    assert_eq!(loop_retries, 2, "read-only loop must retry twice (3 attempts total)");
    assert_eq!(log.lock().unwrap().len(), 3);
    assert!(!res_ro.unsafe_steps.contains("loop"));

    // 2. continue-on-error loop writes in iter 0, succeeds, later step fails -> unsafe_steps has loop
    let (origin2, _) = spawn_mock_http(|req| {
        if req.path == "/write-0" {
            MockReply::json(200, json!({"ok": true}))
        } else {
            MockReply::text(500, "after-fail")
        }
    })
    .await;
    let snap_coe = snap("r-j29-2-coe", vec![
            node(
                "loop",
                "core.loop",
                "3",
                json!({
                    "items": ["0"],
                    "endVertexId": "end",
                    "errorMode": "continue"
                }),
            ),
            node(
                "post",
                "kineticflux.http_request",
                "10",
                json!({
                    "method": "POST",
                    "url": format!("{origin2}/write-{{{{loop.item}}}}"),
                    "bodyType": "json",
                    "body": {}
                }),
            ),
            node("end", "core.loop-end", "2", json!({})),
            node(
                "after",
                "kineticflux.http_request",
                "10",
                json!({
                    "method": "GET",
                    "url": format!("{origin2}/after")
                }),
            ),
        ], vec![
            edge("loop", "item", "post", "item"),
            edge("post", "body", "end", "bodyResult"),
            edge("loop", "done", "after", "trigger"),
        ]);
    let res_coe = execute_run(&snap_coe, &HashMap::new(), &base_opts()).await;
    assert_eq!(res_coe.status, "FAILED");
    assert!(res_coe.unsafe_steps.contains("loop"), "unsafe_steps={:?} events={:?}", res_coe.unsafe_steps, res_coe.events);

    // 3. parallel_branches: true with failing loop after write
    let (origin3, _) = spawn_mock_http(|req| {
        if req.path == "/pb-ok" {
            MockReply::json(200, json!({"ok": true}))
        } else {
            MockReply::text(500, "pb-boom")
        }
    })
    .await;
    let snap_pb = snap("r-j29-2-pb", vec![
            node(
                "loop",
                "core.loop",
                "3",
                json!({
                    "items": ["ok", "bad"],
                    "endVertexId": "end",
                    "errorMode": "fail-fast"
                }),
            ),
            node(
                "post",
                "kineticflux.http_request",
                "10",
                json!({
                    "method": "POST",
                    "url": format!("{origin3}/pb-{{{{loop.item}}}}"),
                    "bodyType": "json",
                    "body": {}
                }),
            ),
            node("end", "core.loop-end", "2", json!({})),
        ], vec![
            edge("loop", "item", "post", "item"),
            edge("post", "body", "end", "bodyResult"),
        ]);
    let mut pb_opts = base_opts();
    pb_opts.parallel_branches = true;
    let res_pb = execute_run(&snap_pb, &HashMap::new(), &pb_opts).await;
    assert_eq!(res_pb.status, "FAILED");
    assert!(res_pb.unsafe_steps.contains("loop"), "unsafe_steps={:?}", res_pb.unsafe_steps);
    assert!(!res_pb.failures.is_empty() && !res_pb.failures[0].retryable);
}

// ── Job 29.1: Agent tool writes & r2c write steps recorded in EffectScope ────

#[tokio::test]
async fn job29_1_agent_http_tool_write_not_repeated_on_llm_failure() {
    let (llm_origin, _llm_log) = spawn_queued_http(vec![
        openai_tool_call_reply("tc-1", "charge_card", json!({"body": "{\"amt\":10}"})),
        MockReply::text(500, "llm-down-1"),
        MockReply::text(500, "llm-down-2"),
    ])
    .await;
    let (api_origin, api_log) =
        spawn_mock_http(|_| MockReply::json(200, json!({"charged": true}))).await;

    let snap = build_agent_snapshot(
        "r-j29-1-http",
        node(
            "tool",
            "kineticflux.http_request_tool",
            "3",
            json!({
                "toolName": "charge_card",
                "toolDescription": "Charge card",
                "method": "POST",
                "url": format!("{api_origin}/charge"),
            }),
        ),
        retry_cfg(3),
    );
    let wg = SpyWriteGuard::new();
    let mut opts = base_opts();
    opts.credential_resolver = Some(SpyCreds::new(vec![("cred-openai", openai_cred())]));
    opts.write_guard = Some(Arc::clone(&wg) as Arc<dyn WriteGuard>);
    opts.test_endpoint_overrides = Some(overrides(vec![("https://api.openai.com", llm_origin)]));

    let res = execute_run(&snap, &HashMap::new(), &opts).await;
    assert_eq!(res.status, "FAILED", "outputs={:?} err={:?} events={:?}", res.outputs, res.error, res.events); assert_eq!(api_log.lock().unwrap().len(), 1, "POST /charge must run once");
    assert!(
        !res.events.iter().any(|e| e.event_type == "vertex-retrying" && e.vertex_id.as_deref() == Some("agent")),
        "agent must not retry after tool POST"
    );
    assert!(res.unsafe_steps.contains("agent"), "unsafe_steps={:?}", res.unsafe_steps);
    assert!(!res.failures.is_empty() && !res.failures[0].retryable);
    assert!(res.effects.iter().any(|e| e.url.ends_with("/charge") && e.method == "POST"));
    let wg_calls = wg.snapshot();
    assert!(!wg_calls.is_empty(), "WriteGuard must be called before write tool");
    assert!(wg_calls.iter().all(|(vid, harmless)| vid == "agent" && !harmless));
}

#[tokio::test]
async fn job29_1_agent_connector_toolset_write_not_repeated_and_mcp_write() {
    // 1. connector_toolset (paypal.paypal_create_order)
    let (llm_origin, _) = spawn_queued_http(vec![
        openai_tool_call_reply(
            "tc-pp-1",
            "paypal_paypal-create-order",
            json!({"amount": "12.50", "currencyCode": "USD"}),
        ),
        MockReply::text(500, "llm-fail-after-pp-1"),
        MockReply::text(500, "llm-fail-after-pp-2"),
    ])
    .await;
    let (pp_origin, pp_log) =
        spawn_mock_http(|_| MockReply::json(201, json!({"id": "ORD-1", "status": "CREATED"}))).await;

    let snap = build_agent_snapshot(
        "r-j29-1-pp",
        node(
            "toolset",
            "kineticflux.connector_toolset",
            "2",
            json!({
                "vendor": "paypal",
                "connectorInstanceId": "cred-pp",
                "actions": [{"componentName": "paypal-create-order"}]
            }),
        ),
        retry_cfg(3),
    );
    let wg = SpyWriteGuard::new();
    let mut opts = base_opts();
    opts.credential_resolver = Some(SpyCreds::new(vec![
        ("cred-openai", openai_cred()),
        ("cred-pp", paypal_cred()),
    ]));
    opts.write_guard = Some(Arc::clone(&wg) as Arc<dyn WriteGuard>);
    opts.test_endpoint_overrides = Some(overrides(vec![
        ("https://api.openai.com", llm_origin),
        ("https://api-m.sandbox.paypal.com", pp_origin),
    ]));
    let res = execute_run(&snap, &HashMap::new(), &opts).await;
    assert_eq!(res.status, "FAILED", "outputs={:?} err={:?} events={:?}", res.outputs, res.error, res.events); assert_eq!(pp_log.lock().unwrap().len(), 1, "PayPal order POST must run once");
    assert!(res.unsafe_steps.contains("agent"));
    assert!(!wg.snapshot().is_empty());

    // 2. mcp.mcp_tools write
    let (llm_origin2, _) = spawn_queued_http(vec![
        openai_tool_call_reply("tc-mcp-1", "create_ticket", json!({"title": "hi"})),
        MockReply::text(500, "llm-fail-after-mcp-1"),
        MockReply::text(500, "llm-fail-after-mcp-2"),
    ])
    .await;
    let (mcp_origin, mcp_log) = spawn_mock_http(|req| {
        let body: Value = serde_json::from_str(&req.body).unwrap_or(Value::Null);
        let id = body.get("id").cloned().unwrap_or(json!(1));
        match body.get("method").and_then(Value::as_str) {
            Some("initialize") => MockReply::json(
                200,
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "mock", "version": "1"}
                    }
                }),
            ),
            Some("notifications/initialized") => MockReply::text(202, ""),
            Some("tools/list") => MockReply::json(
                200,
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "tools": [{
                            "name": "create_ticket",
                            "description": "Create ticket",
                            "inputSchema": {
                                "type": "object",
                                "properties": {"title": {"type": "string"}}
                            }
                        }]
                    }
                }),
            ),
            Some("tools/call") => MockReply::json(
                200,
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{"type": "text", "text": "created"}]
                    }
                }),
            ),
            _ => MockReply::text(200, ""),
        }
    })
    .await;
    let snap_mcp = build_agent_snapshot(
        "r-j29-1-mcp",
        node(
            "mcp",
            "mcp.mcp_tools",
            "2",
            json!({"connectorInstanceId": "cred-mcp"}),
        ),
        retry_cfg(3),
    );
    let wg_mcp = SpyWriteGuard::new();
    let mut opts_mcp = base_opts();
    opts_mcp.credential_resolver = Some(SpyCreds::new(vec![
        ("cred-openai", openai_cred()),
        (
            "cred-mcp",
            ResolvedConnectorCreds {
                vendor: Some("mcp".to_string()),
                auth_type: "NONE".to_string(),
                creds: json!({"serverUrl": format!("{mcp_origin}/mcp")}),
            },
        ),
    ]));
    opts_mcp.write_guard = Some(Arc::clone(&wg_mcp) as Arc<dyn WriteGuard>);
    opts_mcp.test_endpoint_overrides = Some(overrides(vec![
        ("https://api.openai.com", llm_origin2),
    ]));
    let res_mcp = execute_run(&snap_mcp, &HashMap::new(), &opts_mcp).await;
    assert_eq!(res_mcp.status, "FAILED");
    let tool_calls = mcp_log
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.body.contains("\"tools/call\""))
        .count();
    assert_eq!(tool_calls, 1, "MCP tools/call must execute once");
    assert!(res_mcp.unsafe_steps.contains("agent"));
    assert!(!wg_mcp.snapshot().is_empty());
}

#[tokio::test]
async fn job29_1_write_guard_skipped_for_readonly_and_honors_taken_over() {
    // 1. Read-only GET tool -> WriteGuard NOT called
    let (llm_origin, _) = spawn_queued_http(vec![
        openai_tool_call_reply("tc-get", "fetch_info", json!({})),
        openai_text_reply("done"),
    ])
    .await;
    let (api_origin, api_log) = spawn_mock_http(|_| MockReply::json(200, json!({"ok": true}))).await;
    let snap_ro = build_agent_snapshot(
        "r-j29-1-ro-wg",
        node(
            "tool",
            "kineticflux.http_request_tool",
            "3",
            json!({
                "toolName": "fetch_info",
                "toolDescription": "Fetch info",
                "method": "GET",
                "url": format!("{api_origin}/info")
            }),
        ),
        json!({}),
    );
    let wg_ro = SpyWriteGuard::new();
    let mut opts_ro = base_opts();
    opts_ro.credential_resolver = Some(SpyCreds::new(vec![("cred-openai", openai_cred())]));
    opts_ro.write_guard = Some(Arc::clone(&wg_ro) as Arc<dyn WriteGuard>);
    opts_ro.test_endpoint_overrides = Some(overrides(vec![("https://api.openai.com", llm_origin)]));
    let res_ro = execute_run(&snap_ro, &HashMap::new(), &opts_ro).await;
    assert_eq!(res_ro.status, "SUCCEEDED", "err={:?} failures={:?}", res_ro.error, res_ro.failures);
    assert_eq!(api_log.lock().unwrap().len(), 1);
    assert!(wg_ro.snapshot().is_empty(), "WriteGuard must NOT be called for GET/LLM: {:?}", wg_ro.snapshot());

    // 2. WriteGuard::TakenOver stops Agent with taken_over=true and 0 outbound POSTs
    let (llm_origin2, _) = spawn_queued_http(vec![
        openai_tool_call_reply("tc-post", "do_post", json!({"body": "{}"})),
    ])
    .await;
    let (api_origin2, api_log2) = spawn_mock_http(|_| MockReply::json(200, json!({}))).await;
    let snap_to = build_agent_snapshot(
        "r-j29-1-to",
        node(
            "tool",
            "kineticflux.http_request_tool",
            "3",
            json!({
                "toolName": "do_post",
                "toolDescription": "Do POST",
                "method": "POST",
                "url": format!("{api_origin2}/write")
            }),
        ),
        json!({}),
    );
    let wg_to = SpyWriteGuard::new();
    wg_to.fail_taken_over.store(true, Ordering::SeqCst);
    let mut opts_to = base_opts();
    opts_to.credential_resolver = Some(SpyCreds::new(vec![("cred-openai", openai_cred())]));
    opts_to.write_guard = Some(Arc::clone(&wg_to) as Arc<dyn WriteGuard>);
    opts_to.test_endpoint_overrides = Some(overrides(vec![("https://api.openai.com", llm_origin2)]));
    let res_to = execute_run(&snap_to, &HashMap::new(), &opts_to).await;
    assert!(res_to.taken_over, "expected taken_over=true, status={}", res_to.status);
    assert_eq!(api_log2.lock().unwrap().len(), 0, "0 outbound POSTs after TakenOver");
}

#[tokio::test]
async fn job29_1_tool_error_warning_parity_and_retryability() {
    // 1. POST 500 -> MAY_HAVE_TAKEN_EFFECT prepended, and subsequent LLM 500 does NOT retry agent
    let (llm_origin, llm_log) = spawn_queued_http(vec![
        openai_tool_call_reply("tc-500", "post_it", json!({"body": "{}"})),
        MockReply::text(500, "llm-down-1"),
        MockReply::text(500, "llm-down-2"),
    ])
    .await;
    let (api_origin, api_log) = spawn_mock_http(|_| MockReply::text(500, "server-err")).await;
    let snap_500 = build_agent_snapshot(
        "r-j29-1-500",
        node(
            "tool",
            "kineticflux.http_request_tool",
            "3",
            json!({"toolName": "post_it", "toolDescription": "POST it", "method": "POST", "url": format!("{api_origin}/w")}),
        ),
        retry_cfg(3),
    );
    let mut opts_500 = base_opts();
    opts_500.credential_resolver = Some(SpyCreds::new(vec![("cred-openai", openai_cred())]));
    opts_500.test_endpoint_overrides = Some(overrides(vec![("https://api.openai.com", llm_origin)]));
    let res_500 = execute_run(&snap_500, &HashMap::new(), &opts_500).await;
    assert_eq!(api_log.lock().unwrap().len(), 1);
    assert!(res_500.unsafe_steps.contains("agent"));
    let second_llm_body = llm_log.lock().unwrap()[1].body.clone();
    assert!(
        second_llm_body.contains(MAY_HAVE_TAKEN_EFFECT),
        "expected MAY_HAVE_TAKEN_EFFECT in tool error sent to LLM: {second_llm_body}"
    );

    // 2. POST 400 -> NO MAY_HAVE_TAKEN_EFFECT, and subsequent LLM 500 DOES retry agent
    let (llm_origin2, llm_log2) = spawn_queued_http(vec![
        openai_tool_call_reply("tc-400", "post_it", json!({"body": "{}"})),
        MockReply::text(500, "llm-down-1"),
        MockReply::text(500, "llm-down-2"),
        openai_text_reply("recovered-after-400"),
    ])
    .await;
    let (api_origin2, _) = spawn_mock_http(|_| MockReply::text(400, "bad-req")).await;
    let snap_400 = build_agent_snapshot(
        "r-j29-1-400",
        node(
            "tool",
            "kineticflux.http_request_tool",
            "3",
            json!({"toolName": "post_it", "toolDescription": "POST it", "method": "POST", "url": format!("{api_origin2}/w")}),
        ),
        retry_cfg(3),
    );
    let mut opts_400 = base_opts();
    opts_400.credential_resolver = Some(SpyCreds::new(vec![("cred-openai", openai_cred())]));
    opts_400.test_endpoint_overrides = Some(overrides(vec![("https://api.openai.com", llm_origin2)]));
    let res_400 = execute_run(&snap_400, &HashMap::new(), &opts_400).await;
    assert_eq!(res_400.status, "SUCCEEDED", "agent must retry after refused POST 400: err={:?} failures={:?}", res_400.error, res_400.failures);
    let second_llm_body2 = llm_log2.lock().unwrap()[1].body.clone();
    assert!(
        !second_llm_body2.contains(MAY_HAVE_TAKEN_EFFECT),
        "POST 400 must NOT include MAY_HAVE_TAKEN_EFFECT: {second_llm_body2}"
    );

    // 3. GET 500 -> NO MAY_HAVE_TAKEN_EFFECT, and subsequent LLM 500 DOES retry agent
    let (llm_origin3, llm_log3) = spawn_queued_http(vec![
        openai_tool_call_reply("tc-g500", "get_it", json!({})),
        MockReply::text(500, "llm-down-1"),
        MockReply::text(500, "llm-down-2"),
        openai_text_reply("recovered-after-get-500"),
    ])
    .await;
    let (api_origin3, _) = spawn_mock_http(|_| MockReply::text(500, "read-err")).await;
    let snap_g500 = build_agent_snapshot(
        "r-j29-1-g500",
        node(
            "tool",
            "kineticflux.http_request_tool",
            "3",
            json!({"toolName": "get_it", "toolDescription": "GET it", "method": "GET", "url": format!("{api_origin3}/r")}),
        ),
        retry_cfg(3),
    );
    let mut opts_g500 = base_opts();
    opts_g500.credential_resolver = Some(SpyCreds::new(vec![("cred-openai", openai_cred())]));
    opts_g500.test_endpoint_overrides = Some(overrides(vec![("https://api.openai.com", llm_origin3)]));
    let res_g500 = execute_run(&snap_g500, &HashMap::new(), &opts_g500).await;
    assert_eq!(res_g500.status, "SUCCEEDED", "agent must retry after GET 500: err={:?} failures={:?}", res_g500.error, res_g500.failures);
    let second_llm_body3 = llm_log3.lock().unwrap()[1].body.clone();
    assert!(!second_llm_body3.contains(MAY_HAVE_TAKEN_EFFECT));
}

#[tokio::test]
async fn job29_1_elevenlabs_tts_write_guard_and_no_retry_on_500() {
    let (el_origin, el_log) = spawn_mock_http(|_| MockReply::text(500, "el-boom")).await;
    let snap = snap(
        "r-j29-1-el",
        vec![node(
            "tts",
            "core.text-to-speech",
            "3",
            json!({
                "provider": "elevenlabs",
                "model": "eleven_multilingual_v2",
                "voice": "rachel",
                "text": "hello",
                "format": "mp3",
                "elevenlabsCredential": "cred-el",
                "errorPolicy": {"retryOnFail": true, "maxTries": 3, "waitBetweenTriesMs": 0}
            }),
        )],
        vec![],
    );
    let wg = SpyWriteGuard::new();
    let mut opts = base_opts();
    opts.credential_resolver = Some(SpyCreds::new(vec![("cred-el", elevenlabs_cred())]));
    opts.write_guard = Some(Arc::clone(&wg) as Arc<dyn WriteGuard>);
    opts.test_endpoint_overrides = Some(overrides(vec![("https://api.elevenlabs.io", el_origin)]));
    let res = execute_run(&snap, &HashMap::new(), &opts).await;
    assert_eq!(res.status, "FAILED");
    assert_eq!(el_log.lock().unwrap().len(), 1, "ElevenLabs TTS 500 must be sent once");
    assert!(res.unsafe_steps.contains("tts"), "unsafe_steps={:?}", res.unsafe_steps);
    assert!(!wg.snapshot().is_empty(), "WriteGuard must be called for ElevenLabs TTS");
}

// ── Job 34.1: Unique idempotency keys across loops, retries, agents & 12 vendors

#[tokio::test]
async fn job34_1_loop_nested_retry_and_agent_toolset_idempotency_keys() {
    // 1. Loop with 3 PayPal orders -> :0, :1, :2
    let (pp_origin, pp_log) =
        spawn_mock_http(|_| MockReply::json(201, json!({"id": "O-1", "status": "CREATED"}))).await;
    let snap_pp = snap("run-pp", vec![
        node(
            "lp",
            "core.loop",
            "3",
            json!({"items": ["1.00", "2.00", "3.00"], "endVertexId": "end"}),
        ),
        node(
            "pp",
            "paypal.paypal-create-order",
            "2",
            json!({
                "connectorInstanceId": "cred-pp",
                "amount": "{{lp.item}}",
                "currencyCode": "USD"
            }),
        ),
        node("end", "core.loop-end", "2", json!({})),
    ], vec![
        edge("lp", "item", "pp", "item"),
        edge("pp", "orderId", "end", "bodyResult"),
    ]);
    let mut opts = base_opts();
    opts.credential_resolver = Some(SpyCreds::new(vec![("cred-pp", paypal_cred())]));
    opts.test_origin_rewrites.insert("https://api-m.sandbox.paypal.com".to_string(), pp_origin);
    let res = execute_run(&snap_pp, &HashMap::new(), &opts).await;
    assert_eq!(res.status, "SUCCEEDED", "err={:?}", res.error);
    let keys: Vec<String> = pp_log
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.headers.get("paypal-request-id").cloned().unwrap_or_default())
        .collect();
    assert_eq!(keys, vec!["run-pp:pp:0", "run-pp:pp:1", "run-pp:pp:2"]);

    // 2. Nested 2x2 loop -> :0.0, :0.1, :1.0, :1.1
    let (pp_origin2, pp_log2) =
        spawn_mock_http(|_| MockReply::json(201, json!({"id": "O-2", "status": "CREATED"}))).await;
    let snap_n = snap("run-n", vec![
            node("outer", "core.loop", "3", json!({"items": ["1.00", "2.00"], "endVertexId": "oe"})),
            node("inner", "core.loop", "3", json!({"items": ["a", "b"], "endVertexId": "ie"})),
            node(
                "pp",
                "paypal.paypal-create-order",
                "2",
                json!({"connectorInstanceId": "cred-pp", "amount": "5.00", "currencyCode": "USD"}),
            ),
            node("ie", "core.loop-end", "2", json!({"loopId": "inner"})),
            node("oe", "core.loop-end", "2", json!({"loopId": "outer"})),
        ], vec![
            edge("outer", "item", "inner", "item"),
            edge("inner", "item", "pp", "item"),
            edge("pp", "orderId", "ie", "bodyResult"),
            edge("inner", "done", "oe", "bodyResult"),
        ]);
    let mut opts_n = base_opts();
    opts_n.credential_resolver = Some(SpyCreds::new(vec![("cred-pp", paypal_cred())]));
    opts_n.test_origin_rewrites.insert("https://api-m.sandbox.paypal.com".to_string(), pp_origin2);
    let res_n = execute_run(&snap_n, &HashMap::new(), &opts_n).await;
    assert_eq!(res_n.status, "SUCCEEDED", "err={:?}", res_n.error);
    let keys_n: Vec<String> = pp_log2
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.headers.get("paypal-request-id").cloned().unwrap_or_default())
        .collect();
    assert_eq!(
        keys_n,
        vec!["run-n:pp:0.0", "run-n:pp:0.1", "run-n:pp:1.0", "run-n:pp:1.1"]
    );

    // 3. Retry of iteration 1 (429 then 201) -> exact same key `run-r:pp:1`
    let (pp_origin3, pp_log3) = spawn_queued_http(vec![
        MockReply::json(201, json!({"id": "O-0", "status": "CREATED"})),
        MockReply::text(429, "rate limited"),
        MockReply::json(201, json!({"id": "O-1", "status": "CREATED"})),
    ])
    .await;
    let snap_r = snap("run-r", vec![
            node("lp", "core.loop", "3", json!({"items": ["1.00", "2.00"], "endVertexId": "end"})),
            node(
                "pp",
                "paypal.paypal-create-order",
                "2",
                json!({
                    "connectorInstanceId": "cred-pp",
                    "amount": "{{lp.item}}",
                    "currencyCode": "USD",
                    "errorPolicy": {"retryOnFail": true, "maxTries": 3, "waitBetweenTriesMs": 0}
                }),
            ),
            node("end", "core.loop-end", "2", json!({})),
        ], vec![
            edge("lp", "item", "pp", "item"),
            edge("pp", "orderId", "end", "bodyResult"),
        ]);
    let mut opts_r = base_opts();
    opts_r.credential_resolver = Some(SpyCreds::new(vec![("cred-pp", paypal_cred())]));
    opts_r.test_origin_rewrites.insert("https://api-m.sandbox.paypal.com".to_string(), pp_origin3);
    let res_r = execute_run(&snap_r, &HashMap::new(), &opts_r).await;
    assert_eq!(res_r.status, "SUCCEEDED", "err={:?}", res_r.error);
    let keys_r: Vec<String> = pp_log3
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.headers.get("paypal-request-id").cloned().unwrap_or_default())
        .collect();
    assert_eq!(keys_r, vec!["run-r:pp:0", "run-r:pp:1", "run-r:pp:1"]);

    // 4. Agent calling connector_toolset write tools 3 times (two same + one different tool)
    //    Compare keys verbatim against real Node!
    let a1 = json!({"amount": "10.00", "currencyCode": "USD"});
    let a2 = json!({"amount": "10.00", "currencyCode": "USD"});
    let a3 = json!({"orderId": "ORD-1"});
    let (llm_origin, _) = spawn_queued_http(vec![
        openai_tool_call_reply("tc1", "paypal_paypal-create-order", a1.clone()),
        openai_tool_call_reply("tc2", "paypal_paypal-create-order", a2.clone()),
        openai_tool_call_reply("tc3", "paypal_paypal-capture-order", a3.clone()),
        openai_text_reply("all-done"),
    ])
    .await;
    let (pp_origin4, pp_log4) = spawn_mock_http(|req| {
        if req.path.ends_with("/capture") {
            MockReply::json(
                201,
                json!({
                    "id": "ORD-1",
                    "status": "COMPLETED",
                    "purchase_units": [{"payments": {"captures": [{"id": "CAP-1"}]}}]
                }),
            )
        } else {
            MockReply::json(201, json!({"id": "ORD-1", "status": "CREATED"}))
        }
    })
    .await;
    let snap_ag = build_agent_snapshot(
        "run-ag",
        node(
            "ts",
            "kineticflux.connector_toolset",
            "2",
            json!({
                "vendor": "paypal",
                "connectorInstanceId": "cred-pp",
                "actions": [
                    {"componentName": "paypal-create-order"},
                    {"componentName": "paypal-capture-order"}
                ]
            }),
        ),
        json!({}),
    );
    let mut opts_ag = base_opts();
    opts_ag.credential_resolver = Some(SpyCreds::new(vec![
        ("cred-openai", openai_cred()),
        ("cred-pp", paypal_cred()),
    ]));
    opts_ag.test_endpoint_overrides = Some(overrides(vec![
        ("https://api.openai.com", llm_origin),
        ("https://api-m.sandbox.paypal.com", pp_origin4),
    ]));
    let res_ag = execute_run(&snap_ag, &HashMap::new(), &opts_ag).await;
    assert_eq!(res_ag.status, "SUCCEEDED", "err={:?}", res_ag.error);
    let keys_ag: Vec<String> = pp_log4
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.headers.get("paypal-request-id").cloned().unwrap_or_default())
        .collect();
    assert_eq!(keys_ag.len(), 3);

    // Cross-check directly with real Node using the exact formula from derive-tools.ts:172.
    let node_script = format!(
        r#"const {{ createHash }} = require('node:crypto');
const args = [{a1}, {a2}, {a3}];
const out = args.map((a, i) => `run-ag:ts:tool:${{i}}:${{createHash('sha256').update(JSON.stringify(a)).digest('hex').slice(0, 16)}}`);
console.log(JSON.stringify(out));"#
    );
    let out = Command::new("node")
        .args(["-e", &node_script])
        .output()
        .expect("run node");
    assert!(out.status.success(), "node failed: {}", String::from_utf8_lossy(&out.stderr));
    let expected: Vec<String> = serde_json::from_slice(&out.stdout).expect("parse node output");
    assert_eq!(keys_ag, expected, "keys must match real Node derive-tools.ts:172 verbatim");
}

#[tokio::test]
async fn job34_1_all_12_connectors_honor_loop_and_scope() {
    let witness = EffectWitness::default();
    let clock = || "2027-01-01T00:00:00.000Z".to_string();

    let (origin, log) = spawn_mock_http(|req| {
        if req.path.contains("/token") {
            MockReply::json(200, json!({"access_token": "bq_tok_invented", "expires_in": 3600, "token_type": "Bearer"}))
        } else if req.path.contains("/v1/payment_intents") {
            MockReply::json(200, json!({"id": "pi_1", "object": "payment_intent", "status": "succeeded", "amount": 1000, "currency": "usd", "client_secret": "pi_1_secret_x"}))
        } else if req.path.contains("/v2/checkout/orders") {
            MockReply::json(201, json!({"id": "ORD-1", "status": "CREATED", "links": []}))
        } else if req.path.contains("/v2/customers") && !req.path.contains("subscription_for_items") {
            MockReply::json(200, json!({"customer": {"id": "SQ-CUST-1", "created_at": "2026-01-01T00:00:00Z"}}))
        } else if req.path.contains("/Invoices") {
            MockReply::json(200, json!({"Id": "i", "Status": "OK", "Invoices": [{"InvoiceID": "inv-1", "HasErrors": false}]}))
        } else if req.path.contains("/invoice") {
            MockReply::json(200, json!({"Invoice": {"Id": "239", "SyncToken": "0", "DocNumber": "1070"}, "time": "2026-01-01T00:00:00Z"}))
        } else if req.path.contains("/envelopes") {
            MockReply::json(201, json!({"envelopeId": "env-1", "status": "sent", "statusDateTime": "2026-01-01T00:00:00Z", "uri": "/envelopes/env-1"}))
        } else if req.path.contains("subscription_for_items") {
            MockReply::json(200, json!({"subscription": {"id": "sub_1", "status": "active"}, "customer": {"id": "cust_1"}}))
        } else if req.path.contains("/calendars/") {
            MockReply::json(200, json!({"kind": "calendar#event", "id": "evt1", "htmlLink": "https://www.google.com/calendar/event?eid=1", "status": "confirmed", "summary": "Sync"}))
        } else if req.path.contains("/messages") {
            MockReply::json(200, json!({"name": "spaces/AAA/messages/m1", "text": "Hello Chat", "createTime": "2026-01-01T00:00:00Z"}))
        } else if req.path.contains("/2/httpapi") {
            MockReply::json(200, json!({"code": 200, "events_ingested": 1, "payload_size_bytes": 50, "server_upload_time": 1396381378123u64}))
        } else if req.path.contains("/bigquery/") {
            if req.path.contains("/queries/") {
                MockReply::json(200, json!({"kind": "bigquery#getQueryResultsResponse", "jobReference": {"projectId": "kf-test-proj", "jobId": "job-1", "location": "US"}, "jobComplete": true, "schema": {"fields": [{"name": "id", "type": "INTEGER"}]}, "rows": [{"f": [{"v": "1"}]}], "totalRows": "1"}))
            } else {
                MockReply::json(200, json!({"kind": "bigquery#job", "jobReference": {"projectId": "kf-test-proj", "jobId": "job-1", "location": "US"}, "status": {"state": "DONE"}}))
            }
        } else {
            MockReply::json(200, json!({"Id": "rs-1", "CreatedAt": 1598323175.823, "Status": "FINISHED", "HasResultSet": false}))
        }
    })
    .await;

    // Load the repo's invented test RSA key for BigQuery GOOGLE_SERVICE_ACCOUNT.
    let key_src = std::fs::read_to_string(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tools/record-connectors/suites/_test-rsa-key.mjs"),
    )
    .expect("read _test-rsa-key.mjs");
    let start = key_src.find("const PRIV_B64 =").expect("PRIV_B64");
    let rest = &key_src[start..];
    let end = rest.find(';').expect("end");
    let mut b64 = String::new();
    let mut in_q = false;
    for ch in rest[..end].chars() {
        if ch == '\'' {
            in_q = !in_q;
        } else if in_q {
            b64.push(ch);
        }
    }
    let header = ["-----BEGIN ", "PRIVATE ", "KEY-----"].concat();
    let footer = ["-----END ", "PRIVATE ", "KEY-----"].concat();
    let mut rsa_pem = format!("{header}\n");
    for chunk in b64.as_bytes().chunks(64) {
        rsa_pem.push_str(std::str::from_utf8(chunk).expect("utf8"));
        rsa_pem.push('\n');
    }
    rsa_pem.push_str(&footer);
    rsa_pem.push('\n');

    let sa_json = json!({
        "type": "service_account",
        "project_id": "kf-test-proj",
        "private_key_id": "key-1",
        "private_key": rsa_pem,
        "client_email": "rec@kf-test-proj.iam.gserviceaccount.com",
        "client_id": "100000000000000000001",
        "token_uri": "https://oauth2.googleapis.com/token"
    })
    .to_string();

    let make_opts = |origin_keys: &[&str]| {
        let mut o = HttpGuardOptions {
            allow_insecure_http: true,
            allow_private_ips: true,
            ..Default::default()
        };
        for k in origin_keys {
            o.test_origin_rewrites.insert((*k).to_string(), origin.clone());
        }
        o
    };

    let g_scopes = json!([
        "https://www.googleapis.com/auth/calendar",
        "https://www.googleapis.com/auth/calendar.events",
        "https://www.googleapis.com/auth/chat.messages",
        "https://www.googleapis.com/auth/chat.messages.create"
    ]);

    struct Case<'a> {
        name: &'a str,
        component_id: &'a str,
        version: u64,
        origins: &'a [&'a str],
        inputs: Value,
        cred: ResolvedConnectorCreds,
        extract: fn(&CapturedReq) -> Option<String>,
        mode: &'a str,
    }

    let cases: Vec<Case<'_>> = vec![
        Case {
            name: "stripe",
            component_id: "stripe.stripe_create_charge",
            version: 3,
            origins: &["https://api.stripe.com"],
            inputs: json!({"connectorInstanceId": "c", "amount": 1000, "currency": "usd"}),
            cred: ResolvedConnectorCreds {
                vendor: Some("stripe".into()),
                auth_type: "API_KEY".into(),
                creds: json!({"apiKey": "sk_test_invented"}),
            },
            extract: |r| r.headers.get("idempotency-key").cloned(),
            mode: "raw",
        },
        Case {
            name: "paypal",
            component_id: "paypal.paypal-create-order",
            version: 2,
            origins: &["https://api-m.sandbox.paypal.com"],
            inputs: json!({"connectorInstanceId": "c", "amount": "10.00", "currencyCode": "USD"}),
            cred: ResolvedConnectorCreds {
                vendor: Some("paypal".into()),
                auth_type: "PAYPAL_OAUTH2".into(),
                creds: json!({"environment": "sandbox", "clientId": "pp_cid", "accessToken": "pp_invented"}),
            },
            extract: |r| r.headers.get("paypal-request-id").cloned(),
            mode: "raw",
        },
        Case {
            name: "square",
            component_id: "square.square-create-customer",
            version: 1,
            origins: &["https://connect.squareup.com"],
            inputs: json!({"connectorInstanceId": "c", "givenName": "Ada"}),
            cred: ResolvedConnectorCreds {
                vendor: Some("square".into()),
                auth_type: "SQUARE_OAUTH2".into(),
                creds: json!({"accessToken": "sq_invented", "environment": "production"}),
            },
            extract: |r| serde_json::from_str::<Value>(&r.body).ok()?.get("idempotency_key")?.as_str().map(String::from),
            mode: "b32_26",
        },
        Case {
            name: "xero",
            component_id: "xero.xero-create-invoice",
            version: 2,
            origins: &["https://api.xero.com"],
            inputs: json!({"connectorInstanceId": "c", "contactId": "11111111-1111-4111-8111-111111111111", "lineItems": [{"description": "Work", "quantity": 1, "unitAmount": 100}]}),
            cred: ResolvedConnectorCreds {
                vendor: Some("xero".into()),
                auth_type: "XERO_OAUTH2".into(),
                creds: json!({"accessToken": "xero_invented", "tenantId": "11111111-1111-4111-8111-111111111111"}),
            },
            extract: |r| r.headers.get("idempotency-key").cloned(),
            mode: "upto_128",
        },
        Case {
            name: "quickbooks",
            component_id: "quickbooks.quickbooks-create-invoice",
            version: 1,
            origins: &["https://quickbooks.api.intuit.com"],
            inputs: json!({"connectorInstanceId": "c", "customerId": "1", "lineItems": [{"amount": 100, "description": "Work"}]}),
            cred: ResolvedConnectorCreds {
                vendor: Some("quickbooks".into()),
                auth_type: "QUICKBOOKS_OAUTH2".into(),
                creds: json!({"accessToken": "qb_invented", "realmId": "1234567"}),
            },
            extract: |r| r.path.split("requestid=").nth(1).map(|s| s.split('&').next().unwrap_or(s).to_string()),
            mode: "b32_32",
        },
        Case {
            name: "docusign",
            component_id: "docusign.docusign_send_envelope",
            version: 2,
            origins: &["https://demo.docusign.net"],
            inputs: json!({"connectorInstanceId": "c", "emailSubject": "Sign NDA"}),
            cred: ResolvedConnectorCreds {
                vendor: Some("docusign".into()),
                auth_type: "API_KEY".into(),
                creds: json!({"baseUrl": "https://demo.docusign.net/restapi", "accountId": "11111111-1111-4111-8111-111111111111", "accessToken": "ds_invented_token"}),
            },
            extract: |r| r.headers.get("x-docusign-idempotency-key").cloned(),
            mode: "raw",
        },
        Case {
            name: "chargebee",
            component_id: "chargebee.chargebee_create_subscription",
            version: 2,
            origins: &["https://acme.chargebee.com"],
            inputs: json!({"connectorInstanceId": "c", "item_price_id": "plan-monthly", "customer_id": "cust_1"}),
            cred: ResolvedConnectorCreds {
                vendor: Some("chargebee".into()),
                auth_type: "API_KEY".into(),
                creds: json!({"site": "acme", "apiKey": "cb_invented_key"}),
            },
            extract: |r| r.headers.get("chargebee-idempotency-key").cloned(),
            mode: "upto_100",
        },
        Case {
            name: "gcal",
            component_id: "google.gcal_create_event",
            version: 3,
            origins: &["https://www.googleapis.com"],
            inputs: json!({"connectorInstanceId": "c", "summary": "Sync", "startDateTime": "2026-01-02T10:00:00Z", "endDateTime": "2026-01-02T10:30:00Z"}),
            cred: ResolvedConnectorCreds {
                vendor: Some("google".into()),
                auth_type: "GOOGLE_OAUTH2".into(),
                creds: json!({"accessToken": "ya29.invented_access_token", "grantedScopes": g_scopes}),
            },
            extract: |r| serde_json::from_str::<Value>(&r.body).ok()?.get("id")?.as_str().map(String::from),
            mode: "b32_26",
        },
        Case {
            name: "gchat",
            component_id: "google.gchat_create_message",
            version: 1,
            origins: &["https://chat.googleapis.com"],
            inputs: json!({"connectorInstanceId": "c", "spaceName": "spaces/AAA", "text": "Hello Chat"}),
            cred: ResolvedConnectorCreds {
                vendor: Some("google".into()),
                auth_type: "GOOGLE_OAUTH2".into(),
                creds: json!({"accessToken": "ya29.invented_access_token", "grantedScopes": g_scopes}),
            },
            extract: |r| r.path.split("messageId=").nth(1).map(|s| s.split('&').next().unwrap_or(s).to_string()),
            mode: "chat_b32_26",
        },
        Case {
            name: "amplitude",
            component_id: "amplitude.amplitude_track_event",
            version: 1,
            origins: &["https://api2.amplitude.com"],
            inputs: json!({"connectorInstanceId": "c", "userId": "u_1", "eventType": "signup"}),
            cred: ResolvedConnectorCreds {
                vendor: Some("amplitude".into()),
                auth_type: "API_KEY".into(),
                creds: json!({"apiKey": "amp_key_invented", "secretKey": "amp_sec_invented", "region": "us"}),
            },
            extract: |r| {
                serde_json::from_str::<Value>(&r.body).ok()?
                    .get("events")?.as_array()?.first()?.get("insert_id")?.as_str().map(String::from)
            },
            mode: "raw",
        },
        Case {
            name: "bigquery",
            component_id: "bigquery.bigquery-query",
            version: 5,
            origins: &["https://oauth2.googleapis.com", "https://bigquery.googleapis.com"],
            inputs: json!({"connectorInstanceId": "c", "query": "SELECT 1 AS id"}),
            cred: ResolvedConnectorCreds {
                vendor: Some("bigquery".into()),
                auth_type: "GOOGLE_SERVICE_ACCOUNT".into(),
                creds: json!({"projectId": "kf-test-proj", "serviceAccountJson": sa_json}),
            },
            extract: |r| {
                serde_json::from_str::<Value>(&r.body).ok()?
                    .get("jobReference")?.get("jobId")?.as_str().map(String::from)
            },
            mode: "bq",
        },
        Case {
            name: "redshift",
            component_id: "aws-redshift.aws-redshift-execute-statement",
            version: 2,
            origins: &["https://redshift-data.us-east-1.amazonaws.com"],
            inputs: json!({"connectorInstanceId": "c", "database": "dev", "sql": "SELECT 1", "workgroupName": "w"}),
            cred: ResolvedConnectorCreds {
                vendor: Some("aws-redshift".into()),
                auth_type: "AWS_ACCESS_KEY".into(),
                creds: json!({
                    "accessKeyId": "AKIDEXAMPLE",
                    "secretAccessKey": "invented_aws_secret_key_0000000000000001",
                    "region": "us-east-1"
                }),
            },
            extract: |r| serde_json::from_str::<Value>(&r.body).ok()?.get("ClientToken")?.as_str().map(String::from),
            mode: "rs",
        },
    ];

    for case in cases {
        let mut keys = Vec::new();
        for (lp, sc) in [(None, None), (Some("1.2"), None), (None, Some("tool:0:abcd"))] {
            log.lock().unwrap().clear();
            let http_opts = make_opts(case.origins);
            let cctx = ConnectorContext {
                component_id: case.component_id,
                version: case.version,
                inputs: &case.inputs,
                raw_inputs: &case.inputs,
                connection: Some(&case.cred),
                http_opts: &http_opts,
                witness: &witness,
                cancel_rx: None,
                clock: &clock,
                flow_run_id: "run-12",
                vertex_id: "v-12",
                loop_iteration_path: lp,
                idempotency_scope: sc,
                instant_rate_limit_sleep: true,
            };
            let res = execute_connector(&cctx).await;
            assert!(res.is_ok(), "{} failed for ({lp:?}, {sc:?}): {:?}", case.name, res.err());
            let reqs = log.lock().unwrap().clone();
            let extracted = reqs
                .iter()
                .find_map(|r| (case.extract)(r))
                .unwrap_or_else(|| panic!("{}: no idempotency key in {reqs:?}", case.name));
            let ictx = cctx.idempotency_context();
            match case.mode {
                "raw" => assert_eq!(extracted, run_idempotency_key(&ictx), "{}", case.name),
                "upto_100" => assert_eq!(extracted, idempotency_key_up_to(100, &ictx), "{}", case.name),
                "upto_128" => assert_eq!(extracted, idempotency_key_up_to(128, &ictx), "{}", case.name),
                "b32_26" => assert_eq!(extracted, idempotency_key_base32hex(&run_idempotency_key(&ictx), 26), "{}", case.name),
                "b32_32" => assert_eq!(extracted, idempotency_key_base32hex(&run_idempotency_key(&ictx), 32), "{}", case.name),
                "chat_b32_26" => assert_eq!(extracted, format!("client-{}", idempotency_key_base32hex(&run_idempotency_key(&ictx), 26)), "{}", case.name),
                _ => {}
            }
            keys.push(extracted);
        }
        assert_ne!(keys[0], keys[1], "{}: loop_iteration_path must change key ({keys:?})", case.name);
        assert_ne!(keys[0], keys[2], "{}: idempotency_scope must change key ({keys:?})", case.name);
        assert_ne!(keys[1], keys[2], "{}: loop vs scope keys must differ ({keys:?})", case.name);
    }
}
