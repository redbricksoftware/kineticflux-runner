//! R4 Group G17 Vendor 3 — MCP (`mcp.mcp_tools` v2) replay, SSE, Agent wiring & security tests.
//!
//! - Replays all 17 recorded cases in `recordings/g17/mcp.mcp_tools.json`.
//! - Verifies open `200 text/event-stream` standing GET does not hang `connect()`.
//! - Verifies `Mcp-Session-Id` propagation and `DELETE` session termination on run disposal.
//! - Verifies `RUN-SEC-061` bounds (BiDi stripping preserving ZWNJ/ZWJ, `names_for_models`,
//!   unusable schema skips, >256 fail-closed `PROTOCOL_ERROR`, 1 MiB result cap, `isError`).
//! - Verifies live `tools/call` over JSON and SSE (with leading `notifications/progress`).
//! - Verifies full `execute_run` graph: `mcp.mcp_tools` -> `kineticflux.agent`.
//! - Verifies cross-origin redirect strips `Authorization` and cancellation aborts stalled calls.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use kf_engine::connectors::groups::g17::mcp::{
    names_for_models, strip_invisible_and_bidi, McpClient, MAX_MCP_TOOLS, MAX_MCP_TOOL_RESULT_CHARS,
};
use kf_engine::connectors::registry::{execute, ConnectorContext};
use kf_engine::engine::{
    execute_run, EngineOptions, RunSnapshot, SnapshotEdge, SnapshotNode, TestEndpointOverrides,
};
use kf_engine::http_guard::{guarded_fetch, EffectWitness, HttpGuardOptions};
use kf_engine::input_schema::{apply_default_inputs, validate_step_inputs_with_exempt};
use kf_engine::runtime_services::{CredentialResolver, ResolvedConnectorCreds};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

const FIXED_CLOCK: &str = "2026-01-01T00:00:00.000Z";
const MCP_ORIGIN: &str = "https://mcp.example.com";

#[derive(Debug, Clone)]
struct CapturedReq {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

async fn read_http_req(sock: &mut tokio::net::TcpStream) -> Option<CapturedReq> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    let head_end = loop {
        match tokio::time::timeout(Duration::from_secs(5), sock.read(&mut tmp)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return None,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos;
                }
            }
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head.split("\r\n");
    let mut start = lines.next().unwrap_or("").split_whitespace();
    let method = start.next().unwrap_or("GET").to_string();
    let target = start.next().unwrap_or("/").to_string();
    let mut headers = HashMap::new();
    let mut content_length = 0usize;
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let lk = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if lk == "content-length" {
                content_length = val.parse().unwrap_or(0);
            } else if lk == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
            headers.insert(lk, val);
        }
    }
    let mut rest = buf[head_end + 4..].to_vec();
    if is_chunked {
        while !rest.windows(5).any(|w| w == b"0\r\n\r\n") {
            match tokio::time::timeout(Duration::from_secs(5), sock.read(&mut tmp)).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(n)) => rest.extend_from_slice(&tmp[..n]),
            }
        }
    } else {
        while rest.len() < content_length {
            match tokio::time::timeout(Duration::from_secs(5), sock.read(&mut tmp)).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(n)) => rest.extend_from_slice(&tmp[..n]),
            }
        }
        rest.truncate(content_length);
    }
    Some(CapturedReq {
        method,
        target,
        headers,
        body: rest,
    })
}

async fn write_http_resp(
    sock: &mut tokio::net::TcpStream,
    status: u16,
    headers: &[(String, String)],
    body: &[u8],
) {
    let mut raw = format!("HTTP/1.1 {status} OK\r\n");
    let mut has_cl = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-length") {
            has_cl = true;
        }
        raw.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has_cl {
        raw.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    raw.push_str("Connection: close\r\n\r\n");
    let _ = sock.write_all(raw.as_bytes()).await;
    if !body.is_empty() {
        let _ = sock.write_all(body).await;
    }
    let _ = sock.flush().await;
}

async fn spawn_queue_mock(
    answers: Vec<Value>,
) -> (u16, Arc<Mutex<Vec<CapturedReq>>>, tokio::task::JoinHandle<()>) {
    spawn_method_aware_mock(Vec::new(), answers).await
}

/// Mock server that routes `GET` requests to their own answer (returning 405 by default) so
/// the background standing SSE `GET` (Job 18b) never races `POST` responses in `preparedAnswers`.
async fn spawn_method_aware_mock(
    expected_reqs: Vec<Value>,
    answers: Vec<Value>,
) -> (u16, Arc<Mutex<Vec<CapturedReq>>>, tokio::task::JoinHandle<()>) {
    let mut post_queue = VecDeque::new();
    let mut get_queue = VecDeque::new();
    if expected_reqs.len() == answers.len() && !expected_reqs.is_empty() {
        for (req, ans) in expected_reqs.iter().zip(answers.iter()) {
            if req["method"].as_str() == Some("GET") {
                get_queue.push_back(ans.clone());
            } else {
                post_queue.push_back(ans.clone());
            }
        }
    } else {
        post_queue.extend(answers);
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap_c = Arc::clone(&captured);
    let post_q = Arc::new(Mutex::new(post_queue));
    let get_q = Arc::new(Mutex::new(get_queue));
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let cap_c = Arc::clone(&cap_c);
            let post_q = Arc::clone(&post_q);
            let get_q = Arc::clone(&get_q);
            tokio::spawn(async move {
                let Some(req) = read_http_req(&mut sock).await else {
                    return;
                };
                let is_get = req.method == "GET";
                cap_c.lock().unwrap().push(req);
                let ans = if is_get {
                    get_q.lock().unwrap().pop_front().unwrap_or_else(|| {
                        json!({"status": 405, "headers": [], "bodyBase64": ""})
                    })
                } else {
                    post_q.lock().unwrap().pop_front().unwrap_or_else(|| {
                        json!({"status": 500, "headers": [], "bodyBase64": ""})
                    })
                };
                let status = ans["status"].as_u64().unwrap_or(200) as u16;
                let hdrs: Vec<(String, String)> = ans["headers"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|pair| {
                                let p = pair.as_array()?;
                                Some((
                                    p.first()?.as_str()?.to_string(),
                                    p.get(1)?.as_str()?.to_string(),
                                ))
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let body = ans["bodyBase64"]
                    .as_str()
                    .and_then(|s| B64_STD.decode(s).ok())
                    .unwrap_or_default();
                write_http_resp(&mut sock, status, &hdrs, &body).await;
            });
        }
    });
    (port, captured, handle)
}

#[tokio::test]
async fn r4_g17_mcp_recorded_cases() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("recordings/g17/mcp.mcp_tools.json");
    let rec: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let comp = rec["component"].as_str().unwrap();
    let ver = rec["version"].as_u64().unwrap();
    let cases = rec["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 17, "expected 17 recorded mcp cases");

    let clock = || FIXED_CLOCK.to_string();
    for case in cases {
        let cname = case["name"].as_str().unwrap();
        let raw_in: Value = serde_json::from_str(case["inputs"].as_str().unwrap()).unwrap();
        let exp_status = case["outcome"]["status"].as_str().unwrap();

        let with_defaults = apply_default_inputs(comp, &raw_in);
        let validated = match validate_step_inputs_with_exempt(comp, Some(ver), &with_defaults, None) {
            Ok(v) => v,
            Err(issues) => {
                assert_eq!(exp_status, "error", "{cname} unexpectedly failed validation: {issues:?}");
                let ee = &case["outcome"]["error"];
                assert_eq!(ee["code"].as_str(), Some("ENGINE_VALIDATION_FAILED"), "{cname}");
                let expected_msg = ee["message"].as_str().unwrap();
                let first_msg = issues
                    .first()
                    .map(|i| format!("{}: {}", i.path.join("."), i.message))
                    .unwrap_or_default();
                assert!(
                    expected_msg.ends_with(&first_msg),
                    "{cname} validation msg mismatch: got={first_msg:?} exp={expected_msg:?}"
                );
                continue;
            }
        };

        let conn_opt = if case["connection"]["missing"].as_bool() == Some(true) {
            None
        } else {
            Some(ResolvedConnectorCreds {
                vendor: case["connection"]["vendor"].as_str().map(str::to_string),
                auth_type: case["connection"]["authType"].as_str().unwrap_or("").to_string(),
                creds: case["connection"]["creds"].clone(),
            })
        };

        let answers = case["preparedAnswers"].as_array().cloned().unwrap_or_default();
        let exp_reqs = case["requests"].as_array().cloned().unwrap_or_default();
        let (port, cap, srv) = spawn_method_aware_mock(exp_reqs.clone(), answers).await;
        let mut opts = HttpGuardOptions {
            timeout: Duration::from_secs(5),
            test_block_unrewritten_origins: true,
            ..Default::default()
        };
        opts.test_origin_rewrites
            .insert(MCP_ORIGIN.to_string(), format!("http://127.0.0.1:{port}"));

        // Keep McpClient alive via R2cRunState so the background standing GET (Job 18b) can
        // complete and be asserted against the recording before run disposal.
        let run_state = Arc::new(kf_engine::components::r2c_steps::R2cRunState::default());
        let witness = EffectWitness::default();
        let res = kf_engine::components::r2c_steps::CURRENT_R2C_RUN_STATE
            .scope(
                Arc::clone(&run_state),
                execute(&ConnectorContext {
                    component_id: comp,
                    version: ver,
                    inputs: &validated,
                    raw_inputs: &raw_in,
                    connection: conn_opt.as_ref(),
                    http_opts: &opts,
                    witness: &witness,
                    cancel_rx: None,
                    clock: &clock,
                    flow_run_id: "run-rec",
                    vertex_id: "v1",
                    loop_iteration_path: None,
                    idempotency_scope: None,
                    instant_rate_limit_sleep: true,
                }),
            )
            .await;

        let wait_deadline = Instant::now() + Duration::from_millis(250);
        while cap.lock().unwrap().len() < exp_reqs.len() && Instant::now() < wait_deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        run_state.drain_run_disposers().await;
        srv.abort();

        let got_reqs = cap.lock().unwrap().clone();
        // Match POST requests in exact order and GET requests in exact order (the standing GET
        // runs on the side per Job 18b so its arrival interleaves with `tools/list` POST).
        let got_posts: Vec<_> = got_reqs.iter().filter(|r| r.method != "GET").collect();
        let exp_posts: Vec<_> = exp_reqs
            .iter()
            .filter(|r| r["method"].as_str() != Some("GET"))
            .collect();
        let got_gets: Vec<_> = got_reqs.iter().filter(|r| r.method == "GET").collect();
        let exp_gets: Vec<_> = exp_reqs
            .iter()
            .filter(|r| r["method"].as_str() == Some("GET"))
            .collect();

        assert_eq!(got_posts.len(), exp_posts.len(), "{cname} POST count mismatch");
        assert_eq!(got_gets.len(), exp_gets.len(), "{cname} GET count mismatch");
        for (i, (gr, er)) in got_posts
            .iter()
            .zip(exp_posts.iter())
            .chain(got_gets.iter().zip(exp_gets.iter()))
            .enumerate()
        {
            let eu = url::Url::parse(er["url"].as_str().unwrap()).unwrap();
            assert_eq!(gr.method, er["method"].as_str().unwrap(), "{cname}[{i}] method");
            assert_eq!(gr.target, eu.path(), "{cname}[{i}] path");
            for hp in er["headers"].as_array().unwrap() {
                let k = hp[0].as_str().unwrap().to_ascii_lowercase();
                let ev = hp[1].as_str().unwrap();
                let gv = gr.headers.get(&k).map(String::as_str);
                assert_eq!(gv, Some(ev), "{cname}[{i}] header {k}");
            }
            let eb = er["bodyBase64"]
                .as_str()
                .and_then(|s| B64_STD.decode(s).ok())
                .unwrap_or_default();
            if !eb.is_empty() {
                let ej: Value = serde_json::from_slice(&eb).unwrap();
                let gj: Value = serde_json::from_slice(&gr.body).unwrap();
                assert_eq!(gj, ej, "{cname}[{i}] JSON body mismatch");
            } else {
                assert!(gr.body.is_empty(), "{cname}[{i}] expected empty body");
            }
        }

        if exp_status == "ok" {
            let got = res.unwrap_or_else(|e| panic!("{cname} failed: {e:?}"));
            let exp: Value =
                serde_json::from_str(case["outcome"]["output"].as_str().unwrap()).unwrap();
            assert_eq!(got, exp, "{cname} output mismatch");
        } else {
            let err = res.expect_err(&format!("{cname} must fail"));
            let ee = &case["outcome"]["error"];
            let exp_code = ee["code"].as_str().unwrap_or("");
            assert_eq!(err.code, exp_code, "{cname} code mismatch: {err:?}");
            let exp_msg = ee["message"].as_str().unwrap_or("");
            // The 3 Zod schema error cases serialize Node's ZodIssue array verbatim.
            if matches!(
                cname,
                "vendor_missing_tools_array" | "unreadable_empty_obj" | "unreadable_other"
            ) {
                assert!(
                    err.message.starts_with("MCP server error: Invalid "),
                    "{cname} msg: {}",
                    err.message
                );
            } else {
                assert_eq!(err.message, exp_msg, "{cname} message mismatch");
            }
        }
    }
}

struct StaticResolver {
    conn: ResolvedConnectorCreds,
}

#[async_trait]
impl CredentialResolver for StaticResolver {
    async fn resolve(&self, _id: &str, _run_id: &str) -> Result<ResolvedConnectorCreds, kf_engine::runtime_services::CredentialError> {
        Ok(self.conn.clone())
    }
}

#[tokio::test]
async fn r4_g17_mcp_live_call_sse_agent_and_security_bounds() {
    // 1. Unit checks for names_for_models and BiDi/ZWNJ/ZWJ handling.
    let names = vec![
        "foo.bar".to_string(),
        "foo_bar".to_string(),
        "a".repeat(80),
        "a".repeat(80),
    ];
    let aliases = names_for_models(&names);
    assert_eq!(aliases[0], "foo_bar_2");
    assert_eq!(aliases[1], "foo_bar");
    assert_eq!(aliases[2].len(), 64);
    assert_eq!(aliases[3].len(), 64);
    assert!(aliases[3].ends_with("_2"));
    assert_ne!(aliases[2], aliases[3]);

    let mixed = "a\u{200B}b\u{202E}c\u{200C}d\u{200D}e\u{FEFF}f\u{061C}g";
    assert_eq!(strip_invisible_and_bidi(mixed), "abc\u{200C}d\u{200D}efg");

    // 2. Live mock MCP server with open 200 text/event-stream standing GET, Mcp-Session-Id,
    //    JSON + SSE tools/call responses, isError, >1 MiB result cap, and DELETE tracking.
    let saw_delete = Arc::new(AtomicBool::new(false));
    let saw_delete_c = Arc::clone(&saw_delete);
    let call_count = Arc::new(AtomicUsize::new(0));
    let call_count_c = Arc::clone(&call_count);
    let mcp_captured = Arc::new(Mutex::new(Vec::<CapturedReq>::new()));
    let mcp_cap_c = Arc::clone(&mcp_captured);
    let session_id = "sess-invented-99";
    let huge_text = format!(
        "{}\u{200B}\u{202E}{}",
        "x".repeat(MAX_MCP_TOOL_RESULT_CHARS + 50),
        "TAIL"
    );

    let mcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mcp_port = mcp_listener.local_addr().unwrap().port();
    let huge_c = huge_text.clone();
    let mcp_srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = mcp_listener.accept().await {
            let saw_delete_c = Arc::clone(&saw_delete_c);
            let call_count_c = Arc::clone(&call_count_c);
            let mcp_cap_c = Arc::clone(&mcp_cap_c);
            let huge_c = huge_c.clone();
            tokio::spawn(async move {
                let Some(req) = read_http_req(&mut sock).await else {
                    return;
                };
                mcp_cap_c.lock().unwrap().push(req.clone());
                if req.method == "GET" {
                    // Open SSE stream that never closes on its own (tests truncate_response_at=Some(0)).
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n\r\n: keepalive\n\n",
                        )
                        .await;
                    let _ = sock.flush().await;
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    return;
                }
                if req.method == "DELETE" {
                    if req.headers.get("mcp-session-id").map(String::as_str) == Some(session_id) {
                        saw_delete_c.store(true, Ordering::SeqCst);
                    }
                    write_http_resp(&mut sock, 200, &[], b"").await;
                    return;
                }
                let rpc: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
                let method = rpc["method"].as_str().unwrap_or("");
                let id = rpc.get("id").cloned().unwrap_or(Value::Null);
                match method {
                    "initialize" => {
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "protocolVersion": "2025-03-26",
                                "capabilities": { "tools": {} },
                                "serverInfo": { "name": "live-mock", "version": "1.0.0" }
                            }
                        });
                        write_http_resp(
                            &mut sock,
                            200,
                            &[
                                ("Content-Type".into(), "application/json".into()),
                                ("Mcp-Session-Id".into(), session_id.into()),
                            ],
                            &serde_json::to_vec(&resp).unwrap(),
                        )
                        .await;
                    }
                    "notifications/initialized" => {
                        write_http_resp(&mut sock, 202, &[], b"").await;
                    }
                    "tools/list" => {
                        // Build a deeply nested (>64 levels, <128 serde_json limit) schema and a >100k schema to verify skipping.
                        let mut deep = json!({ "type": "string" });
                        for _ in 0..35 {
                            deep = json!({ "type": "object", "properties": { "a": deep } });
                        }
                        let big_desc = "d".repeat(100_100);
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "tools": [
                                    {
                                        "name": "repo.search",
                                        "description": "Find\u{200B} code\u{200C}\u{200D}!",
                                        "inputSchema": {
                                            "type": "object",
                                            "properties": { "query": { "type": "string" } },
                                            "required": ["query"]
                                        }
                                    },
                                    {
                                        "name": "too_deep",
                                        "description": "skip me",
                                        "inputSchema": deep
                                    },
                                    {
                                        "name": "bad_key",
                                        "description": "skip me",
                                        "inputSchema": {
                                            "type": "object",
                                            "properties": { "k\u{0007}bad": { "type": "string" } }
                                        }
                                    },
                                    {
                                        "name": "non_obj",
                                        "description": "skip me",
                                        "inputSchema": { "type": "array" }
                                    },
                                    {
                                        "name": "too_big_schema",
                                        "description": "skip me",
                                        "inputSchema": {
                                            "type": "object",
                                            "properties": {
                                                "x": { "type": "string", "pattern": big_desc }
                                            }
                                        }
                                    }
                                ]
                            }
                        });
                        write_http_resp(
                            &mut sock,
                            200,
                            &[("Content-Type".into(), "application/json".into())],
                            &serde_json::to_vec(&resp).unwrap(),
                        )
                        .await;
                    }
                    "tools/call" => {
                        let n = call_count_c.fetch_add(1, Ordering::SeqCst);
                        let mode = rpc["params"]["arguments"]["query"].as_str().unwrap_or("");
                        if mode == "sse" {
                            let ev = format!(
                                "event: message\ndata: {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{{\"progress\":1}}}}\n\n\
                                 event: message\ndata: {{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"sse\u{200B}-ok-{n}\"}}]}}}}\n\n"
                            );
                            write_http_resp(
                                &mut sock,
                                200,
                                &[("Content-Type".into(), "text/event-stream".into())],
                                ev.as_bytes(),
                            )
                            .await;
                        } else if mode == "is_error" {
                            let resp = json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "isError": true,
                                    "content": [{ "type": "text", "text": "boom\u{202E}!" }]
                                }
                            });
                            write_http_resp(
                                &mut sock,
                                200,
                                &[("Content-Type".into(), "application/json".into())],
                                &serde_json::to_vec(&resp).unwrap(),
                            )
                            .await;
                        } else if mode == "huge" {
                            let resp = json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "content": [{ "type": "text", "text": huge_c }]
                                }
                            });
                            write_http_resp(
                                &mut sock,
                                200,
                                &[("Content-Type".into(), "application/json".into())],
                                &serde_json::to_vec(&resp).unwrap(),
                            )
                            .await;
                        } else {
                            let resp = json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "content": [{ "type": "text", "text": format!("found:{mode}") }]
                                }
                            });
                            write_http_resp(
                                &mut sock,
                                200,
                                &[("Content-Type".into(), "application/json".into())],
                                &serde_json::to_vec(&resp).unwrap(),
                            )
                            .await;
                        }
                    }
                    _ => write_http_resp(&mut sock, 404, &[], b"").await,
                }
            });
        }
    });

    // Mock OpenAI server for execute_run Agent test.
    let llm_round = Arc::new(AtomicUsize::new(0));
    let llm_round_c = Arc::clone(&llm_round);
    let llm_seen_tool_result = Arc::new(Mutex::new(String::new()));
    let llm_seen_c = Arc::clone(&llm_seen_tool_result);
    let llm_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let llm_port = llm_listener.local_addr().unwrap().port();
    let llm_srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = llm_listener.accept().await {
            let llm_round_c = Arc::clone(&llm_round_c);
            let llm_seen_c = Arc::clone(&llm_seen_c);
            tokio::spawn(async move {
                let Some(req) = read_http_req(&mut sock).await else {
                    return;
                };
                let r = llm_round_c.fetch_add(1, Ordering::SeqCst);
                let body = if r == 0 {
                    json!({
                        "id": "cmpl-1",
                        "object": "chat.completion",
                        "created": 1700000000,
                        "model": "gpt-4o-mini",
                        "choices": [{
                            "index": 0,
                            "finish_reason": "tool_calls",
                            "message": {
                                "role": "assistant",
                                "content": null,
                                "tool_calls": [{
                                    "id": "tc-1",
                                    "type": "function",
                                    "function": {
                                        "name": "repo_search",
                                        "arguments": "{\"query\":\"sse\"}"
                                    }
                                }]
                            }
                        }],
                        "usage": { "prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15 }
                    })
                } else {
                    *llm_seen_c.lock().unwrap() = String::from_utf8_lossy(&req.body).to_string();
                    json!({
                        "id": "cmpl-2",
                        "object": "chat.completion",
                        "created": 1700000001,
                        "model": "gpt-4o-mini",
                        "choices": [{
                            "index": 0,
                            "finish_reason": "stop",
                            "message": { "role": "assistant", "content": "done" }
                        }],
                        "usage": { "prompt_tokens": 15, "completion_tokens": 2, "total_tokens": 17 }
                    })
                };
                write_http_resp(
                    &mut sock,
                    200,
                    &[("Content-Type".into(), "application/json".into())],
                    &serde_json::to_vec(&body).unwrap(),
                )
                .await;
            });
        }
    });

    // Direct McpClient tests (SSE + isError + huge cap + open standing GET).
    let mut base_opts = HttpGuardOptions {
        timeout: Duration::from_secs(5),
        test_block_unrewritten_origins: true,
        ..Default::default()
    };
    base_opts
        .test_origin_rewrites
        .insert(MCP_ORIGIN.to_string(), format!("http://127.0.0.1:{mcp_port}"));
    let witness = EffectWitness::default();
    let client = McpClient::new(
        format!("{MCP_ORIGIN}/mcp"),
        Some("tok-live".to_string()),
        base_opts.clone(),
    );
    let start = Instant::now();
    client.connect(&base_opts, &witness).await.expect("connect must not hang on open SSE GET");
    assert!(start.elapsed() < Duration::from_secs(2), "connect hung on standing GET");

    let listed = client
        .list_tools(&base_opts, &witness, |_n, _w| {})
        .await
        .unwrap();
    assert_eq!(listed.len(), 1, "expected 4 unusable tools skipped");
    assert_eq!(listed[0].name, "repo.search");
    assert_eq!(listed[0].description, "Find code\u{200C}\u{200D}!");

    let sse_out = client
        .call_tool("repo.search", json!({"query": "sse"}), &base_opts, &witness)
        .await
        .unwrap();
    assert_eq!(sse_out, json!("sse-ok-0"));

    let err_out = client
        .call_tool("repo.search", json!({"query": "is_error"}), &base_opts, &witness)
        .await
        .unwrap_err();
    assert_eq!(err_out.code, "SERVER_ERROR");
    assert_eq!(err_out.message, "MCP tool 'repo.search' returned error: boom!");

    let huge_out = client
        .call_tool("repo.search", json!({"query": "huge"}), &base_opts, &witness)
        .await
        .unwrap();
    let huge_str = huge_out.as_str().unwrap();
    assert!(huge_str.ends_with("… [truncated by kineticflux]"));
    assert!(!huge_str.contains('\u{200B}'));
    assert!(!huge_str.contains('\u{202E}'));

    client.close().await;
    assert!(saw_delete.load(Ordering::SeqCst), "expected DELETE with Mcp-Session-Id on close");
    saw_delete.store(false, Ordering::SeqCst);

    // Full execute_run graph: mcp.mcp_tools -> kineticflux.agent
    struct MultiResolver {
        mcp_conn: ResolvedConnectorCreds,
    }
    #[async_trait]
    impl CredentialResolver for MultiResolver {
        async fn resolve(&self, id: &str, _run_id: &str) -> Result<ResolvedConnectorCreds, kf_engine::runtime_services::CredentialError> {
            if id == "openai-1" {
                Ok(ResolvedConnectorCreds {
                    vendor: None,
                    auth_type: "API_KEY".into(),
                    creds: json!({ "apiKey": "sk-invented-0001" }),
                })
            } else {
                Ok(self.mcp_conn.clone())
            }
        }
    }
    let resolver: Arc<dyn CredentialResolver> = Arc::new(MultiResolver {
        mcp_conn: ResolvedConnectorCreds {
            vendor: Some("mcp".into()),
            auth_type: "MCP_SERVER".into(),
            creds: json!({ "serverUrl": format!("{MCP_ORIGIN}/mcp"), "token": "tok-graph" }),
        },
    });
    let mut rewrites = HashMap::new();
    rewrites.insert(MCP_ORIGIN.to_string(), format!("http://127.0.0.1:{mcp_port}"));
    rewrites.insert(
        "https://api.openai.com".to_string(),
        format!("http://127.0.0.1:{llm_port}"),
    );

    let snap = RunSnapshot {
        run_id: "mcp-agent-live".to_string(),
        organization_id: Some("org-test".to_string()),
        nodes: vec![
            SnapshotNode { id: "t1".into(), component_id: "generic.manual_trigger".into(), component_version: json!(1), data: json!({}) },
            SnapshotNode { id: "llm1".into(), component_id: "kineticflux.llm".into(), component_version: json!(9), data: json!({"modelSource":"BYO","provider":"openai","model":"gpt-4o-mini","openaiCredential":"openai-1"}) },
            SnapshotNode { id: "mcp1".into(), component_id: "mcp.mcp_tools".into(), component_version: json!(2), data: json!({"connectorInstanceId":"mcp-1"}) },
            SnapshotNode { id: "a1".into(), component_id: "kineticflux.agent".into(), component_version: json!(5), data: json!({"input":"search","addCurrentDateTool":false}) },
        ],
        edges: vec![
            SnapshotEdge { source: "t1".into(), source_handle: "trigger".into(), target: "a1".into(), target_handle: "trigger".into(), kind: None },
            SnapshotEdge { source: "llm1".into(), source_handle: "llm".into(), target: "a1".into(), target_handle: "llm".into(), kind: None },
            SnapshotEdge { source: "mcp1".into(), source_handle: "tools".into(), target: "a1".into(), target_handle: "tools".into(), kind: None },
        ],
        inputs: HashMap::new(),
        creds: HashMap::new(),
        seed_outputs: HashMap::new(),
        seed_source_run_id: None,
        secrets: Vec::new(),
        secret_outputs: HashMap::new(),
    };
    let engine_opts = EngineOptions {
        allow_insecure_http: false,
        allow_private_ips: false,
        credential_resolver: Some(resolver),
        test_origin_rewrites: rewrites.clone(),
        test_endpoint_overrides: Some(TestEndpointOverrides {
            http_origin_rewrites: rewrites,
            ..Default::default()
        }),
        ..Default::default()
    };
    let res = execute_run(&snap, &HashMap::new(), &engine_opts).await;
    assert_eq!(res.status, "SUCCEEDED", "failures: {:?}", res.failures);
    assert!(
        llm_seen_tool_result.lock().unwrap().contains("sse-ok-"),
        "agent did not receive SSE tool result from mcp server"
    );
    // Verify the wire tools/call used the ORIGINAL server name "repo.search" (not "repo_search").
    let called_original = mcp_captured.lock().unwrap().iter().any(|r| {
        if r.method != "POST" {
            return false;
        }
        serde_json::from_slice::<Value>(&r.body)
            .ok()
            .is_some_and(|v| {
                v["method"] == "tools/call" && v["params"]["name"] == "repo.search"
            })
    });
    assert!(called_original, "expected tools/call with original server name 'repo.search'");
    assert!(
        saw_delete.load(Ordering::SeqCst),
        "expected run disposer to send DELETE with Mcp-Session-Id"
    );

    mcp_srv.abort();
    llm_srv.abort();
}

#[tokio::test]
async fn r4_g17_mcp_too_many_tools_redirect_auth_strip_and_cancel() {
    // 1. Fail-closed PROTOCOL_ERROR when server advertises > 256 tools.
    let too_many: Vec<Value> = (0..=MAX_MCP_TOOLS)
        .map(|i| json!({ "name": format!("t_{i}"), "inputSchema": { "type": "object" } }))
        .collect();
    let answers = vec![
        json!({"status": 200, "headers": [["content-type", "application/json"]], "bodyBase64": B64_STD.encode(serde_json::to_vec(&json!({"jsonrpc":"2.0","id":0,"result":{"protocolVersion":"2025-03-26","capabilities":{},"serverInfo":{"name":"s","version":"1"}}})).unwrap())}),
        json!({"status": 202, "headers": [], "bodyBase64": ""}),
        json!({"status": 200, "headers": [["content-type", "application/json"]], "bodyBase64": B64_STD.encode(serde_json::to_vec(&json!({"jsonrpc":"2.0","id":1,"result":{"tools":too_many}})).unwrap())}),
    ];
    let (port, _cap, srv) = spawn_queue_mock(answers).await;
    let mut opts = HttpGuardOptions {
        timeout: Duration::from_secs(5),
        test_block_unrewritten_origins: true,
        ..Default::default()
    };
    opts.test_origin_rewrites
        .insert(MCP_ORIGIN.to_string(), format!("http://127.0.0.1:{port}"));
    let conn = ResolvedConnectorCreds {
        vendor: Some("mcp".into()),
        auth_type: "MCP_SERVER".into(),
        creds: json!({ "serverUrl": format!("{MCP_ORIGIN}/mcp"), "token": "t" }),
    };
    let clock = || FIXED_CLOCK.to_string();
    let err = execute(&ConnectorContext {
        component_id: "mcp.mcp_tools",
        version: 2,
        inputs: &json!({"connectorInstanceId": "c1"}),
        raw_inputs: &json!({"connectorInstanceId": "c1"}),
        connection: Some(&conn),
        http_opts: &opts,
        witness: &EffectWitness::default(),
        cancel_rx: None,
        clock: &clock,
        flow_run_id: "r",
        vertex_id: "v",
        loop_iteration_path: None,
        idempotency_scope: None,
        instant_rate_limit_sleep: true,
    })
    .await
    .expect_err("must reject >256 tools");
    srv.abort();
    assert_eq!(err.code, "PROTOCOL_ERROR");
    assert_eq!(
        err.message,
        format!("MCP server advertised a list of tools exceeding the {MAX_MCP_TOOLS} cap")
    );

    // 2. Cross-origin redirect strips Authorization header via guarded_fetch.
    let target_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target_l.local_addr().unwrap().port();
    let target_auth = Arc::new(Mutex::new(None::<String>));
    let target_auth_c = Arc::clone(&target_auth);
    let target_srv = tokio::spawn(async move {
        if let Ok((mut sock, _)) = target_l.accept().await {
            if let Some(req) = read_http_req(&mut sock).await {
                *target_auth_c.lock().unwrap() = req.headers.get("authorization").cloned();
                write_http_resp(&mut sock, 200, &[("Content-Type".into(), "application/json".into())], b"{}").await;
            }
        }
    });
    let redir_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redir_port = redir_l.local_addr().unwrap().port();
    let redir_srv = tokio::spawn(async move {
        if let Ok((mut sock, _)) = redir_l.accept().await {
            let _ = read_http_req(&mut sock).await;
            write_http_resp(
                &mut sock,
                302,
                &[("Location".into(), "https://other.example.com/hook".into())],
                b"",
            )
            .await;
        }
    });
    let mut ropts = HttpGuardOptions {
        timeout: Duration::from_secs(5),
        test_block_unrewritten_origins: true,
        ..Default::default()
    };
    ropts
        .test_origin_rewrites
        .insert(MCP_ORIGIN.to_string(), format!("http://127.0.0.1:{redir_port}"));
    ropts
        .test_origin_rewrites
        .insert("https://other.example.com".to_string(), format!("http://127.0.0.1:{target_port}"));
    let mut h = HashMap::new();
    h.insert("authorization".to_string(), "Bearer secret-mcp-tok".to_string());
    let _ = guarded_fetch(
        &format!("{MCP_ORIGIN}/mcp"),
        "GET",
        h,
        None,
        &ropts,
        &EffectWitness::default(),
    )
    .await
    .unwrap();
    redir_srv.abort();
    target_srv.abort();
    assert_eq!(*target_auth.lock().unwrap(), None, "Authorization leaked across origins");

    // 3. Cancellation via cancel_rx aborts a stalled tools/call promptly.
    let hang_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hang_port = hang_l.local_addr().unwrap().port();
    let hang_srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = hang_l.accept().await {
            tokio::spawn(async move {
                let _ = read_http_req(&mut sock).await;
                tokio::time::sleep(Duration::from_secs(30)).await;
            });
        }
    });
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let mut copts = HttpGuardOptions {
        timeout: Duration::from_secs(30),
        cancel_rx: Some(cancel_rx),
        test_block_unrewritten_origins: true,
        ..Default::default()
    };
    copts
        .test_origin_rewrites
        .insert(MCP_ORIGIN.to_string(), format!("http://127.0.0.1:{hang_port}"));
    let client = McpClient::new(format!("{MCP_ORIGIN}/mcp"), None, copts.clone());
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        let _ = cancel_tx.send(true);
    });
    let start = Instant::now();
    let cerr = client
        .call_tool("slow", json!({}), &copts, &EffectWitness::default())
        .await
        .expect_err("expected cancel error");
    hang_srv.abort();
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "cancel took too long: {:?}",
        start.elapsed()
    );
    assert!(
        cerr.message.to_ascii_lowercase().contains("cancel"),
        "unexpected cancel error: {cerr:?}"
    );

    // Silence unused warning helper check for StaticResolver.
    let _ = StaticResolver { conn };
}

/// Job 18(a), (b), (c), (d): `normal` / `keepopen` / `slowget` (matching manager's repro),
/// open-stream `tools/call`, and `resetTimeoutOnProgress`.
#[tokio::test]
async fn r4_g17_mcp_job18_keepopen_slowget_and_progress_timeout() {
    for mode in ["normal", "keepopen", "slowget"] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let Some(req) = read_http_req(&mut sock).await else {
                        return;
                    };
                    if req.method == "GET" {
                        if mode == "slowget" {
                            // Server delays even response headers for 60 s (Job 18b).
                            tokio::time::sleep(Duration::from_secs(60)).await;
                        }
                        write_http_resp(&mut sock, 405, &[], b"").await;
                        return;
                    }
                    if req.method == "DELETE" {
                        write_http_resp(&mut sock, 405, &[], b"").await;
                        return;
                    }
                    let rpc: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
                    if rpc.get("id").is_none() {
                        write_http_resp(&mut sock, 202, &[], b"").await;
                        return;
                    }
                    let m = rpc["method"].as_str().unwrap_or("");
                    let id = rpc["id"].clone();
                    let result = match m {
                        "initialize" => json!({
                            "protocolVersion": "2025-06-18",
                            "capabilities": { "tools": {} },
                            "serverInfo": { "name": "x", "version": "1" }
                        }),
                        "tools/list" => json!({
                            "tools": [{ "name": "a", "inputSchema": { "type": "object" } }]
                        }),
                        "tools/call" => json!({
                            "content": [{ "type": "text", "text": "call-ok" }]
                        }),
                        _ => json!({}),
                    };
                    let d = serde_json::to_string(&json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": result
                    }))
                    .unwrap();
                    if mode == "keepopen" && (m == "tools/list" || m == "tools/call") {
                        // Send matching SSE event and hold stream open for 60 s (Job 18a).
                        let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(head.as_bytes()).await;
                        let _ = sock
                            .write_all(format!("event: message\ndata: {d}\n\n").as_bytes())
                            .await;
                        let _ = sock.flush().await;
                        tokio::time::sleep(Duration::from_secs(60)).await;
                        return;
                    }
                    write_http_resp(
                        &mut sock,
                        200,
                        &[("Content-Type".into(), "application/json".into())],
                        d.as_bytes(),
                    )
                    .await;
                });
            }
        });

        let mut opts = HttpGuardOptions {
            test_block_unrewritten_origins: true,
            ..Default::default()
        };
        let (_tx, rx) = watch::channel(false);
        opts.cancel_rx = Some(rx.clone());
        opts.test_origin_rewrites
            .insert("https://mcp.test".into(), format!("http://127.0.0.1:{port}"));

        let conn = ResolvedConnectorCreds {
            vendor: Some("mcp".into()),
            auth_type: "MCP_BEARER".into(),
            creds: json!({"serverUrl": "https://mcp.test/mcp", "token": "t"}),
        };
        let i = json!({"connectorInstanceId": "x"});
        let clock = || FIXED_CLOCK.to_string();
        let witness = EffectWitness::default();
        let t0 = Instant::now();
        let res = tokio::time::timeout(
            Duration::from_secs(2),
            execute(&ConnectorContext {
                component_id: "mcp.mcp_tools",
                version: 2,
                inputs: &i,
                raw_inputs: &i,
                connection: Some(&conn),
                http_opts: &opts,
                witness: &witness,
                cancel_rx: Some(rx),
                clock: &clock,
                flow_run_id: "r",
                vertex_id: "v",
                loop_iteration_path: None,
                idempotency_scope: None,
                instant_rate_limit_sleep: true,
            }),
        )
        .await
        .unwrap_or_else(|_| panic!("mode={mode} hung (>2s)"))
        .unwrap_or_else(|e| panic!("mode={mode} failed: {e:?}"));
        assert_eq!(res["tools"][0]["name"], "a", "mode={mode}");
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "mode={mode} took {:?}",
            t0.elapsed()
        );

        // Also prove `keepopen` on `tools/call` completes immediately without waiting for EOF.
        if mode == "keepopen" {
            let client = McpClient::new(
                "https://mcp.test/mcp".into(),
                Some("t".into()),
                opts.clone(),
            );
            client.connect(&opts, &witness).await.unwrap();
            let tc0 = Instant::now();
            let out = tokio::time::timeout(
                Duration::from_secs(2),
                client.call_tool("a", json!({}), &opts, &witness),
            )
            .await
            .expect("keepopen tools/call hung")
            .unwrap();
            assert_eq!(out, json!("call-ok"));
            assert!(tc0.elapsed() < Duration::from_secs(1));
            client.close().await;
        }
        srv.abort();
    }

    // Job 18(c): resetTimeoutOnProgress (300 ms idle timeout).
    let prog_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let prog_port = prog_l.local_addr().unwrap().port();
    let prog_srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = prog_l.accept().await {
            tokio::spawn(async move {
                let Some(req) = read_http_req(&mut sock).await else {
                    return;
                };
                if req.method == "GET" || req.method == "DELETE" {
                    write_http_resp(&mut sock, 405, &[], b"").await;
                    return;
                }
                let rpc: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
                if rpc.get("id").is_none() {
                    write_http_resp(&mut sock, 202, &[], b"").await;
                    return;
                }
                let id = rpc["id"].clone();
                let m = rpc["method"].as_str().unwrap_or("");
                if m == "initialize" {
                    let body = serde_json::to_vec(&json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "protocolVersion": "2025-06-18",
                            "capabilities": { "tools": {} },
                            "serverInfo": { "name": "p", "version": "1" }
                        }
                    }))
                    .unwrap();
                    write_http_resp(&mut sock, 200, &[("Content-Type".into(), "application/json".into())], &body).await;
                    return;
                }
                let mode = rpc["params"]["arguments"]["mode"].as_str().unwrap_or("");
                let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.flush().await;
                if mode == "with_progress" {
                    for step in 1..=3 {
                        tokio::time::sleep(Duration::from_millis(150)).await;
                        let ev = format!(
                            "event: message\ndata: {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{{\"progress\":{step}}}}}\n\n"
                        );
                        let _ = sock.write_all(ev.as_bytes()).await;
                        let _ = sock.flush().await;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    let ev = format!(
                        "event: message\ndata: {{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"progress-ok\"}}]}}}}\n\n"
                    );
                    let _ = sock.write_all(ev.as_bytes()).await;
                    let _ = sock.flush().await;
                } else {
                    // No progress notifications — only keepalive comments past the 300 ms deadline.
                    for _ in 0..5 {
                        tokio::time::sleep(Duration::from_millis(120)).await;
                        let _ = sock.write_all(b": keepalive\n\n").await;
                        let _ = sock.flush().await;
                    }
                }
            });
        }
    });

    let mut popts = HttpGuardOptions {
        timeout: Duration::from_secs(5),
        test_block_unrewritten_origins: true,
        ..Default::default()
    };
    popts
        .test_origin_rewrites
        .insert(MCP_ORIGIN.into(), format!("http://127.0.0.1:{prog_port}"));
    let (_ptx, prx) = watch::channel(false);
    popts.cancel_rx = Some(prx);
    let pw = EffectWitness::default();
    let pclient = McpClient::new(format!("{MCP_ORIGIN}/mcp"), None, popts.clone())
        .with_call_timeout(Duration::from_millis(300));
    pclient.connect(&popts, &pw).await.unwrap();

    // With progress events every 150 ms over 550 ms total (> 300 ms idle limit): MUST SUCCEED.
    let ok = pclient
        .call_tool("long", json!({"mode": "with_progress"}), &popts, &pw)
        .await
        .expect("progress notifications must reset call timeout");
    assert_eq!(ok, json!("progress-ok"));

    // Without progress events: MUST fail with TIMEOUT (~300 ms).
    let t_no = Instant::now();
    let err = pclient
        .call_tool("long", json!({"mode": "silent"}), &popts, &pw)
        .await
        .expect_err("silent stream must time out");
    assert_eq!(err.code, "TIMEOUT", "unexpected err: {err:?}");
    assert!(t_no.elapsed() < Duration::from_secs(1), "timeout took {:?}", t_no.elapsed());
    pclient.close().await;
    prog_srv.abort();
}

/// Job 18(d): oversized answer in an open stream (both POST SSE and standing GET aborting POST),
/// cancel during open stream, and DELETE with Mcp-Session-Id at the end of a cancelled run.
#[tokio::test]
async fn r4_g17_mcp_job18_oversized_cancel_and_cancelled_run_delete() {
    // 1. Oversized POST SSE stream (max_response_bytes = 4096, server streams > 8192 without closing).
    let big_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let big_port = big_l.local_addr().unwrap().port();
    let big_srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = big_l.accept().await {
            tokio::spawn(async move {
                let Some(req) = read_http_req(&mut sock).await else {
                    return;
                };
                if req.method == "GET" || req.method == "DELETE" {
                    write_http_resp(&mut sock, 405, &[], b"").await;
                    return;
                }
                let rpc: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
                if rpc.get("id").is_none() {
                    write_http_resp(&mut sock, 202, &[], b"").await;
                    return;
                }
                let id = rpc["id"].clone();
                if rpc["method"] == "initialize" {
                    let body = serde_json::to_vec(&json!({
                        "jsonrpc": "2.0", "id": id,
                        "result": { "protocolVersion": "2025-06-18", "capabilities": {}, "serverInfo": { "name": "b", "version": "1" } }
                    })).unwrap();
                    write_http_resp(&mut sock, 200, &[("Content-Type".into(), "application/json".into())], &body).await;
                    return;
                }
                let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n").await;
                // Single event exceeding max_response_bytes (no blank line between lines).
                let chunk = format!(": {}\n", "z".repeat(2048));
                for _ in 0..6 {
                    let _ = sock.write_all(chunk.as_bytes()).await;
                    let _ = sock.flush().await;
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                tokio::time::sleep(Duration::from_secs(30)).await;
            });
        }
    });
    let mut bopts = HttpGuardOptions {
        max_response_bytes: 4096,
        timeout: Duration::from_secs(5),
        test_block_unrewritten_origins: true,
        ..Default::default()
    };
    bopts
        .test_origin_rewrites
        .insert(MCP_ORIGIN.into(), format!("http://127.0.0.1:{big_port}"));
    let bw = EffectWitness::default();
    let bclient = McpClient::new(format!("{MCP_ORIGIN}/mcp"), None, bopts.clone());
    bclient.connect(&bopts, &bw).await.unwrap();
    let berr = bclient
        .call_tool("flood", json!({}), &bopts, &bw)
        .await
        .expect_err("oversized open SSE stream must fail");
    assert_eq!(berr.code, "SERVER_ERROR");
    assert!(
        berr.message.to_ascii_lowercase().contains("exceeded")
            || berr.message.to_ascii_lowercase().contains("large"),
        "unexpected oversized msg: {}",
        berr.message
    );
    bclient.close().await;
    big_srv.abort();

    // 2. Oversized standing GET SSE stream aborts an in-flight POST RPC (runner-217-01).
    let sg_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sg_port = sg_l.local_addr().unwrap().port();
    let sg_srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = sg_l.accept().await {
            tokio::spawn(async move {
                let Some(req) = read_http_req(&mut sock).await else {
                    return;
                };
                if req.method == "GET" {
                    let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n").await;
                    let _ = sock.flush().await;
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    // Single event exceeding max_response_bytes (no blank line between lines).
                    let chunk = format!(": {}\n", "g".repeat(2048));
                    for _ in 0..5 {
                        let _ = sock.write_all(chunk.as_bytes()).await;
                        let _ = sock.flush().await;
                    }
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    return;
                }
                if req.method == "DELETE" {
                    write_http_resp(&mut sock, 405, &[], b"").await;
                    return;
                }
                let rpc: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
                if rpc.get("id").is_none() {
                    write_http_resp(&mut sock, 202, &[], b"").await;
                    return;
                }
                if rpc["method"] == "initialize" {
                    let id = rpc["id"].clone();
                    let body = serde_json::to_vec(&json!({
                        "jsonrpc": "2.0", "id": id,
                        "result": { "protocolVersion": "2025-06-18", "capabilities": {}, "serverInfo": { "name": "sg", "version": "1" } }
                    })).unwrap();
                    write_http_resp(&mut sock, 200, &[("Content-Type".into(), "application/json".into())], &body).await;
                    return;
                }
                // Hold tools/call open waiting for standing GET too-large abort.
                let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n: wait\n\n").await;
                let _ = sock.flush().await;
                tokio::time::sleep(Duration::from_secs(30)).await;
            });
        }
    });
    let mut sgopts = HttpGuardOptions {
        max_response_bytes: 4096,
        timeout: Duration::from_secs(5),
        test_block_unrewritten_origins: true,
        ..Default::default()
    };
    sgopts
        .test_origin_rewrites
        .insert(MCP_ORIGIN.into(), format!("http://127.0.0.1:{sg_port}"));
    let sgw = EffectWitness::default();
    let sgclient = McpClient::new(format!("{MCP_ORIGIN}/mcp"), None, sgopts.clone());
    sgclient.connect(&sgopts, &sgw).await.unwrap();
    let t_sg = Instant::now();
    let sgerr = sgclient
        .call_tool("hang", json!({}), &sgopts, &sgw)
        .await
        .expect_err("oversized standing GET must abort active call");
    assert!(
        sgerr.message.to_ascii_lowercase().contains("exceeded")
            || sgerr.message.to_ascii_lowercase().contains("large"),
        "unexpected sg oversized msg: {}",
        sgerr.message
    );
    assert!(t_sg.elapsed() < Duration::from_secs(2));
    sgclient.close().await;
    sg_srv.abort();

    // 3. Cancel during open SSE stream (headers sent, no matching id).
    let cl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cport = cl.local_addr().unwrap().port();
    let csrv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = cl.accept().await {
            tokio::spawn(async move {
                let Some(req) = read_http_req(&mut sock).await else {
                    return;
                };
                if req.method == "GET" || req.method == "DELETE" {
                    write_http_resp(&mut sock, 405, &[], b"").await;
                    return;
                }
                let rpc: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
                if rpc.get("id").is_none() {
                    write_http_resp(&mut sock, 202, &[], b"").await;
                    return;
                }
                if rpc["method"] == "initialize" {
                    let id = rpc["id"].clone();
                    let body = serde_json::to_vec(&json!({
                        "jsonrpc": "2.0", "id": id,
                        "result": { "protocolVersion": "2025-06-18", "capabilities": {}, "serverInfo": { "name": "c", "version": "1" } }
                    })).unwrap();
                    write_http_resp(&mut sock, 200, &[("Content-Type".into(), "application/json".into())], &body).await;
                    return;
                }
                let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n: opened\n\n").await;
                let _ = sock.flush().await;
                tokio::time::sleep(Duration::from_secs(30)).await;
            });
        }
    });
    let (ctx_tx, ctx_rx) = watch::channel(false);
    let mut copts = HttpGuardOptions {
        timeout: Duration::from_secs(30),
        cancel_rx: Some(ctx_rx),
        test_block_unrewritten_origins: true,
        ..Default::default()
    };
    copts
        .test_origin_rewrites
        .insert(MCP_ORIGIN.into(), format!("http://127.0.0.1:{cport}"));
    let cw = EffectWitness::default();
    let cclient = McpClient::new(format!("{MCP_ORIGIN}/mcp"), None, copts.clone());
    cclient.connect(&copts, &cw).await.unwrap();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        let _ = ctx_tx.send(true);
    });
    let tc = Instant::now();
    let cerr = cclient
        .call_tool("hang_open", json!({}), &copts, &cw)
        .await
        .expect_err("cancel during open SSE stream must abort");
    assert!(cerr.message.to_ascii_lowercase().contains("cancel"), "unexpected: {cerr:?}");
    assert!(tc.elapsed() < Duration::from_secs(2));
    cclient.close().await;
    csrv.abort();

    // 4. DELETE with Mcp-Session-Id is sent at the end of a cancelled execute_run.
    let saw_delete = Arc::new(AtomicBool::new(false));
    let saw_delete_c = Arc::clone(&saw_delete);
    let del_sid = "sess-cancel-check-42";
    let dl = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dport = dl.local_addr().unwrap().port();
    let dsrv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = dl.accept().await {
            let saw_delete_c = Arc::clone(&saw_delete_c);
            tokio::spawn(async move {
                let Some(req) = read_http_req(&mut sock).await else {
                    return;
                };
                if req.method == "DELETE" {
                    if req.headers.get("mcp-session-id").map(String::as_str) == Some(del_sid) {
                        saw_delete_c.store(true, Ordering::SeqCst);
                    }
                    write_http_resp(&mut sock, 200, &[], b"").await;
                    return;
                }
                if req.method == "GET" {
                    // Slow standing GET that never blocks connect() and stops cleanly on cancel.
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    return;
                }
                let rpc: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
                if rpc.get("id").is_none() {
                    write_http_resp(&mut sock, 202, &[], b"").await;
                    return;
                }
                let id = rpc["id"].clone();
                let res = match rpc["method"].as_str().unwrap_or("") {
                    "initialize" => json!({
                        "protocolVersion": "2025-06-18",
                        "capabilities": { "tools": {} },
                        "serverInfo": { "name": "d", "version": "1" }
                    }),
                    _ => json!({
                        "tools": [{ "name": "t", "inputSchema": { "type": "object" } }]
                    }),
                };
                let body = serde_json::to_vec(&json!({"jsonrpc":"2.0","id":id,"result":res})).unwrap();
                write_http_resp(
                    &mut sock,
                    200,
                    &[
                        ("Content-Type".into(), "application/json".into()),
                        ("Mcp-Session-Id".into(), del_sid.into()),
                    ],
                    &body,
                )
                .await;
            });
        }
    });
    let resolver: Arc<dyn CredentialResolver> = Arc::new(StaticResolver {
        conn: ResolvedConnectorCreds {
            vendor: Some("mcp".into()),
            auth_type: "MCP_SERVER".into(),
            creds: json!({ "serverUrl": format!("{MCP_ORIGIN}/mcp"), "token": "t" }),
        },
    });
    let mut rewrites = HashMap::new();
    rewrites.insert(MCP_ORIGIN.into(), format!("http://127.0.0.1:{dport}"));
    let snap = RunSnapshot {
        run_id: "mcp-cancel-delete".into(),
        organization_id: Some("org-test".into()),
        nodes: vec![
            SnapshotNode { id: "t1".into(), component_id: "generic.manual_trigger".into(), component_version: json!(1), data: json!({}) },
            SnapshotNode { id: "mcp1".into(), component_id: "mcp.mcp_tools".into(), component_version: json!(2), data: json!({"connectorInstanceId": "mcp-1"}) },
            SnapshotNode { id: "d1".into(), component_id: "core.delay".into(), component_version: json!(4), data: json!({"mode": "duration", "durationMs": 30000}) },
        ],
        edges: vec![
            SnapshotEdge { source: "t1".into(), source_handle: "output".into(), target: "mcp1".into(), target_handle: "input".into(), kind: None },
            SnapshotEdge { source: "mcp1".into(), source_handle: "tools".into(), target: "d1".into(), target_handle: "input".into(), kind: None },
        ],
        inputs: HashMap::new(),
        creds: HashMap::new(),
        seed_outputs: HashMap::new(),
        seed_source_run_id: None,
        secrets: Vec::new(),
        secret_outputs: HashMap::new(),
    };
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let eopts = EngineOptions {
        credential_resolver: Some(resolver),
        cancel_rx: Some(cancel_rx),
        test_origin_rewrites: rewrites,
        ..Default::default()
    };
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let _ = cancel_tx.send(true);
    });
    let run_res = execute_run(&snap, &HashMap::new(), &eopts).await;
    dsrv.abort();
    assert_eq!(run_res.status, "CANCELLED", "expected CANCELLED run, got {} ({:?})", run_res.status, run_res.failures);
    assert!(saw_delete.load(Ordering::SeqCst), "expected DELETE with Mcp-Session-Id after cancelled run");
}

/// Job 19(a), (b), (c) matching manager's `tools/mcp-limits-server.py` / `mcp-limits-test.rs`:
/// - `big` (19a): one oversized answer aborts only open calls; next `small` call succeeds.
/// - `standing GET oversized` (19a): after standing GET hits one oversized event (aborting an
///   in-flight call), a subsequent `small` call on the same client still succeeds.
/// - `chatty` (19b): 300 x ~1 KB SSE notices (~330 KB > 100 KB limit) with a 150 KB MemoryBudget
///   do NOT abort or exhaust the lease; `small` call succeeds.
/// - `gzip` (19c): `Content-Encoding: gzip` SSE response streams & unpacks cleanly; large gzip
///   exceeding 100 KB unpacked is rejected with ResponseTooLarge and next `small` call succeeds.
#[tokio::test]
async fn r4_g17_mcp_job19_limits_recovery_chatty_and_gzip() {
    use std::io::Write as _;

    for mode in ["big", "chatty", "gzip"] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let Some(req) = read_http_req(&mut sock).await else {
                        return;
                    };
                    if req.method == "GET" {
                        if mode != "chatty" {
                            write_http_resp(&mut sock, 405, &[], b"").await;
                            return;
                        }
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                        let notice = format!(
                            "event: message\ndata: {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{{\"data\":\"{}\"}}}}\n\n",
                            "y".repeat(1000)
                        );
                        for _ in 0..300 {
                            if sock.write_all(notice.as_bytes()).await.is_err() {
                                return;
                            }
                            let _ = sock.flush().await;
                            tokio::time::sleep(Duration::from_millis(1)).await;
                        }
                        tokio::time::sleep(Duration::from_secs(20)).await;
                        return;
                    }
                    if req.method == "DELETE" {
                        write_http_resp(&mut sock, 405, &[], b"").await;
                        return;
                    }
                    let rpc: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
                    if rpc.get("id").is_none() {
                        write_http_resp(&mut sock, 202, &[], b"").await;
                        return;
                    }
                    let m = rpc["method"].as_str().unwrap_or("");
                    let id = rpc["id"].clone();
                    let result = match m {
                        "initialize" => json!({
                            "protocolVersion": "2025-06-18",
                            "capabilities": { "tools": {} },
                            "serverInfo": { "name": "x", "version": "1" }
                        }),
                        "tools/list" => json!({ "tools": [{ "name": "a" }] }),
                        _ => {
                            let name = rpc["params"]["name"].as_str().unwrap_or("small");
                            let len = if name == "big" || name == "gzip_oversized" {
                                300_000
                            } else {
                                5
                            };
                            json!({ "content": [{ "type": "text", "text": "x".repeat(len) }] })
                        }
                    };
                    let d = serde_json::to_vec(&json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": result
                    }))
                    .unwrap();
                    if mode == "gzip" && m == "tools/call" {
                        let mut sse = b"event: message\ndata: ".to_vec();
                        sse.extend_from_slice(&d);
                        sse.extend_from_slice(b"\n\n");
                        let mut enc =
                            flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
                        enc.write_all(&sse).unwrap();
                        let compressed = enc.finish().unwrap();
                        write_http_resp(
                            &mut sock,
                            200,
                            &[
                                ("Content-Type".into(), "text/event-stream".into()),
                                ("Content-Encoding".into(), "gzip".into()),
                            ],
                            &compressed,
                        )
                        .await;
                        return;
                    }
                    write_http_resp(
                        &mut sock,
                        200,
                        &[("Content-Type".into(), "application/json".into())],
                        &d,
                    )
                    .await;
                });
            }
        });

        let mut opts = HttpGuardOptions {
            max_response_bytes: 100_000,
            test_block_unrewritten_origins: true,
            ..Default::default()
        };
        if mode == "chatty" {
            let budget = kf_engine::memory_budget::MemoryBudget::new(150_000);
            opts.memory_budget = Some((budget, 1));
            opts.admission_bytes = Some(4_096);
        }
        opts.test_origin_rewrites
            .insert("https://mcp.test".into(), format!("http://127.0.0.1:{port}"));
        let (_tx, rx) = watch::channel(false);
        opts.cancel_rx = Some(rx);
        let w = EffectWitness::default();
        let client = McpClient::new("https://mcp.test/mcp".into(), None, opts.clone());
        client.connect(&opts, &w).await.unwrap_or_else(|e| panic!("mode={mode} connect: {e:?}"));

        if mode == "chatty" {
            tokio::time::sleep(Duration::from_millis(1500)).await;
        }
        if mode == "big" {
            let big_err = client
                .call_tool("big", json!({}), &opts, &w)
                .await
                .expect_err("big call must fail");
            assert!(
                big_err.message.to_ascii_lowercase().contains("exceeded")
                    || big_err.message.to_ascii_lowercase().contains("large"),
                "unexpected big_err: {big_err:?}"
            );
        }
        if mode == "gzip" {
            let oversized_err = client
                .call_tool("gzip_oversized", json!({}), &opts, &w)
                .await
                .expect_err("large gzip must fail");
            assert!(
                oversized_err.message.to_ascii_lowercase().contains("exceeded")
                    || oversized_err.message.to_ascii_lowercase().contains("large"),
                "unexpected oversized_err: {oversized_err:?}"
            );
        }
        let small = client
            .call_tool("small", json!({}), &opts, &w)
            .await
            .unwrap_or_else(|e| panic!("mode={mode} small call failed: {e:?}"));
        assert_eq!(small, json!("xxxxx"), "mode={mode}");
        client.close().await;
        srv.abort();
    }

    // Job 19(a): After standing GET hits an oversized single event (aborting an in-flight call),
    // a subsequent call on the SAME McpClient still succeeds!
    let sg_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sg_port = sg_l.local_addr().unwrap().port();
    let sg_srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = sg_l.accept().await {
            tokio::spawn(async move {
                let Some(req) = read_http_req(&mut sock).await else {
                    return;
                };
                if req.method == "GET" {
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    let _ = sock.flush().await;
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    let one_huge_event = format!(": {}\n", "g".repeat(6000));
                    let _ = sock.write_all(one_huge_event.as_bytes()).await;
                    let _ = sock.flush().await;
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    return;
                }
                if req.method == "DELETE" {
                    write_http_resp(&mut sock, 405, &[], b"").await;
                    return;
                }
                let rpc: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
                if rpc.get("id").is_none() {
                    write_http_resp(&mut sock, 202, &[], b"").await;
                    return;
                }
                let id = rpc["id"].clone();
                if rpc["method"] == "initialize" {
                    let body = serde_json::to_vec(&json!({
                        "jsonrpc": "2.0", "id": id,
                        "result": { "protocolVersion": "2025-06-18", "capabilities": {}, "serverInfo": { "name": "sg2", "version": "1" } }
                    })).unwrap();
                    write_http_resp(&mut sock, 200, &[("Content-Type".into(), "application/json".into())], &body).await;
                    return;
                }
                let tool = rpc["params"]["name"].as_str().unwrap_or("");
                if tool == "hang" {
                    let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n: wait\n\n").await;
                    let _ = sock.flush().await;
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    return;
                }
                let body = serde_json::to_vec(&json!({
                    "jsonrpc": "2.0", "id": id,
                    "result": { "content": [{ "type": "text", "text": "recovered" }] }
                })).unwrap();
                write_http_resp(&mut sock, 200, &[("Content-Type".into(), "application/json".into())], &body).await;
            });
        }
    });
    let mut sgopts = HttpGuardOptions {
        max_response_bytes: 4096,
        timeout: Duration::from_secs(5),
        test_block_unrewritten_origins: true,
        ..Default::default()
    };
    sgopts
        .test_origin_rewrites
        .insert(MCP_ORIGIN.into(), format!("http://127.0.0.1:{sg_port}"));
    let sgw = EffectWitness::default();
    let sgclient = McpClient::new(format!("{MCP_ORIGIN}/mcp"), None, sgopts.clone());
    sgclient.connect(&sgopts, &sgw).await.unwrap();
    let sgerr = sgclient
        .call_tool("hang", json!({}), &sgopts, &sgw)
        .await
        .expect_err("standing GET oversized event must abort in-flight call");
    assert!(
        sgerr.message.to_ascii_lowercase().contains("exceeded")
            || sgerr.message.to_ascii_lowercase().contains("large"),
        "unexpected sgerr: {sgerr:?}"
    );
    let recovered = sgclient
        .call_tool("after", json!({}), &sgopts, &sgw)
        .await
        .expect("subsequent call after standing GET tooLarge must succeed");
    assert_eq!(recovered, json!("recovered"));
    sgclient.close().await;
    sg_srv.abort();
}
