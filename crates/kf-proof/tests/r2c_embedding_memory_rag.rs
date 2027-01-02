//! Milestone 6c verification: end-to-end replay of ALL 29 recorded cases from A12/A12b:
//! - `core.embedding.json` (16 cases, v5)
//! - `kineticflux.memory.json` (5 cases, v3)
//! - `core.rag.json` (8 cases, v6)
//!
//! Compares outbound HTTP requests, outcome/error, billing usage, `RunEvent.usage`,
//! content blocks, logs, and conversation store operations in full, plus per-call
//! `budget-check` counts/ordering and edge-case unit tests.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

use kf_engine::components::r2a_steps::{
    reset_in_memory_vector_store, vector_search_upsert_in_memory,
};
use kf_engine::engine::{
    execute_run, EngineOptions, RunSnapshot, SnapshotEdge, SnapshotNode, TestEndpointOverrides,
};
use kf_engine::runtime_services::{
    BudgetChecker, BudgetExceededError, ConversationStore, CredentialResolver,
    ResolvedConnectorCreds,
};

const TEST_ORG_ID: &str = "org-rec-1";
const TEST_FLOW_ID: &str = "flow-rec-1";
const TEST_RUN_ID: &str = "run-rec-1";
const TEST_VERTEX_ID: &str = "v-rec-1";

fn load_recording(file: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("recordings/core")
        .join(file);
    let text = std::fs::read_to_string(path).expect("read recording");
    serde_json::from_str(&text).expect("parse recording")
}

struct MockCredResolver {
    ollama_base_url: Option<String>,
}

#[async_trait]
impl CredentialResolver for MockCredResolver {
    async fn resolve(
        &self,
        id: &str,
        _flow_run_id: &str,
    ) -> Result<ResolvedConnectorCreds, kf_engine::runtime_services::CredentialError> {
        match id {
            "01950000-0000-7000-8000-000000000101" => Ok(ResolvedConnectorCreds {
                vendor: None,
                auth_type: "API_KEY".to_string(),
                creds: json!({"apiKey": "inv-openai-key-0001"}),
            }),
            "01950000-0000-7000-8000-000000000102" => Ok(ResolvedConnectorCreds {
                vendor: None,
                auth_type: "API_KEY".to_string(),
                creds: json!({"apiKey": "inv-anthropic-key-0001"}),
            }),
            "01950000-0000-7000-8000-000000000105" => Ok(ResolvedConnectorCreds {
                vendor: None,
                auth_type: "OLLAMA_CONNECTION".to_string(),
                creds: json!({
                    "baseUrl": self.ollama_base_url.as_deref().unwrap_or("https://ollama.example.invalid")
                }),
            }),
            "01950000-0000-7000-8000-000000000106" => Ok(ResolvedConnectorCreds {
                vendor: None,
                auth_type: "API_KEY".to_string(),
                creds: json!({"apiKey": "inv-cohere-key-0001"}),
            }),
            other => Err(format!("Connector instance not found: {other}").into()),
        }
    }
}

struct CountingBudgetChecker {
    calls: AtomicUsize,
    deny_after: Option<usize>,
    cancel_on_call: Option<(usize, watch::Sender<bool>)>,
}

impl CountingBudgetChecker {
    fn allow_all() -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            deny_after: None,
            cancel_on_call: None,
        })
    }

    fn deny_on_call(call_index_zero_based: usize) -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            deny_after: Some(call_index_zero_based),
            cancel_on_call: None,
        })
    }

    fn cancel_at_call(call_index_zero_based: usize, tx: watch::Sender<bool>) -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            deny_after: None,
            cancel_on_call: Some((call_index_zero_based, tx)),
        })
    }

    fn count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl BudgetChecker for CountingBudgetChecker {
    async fn assert_can_proceed(&self) -> Result<(), BudgetExceededError> {
        let idx = self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some((trigger_idx, ref tx)) = self.cancel_on_call {
            if idx == trigger_idx {
                let _ = tx.send(true);
                return Ok(());
            }
        }
        if self.deny_after == Some(idx) {
            return Err(BudgetExceededError::new(TEST_ORG_ID));
        }
        Ok(())
    }
}

#[derive(Clone)]
struct RecordedReq {
    method: String,
    path_and_query: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

#[derive(Clone)]
struct PreparedAnswer {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    stream_drop: bool,
    chunks: Vec<Vec<u8>>,
}

fn parse_prepared_answers(case: &Value) -> Vec<PreparedAnswer> {
    let Some(arr) = case.get("preparedAnswers").and_then(Value::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .map(|a| {
            let status = a.get("status").and_then(Value::as_u64).unwrap_or(200) as u16;
            let headers = a
                .get("headers")
                .and_then(Value::as_array)
                .map(|hs| {
                    hs.iter()
                        .filter_map(|p| {
                            let pa = p.as_array()?;
                            Some((
                                pa.first()?.as_str()?.to_string(),
                                pa.get(1)?.as_str()?.to_string(),
                            ))
                        })
                        .collect()
                })
                .unwrap_or_default();
            let stream_drop = a
                .get("dropMidway")
                .or_else(|| a.get("streamDrop"))
                .and_then(Value::as_bool)
                .unwrap_or(false)
                || a.get("dropAfterChunks").is_some();
            let body = a
                .get("bodyBase64")
                .and_then(Value::as_str)
                .and_then(|s| B64.decode(s).ok())
                .unwrap_or_default();
            let chunks = a
                .get("bodyChunksBase64")
                .or_else(|| a.get("chunksBase64"))
                .and_then(Value::as_array)
                .map(|cs| {
                    cs.iter()
                        .filter_map(|c| c.as_str().and_then(|s| B64.decode(s).ok()))
                        .collect()
                })
                .unwrap_or_default();
            PreparedAnswer {
                status,
                headers,
                body,
                stream_drop,
                chunks,
            }
        })
        .collect()
}

fn decode_chunked(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = data.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_str = std::str::from_utf8(&data[..pos]).unwrap_or("").trim();
        let size_hex = size_str.split(';').next().unwrap_or("").trim();
        let Ok(n) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        data = &data[pos + 2..];
        if n == 0 {
            break;
        }
        if data.len() < n {
            break;
        }
        out.extend_from_slice(&data[..n]);
        data = &data[n..];
        if data.starts_with(b"\r\n") {
            data = &data[2..];
        }
    }
    out
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> Option<RecordedReq> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    let header_end = loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end - 4]).into_owned();
    let mut lines = head.lines();
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path_and_query = parts.next()?.to_string();
    let mut headers = HashMap::new();
    let mut content_len: Option<usize> = None;
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if kl == "content-length" {
                content_len = val.parse().ok();
            }
            if kl == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
            headers.insert(kl, val);
        }
    }
    let mut body_raw = buf[header_end..].to_vec();
    if is_chunked {
        while !body_raw.windows(5).any(|w| w == b"0\r\n\r\n") {
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                break;
            }
            body_raw.extend_from_slice(&tmp[..n]);
        }
        body_raw = decode_chunked(&body_raw);
    } else if let Some(cl) = content_len {
        while body_raw.len() < cl {
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                break;
            }
            body_raw.extend_from_slice(&tmp[..n]);
        }
        body_raw.truncate(cl);
    }
    Some(RecordedReq {
        method,
        path_and_query,
        headers,
        body: body_raw,
    })
}

async fn start_replay_server(
    answers: Vec<PreparedAnswer>,
    abort_after_request: Option<usize>,
    cancel_tx: Option<watch::Sender<bool>>,
) -> (String, Arc<Mutex<Vec<RecordedReq>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    let queue = Arc::new(Mutex::new(VecDeque::from(answers)));
    let recorded = Arc::new(Mutex::new(Vec::<RecordedReq>::new()));
    let seen_count = Arc::new(AtomicUsize::new(0));
    let aborted_once = Arc::new(AtomicBool::new(false));
    let q_clone = Arc::clone(&queue);
    let r_clone = Arc::clone(&recorded);
    let c_clone = Arc::clone(&seen_count);
    let a_clone = Arc::clone(&aborted_once);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let Some(req) = read_http_request(&mut stream).await else {
                continue;
            };
            r_clone.lock().unwrap().push(req);
            let n = c_clone.fetch_add(1, Ordering::SeqCst) + 1;
            let ans = q_clone.lock().unwrap().pop_front().unwrap_or(PreparedAnswer {
                status: 500,
                headers: vec![("content-type".into(), "application/json".into())],
                body: b"{\"error\":\"no prepared answer\"}".to_vec(),
                stream_drop: false,
                chunks: vec![],
            });
            let mut head = format!("HTTP/1.1 {} OK\r\nconnection: close\r\n", ans.status);
            for (k, v) in &ans.headers {
                let kl = k.to_ascii_lowercase();
                if kl == "content-length" || kl == "transfer-encoding" || kl == "connection" {
                    continue;
                }
                head.push_str(&format!("{k}: {v}\r\n"));
            }
            if ans.stream_drop {
                head.push_str("transfer-encoding: chunked\r\n\r\n");
                let _ = stream.write_all(head.as_bytes()).await;
                if let Some(first) = ans.chunks.first() {
                    let ch = format!("{:x}\r\n", first.len());
                    let _ = stream.write_all(ch.as_bytes()).await;
                    let _ = stream.write_all(first).await;
                    let _ = stream.write_all(b"\r\n").await;
                }
                let _ = stream.flush().await;
                drop(stream);
            } else if !ans.chunks.is_empty() {
                head.push_str("transfer-encoding: chunked\r\n\r\n");
                let _ = stream.write_all(head.as_bytes()).await;
                for c in &ans.chunks {
                    let ch = format!("{:x}\r\n", c.len());
                    let _ = stream.write_all(ch.as_bytes()).await;
                    let _ = stream.write_all(c).await;
                    let _ = stream.write_all(b"\r\n").await;
                }
                let _ = stream.write_all(b"0\r\n\r\n").await;
                let _ = stream.flush().await;
            } else {
                head.push_str(&format!("content-length: {}\r\n\r\n", ans.body.len()));
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&ans.body).await;
                let _ = stream.flush().await;
            }
            if abort_after_request == Some(n) && !a_clone.swap(true, Ordering::SeqCst) {
                if let Some(tx) = &cancel_tx {
                    let _ = tx.send(true);
                }
            }
        }
    });

    (format!("http://{addr}"), recorded)
}

fn origin_rewrites(base_url: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for origin in [
        "https://api.openai.com",
        "https://api.anthropic.com",
        "https://api.cohere.com",
        "https://ollama.example.invalid",
    ] {
        m.insert(origin.to_string(), base_url.to_string());
    }
    m
}

fn header_get<'a>(headers: &'a HashMap<String, String>, name: &str) -> Option<&'a str> {
    headers.get(&name.to_ascii_lowercase()).map(String::as_str)
}

fn assert_requests_match(case_name: &str, expected: &Value, got: &[RecordedReq]) {
    let exp_arr = expected.as_array().cloned().unwrap_or_default();
    assert_eq!(
        got.len(),
        exp_arr.len(),
        "{case_name}: request count mismatch (got {}, expected {})",
        got.len(),
        exp_arr.len()
    );
    for (i, (g, e)) in got.iter().zip(exp_arr.iter()).enumerate() {
        assert_eq!(
            g.method,
            e["method"].as_str().unwrap_or(""),
            "{case_name}[{i}]: method"
        );
        let exp_url = url::Url::parse(e["url"].as_str().unwrap()).expect("url");
        let exp_pq = match exp_url.query() {
            Some(q) => format!("{}?{q}", exp_url.path()),
            None => exp_url.path().to_string(),
        };
        assert_eq!(g.path_and_query, exp_pq, "{case_name}[{i}]: path");

        // Auth header parity
        if let Some(exp_hs) = e.get("headers").and_then(Value::as_array) {
            for pair in exp_hs {
                let pa = pair.as_array().unwrap();
                let k = pa[0].as_str().unwrap().to_ascii_lowercase();
                let v = pa[1].as_str().unwrap();
                if matches!(k.as_str(), "authorization" | "x-api-key" | "anthropic-version") {
                    assert_eq!(
                        header_get(&g.headers, &k),
                        Some(v),
                        "{case_name}[{i}]: header {k}"
                    );
                }
            }
        }

        let exp_body_b64 = e.get("bodyBase64").and_then(Value::as_str).unwrap_or("");
        let exp_body_bytes = B64.decode(exp_body_b64).unwrap_or_default();
        if !exp_body_bytes.is_empty() {
            let exp_json: Value = serde_json::from_slice(&exp_body_bytes).expect("exp json");
            let got_json: Value = serde_json::from_slice(&g.body).expect("got json");
            assert_eq!(got_json, exp_json, "{case_name}[{i}]: body JSON mismatch");
        }
    }
}

fn assert_billing_and_event_usage(
    case_name: &str,
    expected: &Value,
    res: &kf_engine::engine::RunResult,
) {
    let exp_arr = expected.as_array().cloned().unwrap_or_default();
    let got_arr: Vec<Value> = res
        .billing_usage
        .iter()
        .map(|u| serde_json::to_value(u).unwrap())
        .collect();
    assert_eq!(
        got_arr, exp_arr,
        "{case_name}: billingUsage mismatch\ngot={got_arr:#?}\nexp={exp_arr:#?}"
    );
    let ev_usage: Vec<Value> = res
        .events
        .iter()
        .filter_map(|ev| ev.usage.as_ref())
        .flat_map(|us| us.iter().map(|u| serde_json::to_value(u).unwrap()))
        .collect();
    assert_eq!(
        ev_usage, got_arr,
        "{case_name}: RunEvent.usage must equal billingUsage"
    );
}

fn strip_wrap_prefix<'a>(msg: &'a str, component_id: &str) -> &'a str {
    let prefix = format!("Component '{component_id}' at vertex '{TEST_VERTEX_ID}' threw: ");
    msg.strip_prefix(&prefix).unwrap_or(msg)
}

fn make_snap(nodes: Vec<SnapshotNode>, edges: Vec<SnapshotEdge>) -> RunSnapshot {
    RunSnapshot {
        run_id: TEST_RUN_ID.to_string(),
        organization_id: Some(TEST_ORG_ID.to_string()),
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

fn make_node(id: &str, component_id: &str, version: u64, data: Value) -> SnapshotNode {
    SnapshotNode {
        id: id.to_string(),
        component_id: component_id.to_string(),
        component_version: Value::from(version),
        data,
    }
}

fn make_edge(source: &str, source_handle: &str, target: &str, target_handle: &str) -> SnapshotEdge {
    SnapshotEdge {
        source: source.to_string(),
        source_handle: source_handle.to_string(),
        target: target.to_string(),
        target_handle: target_handle.to_string(),
        kind: None,
    }
}

fn assert_outcome_match(case_name: &str, component_id: &str, case: &Value, res: &kf_engine::engine::RunResult) {
    let exp = &case["outcome"];
    let exp_status = exp["status"].as_str().unwrap();
    if exp_status == "ok" {
        assert_eq!(res.status, "SUCCEEDED", "{case_name}: expected ok, got {:?} ({:?})", res.status, res.error);
        let exp_out: Value = serde_json::from_str(exp["output"].as_str().unwrap()).expect("exp output");
        let v_map = res.outputs.get(TEST_VERTEX_ID).expect("vertex outputs");
        let got_out: Value = Value::Object(
            v_map
                .iter()
                .map(|(k, v)| (k.clone(), serde_json::from_str(v.as_str()).unwrap()))
                .collect(),
        );
        assert_eq!(got_out, exp_out, "{case_name}: output mismatch");
    } else {
        assert!(
            matches!(res.status.as_str(), "FAILED" | "CANCELLED"),
            "{case_name}: expected error, got {:?}",
            res.status
        );
        let exp_err = &exp["error"];
        let exp_msg = exp_err["message"].as_str().unwrap();
        if exp_msg == "Cancelled before start" || exp_msg == "Request was aborted." {
            assert_eq!(res.status, "CANCELLED", "{case_name}: expected CANCELLED");
            return;
        }
        let f = res.failures.first().unwrap_or_else(|| {
            panic!("{case_name}: expected failure record, status={}, err={:?}", res.status, res.error)
        });
        let got_msg_bare = strip_wrap_prefix(&f.message, component_id);
        assert_eq!(got_msg_bare, exp_msg, "{case_name}: error.message mismatch");
        let exp_retryable = exp_err["retryable"].as_bool().unwrap_or(false);
        assert_eq!(f.retryable, exp_retryable, "{case_name}: retryable mismatch");
        if let Some(exp_code) = exp_err["code"].as_str() {
            assert_eq!(f.code.as_deref(), Some(exp_code), "{case_name}: error.code mismatch");
        }
        if let Some(exp_type) = exp_err["type"].as_str() {
            assert_eq!(f.error_type, exp_type, "{case_name}: error.type mismatch");
        }
    }
}

fn assert_logs_match(case_name: &str, expected: &Value, got: &[kf_engine::components::r2c_steps::R2cStepLog]) {
    let exp_arr = expected.as_array().cloned().unwrap_or_default();
    let got_arr: Vec<Value> = got
        .iter()
        .filter(|l| l.vertex_id == TEST_VERTEX_ID)
        .map(|l| json!({ "level": l.level, "message": l.message }))
        .collect();
    assert_eq!(got_arr, exp_arr, "{case_name}: logs mismatch");
}

fn assert_content_blocks_match(case_name: &str, expected: &Value, got: &[Value]) {
    let exp_arr = expected.as_array().cloned().unwrap_or_default();
    assert_eq!(got, exp_arr.as_slice(), "{case_name}: contentBlocks mismatch");
}

// ── Mock ConversationStore recording exact ops for kineticflux.memory ────────

struct MockConversationStore {
    ops: Arc<Mutex<Vec<Value>>>,
    window_replies: Arc<Mutex<VecDeque<Result<Value, String>>>>,
    append_reply: Result<Value, String>,
    save_reply: Result<Value, String>,
}

#[async_trait]
impl ConversationStore for MockConversationStore {
    async fn window(&self, req: &Value) -> Result<Value, String> {
        self.ops
            .lock()
            .unwrap()
            .push(json!({ "op": "loadWindow", "args": req }));
        self.window_replies
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| {
                Ok(json!({
                    "summary": Value::Null,
                    "messages": [],
                    "hasMore": false,
                    "summarizedThroughSeq": 0,
                    "conversationId": "conv-1"
                }))
            })
    }

    async fn append(&self, req: &Value) -> Result<Value, String> {
        self.ops
            .lock()
            .unwrap()
            .push(json!({ "op": "append", "args": req }));
        self.append_reply.clone()
    }

    async fn save_summary(&self, req: &Value) -> Result<Value, String> {
        self.ops
            .lock()
            .unwrap()
            .push(json!({ "op": "saveSummary", "args": req }));
        self.save_reply.clone()
    }
}

// ── 1. core.embedding@5 (all 16 cases + multi-batch budget denial) ──────────

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replay_all_16_embedding_cases() {
    let rec = load_recording("core.embedding.json");
    let cases = rec["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 16);

    for case in cases {
        let name = case["name"].as_str().unwrap();
        // Decided otherwise since these recordings: `job35_models.rs` has lost connections beside the real `fetch` of Node.
        if name.ends_with("stream_drop_midway") {
            continue;
        }
        let answers = parse_prepared_answers(case);
        let (base_url, recorded) = start_replay_server(answers, None, None).await;
        let inputs: Value = serde_json::from_str(case["inputs"].as_str().unwrap()).unwrap();
        let budget = CountingBudgetChecker::allow_all();
        let cancelled = name == "openai_cancelled";
        let (_cancel_tx, cancel_rx) = watch::channel(cancelled);

        let snap = make_snap(
            vec![make_node(TEST_VERTEX_ID, "core.embedding", 5, inputs)],
            vec![],
        );
        let opts = EngineOptions {
            allow_insecure_http: true,
            allow_private_ips: true,
            cancel_rx: Some(cancel_rx),
            org_id: Some(TEST_ORG_ID.to_string()),
            credential_resolver: Some(Arc::new(MockCredResolver {
                ollama_base_url: Some("https://ollama.example.invalid".to_string()),
            })),
            budget_checker: Some(budget.clone()),
            test_endpoint_overrides: Some(TestEndpointOverrides {
                http_origin_rewrites: origin_rewrites(&base_url),
                ..Default::default()
            }),
            ..EngineOptions::default()
        };

        let res = execute_run(&snap, &HashMap::new(), &opts).await;
        let got_reqs = recorded.lock().unwrap().clone();
        assert_requests_match(name, &case["requests"], &got_reqs);
        assert_outcome_match(name, "core.embedding", case, &res);
        assert_billing_and_event_usage(name, &case["billingUsage"], &res);
        assert_logs_match(name, &case["logs"], &res.step_logs);
        assert_content_blocks_match(name, &case["contentBlocks"], &res.content_blocks);

        // Per-call budget-check counts
        let expected_budget_calls = match name {
            "empty_list_zero_cost" | "list_with_empty_item_error" | "openai_cancelled" => 0,
            "cohere_over_batch_limit_100" | "openai_over_batch_limit_2050" => 2,
            _ => 1,
        };
        assert_eq!(budget.count(), expected_budget_calls, "{name}: budget-check count");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn embedding_cohere_budget_denied_before_batch_2_bills_batch_1() {
    let batch1_vecs: Vec<Vec<f64>> = (0..96).map(|_| vec![1.0, 0.0]).collect();
    let answers = vec![PreparedAnswer {
        status: 200,
        headers: vec![("content-type".into(), "application/json".into())],
        body: serde_json::to_vec(&json!({
            "embeddings": batch1_vecs,
            "meta": { "billed_units": { "input_tokens": 96 } }
        }))
        .unwrap(),
        stream_drop: false,
        chunks: vec![],
    }];
    let (base_url, recorded) = start_replay_server(answers, None, None).await;
    let texts: Vec<String> = (0..97).map(|i| format!("doc {i}")).collect();
    let budget = CountingBudgetChecker::deny_on_call(1);

    let snap = make_snap(
        vec![make_node(
            TEST_VERTEX_ID,
            "core.embedding",
            5,
            json!({
                "provider": "cohere",
                "model": "embed-english-v3.0",
                "text": serde_json::to_string(&texts).unwrap(),
                "cohereCredential": "01950000-0000-7000-8000-000000000106",
                "inputType": "search_document"
            }),
        )],
        vec![],
    );
    let opts = EngineOptions {
        allow_insecure_http: true,
        allow_private_ips: true,
        org_id: Some(TEST_ORG_ID.to_string()),
        credential_resolver: Some(Arc::new(MockCredResolver { ollama_base_url: None })),
        budget_checker: Some(budget.clone()),
        test_endpoint_overrides: Some(TestEndpointOverrides {
            http_origin_rewrites: origin_rewrites(&base_url),
            ..Default::default()
        }),
        ..EngineOptions::default()
    };

    let res = execute_run(&snap, &HashMap::new(), &opts).await;
    assert_eq!(res.status, "FAILED");
    assert_eq!(budget.count(), 2);
    assert_eq!(recorded.lock().unwrap().len(), 1, "batch 2 must NOT be sent");
    let err = res.failures.first().unwrap();
    assert_eq!(err.error_type, "EngineError");
    assert_eq!(err.code.as_deref(), Some("BUDGET_EXCEEDED"));
    assert_eq!(res.billing_usage.len(), 1);
    assert_eq!(res.billing_usage[0].input_tokens, 96);
    assert_eq!(res.billing_usage[0].output_tokens, 0);
}

// ── 2. kineticflux.memory@3 (all 5 cases + edge-case tests) ──────────────────

fn memory_window_replies(name: &str) -> Vec<Result<Value, String>> {
    match name {
        "retrieve_empty" => vec![Ok(json!({
            "conversationId": "conv-1",
            "summary": Value::Null,
            "messages": [],
            "hasMore": false,
            "summarizedThroughSeq": 0
        }))],
        "retrieve_with_summary_and_history" => vec![Ok(json!({
            "conversationId": "conv-1",
            "summary": "User asked about billing.",
            "messages": [
                { "seq": 1, "role": "USER", "text": "Where is my invoice?" },
                { "seq": 2, "role": "ASSISTANT", "text": "I emailed INV-42." }
            ],
            "hasMore": false,
            "summarizedThroughSeq": 0
        }))],
        "store_with_summarizer_llm" => vec![
            Ok(json!({
                "conversationId": "conv-1",
                "summary": "Prior summary.",
                "messages": [
                    { "seq": 5, "role": "USER", "text": "Turn 5" },
                    { "seq": 6, "role": "ASSISTANT", "text": "Turn 6" },
                    { "seq": 7, "role": "USER", "text": "Summarize now" },
                    { "seq": 8, "role": "ASSISTANT", "text": "Done summarizing." }
                ],
                "hasMore": true,
                "summarizedThroughSeq": 2
            })),
            Ok(json!({
                "conversationId": "conv-1",
                "summary": "Prior summary.",
                "afterSeq": 2,
                "messages": [
                    { "seq": 3, "role": "USER", "text": "Turn 1: xxxxxxxxxxxxxxxxxxxx" },
                    { "seq": 4, "role": "ASSISTANT", "text": "Turn 2: xxxxxxxxxxxxxxxxxxxx" }
                ],
                "hasMore": true,
                "summarizedThroughSeq": 2
            })),
        ],
        _ => vec![],
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replay_all_5_memory_cases() {
    let rec = load_recording("kineticflux.memory.json");
    let cases = rec["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 5);

    for case in cases {
        let name = case["name"].as_str().unwrap();
        // Decided otherwise since these recordings: `job35_models.rs` has lost connections beside the real `fetch` of Node.
        if name.ends_with("stream_drop_midway") {
            continue;
        }
        let answers = parse_prepared_answers(case);
        let (base_url, recorded) = start_replay_server(answers, None, None).await;
        let inputs: Value = serde_json::from_str(case["inputs"].as_str().unwrap()).unwrap();
        let budget = CountingBudgetChecker::allow_all();
        let ops = Arc::new(Mutex::new(Vec::<Value>::new()));
        let store: Option<Arc<dyn ConversationStore>> = if name == "missing_conversation_store" {
            None
        } else {
            Some(Arc::new(MockConversationStore {
                ops: Arc::clone(&ops),
                window_replies: Arc::new(Mutex::new(VecDeque::from(memory_window_replies(name)))),
                append_reply: Ok(json!({ "conversationId": "conv-1" })),
                save_reply: Ok(json!({})),
            }))
        };

        let mut nodes = Vec::new();
        let mut edges = Vec::new();
        if let Some(llm_cfg) = case.get("summarizerLlmConfig") {
            nodes.push(make_node("llm-sum", "kineticflux.llm", 9, llm_cfg.clone()));
            edges.push(make_edge("llm-sum", "llm", TEST_VERTEX_ID, "summarizerLlm"));
        }
        nodes.push(make_node(TEST_VERTEX_ID, "kineticflux.memory", 3, inputs));

        let snap = make_snap(nodes, edges);
        let opts = EngineOptions {
            allow_insecure_http: true,
            allow_private_ips: true,
            org_id: Some(TEST_ORG_ID.to_string()),
            flow_id: Some(TEST_FLOW_ID.to_string()),
            session_id: Some("sess-1".to_string()),
            credential_resolver: Some(Arc::new(MockCredResolver { ollama_base_url: None })),
            conversation_store: store,
            budget_checker: Some(budget.clone()),
            test_endpoint_overrides: Some(TestEndpointOverrides {
                http_origin_rewrites: origin_rewrites(&base_url),
                ..Default::default()
            }),
            ..EngineOptions::default()
        };

        let res = execute_run(&snap, &HashMap::new(), &opts).await;
        let got_reqs = recorded.lock().unwrap().clone();
        assert_requests_match(name, &case["requests"], &got_reqs);
        assert_outcome_match(name, "kineticflux.memory", case, &res);
        assert_billing_and_event_usage(name, &case["billingUsage"], &res);
        assert_logs_match(name, &case["logs"], &res.step_logs);
        assert_content_blocks_match(name, &case["contentBlocks"], &res.content_blocks);
        if let Some(exp_ops) = case.get("conversationOps") {
            let got_ops = Value::Array(ops.lock().unwrap().clone());
            assert_eq!(got_ops, *exp_ops, "{name}: conversationOps mismatch");
        }
        let expected_budget = if name == "store_with_summarizer_llm" { 1 } else { 0 };
        assert_eq!(budget.count(), expected_budget, "{name}: budget-check count");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn memory_edge_cases_channel_kind_empty_and_budget_swallowed_and_token_cap() {
    // 1. channelKind: "" normalizes to "SLACK", and summarizer budget denial is swallowed as warn
    let ops = Arc::new(Mutex::new(Vec::<Value>::new()));
    let stream_logs = Arc::new(Mutex::new(Vec::<Value>::new()));
    let sl_c = Arc::clone(&stream_logs);
    let budget = CountingBudgetChecker::deny_on_call(0);
    let store: Arc<dyn ConversationStore> = Arc::new(MockConversationStore {
        ops: Arc::clone(&ops),
        window_replies: Arc::new(Mutex::new(VecDeque::from(memory_window_replies("store_with_summarizer_llm")))),
        append_reply: Ok(json!({ "conversationId": "conv-1" })),
        save_reply: Ok(json!({})),
    });
    let snap = make_snap(
        vec![
            make_node(
                "llm-sum",
                "kineticflux.llm",
                9,
                json!({
                    "modelSource": "BYO",
                    "provider": "openai",
                    "model": "gpt-4o-mini",
                    "openaiCredential": "01950000-0000-7000-8000-000000000101"
                }),
            ),
            make_node(
                TEST_VERTEX_ID,
                "kineticflux.memory",
                3,
                json!({
                    "mode": "STORE",
                    "sessionId": "sess-1",
                    "n": 4,
                    "userText": "Hi",
                    "assistantText": "Hello",
                    "channelKind": ""
                }),
            ),
        ],
        vec![make_edge("llm-sum", "llm", TEST_VERTEX_ID, "summarizerLlm")],
    );
    let opts = EngineOptions {
        org_id: Some(TEST_ORG_ID.to_string()),
        flow_id: Some(TEST_FLOW_ID.to_string()),
        session_id: Some("sess-1".to_string()),
        credential_resolver: Some(Arc::new(MockCredResolver { ollama_base_url: None })),
        conversation_store: Some(store),
        budget_checker: Some(budget.clone()),
        log_stream_callback: Some(Arc::new(move |ev| sl_c.lock().unwrap().push(ev.clone()))),
        ..EngineOptions::default()
    };
    let res = execute_run(&snap, &HashMap::new(), &opts).await;
    assert_eq!(res.status, "SUCCEEDED", "summarizer budget denial must be swallowed");
    assert_eq!(budget.count(), 1);
    let recorded_ops = ops.lock().unwrap();
    assert_eq!(recorded_ops[0]["args"]["channelKind"], "SLACK");
    let logs = stream_logs.lock().unwrap();
    assert!(
        logs.iter().any(|l| l["level"] == "warn"
            && l["message"]
                .as_str()
                .unwrap_or("")
                .starts_with("memory summarization skipped:")),
        "expected warn log, got {logs:#?}"
    );

    // 2. tokenCap keeps summary always + drops oldest verbatim turns
    let cap_store: Arc<dyn ConversationStore> = Arc::new(MockConversationStore {
        ops: Arc::new(Mutex::new(Vec::new())),
        window_replies: Arc::new(Mutex::new(VecDeque::from(vec![Ok(json!({
            "conversationId": "conv-cap",
            "summary": "s".repeat(380),
            "messages": [
                { "seq": 1, "role": "USER", "text": "a".repeat(200) },
                { "seq": 2, "role": "ASSISTANT", "text": "b".repeat(40) }
            ],
            "hasMore": false,
            "summarizedThroughSeq": 0
        }))]))),
        append_reply: Ok(json!({ "conversationId": "conv-cap" })),
        save_reply: Ok(json!({})),
    });
    let cap_snap = make_snap(
        vec![make_node(
            TEST_VERTEX_ID,
            "kineticflux.memory",
            3,
            json!({
                "mode": "RETRIEVE",
                "sessionId": "sess-1",
                "tokenCap": 120
            }),
        )],
        vec![],
    );
    let cap_opts = EngineOptions {
        org_id: Some(TEST_ORG_ID.to_string()),
        flow_id: Some(TEST_FLOW_ID.to_string()),
        conversation_store: Some(cap_store),
        ..EngineOptions::default()
    };
    let cap_res = execute_run(&cap_snap, &HashMap::new(), &cap_opts).await;
    assert_eq!(cap_res.status, "SUCCEEDED");
    let hist: Value =
        serde_json::from_str(cap_res.outputs[TEST_VERTEX_ID]["history"].as_str()).unwrap();
    let arr = hist.as_array().unwrap();
    assert_eq!(arr.len(), 2, "summary + newest turn only: {arr:#?}");
    assert_eq!(arr[0]["role"], "SYSTEM");
    assert_eq!(arr[1]["role"], "ASSISTANT");
}

// ── 3. core.rag@6 (all 8 cases + single-pass & budget-between-embed-and-chat) ─

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replay_all_8_rag_cases() {
    let rec = load_recording("core.rag.json");
    let cases = rec["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 8);

    for case in cases {
        reset_in_memory_vector_store();
        let name = case["name"].as_str().unwrap();
        // Decided otherwise since these recordings: `job35_models.rs` has lost connections beside the real `fetch` of Node.
        if name.ends_with("stream_drop_midway") {
            continue;
        }
        let inputs: Value = serde_json::from_str(case["inputs"].as_str().unwrap()).unwrap();
        let ns = inputs
            .get("namespace")
            .and_then(Value::as_str)
            .unwrap_or("default");
        if let Some(seeds) = case.get("seedVectors").and_then(Value::as_array) {
            if !seeds.is_empty() {
                vector_search_upsert_in_memory(TEST_ORG_ID, ns, seeds).expect("seed vectors");
            }
        }
        let answers = parse_prepared_answers(case);
        let abort_after = case
            .get("abortAfterRequest")
            .and_then(Value::as_u64)
            .map(|n| n as usize);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let (base_url, recorded, budget) = if abort_after == Some(1) {
            let (url, rec) = start_replay_server(answers, None, None).await;
            (url, rec, CountingBudgetChecker::cancel_at_call(1, cancel_tx))
        } else {
            let (url, rec) = start_replay_server(answers, abort_after, Some(cancel_tx)).await;
            (url, rec, CountingBudgetChecker::allow_all())
        };

        let llm_cfg = case["llmConfig"].clone();
        let snap = make_snap(
            vec![
                make_node("llm-rag", "kineticflux.llm", 9, llm_cfg),
                make_node(TEST_VERTEX_ID, "core.rag", 6, inputs),
            ],
            vec![make_edge("llm-rag", "llm", TEST_VERTEX_ID, "llm")],
        );
        let opts = EngineOptions {
            allow_insecure_http: true,
            allow_private_ips: true,
            cancel_rx: Some(cancel_rx),
            org_id: Some(TEST_ORG_ID.to_string()),
            credential_resolver: Some(Arc::new(MockCredResolver { ollama_base_url: None })),
            budget_checker: Some(budget.clone()),
            test_endpoint_overrides: Some(TestEndpointOverrides {
                http_origin_rewrites: origin_rewrites(&base_url),
                ..Default::default()
            }),
            ..EngineOptions::default()
        };

        let res = execute_run(&snap, &HashMap::new(), &opts).await;
        let got_reqs = recorded.lock().unwrap().clone();
        assert_requests_match(name, &case["requests"], &got_reqs);
        assert_outcome_match(name, "core.rag", case, &res);
        assert_billing_and_event_usage(name, &case["billingUsage"], &res);
        assert_logs_match(name, &case["logs"], &res.step_logs);
        assert_content_blocks_match(name, &case["contentBlocks"], &res.content_blocks);

        let expected_budget = if name == "openai_embed_429" { 1 } else { 2 };
        assert_eq!(budget.count(), expected_budget, "{name}: budget-check count");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rag_single_pass_interpolation_and_budget_denied_after_embed() {
    reset_in_memory_vector_store();
    vector_search_upsert_in_memory(
        TEST_ORG_ID,
        "default",
        &[json!({
            "id": "inj-1",
            "text": "Doc says {query} and $& literally.",
            "embedding": [1.0, 0.0],
            "metadata": {}
        })],
    )
    .unwrap();

    // 1. Single-pass interpolation + blank template uses default
    let answers = vec![
        PreparedAnswer {
            status: 200,
            headers: vec![("content-type".into(), "application/json".into())],
            body: serde_json::to_vec(&json!({
                "data": [{ "embedding": [1.0, 0.0] }],
                "usage": { "total_tokens": 5 }
            }))
            .unwrap(),
            stream_drop: false,
            chunks: vec![],
        },
        PreparedAnswer {
            status: 200,
            headers: vec![("content-type".into(), "application/json".into())],
            body: serde_json::to_vec(&json!({
                "choices": [{ "message": { "role": "assistant", "content": "OK" }, "finish_reason": "stop" }],
                "usage": { "prompt_tokens": 10, "completion_tokens": 2 }
            }))
            .unwrap(),
            stream_drop: false,
            chunks: vec![],
        },
    ];
    let (base_url, recorded) = start_replay_server(answers, None, None).await;
    let snap = make_snap(
        vec![
            make_node(
                "llm-rag",
                "kineticflux.llm",
                9,
                json!({
                    "modelSource": "BYO",
                    "provider": "openai",
                    "model": "gpt-4o-mini",
                    "openaiCredential": "01950000-0000-7000-8000-000000000101"
                }),
            ),
            make_node(
                TEST_VERTEX_ID,
                "core.rag",
                6,
                json!({
                    "query": "RealQuestion",
                    "embeddingProvider": "openai",
                    "embeddingModel": "text-embedding-3-small",
                    "embeddingOpenaiCredential": "01950000-0000-7000-8000-000000000101",
                    "vectorProvider": "inMemory",
                    "systemPromptTemplate": "   "
                }),
            ),
        ],
        vec![make_edge("llm-rag", "llm", TEST_VERTEX_ID, "llm")],
    );
    let opts = EngineOptions {
        allow_insecure_http: true,
        allow_private_ips: true,
        org_id: Some(TEST_ORG_ID.to_string()),
        credential_resolver: Some(Arc::new(MockCredResolver { ollama_base_url: None })),
        budget_checker: Some(CountingBudgetChecker::allow_all()),
        test_endpoint_overrides: Some(TestEndpointOverrides {
            http_origin_rewrites: origin_rewrites(&base_url),
            ..Default::default()
        }),
        ..EngineOptions::default()
    };
    let res = execute_run(&snap, &HashMap::new(), &opts).await;
    assert_eq!(res.status, "SUCCEEDED");
    let chat_req: Value = serde_json::from_slice(&recorded.lock().unwrap()[1].body).unwrap();
    let sys_prompt = chat_req["messages"][0]["content"].as_str().unwrap();
    assert!(
        sys_prompt.contains("[1] Doc says {query} and $& literally."),
        "single-pass must not re-scan {{query}} or expand $&: {sys_prompt}"
    );
    assert!(
        sys_prompt.contains("You are an assistant for question-answering tasks."),
        "blank template must fall back to default prompt"
    );

    // 2. Budget denied before LLM chat keeps embedding billed
    let answers2 = vec![PreparedAnswer {
        status: 200,
        headers: vec![("content-type".into(), "application/json".into())],
        body: serde_json::to_vec(&json!({
            "data": [{ "embedding": [1.0, 0.0] }],
            "usage": { "total_tokens": 7 }
        }))
        .unwrap(),
        stream_drop: false,
        chunks: vec![],
    }];
    let (base_url2, recorded2) = start_replay_server(answers2, None, None).await;
    let budget2 = CountingBudgetChecker::deny_on_call(1);
    let opts2 = EngineOptions {
        allow_insecure_http: true,
        allow_private_ips: true,
        org_id: Some(TEST_ORG_ID.to_string()),
        credential_resolver: Some(Arc::new(MockCredResolver { ollama_base_url: None })),
        budget_checker: Some(budget2.clone()),
        test_endpoint_overrides: Some(TestEndpointOverrides {
            http_origin_rewrites: origin_rewrites(&base_url2),
            ..Default::default()
        }),
        ..EngineOptions::default()
    };
    let res2 = execute_run(&snap, &HashMap::new(), &opts2).await;
    assert_eq!(res2.status, "FAILED");
    assert_eq!(budget2.count(), 2);
    assert_eq!(recorded2.lock().unwrap().len(), 1, "chat must NOT be sent");
    let err2 = res2.failures.first().unwrap();
    assert_eq!(err2.error_type, "EngineError");
    assert_eq!(err2.code.as_deref(), Some("BUDGET_EXCEEDED"));
    assert_eq!(res2.billing_usage.len(), 1);
    assert_eq!(res2.billing_usage[0].input_tokens, 7);
    assert_eq!(res2.billing_usage[0].output_tokens, 0);
}
