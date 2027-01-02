//! Milestone 6d verification: end-to-end replay of ALL 16 recorded cases from A12/A12b:
//! - `core.speech-to-text.json` (8 cases, v5)
//! - `core.text-to-speech.json` (8 cases, v3)
//!
//! Compares outbound HTTP requests (incl. multipart fields/audio bytes and Deepgram query/body),
//! outcome/error, billing usage (incl. mid-stream TTS billing), `RunEvent.usage`,
//! content blocks, logs, `repeatSafety`, and per-call `budget-check` counts.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

use kf_engine::components::r2c_steps::{r2c_repeat_safety, SPEECH_TO_TEXT_ID, TEXT_TO_SPEECH_ID};
use kf_engine::engine::{
    execute_run, EngineOptions, RunSnapshot, SnapshotNode, TestEndpointOverrides,
};
use kf_engine::runtime_services::{
    BudgetChecker, BudgetExceededError, CredentialResolver, ResolvedConnectorCreds,
};

const TEST_ORG_ID: &str = "org-rec-1";
const TEST_RUN_ID: &str = "run-rec-1";
const TEST_VERTEX_ID: &str = "v-rec-1";

fn load_recording(file: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("recordings/core")
        .join(file);
    let text = std::fs::read_to_string(path).expect("read recording");
    serde_json::from_str(&text).expect("parse recording")
}

struct MockCredResolver;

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
            "01950000-0000-7000-8000-000000000107" => Ok(ResolvedConnectorCreds {
                vendor: None,
                auth_type: "API_KEY".to_string(),
                creds: json!({"apiKey": "inv-deepgram-key-0001"}),
            }),
            "01950000-0000-7000-8000-000000000108" => Ok(ResolvedConnectorCreds {
                vendor: None,
                auth_type: "API_KEY".to_string(),
                creds: json!({"apiKey": "inv-elevenlabs-key-0001"}),
            }),
            "01950000-0000-7000-8000-000000000198" => Ok(ResolvedConnectorCreds {
                vendor: None,
                auth_type: "BOT_TOKEN".to_string(),
                creds: json!({"botToken": "inv-wrong"}),
            }),
            other => Err(format!("Connector instance not found: {other}").into()),
        }
    }
}

struct CountingBudgetChecker {
    calls: AtomicUsize,
    deny: bool,
}

impl CountingBudgetChecker {
    fn allow_all() -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            deny: false,
        })
    }

    fn deny_all() -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            deny: true,
        })
    }

    fn count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl BudgetChecker for CountingBudgetChecker {
    async fn assert_can_proceed(&self) -> Result<(), BudgetExceededError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.deny {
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
    drop_midway: bool,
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
            let drop_midway = a
                .get("dropMidway")
                .or_else(|| a.get("streamDrop"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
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
                drop_midway,
                chunks,
            }
        })
        .collect()
}

fn decode_chunked(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = data.windows(2).position(|w| w == b"\r\n") {
        let size_str = std::str::from_utf8(&data[..pos]).unwrap_or("").trim();
        let size_hex = size_str.split(';').next().unwrap_or("").trim();
        let Ok(n) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        data = &data[pos + 2..];
        if n == 0 || data.len() < n {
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

async fn start_replay_server(answers: Vec<PreparedAnswer>) -> (String, Arc<Mutex<Vec<RecordedReq>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    let queue = Arc::new(Mutex::new(VecDeque::from(answers)));
    let recorded = Arc::new(Mutex::new(Vec::<RecordedReq>::new()));
    let q_clone = Arc::clone(&queue);
    let r_clone = Arc::clone(&recorded);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let Some(req) = read_http_request(&mut stream).await else {
                continue;
            };
            r_clone.lock().unwrap().push(req);
            let ans = q_clone.lock().unwrap().pop_front().unwrap_or(PreparedAnswer {
                status: 500,
                headers: vec![("content-type".into(), "application/json".into())],
                body: b"{\"error\":\"no prepared answer\"}".to_vec(),
                drop_midway: false,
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
            if ans.drop_midway {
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
        }
    });

    (format!("http://{addr}"), recorded)
}

fn origin_rewrites(base_url: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for origin in [
        "https://api.openai.com",
        "https://api.deepgram.com",
        "https://api.elevenlabs.io",
    ] {
        m.insert(origin.to_string(), base_url.to_string());
    }
    m
}

fn make_snap(component_id: &str, version: u64, data: Value) -> RunSnapshot {
    RunSnapshot {
        run_id: TEST_RUN_ID.to_string(),
        organization_id: Some(TEST_ORG_ID.to_string()),
        nodes: vec![SnapshotNode {
            id: TEST_VERTEX_ID.to_string(),
            component_id: component_id.to_string(),
            component_version: Value::from(version),
            data,
        }],
        edges: vec![],
        inputs: HashMap::new(),
        creds: HashMap::new(),
        seed_outputs: HashMap::new(),
        seed_source_run_id: None,
        secrets: Vec::new(),
        secret_outputs: HashMap::new(),
    }
}

fn parse_multipart_parts(content_type: &str, body: &[u8]) -> HashMap<String, Vec<u8>> {
    let boundary = content_type
        .split("boundary=")
        .nth(1)
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .trim_matches('"');
    let delim = format!("--{boundary}").into_bytes();
    let mut parts = HashMap::new();
    let mut start = 0usize;
    while let Some(rel) = body[start..].windows(delim.len()).position(|w| w == delim.as_slice()) {
        let p_start = start + rel + delim.len();
        if body.get(p_start..p_start + 2) == Some(b"--") {
            break;
        }
        let p_start = if body.get(p_start..p_start + 2) == Some(b"\r\n") {
            p_start + 2
        } else {
            p_start
        };
        let Some(next_rel) = body[p_start..]
            .windows(delim.len())
            .position(|w| w == delim.as_slice())
        else {
            break;
        };
        let mut part = &body[p_start..p_start + next_rel];
        if part.ends_with(b"\r\n") {
            part = &part[..part.len() - 2];
        }
        if let Some(hdr_end) = part.windows(4).position(|w| w == b"\r\n\r\n") {
            let hdrs = String::from_utf8_lossy(&part[..hdr_end]);
            let val = part[hdr_end + 4..].to_vec();
            if let Some(name_pos) = hdrs.find("name=\"") {
                let rest = &hdrs[name_pos + 6..];
                if let Some(end_q) = rest.find('"') {
                    parts.insert(rest[..end_q].to_string(), val);
                }
            }
        }
        start = p_start + next_rel;
    }
    parts
}

fn norm_json_numbers(v: &Value) -> Value {
    match v {
        Value::Number(n) => n
            .as_f64()
            .filter(|f| f.is_finite() && f.fract() == 0.0 && f.abs() <= 9_007_199_254_740_991.0)
            .map(|f| Value::from(f as i64))
            .unwrap_or_else(|| v.clone()),
        Value::Array(a) => Value::Array(a.iter().map(norm_json_numbers).collect()),
        Value::Object(m) => Value::Object(
            m.iter()
                .map(|(k, val)| (k.clone(), norm_json_numbers(val)))
                .collect(),
        ),
        _ => v.clone(),
    }
}

fn assert_requests_match(case_name: &str, expected: &Value, got: &[RecordedReq]) {
    let exp_arr = expected.as_array().cloned().unwrap_or_default();
    assert_eq!(got.len(), exp_arr.len(), "{case_name}: request count mismatch");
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
        assert_eq!(g.path_and_query, exp_pq, "{case_name}[{i}]: path_and_query");

        let mut exp_ct = "";
        if let Some(exp_hs) = e.get("headers").and_then(Value::as_array) {
            for pair in exp_hs {
                let pa = pair.as_array().unwrap();
                let k = pa[0].as_str().unwrap().to_ascii_lowercase();
                let v = pa[1].as_str().unwrap();
                if k == "content-type" {
                    exp_ct = v;
                }
                if matches!(k.as_str(), "authorization" | "xi-api-key") {
                    assert_eq!(
                        g.headers.get(&k).map(String::as_str),
                        Some(v),
                        "{case_name}[{i}]: header {k}"
                    );
                }
            }
        }
        let exp_body = B64
            .decode(e.get("bodyBase64").and_then(Value::as_str).unwrap_or(""))
            .unwrap_or_default();
        if exp_body == b"[object FormData]" {
            // Node's recorder could not serialize FormData bytes; verify our multipart fields directly.
            let got_ct = g.headers.get("content-type").map(String::as_str).unwrap_or("");
            assert!(got_ct.starts_with("multipart/form-data; boundary="), "{case_name}[{i}]: expected multipart");
            let got_parts = parse_multipart_parts(got_ct, &g.body);
            assert!(got_parts.contains_key("file"), "{case_name}[{i}]: missing file part");
            assert_eq!(
                got_parts.get("response_format").map(Vec::as_slice),
                Some(b"json".as_slice()),
                "{case_name}[{i}]: response_format"
            );
            assert!(got_parts.contains_key("model"), "{case_name}[{i}]: missing model part");
        } else if exp_ct.starts_with("multipart/form-data") {
            let got_ct = g.headers.get("content-type").map(String::as_str).unwrap_or("");
            let exp_parts = parse_multipart_parts(exp_ct, &exp_body);
            let got_parts = parse_multipart_parts(got_ct, &g.body);
            assert_eq!(got_parts, exp_parts, "{case_name}[{i}]: multipart fields/bytes mismatch");
        } else if exp_ct.starts_with("application/json") && !exp_body.is_empty() {
            let exp_json: Value = serde_json::from_slice(&exp_body).unwrap();
            let got_json: Value = serde_json::from_slice(&g.body).unwrap();
            assert_eq!(
                norm_json_numbers(&got_json),
                norm_json_numbers(&exp_json),
                "{case_name}[{i}]: JSON body mismatch"
            );
        } else {
            assert_eq!(g.body, exp_body, "{case_name}[{i}]: raw body mismatch");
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

fn assert_outcome_match(
    case_name: &str,
    component_id: &str,
    case: &Value,
    res: &kf_engine::engine::RunResult,
) {
    let exp = &case["outcome"];
    if exp["status"].as_str() == Some("ok") {
        assert_eq!(
            res.status, "SUCCEEDED",
            "{case_name}: expected ok, got {} ({:?})",
            res.status, res.error
        );
        let exp_out: Value = serde_json::from_str(exp["output"].as_str().unwrap()).unwrap();
        let v_map = res.outputs.get(TEST_VERTEX_ID).expect("vertex outputs");
        let got_out: Value = Value::Object(
            v_map
                .iter()
                .map(|(k, v)| (k.clone(), serde_json::from_str(v.as_str()).unwrap()))
                .collect(),
        );
        assert_eq!(got_out, exp_out, "{case_name}: output mismatch");
    } else {
        let exp_err = &exp["error"];
        let exp_msg = exp_err["message"].as_str().unwrap();
        if exp_msg == "Cancelled before start" {
            assert_eq!(res.status, "CANCELLED", "{case_name}: expected CANCELLED");
            return;
        }
        assert_eq!(res.status, "FAILED", "{case_name}: expected FAILED");
        let f = res.failures.first().expect("failure record");
        assert_eq!(
            strip_wrap_prefix(&f.message, component_id),
            exp_msg,
            "{case_name}: error.message"
        );
        assert_eq!(
            f.retryable,
            exp_err["retryable"].as_bool().unwrap_or(false),
            "{case_name}: retryable"
        );
        if let Some(exp_code) = exp_err["code"].as_str() {
            assert_eq!(f.code.as_deref(), Some(exp_code), "{case_name}: error.code");
        }
        if let Some(exp_type) = exp_err["type"].as_str() {
            assert_eq!(f.error_type, exp_type, "{case_name}: error.type");
        }
    }
}

fn assert_logs_match(
    case_name: &str,
    expected: &Value,
    got: &[kf_engine::components::r2c_steps::R2cStepLog],
) {
    let exp_arr = expected.as_array().cloned().unwrap_or_default();
    let got_arr: Vec<Value> = got
        .iter()
        .filter(|l| l.vertex_id == TEST_VERTEX_ID)
        .map(|l| json!({ "level": l.level, "message": l.message }))
        .collect();
    assert_eq!(got_arr, exp_arr, "{case_name}: logs mismatch");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replay_all_8_stt_cases() {
    let rec = load_recording("core.speech-to-text.json");
    let cases = rec["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 8);

    for case in cases {
        let name = case["name"].as_str().unwrap();
        let (base_url, recorded) = start_replay_server(parse_prepared_answers(case)).await;
        let inputs: Value = serde_json::from_str(case["inputs"].as_str().unwrap()).unwrap();
        let budget = CountingBudgetChecker::allow_all();
        let (_cancel_tx, cancel_rx) = watch::channel(name == "openai_cancelled");

        let opts = EngineOptions {
            allow_insecure_http: true,
            allow_private_ips: true,
            cancel_rx: Some(cancel_rx),
            org_id: Some(TEST_ORG_ID.to_string()),
            credential_resolver: Some(Arc::new(MockCredResolver)),
            budget_checker: Some(budget.clone()),
            test_endpoint_overrides: Some(TestEndpointOverrides {
                http_origin_rewrites: origin_rewrites(&base_url),
                ..Default::default()
            }),
            ..EngineOptions::default()
        };

        let res = execute_run(&make_snap(SPEECH_TO_TEXT_ID, 5, inputs), &HashMap::new(), &opts).await;
        let got_reqs = recorded.lock().unwrap().clone();
        assert_requests_match(name, &case["requests"], &got_reqs);
        assert_outcome_match(name, SPEECH_TO_TEXT_ID, case, &res);
        assert_billing_and_event_usage(name, &case["billingUsage"], &res);
        assert_logs_match(name, &case["logs"], &res.step_logs);
        assert_eq!(
            res.content_blocks,
            case["contentBlocks"].as_array().cloned().unwrap_or_default().as_slice(),
            "{name}: contentBlocks"
        );
        let expected_budget = if name == "openai_cancelled" { 0 } else { 1 };
        assert_eq!(budget.count(), expected_budget, "{name}: budget-check count");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replay_all_8_tts_cases() {
    let rec = load_recording("core.text-to-speech.json");
    let cases = rec["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 8);

    for case in cases {
        let name = case["name"].as_str().unwrap();
        let (base_url, recorded) = start_replay_server(parse_prepared_answers(case)).await;
        let inputs: Value = serde_json::from_str(case["inputs"].as_str().unwrap()).unwrap();
        let budget = CountingBudgetChecker::allow_all();
        let (_cancel_tx, cancel_rx) = watch::channel(name == "openai_cancelled");

        let opts = EngineOptions {
            allow_insecure_http: true,
            allow_private_ips: true,
            cancel_rx: Some(cancel_rx),
            org_id: Some(TEST_ORG_ID.to_string()),
            credential_resolver: Some(Arc::new(MockCredResolver)),
            budget_checker: Some(budget.clone()),
            test_endpoint_overrides: Some(TestEndpointOverrides {
                http_origin_rewrites: origin_rewrites(&base_url),
                ..Default::default()
            }),
            ..EngineOptions::default()
        };

        let res = execute_run(&make_snap(TEXT_TO_SPEECH_ID, 3, inputs), &HashMap::new(), &opts).await;
        let got_reqs = recorded.lock().unwrap().clone();
        assert_requests_match(name, &case["requests"], &got_reqs);
        assert_outcome_match(name, TEXT_TO_SPEECH_ID, case, &res);
        assert_billing_and_event_usage(name, &case["billingUsage"], &res);
        assert_logs_match(name, &case["logs"], &res.step_logs);
        assert_eq!(
            res.content_blocks,
            case["contentBlocks"].as_array().cloned().unwrap_or_default().as_slice(),
            "{name}: contentBlocks"
        );
        let expected_budget = if name == "openai_cancelled" { 0 } else { 1 };
        assert_eq!(budget.count(), expected_budget, "{name}: budget-check count");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stt_and_tts_edge_cases_and_repeat_safety() {
    assert_eq!(r2c_repeat_safety(SPEECH_TO_TEXT_ID, &json!({})), "read-only");
    assert_eq!(
        r2c_repeat_safety(TEXT_TO_SPEECH_ID, &json!({ "provider": "openai" })),
        "read-only"
    );
    assert_eq!(
        r2c_repeat_safety(TEXT_TO_SPEECH_ID, &json!({ "provider": "elevenlabs" })),
        "unsafe"
    );

    // 1. STT: data URI prefix + mimeType alias + durationEstimated warn log
    let fake_bytes = vec![0x42u8; 160];
    let data_uri = format!("data:audio/wav;base64,{}", B64.encode(&fake_bytes));
    let (base_url, _rec) = start_replay_server(vec![PreparedAnswer {
        status: 200,
        headers: vec![("content-type".into(), "application/json".into())],
        body: serde_json::to_vec(&json!({ "text": "hi" })).unwrap(),
        drop_midway: false,
        chunks: vec![],
    }])
    .await;
    let opts = EngineOptions {
        allow_insecure_http: true,
        allow_private_ips: true,
        org_id: Some(TEST_ORG_ID.to_string()),
        credential_resolver: Some(Arc::new(MockCredResolver)),
        budget_checker: Some(CountingBudgetChecker::allow_all()),
        test_endpoint_overrides: Some(TestEndpointOverrides {
            http_origin_rewrites: origin_rewrites(&base_url),
            ..Default::default()
        }),
        ..EngineOptions::default()
    };
    let res = execute_run(
        &make_snap(
            SPEECH_TO_TEXT_ID,
            5,
            json!({
                "provider": "openai",
                "model": "gpt-transcribe",
                "audio": data_uri,
                "mimeType": "audio/x-wav",
                "openaiCredential": "01950000-0000-7000-8000-000000000101"
            }),
        ),
        &HashMap::new(),
        &opts,
    )
    .await;
    assert_eq!(res.status, "SUCCEEDED");
    assert!(
        res.step_logs.iter().any(|l| l.level == "warn"
            && l.message == "The length of the audio could not be read, so the duration is an estimate from the file size."),
        "expected durationEstimated warn log: {:?}",
        res.step_logs
    );

    // 2. STT: extension fallback from application/octet-stream + budget denied (0 vendor calls)
    let (base_deny, rec_deny) = start_replay_server(vec![]).await;
    let budget_deny = CountingBudgetChecker::deny_all();
    let opts_deny = EngineOptions {
        allow_insecure_http: true,
        allow_private_ips: true,
        org_id: Some(TEST_ORG_ID.to_string()),
        credential_resolver: Some(Arc::new(MockCredResolver)),
        budget_checker: Some(budget_deny.clone()),
        test_endpoint_overrides: Some(TestEndpointOverrides {
            http_origin_rewrites: origin_rewrites(&base_deny),
            ..Default::default()
        }),
        ..EngineOptions::default()
    };
    let res_stt_deny = execute_run(
        &make_snap(
            SPEECH_TO_TEXT_ID,
            5,
            json!({
                "provider": "openai",
                "model": "gpt-transcribe",
                "file": {
                    "handleType": "file",
                    "bytes": B64.encode(&fake_bytes),
                    "filename": "clip.mp3",
                    "mimeType": "application/octet-stream",
                    "sizeBytes": fake_bytes.len()
                },
                "openaiCredential": "01950000-0000-7000-8000-000000000101"
            }),
        ),
        &HashMap::new(),
        &opts_deny,
    )
    .await;
    assert_eq!(res_stt_deny.status, "FAILED");
    assert_eq!(res_stt_deny.failures[0].code.as_deref(), Some("BUDGET_EXCEEDED"));
    assert_eq!(budget_deny.count(), 1);
    assert_eq!(rec_deny.lock().unwrap().len(), 0);

    // 3. TTS: text > 4096, speed out of bounds, ElevenLabs flac rejected before HTTP
    let res_long = execute_run(
        &make_snap(
            TEXT_TO_SPEECH_ID,
            3,
            json!({
                "provider": "openai",
                "model": "tts-1",
                "voice": "alloy",
                "text": "a".repeat(4097),
                "format": "mp3",
                "openaiCredential": "01950000-0000-7000-8000-000000000101"
            }),
        ),
        &HashMap::new(),
        &opts,
    )
    .await;
    assert_eq!(res_long.status, "FAILED");
    assert!(res_long.failures[0].message.contains("text exceeds 4096-character limit"));

    let res_speed = execute_run(
        &make_snap(
            TEXT_TO_SPEECH_ID,
            3,
            json!({
                "provider": "openai",
                "model": "tts-1",
                "voice": "alloy",
                "text": "hi",
                "format": "mp3",
                "speed": "5.0",
                "openaiCredential": "01950000-0000-7000-8000-000000000101"
            }),
        ),
        &HashMap::new(),
        &opts,
    )
    .await;
    assert_eq!(res_speed.status, "FAILED");
    assert!(res_speed.failures[0].message.contains("speed must be between 0.25 and 4.0"));

    let (base_el, rec_el) = start_replay_server(vec![]).await;
    let opts_el = EngineOptions {
        allow_insecure_http: true,
        allow_private_ips: true,
        org_id: Some(TEST_ORG_ID.to_string()),
        credential_resolver: Some(Arc::new(MockCredResolver)),
        budget_checker: Some(CountingBudgetChecker::allow_all()),
        test_endpoint_overrides: Some(TestEndpointOverrides {
            http_origin_rewrites: origin_rewrites(&base_el),
            ..Default::default()
        }),
        ..EngineOptions::default()
    };
    let res_el = execute_run(
        &make_snap(
            TEXT_TO_SPEECH_ID,
            3,
            json!({
                "provider": "elevenlabs",
                "model": "eleven_monolingual_v1",
                "voice": "voice-rec-1",
                "text": "hi",
                "format": "flac",
                "elevenlabsCredential": "01950000-0000-7000-8000-000000000108"
            }),
        ),
        &HashMap::new(),
        &opts_el,
    )
    .await;
    assert_eq!(res_el.status, "FAILED");
    assert!(res_el.failures[0]
        .message
        .contains("ElevenLabs cannot create flac audio. Choose mp3, wav, opus, or OpenAI as provider."));
    assert_eq!(rec_el.lock().unwrap().len(), 0);

    // 4. TTS budget denied (0 vendor calls)
    let budget_tts_deny = CountingBudgetChecker::deny_all();
    let opts_tts_deny = EngineOptions {
        allow_insecure_http: true,
        allow_private_ips: true,
        org_id: Some(TEST_ORG_ID.to_string()),
        credential_resolver: Some(Arc::new(MockCredResolver)),
        budget_checker: Some(budget_tts_deny.clone()),
        test_endpoint_overrides: Some(TestEndpointOverrides {
            http_origin_rewrites: origin_rewrites(&base_deny),
            ..Default::default()
        }),
        ..EngineOptions::default()
    };
    let res_tts_deny = execute_run(
        &make_snap(
            TEXT_TO_SPEECH_ID,
            3,
            json!({
                "provider": "openai",
                "model": "tts-1",
                "voice": "alloy",
                "text": "hi",
                "format": "mp3",
                "openaiCredential": "01950000-0000-7000-8000-000000000101"
            }),
        ),
        &HashMap::new(),
        &opts_tts_deny,
    )
    .await;
    assert_eq!(res_tts_deny.status, "FAILED");
    assert_eq!(res_tts_deny.failures[0].code.as_deref(), Some("BUDGET_EXCEEDED"));
    assert_eq!(budget_tts_deny.count(), 1);
    assert_eq!(rec_deny.lock().unwrap().len(), 0);
}
