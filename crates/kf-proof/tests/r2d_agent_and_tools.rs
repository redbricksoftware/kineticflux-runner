//! R2 d) verification:
//! - `kineticflux.agent@5` (ALL 25 A12/A12b recordings across 9 provider paths)
//! - `kineticflux.http_request_tool@3` (both recordings + 5 auth modes + validation + security)
//! - `kineticflux.connector_toolset@2` (derivation, dedup, overrides, eligibility, execution)
//! - Agent edge cases (current_date replacement, unique names, history, budget, transcript cap)

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

use kf_engine::engine::{execute_run, EngineOptions, RunSnapshot, SnapshotEdge, SnapshotNode, TestEndpointOverrides};
use kf_engine::runtime_services::{BudgetChecker, BudgetExceededError, CredentialResolver, ResolvedConnectorCreds};

fn recording_path(file: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("recordings/core")
        .join(file)
}

fn load_recording(file: &str) -> Value {
    let text = std::fs::read_to_string(recording_path(file)).expect("read recording");
    serde_json::from_str(&text).expect("parse recording")
}

fn load_test_rsa_pkcs8() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tools/record-connectors/suites/_test-rsa-key.mjs");
    let src = std::fs::read_to_string(path).expect("read _test-rsa-key.mjs");
    let start = src.find("const PRIV_B64 =").expect("PRIV_B64 start");
    let rest = &src[start..];
    let end = rest.find(';').expect("PRIV_B64 end");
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
    let mut pem = format!("{header}\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).expect("utf8"));
        pem.push('\n');
    }
    pem.push_str(&footer);
    pem.push('\n');
    pem
}

struct MockCredResolver {
    vertex_sa_json: String,
    oauth_calls: AtomicUsize,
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
            "01950000-0000-7000-8000-000000000103" => Ok(ResolvedConnectorCreds {
                vendor: None,
                auth_type: "API_KEY".to_string(),
                creds: json!({"apiKey": "inv-gemini-key-0001"}),
            }),
            "01950000-0000-7000-8000-000000000104" => Ok(ResolvedConnectorCreds {
                vendor: None,
                auth_type: "API_KEY".to_string(),
                creds: json!({"apiKey": "inv-mistral-key-0001"}),
            }),
            "01950000-0000-7000-8000-000000000105" => Ok(ResolvedConnectorCreds {
                vendor: None,
                auth_type: "OLLAMA_CONNECTION".to_string(),
                creds: json!({"baseUrl": "https://ollama.example.invalid"}),
            }),
            "01950000-0000-7000-8000-000000000109" => Ok(ResolvedConnectorCreds {
                vendor: None,
                auth_type: "API_KEY".to_string(),
                creds: json!({
                    "apiKey": "inv-azure-openai-key-0001",
                    "endpoint": "https://inv-test.openai.azure.com"
                }),
            }),
            "01950000-0000-7000-8000-000000000110" => Ok(ResolvedConnectorCreds {
                vendor: None,
                auth_type: "AWS_ACCESS_KEY".to_string(),
                creds: json!({
                    "accessKeyId": "AKIAIOSFODNN7EXAMPLE",
                    "secretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                    "region": "us-east-1"
                }),
            }),
            "01950000-0000-7000-8000-000000000112" => Ok(ResolvedConnectorCreds {
                vendor: Some("s3".to_string()),
                auth_type: "S3_ACCESS_KEY".to_string(),
                creds: json!({"accessKeyId": "AKIAIOSFODNN7EXAMPLE", "secretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "region": "us-east-1"}),
            }),
            "01950000-0000-7000-8000-000000000111" => Ok(ResolvedConnectorCreds {
                vendor: None,
                auth_type: "GOOGLE_SERVICE_ACCOUNT".to_string(),
                creds: json!({
                    "projectId": "inv-proj-1",
                    "location": "us-central1",
                    "serviceAccountJson": self.vertex_sa_json
                }),
            }),
            "01950000-0000-7000-8000-000000000201" => Ok(ResolvedConnectorCreds {
                vendor: Some("generic_http".to_string()),
                auth_type: "API_KEY".to_string(),
                creds: json!({"headerName": "x-api-key", "value": "inv-http-tool-key-0001"}),
            }),
            "01950000-0000-7000-8000-000000000202" => Ok(ResolvedConnectorCreds {
                vendor: Some("generic_http".to_string()),
                auth_type: "BEARER".to_string(),
                creds: json!({"token": "inv-bearer-tok-0002"}),
            }),
            "01950000-0000-7000-8000-000000000203" => Ok(ResolvedConnectorCreds {
                vendor: Some("generic_http".to_string()),
                auth_type: "BASIC".to_string(),
                creds: json!({"username": "u1", "password": "p1"}),
            }),
            "01950000-0000-7000-8000-000000000204" => {
                let n = self.oauth_calls.fetch_add(1, Ordering::SeqCst) + 1;
                Ok(ResolvedConnectorCreds {
                    vendor: Some("generic_http".to_string()),
                    auth_type: "OAUTH2_CLIENT_CREDENTIALS".to_string(),
                    creds: json!({"accessToken": format!("inv-oauth-tok-{n}")}),
                })
            }
            "01950000-0000-7000-8000-000000000205" => Ok(ResolvedConnectorCreds {
                vendor: Some("generic_http".to_string()),
                auth_type: "NONE".to_string(),
                creds: json!({}),
            }),
            "01950000-0000-7000-8000-000000000206" => Ok(ResolvedConnectorCreds {
                vendor: Some("generic_http".to_string()),
                auth_type: "WEIRD_AUTH".to_string(),
                creds: json!({}),
            }),
            "01950000-0000-7000-8000-000000000207" => Ok(ResolvedConnectorCreds {
                vendor: Some("generic_http".to_string()),
                auth_type: "BEARER".to_string(),
                creds: json!({}),
            }),
            "01950000-0000-7000-8000-000000000301" => Ok(ResolvedConnectorCreds {
                vendor: Some("digitalocean".to_string()),
                auth_type: "API_KEY".to_string(),
                creds: json!({"apiKey": "inv-do-key-1"}),
            }),
            "01950000-0000-7000-8000-000000000302" => Ok(ResolvedConnectorCreds {
                vendor: Some("airtable".to_string()),
                auth_type: "AIRTABLE_PAT".to_string(),
                creds: json!({"token": "inv-airtable-tok-1"}),
            }),
            other => Err(format!("Connector instance not found: {other}").into()),
        }
    }
}

#[derive(Clone, Debug)]
struct CapturedReq {
    method: String,
    target: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> Option<CapturedReq> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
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
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut headers = BTreeMap::new();
    let mut content_len = 0usize;
    let mut chunked = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let lk = k.trim().to_ascii_lowercase();
            let lv = v.trim().to_string();
            if lk == "content-length" {
                content_len = lv.parse::<usize>().unwrap_or(0);
            }
            if lk == "transfer-encoding" && lv.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
            headers.insert(lk, lv);
        }
    }
    let mut body = buf[header_end..].to_vec();
    if chunked {
        while !body.ends_with(b"0\r\n\r\n") {
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        let mut decoded = Vec::new();
        let mut cur = body.as_slice();
        while let Some(pos) = cur.windows(2).position(|w| w == b"\r\n") {
            let sz_str = String::from_utf8_lossy(&cur[..pos]);
            let sz = usize::from_str_radix(sz_str.trim(), 16).unwrap_or(0);
            cur = &cur[pos + 2..];
            if sz == 0 {
                break;
            }
            let take = sz.min(cur.len());
            decoded.extend_from_slice(&cur[..take]);
            cur = &cur[take..];
            if cur.starts_with(b"\r\n") {
                cur = &cur[2..];
            }
        }
        body = decoded;
    } else {
        while body.len() < content_len {
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(content_len);
    }
    Some(CapturedReq {
        method,
        target,
        headers,
        body,
    })
}

fn spawn_scripted_server(
    answers: Vec<Value>,
    abort_after_req: Option<usize>,
    cancel_tx: Option<watch::Sender<bool>>,
) -> (String, Arc<Mutex<Vec<CapturedReq>>>, tokio::task::JoinHandle<()>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    listener.set_nonblocking(true).expect("nonblocking");
    let addr = listener.local_addr().expect("local_addr");
    let origin = format!("http://{addr}");
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = Arc::clone(&captured);
    let queue = Arc::new(Mutex::new(VecDeque::from(answers)));
    let handle = tokio::spawn(async move {
        let listener = TcpListener::from_std(listener).expect("tokio listener");
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let Some(req) = read_http_request(&mut stream).await else {
                continue;
            };
            let req_no = {
                let mut c = cap_clone.lock().unwrap();
                c.push(req);
                c.len()
            };
            let ans = queue.lock().unwrap().pop_front();
            let Some(ans) = ans else {
                let _ = stream
                    .write_all(b"HTTP/1.1 500 Internal Server Error\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                    .await;
                continue;
            };
            let status = ans.get("status").and_then(Value::as_u64).unwrap_or(200) as u16;
            let drop_midway = ans.get("dropMidway").and_then(Value::as_bool).unwrap_or(false);
            let mut hdr_lines = String::new();
            let mut has_ct = false;
            if let Some(hs) = ans.get("headers").and_then(Value::as_array) {
                for p in hs {
                    if let Some(a) = p.as_array() {
                        if let (Some(k), Some(v)) = (a.first().and_then(Value::as_str), a.get(1).and_then(Value::as_str)) {
                            if k.eq_ignore_ascii_case("content-type") {
                                has_ct = true;
                            }
                            hdr_lines.push_str(&format!("{k}: {v}\r\n"));
                        }
                    }
                }
            }
            if !has_ct {
                hdr_lines.push_str("content-type: application/json\r\n");
            }
            if let Some(chunks) = ans.get("bodyChunksBase64").and_then(Value::as_array) {
                let head = format!(
                    "HTTP/1.1 {status} OK\r\n{hdr_lines}transfer-encoding: chunked\r\nconnection: close\r\n\r\n"
                );
                let _ = stream.write_all(head.as_bytes()).await;
                for ch in chunks {
                    if let Some(b64) = ch.as_str() {
                        let bytes = B64.decode(b64).unwrap_or_default();
                        let frame = format!("{:x}\r\n", bytes.len());
                        let _ = stream.write_all(frame.as_bytes()).await;
                        let _ = stream.write_all(&bytes).await;
                        let _ = stream.write_all(b"\r\n").await;
                        let _ = stream.flush().await;
                    }
                }
                if !drop_midway {
                    let _ = stream.write_all(b"0\r\n\r\n").await;
                }
                let _ = stream.flush().await;
                let _ = stream.shutdown().await;
            } else {
                let body = ans
                    .get("bodyBase64")
                    .and_then(Value::as_str)
                    .and_then(|b| B64.decode(b).ok())
                    .unwrap_or_default();
                let head = format!(
                    "HTTP/1.1 {status} OK\r\n{hdr_lines}content-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&body).await;
                let _ = stream.flush().await;
            }
            if abort_after_req == Some(req_no) {
                if let Some(ref tx) = cancel_tx {
                    let _ = tx.send(true);
                }
            }
        }
    });
    (origin, captured, handle)
}

fn origin_rewrites(origin: &str) -> HashMap<String, String> {
    let hosts = [
        "https://api.openai.com",
        "https://api.anthropic.com",
        "https://generativelanguage.googleapis.com",
        "https://us-central1-aiplatform.googleapis.com",
        "https://oauth2.googleapis.com",
        "https://api.mistral.ai",
        "https://ollama.example.invalid",
        "https://inv-test.openai.azure.com",
        "https://bedrock-runtime.us-east-1.amazonaws.com",
        "https://weather.example.invalid",
        "https://time.example.invalid",
        "https://api.digitalocean.com",
        "https://api.airtable.com",
    ];
    hosts
        .into_iter()
        .map(|h| (h.to_string(), origin.to_string()))
        .collect()
}

fn normalize_blocks(blocks: &[Value]) -> Vec<Value> {
    blocks
        .iter()
        .map(|b| {
            let mut c = b.clone();
            if let Some(obj) = c.as_object_mut() {
                if obj.contains_key("durationMs") {
                    obj.insert("durationMs".to_string(), json!(0));
                }
            }
            c
        })
        .collect()
}

#[tokio::test]
async fn replay_all_25_agent_recordings() {
    let rec = load_recording("kineticflux.agent.json");
    let cases = rec["cases"].as_array().expect("cases");
    assert_eq!(cases.len(), 25, "expected 25 agent cases");

    let sa_pem = load_test_rsa_pkcs8();
    let vertex_sa_json = serde_json::to_string(&json!({
        "type": "service_account",
        "project_id": "inv-proj-1",
        "private_key_id": "inv-kid-1",
        "private_key": sa_pem,
        "client_email": "inv-sa@inv-proj-1.iam.gserviceaccount.com",
        "token_uri": "https://oauth2.googleapis.com/token"
    }))
    .unwrap();
    let resolver: Arc<dyn CredentialResolver> = Arc::new(MockCredResolver {
        vertex_sa_json,
        oauth_calls: AtomicUsize::new(0),
    });

    let mut diffs = Vec::new();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        // Decided otherwise since this recording: see `job35_models.rs`.
        if name == "openai_stream_drop_midway" {
            continue;
        }
        let inputs: Value = serde_json::from_str(case["inputs"].as_str().unwrap()).unwrap();
        let llm_cfg = case["llmConfig"].clone();
        let tool_cfgs = case["toolConfigs"].as_array().cloned().unwrap_or_default();
        let answers = case["preparedAnswers"].as_array().cloned().unwrap_or_default();
        let abort_after = case.get("abortAfterRequest").and_then(Value::as_u64).map(|n| n as usize);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let cancel_on_tool_result = abort_after.map(|_| cancel_tx.clone());
        let (origin, captured, server) = spawn_scripted_server(answers, None, None);

        let mut nodes = vec![
            SnapshotNode {
                id: "t1".to_string(),
                component_id: "generic.manual_trigger".to_string(),
                component_version: json!(1),
                data: json!({}),
            },
            SnapshotNode {
                id: "llm1".to_string(),
                component_id: "kineticflux.llm".to_string(),
                component_version: json!(9),
                data: llm_cfg,
            },
            SnapshotNode {
                id: "agent1".to_string(),
                component_id: "kineticflux.agent".to_string(),
                component_version: json!(5),
                data: inputs,
            },
        ];
        let mut edges = vec![
            SnapshotEdge {
                source: "t1".to_string(),
                source_handle: "trigger".to_string(),
                target: "agent1".to_string(),
                target_handle: "trigger".to_string(),
                kind: None,
            },
            SnapshotEdge {
                source: "llm1".to_string(),
                source_handle: "llm".to_string(),
                target: "agent1".to_string(),
                target_handle: "llm".to_string(),
                kind: None,
            },
        ];
        for (i, tc) in tool_cfgs.iter().enumerate() {
            let tid = format!("tool{}", i + 1);
            nodes.push(SnapshotNode {
                id: tid.clone(),
                component_id: "kineticflux.http_request_tool".to_string(),
                component_version: json!(3),
                data: tc.clone(),
            });
            edges.push(SnapshotEdge {
                source: tid,
                source_handle: "tools".to_string(),
                target: "agent1".to_string(),
                target_handle: "tools".to_string(),
                kind: None,
            });
        }

        let snap = RunSnapshot {
            run_id: format!("agent-{name}"),
            organization_id: Some("org-test".to_string()),
            nodes,
            edges,
            inputs: HashMap::new(),
            creds: HashMap::new(),
            seed_outputs: HashMap::new(),
            seed_source_run_id: None,
            secrets: Vec::new(),
            secret_outputs: HashMap::new(),
        };
        let yield_budget: Option<Arc<dyn BudgetChecker>> = abort_after.map(|_| {
            struct YieldBudget;
            #[async_trait]
            impl BudgetChecker for YieldBudget {
                async fn assert_can_proceed(&self) -> Result<(), BudgetExceededError> {
                    // Allow engine.rs's external->run->step cancel watch bridges to poll.
                    for _ in 0..4 {
                        tokio::task::yield_now().await;
                    }
                    Ok(())
                }
            }
            Arc::new(YieldBudget) as Arc<dyn BudgetChecker>
        });
        let opts = EngineOptions {
            allow_insecure_http: true,
            allow_private_ips: true,
            cancel_rx: Some(cancel_rx),
            budget_checker: yield_budget,
            content_block_callback: cancel_on_tool_result.map(|tx| {
                let cb: Arc<dyn Fn(&Value) + Send + Sync> = Arc::new(move |wire: &Value| {
                    let btype = wire
                        .get("block")
                        .and_then(|b| b.get("type"))
                        .and_then(Value::as_str);
                    if btype == Some("tool-result") {
                        let _ = tx.send(true);
                    }
                });
                cb
            }),
            org_id: Some("org-test".to_string()),
            credential_resolver: Some(Arc::clone(&resolver)),
            test_endpoint_overrides: Some(TestEndpointOverrides {
                http_origin_rewrites: origin_rewrites(&origin),
                ..Default::default()
            }),
            ..Default::default()
        };

        let result = execute_run(&snap, &HashMap::new(), &opts).await;
        server.abort();

        let exp_reqs = case["requests"].as_array().cloned().unwrap_or_default();
        let got_reqs = captured.lock().unwrap().clone();
        if got_reqs.len() != exp_reqs.len() {
            diffs.push(format!(
                "{name}: req count got={} expected={}",
                got_reqs.len(),
                exp_reqs.len()
            ));
        } else {
            for (i, (g, e)) in got_reqs.iter().zip(exp_reqs.iter()).enumerate() {
                let em = e["method"].as_str().unwrap_or("GET");
                if g.method != em {
                    diffs.push(format!("{name}: req[{i}] method got={} expected={em}", g.method));
                }
                if let Some(u) = e["url"].as_str().and_then(|s| url::Url::parse(s).ok()) {
                    let et = match u.query() {
                        Some(q) => format!("{}?{q}", u.path()),
                        None => u.path().to_string(),
                    };
                    if g.target != et {
                        diffs.push(format!("{name}: req[{i}] target got={} expected={et}", g.target));
                    }
                }
                // Semantic request headers parity
                if let Some(eh_arr) = e.get("headers").and_then(Value::as_array) {
                    const SEMANTIC_HEADERS: &[&str] = &[
                        "authorization",
                        "x-api-key",
                        "api-key",
                        "x-goog-api-key",
                        "anthropic-version",
                        "content-type",
                    ];
                    for pair in eh_arr {
                        let Some(k) = pair.get(0).and_then(Value::as_str).map(str::to_ascii_lowercase) else {
                            continue;
                        };
                        let Some(ev) = pair.get(1).and_then(Value::as_str) else {
                            continue;
                        };
                        if !SEMANTIC_HEADERS.contains(&k.as_str()) {
                            continue;
                        }
                        let gv = g.headers.get(&k).map(String::as_str);
                        // SigV4 auth headers contain request-time timestamps/nonces.
                        let matches = if k == "authorization" && ev.starts_with("AWS4-HMAC-SHA256 ") {
                            gv.is_some_and(|s| s.starts_with("AWS4-HMAC-SHA256 "))
                        } else if k == "authorization" && ev.starts_with("Bearer ya29.") {
                            gv.is_some_and(|s| s.starts_with("Bearer "))
                        } else if k == "content-type" {
                            gv.is_some_and(|s| {
                                s.split(';')
                                    .next()
                                    .map(str::trim)
                                    .unwrap_or("")
                                    .eq_ignore_ascii_case(
                                        ev.split(';').next().map(str::trim).unwrap_or(""),
                                    )
                            })
                        } else {
                            gv == Some(ev)
                        };
                        if !matches {
                            diffs.push(format!(
                                "{name}: req[{i}] header {k} got={gv:?} expected={ev:?}"
                            ));
                        }
                    }
                }
                // Request body parity (exact JSON equality when both parse as JSON, else bytes)
                if let Some(eb64) = e.get("bodyBase64").and_then(Value::as_str) {
                    let ebytes = B64.decode(eb64).unwrap_or_default();
                    let g_json = serde_json::from_slice::<Value>(&g.body).ok();
                    let e_json = serde_json::from_slice::<Value>(&ebytes).ok();
                    match (g_json, e_json) {
                        (Some(gj), Some(ej)) => {
                            if gj != ej {
                                diffs.push(format!(
                                    "{name}: req[{i}] body JSON mismatch\n  got={}\n  exp={}",
                                    serde_json::to_string(&gj).unwrap(),
                                    serde_json::to_string(&ej).unwrap()
                                ));
                            }
                        }
                        _ => {
                            let is_oauth_jwt = g.target == "/token"
                                && String::from_utf8_lossy(&g.body)
                                    .starts_with("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=")
                                && String::from_utf8_lossy(&ebytes)
                                    .starts_with("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=");
                            if !is_oauth_jwt && g.body != ebytes {
                                diffs.push(format!(
                                    "{name}: req[{i}] body bytes mismatch got_len={} exp_len={}",
                                    g.body.len(),
                                    ebytes.len()
                                ));
                            }
                        }
                    }
                }
            }
        }

        let exp_outcome = &case["outcome"];
        match exp_outcome["status"].as_str().unwrap() {
            "ok" => {
                if result.status != "SUCCEEDED" {
                    diffs.push(format!(
                        "{name}: expected SUCCEEDED, got {} ({:?})",
                        result.status, result.failures
                    ));
                } else {
                    let exp_out: Value =
                        serde_json::from_str(exp_outcome["output"].as_str().unwrap()).unwrap();
                    let got_resp = result
                        .outputs
                        .get("agent1")
                        .and_then(|h| h.get("response"))
                        .and_then(|r| serde_json::from_str::<Value>(r.as_str()).ok())
                        .unwrap_or(Value::Null);
                    if got_resp != exp_out["response"] {
                        diffs.push(format!(
                            "{name}: output mismatch got={got_resp} expected={}",
                            exp_out["response"]
                        ));
                    }
                }
            }
            "error" => {
                if result.status == "SUCCEEDED" {
                    diffs.push(format!("{name}: expected failure, got SUCCEEDED"));
                } else if let Some(f) = result.failures.first() {
                    let ee = &exp_outcome["error"];
                    if let Some(ec) = ee.get("code").and_then(Value::as_str) {
                        if f.code.as_deref() != Some(ec) {
                            diffs.push(format!(
                                "{name}: error code got={:?} expected={ec}",
                                f.code
                            ));
                        }
                    }
                    if let Some(em) = ee.get("message").and_then(Value::as_str) {
                        let got_msg = f
                            .message
                            .strip_prefix("Component 'kineticflux.agent' at vertex 'agent1' threw: ")
                            .unwrap_or(&f.message);
                        if got_msg != em {
                            diffs.push(format!(
                                "{name}: error message got={got_msg:?} expected={em:?}"
                            ));
                        }
                    }
                    if let Some(er) = ee.get("retryable").and_then(Value::as_bool) {
                        if f.retryable != er {
                            diffs.push(format!(
                                "{name}: retryable got={} expected={er}",
                                f.retryable
                            ));
                        }
                    }
                }
            }
            other => diffs.push(format!("{name}: unknown status {other}")),
        }

        let exp_usage = case["billingUsage"].as_array().cloned().unwrap_or_default();
        let got_usage: Vec<Value> = result
            .billing_usage
            .iter()
            .map(|u| serde_json::to_value(u).unwrap())
            .collect();
        if got_usage != exp_usage {
            diffs.push(format!(
                "{name}: billingUsage mismatch\n  got={}\n  exp={}",
                serde_json::to_string(&got_usage).unwrap(),
                serde_json::to_string(&exp_usage).unwrap()
            ));
        }

        let exp_blocks = case["contentBlocks"].as_array().cloned().unwrap_or_default();
        let got_blocks = normalize_blocks(&result.content_blocks);
        if got_blocks != exp_blocks {
            diffs.push(format!(
                "{name}: contentBlocks mismatch\n  got={}\n  exp={}",
                serde_json::to_string(&got_blocks).unwrap(),
                serde_json::to_string(&exp_blocks).unwrap()
            ));
        }

        let exp_logs = case["logs"].as_array().cloned().unwrap_or_default();
        let got_logs: Vec<Value> = result
            .step_logs
            .iter()
            .filter(|l| l.vertex_id == "agent1")
            .map(|l| json!({ "level": l.level, "message": l.message }))
            .collect();
        if got_logs != exp_logs {
            diffs.push(format!(
                "{name}: logs mismatch\n  got={}\n  exp={}",
                serde_json::to_string(&got_logs).unwrap(),
                serde_json::to_string(&exp_logs).unwrap()
            ));
        }
    }

    for d in &diffs {
        println!("DIFF: {d}");
    }
    assert!(diffs.is_empty(), "agent replay had {} diffs", diffs.len());
}

#[tokio::test]
async fn replay_http_request_tool_recordings_and_auth_modes() {
    let rec = load_recording("kineticflux.http_request_tool.json");
    let cases = rec["cases"].as_array().expect("cases");
    assert_eq!(cases.len(), 2);

    let resolver: Arc<dyn CredentialResolver> = Arc::new(MockCredResolver {
        vertex_sa_json: String::new(),
        oauth_calls: AtomicUsize::new(0),
    });

    for case in cases {
        let name = case["name"].as_str().unwrap();
        let inputs: Value = serde_json::from_str(case["inputs"].as_str().unwrap()).unwrap();
        let snap = RunSnapshot {
            run_id: format!("hrt-{name}"),
            organization_id: Some("org-test".to_string()),
            nodes: vec![
                SnapshotNode {
                    id: "t1".to_string(),
                    component_id: "generic.manual_trigger".to_string(),
                    component_version: json!(1),
                    data: json!({}),
                },
                SnapshotNode {
                    id: "v-rec-1".to_string(),
                    component_id: "kineticflux.http_request_tool".to_string(),
                    component_version: json!(3),
                    data: inputs,
                },
            ],
            edges: vec![SnapshotEdge {
                source: "t1".to_string(),
                source_handle: "trigger".to_string(),
                target: "v-rec-1".to_string(),
                target_handle: "trigger".to_string(),
                kind: None,
            }],
            inputs: HashMap::new(),
            creds: HashMap::new(),
            seed_outputs: HashMap::new(),
            seed_source_run_id: None,
            secrets: Vec::new(),
            secret_outputs: HashMap::new(),
        };
        let opts = EngineOptions {
            allow_insecure_http: true,
            allow_private_ips: true,
            credential_resolver: Some(Arc::clone(&resolver)),
            ..Default::default()
        };
        let res = execute_run(&snap, &HashMap::new(), &opts).await;
        if case["outcome"]["status"] == "ok" {
            assert_eq!(res.status, "SUCCEEDED", "{name}: {:?}", res.failures);
            let exp: Value = serde_json::from_str(case["outcome"]["output"].as_str().unwrap()).unwrap();
            let got: Value = serde_json::from_str(
                res.outputs["v-rec-1"]["tools"].as_str(),
            )
            .unwrap();
            assert_eq!(got, exp["tools"], "{name} output mismatch");
        } else {
            assert_eq!(res.status, "FAILED", "{name}");
            let ee = &case["outcome"]["error"];
            assert_eq!(res.failures[0].code.as_deref(), ee["code"].as_str(), "{name}");
            assert_eq!(res.failures[0].message, ee["message"].as_str().unwrap(), "{name}");
        }
    }

    // Reject unknown authType, missing cred field, bad headers JSON, non-string header value.
    for (label, data, expected_substr) in [
        (
            "unknown_auth",
            json!({"toolName":"t","toolDescription":"d","method":"GET","url":"https://weather.example.invalid/x","connectorInstanceId":"01950000-0000-7000-8000-000000000206"}),
            "unsupported auth mode",
        ),
        (
            "missing_token",
            json!({"toolName":"t","toolDescription":"d","method":"GET","url":"https://weather.example.invalid/x","connectorInstanceId":"01950000-0000-7000-8000-000000000207"}),
            "missing or empty field 'token'",
        ),
        (
            "bad_headers_json",
            json!({"toolName":"t","toolDescription":"d","method":"GET","url":"https://weather.example.invalid/x","headers":"{bad"}),
            "must be a valid JSON object",
        ),
        (
            "non_string_header",
            json!({"toolName":"t","toolDescription":"d","method":"GET","url":"https://weather.example.invalid/x","headers":r#"{"X-Count":3}"#}),
            "must be a string (got number)",
        ),
    ] {
        let snap = RunSnapshot {
            run_id: format!("hrt-{label}"),
            organization_id: Some("org-test".to_string()),
            nodes: vec![
                SnapshotNode {
                    id: "t1".to_string(),
                    component_id: "generic.manual_trigger".to_string(),
                    component_version: json!(1),
                    data: json!({}),
                },
                SnapshotNode {
                    id: "h1".to_string(),
                    component_id: "kineticflux.http_request_tool".to_string(),
                    component_version: json!(3),
                    data,
                },
            ],
            edges: vec![SnapshotEdge {
                source: "t1".to_string(),
                source_handle: "trigger".to_string(),
                target: "h1".to_string(),
                target_handle: "trigger".to_string(),
                kind: None,
            }],
            inputs: HashMap::new(),
            creds: HashMap::new(),
            seed_outputs: HashMap::new(),
            seed_source_run_id: None,
            secrets: Vec::new(),
            secret_outputs: HashMap::new(),
        };
        let opts = EngineOptions {
            credential_resolver: Some(Arc::clone(&resolver)),
            ..Default::default()
        };
        let res = execute_run(&snap, &HashMap::new(), &opts).await;
        assert_eq!(res.status, "FAILED", "{label}");
        assert!(
            res.failures[0].message.contains(expected_substr),
            "{label}: got {:?}",
            res.failures[0].message
        );
    }

    // Verify all 5 auth modes including OAuth2 lazy per-invocation token refresh & lowercase header override.
    let llm_call_1 = json!({
        "id": "c1", "object": "chat.completion", "created": 1, "model": "gpt-4o-mini",
        "choices": [{
            "index": 0, "finish_reason": "tool_calls",
            "message": {
                "role": "assistant", "content": null,
                "tool_calls": [
                    {"id": "tc1", "type": "function", "function": {"name": "t_bearer", "arguments": "{}"}},
                    {"id": "tc2", "type": "function", "function": {"name": "t_basic", "arguments": "{}"}},
                    {"id": "tc3", "type": "function", "function": {"name": "t_oauth", "arguments": "{}"}},
                    {"id": "tc4", "type": "function", "function": {"name": "t_none", "arguments": "{}"}}
                ]
            }
        }],
        "usage": {"prompt_tokens": 10, "completion_tokens": 10}
    });
    let llm_call_2 = json!({
        "id": "c2", "object": "chat.completion", "created": 1, "model": "gpt-4o-mini",
        "choices": [{
            "index": 0, "finish_reason": "stop",
            "message": {"role": "assistant", "content": "done"}
        }],
        "usage": {"prompt_tokens": 20, "completion_tokens": 5}
    });
    let ans = vec![
        json!({"status": 200, "bodyBase64": B64.encode(serde_json::to_vec(&llm_call_1).unwrap())}),
        json!({"status": 200, "bodyBase64": B64.encode(b"ok-1")}),
        json!({"status": 200, "bodyBase64": B64.encode(b"ok-2")}),
        json!({"status": 200, "bodyBase64": B64.encode(b"ok-3")}),
        json!({"status": 200, "bodyBase64": B64.encode(b"ok-4")}),
        json!({"status": 200, "bodyBase64": B64.encode(serde_json::to_vec(&llm_call_2).unwrap())}),
    ];
    let (origin, captured, server) = spawn_scripted_server(ans, None, None);
    let snap = RunSnapshot {
        run_id: "hrt-auth-modes".to_string(),
        organization_id: Some("org-test".to_string()),
        nodes: vec![
            SnapshotNode { id: "t1".into(), component_id: "generic.manual_trigger".into(), component_version: json!(1), data: json!({}) },
            SnapshotNode { id: "llm1".into(), component_id: "kineticflux.llm".into(), component_version: json!(9), data: json!({"modelSource":"BYO","provider":"openai","model":"gpt-4o-mini","openaiCredential":"01950000-0000-7000-8000-000000000101"}) },
            SnapshotNode { id: "tb".into(), component_id: "kineticflux.http_request_tool".into(), component_version: json!(3), data: json!({"toolName":"t_bearer","toolDescription":"d","method":"GET","url":"https://weather.example.invalid/b","headers":r#"{"Authorization":"stale"}"#,"connectorInstanceId":"01950000-0000-7000-8000-000000000202"}) },
            SnapshotNode { id: "tba".into(), component_id: "kineticflux.http_request_tool".into(), component_version: json!(3), data: json!({"toolName":"t_basic","toolDescription":"d","method":"GET","url":"https://weather.example.invalid/ba","connectorInstanceId":"01950000-0000-7000-8000-000000000203"}) },
            SnapshotNode { id: "to".into(), component_id: "kineticflux.http_request_tool".into(), component_version: json!(3), data: json!({"toolName":"t_oauth","toolDescription":"d","method":"GET","url":"https://weather.example.invalid/o","connectorInstanceId":"01950000-0000-7000-8000-000000000204"}) },
            SnapshotNode { id: "tn".into(), component_id: "kineticflux.http_request_tool".into(), component_version: json!(3), data: json!({"toolName":"t_none","toolDescription":"d","method":"GET","url":"https://weather.example.invalid/n","connectorInstanceId":"01950000-0000-7000-8000-000000000205"}) },
            SnapshotNode { id: "a1".into(), component_id: "kineticflux.agent".into(), component_version: json!(5), data: json!({"input":"go","addCurrentDateTool":false}) },
        ],
        edges: vec![
            SnapshotEdge { source: "t1".into(), source_handle: "trigger".into(), target: "a1".into(), target_handle: "trigger".into(), kind: None },
            SnapshotEdge { source: "llm1".into(), source_handle: "llm".into(), target: "a1".into(), target_handle: "llm".into(), kind: None },
            SnapshotEdge { source: "tb".into(), source_handle: "tools".into(), target: "a1".into(), target_handle: "tools".into(), kind: None },
            SnapshotEdge { source: "tba".into(), source_handle: "tools".into(), target: "a1".into(), target_handle: "tools".into(), kind: None },
            SnapshotEdge { source: "to".into(), source_handle: "tools".into(), target: "a1".into(), target_handle: "tools".into(), kind: None },
            SnapshotEdge { source: "tn".into(), source_handle: "tools".into(), target: "a1".into(), target_handle: "tools".into(), kind: None },
        ],
        inputs: HashMap::new(), creds: HashMap::new(), seed_outputs: HashMap::new(), seed_source_run_id: None, secrets: Vec::new(), secret_outputs: HashMap::new(),
    };
    let opts = EngineOptions {
        allow_insecure_http: true,
        allow_private_ips: true,
        credential_resolver: Some(Arc::clone(&resolver)),
        test_endpoint_overrides: Some(TestEndpointOverrides {
            http_origin_rewrites: origin_rewrites(&origin),
            ..Default::default()
        }),
        ..Default::default()
    };
    let res = execute_run(&snap, &HashMap::new(), &opts).await;
    server.abort();
    assert_eq!(res.status, "SUCCEEDED", "{:?}", res.failures);
    let reqs = captured.lock().unwrap().clone();
    let find_auth = |path: &str| {
        reqs.iter()
            .find(|r| r.target == path)
            .and_then(|r| r.headers.get("authorization").cloned())
    };
    assert_eq!(find_auth("/b").as_deref(), Some("Bearer inv-bearer-tok-0002"));
    assert_eq!(
        find_auth("/ba").as_deref(),
        Some(format!("Basic {}", B64.encode("u1:p1")).as_str())
    );
    // Build-time validation resolves once (#1), and invoke-time lazy refresh re-resolves (#2).
    assert_eq!(find_auth("/o").as_deref(), Some("Bearer inv-oauth-tok-2"));
    assert_eq!(find_auth("/n"), None);
}

struct DenyAfterBudget {
    remaining: AtomicUsize,
}

#[async_trait]
impl BudgetChecker for DenyAfterBudget {
    async fn assert_can_proceed(&self) -> Result<(), BudgetExceededError> {
        let prev = self.remaining.load(Ordering::SeqCst);
        if prev == 0 {
            return Err(BudgetExceededError {
                organization_id: "org-test".to_string(),
            });
        }
        self.remaining.fetch_sub(1, Ordering::SeqCst);
        Ok(())
    }
}

#[tokio::test]
async fn connector_toolset_derivation_and_agent_execution() {
    let resolver: Arc<dyn CredentialResolver> = Arc::new(MockCredResolver {
        vertex_sa_json: String::new(),
        oauth_calls: AtomicUsize::new(0),
    });

    // Reject unknown action & non-action trigger.
    for (vendor, action, exp) in [
        ("digitalocean", "does_not_exist", "Unknown component"),
        ("stripe", "stripe_events_trigger", "not tool-eligible"),
    ] {
        let snap = RunSnapshot {
            run_id: format!("ts-err-{action}"),
            organization_id: Some("org-test".into()),
            nodes: vec![
                SnapshotNode { id: "t1".into(), component_id: "generic.manual_trigger".into(), component_version: json!(1), data: json!({}) },
                SnapshotNode { id: "ts1".into(), component_id: "kineticflux.connector_toolset".into(), component_version: json!(2), data: json!({"vendor": vendor, "connectorInstanceId": "01950000-0000-7000-8000-000000000301", "actions": [{"componentName": action}]}) },
            ],
            edges: vec![SnapshotEdge { source: "t1".into(), source_handle: "trigger".into(), target: "ts1".into(), target_handle: "trigger".into(), kind: None }],
            inputs: HashMap::new(), creds: HashMap::new(), seed_outputs: HashMap::new(), seed_source_run_id: None, secrets: Vec::new(), secret_outputs: HashMap::new(),
        };
        let opts = EngineOptions { credential_resolver: Some(Arc::clone(&resolver)), ..Default::default() };
        let res = execute_run(&snap, &HashMap::new(), &opts).await;
        assert_eq!(res.status, "FAILED");
        assert!(res.failures[0].message.contains(exp), "got {:?}", res.failures[0].message);
    }

    // Derive digitalocean_get_droplet twice (verify dedup _2, omitted connectorInstanceId, and execution through agent).
    let llm_1 = json!({
        "id": "c1", "object": "chat.completion", "created": 1, "model": "gpt-4o-mini",
        "choices": [{
            "index": 0, "finish_reason": "tool_calls",
            "message": {"role": "assistant", "content": null, "tool_calls": [
                {"id": "tc1", "type": "function", "function": {"name": "get_drop", "arguments": r#"{"dropletId":"123"}"#}}
            ]}
        }],
        "usage": {"prompt_tokens": 10, "completion_tokens": 8}
    });
    let do_resp = json!({
        "droplet": {
            "id": 123, "name": "web-1", "status": "active",
            "region": {"slug": "nyc1"}, "size": {"slug": "s-1vcpu-1gb"},
            "networks": {}, "created_at": "2026-01-01T00:00:00Z"
        }
    });
    let llm_2 = json!({
        "id": "c2", "object": "chat.completion", "created": 1, "model": "gpt-4o-mini",
        "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "web-1 is active"}}],
        "usage": {"prompt_tokens": 25, "completion_tokens": 6}
    });
    let (origin, captured, server) = spawn_scripted_server(
        vec![
            json!({"status": 200, "bodyBase64": B64.encode(serde_json::to_vec(&llm_1).unwrap())}),
            json!({"status": 200, "bodyBase64": B64.encode(serde_json::to_vec(&do_resp).unwrap())}),
            json!({"status": 200, "bodyBase64": B64.encode(serde_json::to_vec(&llm_2).unwrap())}),
        ],
        None,
        None,
    );
    let snap = RunSnapshot {
        run_id: "ts-exec".into(),
        organization_id: Some("org-test".into()),
        nodes: vec![
            SnapshotNode { id: "t1".into(), component_id: "generic.manual_trigger".into(), component_version: json!(1), data: json!({}) },
            SnapshotNode { id: "llm1".into(), component_id: "kineticflux.llm".into(), component_version: json!(9), data: json!({"modelSource":"BYO","provider":"openai","model":"gpt-4o-mini","openaiCredential":"01950000-0000-7000-8000-000000000101"}) },
            SnapshotNode { id: "ts1".into(), component_id: "kineticflux.connector_toolset".into(), component_version: json!(2), data: json!({
                "vendor": "digitalocean",
                "connectorInstanceId": "01950000-0000-7000-8000-000000000301",
                "actions": [
                    {"componentName": "digitalocean_get_droplet", "nameOverride": "get_drop", "descriptionOverride": "Fetch droplet"},
                    {"componentName": "digitalocean_get_droplet", "nameOverride": "get_drop"}
                ]
            }) },
            SnapshotNode { id: "a1".into(), component_id: "kineticflux.agent".into(), component_version: json!(5), data: json!({"input":"Check droplet 123","addCurrentDateTool":true}) },
        ],
        edges: vec![
            SnapshotEdge { source: "t1".into(), source_handle: "trigger".into(), target: "a1".into(), target_handle: "trigger".into(), kind: None },
            SnapshotEdge { source: "llm1".into(), source_handle: "llm".into(), target: "a1".into(), target_handle: "llm".into(), kind: None },
            SnapshotEdge { source: "ts1".into(), source_handle: "tools".into(), target: "a1".into(), target_handle: "tools".into(), kind: None },
        ],
        inputs: HashMap::new(), creds: HashMap::new(), seed_outputs: HashMap::new(), seed_source_run_id: None, secrets: Vec::new(), secret_outputs: HashMap::new(),
    };
    let opts = EngineOptions {
        allow_insecure_http: true,
        allow_private_ips: true,
        credential_resolver: Some(Arc::clone(&resolver)),
        test_endpoint_overrides: Some(TestEndpointOverrides {
            http_origin_rewrites: origin_rewrites(&origin),
            ..Default::default()
        }),
        ..Default::default()
    };
    let res = execute_run(&snap, &HashMap::new(), &opts).await;
    server.abort();
    assert_eq!(res.status, "SUCCEEDED", "{:?}", res.failures);
    let tools_out: Value = serde_json::from_str(res.outputs["ts1"]["tools"].as_str()).unwrap();
    let arr = tools_out.as_array().unwrap();
    assert_eq!(arr[0]["$tool"]["name"], "get_drop");
    assert_eq!(arr[0]["$tool"]["description"], "Fetch droplet");
    assert_eq!(arr[1]["$tool"]["name"], "get_drop_2");
    // The description of the action itself, and those of its inputs.
    assert!(arr[1]["$tool"]["description"].as_str().unwrap().len() > 30, "{}", arr[1]);
    assert!(!arr[0]["$tool"]["inputSchema"]["properties"].as_object().unwrap().contains_key("connectorInstanceId"));
    let reqs = captured.lock().unwrap();
    assert_eq!(reqs.len(), 3);
    assert_eq!(reqs[1].target, "/v2/droplets/123");
    assert_eq!(reqs[1].headers.get("authorization").map(String::as_str), Some("Bearer inv-do-key-1"));
}

/// A signed link opens a file for everybody who has it, and is a secret output: the model must not get it.
#[tokio::test]
async fn connector_toolset_keeps_secret_outputs_from_the_model() {
    let resolver: Arc<dyn CredentialResolver> = Arc::new(MockCredResolver { vertex_sa_json: String::new(), oauth_calls: AtomicUsize::new(0) });
    let call = json!({
        "id": "c1", "object": "chat.completion", "created": 1, "model": "gpt-4o-mini",
        "choices": [{"index": 0, "finish_reason": "tool_calls", "message": {"role": "assistant", "content": null, "tool_calls": [
            {"id": "tc1", "type": "function", "function": {"name": "s3_s3_signed_url", "arguments": r#"{"bucket":"inv-bucket","key":"report.pdf","operation":"get"}"#}}
        ]}}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 8}
    });
    let done = json!({
        "id": "c2", "object": "chat.completion", "created": 1, "model": "gpt-4o-mini",
        "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "done"}}],
        "usage": {"prompt_tokens": 25, "completion_tokens": 6}
    });
    let answer = |body: &Value| json!({"status": 200, "bodyBase64": B64.encode(serde_json::to_vec(body).unwrap())});
    let (origin, captured, server) = spawn_scripted_server(vec![answer(&call), answer(&done)], None, None);
    let node = |id: &str, component: &str, version: u64, data: Value| SnapshotNode { id: id.into(), component_id: component.into(), component_version: json!(version), data };
    let edge = |source: &str, handle: &str, target_handle: &str| SnapshotEdge { source: source.into(), source_handle: handle.into(), target: "a1".into(), target_handle: target_handle.into(), kind: None };
    let snap = RunSnapshot {
        run_id: "ts-secret".into(),
        organization_id: Some("org-test".into()),
        nodes: vec![
            node("t1", "generic.manual_trigger", 1, json!({})),
            node("llm1", "kineticflux.llm", 9, json!({"modelSource": "BYO", "provider": "openai", "model": "gpt-4o-mini", "openaiCredential": "01950000-0000-7000-8000-000000000101"})),
            node("ts1", "kineticflux.connector_toolset", 2, json!({"vendor": "s3", "connectorInstanceId": "01950000-0000-7000-8000-000000000112", "actions": [{"componentName": "s3_signed_url"}]})),
            node("a1", "kineticflux.agent", 5, json!({"input": "Link to the report"})),
        ],
        edges: vec![edge("t1", "trigger", "trigger"), edge("llm1", "llm", "llm"), edge("ts1", "tools", "tools")],
        inputs: HashMap::new(), creds: HashMap::new(), seed_outputs: HashMap::new(), seed_source_run_id: None, secrets: Vec::new(), secret_outputs: HashMap::new(),
    };
    let opts = EngineOptions {
        allow_insecure_http: true,
        allow_private_ips: true,
        credential_resolver: Some(resolver),
        test_endpoint_overrides: Some(TestEndpointOverrides { http_origin_rewrites: origin_rewrites(&origin), ..Default::default() }),
        ..Default::default()
    };
    let res = execute_run(&snap, &HashMap::new(), &opts).await;
    server.abort();
    assert_eq!(res.status, "SUCCEEDED", "{:?}", res.failures);
    let requests = captured.lock().unwrap();
    assert_eq!(requests.len(), 2);
    let told = String::from_utf8_lossy(&requests[1].body).into_owned();
    println!("the model was told: {}", told.split("\"role\":\"tool\"").nth(1).unwrap().chars().take(200).collect::<String>());
    assert!(told.contains("tc1") && told.contains("expires"), "{told}");
    assert!(!told.contains("X-Amz-Signature") && !told.contains("signedUrl\\\":"), "{told}");
}

#[tokio::test]
async fn agent_history_and_mid_turn_budget_deny_preserves_usage() {
    let resolver: Arc<dyn CredentialResolver> = Arc::new(MockCredResolver {
        vertex_sa_json: String::new(),
        oauth_calls: AtomicUsize::new(0),
    });
    let llm_1 = json!({
        "id": "c1", "object": "chat.completion", "created": 1, "model": "gpt-4o-mini",
        "choices": [{
            "index": 0, "finish_reason": "tool_calls",
            "message": {"role": "assistant", "content": null, "tool_calls": [
                {"id": "tc1", "type": "function", "function": {"name": "get_weather", "arguments": "{}"}}
            ]}
        }],
        "usage": {"prompt_tokens": 11, "completion_tokens": 7}
    });
    let (origin, captured, server) = spawn_scripted_server(
        vec![json!({"status": 200, "bodyBase64": B64.encode(serde_json::to_vec(&llm_1).unwrap())})],
        None,
        None,
    );
    // Allow 1 check (before LLM turn), deny on 2nd check (before tool call).
    let budget: Arc<dyn BudgetChecker> = Arc::new(DenyAfterBudget {
        remaining: AtomicUsize::new(1),
    });
    let snap = RunSnapshot {
        run_id: "agent-budget".into(),
        organization_id: Some("org-test".into()),
        nodes: vec![
            SnapshotNode { id: "t1".into(), component_id: "generic.manual_trigger".into(), component_version: json!(1), data: json!({}) },
            SnapshotNode { id: "llm1".into(), component_id: "kineticflux.llm".into(), component_version: json!(9), data: json!({"modelSource":"BYO","provider":"openai","model":"gpt-4o-mini","openaiCredential":"01950000-0000-7000-8000-000000000101"}) },
            SnapshotNode { id: "ht1".into(), component_id: "kineticflux.http_request_tool".into(), component_version: json!(3), data: json!({"toolName":"get_weather","toolDescription":"w","method":"GET","url":"https://weather.example.invalid/v1/current"}) },
            SnapshotNode { id: "a1".into(), component_id: "kineticflux.agent".into(), component_version: json!(5), data: json!({
                "input":"weather?",
                "addCurrentDateTool":false,
                "history": [
                    {"role": "SYSTEM", "text": "Extra summary."},
                    {"role": "USER", "text": "Hi"},
                    {"role": "ASSISTANT", "text": "Hello"}
                ]
            }) },
        ],
        edges: vec![
            SnapshotEdge { source: "t1".into(), source_handle: "trigger".into(), target: "a1".into(), target_handle: "trigger".into(), kind: None },
            SnapshotEdge { source: "llm1".into(), source_handle: "llm".into(), target: "a1".into(), target_handle: "llm".into(), kind: None },
            SnapshotEdge { source: "ht1".into(), source_handle: "tools".into(), target: "a1".into(), target_handle: "tools".into(), kind: None },
        ],
        inputs: HashMap::new(), creds: HashMap::new(), seed_outputs: HashMap::new(), seed_source_run_id: None, secrets: Vec::new(), secret_outputs: HashMap::new(),
    };
    let opts = EngineOptions {
        allow_insecure_http: true,
        allow_private_ips: true,
        credential_resolver: Some(Arc::clone(&resolver)),
        budget_checker: Some(budget),
        test_endpoint_overrides: Some(TestEndpointOverrides {
            http_origin_rewrites: origin_rewrites(&origin),
            ..Default::default()
        }),
        ..Default::default()
    };
    let res = execute_run(&snap, &HashMap::new(), &opts).await;
    server.abort();
    assert_eq!(res.status, "FAILED");
    assert_eq!(res.failures[0].error_type, "EngineError");
    assert_eq!(res.failures[0].code.as_deref(), Some("BUDGET_EXCEEDED"));
    // Partial usage from LLM turn 1 must still be recorded!
    assert_eq!(res.billing_usage.len(), 1);
    assert_eq!(res.billing_usage[0].input_tokens, 11);
    assert_eq!(res.billing_usage[0].output_tokens, 7);
    // Verify SYSTEM history was merged into system message & tool request never fired.
    let reqs = captured.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    let body: Value = serde_json::from_slice(&reqs[0].body).unwrap();
    assert!(body["messages"][0]["content"].as_str().unwrap().contains("Extra summary."));
    assert_eq!(body["messages"][1]["role"], "user");
    assert_eq!(body["messages"][2]["role"], "assistant");
    assert_eq!(body["messages"][3]["role"], "user");
}
