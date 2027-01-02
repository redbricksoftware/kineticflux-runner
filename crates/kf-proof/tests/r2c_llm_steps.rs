//! Milestone 6b verification: end-to-end replay of ALL 74 recorded cases from A12/A12b:
//! - `kineticflux.llm.json` (15 cases, v9)
//! - `kineticflux.llm-extract.json` (50 cases, v2)
//! - `core.llm-router.json` (9 cases, v3)

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

use kf_engine::engine::{execute_run, EngineOptions, RunSnapshot, SnapshotEdge, SnapshotNode, TestEndpointOverrides};
use kf_engine::runtime_services::{
    CredentialResolver, ResolvedConnectorCreds, TierModelResolver, TierResolveInput,
    TierResolveOutput,
};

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
                    "apiKey": "inv-azure-key-0001",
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
            "01950000-0000-7000-8000-000000000111" => Ok(ResolvedConnectorCreds {
                vendor: None,
                auth_type: "GOOGLE_SERVICE_ACCOUNT".to_string(),
                creds: json!({
                    "projectId": "inv-proj-1",
                    "location": "us-central1",
                    "serviceAccountJson": self.vertex_sa_json
                }),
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

struct MockTierResolver {
    failover_to_anthropic: bool,
}

#[async_trait]
impl TierModelResolver for MockTierResolver {
    async fn resolve_tier(&self, req: &TierResolveInput) -> Result<TierResolveOutput, String> {
        let cap = json!({
            "maxContextTokens": 128000,
            "supportsToolCalling": true,
            "supportsStructuredOutput": true,
            "supportsStreaming": true,
            "supportsVision": true
        });
        let mut cands = vec![json!({
            "provider": "openai",
            "modelSlug": "gpt-4o-mini",
            "config": {},
            "capabilities": cap,
            "credential": { "kind": "api_key", "apiKey": "inv-openai-key-0001" }
        })];
        if self.failover_to_anthropic {
            cands.push(json!({
                "provider": "anthropic",
                "modelSlug": "claude-3-5-sonnet-20241022",
                "config": {},
                "capabilities": cap,
                "credential": { "kind": "api_key", "apiKey": "inv-anthropic-key-0001" }
            }));
        }
        Ok(TierResolveOutput {
            provider: "openai".to_string(),
            model: "gpt-4o-mini".to_string(),
            raw: json!({
                "tierKey": req.tier,
                "tierVersion": "v1",
                "candidates": cands
            }),
        })
    }
}

#[derive(Clone)]
struct PreparedAnswer {
    status: u16,
    headers: Vec<(String, String)>,
    chunks: Vec<Vec<u8>>,
    is_chunked: bool,
    drop_midway: bool,
}

impl PreparedAnswer {
    fn from_value(v: &Value) -> Self {
        let status = v["status"].as_u64().unwrap() as u16;
        let headers = v["headers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|pair| {
                (
                    pair[0].as_str().unwrap().to_string(),
                    pair[1].as_str().unwrap().to_string(),
                )
            })
            .collect();
        let drop_midway = v["dropMidway"].as_bool().unwrap_or(false);
        if let Some(arr) = v.get("bodyChunksBase64").and_then(Value::as_array) {
            let chunks = arr
                .iter()
                .map(|b| B64.decode(b.as_str().unwrap()).unwrap())
                .collect();
            Self {
                status,
                headers,
                chunks,
                is_chunked: true,
                drop_midway,
            }
        } else {
            let body = B64.decode(v["bodyBase64"].as_str().unwrap()).unwrap();
            Self {
                status,
                headers,
                chunks: vec![body],
                is_chunked: false,
                drop_midway,
            }
        }
    }
}

#[derive(Debug, Clone)]
struct RecordedReq {
    method: String,
    path_and_query: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

struct MockServer {
    origin: String,
    seen: Arc<Mutex<Vec<RecordedReq>>>,
    _handle: tokio::task::JoinHandle<()>,
}

async fn read_req(stream: &mut tokio::net::TcpStream) -> Option<RecordedReq> {
    let mut buf = Vec::with_capacity(4096);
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
    let head = String::from_utf8_lossy(&buf[..header_end - 4]).to_string();
    let mut lines = head.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path_and_query = parts.next()?.to_string();
    let mut headers = HashMap::new();
    let mut content_length = 0usize;
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vl = v.trim().to_string();
            if kl == "content-length" {
                content_length = vl.parse().unwrap_or(0);
            } else if kl == "transfer-encoding" && vl.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
            headers.insert(kl, vl);
        }
    }
    let mut body = buf[header_end..].to_vec();
    if is_chunked {
        while !body.windows(5).any(|w| w == b"0\r\n\r\n") {
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        let mut decoded = Vec::new();
        let mut pos = 0usize;
        while pos < body.len() {
            let Some(rel) = body[pos..].windows(2).position(|w| w == b"\r\n") else {
                break;
            };
            let size_str = std::str::from_utf8(&body[pos..pos + rel])
                .unwrap_or("0")
                .split(';')
                .next()
                .unwrap_or("0")
                .trim();
            let sz = usize::from_str_radix(size_str, 16).unwrap_or(0);
            pos += rel + 2;
            if sz == 0 {
                break;
            }
            if pos + sz <= body.len() {
                decoded.extend_from_slice(&body[pos..pos + sz]);
            }
            pos += sz + 2;
        }
        body = decoded;
    } else {
        while body.len() < content_length {
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(content_length);
    }
    Some(RecordedReq {
        method,
        path_and_query,
        headers,
        body,
    })
}

fn norm_json(v: &Value) -> Value {
    match v {
        Value::Number(n) => json!(format!("n{}", n.as_f64().unwrap())),
        Value::Array(a) => Value::Array(a.iter().map(norm_json).collect()),
        Value::Object(o) => Value::Object(o.iter().map(|(k, v)| (k.clone(), norm_json(v))).collect()),
        x => x.clone(),
    }
}

fn diff_json(p: &str, a: &Value, b: &Value, out: &mut Vec<String>) {
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            for (k, v) in x {
                match y.get(k) {
                    None => out.push(format!("{p}/{k} only node {v}")),
                    Some(w) => diff_json(&format!("{p}/{k}"), v, w, out),
                }
            }
            for (k, v) in y {
                if !x.contains_key(k) {
                    out.push(format!("{p}/{k} only rust {v}"));
                }
            }
        }
        (Value::Array(x), Value::Array(y)) if x.len() == y.len() => {
            for (i, (v, w)) in x.iter().zip(y).enumerate() {
                diff_json(&format!("{p}/{i}"), v, w, out);
            }
        }
        _ => {
            if a != b {
                out.push(format!("{p} node {a} rust {b}"));
            }
        }
    }
}

fn skip_hdr(k: &str) -> bool {
    k.contains("stainless")
        || k.starts_with(':')
        || k.starts_with("amz-sdk")
        || [
            "user-agent",
            "x-goog-api-client",
            "x-amz-user-agent",
            "content-length",
            "host",
            "connection",
            "accept-encoding",
            "cookie",
            "authorization-date",
            "x-amz-date",
            "x-amz-content-sha256",
            "transfer-encoding",
        ]
        .contains(&k)
}

fn assert_requests_match(case_name: &str, reqs: &[Value], seen: &[RecordedReq]) {
    assert_eq!(seen.len(), reqs.len(), "{case_name}: request count mismatch");
    let mut diffs = Vec::new();
    for (i, (r, s)) in reqs.iter().zip(seen).enumerate() {
        let u = r["url"].as_str().unwrap();
        let path = u[8..].find('/').map(|idx| &u[idx + 8..]).unwrap_or("/");
        if r["method"] != s.method.as_str() || path != s.path_and_query {
            diffs.push(format!("#{i} url node {path} rust {}", s.path_and_query));
        }
        let nh: HashMap<String, String> = r["headers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| (p[0].as_str().unwrap().to_lowercase(), p[1].as_str().unwrap().into()))
            .collect();
        for (k, v) in &nh {
            if skip_hdr(k)
                || k == "api-key"
                || (k == "authorization" && (v.starts_with("AWS4") || u.contains("vertex")))
            {
                continue;
            }
            match s.headers.get(k) {
                None => diffs.push(format!("#{i} header {k} only node {v}")),
                Some(w) if w != v => diffs.push(format!("#{i} header {k} node {v} rust {w}")),
                _ => {}
            }
        }
        for k in s.headers.keys() {
            if !skip_hdr(k) && k != "api-key" && !nh.contains_key(k) {
                diffs.push(format!("#{i} header {k} only rust {}", s.headers[k]));
            }
        }
        if u.contains("oauth2") {
            continue;
        }
        let nb: Value = serde_json::from_slice(&B64.decode(r["bodyBase64"].as_str().unwrap()).unwrap()).unwrap();
        let rb: Value = serde_json::from_slice(&s.body).unwrap_or(Value::Null);
        diff_json(&format!("#{i} body"), &norm_json(&nb), &norm_json(&rb), &mut diffs);
    }
    assert!(diffs.is_empty(), "{case_name}: request diffs:\n{diffs:#?}");
}

async fn spawn_answer_server(answers: Vec<PreparedAnswer>) -> MockServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let origin = format!("http://{addr}");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_bg = Arc::clone(&seen);
    let queue = Arc::new(Mutex::new(VecDeque::from(answers)));
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let sc = Arc::clone(&seen_bg);
            let q = Arc::clone(&queue);
            tokio::spawn(async move {
                let Some(req) = read_req(&mut stream).await else {
                    return;
                };
                sc.lock().unwrap().push(req);
                let ans = q.lock().unwrap().pop_front().unwrap_or(PreparedAnswer {
                    status: 500,
                    headers: vec![("content-type".to_string(), "application/json".to_string())],
                    chunks: vec![br#"{"error":{"message":"unexpected extra request"}}"#.to_vec()],
                    is_chunked: false,
                    drop_midway: false,
                });
                let mut raw = format!("HTTP/1.1 {} OK\r\n", ans.status);
                for (k, v) in &ans.headers {
                    if k.eq_ignore_ascii_case("content-length")
                        || k.eq_ignore_ascii_case("transfer-encoding")
                    {
                        continue;
                    }
                    raw.push_str(&format!("{k}: {v}\r\n"));
                }
                if ans.is_chunked || ans.drop_midway {
                    raw.push_str("transfer-encoding: chunked\r\nconnection: close\r\n\r\n");
                    let _ = stream.write_all(raw.as_bytes()).await;
                    for chunk in &ans.chunks {
                        let hdr = format!("{:x}\r\n", chunk.len());
                        let _ = stream.write_all(hdr.as_bytes()).await;
                        let _ = stream.write_all(chunk).await;
                        let _ = stream.write_all(b"\r\n").await;
                    }
                    if !ans.drop_midway {
                        let _ = stream.write_all(b"0\r\n\r\n").await;
                    }
                } else {
                    let body = ans.chunks.into_iter().flatten().collect::<Vec<u8>>();
                    raw.push_str(&format!("content-length: {}\r\nconnection: close\r\n\r\n", body.len()));
                    let _ = stream.write_all(raw.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                }
                let _ = stream.flush().await;
            });
        }
    });
    MockServer {
        origin,
        seen,
        _handle: handle,
    }
}

fn all_known_origins(target: &str) -> HashMap<String, String> {
    let hosts = [
        "https://api.openai.com",
        "https://api.anthropic.com",
        "https://api.mistral.ai",
        "https://generativelanguage.googleapis.com",
        "https://oauth2.googleapis.com",
        "https://us-central1-aiplatform.googleapis.com",
        "https://inv-test.openai.azure.com",
        "https://bedrock-runtime.us-east-1.amazonaws.com",
        "https://ollama.example.invalid",
    ];
    hosts
        .into_iter()
        .map(|h| (h.to_string(), target.to_string()))
        .collect()
}

fn make_opts(
    origin: &str,
    vertex_sa_json: &str,
    failover_to_anthropic: bool,
    cancel_rx: Option<watch::Receiver<bool>>,
) -> EngineOptions {
    EngineOptions {
        allow_private_ips: true,
        cancel_rx,
        credential_resolver: Some(Arc::new(MockCredResolver {
            vertex_sa_json: vertex_sa_json.to_string(),
        })),
        tier_model_resolver: Some(Arc::new(MockTierResolver {
            failover_to_anthropic,
        })),
        test_endpoint_overrides: Some(TestEndpointOverrides {
            http_origin_rewrites: all_known_origins(origin),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn run_billing_matches(expected: &[Value], actual: &[kf_engine::models::BillableModelUsage], case_name: &str) {
    assert_eq!(
        actual.len(),
        expected.len(),
        "{case_name}: billingUsage len mismatch: actual={actual:?} expected={expected:?}"
    );
    for (act, exp) in actual.iter().zip(expected.iter()) {
        assert_eq!(act.provider, exp["provider"].as_str().unwrap(), "{case_name}: billing provider");
        assert_eq!(act.model, exp["model"].as_str().unwrap(), "{case_name}: billing model");
        assert_eq!(act.input_tokens, exp["inputTokens"].as_u64().unwrap(), "{case_name}: billing inputTokens");
        assert_eq!(act.output_tokens, exp["outputTokens"].as_u64().unwrap(), "{case_name}: billing outputTokens");
        if let Some(cc) = exp.get("cacheCreationTokens").and_then(Value::as_u64) {
            assert_eq!(act.cache_creation_tokens.unwrap_or(0), cc, "{case_name}: billing cacheCreationTokens");
        }
        if let Some(cr) = exp.get("cacheReadTokens").and_then(Value::as_u64) {
            assert_eq!(act.cache_read_tokens.unwrap_or(0), cr, "{case_name}: billing cacheReadTokens");
        }
        if let Some(ps) = exp.get("providerSource").and_then(Value::as_str) {
            assert_eq!(act.provider_source.as_deref(), Some(ps), "{case_name}: billing providerSource");
        }
        if let Some(tk) = exp.get("tierKey").and_then(Value::as_str) {
            assert_eq!(act.tier_key.as_deref(), Some(tk), "{case_name}: billing tierKey");
        }
        if let Some(tv) = exp.get("tierVersion").and_then(Value::as_str) {
            assert_eq!(act.tier_version.as_deref(), Some(tv), "{case_name}: billing tierVersion");
        }
    }
}

fn check_content_blocks(expected: &[Value], actual: &[Value], case_name: &str) {
    assert_eq!(
        actual.len(),
        expected.len(),
        "{case_name}: contentBlocks len mismatch: actual={actual:?} expected={expected:?}"
    );
    for (a, e) in actual.iter().zip(expected.iter()) {
        assert_eq!(a["type"], e["type"], "{case_name}: contentBlock type");
        if let Some(t) = e.get("text").and_then(Value::as_str) {
            let av: Value = serde_json::from_str(a["text"].as_str().unwrap()).unwrap_or(Value::Null);
            let ev: Value = serde_json::from_str(t).unwrap_or(Value::Null);
            assert_eq!(av, ev, "{case_name}: contentBlock text JSON");
        }
        if let Some(r) = e.get("reason").and_then(Value::as_str) {
            assert_eq!(a["reason"].as_str(), Some(r), "{case_name}: contentBlock reason");
        }
    }
}

fn check_logs(
    vertex_id: &str,
    expected: &[Value],
    actual: &[kf_engine::components::r2c_steps::R2cStepLog],
    case_name: &str,
) {
    let filtered: Vec<_> = actual.iter().filter(|l| l.vertex_id == vertex_id).collect();
    assert_eq!(
        filtered.len(),
        expected.len(),
        "{case_name}: logs len mismatch: actual={filtered:?} expected={expected:?}"
    );
    for (a, e) in filtered.iter().zip(expected.iter()) {
        assert_eq!(a.level, e["level"].as_str().unwrap(), "{case_name}: log level");
        assert_eq!(a.message, e["message"].as_str().unwrap(), "{case_name}: log message");
    }
}

fn outputs_as_json(res: &kf_engine::engine::RunResult, vertex_id: &str) -> Value {
    let mut obj = serde_json::Map::new();
    if let Some(handles) = res.outputs.get(vertex_id) {
        for (k, rj) in handles {
            let v: Value = serde_json::from_str(rj.as_str()).unwrap_or(Value::Null);
            obj.insert(k.clone(), v);
        }
    }
    Value::Object(obj)
}

#[tokio::test]
async fn replay_all_15_llm_cases() {
    let rec = load_recording("kineticflux.llm.json");
    let cases = rec["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 15);
    let sa_json = json!({
        "type": "service_account",
        "project_id": "inv-proj-1",
        "client_email": "test@inv-proj-1.iam.gserviceaccount.com",
        "private_key": load_test_rsa_pkcs8(),
        "token_uri": "https://oauth2.googleapis.com/token"
    })
    .to_string();

    for c in cases {
        // Decided otherwise since these recordings: `job35_models.rs` has lost connections beside the real `fetch` of Node.
        if c["name"].as_str().is_some_and(|name| name.ends_with("stream_drop_midway")) {
            continue;
        }
        let name = c["name"].as_str().unwrap();
        let inputs: Value = serde_json::from_str(c["inputs"].as_str().unwrap()).unwrap();
        let snap = RunSnapshot {
            run_id: format!("run-llm-{name}"),
            organization_id: Some("org-1".to_string()),
            nodes: vec![SnapshotNode {
                id: "n1".to_string(),
                component_id: "kineticflux.llm".to_string(),
                component_version: json!(9),
                data: inputs,
            }],
            edges: vec![],
            inputs: HashMap::new(),
            creds: HashMap::new(),
            seed_outputs: HashMap::new(),
            seed_source_run_id: None,
            secrets: vec![],
            secret_outputs: HashMap::new(),
        };
        let opts = make_opts("http://127.0.0.1:9", &sa_json, false, None);
        let res = execute_run(&snap, &HashMap::new(), &opts).await;
        let outcome = &c["outcome"];
        if outcome["status"] == "ok" {
            assert_eq!(res.status, "SUCCEEDED", "{name}: expected ok, got err={:?}", res.error);
            let expected_out: Value = serde_json::from_str(outcome["output"].as_str().unwrap()).unwrap();
            assert_eq!(outputs_as_json(&res, "n1"), expected_out, "{name}: output mismatch");
        } else {
            assert_eq!(res.status, "FAILED", "{name}: expected FAILED");
            let f = res.failures.first().expect("failure");
            let exp_err = &outcome["error"];
            if let Some(code) = exp_err["code"].as_str() {
                assert_eq!(f.code.as_deref(), Some(code), "{name}: error code");
            }
            assert_eq!(f.retryable, exp_err["retryable"].as_bool().unwrap(), "{name}: error retryable");
            let exp_msg = exp_err["message"].as_str().unwrap();
            let got_msg = f
                .message
                .strip_prefix("Component 'kineticflux.llm' at vertex 'n1' threw: ")
                .unwrap_or(&f.message);
            assert_eq!(got_msg, exp_msg, "{name}: error message");
        }
        check_logs("n1", c["logs"].as_array().unwrap(), &res.step_logs, name);
    }
}

#[tokio::test]
async fn replay_all_50_llm_extract_cases() {
    let rec = load_recording("kineticflux.llm-extract.json");
    let cases = rec["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 50);
    let sa_json = json!({
        "type": "service_account",
        "project_id": "inv-proj-1",
        "client_email": "test@inv-proj-1.iam.gserviceaccount.com",
        "private_key": load_test_rsa_pkcs8(),
        "token_uri": "https://oauth2.googleapis.com/token"
    })
    .to_string();

    for c in cases {
        // Decided otherwise since these recordings: `job35_models.rs` has lost connections beside the real `fetch` of Node.
        if c["name"].as_str().is_some_and(|name| name.ends_with("stream_drop_midway")) {
            continue;
        }
        let name = c["name"].as_str().unwrap();
        let inputs: Value = serde_json::from_str(c["inputs"].as_str().unwrap()).unwrap();
        let llm_cfg = c["llmConfig"].clone();
        let answers: Vec<PreparedAnswer> = c["preparedAnswers"]
            .as_array()
            .unwrap()
            .iter()
            .map(PreparedAnswer::from_value)
            .collect();
        let srv = spawn_answer_server(answers).await;
        let pre_cancel = name == "openai_cancelled_mid_flight";
        let (_tx, rx) = watch::channel(pre_cancel);
        let snap = RunSnapshot {
            run_id: format!("run-ext-{name}"),
            organization_id: Some("org-1".to_string()),
            nodes: vec![
                SnapshotNode {
                    id: "llm1".to_string(),
                    component_id: "kineticflux.llm".to_string(),
                    component_version: json!(9),
                    data: llm_cfg,
                },
                SnapshotNode {
                    id: "ext1".to_string(),
                    component_id: "kineticflux.llm-extract".to_string(),
                    component_version: json!(2),
                    data: inputs,
                },
            ],
            edges: vec![SnapshotEdge {
                source: "llm1".to_string(),
                source_handle: "llm".to_string(),
                target: "ext1".to_string(),
                target_handle: "llm".to_string(),
                kind: None,
            }],
            inputs: HashMap::new(),
            creds: HashMap::new(),
            seed_outputs: HashMap::new(),
            seed_source_run_id: None,
            secrets: vec![],
            secret_outputs: HashMap::new(),
        };
        let opts = make_opts(
            &srv.origin,
            &sa_json,
            name == "kf_tier_failover_429_to_anthropic",
            if pre_cancel { Some(rx) } else { None },
        );
        let res = execute_run(&snap, &HashMap::new(), &opts).await;
        let outcome = &c["outcome"];
        if outcome["status"] == "ok" {
            assert_eq!(res.status, "SUCCEEDED", "{name}: expected ok, got err={:?}", res.error);
            let expected_out: Value = serde_json::from_str(outcome["output"].as_str().unwrap()).unwrap();
            assert_eq!(outputs_as_json(&res, "ext1"), expected_out, "{name}: output mismatch");
        } else {
            assert!(res.status == "FAILED" || res.status == "CANCELLED", "{name}: expected FAILED/CANCELLED, got {}", res.status);
            let exp_err = &outcome["error"];
            if !pre_cancel {
                let f = res.failures.first().unwrap_or_else(|| panic!("{name}: missing failure"));
                if let Some(code) = exp_err["code"].as_str() {
                    assert_eq!(f.code.as_deref(), Some(code), "{name}: error code (got {:?})", f);
                }
                assert_eq!(
                    f.retryable,
                    exp_err["retryable"].as_bool().unwrap(),
                    "{name}: error retryable (msg={})",
                    f.message
                );
                let exp_msg = exp_err["message"].as_str().unwrap();
                let got_msg = f
                    .message
                    .strip_prefix("Component 'kineticflux.llm-extract' at vertex 'ext1' threw: ")
                    .unwrap_or(&f.message);
                if name == "ollama_truncated" {
                    let prefix = "Ollama extractJson: failed to parse content as JSON: ";
                    assert!(
                        exp_msg.starts_with(prefix) && got_msg.starts_with(prefix),
                        "{name}: expected JSON parse prefix, node={exp_msg:?}, rust={got_msg:?}"
                    );
                } else {
                    assert_eq!(got_msg, exp_msg, "{name}: error message");
                }
            }
        }
        run_billing_matches(c["billingUsage"].as_array().unwrap(), &res.billing_usage, name);
        if !pre_cancel {
            // Verify RunEvent terminal event carries the exact same per-vertex usage.
            let ev_usage: Vec<&kf_engine::models::BillableModelUsage> = res
                .events
                .iter()
                .filter(|e| e.vertex_id.as_deref() == Some("ext1"))
                .filter_map(|e| e.usage.as_ref())
                .flatten()
                .collect();
            let owned_ev_usage: Vec<kf_engine::models::BillableModelUsage> =
                ev_usage.into_iter().cloned().collect();
            assert_eq!(
                owned_ev_usage, res.billing_usage,
                "{name}: RunEvent usage must match billing_usage"
            );
            check_content_blocks(c["contentBlocks"].as_array().unwrap(), &res.content_blocks, name);
            check_logs("ext1", c["logs"].as_array().unwrap(), &res.step_logs, name);
            assert_requests_match(name, c["requests"].as_array().unwrap(), &srv.seen.lock().unwrap());
        }
    }
}

#[tokio::test]
async fn replay_all_9_llm_router_cases() {
    let rec = load_recording("core.llm-router.json");
    let cases = rec["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 9);
    let sa_json = json!({
        "type": "service_account",
        "project_id": "inv-proj-1",
        "client_email": "test@inv-proj-1.iam.gserviceaccount.com",
        "private_key": load_test_rsa_pkcs8(),
        "token_uri": "https://oauth2.googleapis.com/token"
    })
    .to_string();

    for c in cases {
        // Decided otherwise since these recordings: `job35_models.rs` has lost connections beside the real `fetch` of Node.
        if c["name"].as_str().is_some_and(|name| name.ends_with("stream_drop_midway")) {
            continue;
        }
        let name = c["name"].as_str().unwrap();
        let inputs: Value = serde_json::from_str(c["inputs"].as_str().unwrap()).unwrap();
        let llm_cfg = c["llmConfig"].clone();
        let answers: Vec<PreparedAnswer> = c["preparedAnswers"]
            .as_array()
            .unwrap()
            .iter()
            .map(PreparedAnswer::from_value)
            .collect();
        let srv = spawn_answer_server(answers).await;
        let pre_cancel = name == "openai_cancelled";
        let (_tx, rx) = watch::channel(pre_cancel);
        let snap = RunSnapshot {
            run_id: format!("run-rtr-{name}"),
            organization_id: Some("org-1".to_string()),
            nodes: vec![
                SnapshotNode {
                    id: "llm1".to_string(),
                    component_id: "kineticflux.llm".to_string(),
                    component_version: json!(9),
                    data: llm_cfg,
                },
                SnapshotNode {
                    id: "rtr1".to_string(),
                    component_id: "core.llm-router".to_string(),
                    component_version: json!(3),
                    data: inputs,
                },
            ],
            edges: vec![SnapshotEdge {
                source: "llm1".to_string(),
                source_handle: "llm".to_string(),
                target: "rtr1".to_string(),
                target_handle: "llm".to_string(),
                kind: None,
            }],
            inputs: HashMap::new(),
            creds: HashMap::new(),
            seed_outputs: HashMap::new(),
            seed_source_run_id: None,
            secrets: vec![],
            secret_outputs: HashMap::new(),
        };
        let opts = make_opts(
            &srv.origin,
            &sa_json,
            false,
            if pre_cancel { Some(rx) } else { None },
        );
        let res = execute_run(&snap, &HashMap::new(), &opts).await;
        let outcome = &c["outcome"];
        if outcome["status"] == "ok" {
            assert_eq!(res.status, "SUCCEEDED", "{name}: expected ok, got err={:?}", res.error);
            let expected_out: Value = serde_json::from_str(outcome["output"].as_str().unwrap()).unwrap();
            assert_eq!(outputs_as_json(&res, "rtr1"), expected_out, "{name}: output mismatch");
        } else {
            assert!(res.status == "FAILED" || res.status == "CANCELLED", "{name}: expected FAILED/CANCELLED, got {}", res.status);
            let exp_err = &outcome["error"];
            if !pre_cancel {
                let f = res.failures.first().unwrap_or_else(|| panic!("{name}: missing failure"));
                if let Some(code) = exp_err["code"].as_str() {
                    assert_eq!(f.code.as_deref(), Some(code), "{name}: error code");
                }
                assert_eq!(f.retryable, exp_err["retryable"].as_bool().unwrap(), "{name}: error retryable");
                let exp_msg = exp_err["message"].as_str().unwrap();
                let got_msg = f
                    .message
                    .strip_prefix("Component 'core.llm-router' at vertex 'rtr1' threw: ")
                    .unwrap_or(&f.message);
                assert_eq!(got_msg, exp_msg, "{name}: error message");
            }
        }
        run_billing_matches(c["billingUsage"].as_array().unwrap(), &res.billing_usage, name);
        if !pre_cancel {
            let ev_usage: Vec<kf_engine::models::BillableModelUsage> = res
                .events
                .iter()
                .filter(|e| e.vertex_id.as_deref() == Some("rtr1"))
                .filter_map(|e| e.usage.as_ref())
                .flatten()
                .cloned()
                .collect();
            assert_eq!(
                ev_usage, res.billing_usage,
                "{name}: RunEvent usage must match billing_usage"
            );
            assert_requests_match(name, c["requests"].as_array().unwrap(), &srv.seen.lock().unwrap());
        }
    }
}

/// A model step that is connected to a Data Mapper in AI mode: the answer is the result, its tokens are recorded, and
/// a model that is busy is never hidden by the fallback payload.
#[tokio::test]
async fn data_mapper_in_ai_mode_asks_the_connected_model() {
    let rec = load_recording("kineticflux.llm-extract.json");
    let case = |name: &str| rec["cases"].as_array().unwrap().iter().find(|c| c["name"] == name).unwrap().clone();
    let good = PreparedAnswer::from_value(&case("openai_ordinary")["preparedAnswers"][0]);
    let mut busy = case("openai_ordinary")["preparedAnswers"][0].clone();
    busy["status"] = json!(429);
    let busy = (0..4).map(|_| PreparedAnswer::from_value(&busy)).collect();
    for (answers, expected) in [(vec![good], "SUCCEEDED"), (busy, "FAILED")] {
        let srv = spawn_answer_server(answers).await;
        let text = |optional: bool, kind: &str| json!({"kind": "scalar", "scalarType": kind, "optional": optional});
        let snap: RunSnapshot = serde_json::from_value(json!({
            "runId": "run-mapper-ai",
            "organizationId": "org-1",
            "nodes": [
                {"id": "llm1", "componentId": "kineticflux.llm", "componentVersion": 9, "data": case("openai_ordinary")["llmConfig"]},
                {"id": "map1", "componentId": "core.data-mapper", "componentVersion": 6, "data": {"source": {"text": "Invoice INV-42 total $19.95"}, "config": {
                    "mode": "ai", "mappings": [], "dynamicFields": [], "outputMode": "single", "errorMode": "fallback", "fallbackPayload": {"hidden": true},
                    "source": {"kind": "manual", "inferred": {"kind": "object", "fields": {}, "optional": false}},
                    "target": {"kind": "manual", "inferred": {"kind": "object", "optional": false, "fields": {"id": text(false, "string"), "total": text(false, "number")}}},
                    "ai": {"prompt": "Read {{$.text}}", "bindings": []}
                }}}
            ],
            "edges": [{"source": "llm1", "sourceHandle": "llm", "target": "map1", "targetHandle": "llm"}]
        }))
        .unwrap();
        let res = execute_run(&snap, &HashMap::new(), &make_opts(&srv.origin, "{}", false, None)).await;
        assert_eq!(res.status, expected, "{:?}", res.error);
        if expected == "SUCCEEDED" {
            assert_eq!(outputs_as_json(&res, "map1"), json!({"result": {"id": "INV-42", "total": 19.95}}));
            run_billing_matches(&[json!({"provider": "openai", "model": "gpt-4o-mini", "inputTokens": 40, "outputTokens": 15})], &res.billing_usage, "mapper");
        } else {
            let failure = res.failures.first().unwrap();
            assert!(failure.retryable && failure.code.as_deref() == Some("LLM_RATE_LIMITED"), "{failure:?}");
        }
    }
}

/// The model keys of the platform come with the answer of svc and are hidden like all others; the breaker of the worker orders the
/// models of a tier and hears how they did.
#[tokio::test]
async fn job32_keys_of_a_tier_are_hidden_and_the_breaker_is_asked() {
    #[derive(Default)]
    struct Breaker(Mutex<Vec<String>>);
    impl kf_engine::models::CircuitBreaker for Breaker {
        fn pick_healthy_order(&self, mut candidates: Vec<kf_engine::models::ResolvedCandidate>) -> Vec<kf_engine::models::ResolvedCandidate> {
            candidates.reverse();
            candidates
        }
        fn report_success(&self, provider: &str) {
            self.0.lock().unwrap().push(format!("{provider} works"));
        }
        fn report_failure(&self, provider: &str, kind: &'static str) {
            self.0.lock().unwrap().push(format!("{provider} fails: {kind}"));
        }
    }
    let rec = load_recording("kineticflux.llm-extract.json");
    let case = rec["cases"].as_array().unwrap().iter().find(|c| c["name"] == "openai_ordinary").unwrap().clone();
    let mut down = PreparedAnswer::from_value(&case["preparedAnswers"][0]);
    down.status = 503;
    down.chunks = vec![b"{}".to_vec()];
    down.is_chunked = false;
    // The model says the key, as a provider does in some of its errors.
    let mut leak = PreparedAnswer::from_value(&case["preparedAnswers"][0]);
    let body = String::from_utf8(leak.chunks.concat()).unwrap();
    assert!(body.contains("INV-42"), "{body}");
    leak.chunks = vec![body.replace("INV-42", "inv-openai-key-0001").into_bytes()];
    leak.is_chunked = false;
    let srv = spawn_answer_server(vec![down.clone(), down, leak]).await;
    let text = |kind: &str| json!({"kind": "scalar", "scalarType": kind, "optional": false});
    let snap: RunSnapshot = serde_json::from_value(json!({
        "runId": "run-tier",
        "organizationId": "org-1",
        "nodes": [
            {"id": "llm1", "componentId": "kineticflux.llm", "componentVersion": 9, "data": {"modelSource": "KF_TIER", "tier": "FOCUS"}},
            {"id": "map1", "componentId": "core.data-mapper", "componentVersion": 6, "data": {"source": {"text": "Invoice"}, "config": {
                "mode": "ai", "mappings": [], "dynamicFields": [], "outputMode": "single", "errorMode": "fail",
                "source": {"kind": "manual", "inferred": {"kind": "object", "fields": {}, "optional": false}},
                "target": {"kind": "manual", "inferred": {"kind": "object", "optional": false, "fields": {"id": text("string"), "total": text("number")}}},
                "ai": {"prompt": "Read {{$.text}}", "bindings": []}
            }}}
        ],
        "edges": [{"source": "llm1", "sourceHandle": "llm", "target": "map1", "targetHandle": "llm"}]
    }))
    .unwrap();
    let breaker = Arc::new(Breaker::default());
    let secrets = Arc::new(Mutex::new(kf_engine::redact::SecretTexts::default()));
    let opts = EngineOptions { circuit_breaker: Some(breaker.clone()), run_secrets: Some(secrets.clone()), ..make_opts(&srv.origin, "{}", true, None) };
    let res = execute_run(&snap, &HashMap::new(), &opts).await;
    assert_eq!(res.status, "SUCCEEDED", "{:?}", res.error);
    assert_eq!(*breaker.0.lock().unwrap(), ["anthropic fails: error", "openai works"]);
    let asked: Vec<String> = srv.seen.lock().unwrap().iter().map(|request| request.path_and_query.clone()).collect();
    assert!(asked.first().unwrap().contains("messages") && !asked.last().unwrap().contains("messages"), "{asked:?}");
    let secrets = secrets.lock().unwrap();
    for key in ["inv-openai-key-0001", "inv-anthropic-key-0001"] {
        assert!(!secrets.redact_text(&format!("key {key} is wrong")).contains(key), "{key}");
    }
}
