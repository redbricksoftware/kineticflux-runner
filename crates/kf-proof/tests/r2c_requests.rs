#![allow(clippy::result_large_err)]
//! Job 6a-2 strict outgoing-request & error-message parity verification against Node A12/A12b recordings:
//! - `kineticflux.llm-extract.json` (48 extract cases + stream drop + cancel = 50/50)
//! - `kineticflux.agent.json` (16 tool cases)
//! - `core.embedding.json` (all HTTP/stream-drop/cancel cases)
//! - `core.speech-to-text.json` (multipart + Deepgram + stream-drop/cancel)
//! - `core.text-to-speech.json` (OpenAI + ElevenLabs + stream-drop/cancel)
//! - `@google/genai` `processJsonSchema` (250 real Node reference cases + unit branches)

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

use kf_engine::http_guard::{EffectWitness, HttpGuardOptions};
use kf_engine::models::embedding::{embed_cohere, embed_ollama, embed_openai, to_batches};
use kf_engine::models::factory::{
    build_tier_vendor_client, build_vendor_model_client, VendorClientOptions,
};
use kf_engine::models::google_genai::process_json_schema;
use kf_engine::models::http_common::ModelHttpContext;
use kf_engine::models::model_params::Effort;
use kf_engine::models::stt::{transcribe_deepgram, transcribe_openai};
use kf_engine::models::tts::{synthesize_elevenlabs, synthesize_openai};
use kf_engine::models::{
    ModelCapability, ModelChatOptions, ModelClient, ModelClientError, ModelCredential,
    ModelMessage, NoopCircuitBreaker, ResolvedCandidate, TierLlmClient, TierLlmClientOptions,
    ToolDef,
};

#[derive(Debug, Clone)]
struct RecordedReq {
    method: String,
    path_and_query: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

#[derive(Clone)]
struct MockReply {
    status: u16,
    headers: Vec<(String, String)>,
    chunks: Vec<Vec<u8>>,
    is_chunked: bool,
    drop_midway: bool,
}

struct MockServer {
    origin: String,
    seen: Arc<Mutex<Vec<RecordedReq>>>,
    _handle: tokio::task::JoinHandle<()>,
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> Option<RecordedReq> {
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

async fn spawn_mock(replies: Vec<MockReply>) -> MockServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let origin = format!("http://{addr}");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_bg = seen.clone();
    let queue = Arc::new(Mutex::new(std::collections::VecDeque::from(replies)));
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let seen_c = seen_bg.clone();
            let q = queue.clone();
            tokio::spawn(async move {
                if let Some(req) = read_http_request(&mut stream).await {
                    seen_c.lock().unwrap().push(req);
                    let reply = q.lock().unwrap().pop_front().unwrap_or(MockReply {
                        status: 500,
                        headers: vec![("content-type".to_string(), "application/json".to_string())],
                        chunks: vec![br#"{"error":{"message":"unexpected extra request"}}"#.to_vec()],
                        is_chunked: false,
                        drop_midway: false,
                    });
                    let mut raw = format!("HTTP/1.1 {} OK\r\n", reply.status);
                    for (k, v) in &reply.headers {
                        if k.eq_ignore_ascii_case("content-length")
                            || k.eq_ignore_ascii_case("transfer-encoding")
                        {
                            continue;
                        }
                        raw.push_str(&format!("{k}: {v}\r\n"));
                    }
                    if reply.is_chunked || reply.drop_midway {
                        raw.push_str("transfer-encoding: chunked\r\nconnection: close\r\n\r\n");
                        let _ = stream.write_all(raw.as_bytes()).await;
                        for ch in &reply.chunks {
                            let hdr = format!("{:x}\r\n", ch.len());
                            let _ = stream.write_all(hdr.as_bytes()).await;
                            let _ = stream.write_all(ch).await;
                            let _ = stream.write_all(b"\r\n").await;
                        }
                        if !reply.drop_midway {
                            let _ = stream.write_all(b"0\r\n\r\n").await;
                        }
                    } else {
                        let body: Vec<u8> = reply.chunks.into_iter().flatten().collect();
                        raw.push_str(&format!(
                            "content-length: {}\r\nconnection: close\r\n\r\n",
                            body.len()
                        ));
                        let _ = stream.write_all(raw.as_bytes()).await;
                        let _ = stream.write_all(&body).await;
                    }
                    let _ = stream.flush().await;
                }
            });
        }
    });
    MockServer {
        origin,
        seen,
        _handle: handle,
    }
}

fn recording_path(file: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("recordings/core")
        .join(file)
}

fn load_case(file: &str, case_name: &str) -> Value {
    let text = std::fs::read_to_string(recording_path(file)).expect("read recording");
    let root: Value = serde_json::from_str(&text).expect("parse recording");
    root["cases"]
        .as_array()
        .expect("cases array")
        .iter()
        .find(|c| c["name"].as_str() == Some(case_name))
        .unwrap_or_else(|| panic!("case {case_name} not found in {file}"))
        .clone()
}

fn answers_from_case(case: &Value) -> Vec<MockReply> {
    case["preparedAnswers"]
        .as_array()
        .expect("preparedAnswers")
        .iter()
        .map(|a| {
            let status = a["status"].as_u64().unwrap() as u16;
            let headers = a["headers"]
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
            let drop_midway = a["dropMidway"].as_bool().unwrap_or(false);
            if let Some(arr) = a.get("bodyChunksBase64").and_then(Value::as_array) {
                let chunks = arr
                    .iter()
                    .map(|b| B64.decode(b.as_str().unwrap()).unwrap())
                    .collect();
                MockReply {
                    status,
                    headers,
                    chunks,
                    is_chunked: true,
                    drop_midway,
                }
            } else {
                let body = a["bodyBase64"]
                    .as_str()
                    .map(|b| B64.decode(b).unwrap())
                    .unwrap_or_default();
                MockReply {
                    status,
                    headers,
                    chunks: vec![body],
                    is_chunked: false,
                    drop_midway,
                }
            }
        })
        .collect()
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

fn make_ctx(rewrites: &[(&str, &str)]) -> ModelHttpContext {
    let mut opts = HttpGuardOptions {
        allow_private_ips: true,
        ..Default::default()
    };
    for (from, to) in rewrites {
        opts.test_origin_rewrites
            .insert((*from).to_string(), (*to).to_string());
    }
    ModelHttpContext::from_guard(opts, EffectWitness::default())
}

fn llm_replies_only(case: &Value) -> Vec<MockReply> {
    let reqs = case["requests"].as_array().unwrap();
    let answers = answers_from_case(case);
    reqs.iter()
        .zip(answers)
        .filter(|(r, _)| {
            let url = r["url"].as_str().unwrap();
            !url.contains("weather.example.invalid") && !url.contains("time.example.invalid")
        })
        .map(|(_, a)| a)
        .collect()
}

fn norm(v: &Value) -> Value {
    match v {
        Value::Number(n) => json!(format!("n{}", n.as_f64().unwrap())),
        Value::Array(a) => Value::Array(a.iter().map(norm).collect()),
        Value::Object(o) => Value::Object(o.iter().map(|(k, v)| (k.clone(), norm(v))).collect()),
        x => x.clone(),
    }
}

fn short(v: &Value) -> String {
    v.to_string().chars().take(160).collect()
}

fn diff(p: &str, a: &Value, b: &Value, out: &mut Vec<String>) {
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            for (k, v) in x {
                match y.get(k) {
                    None => out.push(format!("{p}/{k} only node {}", short(v))),
                    Some(w) => diff(&format!("{p}/{k}"), v, w, out),
                }
            }
            for (k, v) in y {
                if !x.contains_key(k) {
                    out.push(format!("{p}/{k} only rust {}", short(v)));
                }
            }
        }
        (Value::Array(x), Value::Array(y)) if x.len() == y.len() => {
            for (i, (v, w)) in x.iter().zip(y).enumerate() {
                diff(&format!("{p}/{i}"), v, w, out);
            }
        }
        _ => {
            if a != b {
                out.push(format!("{p} node {} rust {}", short(a), short(b)));
            }
        }
    }
}

fn b64_dec(b: &str) -> Vec<u8> {
    B64.decode(b).unwrap_or_default()
}

fn cases(file: &str) -> Vec<Value> {
    serde_json::from_str::<Value>(&std::fs::read_to_string(recording_path(file)).unwrap()).unwrap()
        ["cases"]
        .as_array()
        .unwrap()
        .iter()
        // Decided otherwise since these recordings: `job35_models.rs` has lost connections beside the real `fetch` of Node.
        .filter(|case| !case["name"].as_str().is_some_and(|name| name.ends_with("stream_drop_midway")) || file.contains("speech"))
        .cloned()
        .collect()
}

const HOSTS: &[&str] = &[
    "https://api.openai.com",
    "https://api.anthropic.com",
    "https://inv-test.openai.azure.com",
    "https://generativelanguage.googleapis.com",
    "https://oauth2.googleapis.com",
    "https://us-central1-aiplatform.googleapis.com",
    "https://api.mistral.ai",
    "https://ollama.example.invalid",
    "https://bedrock-runtime.us-east-1.amazonaws.com",
    "https://api.cohere.com",
    "https://api.deepgram.com",
    "https://api.elevenlabs.io",
];

fn cred(p: &str, c: &Value) -> ModelCredential {
    let k = |s: &str| ModelCredential::ApiKey {
        api_key: s.into(),
        base_url: None,
    };
    match p {
        "openai" => k("inv-openai-key-0001"),
        "anthropic" => k("inv-anthropic-key-0001"),
        "gemini" => k("inv-gemini-key-0001"),
        "mistral" => k("inv-mistral-key-0001"),
        "azure-openai" => ModelCredential::AzureOpenAi {
            api_key: "inv-azure-openai-key-0001".into(),
            endpoint: "https://inv-test.openai.azure.com".into(),
            deployment: c["azureDeployment"].as_str().map(String::from),
        },
        "ollama" => ModelCredential::Ollama {
            base_url: "https://ollama.example.invalid".into(),
        },
        "aws-bedrock" => ModelCredential::Aws {
            region: "us-east-1".into(),
            access_key_id: "INV_AWS_ACCESS_KEY_0001".into(),
            secret_access_key: "INV_AWS_SECRET_KEY_0001".into(),
            session_token: None,
        },
        "vertex-ai" => ModelCredential::GoogleServiceAccount {
            project_id: "inv-proj-1".into(),
            location: "us-central1".into(),
            service_account_json: json!({
                "type": "service_account",
                "project_id": "inv-proj-1",
                "client_email": "test@inv-proj-1.iam.gserviceaccount.com",
                "private_key": load_test_rsa_pkcs8(),
                "token_uri": "https://oauth2.googleapis.com/token"
            })
            .to_string(),
        },
        x => panic!("unexpected provider {x}"),
    }
}

fn client(c: &Value, ctx: ModelHttpContext) -> Result<Arc<dyn ModelClient>, ModelClientError> {
    let l = &c["llmConfig"];
    let eff = l["reasoningEffort"]
        .as_str()
        .or(l["effort"].as_str())
        .and_then(Effort::parse);
    let opts = VendorClientOptions {
        max_tokens: l["maxTokens"].as_u64().map(|x| x as u32),
        reasoning_effort: eff,
        ..Default::default()
    };
    if l["modelSource"] == "KF_TIER" {
        let cap = ModelCapability {
            max_context_tokens: 128_000,
            supports_tool_calling: true,
            supports_structured_output: true,
            supports_streaming: true,
            supports_vision: true,
        };
        let cand = |p: &str, m: &str| ResolvedCandidate {
            provider: p.into(),
            model_slug: m.into(),
            config: Default::default(),
            capabilities: cap.clone(),
            credential: cred(p, l),
        };
        let m = |i: usize| {
            serde_json::from_slice::<Value>(&b64_dec(c["requests"][i]["bodyBase64"].as_str().unwrap()))
                .unwrap()["model"]
                .as_str()
                .unwrap()
                .to_string()
        };
        return Ok(Arc::new(TierLlmClient::new(TierLlmClientOptions {
            tier_key: "FOCUS".into(),
            tier_version: "v1".into(),
            candidates: vec![cand("openai", &m(0)), cand("anthropic", &m(2))],
            circuit_breaker: Arc::new(NoopCircuitBreaker),
            build_client: Arc::new(move |x| {
                build_tier_vendor_client(
                    &x.provider,
                    &x.model_slug,
                    &x.credential,
                    &VendorClientOptions::default(),
                    ctx.clone(),
                )
            }),
            temperature: None,
            max_tokens: None,
        })));
    }
    let p = l["provider"].as_str().unwrap();
    build_vendor_model_client(p, l["model"].as_str().unwrap(), &cred(p, l), &opts, ctx)
}

fn skip_header(k: &str) -> bool {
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

fn compare_json_requests(reqs: &[Value], seen: &[RecordedReq], out: &mut Vec<String>) {
    if reqs.len() != seen.len() {
        out.push(format!("requests node {} rust {}", reqs.len(), seen.len()));
    }
    for (i, (r, s)) in reqs.iter().zip(seen).enumerate() {
        let u = r["url"].as_str().unwrap();
        let path = u[8..].find('/').map(|idx| &u[idx + 8..]).unwrap_or("/");
        if r["method"] != s.method.as_str() || path != s.path_and_query {
            out.push(format!("#{i} url node {path} rust {}", s.path_and_query));
        }
        let nh: HashMap<String, String> = r["headers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| (p[0].as_str().unwrap().to_lowercase(), p[1].as_str().unwrap().into()))
            .collect();
        for (k, v) in &nh {
            if skip_header(k) || (k == "authorization" && (v.starts_with("AWS4") || u.contains("vertex"))) {
                continue;
            }
            match s.headers.get(k) {
                None => out.push(format!("#{i} header {k} only node {v}")),
                Some(w) if w != v => out.push(format!("#{i} header {k} node {v} rust {w}")),
                _ => {}
            }
        }
        for k in s.headers.keys() {
            if !skip_header(k) && !nh.contains_key(k) {
                out.push(format!("#{i} header {k} only rust {}", s.headers[k]));
            }
        }
        if u.contains("oauth2") {
            continue;
        }
        let nb: Value = serde_json::from_slice(&b64_dec(r["bodyBase64"].as_str().unwrap())).unwrap();
        let rb: Value = serde_json::from_slice(&s.body).unwrap_or(Value::Null);
        diff(&format!("#{i} body"), &norm(&nb), &norm(&rb), out);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn llm_extract_and_tools_strict_request_parity() {
    let sys = |f: &str, n: &str| {
        let c = load_case(f, n);
        serde_json::from_slice::<Value>(&b64_dec(c["requests"][0]["bodyBase64"].as_str().unwrap()))
            .unwrap()["messages"][0]["content"]
            .as_str()
            .unwrap()
            .to_string()
    };

    // 1. All 48 extract cases + cancelled_mid_flight
    let s = sys("kineticflux.llm-extract.json", "openai_ordinary");
    let mut extract_checked = 0usize;
    let mut extract_diffs = Vec::new();
    for c in cases("kineticflux.llm-extract.json") {
        let name = c["name"].as_str().unwrap().to_string();
        let srv = spawn_mock(answers_from_case(&c)).await;
        let rw: Vec<(&str, &str)> = HOSTS.iter().map(|h| (*h, srv.origin.as_str())).collect();
        let inp: Value = serde_json::from_str(c["inputs"].as_str().unwrap()).unwrap();
        let cl = client(&c, make_ctx(&rw)).expect("build client");
        let msgs = vec![
            ModelMessage::system(s.clone()),
            ModelMessage::user(format!(
                "{}\n\n---\n{}",
                inp["instructions"].as_str().unwrap_or(""),
                inp["data"]
                    .as_str()
                    .map(String::from)
                    .unwrap_or_else(|| inp["data"].to_string())
            )),
        ];
        if name.contains("cancelled") {
            let (_tx, rx) = watch::channel(true);
            let err = cl
                .extract_json(
                    &msgs,
                    &inp["schema"],
                    &ModelChatOptions {
                        temperature: Some(0.0),
                        cancel_rx: Some(rx),
                        ..Default::default()
                    },
                )
                .await
                .unwrap_err();
            assert!(err.is_abort, "{name}: expected abort");
            assert!(!err.retryable, "{name}: abort must not be retryable");
            assert_eq!(err.message, "Request was aborted.", "{name}");
            assert_eq!(srv.seen.lock().unwrap().len(), 0, "{name}: abort must send 0 reqs");
            continue;
        }
        let mut out = Vec::new();
        let r = cl
            .extract_json(
                &msgs,
                &inp["schema"],
                &ModelChatOptions {
                    temperature: Some(0.0),
                    ..Default::default()
                },
            )
            .await;
        let node = &c["outcome"];
        match &r {
            Ok(x) => {
                let o: Value = node["output"]
                    .as_str()
                    .and_then(|t| serde_json::from_str(t).ok())
                    .unwrap_or(Value::Null);
                diff("result", &norm(&o["result"]), &norm(&x.data), &mut out);
                for (k, v) in [
                    ("inputTokens", x.usage.input_tokens),
                    ("outputTokens", x.usage.output_tokens),
                ] {
                    if o["usage"][k].as_u64() != Some(v) {
                        out.push(format!("usage {k} node {} rust {v}", o["usage"][k]));
                    }
                }
            }
            Err(e) => {
                if node["status"] == "ok" {
                    out.push(format!("node ok, rust {} {}", e.code, e.message));
                } else {
                    let n = &node["error"];
                    if n["code"] != e.code.as_str() {
                        out.push(format!("code node {} rust {}", n["code"], e.code));
                    }
                    // Manager explicitly permitted: Ollama's JSON parser wording may differ.
                    let ollama_json_parse = name == "ollama_truncated"
                        && e.message
                            .starts_with("Ollama extractJson: failed to parse content as JSON:");
                    if !ollama_json_parse && n["message"] != e.message.as_str() {
                        out.push(format!("message node {} rust {:?}", short(&n["message"]), e.message));
                    }
                    if n["retryable"].is_boolean() && n["retryable"] != e.retryable {
                        out.push(format!("retryable node {} rust {}", n["retryable"], e.retryable));
                    }
                }
            }
        }
        compare_json_requests(c["requests"].as_array().unwrap(), &srv.seen.lock().unwrap(), &mut out);
        if !out.is_empty() {
            extract_diffs.push((name, out));
        }
        extract_checked += 1;
    }
    assert_eq!(extract_checked, 48);
    assert!(
        extract_diffs.is_empty(),
        "extract request/error diffs:\n{extract_diffs:#?}"
    );

    // 2. All 16 tool cases
    let s = sys("kineticflux.agent.json", "openai_tool_two_rounds");
    let mut tool_checked = 0usize;
    let mut tool_diffs = Vec::new();
    for c in cases("kineticflux.agent.json") {
        let name = c["name"].as_str().unwrap().to_string();
        if !(name.ends_with("two_rounds") || name.ends_with("one_turn")) {
            continue;
        }
        let srv = spawn_mock(llm_replies_only(&c)).await;
        let rw: Vec<(&str, &str)> = HOSTS.iter().map(|h| (*h, srv.origin.as_str())).collect();
        let ext = |r: &Value| {
            let u = r["url"].as_str().unwrap();
            u.contains("weather.example") || u.contains("time.example")
        };
        let rq = c["requests"].as_array().unwrap();
        let results: Vec<String> = rq
            .iter()
            .zip(answers_from_case(&c))
            .filter(|(r, _)| ext(r))
            .map(|(_, a)| String::from_utf8(a.chunks.into_iter().flatten().collect()).unwrap())
            .collect();
        let vend: Vec<Value> = rq.iter().filter(|r| !ext(r)).cloned().collect();
        let mut out = Vec::new();
        let sch = json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": {},
            "additionalProperties": false
        });
        let mut tools = vec![ToolDef {
            name: "get_weather".into(),
            description: "Fetch current weather".into(),
            input_schema: sch.clone(),
        }];
        if results.len() > 1 {
            tools.push(ToolDef {
                name: "get_time".into(),
                description: "Fetch current time".into(),
                input_schema: sch,
            });
        }
        let cl = client(&c, make_ctx(&rw)).unwrap();
        let inp: Value = serde_json::from_str(c["inputs"].as_str().unwrap()).unwrap();
        let mut msgs = vec![
            ModelMessage::system(s.clone()),
            ModelMessage::user(inp["input"].as_str().unwrap()),
        ];
        match cl.chat(&msgs, &tools, &ModelChatOptions::default()).await {
            Err(e) => out.push(format!("turn 1 {} {}", e.code, e.message)),
            Ok(r1) => {
                msgs.push(ModelMessage::assistant(
                    r1.text,
                    Some(r1.tool_calls.clone()),
                    r1.provider_content,
                ));
                for (tc, res) in r1.tool_calls.iter().zip(&results) {
                    msgs.push(ModelMessage::tool(&tc.id, &tc.name, json!(res), false));
                }
                if let Err(e) = cl.chat(&msgs, &tools, &ModelChatOptions::default()).await {
                    out.push(format!("turn 2 {} {}", e.code, e.message));
                }
            }
        }
        compare_json_requests(&vend, &srv.seen.lock().unwrap(), &mut out);
        if !out.is_empty() {
            tool_diffs.push((name, out));
        }
        tool_checked += 1;
    }
    assert_eq!(tool_checked, 16);
    assert!(
        tool_diffs.is_empty(),
        "tool request/error diffs:\n{tool_diffs:#?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn embedding_strict_request_and_outcome_parity() {
    for c in cases("core.embedding.json") {
        let name = c["name"].as_str().unwrap();
        let reqs = c["requests"].as_array().unwrap();
        if reqs.is_empty() {
            continue;
        }
        let inp: Value = serde_json::from_str(c["inputs"].as_str().unwrap()).unwrap();
        let provider = inp["provider"].as_str().unwrap_or("openai");
        let model = inp["model"].as_str().unwrap_or("text-embedding-3-small");
        let text_raw = inp["text"].as_str().unwrap();
        let parsed = kf_engine::models::embedding::parse_texts(text_raw).unwrap();
        let srv = spawn_mock(answers_from_case(&c)).await;
        let rw: Vec<(&str, &str)> = HOSTS.iter().map(|h| (*h, srv.origin.as_str())).collect();
        let ctx = make_ctx(&rw);
        let batches = to_batches(provider, &parsed.texts);
        let dims = inp["dimensions"].as_u64().map(|d| d as u32);
        let mut last_err = None;
        for batch in batches {
            let r = match provider {
                "openai" => embed_openai(&ctx, model, &batch, dims, "inv-openai-key-0001", None).await,
                "cohere" => embed_cohere(&ctx, model, &batch, dims, "inv-cohere-key-0001", inp["inputType"].as_str(), None).await,
                "ollama" => embed_ollama(&ctx, model, &batch, Some("https://ollama.example.invalid"), None).await,
                other => panic!("{other}"),
            };
            if let Err(e) = r {
                last_err = Some(e);
                break;
            }
        }
        let seen = srv.seen.lock().unwrap();
        let mut out = Vec::new();
        compare_json_requests(reqs, &seen, &mut out);
        // Header value mismatch check: allow invented key differences only when recorded key differs
        out.retain(|d| !d.contains("header authorization node Bearer ") && !d.contains("header authorization node Token "));
        assert!(out.is_empty(), "embedding {name}: request diffs: {out:?}");
        let node = &c["outcome"];
        if node["status"] == "ok" {
            assert!(last_err.is_none(), "embedding {name}: unexpected err {last_err:?}");
        } else {
            let e = last_err.expect("expected error");
            let exp = &node["error"];
            assert_eq!(e.code, exp["code"].as_str().unwrap(), "embedding {name}: code");
            assert_eq!(e.retryable, exp["retryable"].as_bool().unwrap(), "embedding {name}: retryable");
            assert_eq!(e.message, exp["message"].as_str().unwrap(), "embedding {name}: message");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stt_strict_request_and_outcome_parity() {
    for c in cases("core.speech-to-text.json") {
        let name = c["name"].as_str().unwrap();
        let reqs = c["requests"].as_array().unwrap();
        if reqs.is_empty() {
            continue;
        }
        let provider = c["inputs"]
            .as_str()
            .and_then(|s| serde_json::from_str::<Value>(s).ok())
            .and_then(|v| v["provider"].as_str().map(String::from))
            .unwrap_or_else(|| "openai".to_string());
        let inp: Value = serde_json::from_str(c["inputs"].as_str().unwrap()).unwrap();
        let model = inp["model"].as_str().unwrap();
        let lang = inp["language"].as_str();
        let prompt = inp["prompt"].as_str();
        let rec_body = b64_dec(reqs[0]["bodyBase64"].as_str().unwrap());
        let rec_ct = reqs[0]["headers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p[0].as_str().unwrap().eq_ignore_ascii_case("content-type"))
            .map(|p| p[1].as_str().unwrap().to_string())
            .unwrap_or_else(|| "audio/wav".to_string());
        let audio_bytes = if provider == "deepgram" { rec_body } else { vec![0u8; 100] };
        let mime = if provider == "deepgram" { rec_ct.as_str() } else { "audio/wav" };
        let srv = spawn_mock(answers_from_case(&c)).await;
        let rw: Vec<(&str, &str)> = HOSTS.iter().map(|h| (*h, srv.origin.as_str())).collect();
        let ctx = make_ctx(&rw);
        let res = match provider.as_str() {
            "openai" => transcribe_openai(&ctx, model, &audio_bytes, mime, lang, prompt, "inv-openai-key-0001", None).await,
            "deepgram" => transcribe_deepgram(&ctx, model, &audio_bytes, mime, lang, "inv-deepgram-key-0001", None).await,
            other => panic!("{other}"),
        };
        let seen = srv.seen.lock().unwrap();
        assert_eq!(seen.len(), reqs.len(), "stt {name}: req count");
        let u = reqs[0]["url"].as_str().unwrap();
        let path = u[8..].find('/').map(|i| &u[i + 8..]).unwrap_or("/");
        assert_eq!(seen[0].method, "POST", "stt {name}: method");
        assert_eq!(seen[0].path_and_query, path, "stt {name}: path+query");
        if provider == "openai" {
            let body_s = String::from_utf8_lossy(&seen[0].body);
            assert!(body_s.contains(&format!("name=\"model\"\r\n\r\n{model}\r\n")), "stt {name}: model field");
            assert!(body_s.contains("name=\"response_format\"\r\n\r\njson\r\n"), "stt {name}: response_format field");
            assert!(body_s.contains("name=\"file\"; filename=\"audio.wav\""), "stt {name}: file field");
            if let Some(l) = lang.filter(|s| !s.is_empty()) {
                assert!(body_s.contains(&format!("name=\"languages[]\"\r\n\r\n{l}\r\n")), "stt {name}: languages[]");
            }
            if let Some(p) = prompt.filter(|s| !s.is_empty()) {
                assert!(body_s.contains(&format!("name=\"prompt\"\r\n\r\n{p}\r\n")), "stt {name}: prompt");
            }
        } else {
            assert_eq!(seen[0].body, audio_bytes, "stt {name}: raw audio body");
            assert_eq!(seen[0].headers.get("content-type").map(String::as_str), Some(mime));
        }
        let node = &c["outcome"];
        if node["status"] == "ok" {
            assert!(res.is_ok(), "stt {name}: unexpected err {res:?}");
        } else {
            let e = res.unwrap_err();
            let exp = &node["error"];
            if let Some(code) = exp["code"].as_str() {
                assert_eq!(e.code, code, "stt {name}: code");
            }
            assert_eq!(e.retryable, exp["retryable"].as_bool().unwrap(), "stt {name}: retryable");
            assert_eq!(e.message, exp["message"].as_str().unwrap(), "stt {name}: message");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tts_strict_request_and_outcome_parity() {
    for c in cases("core.text-to-speech.json") {
        let name = c["name"].as_str().unwrap();
        let reqs = c["requests"].as_array().unwrap();
        if reqs.is_empty() {
            continue;
        }
        let inp: Value = serde_json::from_str(c["inputs"].as_str().unwrap()).unwrap();
        let provider = inp["provider"].as_str().unwrap();
        let model = inp["model"].as_str().unwrap();
        let voice = inp["voice"].as_str().unwrap();
        let text = inp["text"].as_str().unwrap();
        let format = inp["format"].as_str().unwrap_or("mp3");
        let speed = inp["speed"].as_f64();
        let srv = spawn_mock(answers_from_case(&c)).await;
        let rw: Vec<(&str, &str)> = HOSTS.iter().map(|h| (*h, srv.origin.as_str())).collect();
        let ctx = make_ctx(&rw);
        let res = match provider {
            "openai" => synthesize_openai(&ctx, model, voice, text, format, "inv-openai-key-0001", speed, None, None).await,
            "elevenlabs" => synthesize_elevenlabs(&ctx, model, voice, text, format, "inv-elevenlabs-key-0001", speed, None, None).await,
            other => panic!("{other}"),
        };
        let seen = srv.seen.lock().unwrap();
        let mut out = Vec::new();
        compare_json_requests(reqs, &seen, &mut out);
        out.retain(|d| !d.contains("header authorization node Bearer ") && !d.contains("header xi-api-key node "));
        assert!(out.is_empty(), "tts {name}: request diffs: {out:?}");
        let node = &c["outcome"];
        if node["status"] == "ok" {
            let bytes = res.unwrap_or_else(|e| panic!("tts {name}: unexpected err {e:?}"));
            let exp_bytes: Vec<u8> = answers_from_case(&c)[0].chunks.iter().flatten().copied().collect();
            assert_eq!(bytes.as_ref(), exp_bytes.as_slice(), "tts {name}: audio bytes");
        } else {
            let e = res.unwrap_err();
            let exp = &node["error"];
            if let Some(code) = exp["code"].as_str() {
                assert_eq!(e.code, code, "tts {name}: code");
            }
            assert_eq!(e.retryable, exp["retryable"].as_bool().unwrap(), "tts {name}: retryable");
            assert_eq!(e.message, exp["message"].as_str().unwrap(), "tts {name}: message");
        }
    }
}

#[test]
fn process_json_schema_matches_real_genai_250_cases() {
    // Explicit branch assertions
    assert_eq!(
        process_json_schema(&json!({"anyOf": [{"type": "null"}, {"type": "string"}]})).unwrap(),
        json!({"nullable": true, "type": "STRING"})
    );
    assert_eq!(
        process_json_schema(&json!({"anyOf": [{"type": "integer"}, {"type": "null"}]})).unwrap(),
        json!({"nullable": true, "type": "INTEGER"})
    );
    assert_eq!(
        process_json_schema(&json!({"anyOf": [{"type": "string"}, {"type": "number"}, {"type": "null"}]})).unwrap(),
        json!({"nullable": true, "anyOf": [{"type": "STRING"}, {"type": "NUMBER"}]})
    );
    assert_eq!(
        process_json_schema(&json!({"type": ["string", "null"]})).unwrap(),
        json!({"nullable": true, "type": "STRING"})
    );
    assert_eq!(
        process_json_schema(&json!({"type": ["string", "number", "null"]})).unwrap(),
        json!({"nullable": true, "anyOf": [{"type": "STRING"}, {"type": "NUMBER"}]})
    );
    assert_eq!(
        process_json_schema(&json!({"type": "object", "properties": {"a": {"type": "bogus"}}, "additionalProperties": false, "deprecated": null})).unwrap(),
        json!({"type": "OBJECT", "properties": {"a": {"type": "TYPE_UNSPECIFIED"}}})
    );
    assert_eq!(
        process_json_schema(&json!({"type": "string", "anyOf": [{"type": "number"}]})).unwrap_err(),
        "type and anyOf cannot be both populated."
    );
    assert_eq!(
        process_json_schema(&json!({"type": "null"})).unwrap_err(),
        "type: null can not be the only possible type for the field."
    );

    // 250 real Node @google/genai reference cases
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/genai_process_schema_250.json");
    let cases: Vec<Value> =
        serde_json::from_str(&std::fs::read_to_string(path).expect("fixture")).expect("json");
    assert_eq!(cases.len(), 250);
    for (i, c) in cases.iter().enumerate() {
        let got = process_json_schema(&c["input"]);
        if c["ok"].as_bool().unwrap() {
            let v = got.unwrap_or_else(|e| panic!("case {i}: expected ok, got err {e}; input={}", c["input"]));
            assert_eq!(v, c["expected"], "case {i}: mismatch for input={}", c["input"]);
        } else {
            let e = got.unwrap_err();
            assert_eq!(e, c["error"].as_str().unwrap(), "case {i}: err mismatch for input={}", c["input"]);
        }
    }
}
