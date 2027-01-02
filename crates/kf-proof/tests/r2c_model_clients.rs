#![allow(clippy::result_large_err)]
//! Milestone 6a verification: shared Rust model client layer against A12 & A12b recordings.
//! Covers all 11 LLM providers, TierLlmClient, embedding (3), STT (2), TTS (2),
//! wire-format parity, usage accounting, retry budgets, EffectWitness tracking,
//! and security invariants.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use kf_engine::http_guard::{EffectWitness, HttpGuardOptions};
use kf_engine::models::bedrock::{encode_uri_segment, sign_bedrock_sigv4, BedrockClient};
use kf_engine::models::embedding::{
    embed_cohere, embed_ollama, embed_openai, parse_texts, to_batches,
};
use kf_engine::models::factory::{
    build_tier_vendor_client, build_vendor_model_client, candidate_options, VendorClientOptions,
};
use kf_engine::models::google_auth::parse_and_validate_service_account;
use kf_engine::models::google_genai::{GeminiClient, VertexAiClient};
use kf_engine::models::http_common::{hide_secrets, key_for_header, ModelHttpContext};
use kf_engine::models::mistral::MistralClient;
use kf_engine::models::model_params::{
    claude_effort, is_claude_opus_45, is_openai_reasoning_model, openai_effort,
    rejects_forced_tool_choice, rejects_temperature, thinks_by_default, Effort, OpenAiApi,
};
use kf_engine::models::ollama::OllamaClient;
use kf_engine::models::openai::{
    azure_openai_v1_url, AzureOpenAiClient, OpenAiClient, OpenAiClientConfig,
};
use kf_engine::models::strict_schema::extraction_format;
use kf_engine::models::stt::{audio_duration_sec, transcribe_deepgram, transcribe_openai};
use kf_engine::models::tts::{synthesize_elevenlabs, synthesize_openai};
use kf_engine::models::turn_guards::{
    assert_no_images, LLM_IMAGES_UNSUPPORTED, LLM_OUTPUT_TRUNCATED, LLM_REFUSED,
};
use kf_engine::models::{
    AnthropicClient, ModelCapability, ModelChatOptions, ModelClient, ModelClientError,
    ModelCredential, ModelImagePart, ModelMessage, ModelRole, ModelUsage, NoopCircuitBreaker,
    ResolvedCandidate, StopReason, TierLlmClient, TierLlmClientOptions, ToolDef,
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
    body: Vec<u8>,
}

impl MockReply {
    fn json(status: u16, val: Value) -> Self {
        Self {
            status,
            headers: vec![("content-type".to_string(), "application/json".to_string())],
            body: serde_json::to_vec(&val).unwrap(),
        }
    }

    fn text(status: u16, content_type: &str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            headers: vec![("content-type".to_string(), content_type.to_string())],
            body: body.into(),
        }
    }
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
                    let reply = q.lock().unwrap().pop_front().unwrap_or_else(|| {
                        MockReply::json(500, json!({"error": {"message": "unexpected extra request"}}))
                    });
                    let mut raw = format!("HTTP/1.1 {} OK\r\n", reply.status);
                    for (k, v) in &reply.headers {
                        if k.eq_ignore_ascii_case("content-length") {
                            continue;
                        }
                        raw.push_str(&format!("{k}: {v}\r\n"));
                    }
                    raw.push_str(&format!("content-length: {}\r\nconnection: close\r\n\r\n", reply.body.len()));
                    let _ = stream.write_all(raw.as_bytes()).await;
                    let _ = stream.write_all(&reply.body).await;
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
            let body = B64.decode(a["bodyBase64"].as_str().unwrap()).unwrap();
            MockReply {
                status,
                headers,
                body,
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

fn invoice_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "id": {"type": "string"},
            "total": {"type": "number"}
        },
        "required": ["id", "total"],
        "additionalProperties": false
    })
}

fn person_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "name": {"type": "string"},
            "email": {"type": "string"}
        },
        "required": ["name", "email"],
        "additionalProperties": false
    })
}

fn extract_msgs() -> Vec<ModelMessage> {
    vec![ModelMessage::user(
        "Extract invoice id and total\n\nInvoice INV-42 total $19.95",
    )]
}

fn tool_defs() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "get_weather".to_string(),
            description: "Get weather".to_string(),
            input_schema: json!({"type": "object", "properties": {"city": {"type": "string"}}, "required": ["city"]}),
        },
        ToolDef {
            name: "get_time".to_string(),
            description: "Get time".to_string(),
            input_schema: json!({"type": "object", "properties": {"tz": {"type": "string"}}, "required": ["tz"]}),
        },
    ]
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

fn first_req_json(server: &MockServer, idx: usize) -> Value {
    let seen = server.seen.lock().unwrap();
    serde_json::from_slice(&seen[idx].body).expect("request JSON body")
}

fn assert_all_post(server: &MockServer) {
    let seen = server.seen.lock().unwrap();
    for r in seen.iter() {
        assert_eq!(r.method, "POST", "expected POST, got {}", r.method);
    }
}

async fn run_multi_tool_chat(client: &dyn ModelClient, expected_tool_count: usize) {
    let tools = tool_defs();
    let r1 = client
        .chat(&[ModelMessage::user("Weather and time?")], &tools, &ModelChatOptions::default())
        .await
        .expect("turn 1");
    assert_eq!(r1.stop_reason, StopReason::ToolUse);
    assert_eq!(r1.tool_calls.len(), expected_tool_count);
    let mut msgs = vec![
        ModelMessage::user("Weather and time?"),
        ModelMessage::assistant(r1.text, Some(r1.tool_calls.clone()), r1.provider_content),
    ];
    for tc in &r1.tool_calls {
        msgs.push(ModelMessage::tool(&tc.id, &tc.name, json!({"ok": true}), false));
    }
    let r2 = client
        .chat(&msgs, &tools, &ModelChatOptions::default())
        .await
        .expect("turn 2");
    assert!(r2.text.is_some(), "expected final text on turn 2");
}

// ---------------------------------------------------------------------------
// 1. Anthropic
// ---------------------------------------------------------------------------
#[tokio::test]
async fn anthropic_recordings_extract_and_chat() {
    let case = load_case("kineticflux.llm-extract.json", "anthropic_ordinary");
    let srv = spawn_mock(answers_from_case(&case)).await;
    let ctx = make_ctx(&[("https://api.anthropic.com", &srv.origin)]);
    let client = AnthropicClient::new("claude-3-5-sonnet-20241022", "inv-anth-key-0001", None, None, None, ctx.clone());
    let res = client
        .extract_json(&extract_msgs(), &person_schema(), &ModelChatOptions::default())
        .await
        .expect("anthropic ordinary");
    assert_eq!(res.data["name"], "Alice");
    assert_eq!(res.data["email"], "alice@example.org");
    assert_eq!(res.usage.input_tokens, 55);
    assert_eq!(res.usage.output_tokens, 20);
    assert_eq!(res.usage.cache_creation_tokens, Some(30));
    assert_eq!(res.usage.cache_read_tokens, Some(0));
    assert_eq!(ctx.witness.snapshot().len(), 1);
    assert_all_post(&srv);
    {
        let seen = srv.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].path_and_query, "/v1/messages");
        assert_eq!(seen[0].headers.get("anthropic-version").map(String::as_str), Some("2026-10-21"));
        assert_eq!(seen[0].headers.get("authorization").map(String::as_str), Some("Bearer inv-anth-key-0001"));
    }

    // 500 retries once -> 2 requests
    let case500 = load_case("kineticflux.llm-extract.json", "anthropic_500_error");
    let srv500 = spawn_mock(answers_from_case(&case500)).await;
    let ctx500 = make_ctx(&[("https://api.anthropic.com", &srv500.origin)]);
    let c500 = AnthropicClient::new("claude-3-5-sonnet-20241022", "inv-anth-key-0001", None, None, None, ctx500);
    let err = c500
        .extract_json(&extract_msgs(), &invoice_schema(), &ModelChatOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code, "LLM_PROVIDER_ERROR");
    assert_eq!(err.status_code, Some(500));
    assert_eq!(srv500.seen.lock().unwrap().len(), 2);

    // Recorded refusal (billed category)
    let caseref = load_case("kineticflux.llm-extract.json", "anthropic_refusal");
    let srvref = spawn_mock(answers_from_case(&caseref)).await;
    let ctxref = make_ctx(&[("https://api.anthropic.com", &srvref.origin)]);
    let cref = AnthropicClient::new("claude-3-5-sonnet-20241022", "inv-anth-key-0001", None, None, None, ctxref);
    let err = cref
        .extract_json(&extract_msgs(), &invoice_schema(), &ModelChatOptions::default())
        .await
        .unwrap_err();
    assert_eq!(err.code, LLM_REFUSED);
    assert!(!err.retryable);
    assert_eq!(srvref.seen.lock().unwrap().len(), 1);

    // Unbilled refusal (non-billed category) zeroes usage
    let srv_unbilled = spawn_mock(vec![MockReply::json(
        200,
        json!({
            "id": "msg_unb",
            "type": "message",
            "role": "assistant",
            "content": [],
            "stop_reason": "refusal",
            "stop_details": {"category": "cyber"},
            "usage": {"input_tokens": 12, "output_tokens": 4}
        }),
    )])
    .await;
    let cu = AnthropicClient::new(
        "claude-3-5-sonnet-20241022",
        "inv-anth-key-0001",
        None,
        None,
        None,
        make_ctx(&[("https://api.anthropic.com", &srv_unbilled.origin)]),
    );
    let err_u = cu.chat(&[ModelMessage::user("bad")], &[], &ModelChatOptions::default()).await.unwrap_err();
    assert_eq!(err_u.code, LLM_REFUSED);
    assert_eq!(err_u.usage.as_ref().map(|u| u.input_tokens + u.output_tokens).unwrap_or(0), 0);

    // Recorded multi-round tool chat
    let cchat = load_case("kineticflux.agent.json", "anthropic_tool_two_rounds");
    let srvchat = spawn_mock(llm_replies_only(&cchat)).await;
    let ctxchat = make_ctx(&[("https://api.anthropic.com", &srvchat.origin)]);
    let c = AnthropicClient::new("claude-3-5-sonnet-20241022", "inv-anth-key-0001", None, None, None, ctxchat);
    run_multi_tool_chat(&c, 1).await;
    assert_eq!(srvchat.seen.lock().unwrap().len(), 2);
    assert_all_post(&srvchat);

    // Multi-tool single-turn replay (including thinking block provider_content)
    let srv_mt = spawn_mock(vec![
        MockReply::json(
            200,
            json!({
                "id": "msg_mt1",
                "type": "message",
                "role": "assistant",
                "content": [
                    {"type": "thinking", "thinking": "call both", "signature": "sig_1"},
                    {"type": "tool_use", "id": "tu_w", "name": "get_weather", "input": {"city": "NYC"}},
                    {"type": "tool_use", "id": "tu_t", "name": "get_time", "input": {"tz": "UTC"}}
                ],
                "stop_reason": "tool_use",
                "usage": {"input_tokens": 20, "output_tokens": 15}
            }),
        ),
        MockReply::json(
            200,
            json!({
                "id": "msg_mt2",
                "type": "message",
                "role": "assistant",
                "content": [{"type": "text", "text": "Done"}],
                "stop_reason": "end_turn",
                "usage": {"input_tokens": 30, "output_tokens": 5}
            }),
        ),
    ])
    .await;
    let c_mt = AnthropicClient::new(
        "claude-3-5-sonnet-20241022",
        "inv-anth-key-0001",
        None,
        None,
        None,
        make_ctx(&[("https://api.anthropic.com", &srv_mt.origin)]),
    );
    run_multi_tool_chat(&c_mt, 2).await;
    assert_eq!(srv_mt.seen.lock().unwrap().len(), 2);
    let turn2_body = first_req_json(&srv_mt, 1);
    assert_eq!(turn2_body.pointer("/messages/1/content/0/type"), Some(&json!("thinking")));
    assert_eq!(turn2_body.pointer("/messages/1/content/0/signature"), Some(&json!("sig_1")));
}

// ---------------------------------------------------------------------------
// 2. OpenAI (Chat Completions + Responses API) & Azure OpenAI
// ---------------------------------------------------------------------------
#[tokio::test]
async fn openai_chat_and_responses_recordings() {
    let case = load_case("kineticflux.llm-extract.json", "openai_ordinary");
    let srv = spawn_mock(answers_from_case(&case)).await;
    let ctx = make_ctx(&[("https://api.openai.com", &srv.origin)]);
    let c = OpenAiClient::new("gpt-4o-mini", "inv-openai-key-0001", OpenAiClientConfig::default(), ctx.clone());
    let res = c
        .extract_json(&extract_msgs(), &invoice_schema(), &ModelChatOptions::default())
        .await
        .unwrap();
    assert_eq!(res.data["id"], "INV-42");
    assert_eq!(res.data["total"], 19.95);
    assert_eq!(res.usage.input_tokens, 40);
    assert_eq!(res.usage.output_tokens, 15);
    assert_eq!(ctx.witness.snapshot().len(), 1);
    assert_all_post(&srv);
    assert_eq!(srv.seen.lock().unwrap()[0].path_and_query, "/v1/chat/completions");

    // 429 retries once -> 2 reqs
    let c429 = load_case("kineticflux.llm-extract.json", "openai_429_rate_limit");
    let srv429 = spawn_mock(answers_from_case(&c429)).await;
    let cl429 = OpenAiClient::new(
        "gpt-4o-mini",
        "inv-openai-key-0001",
        OpenAiClientConfig::default(),
        make_ctx(&[("https://api.openai.com", &srv429.origin)]),
    );
    let err = cl429.extract_json(&extract_msgs(), &invoice_schema(), &ModelChatOptions::default()).await.unwrap_err();
    assert_eq!(err.code, "LLM_RATE_LIMITED");
    assert!(err.retryable);
    assert_eq!(srv429.seen.lock().unwrap().len(), 2);

    // Truncated
    let ctrunc = load_case("kineticflux.llm-extract.json", "openai_truncated_max_tokens");
    let srvt = spawn_mock(answers_from_case(&ctrunc)).await;
    let clt = OpenAiClient::new(
        "gpt-4o-mini",
        "inv-openai-key-0001",
        OpenAiClientConfig::default(),
        make_ctx(&[("https://api.openai.com", &srvt.origin)]),
    );
    let err = clt.extract_json(&extract_msgs(), &invoice_schema(), &ModelChatOptions::default()).await.unwrap_err();
    assert_eq!(err.code, LLM_OUTPUT_TRUNCATED);

    // OpenAI Responses model (extract_json uses Chat Completions; tools use /v1/responses)
    for (name, expected_code, expected_reqs) in [
        ("openai_responses_429", "LLM_RATE_LIMITED", 2),
        ("openai_responses_500", "LLM_PROVIDER_ERROR", 2),
        ("openai_responses_truncated", LLM_OUTPUT_TRUNCATED, 1),
        ("openai_responses_refused", LLM_REFUSED, 1),
    ] {
        let rc = load_case("kineticflux.llm-extract.json", name);
        let rsrv = spawn_mock(answers_from_case(&rc)).await;
        let rcl = OpenAiClient::new(
            "gpt-5.2",
            "inv-openai-key-0001",
            OpenAiClientConfig::default(),
            make_ctx(&[("https://api.openai.com", &rsrv.origin)]),
        );
        let err = rcl.extract_json(&extract_msgs(), &invoice_schema(), &ModelChatOptions::default()).await.unwrap_err();
        assert_eq!(err.code, expected_code, "case {name}");
        assert_eq!(rsrv.seen.lock().unwrap().len(), expected_reqs, "case {name}");
    }

    // Multi-round tool chat + multi-tool single turn on Responses API
    for (case_name, expected_tools) in [
        ("openai_responses_tool_two_rounds", 1),
        ("openai_responses_multi_tool_one_turn", 2),
    ] {
        let cresp = load_case("kineticflux.agent.json", case_name);
        let srvr = spawn_mock(llm_replies_only(&cresp)).await;
        let ctxr = make_ctx(&[("https://api.openai.com", &srvr.origin)]);
        let clr = OpenAiClient::new("gpt-5", "inv-openai-key-0001", OpenAiClientConfig::default(), ctxr);
        run_multi_tool_chat(&clr, expected_tools).await;
        assert_eq!(srvr.seen.lock().unwrap().len(), 2);
        assert_eq!(srvr.seen.lock().unwrap()[0].path_and_query, "/v1/responses");
        let body = first_req_json(&srvr, 0);
        assert_eq!(body["store"], false);
        assert_eq!(body["include"], json!(["reasoning.encrypted_content"]));
        assert_all_post(&srvr);
    }
}

#[tokio::test]
async fn azure_openai_recordings_and_openai_compat_fixed_hosts() {
    let case = load_case("kineticflux.llm-extract.json", "azure_openai_ordinary");
    let srv = spawn_mock(answers_from_case(&case)).await;
    let ctx = make_ctx(&[("https://inv-test.openai.azure.com", &srv.origin)]);
    let c = AzureOpenAiClient::new(
        "gpt-4o-mini",
        "inv-azure-key-0001",
        "https://inv-test.openai.azure.com/openai/deployments/dep-1",
        Some("dep-1".to_string()),
        None,
        None,
        None,
        ctx.clone(),
    )
    .unwrap();
    let res = c.extract_json(&extract_msgs(), &invoice_schema(), &ModelChatOptions::default()).await.unwrap();
    assert_eq!(res.data["id"], "INV-9");
    assert_eq!(res.data["total"], 42);
    assert_eq!(ctx.witness.snapshot().len(), 1);
    assert_all_post(&srv);
    {
        let seen = srv.seen.lock().unwrap();
        assert_eq!(seen[0].path_and_query, "/openai/v1/chat/completions");
        assert_eq!(seen[0].headers.get("api-key").map(String::as_str), Some("inv-azure-key-0001"));
    }

    for (name, expected_code, expected_reqs) in [
        ("azure_openai_429", "LLM_RATE_LIMITED", 2),
        ("azure_openai_500", "LLM_PROVIDER_ERROR", 2),
        ("azure_openai_truncated", LLM_OUTPUT_TRUNCATED, 1),
        ("azure_openai_refused", LLM_REFUSED, 1),
    ] {
        let rc = load_case("kineticflux.llm-extract.json", name);
        let rsrv = spawn_mock(answers_from_case(&rc)).await;
        let rcl = AzureOpenAiClient::new(
            "gpt-4o-mini",
            "inv-azure-key-0001",
            "https://inv-test.openai.azure.com",
            Some("dep-1".to_string()),
            None,
            None,
            None,
            make_ctx(&[("https://inv-test.openai.azure.com", &rsrv.origin)]),
        )
        .unwrap();
        let err = rcl.extract_json(&extract_msgs(), &invoice_schema(), &ModelChatOptions::default()).await.unwrap_err();
        assert_eq!(err.code, expected_code, "case {name}");
        assert_eq!(rsrv.seen.lock().unwrap().len(), expected_reqs, "case {name}");
    }

    assert_eq!(
        azure_openai_v1_url("https://inv-test.openai.azure.com/anything").unwrap(),
        "https://inv-test.openai.azure.com/openai/v1"
    );

    // OpenAI-compatible vendors ignore credential base_url (anti-SSRF)
    for (provider, host, path) in [
        ("perplexity", "https://api.perplexity.ai", "/chat/completions"),
        ("groq", "https://api.groq.com", "/openai/v1/chat/completions"),
        ("openrouter", "https://openrouter.ai", "/api/v1/chat/completions"),
    ] {
        let srv_p = spawn_mock(vec![MockReply::json(
            200,
            json!({
                "choices": [{"message": {"role": "assistant", "content": "hi"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 5, "completion_tokens": 2}
            }),
        )])
        .await;
        let ctx_p = make_ctx(&[(host, &srv_p.origin)]);
        let cl = build_vendor_model_client(
            provider,
            "test-model",
            &ModelCredential::ApiKey {
                api_key: "inv-compat-key-0001".to_string(),
                base_url: Some("https://other.example.invalid".to_string()),
            },
            &VendorClientOptions::default(),
            ctx_p.clone(),
        )
        .unwrap();
        let r = cl.chat(&[ModelMessage::user("hi")], &[], &ModelChatOptions::default()).await.unwrap();
        assert_eq!(r.text.as_deref(), Some("hi"));
        assert_eq!(ctx_p.witness.snapshot().len(), 1);
        assert_eq!(srv_p.seen.lock().unwrap()[0].path_and_query, path);
        assert_all_post(&srv_p);
    }
}

// ---------------------------------------------------------------------------
// 3. Gemini & Vertex AI (real RS256 JWT + token caching + thoughtsTokenCount + SSRF)
// ---------------------------------------------------------------------------
#[tokio::test]
async fn gemini_and_vertex_ai_recordings() {
    let g_ord = load_case("kineticflux.llm-extract.json", "gemini_ordinary");
    let srv_g = spawn_mock(answers_from_case(&g_ord)).await;
    let ctx_g = make_ctx(&[("https://generativelanguage.googleapis.com", &srv_g.origin)]);
    let gc = GeminiClient::new("gemini-2.5-flash", "inv-gemini-key-0001", None, None, ctx_g.clone());
    let res = gc.extract_json(&extract_msgs(), &invoice_schema(), &ModelChatOptions::default()).await.unwrap();
    assert_eq!(res.data["id"], "INV-9");
    assert_eq!(res.data["total"], 42);
    assert_eq!(ctx_g.witness.snapshot().len(), 1);
    assert_all_post(&srv_g);
    {
        let seen = srv_g.seen.lock().unwrap();
        assert_eq!(seen[0].path_and_query, "/v1beta/models/gemini-2.5-flash:generateContent");
        assert_eq!(seen[0].headers.get("x-goog-api-key").map(String::as_str), Some("inv-gemini-key-0001"));
        assert_eq!(seen[0].headers.get("x-server-timeout").map(String::as_str), Some("180"));
    }

    // thoughtsTokenCount added to output_tokens
    let srv_th = spawn_mock(vec![MockReply::json(
        200,
        json!({
            "candidates": [{"content": {"role": "model", "parts": [{"text": "done"}]}, "finishReason": "STOP"}],
            "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 7, "thoughtsTokenCount": 13}
        }),
    )])
    .await;
    let gct = GeminiClient::new(
        "gemini-2.5-flash",
        "inv-gemini-key-0001",
        None,
        None,
        make_ctx(&[("https://generativelanguage.googleapis.com", &srv_th.origin)]),
    );
    let rt = gct.chat(&[ModelMessage::user("think")], &[], &ModelChatOptions::default()).await.unwrap();
    assert_eq!(rt.usage.input_tokens, 10);
    assert_eq!(rt.usage.output_tokens, 20);

    // Gemini error cases: 0 internal retries (1 request each)
    for (name, expected_code) in [
        ("gemini_429", "LLM_RATE_LIMITED"),
        ("gemini_500", "LLM_PROVIDER_ERROR"),
        ("gemini_truncated", LLM_OUTPUT_TRUNCATED),
        ("gemini_refused", LLM_REFUSED),
    ] {
        let gc_case = load_case("kineticflux.llm-extract.json", name);
        let srv_c = spawn_mock(answers_from_case(&gc_case)).await;
        let cl = GeminiClient::new(
            "gemini-2.5-flash",
            "inv-gemini-key-0001",
            None,
            None,
            make_ctx(&[("https://generativelanguage.googleapis.com", &srv_c.origin)]),
        );
        let err = cl.extract_json(&extract_msgs(), &invoice_schema(), &ModelChatOptions::default()).await.unwrap_err();
        assert_eq!(err.code, expected_code, "case {name}");
        assert_eq!(srv_c.seen.lock().unwrap().len(), 1, "case {name}");
    }

    // Gemini multi-tool chat
    for (case_name, expected_tools) in [
        ("gemini_tool_two_rounds", 1),
        ("gemini_multi_tool_one_turn", 2),
    ] {
        let cchat = load_case("kineticflux.agent.json", case_name);
        let srvchat = spawn_mock(llm_replies_only(&cchat)).await;
        let cl = GeminiClient::new(
            "gemini-2.5-flash",
            "inv-gemini-key-0001",
            None,
            None,
            make_ctx(&[("https://generativelanguage.googleapis.com", &srvchat.origin)]),
        );
        run_multi_tool_chat(&cl, expected_tools).await;
        assert_eq!(srvchat.seen.lock().unwrap().len(), 2);
    }

    // Vertex AI: real RS256 JWT mint, token caching, ordinary + error cases + multi-tool chat
    let sa_json = json!({
        "type": "service_account",
        "project_id": "inv-proj-1",
        "client_email": "test@inv-proj-1.iam.gserviceaccount.com",
        "private_key": load_test_rsa_pkcs8(),
        "token_uri": "https://oauth2.googleapis.com/token"
    })
    .to_string();

    for (name, expected_code) in [
        ("vertex_ai_ordinary", None),
        ("vertex_ai_429", Some("LLM_RATE_LIMITED")),
        ("vertex_ai_500", Some("LLM_PROVIDER_ERROR")),
        ("vertex_ai_truncated", Some(LLM_OUTPUT_TRUNCATED)),
        ("vertex_ai_refused", Some(LLM_REFUSED)),
    ] {
        let vc_case = load_case("kineticflux.llm-extract.json", name);
        let srv_tok = spawn_mock(vec![MockReply::json(
            200,
            json!({"access_token": "inv-vertex-tok-0001", "expires_in": 3600}),
        )])
        .await;
        let gen_replies: Vec<MockReply> = vc_case["requests"]
            .as_array()
            .unwrap()
            .iter()
            .zip(answers_from_case(&vc_case))
            .filter(|(r, _)| r["url"].as_str().unwrap().contains("aiplatform.googleapis.com"))
            .map(|(_, a)| a)
            .collect();
        let srv_gen = spawn_mock(gen_replies).await;
        let ctx_v = make_ctx(&[
            ("https://oauth2.googleapis.com", &srv_tok.origin),
            ("https://us-central1-aiplatform.googleapis.com", &srv_gen.origin),
        ]);
        let vc = VertexAiClient::new("gemini-2.5-flash", "inv-proj-1", "us-central1", &sa_json, None, None, ctx_v.clone())
            .expect("vertex client");
        let r = vc.extract_json(&extract_msgs(), &invoice_schema(), &ModelChatOptions::default()).await;
        match expected_code {
            None => {
                let ok = r.unwrap();
                assert_eq!(ok.data["id"], "INV-9");
                assert_eq!(ok.data["total"], 42);
                assert_eq!(ctx_v.witness.snapshot().len(), 2); // token + generateContent
            }
            Some(code) => assert_eq!(r.unwrap_err().code, code, "case {name}"),
        }
        assert_eq!(srv_tok.seen.lock().unwrap().len(), 1, "case {name}");
        assert_eq!(srv_gen.seen.lock().unwrap().len(), 1, "case {name}");
    }

    // Vertex AI token caching across multi-round & multi-tool chat
    for (case_name, expected_tools) in [
        ("vertex_ai_tool_two_rounds", 1),
        ("vertex_ai_multi_tool_one_turn", 2),
    ] {
        let v_chat = load_case("kineticflux.agent.json", case_name);
        let srv_tok = spawn_mock(vec![MockReply::json(
            200,
            json!({"access_token": "inv-vertex-tok-0001", "expires_in": 3600}),
        )])
        .await;
        let gen_replies: Vec<MockReply> = v_chat["requests"]
            .as_array()
            .unwrap()
            .iter()
            .zip(answers_from_case(&v_chat))
            .filter(|(r, _)| r["url"].as_str().unwrap().contains("aiplatform.googleapis.com"))
            .map(|(_, a)| a)
            .collect();
        let srv_gen = spawn_mock(gen_replies).await;
        let ctx_v = make_ctx(&[
            ("https://oauth2.googleapis.com", &srv_tok.origin),
            ("https://us-central1-aiplatform.googleapis.com", &srv_gen.origin),
        ]);
        let vc = VertexAiClient::new("gemini-2.5-flash", "inv-proj-1", "us-central1", &sa_json, None, None, ctx_v)
            .expect("vertex client");
        run_multi_tool_chat(&vc, expected_tools).await;
        assert_eq!(srv_tok.seen.lock().unwrap().len(), 1);
        assert_eq!(srv_gen.seen.lock().unwrap().len(), 2);
        assert_eq!(
            srv_gen.seen.lock().unwrap()[0].headers.get("authorization").map(String::as_str),
            Some("Bearer inv-vertex-tok-0001")
        );
    }

    // Vertex AI SSRF rejections
    assert!(parse_and_validate_service_account(&json!({"type": "external_account"}).to_string(), "vertex-ai").is_err());
    // Not read, as in Node: the signed request goes to Google whatever a key says. See `job35_vertex_places_and_old_keys`.
    assert!(parse_and_validate_service_account(
        &json!({
            "type": "service_account",
            "client_email": "a@b",
            "private_key": "k",
            "token_uri": "https://other.example.invalid/token"
        })
        .to_string(),
        "vertex-ai",
    )
    .is_ok());
    assert!(VertexAiClient::new("bad/../model", "inv-proj-1", "us-central1", &sa_json, None, None, make_ctx(&[])).is_err());
    assert!(VertexAiClient::new("gemini-2.5-flash", "bad project!", "us-central1", &sa_json, None, None, make_ctx(&[])).is_err());
    assert!(VertexAiClient::new("gemini-2.5-flash", "inv-proj-1", "other.host/x", &sa_json, None, None, make_ctx(&[])).is_err());
}

// ---------------------------------------------------------------------------
// 4. Mistral, Ollama, AWS Bedrock
// ---------------------------------------------------------------------------
#[tokio::test]
async fn mistral_ollama_bedrock_recordings() {
    // Mistral ordinary + error cases + multi-tool
    let m_ord = load_case("kineticflux.llm-extract.json", "mistral_ordinary");
    let srv_m = spawn_mock(answers_from_case(&m_ord)).await;
    let ctx_m = make_ctx(&[("https://api.mistral.ai", &srv_m.origin)]);
    let mc = MistralClient::new("mistral-small-latest", "inv-mistral-key-0001", None, None, ctx_m.clone());
    let res = mc.extract_json(&extract_msgs(), &invoice_schema(), &ModelChatOptions::default()).await.unwrap();
    assert_eq!(res.data["id"], "INV-9");
    assert_eq!(res.data["total"], 42);
    assert_eq!(ctx_m.witness.snapshot().len(), 1);
    assert_all_post(&srv_m);

    for (name, expected_code, expected_reqs) in [
        ("mistral_429", "LLM_RATE_LIMITED", 2),
        ("mistral_500", "LLM_PROVIDER_ERROR", 2),
        ("mistral_truncated", LLM_OUTPUT_TRUNCATED, 1),
        ("mistral_refused", "LLM_CLIENT_ERROR", 1),
    ] {
        let mc_case = load_case("kineticflux.llm-extract.json", name);
        let srv_c = spawn_mock(answers_from_case(&mc_case)).await;
        let cl = MistralClient::new(
            "mistral-small-latest",
            "inv-mistral-key-0001",
            None,
            None,
            make_ctx(&[("https://api.mistral.ai", &srv_c.origin)]),
        );
        let err = cl.extract_json(&extract_msgs(), &invoice_schema(), &ModelChatOptions::default()).await.unwrap_err();
        assert_eq!(err.code, expected_code, "case {name}");
        assert_eq!(srv_c.seen.lock().unwrap().len(), expected_reqs, "case {name}");
    }

    for (case_name, expected_tools) in [
        ("mistral_tool_two_rounds", 1),
        ("mistral_multi_tool_one_turn", 2),
    ] {
        let cchat = load_case("kineticflux.agent.json", case_name);
        let srvchat = spawn_mock(llm_replies_only(&cchat)).await;
        let cl = MistralClient::new(
            "mistral-small-latest",
            "inv-mistral-key-0001",
            None,
            None,
            make_ctx(&[("https://api.mistral.ai", &srvchat.origin)]),
        );
        run_multi_tool_chat(&cl, expected_tools).await;
        assert_eq!(srvchat.seen.lock().unwrap().len(), 2);
    }

    // Ollama ordinary + error cases + redirect refusal + multi-tool
    let o_ord = load_case("kineticflux.llm-extract.json", "ollama_ordinary");
    let srv_o = spawn_mock(answers_from_case(&o_ord)).await;
    let ctx_o = make_ctx(&[("https://ollama.example.invalid", &srv_o.origin)]);
    let oc = OllamaClient::new("llama3.2", "https://ollama.example.invalid", None, None, ctx_o.clone());
    let res = oc.extract_json(&extract_msgs(), &invoice_schema(), &ModelChatOptions::default()).await.unwrap();
    assert_eq!(res.data["id"], "INV-9");
    assert_eq!(res.data["total"], 42);
    assert_eq!(ctx_o.witness.snapshot().len(), 1);
    assert_eq!(srv_o.seen.lock().unwrap()[0].path_and_query, "/api/chat");
    assert_all_post(&srv_o);

    for (name, expected_code) in [
        ("ollama_429", "LLM_RATE_LIMITED"),
        ("ollama_500", "LLM_PROVIDER_ERROR"),
        ("ollama_truncated", "LLM_CLIENT_ERROR"),
        ("ollama_empty_response", "LLM_CLIENT_ERROR"),
    ] {
        let oc_case = load_case("kineticflux.llm-extract.json", name);
        let srv_c = spawn_mock(answers_from_case(&oc_case)).await;
        let cl = OllamaClient::new(
            "llama3.2",
            "https://ollama.example.invalid",
            None,
            None,
            make_ctx(&[("https://ollama.example.invalid", &srv_c.origin)]),
        );
        let err = cl.extract_json(&extract_msgs(), &invoice_schema(), &ModelChatOptions::default()).await.unwrap_err();
        assert_eq!(err.code, expected_code, "case {name}");
        assert_eq!(srv_c.seen.lock().unwrap().len(), 1, "case {name}");
    }

    for (case_name, expected_tools) in [
        ("ollama_tool_two_rounds", 1),
        ("ollama_multi_tool_one_turn", 2),
    ] {
        let cchat = load_case("kineticflux.agent.json", case_name);
        let srvchat = spawn_mock(llm_replies_only(&cchat)).await;
        let cl = OllamaClient::new(
            "llama3.2",
            "https://ollama.example.invalid",
            None,
            None,
            make_ctx(&[("https://ollama.example.invalid", &srvchat.origin)]),
        );
        run_multi_tool_chat(&cl, expected_tools).await;
        assert_eq!(srvchat.seen.lock().unwrap().len(), 2);
    }

    let srv_o_redir = spawn_mock(vec![MockReply {
        status: 302,
        headers: vec![("location".to_string(), "http://127.0.0.1:9/other".to_string())],
        body: Vec::new(),
    }])
    .await;
    let ocr = OllamaClient::new(
        "llama3.2",
        "https://ollama.example.invalid",
        None,
        None,
        make_ctx(&[("https://ollama.example.invalid", &srv_o_redir.origin)]),
    );
    let err = ocr.chat(&[ModelMessage::user("hi")], &[], &ModelChatOptions::default()).await.unwrap_err();
    assert!(err.message.to_lowercase().contains("redirect"), "got: {}", err.message);

    // Bedrock Converse + error cases + multi-tool + Opus 4.5 beta header + SigV4 double-encoding
    let b_ord = load_case("kineticflux.llm-extract.json", "bedrock_ordinary");
    let srv_b = spawn_mock(answers_from_case(&b_ord)).await;
    let ctx_b = make_ctx(&[("https://bedrock-runtime.us-east-1.amazonaws.com", &srv_b.origin)]);
    let bc = BedrockClient::new(
        "anthropic.claude-3-5-sonnet-20241022-v2:0",
        "AKIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        None,
        "us-east-1",
        None,
        None,
        None,
        ctx_b.clone(),
    );
    let res = bc.extract_json(&extract_msgs(), &invoice_schema(), &ModelChatOptions::default()).await.unwrap();
    assert_eq!(res.data["id"], "INV-9");
    assert_eq!(res.data["total"], 42);
    assert_eq!(ctx_b.witness.snapshot().len(), 1);
    assert_all_post(&srv_b);
    {
        let seen = srv_b.seen.lock().unwrap();
        assert_eq!(
            seen[0].path_and_query,
            "/model/anthropic.claude-3-5-sonnet-20241022-v2%3A0/converse"
        );
        let auth = seen[0].headers.get("authorization").unwrap();
        assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/"));
        assert!(auth.contains("/us-east-1/bedrock/aws4_request"));
        assert!(seen[0].headers.contains_key("x-amz-date"));
        assert!(seen[0].headers.contains_key("x-amz-content-sha256"));
    }

    for (name, expected_code, expected_reqs) in [
        ("bedrock_429", "LLM_RATE_LIMITED", 2),
        ("bedrock_500", "LLM_PROVIDER_ERROR", 2),
        ("bedrock_truncated", LLM_OUTPUT_TRUNCATED, 1),
        ("bedrock_refused", LLM_REFUSED, 1),
    ] {
        let bc_case = load_case("kineticflux.llm-extract.json", name);
        let srv_c = spawn_mock(answers_from_case(&bc_case)).await;
        let cl = BedrockClient::new(
            "anthropic.claude-3-5-sonnet-20241022-v2:0",
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            None,
            "us-east-1",
            None,
            None,
            None,
            make_ctx(&[("https://bedrock-runtime.us-east-1.amazonaws.com", &srv_c.origin)]),
        );
        let err = cl.extract_json(&extract_msgs(), &invoice_schema(), &ModelChatOptions::default()).await.unwrap_err();
        assert_eq!(err.code, expected_code, "case {name}");
        assert_eq!(srv_c.seen.lock().unwrap().len(), expected_reqs, "case {name}");
    }

    for (case_name, expected_tools) in [
        ("bedrock_tool_two_rounds", 1),
        ("bedrock_multi_tool_one_turn", 2),
    ] {
        let cchat = load_case("kineticflux.agent.json", case_name);
        let srvchat = spawn_mock(llm_replies_only(&cchat)).await;
        let cl = BedrockClient::new(
            "anthropic.claude-3-5-sonnet-20241022-v2:0",
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            None,
            "us-east-1",
            None,
            None,
            None,
            make_ctx(&[("https://bedrock-runtime.us-east-1.amazonaws.com", &srvchat.origin)]),
        );
        run_multi_tool_chat(&cl, expected_tools).await;
        assert_eq!(srvchat.seen.lock().unwrap().len(), 2);
    }

    // Opus 4.5 sends anthropic_beta: ["effort-2025-11-24"]
    let srv_opus = spawn_mock(vec![MockReply::json(
        200,
        json!({
            "output": {"message": {"role": "assistant", "content": [{"text": "ok"}]}},
            "stopReason": "end_turn",
            "usage": {"inputTokens": 5, "outputTokens": 2}
        }),
    )])
    .await;
    let b_opus = BedrockClient::new(
        "anthropic.claude-opus-4-5-20251101-v1:0",
        "AKIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        None,
        "us-east-1",
        None,
        None,
        Some(Effort::Max),
        make_ctx(&[("https://bedrock-runtime.us-east-1.amazonaws.com", &srv_opus.origin)]),
    );
    b_opus.chat(&[ModelMessage::user("hi")], &[], &ModelChatOptions::default()).await.unwrap();
    let opus_body = first_req_json(&srv_opus, 0);
    assert_eq!(
        opus_body.pointer("/additionalModelRequestFields/anthropic_beta"),
        Some(&json!(["effort-2025-11-24"]))
    );
    assert_eq!(
        opus_body.pointer("/additionalModelRequestFields/output_config/effort"),
        Some(&json!("high"))
    );

    let sig_headers = sign_bedrock_sigv4(
        "bedrock-runtime.us-east-1.amazonaws.com",
        &encode_uri_segment("anthropic.claude-3-5-sonnet-20241022-v2:0"),
        "us-east-1",
        "AKIAIOSFODNN7EXAMPLE",
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        Some("tok-123"),
        b"{}",
        "20261231T120000Z",
    );
    assert_eq!(sig_headers.get("x-amz-security-token").map(String::as_str), Some("tok-123"));
    assert!(sig_headers["authorization"].contains("x-amz-security-token"));
}

// ---------------------------------------------------------------------------
// 5. TierLlmClient: failover, pinning, capability miss, exhausted, SEC-B-05
// ---------------------------------------------------------------------------
#[tokio::test]
async fn tier_llm_client_failover_pinning_capability_and_sec_b05() {
    let case = load_case("kineticflux.llm-extract.json", "kf_tier_failover_429_to_anthropic");
    let answers = answers_from_case(&case);
    let srv_oa = spawn_mock(answers[0..2].to_vec()).await;
    let srv_an = spawn_mock(answers[2..3].to_vec()).await;
    let ctx = make_ctx(&[
        ("https://api.openai.com", &srv_oa.origin),
        ("https://api.anthropic.com", &srv_an.origin),
    ]);

    let cap = ModelCapability {
        max_context_tokens: 128_000,
        supports_tool_calling: true,
        supports_structured_output: true,
        supports_streaming: true,
        supports_vision: true,
    };
    let cands = vec![
        ResolvedCandidate {
            provider: "openai".to_string(),
            model_slug: "gpt-4o-mini".to_string(),
            config: serde_json::Map::new(),
            capabilities: cap.clone(),
            credential: ModelCredential::ApiKey {
                api_key: "inv-oa-key-0001".to_string(),
                base_url: None,
            },
        },
        ResolvedCandidate {
            provider: "anthropic".to_string(),
            model_slug: "claude-sonnet-4-20250514".to_string(),
            config: serde_json::Map::new(),
            capabilities: cap.clone(),
            credential: ModelCredential::ApiKey {
                api_key: "inv-an-key-0001".to_string(),
                base_url: None,
            },
        },
    ];
    let ctx_b = ctx.clone();
    let tier = TierLlmClient::new(TierLlmClientOptions {
        tier_key: "balanced".to_string(),
        tier_version: "v1".to_string(),
        candidates: cands.clone(),
        circuit_breaker: Arc::new(NoopCircuitBreaker),
        build_client: Arc::new(move |cand| {
            build_tier_vendor_client(
                &cand.provider,
                &cand.model_slug,
                &cand.credential,
                &VendorClientOptions::default(),
                ctx_b.clone(),
            )
        }),
        temperature: None,
        max_tokens: None,
    });
    let res = tier.extract_json(&extract_msgs(), &invoice_schema(), &ModelChatOptions::default()).await.unwrap();
    assert_eq!(res.data["id"], 7);
    assert_eq!(tier.provider(), "anthropic");
    assert_eq!(tier.model(), "claude-sonnet-4-20250514");
    assert_eq!(srv_oa.seen.lock().unwrap().len(), 2);
    assert_eq!(srv_an.seen.lock().unwrap().len(), 1);

    // TIER_CAPABILITY_MISS when no candidate supports vision
    let no_vision = vec![ResolvedCandidate {
        capabilities: ModelCapability {
            supports_vision: false,
            ..cap.clone()
        },
        ..cands[0].clone()
    }];
    let tier_cap = TierLlmClient::new(TierLlmClientOptions {
        tier_key: "text-only".to_string(),
        tier_version: "v1".to_string(),
        candidates: no_vision,
        circuit_breaker: Arc::new(NoopCircuitBreaker),
        build_client: Arc::new(|_| unreachable!("should not build")),
        temperature: None,
        max_tokens: None,
    });
    let img_msg = ModelMessage {
        role: ModelRole::User,
        text: Some("look".to_string()),
        images: Some(vec![ModelImagePart {
            mime_type: "image/png".to_string(),
            data: Some("AAAA".to_string()),
            url: None,
        }]),
        tool_calls: None,
        provider_content: None,
        tool_call_id: None,
        tool_name: None,
        tool_result: None,
        is_error: None,
    };
    let cap_err = tier_cap.chat(&[img_msg], &[], &ModelChatOptions::default()).await.unwrap_err();
    assert_eq!(cap_err.code, "TIER_CAPABILITY_MISS");
    assert!(!cap_err.retryable);
    assert!(cap_err.message.contains("vision"));

    // TIER_FAILOVER_EXHAUSTED: retryable=true when no billed failed_calls, false when billed
    struct AlwaysFail {
        status: u16,
        billed: bool,
    }
    #[async_trait::async_trait]
    impl ModelClient for AlwaysFail {
        fn provider(&self) -> &str { "openai" }
        fn model(&self) -> &str { "gpt-4o-mini" }
        async fn chat(&self, _: &[ModelMessage], _: &[ToolDef], _: &ModelChatOptions) -> Result<kf_engine::models::ModelResponse, ModelClientError> {
            let mut e = ModelClientError::new("down", "openai", Some(self.status));
            if self.billed {
                e.usage = Some(ModelUsage { input_tokens: 15, output_tokens: 5, ..Default::default() });
            }
            Err(e)
        }
        async fn extract_json(&self, _: &[ModelMessage], _: &Value, _: &ModelChatOptions) -> Result<kf_engine::models::ModelExtractResponse, ModelClientError> {
            unreachable!()
        }
    }
    let tier_ex_unbilled = TierLlmClient::new(TierLlmClientOptions {
        tier_key: "ex".to_string(),
        tier_version: "v1".to_string(),
        candidates: vec![cands[0].clone()],
        circuit_breaker: Arc::new(NoopCircuitBreaker),
        build_client: Arc::new(|_| Ok(Arc::new(AlwaysFail { status: 503, billed: false }))),
        temperature: None,
        max_tokens: None,
    });
    let ex1 = tier_ex_unbilled.chat(&[ModelMessage::user("hi")], &[], &ModelChatOptions::default()).await.unwrap_err();
    assert_eq!(ex1.code, "TIER_FAILOVER_EXHAUSTED");
    assert!(ex1.retryable);

    let tier_ex_billed = TierLlmClient::new(TierLlmClientOptions {
        tier_key: "ex".to_string(),
        tier_version: "v1".to_string(),
        candidates: vec![cands[0].clone()],
        circuit_breaker: Arc::new(NoopCircuitBreaker),
        build_client: Arc::new(|_| Ok(Arc::new(AlwaysFail { status: 503, billed: true }))),
        temperature: None,
        max_tokens: None,
    });
    let ex2 = tier_ex_billed.chat(&[ModelMessage::user("hi")], &[], &ModelChatOptions::default()).await.unwrap_err();
    assert_eq!(ex2.code, "TIER_FAILOVER_EXHAUSTED");
    assert!(!ex2.retryable);
    assert_eq!(ex2.failed_calls.len(), 1);

    // Deterministic 400 error MUST NOT leak vendor/model names (SEC-B-05)
    let srv_400 = spawn_mock(vec![MockReply::json(
        400,
        json!({"error": {"message": "OpenAI gpt-4o-mini secret details"}}),
    )])
    .await;
    let ctx_400 = make_ctx(&[("https://api.openai.com", &srv_400.origin)]);
    let tier_400 = TierLlmClient::new(TierLlmClientOptions {
        tier_key: "fast".to_string(),
        tier_version: "v2".to_string(),
        candidates: vec![cands[0].clone()],
        circuit_breaker: Arc::new(NoopCircuitBreaker),
        build_client: Arc::new(move |cand| {
            build_tier_vendor_client(
                &cand.provider,
                &cand.model_slug,
                &cand.credential,
                &VendorClientOptions::default(),
                ctx_400.clone(),
            )
        }),
        temperature: None,
        max_tokens: None,
    });
    let err = tier_400.chat(&[ModelMessage::user("hi")], &[], &ModelChatOptions::default()).await.unwrap_err();
    assert_eq!(err.code, "TIER_CANDIDATE_DETERMINISTIC_FAILURE");
    assert!(!err.retryable);
    assert!(!err.message.to_lowercase().contains("openai"));
    assert!(!err.message.contains("gpt-4o-mini"));
    assert!(!err.message.contains("secret details"));
    assert!(err.message.contains("status 400"));

    // Post-commit pinning -> TIER_INTERRUPTED after paid turn fails with 500
    struct FlakyModel {
        calls: AtomicUsize,
    }
    #[async_trait::async_trait]
    impl ModelClient for FlakyModel {
        fn provider(&self) -> &str { "openai" }
        fn model(&self) -> &str { "gpt-4o-mini" }
        async fn chat(&self, _: &[ModelMessage], _: &[ToolDef], _: &ModelChatOptions) -> Result<kf_engine::models::ModelResponse, ModelClientError> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                Ok(kf_engine::models::ModelResponse {
                    text: Some("first".into()),
                    tool_calls: vec![],
                    usage: ModelUsage { input_tokens: 10, output_tokens: 5, ..Default::default() },
                    stop_reason: StopReason::EndTurn,
                    provider_content: None,
                    failed_calls: vec![],
                })
            } else {
                Err(ModelClientError::new("boom", "openai", Some(500)))
            }
        }
        async fn extract_json(&self, _: &[ModelMessage], _: &Value, _: &ModelChatOptions) -> Result<kf_engine::models::ModelExtractResponse, ModelClientError> {
            unreachable!()
        }
    }
    let flaky = Arc::new(FlakyModel { calls: AtomicUsize::new(0) });
    let tier_pin = TierLlmClient::new(TierLlmClientOptions {
        tier_key: "pinned".to_string(),
        tier_version: "v1".to_string(),
        candidates: cands,
        circuit_breaker: Arc::new(NoopCircuitBreaker),
        build_client: Arc::new(move |_| Ok(flaky.clone())),
        temperature: None,
        max_tokens: None,
    });
    assert!(tier_pin.chat(&[ModelMessage::user("1")], &[], &ModelChatOptions::default()).await.is_ok());
    let err2 = tier_pin.chat(&[ModelMessage::user("2")], &[], &ModelChatOptions::default()).await.unwrap_err();
    assert_eq!(err2.code, "TIER_INTERRUPTED");
    assert!(!err2.retryable);

    // candidate_options warnings
    let mut cfg = serde_json::Map::new();
    cfg.insert("reasoningEffort".into(), json!("ultra"));
    let mut warnings = Vec::new();
    let opts = candidate_options("openai", "gpt-5", &cfg, Some(0.2), None, &mut |w| warnings.push(w));
    assert_eq!(opts.temperature, Some(0.2));
    assert_eq!(warnings.len(), 1);
}

// ---------------------------------------------------------------------------
// 6. Embedding, STT, TTS
// ---------------------------------------------------------------------------
#[tokio::test]
async fn embedding_batching_and_providers() {
    assert!(!parse_texts("hello").unwrap().is_batch);
    assert_eq!(parse_texts(r#"["a","b"]"#).unwrap().texts, vec!["a", "b"]);
    assert!(parse_texts(r#"["a",""]"#).is_err());
    assert!(parse_texts(r#"["a",42]"#).is_err());
    let many_100: Vec<String> = (0..100).map(|i| format!("t{i}")).collect();
    assert_eq!(to_batches("cohere", &many_100).len(), 2);
    let many_2050: Vec<String> = (0..2050).map(|i| format!("t{i}")).collect();
    assert_eq!(to_batches("openai", &many_2050).len(), 2);

    // OpenAI single + 429 + 500 + 2050 batching (0 internal retries)
    let oa = load_case("core.embedding.json", "openai_single");
    let srv_oa = spawn_mock(answers_from_case(&oa)).await;
    let ctx_oa = make_ctx(&[("https://api.openai.com", &srv_oa.origin)]);
    let res = embed_openai(&ctx_oa, "text-embedding-3-small", &["hi".into()], None, "inv-oa-emb-0001", None)
        .await
        .unwrap();
    assert_eq!(res.vectors.len(), 1);
    assert_eq!(ctx_oa.witness.snapshot().len(), 1);
    assert_all_post(&srv_oa);

    for (name, expected_code) in [
        ("openai_429", "LLM_RATE_LIMITED"),
        ("openai_500", "LLM_PROVIDER_ERROR"),
    ] {
        let c = load_case("core.embedding.json", name);
        let srv = spawn_mock(answers_from_case(&c)).await;
        let err = embed_openai(
            &make_ctx(&[("https://api.openai.com", &srv.origin)]),
            "text-embedding-3-small",
            &["hi".into()],
            None,
            "inv-oa-emb-0001",
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, expected_code, "case {name}");
        assert_eq!(srv.seen.lock().unwrap().len(), 1, "case {name}");
    }

    let oa_2050 = load_case("core.embedding.json", "openai_over_batch_limit_2050");
    let srv_2050 = spawn_mock(answers_from_case(&oa_2050)).await;
    let ctx_2050 = make_ctx(&[("https://api.openai.com", &srv_2050.origin)]);
    for batch in to_batches("openai", &many_2050) {
        let _ = embed_openai(&ctx_2050, "text-embedding-3-small", &batch, None, "inv-oa-emb-0001", None)
            .await
            .unwrap();
    }
    assert_eq!(srv_2050.seen.lock().unwrap().len(), 2);

    // Cohere rejects dimensions
    let err = embed_cohere(&ctx_oa, "embed-english-v3.0", &["hi".into()], Some(256), "inv-coh-0001", None, None)
        .await
        .unwrap_err();
    assert!(err.message.contains("dimensions"));

    // Cohere query + 100 batching
    let coh = load_case("core.embedding.json", "cohere_query");
    let srv_coh = spawn_mock(answers_from_case(&coh)).await;
    let ctx_coh = make_ctx(&[("https://api.cohere.com", &srv_coh.origin)]);
    let res_c = embed_cohere(&ctx_coh, "embed-english-v3.0", &["q".into()], None, "inv-coh-0001", Some("search_query"), None)
        .await
        .unwrap();
    assert_eq!(res_c.vectors.len(), 1);
    assert_eq!(first_req_json(&srv_coh, 0)["input_type"], "search_query");

    let coh_100 = load_case("core.embedding.json", "cohere_over_batch_limit_100");
    let srv_c100 = spawn_mock(answers_from_case(&coh_100)).await;
    let ctx_c100 = make_ctx(&[("https://api.cohere.com", &srv_c100.origin)]);
    for batch in to_batches("cohere", &many_100) {
        let _ = embed_cohere(&ctx_c100, "embed-english-v3.0", &batch, None, "inv-coh-0001", None, None)
            .await
            .unwrap();
    }
    assert_eq!(srv_c100.seen.lock().unwrap().len(), 2);

    // Ollama multi-text = 2 requests, 0 redirects
    let om = load_case("core.embedding.json", "ollama_multi_text");
    let srv_om = spawn_mock(answers_from_case(&om)).await;
    let ctx_om = make_ctx(&[("https://ollama.example.invalid", &srv_om.origin)]);
    let res_o = embed_ollama(&ctx_om, "nomic-embed-text", &["a".into(), "b".into()], Some("https://ollama.example.invalid"), None)
        .await
        .unwrap();
    assert_eq!(res_o.vectors.len(), 2);
    assert_eq!(srv_om.seen.lock().unwrap().len(), 2);
    assert_all_post(&srv_om);
}

#[tokio::test]
async fn stt_duration_and_providers() {
    // 1-second 8kHz mono 8-bit WAV
    let mut wav = Vec::new();
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&(36u32 + 8000).to_le_bytes());
    wav.extend_from_slice(b"WAVEfmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes());
    wav.extend_from_slice(&8000u32.to_le_bytes());
    wav.extend_from_slice(&8000u32.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes());
    wav.extend_from_slice(&8u16.to_le_bytes());
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&8000u32.to_le_bytes());
    wav.resize(wav.len() + 8000, 0);
    assert!((audio_duration_sec(&wav).unwrap() - 1.0).abs() < 1e-6);

    // OGG Opus: 2 pages, granule=48312, pre_skip=312 -> 1.0s
    let mut ogg = vec![0u8; 200];
    ogg[0..4].copy_from_slice(b"OggS");
    ogg[26] = 1;
    ogg[27] = 19;
    ogg[28..36].copy_from_slice(b"OpusHead");
    ogg[38..40].copy_from_slice(&312u16.to_le_bytes());
    ogg[64..68].copy_from_slice(b"OggS");
    ogg[70..78].copy_from_slice(&48_312i64.to_le_bytes());
    assert!((audio_duration_sec(&ogg).unwrap() - 1.0).abs() < 1e-6);

    // MP4 ftyp + moov + mvhd v0 (timescale=1000, duration=2000 -> 2.0s)
    let mut mp4 = Vec::new();
    mp4.extend_from_slice(&16u32.to_be_bytes());
    mp4.extend_from_slice(b"ftypisom");
    mp4.extend_from_slice(&[0; 4]);
    let mut mvhd = vec![0u8; 108];
    mvhd[0..4].copy_from_slice(&108u32.to_be_bytes());
    mvhd[4..8].copy_from_slice(b"mvhd");
    mvhd[20..24].copy_from_slice(&1000u32.to_be_bytes());
    mvhd[24..28].copy_from_slice(&2000u32.to_be_bytes());
    let moov_len = (8 + mvhd.len()) as u32;
    mp4.extend_from_slice(&moov_len.to_be_bytes());
    mp4.extend_from_slice(b"moov");
    mp4.extend_from_slice(&mvhd);
    mp4.resize(mp4.len() + 200, 0);
    assert!((audio_duration_sec(&mp4).unwrap() - 2.0).abs() < 1e-6);

    // WebM EBML header (0-byte body) + Segment + Info + Duration (float64 = 1500.0 ms -> 1.5s)
    let mut webm = vec![0x1a, 0x45, 0xdf, 0xa3, 0x80];
    webm.extend_from_slice(&[0x18, 0x53, 0x80, 0x67, 0xff]); // Segment (unknown size)
    webm.extend_from_slice(&[0x15, 0x49, 0xa9, 0x66, 0xff]); // Info (unknown size)
    webm.extend_from_slice(&[0x44, 0x89, 0x88]); // Duration, len 8
    webm.extend_from_slice(&1500.0f64.to_be_bytes());
    webm.resize(webm.len() + 200, 0);
    assert!((audio_duration_sec(&webm).unwrap() - 1.5).abs() < 1e-6);

    // MP3: 2 MPEG-1 Layer III frames @ 128 kbps, 44.1 kHz
    let frame_hdr: [u8; 4] = [0xff, 0xfb, 0x90, 0x00];
    let mut mp3 = Vec::new();
    for _ in 0..2 {
        mp3.extend_from_slice(&frame_hdr);
        mp3.resize(mp3.len() + 413, 0); // 417 bytes total per frame
    }
    assert!((audio_duration_sec(&mp3).unwrap() - (2.0 * 1152.0 / 44_100.0)).abs() < 1e-5);

    // Implausible duration rejected (tiny file claiming 10 hours)
    let mut bad_flac = vec![0u8; 42];
    bad_flac[0..4].copy_from_slice(b"fLaC");
    bad_flac[18..21].copy_from_slice(&[0x0A, 0xC4, 0x40]);
    bad_flac[22..26].copy_from_slice(&441_000_000u32.to_be_bytes());
    assert!(audio_duration_sec(&bad_flac).is_none());

    // OpenAI STT ordinary + duration_estimated fallback + 429 (0 retries, non-retryable)
    let oa = load_case("core.speech-to-text.json", "openai_whisper_ordinary");
    let srv_oa = spawn_mock(answers_from_case(&oa)).await;
    let ctx_oa = make_ctx(&[("https://api.openai.com", &srv_oa.origin)]);
    let r = transcribe_openai(&ctx_oa, "whisper-1", &wav, "audio/wav", Some("en"), None, "inv-oa-stt-0001", None)
        .await
        .unwrap();
    assert!(!r.text.is_empty());
    assert_eq!(ctx_oa.witness.snapshot().len(), 1);
    assert_all_post(&srv_oa);
    let req_body = String::from_utf8_lossy(&srv_oa.seen.lock().unwrap()[0].body).to_string();
    assert!(req_body.contains("name=\"model\""));
    assert!(req_body.contains("name=\"languages[]\""));

    let srv_est = spawn_mock(vec![MockReply::json(200, json!({"text": "ok"}))]).await;
    let r_est = transcribe_openai(
        &make_ctx(&[("https://api.openai.com", &srv_est.origin)]),
        "whisper-1",
        &[0u8; 1600],
        "audio/webm",
        None,
        None,
        "inv-oa-stt-0001",
        None,
    )
    .await
    .unwrap();
    assert!(r_est.duration_estimated);
    assert!((r_est.duration_sec - 0.1).abs() < 1e-6);

    let oa429 = load_case("core.speech-to-text.json", "openai_429");
    let srv_oa429 = spawn_mock(answers_from_case(&oa429)).await;
    let err_oa429 = transcribe_openai(
        &make_ctx(&[("https://api.openai.com", &srv_oa429.origin)]),
        "whisper-1",
        &wav,
        "audio/wav",
        None,
        None,
        "inv-oa-stt-0001",
        None,
    )
    .await
    .unwrap_err();
    assert!(!err_oa429.retryable);
    assert!(err_oa429.message.starts_with("OpenAI STT failed: 429"));
    assert_eq!(srv_oa429.seen.lock().unwrap().len(), 1);

    // Deepgram with detect_language=true + 500 (0 retries, non-retryable)
    let dg = load_case("core.speech-to-text.json", "deepgram_ordinary");
    let srv_dg = spawn_mock(answers_from_case(&dg)).await;
    let ctx_dg = make_ctx(&[("https://api.deepgram.com", &srv_dg.origin)]);
    let rd = transcribe_deepgram(&ctx_dg, "nova-2", &wav, "audio/wav", None, "inv-dg-0001", None)
        .await
        .unwrap();
    assert!(!rd.text.is_empty());
    assert_eq!(srv_dg.seen.lock().unwrap()[0].path_and_query, "/v1/listen?model=nova-2&detect_language=true");
    assert_eq!(srv_dg.seen.lock().unwrap()[0].headers.get("authorization").map(String::as_str), Some("Token inv-dg-0001"));
    assert_all_post(&srv_dg);

    let dg500 = load_case("core.speech-to-text.json", "deepgram_500");
    let srv_dg500 = spawn_mock(answers_from_case(&dg500)).await;
    let err_dg500 = transcribe_deepgram(
        &make_ctx(&[("https://api.deepgram.com", &srv_dg500.origin)]),
        "nova-2",
        &wav,
        "audio/wav",
        Some("en"),
        "inv-dg-0001",
        None,
    )
    .await
    .unwrap_err();
    assert!(!err_dg500.retryable);
    assert!(err_dg500.message.starts_with("Deepgram STT failed: 500"));
    assert_eq!(srv_dg500.seen.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn tts_providers_on_billed_and_assert_sound() {
    let billed = AtomicBool::new(false);
    let srv_oa = spawn_mock(vec![MockReply::text(200, "audio/mpeg", vec![0x49, 0x44, 0x33, 1, 2, 3])]).await;
    let ctx_oa = make_ctx(&[("https://api.openai.com", &srv_oa.origin)]);
    let audio = synthesize_openai(
        &ctx_oa,
        "tts-1",
        "alloy",
        "hello",
        "mp3",
        "inv-oa-tts-0001",
        None,
        None,
        Some(&|| billed.store(true, Ordering::SeqCst)),
    )
    .await
    .unwrap();
    assert_eq!(audio.len(), 6);
    assert!(billed.load(Ordering::SeqCst));
    assert_eq!(ctx_oa.witness.snapshot().len(), 1);
    assert_all_post(&srv_oa);

    // OpenAI TTS 429: 0 retries, non-retryable, on_billed NOT called
    let billed_429 = AtomicBool::new(false);
    let oa429 = load_case("core.text-to-speech.json", "openai_429");
    let srv_oa429 = spawn_mock(answers_from_case(&oa429)).await;
    let err_429 = synthesize_openai(
        &make_ctx(&[("https://api.openai.com", &srv_oa429.origin)]),
        "tts-1",
        "alloy",
        "hello",
        "mp3",
        "inv-oa-tts-0001",
        None,
        None,
        Some(&|| billed_429.store(true, Ordering::SeqCst)),
    )
    .await
    .unwrap_err();
    assert!(!err_429.retryable);
    assert!(!billed_429.load(Ordering::SeqCst));
    assert_eq!(srv_oa429.seen.lock().unwrap().len(), 1);

    // ElevenLabs rejects flac
    let err = synthesize_elevenlabs(&ctx_oa, "eleven_multilingual_v2", "voice-rec-1", "hi", "flac", "inv-el-0001", None, None, None)
        .await
        .unwrap_err();
    assert!(err.message.contains("flac"));

    // ElevenLabs 500: 0 retries, non-retryable, on_billed NOT called
    let billed_500 = AtomicBool::new(false);
    let el500 = load_case("core.text-to-speech.json", "elevenlabs_500");
    let srv_el500 = spawn_mock(answers_from_case(&el500)).await;
    let err_el500 = synthesize_elevenlabs(
        &make_ctx(&[("https://api.elevenlabs.io", &srv_el500.origin)]),
        "eleven_multilingual_v2",
        "voice-rec-1",
        "hi",
        "mp3",
        "inv-el-0001",
        None,
        None,
        Some(&|| billed_500.store(true, Ordering::SeqCst)),
    )
    .await
    .unwrap_err();
    assert!(!err_el500.retryable);
    assert!(!billed_500.load(Ordering::SeqCst));
    assert_eq!(srv_el500.seen.lock().unwrap().len(), 1);

    // ElevenLabs fires on_billed even when body is corrupt JSON (assert_sound rejects)
    let billed_el = AtomicBool::new(false);
    let srv_el = spawn_mock(vec![MockReply::text(200, "application/json", br#"{"oops":true}"#.to_vec())]).await;
    let ctx_el = make_ctx(&[("https://api.elevenlabs.io", &srv_el.origin)]);
    let err_el = synthesize_elevenlabs(
        &ctx_el,
        "eleven_multilingual_v2",
        "voice-rec-1",
        "hi",
        "mp3",
        "inv-el-0001",
        None,
        None,
        Some(&|| billed_el.store(true, Ordering::SeqCst)),
    )
    .await
    .unwrap_err();
    assert!(billed_el.load(Ordering::SeqCst));
    assert!(!err_el.retryable);
    assert_eq!(
        srv_el.seen.lock().unwrap()[0].path_and_query,
        "/v1/text-to-speech/voice-rec-1?output_format=mp3_44100_128"
    );
    assert_eq!(
        srv_el.seen.lock().unwrap()[0].headers.get("xi-api-key").map(String::as_str),
        Some("inv-el-0001")
    );
    assert_all_post(&srv_el);
}

// ---------------------------------------------------------------------------
// 7. model_params, strict_schema, cancellation, and security invariants
// ---------------------------------------------------------------------------
#[test]
fn model_params_and_strict_schema_matrix() {
    assert!(is_openai_reasoning_model("gpt-5"));
    assert!(is_openai_reasoning_model("o3-mini"));
    assert!(!is_openai_reasoning_model("gpt-4o-mini"));
    assert!(is_claude_opus_45("claude-opus-4-5-20251101"));
    assert!(thinks_by_default("claude-opus-5-0"));
    assert!(!thinks_by_default("claude-opus-4-6"));
    assert!(rejects_temperature("gpt-5", "openai"));
    assert!(rejects_forced_tool_choice("claude-opus-5-5"));
    assert!(!rejects_forced_tool_choice("claude-haiku-5-5"));
    assert!(rejects_forced_tool_choice("claude-mythos-5-1"));
    assert!(!rejects_forced_tool_choice("claude-opus-4-6"));
    assert_eq!(claude_effort("claude-opus-4-6", Some(Effort::Max)), Some(Effort::Max));
    assert_eq!(openai_effort("gpt-5", Some(Effort::Max), OpenAiApi::Chat), Some(Effort::High));

    let fmt = extraction_format(&invoice_schema(), "openai", "gpt-4o-mini");
    let wire = fmt.to_json_schema_wire();
    assert_eq!(wire["strict"], true);
    assert!(wire["schema"].is_object());
    assert_eq!(fmt.restore(json!({"id": "INV-1", "total": 9.5})), json!({"id": "INV-1", "total": 9.5}));
}

#[tokio::test]
async fn security_headers_redaction_redirect_strip_abort_and_no_images() {
    assert!(key_for_header("OpenAI", "sk-bad\r\nX-Injected: 1").is_err());
    assert!(key_for_header("OpenAI", "sk-good-123456").is_ok());
    assert!(!hide_secrets("err sk-super-secret-value-99", &["sk-super-secret-value-99"]).contains("sk-super-secret-value-99"));

    // Non-retryable 401 never retried
    let srv_401 = spawn_mock(vec![MockReply::json(401, json!({"error": {"message": "bad key inv-secret-401-key"}}))]).await;
    let ctx_401 = make_ctx(&[("https://api.openai.com", &srv_401.origin)]);
    let c = OpenAiClient::new("gpt-4o-mini", "inv-secret-401-key", OpenAiClientConfig::default(), ctx_401);
    let err = c.chat(&[ModelMessage::user("hi")], &[], &ModelChatOptions::default()).await.unwrap_err();
    assert_eq!(err.code, "LLM_AUTH_FAILED");
    assert!(!err.retryable);
    assert!(!err.message.contains("inv-secret-401-key"));
    assert_eq!(srv_401.seen.lock().unwrap().len(), 1);
    assert_all_post(&srv_401);

    // Pre-cancelled cancel_rx sends 0 requests and returns is_abort = true
    let srv_ab = spawn_mock(vec![MockReply::json(500, json!({"error": {"message": "should not reach"}}))]).await;
    let (_tx, rx) = tokio::sync::watch::channel(true);
    let ca = OpenAiClient::new(
        "gpt-4o-mini",
        "inv-abort-key",
        OpenAiClientConfig::default(),
        make_ctx(&[("https://api.openai.com", &srv_ab.origin)]),
    );
    let err_ab = ca
        .chat(
            &[ModelMessage::user("hi")],
            &[],
            &ModelChatOptions {
                cancel_rx: Some(rx),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(err_ab.is_abort);
    assert!(!err_ab.retryable);
    assert_eq!(srv_ab.seen.lock().unwrap().len(), 0);

    // Cross-origin redirect strips Authorization header
    let srv_target = spawn_mock(vec![MockReply::json(
        200,
        json!({"choices": [{"message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}]}),
    )])
    .await;
    let srv_redir = spawn_mock(vec![MockReply {
        status: 302,
        headers: vec![("location".to_string(), format!("{}/v1/chat/completions", srv_target.origin))],
        body: Vec::new(),
    }])
    .await;
    let ctx_r = make_ctx(&[("https://api.openai.com", &srv_redir.origin)]);
    let cr = OpenAiClient::new("gpt-4o-mini", "inv-redir-secret-key", OpenAiClientConfig::default(), ctx_r);
    let _ = cr.chat(&[ModelMessage::user("hi")], &[], &ModelChatOptions::default()).await;
    let target_seen = srv_target.seen.lock().unwrap();
    if !target_seen.is_empty() {
        assert!(!target_seen[0].headers.contains_key("authorization"));
    }

    // assert_no_images rejects without sending HTTP
    let img_msg = ModelMessage {
        role: ModelRole::User,
        text: Some("look".to_string()),
        images: Some(vec![ModelImagePart {
            mime_type: "image/png".to_string(),
            data: Some("AAAA".to_string()),
            url: None,
        }]),
        tool_calls: None,
        provider_content: None,
        tool_call_id: None,
        tool_name: None,
        tool_result: None,
        is_error: None,
    };
    let err_img = assert_no_images(&[img_msg], "mistral").unwrap_err();
    assert_eq!(err_img.code, LLM_IMAGES_UNSUPPORTED);
}

#[tokio::test]
async fn job35_vertex_places_and_old_keys() {
    let answer = json!({"candidates": [{"content": {"role": "model", "parts": [{"text": "Hello"}]}, "finishReason": "STOP"}]});
    for (place, host) in [("global", "aiplatform.googleapis.com"), ("us", "aiplatform.us.rep.googleapis.com"), ("eu", "aiplatform.eu.rep.googleapis.com"), ("europe-west1", "europe-west1-aiplatform.googleapis.com")] {
        let token = spawn_mock(vec![MockReply::json(200, json!({"access_token": "tok", "expires_in": 3600}))]).await;
        let vertex = spawn_mock(vec![MockReply::json(200, answer.clone())]).await;
        let mut ctx = make_ctx(&[("https://oauth2.googleapis.com", &token.origin), (&format!("https://{host}"), &vertex.origin)]);
        // Any other address would be an error.
        ctx.opts.test_block_unrewritten_origins = true;
        let key = json!({"type": "service_account", "client_email": "a@b", "private_key": load_test_rsa_pkcs8(), "token_uri": "https://accounts.google.com/o/oauth2/token"});
        let client = VertexAiClient::new("gemini-3-pro", "project", place, &key.to_string(), None, None, ctx).unwrap();
        let messages = [serde_json::from_value::<ModelMessage>(json!({"role": "user", "text": "Hi"})).unwrap()];
        let reply = client.chat(&messages, &[], &ModelChatOptions::default()).await.unwrap();
        assert_eq!(reply.text.as_deref(), Some("Hello"), "{place}");
        assert_eq!(vertex.seen.lock().unwrap()[0].path_and_query, format!("/v1/projects/project/locations/{place}/publishers/google/models/gemini-3-pro:generateContent"));
    }
}
