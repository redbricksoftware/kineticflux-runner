//! Job 35, points 4 and 6: what the clients of the language models make of errors, lost connections and answers that are none, and how
//! often they ask. Each case goes to the real client of the Node runner too.

use std::io::Write as _;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use kf_engine::http_guard::{EffectWitness, HttpGuardOptions};
use kf_engine::models::embedding::{embed_cohere, embed_ollama, embed_openai};
use kf_engine::models::google_genai::GeminiClient;
use kf_engine::models::http_common::ModelHttpContext;
use kf_engine::models::mistral::MistralClient;
use kf_engine::models::ollama::OllamaClient;
use kf_engine::models::openai::{OpenAiClient, OpenAiClientConfig};
use kf_engine::models::{AnthropicClient, ModelChatOptions, ModelClient, ModelMessage, ToolDef};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

/// Gives the answers one after the other, and counts.
async fn serve(script: Vec<Value>) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let count = Arc::new(AtomicUsize::new(0));
    let counted = count.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let mut stream = BufReader::new(stream);
            let (mut line, mut length) = (String::new(), 0);
            while stream.read_line(&mut line).await.is_ok_and(|read| read > 2) {
                if let Some(text) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = text.trim().parse().unwrap();
                }
                line.clear();
            }
            stream.read_exact(&mut vec![0; length]).await.unwrap();
            let at = counted.fetch_add(1, Ordering::SeqCst);
            let answer = script.get(at).cloned().unwrap_or(json!([418, {}, "one too many"]));
            if answer == "CLOSE" {
                continue;
            }
            if answer == "HALF" {
                stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 100\r\n\r\n{\"id\"").await.unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                continue;
            }
            let body = answer[2].as_str().map_or_else(|| answer[2].to_string(), String::from);
            let mut head = format!("HTTP/1.1 {} X\r\ncontent-type: application/json\r\nconnection: close\r\ncontent-length: {}\r\n", answer[0], body.len());
            for (name, value) in answer[1].as_object().unwrap() {
                head += &format!("{name}: {}\r\n", value.as_str().unwrap());
            }
            stream.write_all(format!("{head}\r\n{body}").as_bytes()).await.unwrap();
        }
    });
    (origin, count)
}

async fn rust(case: &Value) -> Value {
    let (origin, count) = serve(case["script"].as_array().unwrap().clone()).await;
    let mut opts = HttpGuardOptions { allow_private_ips: true, allow_insecure_http: true, ..Default::default() };
    for host in ["api.anthropic.com", "api.openai.com", "api.mistral.ai", "generativelanguage.googleapis.com", "api.cohere.com", "api.cohere.ai"] {
        opts.test_origin_rewrites.insert(format!("https://{host}"), origin.clone());
    }
    let http = ModelHttpContext::from_guard(opts, EffectWitness::default());
    let model = case["model"].as_str().unwrap();
    if case["call"] == "embed" {
        let http = http.for_long_answers();
        let texts = ["Hi".to_string()];
        let result = match case["provider"].as_str().unwrap() {
            "openai" => embed_openai(&http, model, &texts, None, "sk-invented-000", None).await,
            "cohere" => embed_cohere(&http, model, &texts, None, "invented-000", None, None).await,
            _ => embed_ollama(&http, model, &texts, Some(&origin), None).await,
        };
        let mut told = result.map_or_else(|error| json!({"error": error.message, "status": error.status_code, "retryable": error.retryable, "retryAfterMs": error.retry_after_ms}), |answer| json!({"text": json!(answer.vectors).to_string(), "calls": 0}));
        told["requests"] = json!(count.load(Ordering::SeqCst));
        return told;
    }
    let client: Box<dyn ModelClient> = match case["provider"].as_str().unwrap() {
        "anthropic" => Box::new(AnthropicClient::new(model, "sk-ant-invented-000", None, None, None, http)),
        "openai" => Box::new(OpenAiClient::new(model, "sk-invented-000", OpenAiClientConfig::default(), http)),
        "mistral" => Box::new(MistralClient::new(model, "invented-000", None, None, http)),
        "gemini" => Box::new(GeminiClient::new(model, "invented-000", None, None, http)),
        _ => Box::new(OllamaClient::new(model, origin.clone(), None, None, http)),
    };
    let messages = [serde_json::from_value::<ModelMessage>(json!({"role": "user", "text": "Hi"})).unwrap()];
    let tool: ToolDef = ToolDef { name: "look".into(), description: "Looks".into(), input_schema: json!({"type": "object", "properties": {}}) };
    let opts = ModelChatOptions::default();
    let result = if case["call"] == "extract" {
        let schema = json!({"type": "object", "properties": {"a": {"type": "number"}}, "required": ["a"], "additionalProperties": false});
        client.extract_json(&messages, &schema, &opts).await.map(|answer| json!({"text": answer.data.to_string(), "calls": 0}))
    } else {
        let tools = if case["call"] == "tools" { vec![tool] } else { vec![] };
        client.chat(&messages, &tools, &opts).await.map(|answer| json!({"text": answer.text, "calls": answer.tool_calls.len()}))
    };
    let mut told = result.unwrap_or_else(|error| json!({"error": error.message, "status": error.status_code, "retryable": error.retryable, "retryAfterMs": error.retry_after_ms}));
    told["requests"] = json!(count.load(Ordering::SeqCst));
    told
}

#[tokio::test]
async fn job35_errors_lost_connections_and_strange_answers_as_in_node() {
    let clients = [("anthropic", "claude-sonnet-5-6", "chat"), ("anthropic", "claude-sonnet-5-6", "extract"), ("openai", "gpt-4o", "chat"), ("openai", "gpt-4o", "extract"), ("openai", "gpt-5", "tools"), ("mistral", "mistral-large-latest", "chat"), ("gemini", "gemini-3-pro", "chat"), ("ollama", "llama3", "chat"), ("ollama", "llama3", "extract"), ("openai", "text-embedding-3-small", "embed"), ("cohere", "embed-english-v3.0", "embed"), ("ollama", "nomic", "embed")];
    let good = |provider: &str, call: &str| match (provider, call) {
        ("openai", "embed") => json!({"data": [{"index": 0, "embedding": [0.5, 1.5]}], "usage": {"prompt_tokens": 1, "total_tokens": 1}}),
        ("cohere", _) => json!({"embeddings": [[0.5, 1.5]], "meta": {"billed_units": {"input_tokens": 1}}}),
        ("ollama", "embed") => json!({"embedding": [0.5, 1.5]}),
        ("anthropic", "extract") => json!({"content": [{"type": "text", "text": "{\"a\":1}"}, {"type": "tool_use", "id": "t", "name": "extract", "input": {"a": 1}}], "stop_reason": "end_turn", "usage": {"input_tokens": 1, "output_tokens": 1}}),
        ("anthropic", _) => json!({"content": [{"type": "text", "text": "Hello"}], "stop_reason": "end_turn", "usage": {"input_tokens": 1, "output_tokens": 1}}),
        ("openai", "tools") => json!({"status": "completed", "output_text": "Hello", "output": [{"type": "message", "content": [{"type": "output_text", "text": "Hello"}]}], "usage": {"input_tokens": 1, "output_tokens": 1}}),
        ("gemini", _) => json!({"candidates": [{"content": {"role": "model", "parts": [{"text": "Hello"}]}, "finishReason": "STOP"}]}),
        ("ollama", "extract") => json!({"message": {"role": "assistant", "content": "{\"a\":1}"}, "done_reason": "stop"}),
        ("ollama", _) => json!({"message": {"role": "assistant", "content": "Hello"}, "done_reason": "stop"}),
        (_, "extract") => json!({"id": "c", "object": "chat.completion", "created": 1, "model": "m", "choices": [{"index": 0, "message": {"role": "assistant", "content": "{\"a\":1}"}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}}),
        _ => json!({"id": "c", "object": "chat.completion", "created": 1, "model": "m", "choices": [{"index": 0, "message": {"role": "assistant", "content": "Hello"}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}}),
    };
    let error = json!({"error": {"message": "not now", "type": "x"}, "message": "not now"});
    let mut cases = Vec::new();
    for (provider, model, call) in clients {
        let good = json!([200, {}, good(provider, call)]);
        let mut add = |script: Value| cases.push(json!({"provider": provider, "model": model, "call": call, "script": script}));
        add(json!([good]));
        for status in [400, 401, 404, 408, 409, 413, 422, 425, 429, 500, 501, 502, 503, 504, 520, 529] {
            add(json!([[status, {}, error], good]));
        }
        for status in [429, 500] {
            add(json!([[status, {}, error], [status, {}, error], good]));
            add(json!([[status, {"retry-after": "1"}, error], [status, {"retry-after": "2"}, error]]));
            add(json!([[status, {"x-should-retry": "false"}, error], good]));
            add(json!([[status, {"retry-after-ms": "1"}, error], good]));
        }
        add(json!([[400, {"x-should-retry": "true"}, error], good]));
        add(json!([[503, {}, "<html>gateway</html>"], good]));
        add(json!(["CLOSE", good]));
        add(json!(["CLOSE", "CLOSE", good]));
        add(json!(["HALF", good]));
        for body in [json!({}), json!({"status": "ok"}), json!([]), json!(null), json!("<html>login</html>"), json!("")] {
            add(json!([[200, {}, body], good]));
        }
    }
    let asked = serde_json::to_vec(&cases).unwrap();
    let node = tokio::task::spawn_blocking(move || {
        let mut node = Command::new("node").env("NODE_ENV", "test").arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tools/model-answers.mjs")).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        node.stdin.take().unwrap().write_all(&asked).unwrap();
        serde_json::from_slice::<Vec<Value>>(&node.wait_with_output().unwrap().stdout).unwrap()
    })
    .await
    .unwrap();
    assert_eq!(node.len(), cases.len());
    let (mut differences, mut answered, mut repeated) = (0, 0, 0);
    for (case, node) in cases.iter().zip(&node) {
        let rust = rust(case).await;
        answered += usize::from(rust.get("error").is_none());
        repeated += usize::from(rust["requests"] == 2);
        let first = &case["script"][0];
        // Wanted: an error where Cohere's answer has no numbers (Node goes on without), another attempt where only half of the answer came, the hint of Gemini for the wait, and the status of its proxy.
        let wanted = case["provider"] == "cohere" && first[0] == 200 && rust.get("error").is_some() && node.get("text").is_none()
            || first == "HALF" && rust["requests"] == 2 && rust.get("error").is_none()
            || case["provider"] == "gemini" && first[0].as_u64() >= Some(400) && rust["status"] == first[0] && rust["retryable"] == true;
        if wanted {
            continue;
        }
        // The words of a lost connection and of an answer that is none are our own, and the latter has no status.
        let mut node = node.clone();
        if node["status"] == 200 {
            node["status"] = Value::Null;
        }
        let same = ["requests", "status", "retryable", "retryAfterMs", "text", "calls"].iter().all(|name| rust[name] == node[name]) && rust.get("error").is_some() == node.get("error").is_some();
        if !same {
            differences += 1;
            println!("DIFF {} {} {}\n  node {node}\n  rust {rust}", case["provider"], case["call"], case["script"].as_array().unwrap()[0]);
        }
    }
    println!("{} cases, {answered} answered, {repeated} asked twice", cases.len());
    assert!(answered > 60 && repeated > 60);
    assert_eq!(differences, 0);
}
