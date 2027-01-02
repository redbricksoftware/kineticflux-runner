//! How many tokens came from the cache, as each vendor of language models writes it, and that none counts twice.

use kf_engine::http_guard::{EffectWitness, HttpGuardOptions};
use kf_engine::models::bedrock::BedrockClient;
use kf_engine::models::google_genai::GeminiClient;
use kf_engine::models::http_common::ModelHttpContext;
use kf_engine::models::mistral::MistralClient;
use kf_engine::models::openai::{OpenAiClient, OpenAiClientConfig};
use kf_engine::models::{AnthropicClient, ModelChatOptions, ModelClient, ModelMessage, ToolDef};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn usage(vendor: &str, answer: Value) -> Value {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let _ = stream.read(&mut vec![0; 65536]).await;
        let body = answer.to_string();
        stream.write_all(format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nconnection: close\r\ncontent-length: {}\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    });
    let hosts = ["api.anthropic.com", "api.openai.com", "api.mistral.ai", "generativelanguage.googleapis.com", "bedrock-runtime.us-east-1.amazonaws.com"];
    let opts = HttpGuardOptions {
        allow_private_ips: true,
        allow_insecure_http: true,
        test_origin_rewrites: hosts.into_iter().map(|host| (format!("https://{host}"), origin.clone())).collect(),
        ..Default::default()
    };
    let http = ModelHttpContext::from_guard(opts, EffectWitness::default());
    let client: Box<dyn ModelClient> = match vendor {
        "anthropic" => Box::new(AnthropicClient::new("claude-sonnet-5-6", "k", None, None, None, http)),
        "openai" => Box::new(OpenAiClient::new("gpt-4o", "k", OpenAiClientConfig::default(), http)),
        "openai responses" => Box::new(OpenAiClient::new("gpt-5", "k", OpenAiClientConfig::default(), http)),
        "mistral" => Box::new(MistralClient::new("mistral-large-latest", "k", None, None, http)),
        "gemini" => Box::new(GeminiClient::new("gemini-3-pro", "k", None, None, http)),
        _ => Box::new(BedrockClient::new("anthropic.claude-sonnet-5-6", "id", "k", None, "us-east-1", None, None, None, http)),
    };
    let message: ModelMessage = serde_json::from_value(json!({ "role": "user", "text": "Hi" })).unwrap();
    let tools = if vendor == "openai responses" { vec![ToolDef { name: "look".into(), description: "Looks".into(), input_schema: json!({ "type": "object", "properties": {} }) }] } else { vec![] };
    let told = client.chat(&[message], &tools, &ModelChatOptions::default()).await.unwrap_or_else(|e| panic!("{vendor}: {}", e.message)).usage;
    json!([told.input_tokens, told.output_tokens, told.cache_read_tokens, told.cache_creation_tokens])
}

#[tokio::test]
async fn each_vendor_tells_the_cache_apart() {
    let chat = |usage: Value| json!({ "id": "c", "object": "chat.completion", "created": 1, "model": "m", "choices": [{ "index": 0, "message": { "role": "assistant", "content": "Hello" }, "finish_reason": "stop" }], "usage": usage });
    let gemini = |usage: Value| json!({ "candidates": [{ "content": { "role": "model", "parts": [{ "text": "Hello" }] }, "finishReason": "STOP" }], "usageMetadata": usage });
    let bedrock = |usage: Value| json!({ "output": { "message": { "role": "assistant", "content": [{ "text": "Hello" }] } }, "stopReason": "end_turn", "usage": usage });
    let cases = [
        ("anthropic", json!({ "content": [{ "type": "text", "text": "Hello" }], "stop_reason": "end_turn", "usage": { "input_tokens": 40, "output_tokens": 7, "cache_read_input_tokens": 50, "cache_creation_input_tokens": 10 } }), json!([40, 7, 50, 10])),
        ("openai", chat(json!({ "prompt_tokens": 100, "completion_tokens": 7, "prompt_tokens_details": { "cached_tokens": 50, "cache_write_tokens": 10 } })), json!([40, 7, 50, 10])),
        ("openai", chat(json!({ "prompt_tokens": 100, "completion_tokens": 7, "prompt_tokens_details": { "cached_tokens": 0 } })), json!([100, 7, null, null])),
        ("openai responses", json!({ "status": "completed", "output": [{ "type": "message", "content": [{ "type": "output_text", "text": "Hello" }] }], "output_text": "Hello", "usage": { "input_tokens": 100, "output_tokens": 7, "input_tokens_details": { "cached_tokens": 60 } } }), json!([40, 7, 60, null])),
        ("mistral", chat(json!({ "prompt_tokens": 100, "completion_tokens": 7, "prompt_tokens_details": { "cached_tokens": 60 } })), json!([40, 7, 60, null])),
        ("gemini", gemini(json!({ "promptTokenCount": 100, "candidatesTokenCount": 5, "thoughtsTokenCount": 2, "cachedContentTokenCount": 60 })), json!([40, 7, 60, null])),
        // AWS leaves the cache out of the input.
        ("bedrock", bedrock(json!({ "inputTokens": 40, "outputTokens": 7, "cacheReadInputTokens": 50, "cacheWriteInputTokens": 10 })), json!([40, 7, 50, 10])),
    ];
    for (vendor, answer, wanted) in cases {
        assert_eq!(usage(vendor, answer.clone()).await, wanted, "{vendor}: {answer}");
    }
}
