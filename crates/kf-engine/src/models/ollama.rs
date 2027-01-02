use std::collections::HashMap;

use async_trait::async_trait;
use bytes::Bytes;
use serde_json::{json, Map, Value};

use crate::http_guard::{parse_retry_after_ms, HttpGuardError};
use crate::models::http_common::{is_lost_connection, not_an_answer_of, ModelHttpContext};
use crate::models::turn_guards::assert_no_images;
use crate::models::types::{
    ModelChatOptions, ModelClient, ModelClientError, ModelExtractResponse, ModelMessage,
    ModelResponse, ModelRole, ModelToolCall, ModelUsage, StopReason, ToolDef,
};

pub const DEFAULT_OLLAMA_BASE_URL: &str = "http://localhost:11434";

pub struct OllamaClient {
    model: String,
    base_url: String,
    default_temperature: Option<f64>,
    default_max_tokens: Option<u32>,
    http: ModelHttpContext,
}

impl OllamaClient {
    pub fn new(
        model: impl Into<String>,
        base_url: impl Into<String>,
        temperature: Option<f64>,
        max_tokens: Option<u32>,
        http: ModelHttpContext,
    ) -> Self {
        Self {
            model: model.into(),
            base_url: base_url.into().trim_end_matches('/').to_string(),
            default_temperature: temperature,
            default_max_tokens: max_tokens,
            http,
        }
    }

    async fn post_chat(&self, body_val: &Value, opts: &ModelChatOptions) -> Result<Value, ModelClientError> {
        let url = format!("{}/api/chat", self.base_url);
        let mut headers = HashMap::new();
        headers.insert("content-type".to_string(), "application/json".to_string());
        let body_bytes = Bytes::from(serde_json::to_vec(body_val).map_err(|e| {
            ModelClientError::new(format!("Failed to serialize Ollama request: {e}"), "ollama", None)
        })?);
        // max_redirects = 0 mirrors `redirect: 'manual'` in ollama.client.ts / ollamaReply.ts
        let resp = self
            .http
            .send_once(
                &url,
                "POST",
                headers,
                Some(body_bytes),
                HashMap::new(),
                opts.cancel_rx.clone(),
                Some(0),
            )
            .await
            .map_err(|e| match e {
                HttpGuardError::Cancelled => ModelClientError::abort("ollama", "Aborted", None),
                HttpGuardError::TooManyRedirects(_) => ModelClientError::new(
                    "Ollama API error: the server redirects to another address. Enter the final address as Base URL.",
                    "ollama",
                    None,
                ),
                other => {
                    let retryable = is_lost_connection(&other);
                    ModelClientError::new(other.to_string(), "ollama", None).with_retryable(retryable)
                }
            })?;

        if (300..400).contains(&resp.status) {
            return Err(ModelClientError::new(
                format!(
                    "Ollama API error {}: the server redirects to another address. Enter the final address as Base URL.",
                    resp.status
                ),
                "ollama",
                Some(resp.status),
            ));
        }
        if !(200..300).contains(&resp.status) {
            let text: String = String::from_utf8_lossy(&resp.body).chars().take(1_000).collect();
            let ra = parse_retry_after_ms(&resp.headers);
            return Err(
                ModelClientError::new(format!("Ollama API error {}: {text}", resp.status), "ollama", Some(resp.status))
                    .with_retry_after_ms(ra),
            );
        }
        let data: Value = serde_json::from_slice(&resp.body)
            .map_err(|e| ModelClientError::new(format!("Ollama returned invalid JSON: {e}"), "ollama", None))?;
        if !data["message"].is_object() {
            return Err(not_an_answer_of("Ollama", "ollama", Default::default()));
        }
        Ok(data)
    }
}

fn to_ollama_messages(messages: &[ModelMessage]) -> Vec<Value> {
    let mut out = Vec::new();
    for m in messages {
        match m.role {
            ModelRole::System => {
                out.push(json!({ "role": "system", "content": m.text.as_deref().unwrap_or("") }));
            }
            ModelRole::User => {
                out.push(json!({ "role": "user", "content": m.text.as_deref().unwrap_or("") }));
            }
            ModelRole::Assistant => {
                let mut msg = Map::new();
                msg.insert("role".to_string(), Value::String("assistant".to_string()));
                msg.insert("content".to_string(), Value::String(m.text.clone().unwrap_or_default()));
                if let Some(tcs) = &m.tool_calls {
                    if !tcs.is_empty() {
                        let wire: Vec<Value> = tcs
                            .iter()
                            .map(|tc| {
                                json!({
                                    "function": {
                                        "name": tc.name,
                                        "arguments": tc.input,
                                    }
                                })
                            })
                            .collect();
                        msg.insert("tool_calls".to_string(), Value::Array(wire));
                    }
                }
                out.push(Value::Object(msg));
            }
            ModelRole::Tool => {
                let content = match &m.tool_result {
                    Some(Value::String(s)) => s.clone(),
                    Some(v) => serde_json::to_string(v).unwrap_or_default(),
                    None => String::new(),
                };
                out.push(json!({ "role": "tool", "content": content }));
            }
        }
    }
    out
}

#[async_trait]
impl ModelClient for OllamaClient {
    fn provider(&self) -> &str {
        "ollama"
    }

    fn model(&self) -> &str {
        &self.model
    }

    fn default_temperature(&self) -> Option<f64> {
        self.default_temperature
    }

    fn default_max_tokens(&self) -> Option<u32> {
        self.default_max_tokens
    }

    async fn chat(
        &self,
        messages: &[ModelMessage],
        tools: &[ToolDef],
        opts: &ModelChatOptions,
    ) -> Result<ModelResponse, ModelClientError> {
        assert_no_images(messages, "ollama")?;
        let mut body = Map::new();
        body.insert("model".to_string(), Value::String(self.model.clone()));
        body.insert("messages".to_string(), Value::Array(to_ollama_messages(messages)));
        body.insert("stream".to_string(), Value::Bool(false));
        if !tools.is_empty() {
            let wire_tools: Vec<Value> = tools
                .iter()
                .map(|t| {
                    json!({
                        "type": "function",
                        "function": {
                            "name": t.name,
                            "description": t.description,
                            "parameters": t.input_schema,
                        }
                    })
                })
                .collect();
            body.insert("tools".to_string(), Value::Array(wire_tools));
        }
        let mut options = Map::new();
        if let Some(t) = opts.temperature.or(self.default_temperature) {
            options.insert("temperature".to_string(), json!(t));
        }
        if let Some(mt) = opts.max_tokens.or(self.default_max_tokens) {
            options.insert("num_predict".to_string(), Value::from(mt));
        }
        if !options.is_empty() {
            body.insert("options".to_string(), Value::Object(options));
        }

        let data = self.post_chat(&Value::Object(body), opts).await?;
        let raw_calls = data
            .pointer("/message/tool_calls")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let tool_calls: Vec<ModelToolCall> = raw_calls
            .iter()
            .enumerate()
            .map(|(i, tc)| {
                let name = tc.pointer("/function/name").and_then(|v| v.as_str()).unwrap_or("");
                let input = tc
                    .pointer("/function/arguments")
                    .and_then(|v| v.as_object())
                    .cloned()
                    .unwrap_or_default();
                ModelToolCall {
                    id: format!("ollama-{name}-{i}"),
                    name: name.to_string(),
                    input,
                }
            })
            .collect();
        let text = data
            .pointer("/message/content")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        let done_reason = data.get("done_reason").and_then(|v| v.as_str()).unwrap_or("stop");
        let stop_reason = if done_reason == "tool_calls" || !tool_calls.is_empty() {
            StopReason::ToolUse
        } else if done_reason == "length" {
            StopReason::MaxTokens
        } else {
            StopReason::Stop
        };
        let usage = ModelUsage {
            input_tokens: data.get("prompt_eval_count").and_then(|v| v.as_u64()).unwrap_or(0),
            output_tokens: data.get("eval_count").and_then(|v| v.as_u64()).unwrap_or(0),
            ..Default::default()
        };
        Ok(ModelResponse {
            text,
            tool_calls,
            usage,
            stop_reason,
            provider_content: None,
            failed_calls: Vec::new(),
        })
    }

    async fn extract_json(
        &self,
        messages: &[ModelMessage],
        schema: &Value,
        opts: &ModelChatOptions,
    ) -> Result<ModelExtractResponse, ModelClientError> {
        assert_no_images(messages, "ollama")?;
        let mut options = Map::new();
        options.insert("temperature".to_string(), json!(opts.temperature.unwrap_or(0.0)));
        if let Some(mt) = opts.max_tokens.or(self.default_max_tokens) {
            options.insert("num_predict".to_string(), Value::from(mt));
        }
        let body = json!({
            "model": self.model,
            "messages": to_ollama_messages(messages),
            "stream": false,
            "format": schema,
            "options": Value::Object(options),
        });
        let data = self.post_chat(&body, opts).await?;
        let content = data.pointer("/message/content").and_then(|v| v.as_str()).unwrap_or("");
        if content.is_empty() {
            return Err(ModelClientError::new("Ollama extractJson returned empty content", "ollama", None));
        }
        let parsed: Value = serde_json::from_str(content).map_err(|e| {
            ModelClientError::new(
                format!("Ollama extractJson: failed to parse content as JSON: {e}"),
                "ollama",
                None,
            )
        })?;
        let stop_reason = if data.get("done_reason").and_then(|v| v.as_str()) == Some("length") {
            StopReason::MaxTokens
        } else {
            StopReason::EndTurn
        };
        let usage = ModelUsage {
            input_tokens: data.get("prompt_eval_count").and_then(|v| v.as_u64()).unwrap_or(0),
            output_tokens: data.get("eval_count").and_then(|v| v.as_u64()).unwrap_or(0),
            ..Default::default()
        };
        Ok(ModelExtractResponse {
            data: parsed,
            usage,
            stop_reason,
            failed_calls: Vec::new(),
        })
    }
}
