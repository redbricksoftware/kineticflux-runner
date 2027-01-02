use std::collections::HashMap;

use async_trait::async_trait;
use bytes::Bytes;
use serde_json::{json, Map, Value};

use crate::models::http_common::{hide_secrets, hide_secrets_in_err, key_for_header, not_an_answer_of, ModelHttpContext};
use crate::models::turn_guards::{assert_answered, assert_no_images, truncated_error, AnswerSource};
use crate::models::types::{
    ModelChatOptions, ModelClient, ModelClientError, ModelExtractResponse, ModelMessage,
    ModelResponse, ModelRole, ModelToolCall, ModelUsage, ProviderContent, StopReason, ToolDef,
};

pub const MISTRAL_API_URL: &str = "https://api.mistral.ai/v1/chat/completions";

pub struct MistralClient {
    model: String,
    api_key: String,
    default_temperature: Option<f64>,
    default_max_tokens: Option<u32>,
    http: ModelHttpContext,
}

impl MistralClient {
    pub fn new(
        model: impl Into<String>,
        api_key: impl Into<String>,
        temperature: Option<f64>,
        max_tokens: Option<u32>,
        http: ModelHttpContext,
    ) -> Self {
        Self {
            model: model.into(),
            api_key: api_key.into(),
            default_temperature: temperature,
            default_max_tokens: max_tokens,
            http,
        }
    }

    async fn complete(&self, body_val: &Value, opts: &ModelChatOptions) -> Result<Value, ModelClientError> {
        let key = key_for_header("Mistral", &self.api_key)
            .map_err(|m| ModelClientError::new(m, "mistral", None))?;
        let auth = format!("Bearer {key}");
        let body_bytes = Bytes::from(serde_json::to_vec(body_val).map_err(|e| {
            ModelClientError::new(format!("Failed to serialize Mistral request: {e}"), "mistral", None)
        })?);
        let secrets = [self.api_key.as_str()];
        let resp = self
            .http
            .send_with_retry(
                "mistral",
                MISTRAL_API_URL,
                "POST",
                || {
                    let mut headers = HashMap::new();
                    headers.insert("accept".to_string(), "application/json".to_string());
                    headers.insert("authorization".to_string(), auth.clone());
                    headers.insert("content-type".to_string(), "application/json".to_string());
                    let mut cred_headers = HashMap::new();
                    cred_headers.insert("authorization".to_string(), auth.clone());
                    Ok((headers, Some(body_bytes.clone()), cred_headers))
                },
                self.http.max_retries,
                opts.cancel_rx.as_ref(),
                None,
                &secrets,
            )
            .await?;
        if !(200..300).contains(&resp.status) {
            let raw = String::from_utf8_lossy(&resp.body);
            let msg = hide_secrets(
                &format!("API error occurred: Status {}. Body: {}", resp.status, raw),
                &secrets,
            );
            let ra = crate::http_guard::parse_retry_after_ms(&resp.headers);
            return Err(ModelClientError::new(msg, "mistral", Some(resp.status)).with_retry_after_ms(ra));
        }
        serde_json::from_slice(&resp.body).map_err(|_| {
            hide_secrets_in_err(
                ModelClientError::new(
                    "The answer of Mistral could not be read: it is not what Mistral documents.",
                    "mistral",
                    None,
                ),
                &secrets,
            )
        })
    }
}

fn to_mistral_messages(messages: &[ModelMessage]) -> Vec<Value> {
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
                if let Some(pc) = &m.provider_content {
                    if pc.provider == "mistral" {
                        out.extend(pc.content.iter().cloned());
                        continue;
                    }
                }
                let mut msg = Map::new();
                msg.insert("role".to_string(), Value::String("assistant".to_string()));
                if let Some(t) = &m.text {
                    if !t.is_empty() {
                        msg.insert("content".to_string(), Value::String(t.clone()));
                    }
                }
                if let Some(tcs) = &m.tool_calls {
                    if !tcs.is_empty() {
                        let wire: Vec<Value> = tcs
                            .iter()
                            .map(|tc| {
                                json!({
                                    "id": tc.id,
                                    "type": "function",
                                    "index": 0,
                                    "function": {
                                        "name": tc.name,
                                        "arguments": serde_json::to_string(&tc.input).unwrap_or_else(|_| "{}".to_string()),
                                    }
                                })
                            })
                            .collect();
                        msg.insert("tool_calls".to_string(), Value::Array(wire));
                    }
                }
                msg.insert("prefix".to_string(), Value::Bool(false));
                out.push(Value::Object(msg));
            }
            ModelRole::Tool => {
                let content = match &m.tool_result {
                    Some(Value::String(s)) => s.clone(),
                    Some(v) => serde_json::to_string(v).unwrap_or_default(),
                    None => String::new(),
                };
                out.push(json!({
                    "role": "tool",
                    "tool_call_id": m.tool_call_id.as_deref().unwrap_or(""),
                    "content": content,
                }));
            }
        }
    }
    out
}

fn to_usage(resp: &Value) -> ModelUsage {
    ModelUsage::with_cache_inside_input(resp, "/usage/prompt_tokens", "/usage/completion_tokens", "/usage/prompt_tokens_details/cached_tokens", "/usage/prompt_tokens_details/cache_write_tokens")
}

fn text_of(content: Option<&Value>) -> Option<String> {
    match content {
        Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
        Some(Value::Array(chunks)) => {
            let joined: String = chunks
                .iter()
                .filter(|c| c.get("type").and_then(|v| v.as_str()) == Some("text"))
                .filter_map(|c| c.get("text").and_then(|v| v.as_str()))
                .collect();
            if joined.is_empty() { None } else { Some(joined) }
        }
        _ => None,
    }
}

#[async_trait]
impl ModelClient for MistralClient {
    fn provider(&self) -> &str {
        "mistral"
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
        assert_no_images(messages, "mistral")?;
        let mut body = Map::new();
        body.insert("model".to_string(), Value::String(self.model.clone()));
        body.insert("stream".to_string(), Value::Bool(false));
        body.insert("messages".to_string(), Value::Array(to_mistral_messages(messages)));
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
        if let Some(t) = opts.temperature.or(self.default_temperature) {
            body.insert("temperature".to_string(), json!(t));
        }
        if let Some(mt) = opts.max_tokens.or(self.default_max_tokens) {
            body.insert("max_tokens".to_string(), Value::from(mt));
        }

        let resp = self.complete(&Value::Object(body), opts).await?;
        let usage = to_usage(&resp);
        let source = AnswerSource {
            label: "Mistral",
            provider: "mistral",
            usage: usage.clone(),
        };
        if !resp["choices"].is_array() {
            return Err(not_an_answer_of("Mistral", "mistral", usage));
        }
        let Some(first) = resp.get("choices").and_then(|v| v.as_array()).and_then(|a| a.first()) else {
            return Err(
                ModelClientError::new("Mistral returned an empty choices array", "mistral", None)
                    .with_usage(usage),
            );
        };
        let message = first.get("message");
        let text = text_of(message.and_then(|m| m.get("content")));
        let finish_reason = first.get("finish_reason").and_then(|v| v.as_str()).unwrap_or("");
        if finish_reason == "error" {
            return Err(
                ModelClientError::new("Mistral stopped with an error before it finished the answer", "mistral", None)
                    .with_usage(usage),
            );
        }
        let truncated = matches!(finish_reason, "length" | "model_length");
        let raw_tcs = if truncated {
            Vec::new()
        } else {
            message
                .and_then(|m| m.get("tool_calls"))
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default()
        };
        let mut tool_calls = Vec::new();
        for tc in &raw_tcs {
            let name = tc.pointer("/function/name").and_then(|v| v.as_str()).unwrap_or("");
            let id = tc.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let input = match tc.pointer("/function/arguments") {
                Some(Value::String(s)) => serde_json::from_str::<Value>(s)
                    .map_err(|e| {
                        ModelClientError::new(
                            format!("Mistral tool-call arguments JSON.parse failed for \"{name}\": {e}"),
                            "mistral",
                            None,
                        )
                        .with_usage(usage.clone())
                    })?
                    .as_object()
                    .cloned()
                    .unwrap_or_default(),
                Some(Value::Object(map)) => map.clone(),
                _ => Map::new(),
            };
            tool_calls.push(ModelToolCall {
                id: id.to_string(),
                name: name.to_string(),
                input,
            });
        }

        let stop_reason = if finish_reason == "tool_calls" {
            StopReason::ToolUse
        } else if truncated {
            StopReason::MaxTokens
        } else {
            StopReason::Stop
        };
        assert_answered(text.as_deref(), &tool_calls, stop_reason, &source)?;

        let provider_content = if message.and_then(|m| m.get("content")).is_some_and(|v| v.is_array()) {
            let mut turn = Map::new();
            turn.insert("role".to_string(), Value::String("assistant".to_string()));
            turn.insert("content".to_string(), message.unwrap().get("content").unwrap().clone());
            if !tool_calls.is_empty() {
                turn.insert("tool_calls".to_string(), Value::Array(raw_tcs));
            }
            Some(ProviderContent {
                provider: "mistral".to_string(),
                content: vec![Value::Object(turn)],
                bound_to_history: false,
            })
        } else {
            None
        };

        Ok(ModelResponse {
            text,
            tool_calls,
            usage,
            stop_reason,
            provider_content,
            failed_calls: Vec::new(),
        })
    }

    async fn extract_json(
        &self,
        messages: &[ModelMessage],
        schema: &Value,
        opts: &ModelChatOptions,
    ) -> Result<ModelExtractResponse, ModelClientError> {
        assert_no_images(messages, "mistral")?;
        let mut body = Map::new();
        body.insert("model".to_string(), Value::String(self.model.clone()));
        body.insert("stream".to_string(), Value::Bool(false));
        body.insert("messages".to_string(), Value::Array(to_mistral_messages(messages)));
        body.insert(
            "tools".to_string(),
            json!([{
                "type": "function",
                "function": {
                    "name": "extract",
                    "description": "Return the extracted data as a JSON object matching the schema.",
                    "parameters": schema,
                }
            }]),
        );
        body.insert("tool_choice".to_string(), Value::String("any".to_string()));
        body.insert("temperature".to_string(), json!(opts.temperature.unwrap_or(0.0)));
        if let Some(mt) = opts.max_tokens.or(self.default_max_tokens) {
            body.insert("max_tokens".to_string(), Value::from(mt));
        }

        let resp = self.complete(&Value::Object(body), opts).await?;
        let usage = to_usage(&resp);
        let source = AnswerSource {
            label: "Mistral",
            provider: "mistral",
            usage: usage.clone(),
        };
        if !resp["choices"].is_array() {
            return Err(not_an_answer_of("Mistral", "mistral", usage));
        }
        let Some(first) = resp.get("choices").and_then(|v| v.as_array()).and_then(|a| a.first()) else {
            return Err(
                ModelClientError::new("Mistral extractJson returned empty choices array", "mistral", None)
                    .with_usage(usage),
            );
        };
        let finish_reason = first.get("finish_reason").and_then(|v| v.as_str()).unwrap_or("");
        let truncated = matches!(finish_reason, "length" | "model_length");
        let extract_call = first
            .pointer("/message/tool_calls")
            .and_then(|v| v.as_array())
            .and_then(|arr| {
                arr.iter()
                    .find(|tc| tc.pointer("/function/name").and_then(|v| v.as_str()) == Some("extract"))
            });
        let Some(call) = extract_call else {
            if truncated {
                return Err(truncated_error(&source));
            }
            return Err(
                ModelClientError::new("Mistral response had no tool call for \"extract\"", "mistral", None)
                    .with_usage(usage),
            );
        };
        let data = match call.pointer("/function/arguments") {
            Some(Value::String(s)) => serde_json::from_str::<Value>(s).map_err(|e| {
                if truncated {
                    truncated_error(&source)
                } else {
                    ModelClientError::new(
                        format!("Mistral extractJson: tool-call arguments JSON.parse failed: {e}"),
                        "mistral",
                        None,
                    )
                    .with_usage(usage.clone())
                }
            })?,
            Some(v) => v.clone(),
            None => Value::Null,
        };
        Ok(ModelExtractResponse {
            data,
            usage,
            stop_reason: if truncated { StopReason::MaxTokens } else { StopReason::EndTurn },
            failed_calls: Vec::new(),
        })
    }
}
