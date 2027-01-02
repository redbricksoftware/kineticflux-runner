use std::collections::HashMap;

use async_trait::async_trait;
use bytes::Bytes;
use serde_json::{json, Map, Value};

use crate::models::http_common::{hide_secrets, hide_secrets_in_err, key_for_header, not_an_answer_of, ModelHttpContext};
use crate::models::model_params::{
    claude_effort, rejects_forced_tool_choice, thinks_by_default, Effort,
    DEFAULT_CLAUDE_MAX_TOKENS, EXTRACT_TOOL_INSTRUCTION,
};
use crate::models::turn_guards::{
    assert_answered, assert_no_images, refusal_error, schema_not_met_error, truncated_error,
    AnswerSource,
};
use crate::models::types::{
    add_model_usage, is_billed, ModelChatOptions, ModelClient, ModelClientError,
    ModelExtractResponse, ModelMessage, ModelResponse, ModelRole, ModelToolCall, ModelUsage,
    ProviderContent, StopReason, ToolDef,
};

pub const ANTHROPIC_API_URL: &str = "https://api.anthropic.com/v1/messages";
pub const ANTHROPIC_VERSION: &str = "2026-10-21";

const BILLED_REFUSAL_CATEGORIES: &[&str] = &["bio", "frontier_llm", "reasoning_extraction"];

pub struct AnthropicClient {
    model: String,
    api_key: String,
    default_temperature: Option<f64>,
    default_max_tokens: Option<u32>,
    effort: Option<Effort>,
    http: ModelHttpContext,
}

impl AnthropicClient {
    pub fn new(
        model: impl Into<String>,
        api_key: impl Into<String>,
        temperature: Option<f64>,
        max_tokens: Option<u32>,
        reasoning_effort: Option<Effort>,
        http: ModelHttpContext,
    ) -> Self {
        let model = model.into();
        let effort = claude_effort(&model, reasoning_effort);
        Self {
            model,
            api_key: api_key.into(),
            default_temperature: temperature,
            default_max_tokens: max_tokens,
            effort,
            http,
        }
    }

    fn base_max_tokens(&self, opts: &ModelChatOptions) -> u32 {
        opts.max_tokens
            .or(self.default_max_tokens)
            .unwrap_or_else(|| if thinks_by_default(&self.model) { DEFAULT_CLAUDE_MAX_TOKENS } else { 4096 })
    }

    async fn create(&self, body_val: &Value, opts: &ModelChatOptions) -> Result<Value, ModelClientError> {
        let key = key_for_header("Anthropic", &self.api_key)
            .map_err(|m| ModelClientError::new(m, "anthropic", None))?;
        let auth = format!("Bearer {key}");
        let body_bytes = Bytes::from(serde_json::to_vec(body_val).map_err(|e| {
            ModelClientError::new(format!("Failed to serialize Anthropic request: {e}"), "anthropic", None)
        })?);
        let secrets = [self.api_key.as_str()];
        let resp = self
            .http
            .send_with_retry(
                "anthropic",
                ANTHROPIC_API_URL,
                "POST",
                || {
                    let mut headers = HashMap::new();
                    headers.insert("accept".to_string(), "application/json".to_string());
                    headers.insert("anthropic-version".to_string(), ANTHROPIC_VERSION.to_string());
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
            let msg = if let Ok(v) = serde_json::from_str::<Value>(raw.trim()) {
                let err_msg = v
                    .pointer("/error/message")
                    .or_else(|| v.get("message"))
                    .and_then(Value::as_str)
                    .unwrap_or("HTTP error");
                if let Some(err_type) = v.pointer("/error/type").and_then(Value::as_str) {
                    format!("{} {err_msg} (path: /v1/messages, type: {err_type})", resp.status)
                } else {
                    format!("{} {err_msg}", resp.status)
                }
            } else {
                let snippet: String = raw.trim().chars().take(1_000).collect();
                format!("{} {snippet}", resp.status)
            };
            let clean = hide_secrets(&msg, &secrets);
            let ra = crate::http_guard::parse_retry_after_ms(&resp.headers);
            return Err(ModelClientError::new(clean, "anthropic", Some(resp.status)).with_retry_after_ms(ra));
        }
        serde_json::from_slice(&resp.body).map_err(|e| {
            hide_secrets_in_err(
                ModelClientError::new(format!("Anthropic returned invalid JSON: {e}"), "anthropic", None),
                &secrets,
            )
        })
    }
}

fn to_anthropic_tools(tools: &[ToolDef]) -> Vec<Value> {
    tools
        .iter()
        .map(|t| {
            json!({
                "name": t.name,
                "description": t.description,
                "input_schema": t.input_schema,
            })
        })
        .collect()
}

fn build_cached_system_blocks(messages: &[ModelMessage]) -> Option<Vec<Value>> {
    let sys = messages.iter().find(|m| m.role == ModelRole::System)?;
    let text = sys.text.as_ref()?;
    Some(vec![json!({
        "type": "text",
        "text": text,
        "cache_control": { "type": "ephemeral" }
    })])
}

fn to_anthropic_messages(messages: &[ModelMessage]) -> Vec<Value> {
    let mut out = Vec::new();
    for m in messages {
        match m.role {
            ModelRole::System => {}
            ModelRole::User => {
                out.push(json!({
                    "role": "user",
                    "content": m.text.as_deref().unwrap_or(""),
                }));
            }
            ModelRole::Assistant => {
                if let Some(pc) = &m.provider_content {
                    if pc.provider == "anthropic" {
                        out.push(json!({
                            "role": "assistant",
                            "content": pc.content,
                        }));
                        continue;
                    }
                }
                let mut content = Vec::new();
                if let Some(t) = &m.text {
                    if !t.is_empty() {
                        content.push(json!({ "type": "text", "text": t }));
                    }
                }
                if let Some(tcs) = &m.tool_calls {
                    for tc in tcs {
                        content.push(json!({
                            "type": "tool_use",
                            "id": tc.id,
                            "name": tc.name,
                            "input": tc.input,
                        }));
                    }
                }
                out.push(json!({ "role": "assistant", "content": content }));
            }
            ModelRole::Tool => {
                let content_str = match &m.tool_result {
                    Some(Value::String(s)) => s.clone(),
                    Some(v) => serde_json::to_string(v).unwrap_or_default(),
                    None => String::new(),
                };
                let mut block = Map::new();
                block.insert("type".to_string(), Value::String("tool_result".to_string()));
                block.insert(
                    "tool_use_id".to_string(),
                    Value::String(m.tool_call_id.clone().unwrap_or_default()),
                );
                block.insert("content".to_string(), Value::String(content_str));
                if m.is_error == Some(true) {
                    block.insert("is_error".to_string(), Value::Bool(true));
                }
                out.push(json!({
                    "role": "user",
                    "content": [Value::Object(block)],
                }));
            }
        }
    }
    out
}

fn hit_output_limit(resp: &Value) -> bool {
    matches!(
        resp.get("stop_reason").and_then(|v| v.as_str()),
        Some("max_tokens" | "model_context_window_exceeded")
    )
}

fn is_unbilled_refusal(resp: &Value) -> bool {
    let is_refusal = resp.get("stop_reason").and_then(|v| v.as_str()) == Some("refusal");
    let empty_content = resp
        .get("content")
        .and_then(|v| v.as_array())
        .is_some_and(|a| a.is_empty());
    let category = resp
        .pointer("/stop_details/category")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    is_refusal && empty_content && !BILLED_REFUSAL_CATEGORIES.contains(&category)
}

fn to_usage(resp: &Value) -> ModelUsage {
    if is_unbilled_refusal(resp) {
        return ModelUsage {
            input_tokens: 0,
            output_tokens: 0,
            cache_creation_tokens: Some(0),
            cache_read_tokens: Some(0),
            ..Default::default()
        };
    }
    let u = resp.get("usage");
    ModelUsage {
        input_tokens: u.and_then(|v| v.get("input_tokens")).and_then(|v| v.as_u64()).unwrap_or(0),
        output_tokens: u.and_then(|v| v.get("output_tokens")).and_then(|v| v.as_u64()).unwrap_or(0),
        cache_creation_tokens: Some(
            u.and_then(|v| v.get("cache_creation_input_tokens"))
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
        ),
        cache_read_tokens: Some(
            u.and_then(|v| v.get("cache_read_input_tokens"))
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
        ),
        ..Default::default()
    }
}

fn assert_not_rejected(resp: &Value, source: &AnswerSource<'_>) -> Result<(), ModelClientError> {
    match resp.get("stop_reason").and_then(|v| v.as_str()) {
        Some("refusal") => {
            let cat = resp.pointer("/stop_details/category").and_then(|v| v.as_str());
            Err(refusal_error(source, cat))
        }
        Some("schema_enforcement_failed") => Err(schema_not_met_error(source)),
        _ => Ok(()),
    }
}

fn is_thinking_block(b: &Value) -> bool {
    matches!(
        b.get("type").and_then(|v| v.as_str()),
        Some("thinking" | "redacted_thinking")
    )
}

#[async_trait]
impl ModelClient for AnthropicClient {
    fn provider(&self) -> &str {
        "anthropic"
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
        assert_no_images(messages, "anthropic")?;
        let mut body = Map::new();
        body.insert("model".to_string(), Value::String(self.model.clone()));
        body.insert("max_tokens".to_string(), Value::from(self.base_max_tokens(opts)));
        body.insert("messages".to_string(), Value::Array(to_anthropic_messages(messages)));
        if let Some(sys) = build_cached_system_blocks(messages) {
            body.insert("system".to_string(), Value::Array(sys));
        }
        if !tools.is_empty() {
            body.insert("tools".to_string(), Value::Array(to_anthropic_tools(tools)));
            body.insert("cache_control".to_string(), json!({ "type": "ephemeral" }));
        }
        if let Some(effort) = self.effort {
            body.insert("output_config".to_string(), json!({ "effort": effort.as_str() }));
        }

        let resp = self.create(&Value::Object(body), opts).await?;
        let usage = to_usage(&resp);
        let source = AnswerSource {
            label: "Claude",
            provider: "anthropic",
            usage: usage.clone(),
        };
        assert_not_rejected(&resp, &source)?;
        if !resp["content"].is_array() {
            return Err(not_an_answer_of("Claude", "anthropic", usage));
        }

        let content = resp
            .get("content")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();

        let text_joined: String = content
            .iter()
            .filter(|b| b.get("type").and_then(|v| v.as_str()) == Some("text"))
            .filter_map(|b| b.get("text").and_then(|v| v.as_str()))
            .collect();
        let text = if text_joined.is_empty() { None } else { Some(text_joined) };

        let tool_calls: Vec<ModelToolCall> = content
            .iter()
            .filter(|b| b.get("type").and_then(|v| v.as_str()) == Some("tool_use"))
            .map(|b| ModelToolCall {
                id: b.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                name: b.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                input: b.get("input").and_then(|v| v.as_object()).cloned().unwrap_or_default(),
            })
            .collect();

        let stop_reason = match resp.get("stop_reason").and_then(|v| v.as_str()) {
            Some("tool_use") => StopReason::ToolUse,
            _ if hit_output_limit(&resp) => StopReason::MaxTokens,
            _ => StopReason::EndTurn,
        };
        assert_answered(text.as_deref(), &tool_calls, stop_reason, &source)?;

        let provider_content = if content.iter().any(is_thinking_block) {
            Some(ProviderContent {
                provider: "anthropic".to_string(),
                content,
                bound_to_history: true,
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
        assert_no_images(messages, "anthropic")?;
        let forced = !rejects_forced_tool_choice(&self.model);
        let mut system = build_cached_system_blocks(messages).unwrap_or_default();
        if !forced {
            system.push(json!({ "type": "text", "text": EXTRACT_TOOL_INSTRUCTION }));
        }
        let mut wire_messages = to_anthropic_messages(messages);

        let mut usage = ModelUsage {
            input_tokens: 0,
            output_tokens: 0,
            cache_creation_tokens: Some(0),
            cache_read_tokens: Some(0),
            ..Default::default()
        };

        let attempts = if forced { 1 } else { 2 };
        for attempt in 1..=attempts {
            let mut body = Map::new();
            body.insert("model".to_string(), Value::String(self.model.clone()));
            body.insert("max_tokens".to_string(), Value::from(self.base_max_tokens(opts)));
            body.insert("messages".to_string(), Value::Array(wire_messages.clone()));
            body.insert(
                "tools".to_string(),
                json!([{
                    "name": "extract",
                    "description": "Return the extracted data as a JSON object matching the input_schema.",
                    "input_schema": schema,
                }]),
            );
            body.insert(
                "tool_choice".to_string(),
                if forced {
                    json!({ "type": "tool", "name": "extract" })
                } else {
                    json!({ "type": "auto", "disable_parallel_tool_use": true })
                },
            );
            if !system.is_empty() {
                body.insert("system".to_string(), Value::Array(system.clone()));
            }
            if let Some(effort) = self.effort {
                body.insert("output_config".to_string(), json!({ "effort": effort.as_str() }));
            }

            let resp = match self.create(&Value::Object(body), opts).await {
                Ok(r) => r,
                Err(e) => {
                    if attempt == 1 {
                        return Err(e);
                    }
                    if e.is_abort {
                        return Err(ModelClientError::abort("anthropic", e.message, Some(usage)));
                    }
                    let mut out_err = e;
                    if is_billed(Some(&usage)) {
                        out_err.usage = Some(usage);
                    }
                    return Err(out_err);
                }
            };

            add_model_usage(&mut usage, &to_usage(&resp));
            let source = AnswerSource {
                label: "Claude",
                provider: "anthropic",
                usage: usage.clone(),
            };
            assert_not_rejected(&resp, &source)?;
        if !resp["content"].is_array() {
            return Err(not_an_answer_of("Claude", "anthropic", usage));
        }

            let content = resp
                .get("content")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();

            if let Some(tool_use) = content.iter().find(|b| {
                b.get("type").and_then(|v| v.as_str()) == Some("tool_use")
                    && b.get("name").and_then(|v| v.as_str()) == Some("extract")
            }) {
                let data = tool_use.get("input").cloned().unwrap_or(Value::Null);
                let stop_reason = if hit_output_limit(&resp) {
                    StopReason::MaxTokens
                } else {
                    StopReason::EndTurn
                };
                return Ok(ModelExtractResponse {
                    data,
                    usage,
                    stop_reason,
                    failed_calls: Vec::new(),
                });
            }

            if hit_output_limit(&resp) {
                return Err(truncated_error(&source));
            }
            if !content.is_empty() {
                wire_messages.push(json!({ "role": "assistant", "content": content }));
            }
            wire_messages.push(json!({ "role": "user", "content": EXTRACT_TOOL_INSTRUCTION }));
        }

        let source = AnswerSource {
            label: "Claude",
            provider: "anthropic",
            usage: usage.clone(),
        };
        if forced {
            Err(
                ModelClientError::new("Anthropic response had no tool_use block for \"extract\"", "anthropic", None)
                    .with_usage(usage),
            )
        } else {
            Err(schema_not_met_error(&source))
        }
    }
}
