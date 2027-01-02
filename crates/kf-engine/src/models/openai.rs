use std::collections::HashMap;

use async_trait::async_trait;
use bytes::Bytes;
use serde_json::{json, Map, Value};
use url::Url;

use crate::models::http_common::{hide_secrets_in_err, http_status_error, key_for_header, ModelHttpContext, not_an_answer_of};
use crate::models::model_params::{
    is_openai_reasoning_model, openai_effort, rejects_temperature, thinks_by_default, Effort,
    OpenAiApi,
};
use crate::models::strict_schema::extraction_format;
use crate::models::turn_guards::{assert_answered, assert_no_images, refusal_error, truncated_error, AnswerSource};
use crate::models::types::{
    ModelChatOptions, ModelClient, ModelClientError, ModelExtractResponse, ModelMessage,
    ModelResponse, ModelRole, ModelToolCall, ModelUsage, ProviderContent, StopReason, ToolDef,
};

pub const DEFAULT_OPENAI_BASE_URL: &str = "https://api.openai.com/v1";

pub struct OpenAiCompatibleConfig {
    pub provider: &'static str,
    pub label: &'static str,
    pub base_url: &'static str,
}

pub const OPENAI_COMPATIBLE_PROVIDERS: &[OpenAiCompatibleConfig] = &[
    OpenAiCompatibleConfig {
        provider: "perplexity",
        label: "Perplexity",
        base_url: "https://api.perplexity.ai",
    },
    OpenAiCompatibleConfig {
        provider: "groq",
        label: "Groq",
        base_url: "https://api.groq.com/openai/v1",
    },
    OpenAiCompatibleConfig {
        provider: "openrouter",
        label: "OpenRouter",
        base_url: "https://openrouter.ai/api/v1",
    },
];

pub fn openai_compatible_config(provider: &str) -> Option<&'static OpenAiCompatibleConfig> {
    OPENAI_COMPATIBLE_PROVIDERS.iter().find(|p| p.provider == provider)
}

pub fn is_openai_compatible_provider(provider: &str) -> bool {
    openai_compatible_config(provider).is_some()
}

pub fn azure_openai_v1_url(endpoint: &str) -> Result<String, ModelClientError> {
    let parsed = Url::parse(endpoint)
        .map_err(|_| ModelClientError::new("Azure OpenAI: invalid endpoint URL", "azure-openai", None))?;
    let origin = parsed.origin().ascii_serialization();
    if origin == "null" {
        return Err(ModelClientError::new("Azure OpenAI: invalid endpoint origin", "azure-openai", None));
    }
    Ok(format!("{origin}/openai/v1"))
}

fn serves_openai_models(provider: &str) -> bool {
    matches!(provider, "openai" | "azure-openai")
}

#[derive(Debug, Clone, Default)]
pub struct OpenAiClientConfig {
    pub base_url: Option<String>,
    pub request_model: Option<String>,
    pub api_key_header: Option<String>,
    pub provider: Option<String>,
    pub provider_label: Option<String>,
    pub temperature: Option<f64>,
    pub max_tokens: Option<u32>,
    pub reasoning_effort: Option<Effort>,
}

pub struct OpenAiClient {
    provider: String,
    label: String,
    model: String,
    request_model: String,
    api_key: String,
    base_url: String,
    api_key_header: Option<String>,
    default_temperature: Option<f64>,
    default_max_tokens: Option<u32>,
    effort: Option<Effort>,
    http: ModelHttpContext,
}

impl OpenAiClient {
    pub fn new(
        model: impl Into<String>,
        api_key: impl Into<String>,
        cfg: OpenAiClientConfig,
        http: ModelHttpContext,
    ) -> Self {
        let model = model.into();
        let request_model = cfg.request_model.unwrap_or_else(|| model.clone());
        let provider = cfg.provider.unwrap_or_else(|| "openai".to_string());
        let label = cfg.provider_label.unwrap_or_else(|| "OpenAI".to_string());
        let base_url = cfg
            .base_url
            .unwrap_or_else(|| DEFAULT_OPENAI_BASE_URL.to_string())
            .trim_end_matches('/')
            .to_string();
        Self {
            provider,
            label,
            model,
            request_model,
            api_key: api_key.into(),
            base_url,
            api_key_header: cfg.api_key_header,
            default_temperature: cfg.temperature,
            default_max_tokens: cfg.max_tokens,
            effort: cfg.reasoning_effort,
            http,
        }
    }

    async fn post_json(&self, path: &str, body_val: &Value, opts: &ModelChatOptions) -> Result<Value, ModelClientError> {
        let key = key_for_header(&self.label, &self.api_key)
            .map_err(|m| ModelClientError::new(m, &self.provider, None))?;
        let url = format!("{}{path}", self.base_url);
        let body_bytes = Bytes::from(serde_json::to_vec(body_val).map_err(|e| {
            ModelClientError::new(format!("Failed to serialize {} request: {e}", self.label), &self.provider, None)
        })?);
        let secrets = [self.api_key.as_str()];
        let api_key_header = self.api_key_header.clone();
        let resp = self
            .http
            .send_with_retry(
                &self.provider,
                &url,
                "POST",
                || {
                    let mut headers = HashMap::new();
                    headers.insert("accept".to_string(), "application/json".to_string());
                    headers.insert("content-type".to_string(), "application/json".to_string());
                    let mut cred_headers = HashMap::new();
                    if let Some(hdr_name) = &api_key_header {
                        let k = hdr_name.to_ascii_lowercase();
                        headers.insert(k.clone(), key.clone());
                        cred_headers.insert(k, key.clone());
                    } else {
                        let bearer = format!("Bearer {key}");
                        headers.insert("authorization".to_string(), bearer.clone());
                        cred_headers.insert("authorization".to_string(), bearer);
                    }
                    Ok((headers, Some(body_bytes.clone()), cred_headers))
                },
                self.http.max_retries,
                opts.cancel_rx.as_ref(),
                None,
                &secrets,
            )
            .await?;

        if !(200..300).contains(&resp.status) {
            return Err(http_status_error(&self.provider, &resp, None, &secrets));
        }
        serde_json::from_slice(&resp.body).map_err(|e| {
            hide_secrets_in_err(
                ModelClientError::new(format!("{} returned invalid JSON: {e}", self.label), &self.provider, None),
                &secrets,
            )
        })
    }

    fn apply_chat_completion_limits(
        &self,
        body: &mut Map<String, Value>,
        temperature: Option<f64>,
        max_tokens: Option<u32>,
    ) {
        if let Some(t) = temperature {
            if !rejects_temperature(&self.model, &self.provider) {
                body.insert("temperature".to_string(), json!(t));
            }
        }
        if let Some(mt) = max_tokens {
            let key = if is_openai_reasoning_model(&self.model) {
                "max_completion_tokens"
            } else {
                "max_tokens"
            };
            body.insert(key.to_string(), Value::from(mt));
        }
        if serves_openai_models(&self.provider) {
            if let Some(eff) = openai_effort(&self.model, self.effort, OpenAiApi::Chat) {
                body.insert("reasoning_effort".to_string(), Value::String(eff.as_str().to_string()));
            }
        }
    }

    async fn chat_with_responses(
        &self,
        messages: &[ModelMessage],
        tools: &[ToolDef],
        opts: &ModelChatOptions,
        max_tokens: Option<u32>,
    ) -> Result<ModelResponse, ModelClientError> {
        let mut input = Vec::new();
        for m in messages {
            match m.role {
                ModelRole::System => {
                    input.push(json!({ "role": "system", "content": m.text.as_deref().unwrap_or("") }));
                }
                ModelRole::User => {
                    input.push(json!({ "role": "user", "content": m.text.as_deref().unwrap_or("") }));
                }
                ModelRole::Assistant => {
                    if let Some(pc) = &m.provider_content {
                        if pc.provider == self.provider {
                            input.extend(pc.content.iter().cloned());
                            continue;
                        }
                    }
                    if let Some(t) = &m.text {
                        if !t.is_empty() {
                            input.push(json!({ "role": "assistant", "content": t }));
                        }
                    }
                    if let Some(tcs) = &m.tool_calls {
                        for tc in tcs {
                            input.push(json!({
                                "type": "function_call",
                                "call_id": tc.id,
                                "name": tc.name,
                                "arguments": serde_json::to_string(&tc.input).unwrap_or_else(|_| "{}".to_string()),
                            }));
                        }
                    }
                }
                ModelRole::Tool => {
                    let output = match &m.tool_result {
                        Some(Value::String(s)) => s.clone(),
                        Some(v) => serde_json::to_string(v).unwrap_or_default(),
                        None => String::new(),
                    };
                    input.push(json!({
                        "type": "function_call_output",
                        "call_id": m.tool_call_id.as_deref().unwrap_or(""),
                        "output": output,
                    }));
                }
            }
        }

        let wire_tools: Vec<Value> = tools
            .iter()
            .map(|t| {
                json!({
                    "type": "function",
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.input_schema,
                    "strict": false,
                })
            })
            .collect();

        let mut body = Map::new();
        body.insert("model".to_string(), Value::String(self.request_model.clone()));
        body.insert("input".to_string(), Value::Array(input));
        body.insert("tools".to_string(), Value::Array(wire_tools));
        body.insert("store".to_string(), Value::Bool(false));
        body.insert("include".to_string(), json!(["reasoning.encrypted_content"]));
        if let Some(mt) = max_tokens {
            body.insert("max_output_tokens".to_string(), Value::from(mt));
        }
        if let Some(eff) = openai_effort(&self.model, self.effort, OpenAiApi::Responses) {
            body.insert("reasoning".to_string(), json!({ "effort": eff.as_str() }));
        }

        let resp = self.post_json("/responses", &Value::Object(body), opts).await?;
        let usage = ModelUsage::with_cache_inside_input(&resp, "/usage/input_tokens", "/usage/output_tokens", "/usage/input_tokens_details/cached_tokens", "/usage/input_tokens_details/cache_write_tokens");
        let source = AnswerSource {
            label: &self.label,
            provider: &self.provider,
            usage: usage.clone(),
        };

        if resp.get("status").and_then(|v| v.as_str()) == Some("failed") {
            let err_msg = resp
                .pointer("/error/message")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .unwrap_or_else(|| format!("{} could not complete the response", self.label));
            let err_code = resp.pointer("/error/code").and_then(|v| v.as_str()).unwrap_or("");
            let status = match err_code {
                "server_error" => Some(500),
                "rate_limit_exceeded" => Some(429),
                _ => None,
            };
            return Err(ModelClientError::new(err_msg, &self.provider, status).with_usage(usage));
        }
        if resp.pointer("/incomplete_details/reason").and_then(|v| v.as_str()) == Some("content_filter") {
            return Err(refusal_error(&source, Some("content filter")));
        }

        if !resp["output"].is_array() {
            return Err(not_an_answer_of(&self.label, &self.provider, usage));
        }
        let truncated = resp.get("status").and_then(|v| v.as_str()) == Some("incomplete");
        let output_items = resp
            .get("output")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let mut text = String::new();
        let mut tool_calls = Vec::new();
        for item in &output_items {
            match item.get("type").and_then(|v| v.as_str()) {
                Some("message") => {
                    if let Some(parts) = item.get("content").and_then(|v| v.as_array()) {
                        for part in parts {
                            if part.get("type").and_then(|v| v.as_str()) == Some("refusal") {
                                let detail = part.get("refusal").and_then(|v| v.as_str());
                                return Err(refusal_error(&source, detail));
                            }
                            if let Some(t) = part.get("text").and_then(|v| v.as_str()) {
                                text.push_str(t);
                            }
                        }
                    }
                }
                Some("function_call") if !truncated => {
                    let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let call_id = item.get("call_id").and_then(|v| v.as_str()).unwrap_or("");
                    let args_str = item.get("arguments").and_then(|v| v.as_str()).unwrap_or("{}");
                    let input_map = parse_tool_arguments(name, args_str, &self.label, &self.provider, &usage)?;
                    tool_calls.push(ModelToolCall {
                        id: call_id.to_string(),
                        name: name.to_string(),
                        input: input_map,
                    });
                }
                _ => {}
            }
        }

        let stop_reason = if truncated {
            StopReason::MaxTokens
        } else if !tool_calls.is_empty() {
            StopReason::ToolUse
        } else {
            StopReason::Stop
        };
        let text_opt = if text.is_empty() { None } else { Some(text) };
        assert_answered(text_opt.as_deref(), &tool_calls, stop_reason, &source)?;
        let provider_content = if !tool_calls.is_empty() {
            Some(ProviderContent {
                provider: self.provider.clone(),
                content: output_items,
                bound_to_history: false,
            })
        } else {
            None
        };
        Ok(ModelResponse {
            text: text_opt,
            tool_calls,
            usage,
            stop_reason,
            provider_content,
            failed_calls: Vec::new(),
        })
    }
}

pub struct AzureOpenAiClient {
    inner: OpenAiClient,
}

impl AzureOpenAiClient {
    pub fn new(
        model: impl Into<String>,
        api_key: impl Into<String>,
        endpoint: &str,
        deployment: Option<String>,
        temperature: Option<f64>,
        max_tokens: Option<u32>,
        reasoning_effort: Option<Effort>,
        http: ModelHttpContext,
    ) -> Result<Self, ModelClientError> {
        let base_url = azure_openai_v1_url(endpoint)?;
        Ok(Self {
            inner: OpenAiClient::new(
                model,
                api_key,
                OpenAiClientConfig {
                    base_url: Some(base_url),
                    request_model: deployment,
                    api_key_header: Some("api-key".to_string()),
                    provider: Some("azure-openai".to_string()),
                    provider_label: Some("Azure OpenAI".to_string()),
                    temperature,
                    max_tokens,
                    reasoning_effort,
                },
                http,
            ),
        })
    }
}

#[async_trait]
impl ModelClient for AzureOpenAiClient {
    fn provider(&self) -> &str {
        self.inner.provider()
    }
    fn model(&self) -> &str {
        self.inner.model()
    }
    fn default_temperature(&self) -> Option<f64> {
        self.inner.default_temperature()
    }
    fn default_max_tokens(&self) -> Option<u32> {
        self.inner.default_max_tokens()
    }
    async fn chat(
        &self,
        messages: &[ModelMessage],
        tools: &[ToolDef],
        opts: &ModelChatOptions,
    ) -> Result<ModelResponse, ModelClientError> {
        self.inner.chat(messages, tools, opts).await
    }
    async fn extract_json(
        &self,
        messages: &[ModelMessage],
        schema: &Value,
        opts: &ModelChatOptions,
    ) -> Result<ModelExtractResponse, ModelClientError> {
        self.inner.extract_json(messages, schema, opts).await
    }
}

fn to_openai_tools(tools: &[ToolDef]) -> Vec<Value> {
    tools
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
        .collect()
}

fn to_openai_messages(messages: &[ModelMessage], provider: &str) -> Vec<Value> {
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
                    if pc.provider == provider {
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
                        let wire_tcs: Vec<Value> = tcs
                            .iter()
                            .map(|tc| {
                                json!({
                                    "id": tc.id,
                                    "type": "function",
                                    "function": {
                                        "name": tc.name,
                                        "arguments": serde_json::to_string(&tc.input).unwrap_or_else(|_| "{}".to_string()),
                                    }
                                })
                            })
                            .collect();
                        msg.insert("tool_calls".to_string(), Value::Array(wire_tcs));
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

fn chat_completion_usage(resp: &Value) -> ModelUsage {
    ModelUsage::with_cache_inside_input(resp, "/usage/prompt_tokens", "/usage/completion_tokens", "/usage/prompt_tokens_details/cached_tokens", "/usage/prompt_tokens_details/cache_write_tokens")
}

fn assert_choice_not_rejected(choice: &Value, source: &AnswerSource<'_>) -> Result<(), ModelClientError> {
    if let Some(refusal) = choice.pointer("/message/refusal").and_then(|v| v.as_str()) {
        if !refusal.is_empty() {
            return Err(refusal_error(source, Some(refusal)));
        }
    }
    if choice.get("finish_reason").and_then(|v| v.as_str()) == Some("content_filter") {
        return Err(refusal_error(source, Some("content filter")));
    }
    Ok(())
}

fn parse_tool_arguments(
    name: &str,
    args: &str,
    label: &str,
    provider: &str,
    usage: &ModelUsage,
) -> Result<Map<String, Value>, ModelClientError> {
    let v: Value = serde_json::from_str(args).map_err(|e| {
        ModelClientError::new(
            format!("{label} tool-call arguments JSON.parse failed for \"{name}\": {e}"),
            provider,
            None,
        )
        .with_usage(usage.clone())
    })?;
    Ok(v.as_object().cloned().unwrap_or_default())
}

fn has_reasoning_details(message: &Value) -> bool {
    message
        .get("reasoning_details")
        .and_then(|v| v.as_array())
        .is_some_and(|a| !a.is_empty())
}

#[async_trait]
impl ModelClient for OpenAiClient {
    fn provider(&self) -> &str {
        &self.provider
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
        assert_no_images(messages, &self.provider)?;
        let temperature = opts.temperature.or(self.default_temperature);
        let max_tokens = opts.max_tokens.or(self.default_max_tokens);

        if !tools.is_empty() && serves_openai_models(&self.provider) && is_openai_reasoning_model(&self.model) {
            return self.chat_with_responses(messages, tools, opts, max_tokens).await;
        }

        let mut body = Map::new();
        body.insert("model".to_string(), Value::String(self.request_model.clone()));
        body.insert("messages".to_string(), Value::Array(to_openai_messages(messages, &self.provider)));
        if !tools.is_empty() {
            body.insert("tools".to_string(), Value::Array(to_openai_tools(tools)));
        }
        self.apply_chat_completion_limits(&mut body, temperature, max_tokens);

        let resp = self.post_json("/chat/completions", &Value::Object(body), opts).await?;
        let usage = chat_completion_usage(&resp);
        let Some(choice) = resp.get("choices").and_then(|v| v.as_array()).and_then(|a| a.first()) else {
            return Err(
                ModelClientError::new(format!("{} returned an empty choices array", self.label), &self.provider, None)
                    .with_usage(usage),
            );
        };
        let source = AnswerSource {
            label: &self.label,
            provider: &self.provider,
            usage: usage.clone(),
        };
        assert_choice_not_rejected(choice, &source)?;

        let msg_val = choice.get("message").cloned().unwrap_or(Value::Object(Map::new()));
        let text = msg_val
            .get("content")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let finish_reason = choice.get("finish_reason").and_then(|v| v.as_str()).unwrap_or("");
        let mut tool_calls = Vec::new();
        if finish_reason != "length" {
            if let Some(tcs) = msg_val.get("tool_calls").and_then(|v| v.as_array()) {
                for tc in tcs {
                    if tc.get("type").and_then(|v| v.as_str()) == Some("function") {
                        let name = tc.pointer("/function/name").and_then(|v| v.as_str()).unwrap_or("");
                        let args = tc.pointer("/function/arguments").and_then(|v| v.as_str()).unwrap_or("{}");
                        let id = tc.get("id").and_then(|v| v.as_str()).unwrap_or("");
                        tool_calls.push(ModelToolCall {
                            id: id.to_string(),
                            name: name.to_string(),
                            input: parse_tool_arguments(name, args, &self.label, &self.provider, &usage)?,
                        });
                    }
                }
            }
        }
        let stop_reason = match finish_reason {
            "tool_calls" => StopReason::ToolUse,
            "length" => StopReason::MaxTokens,
            _ => StopReason::Stop,
        };
        assert_answered(text.as_deref(), &tool_calls, stop_reason, &source)?;

        let provider_content = if stop_reason == StopReason::ToolUse && has_reasoning_details(&msg_val) {
            Some(ProviderContent {
                provider: self.provider.clone(),
                content: vec![msg_val],
                bound_to_history: thinks_by_default(&self.model),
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
        assert_no_images(messages, &self.provider)?;
        let temperature = opts.temperature.or(Some(0.0));
        let max_tokens = opts.max_tokens.or(self.default_max_tokens);
        let format = extraction_format(schema, &self.provider, &self.model);

        let mut body = Map::new();
        body.insert("model".to_string(), Value::String(self.request_model.clone()));
        body.insert("messages".to_string(), Value::Array(to_openai_messages(messages, &self.provider)));
        body.insert(
            "response_format".to_string(),
            json!({
                "type": "json_schema",
                "json_schema": format.to_json_schema_wire(),
            }),
        );
        self.apply_chat_completion_limits(&mut body, temperature, max_tokens);

        let resp = self.post_json("/chat/completions", &Value::Object(body), opts).await?;
        let usage = chat_completion_usage(&resp);
        let Some(choice) = resp.get("choices").and_then(|v| v.as_array()).and_then(|a| a.first()) else {
            return Err(
                ModelClientError::new(format!("{} extractJson returned empty choices array", self.label), &self.provider, None)
                    .with_usage(usage),
            );
        };
        let source = AnswerSource {
            label: &self.label,
            provider: &self.provider,
            usage: usage.clone(),
        };
        assert_choice_not_rejected(choice, &source)?;

        let truncated = choice.get("finish_reason").and_then(|v| v.as_str()) == Some("length");
        let content = choice
            .pointer("/message/content")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if content.is_empty() {
            if truncated {
                return Err(truncated_error(&source));
            }
            return Err(
                ModelClientError::new(format!("{} extractJson returned empty content", self.label), &self.provider, None)
                    .with_usage(usage),
            );
        }
        let parsed: Value = serde_json::from_str(content).map_err(|e| {
            if truncated {
                truncated_error(&source)
            } else {
                ModelClientError::new(
                    format!("{} extractJson: failed to parse content as JSON: {e}", self.label),
                    &self.provider,
                    None,
                )
                .with_usage(usage.clone())
            }
        })?;
        let stop_reason = if truncated {
            StopReason::MaxTokens
        } else {
            StopReason::EndTurn
        };
        Ok(ModelExtractResponse {
            data: format.restore(parsed),
            usage,
            stop_reason,
            failed_calls: Vec::new(),
        })
    }
}
