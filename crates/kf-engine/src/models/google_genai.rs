use std::collections::HashMap;
use std::sync::OnceLock;

use async_trait::async_trait;
use bytes::Bytes;
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::models::google_auth::{
    parse_and_validate_service_account, GoogleTokenProvider, GOOGLE_CLOUD_PLATFORM_SCOPE,
};
use crate::models::http_common::{hide_secrets_in_err, key_for_header, ModelHttpContext};
use crate::models::model_params::rejects_temperature;
use crate::models::turn_guards::{assert_no_images, refusal_error, truncated_error, AnswerSource};
use crate::models::types::{
    ModelChatOptions, ModelClient, ModelClientError, ModelExtractResponse, ModelMessage,
    ModelResponse, ModelRole, ModelToolCall, ModelUsage, ProviderContent, StopReason, ToolDef,
};

const BLOCKED_REASONS: &[&str] = &[
    "SAFETY",
    "RECITATION",
    "BLOCKLIST",
    "PROHIBITED_CONTENT",
    "SPII",
    "LANGUAGE",
];

const FAILED_REASONS: &[&str] = &[
    "MALFORMED_FUNCTION_CALL",
    "MALFORMED_RESPONSE",
    "UNEXPECTED_TOOL_CALL",
    "TOO_MANY_TOOL_CALLS",
    "MISSING_THOUGHT_SIGNATURE",
];

#[derive(Clone)]
enum GeminiAuth {
    ApiKey(String),
    Vertex(GoogleTokenProvider),
}

struct GeminiVendor {
    provider: &'static str,
    label: &'static str,
    call_id_prefix: &'static str,
}

struct GoogleGenAiInner {
    model: String,
    url: String,
    vendor: GeminiVendor,
    auth: GeminiAuth,
    default_temperature: Option<f64>,
    default_max_tokens: Option<u32>,
    http: ModelHttpContext,
}

impl GoogleGenAiInner {
    async fn generate(&self, body_val: &Value, opts: &ModelChatOptions) -> Result<Value, ModelClientError> {
        let mut headers = HashMap::new();
        headers.insert("content-type".to_string(), "application/json".to_string());
        let timeout_secs = (self.http.request_timeout_ms / 1000).max(1);
        headers.insert("x-server-timeout".to_string(), timeout_secs.to_string());
        let mut cred_headers = HashMap::new();
        let secret_owned = match &self.auth {
            GeminiAuth::ApiKey(api_key) => {
                let k = key_for_header(self.vendor.label, api_key)
                    .map_err(|m| ModelClientError::new(m, self.vendor.provider, None))?;
                headers.insert("x-goog-api-key".to_string(), k.clone());
                cred_headers.insert("x-goog-api-key".to_string(), k);
                api_key.clone()
            }
            GeminiAuth::Vertex(tok_provider) => {
                let tok = tok_provider.access_token(&self.http, opts.cancel_rx.as_ref()).await?;
                let bearer = format!("Bearer {tok}");
                headers.insert("authorization".to_string(), bearer.clone());
                cred_headers.insert("authorization".to_string(), bearer);
                tok_provider.private_key().to_string()
            }
        };
        let body_bytes = Bytes::from(serde_json::to_vec(body_val).map_err(|e| {
            ModelClientError::new(
                format!("Failed to serialize {} request: {e}", self.vendor.label),
                self.vendor.provider,
                None,
            )
        })?);
        let secrets = [secret_owned.as_str()];
        // Gemini/Vertex use 0 internal retries: run-level retry is the only retry layer here.
        let resp = self
            .http
            .send_with_retry(
                self.vendor.provider,
                &self.url,
                "POST",
                || Ok((headers.clone(), Some(body_bytes.clone()), cred_headers.clone())),
                0,
                opts.cancel_rx.as_ref(),
                None,
                &secrets,
            )
            .await?;

        if !(200..300).contains(&resp.status) {
            let raw = String::from_utf8_lossy(&resp.body).into_owned();
            let msg = crate::models::http_common::hide_secrets(&raw, &secrets);
            let ra = crate::http_guard::parse_retry_after_ms(&resp.headers);
            return Err(ModelClientError::new(msg, self.vendor.provider, Some(resp.status)).with_retry_after_ms(ra));
        }
        serde_json::from_slice(&resp.body).map_err(|e| {
            hide_secrets_in_err(
                ModelClientError::new(
                    format!("{} returned invalid JSON: {e}", self.vendor.label),
                    self.vendor.provider,
                    None,
                ),
                &secrets,
            )
        })
    }

    fn wire_call_id(&self, id: Option<&str>) -> Option<String> {
        id.filter(|s| !s.is_empty() && !s.starts_with(self.vendor.call_id_prefix))
            .map(|s| s.to_string())
    }

    fn to_contents(&self, messages: &[ModelMessage]) -> Vec<Value> {
        let mut contents: Vec<Value> = Vec::new();
        for m in messages {
            match m.role {
                ModelRole::System => {}
                ModelRole::User => {
                    contents.push(json!({
                        "role": "user",
                        "parts": [{ "text": m.text.as_deref().unwrap_or("") }]
                    }));
                }
                ModelRole::Assistant => {
                    if let Some(pc) = &m.provider_content {
                        if pc.provider == self.vendor.provider {
                            contents.extend(pc.content.iter().cloned());
                            continue;
                        }
                    }
                    let mut parts = Vec::new();
                    if let Some(t) = &m.text {
                        if !t.is_empty() {
                            parts.push(json!({ "text": t }));
                        }
                    }
                    if let Some(tcs) = &m.tool_calls {
                        for tc in tcs {
                            let mut fc = Map::new();
                            if let Some(id) = self.wire_call_id(Some(&tc.id)) {
                                fc.insert("id".to_string(), Value::String(id));
                            }
                            fc.insert("name".to_string(), Value::String(tc.name.clone()));
                            fc.insert("args".to_string(), Value::Object(tc.input.clone()));
                            parts.push(json!({ "functionCall": Value::Object(fc) }));
                        }
                    }
                    contents.push(json!({ "role": "model", "parts": parts }));
                }
                ModelRole::Tool => {
                    let result_val = match &m.tool_result {
                        Some(v) => v.clone(),
                        None => Value::Null,
                    };
                    let mut fr = Map::new();
                    if let Some(id) = self.wire_call_id(m.tool_call_id.as_deref()) {
                        fr.insert("id".to_string(), Value::String(id));
                    }
                    fr.insert("name".to_string(), Value::String(m.tool_name.clone().unwrap_or_default()));
                    fr.insert("response".to_string(), json!({ "result": result_val }));
                    contents.push(json!({
                        "role": "user",
                        "parts": [{ "functionResponse": Value::Object(fr) }],
                    }));
                }
            }
        }
        join_function_results(contents)
    }

    fn read_turn(&self, reply: &Value) -> Result<(String, Vec<ModelToolCall>, ModelUsage, Option<String>, bool), ModelClientError> {
        let candidate = reply.get("candidates").and_then(|v| v.as_array()).and_then(|a| a.first());
        let finish_reason = candidate
            .and_then(|c| c.get("finishReason"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let thought_tokens = reply.pointer("/usageMetadata/thoughtsTokenCount").and_then(|v| v.as_u64()).unwrap_or(0);
        let counted = ModelUsage::with_cache_inside_input(reply, "/usageMetadata/promptTokenCount", "/usageMetadata/candidatesTokenCount", "/usageMetadata/cachedContentTokenCount", "");
        let usage = ModelUsage { output_tokens: counted.output_tokens.saturating_add(thought_tokens), ..counted };
        let source = AnswerSource {
            label: self.vendor.label,
            provider: self.vendor.provider,
            usage: usage.clone(),
        };

        if let Some(block_reason) = reply.pointer("/promptFeedback/blockReason").and_then(|v| v.as_str()) {
            if !block_reason.is_empty() {
                return Err(refusal_error(&source, Some(block_reason)));
            }
        }
        let Some(cand) = candidate else {
            return Err(
                ModelClientError::new(
                    format!("{} answered without a candidate", self.vendor.label),
                    self.vendor.provider,
                    None,
                )
                .with_usage(usage),
            );
        };
        if let Some(fr) = finish_reason.as_deref() {
            if BLOCKED_REASONS.contains(&fr) {
                return Err(refusal_error(&source, Some(fr)));
            }
            if FAILED_REASONS.contains(&fr) {
                return Err(
                    ModelClientError::new(
                        format!("{} stopped without a usable answer ({fr})", self.vendor.label),
                        self.vendor.provider,
                        None,
                    )
                    .with_usage(usage),
                );
            }
        }

        let mut text = String::new();
        let mut signed = false;
        let mut tool_calls = Vec::new();
        if let Some(parts) = cand.pointer("/content/parts").and_then(|v| v.as_array()) {
            for part in parts {
                if part.get("thoughtSignature").is_some_and(|v| !v.is_null()) {
                    signed = true;
                }
                let is_thought = part.get("thought").and_then(|v| v.as_bool()).unwrap_or(false);
                if !is_thought {
                    if let Some(t) = part.get("text").and_then(|v| v.as_str()) {
                        text.push_str(t);
                    }
                }
                if let Some(fc) = part.get("functionCall") {
                    let name = fc.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let id = fc
                        .get("id")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| format!("{}{name}-{}", self.vendor.call_id_prefix, tool_calls.len()));
                    let input = fc.get("args").and_then(|v| v.as_object()).cloned().unwrap_or_default();
                    tool_calls.push(ModelToolCall {
                        id,
                        name: name.to_string(),
                        input,
                    });
                }
            }
        }
        if finish_reason.as_deref() == Some("MAX_TOKENS") && text.is_empty() {
            return Err(truncated_error(&source));
        }
        Ok((text, tool_calls, usage, finish_reason, signed))
    }

    async fn chat_impl(
        &self,
        messages: &[ModelMessage],
        tools: &[ToolDef],
        opts: &ModelChatOptions,
    ) -> Result<ModelResponse, ModelClientError> {
        assert_no_images(messages, self.vendor.provider)?;
        let sys_text = messages
            .iter()
            .find(|m| m.role == ModelRole::System)
            .and_then(|m| m.text.as_deref());
        let temperature = opts.temperature.or(self.default_temperature);
        let max_tokens = opts.max_tokens.or(self.default_max_tokens);

        let mut body = Map::new();
        body.insert("contents".to_string(), Value::Array(self.to_contents(messages)));
        if let Some(st) = sys_text {
            body.insert("systemInstruction".to_string(), json!({ "parts": [{ "text": st }], "role": "user" }));
        }
        if !tools.is_empty() {
            let mut decls = Vec::with_capacity(tools.len());
            for t in tools {
                let mut decl = Map::new();
                decl.insert("name".to_string(), Value::String(t.name.clone()));
                decl.insert("description".to_string(), Value::String(t.description.clone()));
                if t.input_schema.as_object().is_some_and(|o| o.contains_key("$schema")) {
                    decl.insert("parametersJsonSchema".to_string(), t.input_schema.clone());
                } else {
                    let processed = process_json_schema(&t.input_schema).map_err(|e| {
                        ModelClientError::new(e, self.vendor.provider, None).with_retryable(false)
                    })?;
                    decl.insert("parameters".to_string(), processed);
                }
                decls.push(Value::Object(decl));
            }
            body.insert("tools".to_string(), json!([{ "functionDeclarations": decls }]));
        }
        let mut gen_cfg = Map::new();
        if let Some(t) = temperature {
            if !rejects_temperature(&self.model, self.vendor.provider) {
                gen_cfg.insert("temperature".to_string(), json!(t));
            }
        }
        if let Some(mt) = max_tokens {
            gen_cfg.insert("maxOutputTokens".to_string(), Value::from(mt));
        }
        body.insert("generationConfig".to_string(), Value::Object(gen_cfg));

        let resp = self.generate(&Value::Object(body), opts).await?;
        let (text, tool_calls, usage, finish_reason, signed) = self.read_turn(&resp)?;
        let stop_reason = if finish_reason.as_deref() == Some("MAX_TOKENS") {
            StopReason::MaxTokens
        } else if !tool_calls.is_empty() {
            StopReason::ToolUse
        } else if finish_reason.as_deref() == Some("STOP") {
            StopReason::Stop
        } else {
            StopReason::EndTurn
        };
        let provider_content = if signed && !tool_calls.is_empty() {
            resp.pointer("/candidates/0/content").cloned().map(|c| ProviderContent {
                provider: self.vendor.provider.to_string(),
                content: vec![c],
                bound_to_history: false,
            })
        } else {
            None
        };
        Ok(ModelResponse {
            text: if text.is_empty() { None } else { Some(text) },
            tool_calls,
            usage,
            stop_reason,
            provider_content,
            failed_calls: Vec::new(),
        })
    }

    async fn extract_json_impl(
        &self,
        messages: &[ModelMessage],
        schema: &Value,
        opts: &ModelChatOptions,
    ) -> Result<ModelExtractResponse, ModelClientError> {
        assert_no_images(messages, self.vendor.provider)?;
        let sys_text = messages
            .iter()
            .find(|m| m.role == ModelRole::System)
            .and_then(|m| m.text.as_deref());
        let temperature = opts.temperature.unwrap_or(0.0);
        let max_tokens = opts.max_tokens.or(self.default_max_tokens);

        let mut body = Map::new();
        body.insert("contents".to_string(), Value::Array(self.to_contents(messages)));
        if let Some(st) = sys_text {
            body.insert("systemInstruction".to_string(), json!({ "parts": [{ "text": st }], "role": "user" }));
        }
        let processed_schema = process_json_schema(schema).map_err(|e| {
            ModelClientError::new(e, self.vendor.provider, None).with_retryable(false)
        })?;
        let mut gen_cfg = Map::new();
        gen_cfg.insert("responseMimeType".to_string(), Value::String("application/json".to_string()));
        gen_cfg.insert("responseSchema".to_string(), processed_schema);
        if !rejects_temperature(&self.model, self.vendor.provider) {
            gen_cfg.insert("temperature".to_string(), json!(temperature));
        }
        if let Some(mt) = max_tokens {
            gen_cfg.insert("maxOutputTokens".to_string(), Value::from(mt));
        }
        body.insert("generationConfig".to_string(), Value::Object(gen_cfg));

        let resp = self.generate(&Value::Object(body), opts).await?;
        let (content, _tool_calls, usage, finish_reason, _signed) = self.read_turn(&resp)?;
        let truncated = finish_reason.as_deref() == Some("MAX_TOKENS");
        let source = AnswerSource {
            label: self.vendor.label,
            provider: self.vendor.provider,
            usage: usage.clone(),
        };
        if content.is_empty() {
            return Err(
                ModelClientError::new(
                    format!("{} extractJson returned empty content", self.vendor.label),
                    self.vendor.provider,
                    None,
                )
                .with_usage(usage),
            );
        }
        let parsed: Value = serde_json::from_str(&content).map_err(|e| {
            if truncated {
                truncated_error(&source)
            } else {
                ModelClientError::new(
                    format!("{} extractJson: failed to parse content as JSON: {e}", self.vendor.label),
                    self.vendor.provider,
                    None,
                )
                .with_usage(usage.clone())
            }
        })?;
        Ok(ModelExtractResponse {
            data: parsed,
            usage,
            stop_reason: if truncated { StopReason::MaxTokens } else { StopReason::EndTurn },
            failed_calls: Vec::new(),
        })
    }
}

const GENAI_TYPES: &[&str] = &[
    "TYPE_UNSPECIFIED",
    "STRING",
    "NUMBER",
    "INTEGER",
    "BOOLEAN",
    "ARRAY",
    "OBJECT",
    "NULL",
];

fn normalize_genai_type(raw: &str) -> &'static str {
    let upper = raw.to_ascii_uppercase();
    GENAI_TYPES
        .iter()
        .copied()
        .find(|t| *t == upper)
        .unwrap_or("TYPE_UNSPECIFIED")
}

/// Port of `@google/genai/dist/node/index.mjs` `flattenTypeArrayToAnyOf`.
fn flatten_type_array_to_any_of(type_list: &[Value], out: &mut Map<String, Value>) {
    if type_list.iter().any(|v| v.as_str() == Some("null")) {
        out.insert("nullable".to_string(), Value::Bool(true));
    }
    let without_null: Vec<&Value> = type_list
        .iter()
        .filter(|v| v.as_str() != Some("null"))
        .collect();
    if without_null.len() == 1 {
        let raw = without_null[0].as_str().unwrap_or("");
        out.insert("type".to_string(), Value::String(normalize_genai_type(raw).to_string()));
    } else {
        let mut any_of = Vec::with_capacity(without_null.len());
        for item in without_null {
            let raw = item.as_str().unwrap_or("");
            any_of.push(json!({ "type": normalize_genai_type(raw) }));
        }
        out.insert("anyOf".to_string(), Value::Array(any_of));
    }
}

/// Exact port of `@google/genai/dist/node/index.mjs` `processJsonSchema`.
pub fn process_json_schema(schema: &Value) -> Result<Value, String> {
    let Some(mut obj) = schema.as_object().cloned() else {
        return Ok(json!({}));
    };
    let mut out = Map::new();
    let has_type = obj.get("type").is_some_and(|v| match v {
        Value::Null | Value::Bool(false) => false,
        Value::String(s) => !s.is_empty(),
        _ => true,
    });
    let has_any_of = obj.get("anyOf").is_some_and(|v| !v.is_null());
    if has_type && has_any_of {
        return Err("type and anyOf cannot be both populated.".to_string());
    }
    if let Some(Value::Array(items)) = obj.get("anyOf") {
        if items.len() == 2 {
            let first_null = items[0].get("type").and_then(Value::as_str) == Some("null");
            let second_null = items[1].get("type").and_then(Value::as_str) == Some("null");
            if first_null {
                out.insert("nullable".to_string(), Value::Bool(true));
                obj = items[1].as_object().cloned().unwrap_or_default();
            } else if second_null {
                out.insert("nullable".to_string(), Value::Bool(true));
                obj = items[0].as_object().cloned().unwrap_or_default();
            }
        }
    }
    if let Some(Value::Array(type_list)) = obj.get("type") {
        flatten_type_array_to_any_of(type_list, &mut out);
    }
    for (field_name, field_value) in obj {
        if field_value.is_null() {
            continue;
        }
        if field_name == "type" {
            if field_value.as_str() == Some("null") {
                return Err("type: null can not be the only possible type for the field.".to_string());
            }
            if field_value.is_array() {
                continue;
            }
            let raw = field_value.as_str().unwrap_or("");
            out.insert("type".to_string(), Value::String(normalize_genai_type(raw).to_string()));
        } else if field_name == "items" {
            out.insert(field_name, process_json_schema(&field_value)?);
        } else if field_name == "anyOf" {
            if let Value::Array(items) = field_value {
                let mut list = Vec::new();
                for item in items {
                    if item.get("type").and_then(Value::as_str) == Some("null") {
                        out.insert("nullable".to_string(), Value::Bool(true));
                        continue;
                    }
                    list.push(process_json_schema(&item)?);
                }
                out.insert(field_name, Value::Array(list));
            } else {
                out.insert(field_name, field_value);
            }
        } else if field_name == "properties" {
            if let Value::Object(props) = field_value {
                let mut dict = Map::new();
                for (k, v) in props {
                    dict.insert(k, process_json_schema(&v)?);
                }
                out.insert(field_name, Value::Object(dict));
            } else {
                out.insert(field_name, field_value);
            }
        } else if field_name == "additionalProperties" {
            continue;
        } else {
            out.insert(field_name, field_value);
        }
    }
    Ok(Value::Object(out))
}

fn is_function_result_content(c: &Value) -> bool {
    c.get("parts")
        .and_then(|v| v.as_array())
        .is_some_and(|parts| parts.iter().any(|p| p.get("functionResponse").is_some()))
}

fn join_function_results(contents: Vec<Value>) -> Vec<Value> {
    let mut joined: Vec<Value> = Vec::new();
    for c in contents {
        let can_merge = joined
            .last()
            .is_some_and(|prev| is_function_result_content(prev) && is_function_result_content(&c));
        if can_merge {
            let new_parts = c.get("parts").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            if let Some(prev_parts) = joined
                .last_mut()
                .and_then(|p| p.get_mut("parts"))
                .and_then(|v| v.as_array_mut())
            {
                prev_parts.extend(new_parts);
            }
        } else {
            joined.push(c);
        }
    }
    joined
}

pub struct GeminiClient {
    inner: GoogleGenAiInner,
}

impl GeminiClient {
    pub fn new(
        model: impl Into<String>,
        api_key: impl Into<String>,
        temperature: Option<f64>,
        max_tokens: Option<u32>,
        http: ModelHttpContext,
    ) -> Self {
        let model = model.into();
        let url = format!("https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent");
        Self {
            inner: GoogleGenAiInner {
                model,
                url,
                vendor: GeminiVendor {
                    provider: "gemini",
                    label: "Gemini",
                    call_id_prefix: "gemini-",
                },
                auth: GeminiAuth::ApiKey(api_key.into()),
                default_temperature: temperature,
                default_max_tokens: max_tokens,
                http,
            },
        }
    }
}

#[async_trait]
impl ModelClient for GeminiClient {
    fn provider(&self) -> &str {
        "gemini"
    }
    fn model(&self) -> &str {
        &self.inner.model
    }
    fn default_temperature(&self) -> Option<f64> {
        self.inner.default_temperature
    }
    fn default_max_tokens(&self) -> Option<u32> {
        self.inner.default_max_tokens
    }
    async fn chat(
        &self,
        messages: &[ModelMessage],
        tools: &[ToolDef],
        opts: &ModelChatOptions,
    ) -> Result<ModelResponse, ModelClientError> {
        self.inner.chat_impl(messages, tools, opts).await
    }
    async fn extract_json(
        &self,
        messages: &[ModelMessage],
        schema: &Value,
        opts: &ModelChatOptions,
    ) -> Result<ModelExtractResponse, ModelClientError> {
        self.inner.extract_json_impl(messages, schema, opts).await
    }
}

pub struct VertexAiClient {
    inner: GoogleGenAiInner,
}

impl VertexAiClient {
    pub fn new(
        model: impl Into<String>,
        project_id: &str,
        location: &str,
        service_account_json: &str,
        temperature: Option<f64>,
        max_tokens: Option<u32>,
        http: ModelHttpContext,
    ) -> Result<Self, ModelClientError> {
        let model = model.into();
        static MODEL_RE: OnceLock<Regex> = OnceLock::new();
        static LOC_RE: OnceLock<Regex> = OnceLock::new();
        static PROJ_RE: OnceLock<Regex> = OnceLock::new();

        let model_re = MODEL_RE.get_or_init(|| Regex::new(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$").unwrap());
        if !model_re.is_match(&model) || model.contains("..") {
            return Err(ModelClientError::new("Vertex AI: the model identifier is not valid.", "vertex-ai", None));
        }
        let loc_re = LOC_RE.get_or_init(|| Regex::new(r"(?i)^[a-z0-9-]{1,63}$").unwrap());
        if !loc_re.is_match(location) {
            return Err(ModelClientError::new(
                "Vertex AI: the location is not valid. Enter a region such as us-central1.",
                "vertex-ai",
                None,
            ));
        }
        let proj_re = PROJ_RE.get_or_init(|| Regex::new(r"(?i)^[a-z0-9][a-z0-9._:-]{0,127}$").unwrap());
        if !proj_re.is_match(project_id) || project_id.contains("..") {
            return Err(ModelClientError::new("Vertex AI: the project ID is not valid.", "vertex-ai", None));
        }
        let sa = parse_and_validate_service_account(service_account_json, "vertex-ai")?;
        let tok_provider = GoogleTokenProvider::new(sa, GOOGLE_CLOUD_PLATFORM_SCOPE, "vertex-ai");
        let host = match location {
            "global" => "aiplatform.googleapis.com".to_string(),
            // Not one region but several of a continent.
            "us" | "eu" => format!("aiplatform.{location}.rep.googleapis.com"),
            region => format!("{region}-aiplatform.googleapis.com"),
        };
        let url = format!(
            "https://{host}/v1/projects/{project_id}/locations/{location}/publishers/google/models/{model}:generateContent"
        );
        Ok(Self {
            inner: GoogleGenAiInner {
                model,
                url,
                vendor: GeminiVendor {
                    provider: "vertex-ai",
                    label: "Vertex AI",
                    call_id_prefix: "vertex-",
                },
                auth: GeminiAuth::Vertex(tok_provider),
                default_temperature: temperature,
                default_max_tokens: max_tokens,
                http,
            },
        })
    }
}

#[async_trait]
impl ModelClient for VertexAiClient {
    fn provider(&self) -> &str {
        "vertex-ai"
    }
    fn model(&self) -> &str {
        &self.inner.model
    }
    fn default_temperature(&self) -> Option<f64> {
        self.inner.default_temperature
    }
    fn default_max_tokens(&self) -> Option<u32> {
        self.inner.default_max_tokens
    }
    async fn chat(
        &self,
        messages: &[ModelMessage],
        tools: &[ToolDef],
        opts: &ModelChatOptions,
    ) -> Result<ModelResponse, ModelClientError> {
        self.inner.chat_impl(messages, tools, opts).await
    }
    async fn extract_json(
        &self,
        messages: &[ModelMessage],
        schema: &Value,
        opts: &ModelChatOptions,
    ) -> Result<ModelExtractResponse, ModelClientError> {
        self.inner.extract_json_impl(messages, schema, opts).await
    }
}
