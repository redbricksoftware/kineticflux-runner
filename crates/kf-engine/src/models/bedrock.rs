use std::collections::HashMap;

use async_trait::async_trait;
use bytes::Bytes;
use chrono::Utc;
use serde_json::{json, Map, Value};

use crate::aws_sigv4::{self, SigV4Request};

use crate::models::http_common::{hide_secrets, hide_secrets_in_err, ModelHttpContext};
use crate::models::model_params::{
    claude_effort, is_claude_opus_45, rejects_forced_tool_choice, rejects_temperature,
    thinks_by_default, Effort, EXTRACT_TOOL_INSTRUCTION,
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

/// RFC 3986 percent-encoding for AWS SigV4 URI path segments.
pub use crate::aws_sigv4::encode_uri_segment;

/// Sign an AWS Bedrock Converse POST request with SigV4 (double-encodes the canonical URI per AWS spec).
pub fn sign_bedrock_sigv4(
    host: &str,
    encoded_model_segment: &str,
    region: &str,
    access_key_id: &str,
    secret_access_key: &str,
    session_token: Option<&str>,
    body: &[u8],
    amz_date: &str,
) -> HashMap<String, String> {
    let payload_hash = aws_sigv4::sha256_hex(body);
    // Bedrock is a non-S3 service: canonical URI double-encodes the already-encoded model ID segment.
    let canonical_uri = format!("/model/{}/converse", encode_uri_segment(encoded_model_segment));
    aws_sigv4::sign_sigv4(&SigV4Request {
        method: "POST",
        canonical_uri: &canonical_uri,
        canonical_query: "",
        host,
        region,
        service: "bedrock",
        access_key_id,
        secret_access_key,
        session_token,
        amz_date,
        payload_hash: &payload_hash,
        extra_headers: &[
            ("content-type", "application/json"),
            ("x-amz-content-sha256", &payload_hash),
        ],
    })
}

pub struct BedrockClient {
    model: String,
    access_key_id: String,
    secret_access_key: String,
    session_token: Option<String>,
    region: String,
    default_temperature: Option<f64>,
    default_max_tokens: Option<u32>,
    model_fields: Option<Value>,
    http: ModelHttpContext,
}

impl BedrockClient {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        model: impl Into<String>,
        access_key_id: impl Into<String>,
        secret_access_key: impl Into<String>,
        session_token: Option<String>,
        region: impl Into<String>,
        temperature: Option<f64>,
        max_tokens: Option<u32>,
        reasoning_effort: Option<Effort>,
        http: ModelHttpContext,
    ) -> Self {
        let model = model.into();
        let effort = claude_effort(&model, reasoning_effort);
        let model_fields = effort.map(|e| {
            let mut m = Map::new();
            m.insert("output_config".to_string(), json!({ "effort": e.as_str() }));
            if is_claude_opus_45(&model) {
                m.insert("anthropic_beta".to_string(), json!(["effort-2025-11-24"]));
            }
            Value::Object(m)
        });
        Self {
            model,
            access_key_id: access_key_id.into(),
            secret_access_key: secret_access_key.into(),
            session_token,
            region: region.into(),
            default_temperature: temperature,
            default_max_tokens: max_tokens,
            model_fields,
            http,
        }
    }

    async fn converse(&self, body_val: &Value, opts: &ModelChatOptions) -> Result<Value, ModelClientError> {
        let host = format!("bedrock-runtime.{}.{}", self.region, crate::aws_sigv4::aws_domain(&self.region));
        let encoded_model = encode_uri_segment(&self.model);
        let url = format!("https://{host}/model/{encoded_model}/converse");
        let body_bytes = Bytes::from(serde_json::to_vec(body_val).map_err(|e| {
            ModelClientError::new(format!("Failed to serialize Bedrock request: {e}"), "aws-bedrock", None)
        })?);
        let secrets = [self.secret_access_key.as_str(), self.access_key_id.as_str()];
        let resp = self
            .http
            .send_with_retry(
                "aws-bedrock",
                &url,
                "POST",
                || {
                    let amz_date = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
                    let headers = sign_bedrock_sigv4(
                        &host,
                        &encoded_model,
                        &self.region,
                        &self.access_key_id,
                        &self.secret_access_key,
                        self.session_token.as_deref(),
                        &body_bytes,
                        &amz_date,
                    );
                    let mut cred_headers = HashMap::new();
                    if let Some(a) = headers.get("authorization") {
                        cred_headers.insert("authorization".to_string(), a.clone());
                    }
                    if let Some(t) = headers.get("x-amz-security-token") {
                        cred_headers.insert("x-amz-security-token".to_string(), t.clone());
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
            let raw = String::from_utf8_lossy(&resp.body);
            let msg = serde_json::from_str::<Value>(raw.trim())
                .ok()
                .and_then(|v| {
                    v.get("message")
                        .or_else(|| v.get("Message"))
                        .or_else(|| v.pointer("/error/message"))
                        .and_then(Value::as_str)
                        .map(|s| s.to_string())
                })
                .unwrap_or_else(|| raw.trim().chars().take(1_000).collect());
            let clean = hide_secrets(&msg, &secrets);
            let ra = crate::http_guard::parse_retry_after_ms(&resp.headers);
            return Err(ModelClientError::new(clean, "aws-bedrock", Some(resp.status)).with_retry_after_ms(ra));
        }
        serde_json::from_slice(&resp.body).map_err(|e| {
            hide_secrets_in_err(
                ModelClientError::new(format!("Bedrock returned invalid JSON: {e}"), "aws-bedrock", None),
                &secrets,
            )
        })
    }
}

fn to_bedrock_system(messages: &[ModelMessage]) -> Option<Vec<Value>> {
    let sys = messages.iter().find(|m| m.role == ModelRole::System)?;
    let text = sys.text.as_ref()?;
    Some(vec![json!({ "text": text })])
}

fn join_user_turns(turns: Vec<Value>) -> Vec<Value> {
    let mut joined: Vec<Value> = Vec::new();
    for turn in turns {
        let both_user = turn.get("role").and_then(|v| v.as_str()) == Some("user")
            && joined.last().and_then(|v| v.get("role")).and_then(|v| v.as_str()) == Some("user");
        if both_user {
            let more = turn.get("content").and_then(|v| v.as_array()).cloned().unwrap_or_default();
            if let Some(arr) = joined.last_mut().and_then(|v| v.get_mut("content")).and_then(|v| v.as_array_mut()) {
                arr.extend(more);
            }
        } else {
            joined.push(turn);
        }
    }
    joined
}

fn to_bedrock_messages(messages: &[ModelMessage]) -> Vec<Value> {
    let mut result = Vec::new();
    for m in messages {
        match m.role {
            ModelRole::System => {}
            ModelRole::User => {
                result.push(json!({
                    "role": "user",
                    "content": [{ "text": m.text.as_deref().unwrap_or("") }],
                }));
            }
            ModelRole::Assistant => {
                if let Some(pc) = &m.provider_content {
                    if pc.provider == "aws-bedrock" {
                        result.push(json!({
                            "role": "assistant",
                            "content": pc.content,
                        }));
                        continue;
                    }
                }
                let mut content = Vec::new();
                if let Some(t) = &m.text {
                    if !t.is_empty() {
                        content.push(json!({ "text": t }));
                    }
                }
                if let Some(tcs) = &m.tool_calls {
                    for tc in tcs {
                        content.push(json!({
                            "toolUse": {
                                "toolUseId": tc.id,
                                "name": tc.name,
                                "input": tc.input,
                            }
                        }));
                    }
                }
                result.push(json!({ "role": "assistant", "content": content }));
            }
            ModelRole::Tool => {
                let text = match &m.tool_result {
                    Some(Value::String(s)) => s.clone(),
                    Some(v) => serde_json::to_string(v).unwrap_or_default(),
                    None => String::new(),
                };
                result.push(json!({
                    "role": "user",
                    "content": [{
                        "toolResult": {
                            "toolUseId": m.tool_call_id.as_deref().unwrap_or(""),
                            "content": [{ "text": text }],
                            "status": if m.is_error.unwrap_or(false) { "error" } else { "success" },
                        }
                    }],
                }));
            }
        }
    }
    join_user_turns(result)
}

fn to_usage(resp: &Value) -> ModelUsage {
    ModelUsage::with_cache_beside_input(resp, "/usage/inputTokens", "/usage/outputTokens", "/usage/cacheReadInputTokens", "/usage/cacheWriteInputTokens")
}

fn hit_output_limit(resp: &Value) -> bool {
    matches!(
        resp.get("stopReason").and_then(|v| v.as_str()),
        Some("max_tokens" | "model_context_window_exceeded")
    )
}

fn assert_not_rejected(resp: &Value, source: &AnswerSource<'_>) -> Result<(), ModelClientError> {
    match resp.get("stopReason").and_then(|v| v.as_str()) {
        Some("refusal") => Err(refusal_error(source, None)),
        Some("content_filtered") => Err(refusal_error(source, Some("content filter"))),
        Some("guardrail_intervened") => Err(refusal_error(source, Some("guardrail"))),
        Some("schema_enforcement_failed") => Err(schema_not_met_error(source)),
        Some("malformed_model_output" | "malformed_tool_use") => Err(
            ModelClientError::new("The Bedrock model returned malformed output", "aws-bedrock", None)
                .with_usage(source.usage.clone()),
        ),
        _ => Ok(()),
    }
}

#[async_trait]
impl ModelClient for BedrockClient {
    fn provider(&self) -> &str {
        "aws-bedrock"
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
        assert_no_images(messages, "aws-bedrock")?;
        let temperature = opts.temperature.or(self.default_temperature);
        let max_tokens = opts.max_tokens.or(self.default_max_tokens);

        let mut body = Map::new();
        body.insert("messages".to_string(), Value::Array(to_bedrock_messages(messages)));
        if let Some(sys) = to_bedrock_system(messages) {
            body.insert("system".to_string(), Value::Array(sys));
        }
        if !tools.is_empty() {
            let wire_tools: Vec<Value> = tools
                .iter()
                .map(|t| {
                    json!({
                        "toolSpec": {
                            "name": t.name,
                            "description": t.description,
                            "inputSchema": { "json": t.input_schema },
                        }
                    })
                })
                .collect();
            body.insert("toolConfig".to_string(), json!({ "tools": wire_tools }));
        }
        if let Some(mf) = &self.model_fields {
            body.insert("additionalModelRequestFields".to_string(), mf.clone());
        }
        let mut inf = Map::new();
        if let Some(t) = temperature {
            if !rejects_temperature(&self.model, "aws-bedrock") {
                inf.insert("temperature".to_string(), json!(t));
            }
        }
        if let Some(mt) = max_tokens {
            inf.insert("maxTokens".to_string(), Value::from(mt));
        }
        body.insert("inferenceConfig".to_string(), Value::Object(inf));

        let resp = self.converse(&Value::Object(body), opts).await?;
        let usage = to_usage(&resp);
        let source = AnswerSource {
            label: "The Bedrock model",
            provider: "aws-bedrock",
            usage: usage.clone(),
        };
        assert_not_rejected(&resp, &source)?;

        let output_content = resp
            .pointer("/output/message/content")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let mut text_parts = Vec::new();
        let mut tool_calls = Vec::new();
        for block in &output_content {
            if let Some(t) = block.get("text").and_then(|v| v.as_str()) {
                text_parts.push(t);
            }
            if let Some(tu) = block.get("toolUse") {
                tool_calls.push(ModelToolCall {
                    id: tu.get("toolUseId").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                    name: tu.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                    input: tu.get("input").and_then(|v| v.as_object()).cloned().unwrap_or_default(),
                });
            }
        }
        let text = if text_parts.is_empty() {
            None
        } else {
            Some(text_parts.join(""))
        };
        let stop_reason = match resp.get("stopReason").and_then(|v| v.as_str()) {
            Some("tool_use") => StopReason::ToolUse,
            _ if hit_output_limit(&resp) => StopReason::MaxTokens,
            _ => StopReason::EndTurn,
        };
        assert_answered(text.as_deref(), &tool_calls, stop_reason, &source)?;

        let provider_content = if output_content.iter().any(|b| b.get("reasoningContent").is_some()) {
            Some(ProviderContent {
                provider: "aws-bedrock".to_string(),
                content: output_content,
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
        assert_no_images(messages, "aws-bedrock")?;
        let temperature = opts.temperature.unwrap_or(0.0);
        let max_tokens = opts.max_tokens.or(self.default_max_tokens);
        let forced = !rejects_forced_tool_choice(&self.model) && !thinks_by_default(&self.model);
        let mut system = to_bedrock_system(messages).unwrap_or_default();
        if !forced {
            system.push(json!({ "text": EXTRACT_TOOL_INSTRUCTION }));
        }
        let tool_config = json!({
            "tools": [{
                "toolSpec": {
                    "name": "extract",
                    "description": "Return extracted data matching the schema.",
                    "inputSchema": { "json": schema },
                }
            }],
            "toolChoice": if forced { json!({ "tool": { "name": "extract" } }) } else { json!({ "auto": {} }) },
        });
        let mut turns = to_bedrock_messages(messages);
        let mut usage = ModelUsage::default();
        let attempts = if forced { 1 } else { 2 };

        for attempt in 1..=attempts {
            let mut body = Map::new();
            body.insert("messages".to_string(), Value::Array(turns.clone()));
            if !system.is_empty() {
                body.insert("system".to_string(), Value::Array(system.clone()));
            }
            body.insert("toolConfig".to_string(), tool_config.clone());
            if let Some(mf) = &self.model_fields {
                body.insert("additionalModelRequestFields".to_string(), mf.clone());
            }
            let mut inf = Map::new();
            if !rejects_temperature(&self.model, "aws-bedrock") {
                inf.insert("temperature".to_string(), json!(temperature));
            }
            if let Some(mt) = max_tokens {
                inf.insert("maxTokens".to_string(), Value::from(mt));
            }
            body.insert("inferenceConfig".to_string(), Value::Object(inf));

            let resp = match self.converse(&Value::Object(body), opts).await {
                Ok(r) => r,
                Err(e) => {
                    if attempt == 1 {
                        return Err(e);
                    }
                    if e.is_abort {
                        return Err(ModelClientError::abort("aws-bedrock", e.message, Some(usage)));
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
                label: "The Bedrock model",
                provider: "aws-bedrock",
                usage: usage.clone(),
            };
            assert_not_rejected(&resp, &source)?;

            let output_content = resp
                .pointer("/output/message/content")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            if let Some(tu) = output_content
                .iter()
                .find_map(|b| b.get("toolUse").filter(|t| t.get("name").and_then(|v| v.as_str()) == Some("extract")))
            {
                return Ok(ModelExtractResponse {
                    data: tu.get("input").cloned().unwrap_or(Value::Null),
                    usage,
                    stop_reason: if hit_output_limit(&resp) {
                        StopReason::MaxTokens
                    } else {
                        StopReason::EndTurn
                    },
                    failed_calls: Vec::new(),
                });
            }
            if hit_output_limit(&resp) {
                return Err(truncated_error(&source));
            }
            let mut next_turns = turns;
            if !output_content.is_empty() {
                next_turns.push(json!({ "role": "assistant", "content": output_content }));
            }
            next_turns.push(json!({ "role": "user", "content": [{ "text": EXTRACT_TOOL_INSTRUCTION }] }));
            turns = join_user_turns(next_turns);
        }

        let source = AnswerSource {
            label: "The Bedrock model",
            provider: "aws-bedrock",
            usage: usage.clone(),
        };
        if forced {
            Err(
                ModelClientError::new("Bedrock response had no toolUse block for \"extract\"", "aws-bedrock", None)
                    .with_usage(usage),
            )
        } else {
            Err(schema_not_met_error(&source))
        }
    }
}
