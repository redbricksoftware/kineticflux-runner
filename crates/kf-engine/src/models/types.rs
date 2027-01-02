use std::sync::OnceLock;

use async_trait::async_trait;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ModelRole {
    System,
    User,
    Assistant,
    Tool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelImagePart {
    pub mime_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelToolCall {
    pub id: String,
    pub name: String,
    pub input: Map<String, Value>,
}

/// An assistant turn in the provider's own wire format. Reasoning models return
/// signed or encrypted reasoning beside their tool calls and expect it back
/// unchanged with the tool results. Opaque to everything but the client that produced it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderContent {
    pub provider: String,
    pub content: Vec<Value>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub bound_to_history: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelMessage {
    pub role: ModelRole,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub images: Option<Vec<ModelImagePart>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_calls: Option<Vec<ModelToolCall>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_content: Option<ProviderContent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_error: Option<bool>,
}

impl ModelMessage {
    pub fn system(text: impl Into<String>) -> Self {
        Self {
            role: ModelRole::System,
            text: Some(text.into()),
            images: None,
            tool_calls: None,
            provider_content: None,
            tool_call_id: None,
            tool_name: None,
            tool_result: None,
            is_error: None,
        }
    }

    pub fn user(text: impl Into<String>) -> Self {
        Self {
            role: ModelRole::User,
            text: Some(text.into()),
            images: None,
            tool_calls: None,
            provider_content: None,
            tool_call_id: None,
            tool_name: None,
            tool_result: None,
            is_error: None,
        }
    }

    pub fn assistant(text: Option<String>, tool_calls: Option<Vec<ModelToolCall>>, provider_content: Option<ProviderContent>) -> Self {
        Self {
            role: ModelRole::Assistant,
            text,
            images: None,
            tool_calls,
            provider_content,
            tool_call_id: None,
            tool_name: None,
            tool_result: None,
            is_error: None,
        }
    }

    pub fn tool(tool_call_id: impl Into<String>, tool_name: impl Into<String>, tool_result: Value, is_error: bool) -> Self {
        Self {
            role: ModelRole::Tool,
            text: None,
            images: None,
            tool_calls: None,
            provider_content: None,
            tool_call_id: Some(tool_call_id.into()),
            tool_name: Some(tool_name.into()),
            tool_result: Some(tool_result),
            is_error: Some(is_error),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolDef {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_creation_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_read_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tier_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tier_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_sec: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub character_count: Option<u64>,
}

/// Usage record with non-optional billing identity (matches `BillableLlmUsage`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BillableModelUsage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_creation_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_read_tokens: Option<u64>,
    pub provider: String,
    pub model: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tier_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tier_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_sec: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub character_count: Option<u64>,
}

impl ModelUsage {
    /// From the answer of a vendor whose `input` contains the tokens of the cache (`read` and
    /// `written`, paths into the answer). Ours never overlap: each token is priced, and shown, once.
    pub fn with_cache_inside_input(answer: &Value, input: &str, output: &str, read: &str, written: &str) -> Self {
        let usage = Self::with_cache_beside_input(answer, input, output, read, written);
        let cached = usage.cache_read_tokens.unwrap_or(0).saturating_add(usage.cache_creation_tokens.unwrap_or(0));
        Self { input_tokens: usage.input_tokens.saturating_sub(cached), ..usage }
    }

    /// From the answer of a vendor that names the tokens of the cache beside its `input`.
    pub fn with_cache_beside_input(answer: &Value, input: &str, output: &str, read: &str, written: &str) -> Self {
        let count = |path: &str| answer.pointer(path).and_then(Value::as_u64);
        Self {
            input_tokens: count(input).unwrap_or(0),
            output_tokens: count(output).unwrap_or(0),
            cache_creation_tokens: count(written).filter(|&n| n > 0),
            cache_read_tokens: count(read).filter(|&n| n > 0),
            ..Default::default()
        }
    }

    /// All tokens, those of the cache included.
    pub fn total(&self) -> u64 {
        [self.input_tokens, self.output_tokens, self.cache_creation_tokens.unwrap_or(0), self.cache_read_tokens.unwrap_or(0)]
            .into_iter()
            .fold(0, u64::saturating_add)
    }
}

/// Accumulate `src` into `dst` in place.
/// Cache fields remain absent when there is no cache activity and `dst` did not already carry them.
pub fn add_model_usage(dst: &mut ModelUsage, src: &ModelUsage) {
    dst.input_tokens = dst.input_tokens.saturating_add(src.input_tokens);
    dst.output_tokens = dst.output_tokens.saturating_add(src.output_tokens);
    let cc = dst.cache_creation_tokens.unwrap_or(0).saturating_add(src.cache_creation_tokens.unwrap_or(0));
    if cc > 0 || dst.cache_creation_tokens.is_some() {
        dst.cache_creation_tokens = Some(cc);
    }
    let cr = dst.cache_read_tokens.unwrap_or(0).saturating_add(src.cache_read_tokens.unwrap_or(0));
    if cr > 0 || dst.cache_read_tokens.is_some() {
        dst.cache_read_tokens = Some(cr);
    }
    if let Some(p) = &src.provider {
        if !p.is_empty() {
            dst.provider = Some(p.clone());
        }
    }
    if let Some(m) = &src.model {
        if !m.is_empty() {
            dst.model = Some(m.clone());
        }
    }
}

pub fn is_billed(usage: Option<&ModelUsage>) -> bool {
    usage.is_some_and(|u| u.total() > 0)
}

pub fn stamp_client_identity(usage: &ModelUsage, client: &dyn ModelClient) -> BillableModelUsage {
    BillableModelUsage {
        input_tokens: usage.input_tokens,
        output_tokens: usage.output_tokens,
        cache_creation_tokens: usage.cache_creation_tokens,
        cache_read_tokens: usage.cache_read_tokens,
        provider: client.provider().to_string(),
        model: client.model().to_string(),
        provider_source: client.provider_source().map(|s| s.to_string()),
        tier_key: client.tier_key().map(|s| s.to_string()),
        tier_version: client.tier_version().map(|s| s.to_string()),
        duration_sec: usage.duration_sec,
        character_count: usage.character_count,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    EndTurn,
    ToolUse,
    MaxTokens,
    Stop,
}

#[derive(Debug, Clone)]
pub struct ModelResponse {
    pub text: Option<String>,
    pub tool_calls: Vec<ModelToolCall>,
    pub usage: ModelUsage,
    pub stop_reason: StopReason,
    pub provider_content: Option<ProviderContent>,
    pub failed_calls: Vec<BillableModelUsage>,
}

#[derive(Debug, Clone)]
pub struct ModelExtractResponse {
    pub data: Value,
    pub usage: ModelUsage,
    pub stop_reason: StopReason,
    pub failed_calls: Vec<BillableModelUsage>,
}

#[derive(Debug, Clone, Default)]
pub struct ModelChatOptions {
    pub temperature: Option<f64>,
    pub max_tokens: Option<u32>,
    pub cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
}

/// Provider statuses that mean "try again": 408, 429, 5xx, and Anthropic's 529 overloaded.
/// 401/403 are intentionally absent (non-retryable on the same credential).
pub fn is_retryable_llm_status(status: u16) -> bool {
    matches!(status, 408 | 429 | 500 | 502 | 503 | 504 | 529)
}

pub fn derive_llm_error_code(status_code: Option<u16>) -> &'static str {
    match status_code {
        Some(429) => "LLM_RATE_LIMITED",
        Some(401 | 403) => "LLM_AUTH_FAILED",
        Some(s) if s >= 500 => "LLM_PROVIDER_ERROR",
        _ => "LLM_CLIENT_ERROR",
    }
}

pub const WINDOW_EXCEEDED_MESSAGE: &str =
    "The request is too long for this model. Shorten the input, the instructions or the conversation history, use fewer tools, or choose a model with a larger context window.";

pub fn is_window_exceeded(status_code: Option<u16>, message: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let status_ok = matches!(status_code, None | Some(400 | 413 | 422));
    if !status_ok {
        return false;
    }
    let re = RE.get_or_init(|| {
        Regex::new(r"(?i)context.?(?:length|window|limit|size)|(?:prompt|input) is too long|input token count.*exceeds|reduce the length of the messages").unwrap()
    });
    re.is_match(message)
}

#[derive(Debug, Clone, thiserror::Error)]
#[error("{message}")]
pub struct ModelClientError {
    pub code: String,
    pub message: String,
    pub provider: String,
    pub status_code: Option<u16>,
    pub retryable: bool,
    pub retry_after_ms: Option<u64>,
    pub usage: Option<ModelUsage>,
    pub user_message: Option<String>,
    pub is_abort: bool,
    pub failed_calls: Vec<BillableModelUsage>,
}

impl ModelClientError {
    pub fn new(message: impl Into<String>, provider: impl Into<String>, status_code: Option<u16>) -> Self {
        let msg = message.into();
        let code = derive_llm_error_code(status_code).to_string();
        let retryable = status_code.is_some_and(is_retryable_llm_status);
        let user_message = if is_window_exceeded(status_code, &msg) {
            Some(WINDOW_EXCEEDED_MESSAGE.to_string())
        } else {
            None
        };
        Self {
            code,
            message: msg,
            provider: provider.into(),
            status_code,
            retryable,
            retry_after_ms: None,
            usage: None,
            user_message,
            is_abort: false,
            failed_calls: Vec::new(),
        }
    }

    pub fn with_code(mut self, code: impl Into<String>) -> Self {
        self.code = code.into();
        self
    }

    pub fn with_retryable(mut self, retryable: bool) -> Self {
        self.retryable = retryable;
        self
    }

    pub fn with_retry_after_ms(mut self, ms: Option<u64>) -> Self {
        self.retry_after_ms = ms;
        self
    }

    pub fn with_usage(mut self, usage: ModelUsage) -> Self {
        self.usage = Some(usage);
        self
    }

    pub fn with_failed_calls(mut self, failed_calls: Vec<BillableModelUsage>) -> Self {
        self.failed_calls = failed_calls;
        self
    }

    pub fn abort(provider: impl Into<String>, message: impl Into<String>, usage: Option<ModelUsage>) -> Self {
        Self {
            code: "ABORTED".to_string(),
            message: message.into(),
            provider: provider.into(),
            status_code: None,
            retryable: false,
            retry_after_ms: None,
            usage: usage.filter(|u| is_billed(Some(u))),
            user_message: None,
            is_abort: true,
            failed_calls: Vec::new(),
        }
    }

    /// Exact `KFError` JSON contract: deliberately omits `provider` and `statusCode`.
    pub fn to_kf_json(&self) -> Value {
        let mut map = Map::new();
        map.insert("name".into(), Value::String("LlmClientError".into()));
        map.insert("code".into(), Value::String(self.code.clone()));
        map.insert("message".into(), Value::String(self.message.clone()));
        map.insert("retryable".into(), Value::Bool(self.retryable));
        if let Some(um) = &self.user_message {
            map.insert("userMessage".into(), Value::String(um.clone()));
        }
        Value::Object(map)
    }
}

#[derive(Debug, Clone)]
pub enum ModelCredential {
    ApiKey {
        api_key: String,
        base_url: Option<String>,
    },
    Aws {
        region: String,
        access_key_id: String,
        secret_access_key: String,
        session_token: Option<String>,
    },
    GoogleServiceAccount {
        project_id: String,
        location: String,
        service_account_json: String,
    },
    AzureOpenAi {
        api_key: String,
        endpoint: String,
        deployment: Option<String>,
    },
    Ollama {
        base_url: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelCapability {
    pub max_context_tokens: u64,
    pub supports_tool_calling: bool,
    pub supports_structured_output: bool,
    pub supports_streaming: bool,
    pub supports_vision: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestNeeds {
    pub tools: bool,
    pub vision: bool,
    pub structured_output: bool,
    pub estimated_prompt_tokens: u64,
}

#[derive(Debug, Clone)]
pub struct ResolvedCandidate {
    pub provider: String,
    pub model_slug: String,
    pub config: Map<String, Value>,
    pub capabilities: ModelCapability,
    pub credential: ModelCredential,
}

#[derive(Debug, Clone)]
pub struct ResolvedTier {
    pub tier_key: String,
    pub tier_version: String,
    pub candidates: Vec<ResolvedCandidate>,
}

const IMAGE_TOKEN_ESTIMATE: u64 = 1600;

pub fn estimate_prompt_tokens(messages: &[ModelMessage], tools: &[ToolDef]) -> u64 {
    let mut chars: usize = 0;
    let mut image_count: u64 = 0;
    for m in messages {
        if let Some(t) = &m.text {
            chars += t.chars().count();
        }
        if let Some(res) = &m.tool_result {
            chars += serde_json::to_string(res).map(|s| s.chars().count()).unwrap_or(0);
        }
        if let Some(tcs) = &m.tool_calls {
            for tc in tcs {
                chars += serde_json::to_string(&tc.input).map(|s| s.chars().count()).unwrap_or(0)
                    + tc.name.chars().count();
            }
        }
        if let Some(imgs) = &m.images {
            image_count += imgs.len() as u64;
        }
    }
    for t in tools {
        chars += t.name.chars().count()
            + t.description.chars().count()
            + serde_json::to_string(&t.input_schema).map(|s| s.chars().count()).unwrap_or(0);
    }
    let est = chars.div_ceil(4) as u64 + image_count * IMAGE_TOKEN_ESTIMATE;
    est.max(1)
}

pub fn derive_request_needs(messages: &[ModelMessage], tools: &[ToolDef], structured_output: bool) -> RequestNeeds {
    let vision = messages.iter().any(|m| m.images.as_ref().is_some_and(|v| !v.is_empty()));
    RequestNeeds {
        tools: !tools.is_empty(),
        vision,
        structured_output,
        estimated_prompt_tokens: estimate_prompt_tokens(messages, tools),
    }
}

pub fn candidate_meets_needs(cap: &ModelCapability, needs: &RequestNeeds) -> bool {
    if needs.tools && !cap.supports_tool_calling {
        return false;
    }
    if needs.vision && !cap.supports_vision {
        return false;
    }
    if needs.structured_output && !cap.supports_structured_output {
        return false;
    }
    if needs.estimated_prompt_tokens > cap.max_context_tokens {
        return false;
    }
    true
}

#[async_trait]
pub trait ModelClient: Send + Sync {
    fn provider(&self) -> &str;
    fn model(&self) -> &str;
    fn provider_source(&self) -> Option<&str> {
        None
    }
    fn tier_key(&self) -> Option<&str> {
        None
    }
    fn tier_version(&self) -> Option<&str> {
        None
    }
    fn default_temperature(&self) -> Option<f64> {
        None
    }
    fn default_max_tokens(&self) -> Option<u32> {
        None
    }
    fn max_context_tokens(&self) -> Option<u64> {
        None
    }
    fn for_step(&self) -> Option<Box<dyn ModelClient>> {
        None
    }
    async fn chat(
        &self,
        messages: &[ModelMessage],
        tools: &[ToolDef],
        opts: &ModelChatOptions,
    ) -> Result<ModelResponse, ModelClientError>;
    async fn extract_json(
        &self,
        messages: &[ModelMessage],
        schema: &Value,
        opts: &ModelChatOptions,
    ) -> Result<ModelExtractResponse, ModelClientError>;
}

#[cfg(test)]
mod usage_tests {
    use super::ModelUsage;
    use serde_json::json;

    #[test]
    fn tokens_of_the_cache_count_once() {
        let answer = json!({ "in": 100, "out": 7, "read": 60, "written": 10 });
        let inside = ModelUsage::with_cache_inside_input(&answer, "/in", "/out", "/read", "/written");
        assert_eq!((inside.input_tokens, inside.cache_read_tokens, inside.cache_creation_tokens, inside.total()), (30, Some(60), Some(10), 107));
        let beside = ModelUsage::with_cache_beside_input(&answer, "/in", "/out", "/read", "/written");
        assert_eq!((beside.input_tokens, beside.total()), (100, 177));
        // More from the cache than there was input is a wrong answer, and never less than nothing.
        assert_eq!(ModelUsage::with_cache_inside_input(&json!({ "in": 5, "read": 60 }), "/in", "/out", "/read", "/written").input_tokens, 0);
        // Without a cache the names stay away; text, and a path that is missing, are no counts.
        let plain = ModelUsage::with_cache_inside_input(&json!({ "in": 5, "read": "60", "written": 0 }), "/in", "/out", "/read", "/written");
        assert_eq!((plain.input_tokens, plain.cache_read_tokens, plain.cache_creation_tokens), (5, None, None));
    }
}
