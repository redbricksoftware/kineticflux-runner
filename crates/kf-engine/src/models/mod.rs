pub mod anthropic;
pub mod bedrock;
pub mod embedding;
pub mod factory;
pub mod google_auth;
pub mod google_genai;
pub mod http_common;
pub mod mistral;
pub mod model_params;
pub mod ollama;
pub mod openai;
pub mod strict_schema;
pub mod stt;
pub mod tier;
pub mod tts;
pub mod turn_guards;
pub mod types;

pub use anthropic::AnthropicClient;
pub use bedrock::BedrockClient;
pub use factory::{build_vendor_model_client, candidate_options, VendorClientOptions};
pub use google_genai::{GeminiClient, VertexAiClient};
pub use http_common::ModelHttpContext;
pub use mistral::MistralClient;
pub use model_params::Effort;
pub use ollama::OllamaClient;
pub use openai::{azure_openai_v1_url, is_openai_compatible_provider, AzureOpenAiClient, OpenAiClient, OPENAI_COMPATIBLE_PROVIDERS};
pub use tier::{CircuitBreaker, NoopCircuitBreaker, TierLlmClient, TierLlmClientOptions};
pub use types::{
    add_model_usage, candidate_meets_needs, derive_request_needs, estimate_prompt_tokens,
    is_billed, is_window_exceeded, stamp_client_identity, BillableModelUsage, ModelCapability,
    ModelChatOptions, ModelClient, ModelClientError, ModelCredential, ModelExtractResponse,
    ModelImagePart, ModelMessage, ModelResponse, ModelRole, ModelToolCall, ModelUsage,
    ProviderContent, RequestNeeds, ResolvedCandidate, ResolvedTier, StopReason, ToolDef,
    WINDOW_EXCEEDED_MESSAGE,
};
