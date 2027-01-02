use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub use crate::components::r2a_steps::{ArtifactStore, MemoryArtifactStore, NoopArtifactStore, RecordedArtifact};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WriteGuardError {
    TakenOver,
    Cancelled,
    Other(String),
}

impl std::fmt::Display for WriteGuardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TakenOver => write!(f, "another worker has taken over this run"),
            Self::Cancelled => write!(f, "write aborted by cancellation"),
            Self::Other(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for WriteGuardError {}

/// Called by the engine immediately before any side-effecting write leaves the process.
///
/// Mirrors `EffectScope.beforeFirstWrite` / `beforeHarmlessWrite` + `stopHeartbeat.confirm`:
/// - `harmless == false`: records the first unsafe write (clearing `unwritten_nonce`) and confirms heartbeat recency.
/// - `harmless == true`: records harmless write (for cut-off retry accounting) and confirms heartbeat recency without clearing `unwritten_nonce`.
#[async_trait]
pub trait WriteGuard: Send + Sync {
    async fn before_write(&self, vertex_id: &str, harmless: bool) -> Result<(), WriteGuardError>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedConnectorCreds {
    pub vendor: Option<String>,
    pub auth_type: String,
    pub creds: Value,
}

/// Why a connection gave no credentials (`connectionNotUsableError.ts`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct CredentialError {
    /// For the log and the run: never with what a vendor or our service has answered.
    pub message: String,
    /// The service that has them, or the vendor's sign-in behind it, is away: the connection itself may be fine.
    pub may_pass: bool,
}

impl CredentialError {
    pub fn away(message: impl Into<String>) -> Self {
        Self { message: message.into(), may_pass: true }
    }

    pub fn user_message(&self) -> Option<String> {
        self.may_pass.then(|| "The sign-in for this connection cannot be reached at the moment. Try again in a few minutes.".to_string())
    }

    /// For the decision to repeat a step: it had no credentials yet, so it has changed nothing.
    pub fn evidence(&self) -> crate::repeat_safety::ErrorEvidence {
        crate::repeat_safety::ErrorEvidence { proven_not_applied: true, ..Default::default() }
    }
}

impl<T: Into<String>> From<T> for CredentialError {
    fn from(message: T) -> Self {
        Self { message: message.into(), may_pass: false }
    }
}

#[async_trait]
pub trait CredentialResolver: Send + Sync {
    async fn resolve(
        &self,
        connector_instance_id: &str,
        flow_run_id: &str,
    ) -> Result<ResolvedConnectorCreds, CredentialError>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TierResolveInput {
    pub tier: String,
    #[serde(default)]
    pub version_pin: Option<String>,
    pub needs_tools: Option<bool>,
    pub needs_vision: Option<bool>,
    pub needs_structured_output: Option<bool>,
    #[serde(default)]
    pub estimated_prompt_tokens: Option<u64>,
    pub exclude_providers: Vec<String>,
}

/// Port of `BudgetExceededError` in `runner/src/engine/budget.ts`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("Budget cap reached for org {organization_id}")]
pub struct BudgetExceededError {
    pub organization_id: String,
}

impl BudgetExceededError {
    pub const CODE: &'static str = "BUDGET_EXCEEDED";
    /// Node's `executor.ts::executeOne` wraps `BudgetExceededError` in `EngineError`
    /// while preserving `code`, `message`, `retryable`, and `userMessage`.
    pub const ERROR_TYPE: &'static str = "EngineError";
    pub const USER_MESSAGE: &'static str = "Organization spend limit reached.";

    pub fn new(organization_id: impl Into<String>) -> Self {
        Self {
            organization_id: organization_id.into(),
        }
    }
}

/// Port of `BudgetChecker` in `runner/src/engine/budget.ts`.
/// Called immediately before each outbound LLM/embedding/STT/TTS request.
#[async_trait]
pub trait BudgetChecker: Send + Sync {
    async fn assert_can_proceed(&self) -> Result<(), BudgetExceededError>;
}

/// Default no-op `BudgetChecker` for headless engine tests.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopBudgetChecker;

#[async_trait]
impl BudgetChecker for NoopBudgetChecker {
    async fn assert_can_proceed(&self) -> Result<(), BudgetExceededError> {
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TierResolveOutput {
    pub provider: String,
    pub model: String,
    pub raw: Value,
}

#[async_trait]
pub trait TierModelResolver: Send + Sync {
    async fn resolve_tier(&self, req: &TierResolveInput) -> Result<TierResolveOutput, String>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConversationMessage {
    pub role: String,
    pub content: String,
    #[serde(default)]
    pub metadata: Option<Value>,
}

#[async_trait]
pub trait ConversationStore: Send + Sync {
    async fn window(&self, req: &Value) -> Result<Value, String>;
    async fn append(&self, req: &Value) -> Result<Value, String>;
    async fn save_summary(&self, req: &Value) -> Result<Value, String>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VertexPayloadRecord {
    pub vertex_id: String,
    pub iteration_index: Option<u32>,
    pub loop_iteration_path: Option<String>,
    pub input_payload: Option<Value>,
    pub output_payload: Option<Value>,
    /// When `true`, the engine has already applied structural secret redaction using the
    /// run's shared `SecretTexts`, so the sink must not re-mask.
    #[serde(default, skip_serializing)]
    pub already_redacted: bool,
}

#[async_trait]
pub trait VertexPayloadSink: Send + Sync {
    async fn post_payload(&self, dto: VertexPayloadRecord);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateLimitDecision {
    pub allowed: bool,
    pub remaining: Option<i64>,
    pub retry_after_ms: Option<u64>,
}

#[async_trait]
pub trait RateLimitChecker: Send + Sync {
    async fn consume(&self, vendor: &str, org_id: &str) -> RateLimitDecision;
}
