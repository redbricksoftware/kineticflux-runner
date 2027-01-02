//! Hand-written v1 wire message structs (writers + `*Read` readers) with
//! explicit bounds validation.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use chrono::DateTime;
use regex::Regex;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};

use crate::enums::*;
use crate::WireError;

pub const LOOP_ITERATION_PATH_MAX_LENGTH: usize = 256;
pub const MAX_AGENT_RUN_TIMEOUT_SECONDS: i64 = 2_147_483;
pub const MAX_JS_SAFE_INT: u64 = 9_007_199_254_740_991;

static UUID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
        .expect("uuid regex")
});

static LOOP_PATH_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:L[0-9a-f]{12}\.)?\d+(?:\.\d+)*$").expect("loop path regex"));

fn err(field: &'static str, message: impl Into<String>) -> WireError {
    WireError::InvalidField {
        field,
        message: message.into(),
    }
}

fn check_uuid(field: &'static str, val: &str) -> Result<(), WireError> {
    if UUID_RE.is_match(val) {
        Ok(())
    } else {
        Err(err(field, format!("invalid UUID '{val}'")))
    }
}

fn check_iso_datetime(field: &'static str, val: &str) -> Result<(), WireError> {
    if !val.ends_with('Z') {
        return Err(err(field, format!("expected UTC ISO-8601 datetime ending in 'Z', got '{val}'")));
    }
    DateTime::parse_from_rfc3339(val)
        .map(|_| ())
        .map_err(|e| err(field, format!("invalid ISO-8601 datetime '{val}': {e}")))
}

fn check_loop_path(field: &'static str, val: &str) -> Result<(), WireError> {
    if val.chars().count() > LOOP_ITERATION_PATH_MAX_LENGTH {
        return Err(err(
            field,
            format!("loopIterationPath exceeds {LOOP_ITERATION_PATH_MAX_LENGTH} chars"),
        ));
    }
    if !LOOP_PATH_RE.is_match(val) {
        return Err(err(field, format!("invalid loopIterationPath '{val}'")));
    }
    Ok(())
}

fn check_min_len(field: &'static str, val: &str, min: usize) -> Result<(), WireError> {
    if val.chars().count() < min {
        return Err(err(field, format!("must be at least {min} chars")));
    }
    Ok(())
}

fn check_max_len(field: &'static str, val: &str, max: usize) -> Result<(), WireError> {
    if val.chars().count() > max {
        return Err(err(field, format!("exceeds max length {max}")));
    }
    Ok(())
}

fn check_safe_uint(field: &'static str, val: u64, min: u64) -> Result<(), WireError> {
    if val < min {
        return Err(err(field, format!("must be >= {min}, got {val}")));
    }
    if val > MAX_JS_SAFE_INT {
        return Err(err(field, format!("exceeds MAX_SAFE_INTEGER: {val}")));
    }
    Ok(())
}

/// Helper to reject wrong `category` literals on `RunEventV1`.
fn expect_category(actual: &str, expected: &'static str) -> Result<(), WireError> {
    if actual == expected {
        Ok(())
    } else {
        Err(err(
            "category",
            format!("expected '{expected}', got '{actual}'"),
        ))
    }
}

// ---------------------------------------------------------------------------
// 1. WireEnumsV1
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireEnumsV1 {
    pub run_status: RunStatus,
    pub terminal_run_status: TerminalRunStatus,
    pub run_priority_tier: RunPriorityTier,
    pub run_queue_name: RunQueueName,
    pub flow_run_kind: FlowRunKind,
    pub vertex_result_status: VertexResultStatus,
    pub vertex_skip_reason: VertexSkipReason,
    pub loop_iteration_status: LoopIterationStatus,
    pub run_event_category: RunEventCategory,
    pub content_block_error_reason: ContentBlockErrorReason,
    pub log_level: LogLevel,
    pub tier_key: TierKey,
    pub provider_source: ProviderSource,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireEnumsV1Read {
    pub run_status: RunStatusRead,
    pub terminal_run_status: TerminalRunStatusRead,
    pub run_priority_tier: RunPriorityTierRead,
    pub run_queue_name: RunQueueNameRead,
    pub flow_run_kind: FlowRunKindRead,
    pub vertex_result_status: VertexResultStatusRead,
    pub vertex_skip_reason: VertexSkipReasonRead,
    pub loop_iteration_status: LoopIterationStatusRead,
    pub run_event_category: RunEventCategoryRead,
    pub content_block_error_reason: ContentBlockErrorReasonRead,
    pub log_level: LogLevelRead,
    pub tier_key: TierKeyRead,
    pub provider_source: ProviderSourceRead,
}

// ---------------------------------------------------------------------------
// 2. RunJobV1
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunJobV1 {
    pub flow_run_id: String,
    pub enqueue_nonce: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub load_failures: Option<u64>,
}

impl RunJobV1 {
    pub fn validate(&self) -> Result<(), WireError> {
        check_uuid("flowRunId", &self.flow_run_id)?;
        check_min_len("enqueueNonce", &self.enqueue_nonce, 1)?;
        if let Some(n) = self.load_failures {
            check_safe_uint("loadFailures", n, 0)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 3. RunEventV1 & RunEventV1Read
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShortenedForViewers {
    pub original_bytes: u64,
}

impl ShortenedForViewers {
    pub fn validate(&self) -> Result<(), WireError> {
        check_safe_uint("originalBytes", self.original_bytes, 0)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum ContentBlock {
    #[serde(rename = "text-delta")]
    TextDelta {
        text: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        shortened: Option<ShortenedForViewers>,
    },
    #[serde(rename = "tool-use", rename_all = "camelCase")]
    ToolUse {
        tool_call_id: String,
        tool_name: String,
        tool_input: Value,
        #[serde(skip_serializing_if = "Option::is_none")]
        shortened: Option<ShortenedForViewers>,
    },
    #[serde(rename = "tool-result", rename_all = "camelCase")]
    ToolResult {
        tool_call_id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        output: Option<Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
        is_error: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        duration_ms: Option<f64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        shortened: Option<ShortenedForViewers>,
    },
    #[serde(rename = "error")]
    Error {
        message: String,
        reason: ContentBlockErrorReason,
        #[serde(skip_serializing_if = "Option::is_none")]
        shortened: Option<ShortenedForViewers>,
    },
    #[serde(rename = "custom", rename_all = "camelCase")]
    Custom {
        renderer_hint: String,
        payload: Map<String, Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
        shortened: Option<ShortenedForViewers>,
    },
}

impl ContentBlock {
    pub fn validate(&self) -> Result<(), WireError> {
        let shortened = match self {
            Self::TextDelta { shortened, .. }
            | Self::ToolUse { shortened, .. }
            | Self::ToolResult { shortened, .. }
            | Self::Error { shortened, .. }
            | Self::Custom { shortened, .. } => shortened,
        };
        if let Some(s) = shortened {
            s.validate()?;
        }
        Ok(())
    }
}

/// Reader ContentBlock with `Unknown` catch-all. Intentionally does NOT implement `Serialize`.
#[derive(Debug, Clone, PartialEq)]
pub enum ContentBlockRead {
    TextDelta {
        text: String,
        shortened: Option<ShortenedForViewers>,
    },
    ToolUse {
        tool_call_id: String,
        tool_name: String,
        tool_input: Value,
        shortened: Option<ShortenedForViewers>,
    },
    ToolResult {
        tool_call_id: String,
        output: Option<Value>,
        is_error: Option<bool>,
        duration_ms: Option<f64>,
        shortened: Option<ShortenedForViewers>,
    },
    Error {
        message: String,
        reason: ContentBlockErrorReasonRead,
        shortened: Option<ShortenedForViewers>,
    },
    Custom {
        renderer_hint: String,
        payload: Map<String, Value>,
        shortened: Option<ShortenedForViewers>,
    },
    Unknown {
        block_type: String,
        raw: Value,
    },
}

impl<'de> Deserialize<'de> for ContentBlockRead {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = Value::deserialize(deserializer)?;
        let Some(tag) = raw.get("type").and_then(Value::as_str).map(str::to_owned) else {
            return Err(serde::de::Error::missing_field("type"));
        };
        match tag.as_str() {
            "text-delta" | "tool-use" | "tool-result" | "custom" => {
                let writer: ContentBlock =
                    serde_json::from_value(raw).map_err(serde::de::Error::custom)?;
                Ok(match writer {
                    ContentBlock::TextDelta { text, shortened } => {
                        Self::TextDelta { text, shortened }
                    }
                    ContentBlock::ToolUse {
                        tool_call_id,
                        tool_name,
                        tool_input,
                        shortened,
                    } => Self::ToolUse {
                        tool_call_id,
                        tool_name,
                        tool_input,
                        shortened,
                    },
                    ContentBlock::ToolResult {
                        tool_call_id,
                        output,
                        is_error,
                        duration_ms,
                        shortened,
                    } => Self::ToolResult {
                        tool_call_id,
                        output,
                        is_error,
                        duration_ms,
                        shortened,
                    },
                    ContentBlock::Custom {
                        renderer_hint,
                        payload,
                        shortened,
                    } => Self::Custom {
                        renderer_hint,
                        payload,
                        shortened,
                    },
                    ContentBlock::Error { .. } => unreachable!(),
                })
            }
            "error" => {
                #[derive(Deserialize)]
                struct ErrorBlockRead {
                    message: String,
                    reason: ContentBlockErrorReasonRead,
                    shortened: Option<ShortenedForViewers>,
                }
                let e: ErrorBlockRead =
                    serde_json::from_value(raw).map_err(serde::de::Error::custom)?;
                Ok(Self::Error {
                    message: e.message,
                    reason: e.reason,
                    shortened: e.shortened,
                })
            }
            _ => Ok(Self::Unknown {
                block_type: tag,
                raw,
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunErrorSummary {
    pub error_type: String,
    pub code: Option<String>,
    pub message: String,
    pub retryable: bool,
    pub user_message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VertexOutputSummary {
    pub keys: Vec<String>,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LlmUsageWire {
    pub input_tokens: u64,
    pub output_tokens: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_creation_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_read_tokens: Option<u64>,
    pub provider: String,
    pub model: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_sec: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub character_count: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tier_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tier_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DroppedLlmUsageWire {
    pub vertex_id: String,
    pub component_type: String,
    pub drop_seq: u64,
    pub reason: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_creation_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_read_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_sec: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub character_count: Option<f64>,
    pub occurred_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectorApiCallWire {
    pub connector_slug: String,
    pub method: String,
    pub endpoint: String,
    pub status_code: i64,
    pub occurred_at: String,
    pub vertex_id: String,
    pub call_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoopIterationFields {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loop_vertex_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iteration_index: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iteration_total: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loop_iteration_path: Option<String>,
}

impl LoopIterationFields {
    pub fn validate(&self) -> Result<(), WireError> {
        if let Some(i) = self.iteration_index {
            check_safe_uint("iterationIndex", i, 0)?;
        }
        if let Some(t) = self.iteration_total {
            check_safe_uint("iterationTotal", t, 0)?;
        }
        if let Some(ref p) = self.loop_iteration_path {
            check_loop_path("loopIterationPath", p)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BillingFields {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usage: Option<Vec<LlmUsageWire>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dropped_usage: Option<Vec<DroppedLlmUsageWire>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connector_api_calls: Option<Vec<ConnectorApiCallWire>>,
}

impl BillingFields {
    pub fn validate(&self) -> Result<(), WireError> {
        if let Some(ref list) = self.dropped_usage {
            for d in list {
                if d.reason != "missing-provider-or-model" {
                    return Err(err(
                        "droppedUsage.reason",
                        format!("expected 'missing-provider-or-model', got '{}'", d.reason),
                    ));
                }
                check_iso_datetime("droppedUsage.occurredAt", &d.occurred_at)?;
            }
        }
        if let Some(ref list) = self.connector_api_calls {
            for c in list {
                check_iso_datetime("connectorApiCalls.occurredAt", &c.occurred_at)?;
            }
        }
        Ok(())
    }
}

/// Writer `RunEventV1` enum — all 14 variants, **no** `Unknown` variant.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum RunEventV1 {
    #[serde(rename = "run-started", rename_all = "camelCase")]
    RunStarted {
        category: String,
        run_id: String,
        ts: String,
    },
    #[serde(rename = "vertex-started", rename_all = "camelCase")]
    VertexStarted {
        category: String,
        run_id: String,
        vertex_id: String,
        ts: String,
        #[serde(flatten)]
        loop_fields: LoopIterationFields,
    },
    #[serde(rename = "vertex-retrying", rename_all = "camelCase")]
    VertexRetrying {
        category: String,
        run_id: String,
        vertex_id: String,
        ts: String,
        attempt: u64,
        max_tries: u64,
        error: RunErrorSummary,
        #[serde(flatten)]
        loop_fields: LoopIterationFields,
    },
    #[serde(rename = "vertex-built", rename_all = "camelCase")]
    VertexBuilt {
        category: String,
        run_id: String,
        vertex_id: String,
        ts: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        output_summary: Option<VertexOutputSummary>,
        #[serde(flatten)]
        billing: BillingFields,
        #[serde(flatten)]
        loop_fields: LoopIterationFields,
    },
    #[serde(rename = "vertex-failed", rename_all = "camelCase")]
    VertexFailed {
        category: String,
        run_id: String,
        vertex_id: String,
        ts: String,
        error: RunErrorSummary,
        #[serde(flatten)]
        billing: BillingFields,
        #[serde(flatten)]
        loop_fields: LoopIterationFields,
    },
    #[serde(rename = "vertex-failed-handled", rename_all = "camelCase")]
    VertexFailedHandled {
        category: String,
        run_id: String,
        vertex_id: String,
        ts: String,
        error: RunErrorSummary,
        #[serde(flatten)]
        billing: BillingFields,
        #[serde(flatten)]
        loop_fields: LoopIterationFields,
    },
    #[serde(rename = "vertex-cancelled", rename_all = "camelCase")]
    VertexCancelled {
        category: String,
        run_id: String,
        vertex_id: String,
        ts: String,
        #[serde(flatten)]
        billing: BillingFields,
        #[serde(flatten)]
        loop_fields: LoopIterationFields,
    },
    #[serde(rename = "vertex-skipped", rename_all = "camelCase")]
    VertexSkipped {
        category: String,
        run_id: String,
        vertex_id: String,
        ts: String,
        reason: VertexSkipReason,
        #[serde(skip_serializing_if = "Option::is_none")]
        reused_from_run_id: Option<String>,
        #[serde(flatten)]
        loop_fields: LoopIterationFields,
    },
    #[serde(rename = "loop-iteration-started", rename_all = "camelCase")]
    LoopIterationStarted {
        category: String,
        run_id: String,
        loop_vertex_id: String,
        iteration_index: u64,
        iteration_total: u64,
        loop_iteration_path: String,
        ts: String,
    },
    #[serde(rename = "loop-iteration-finished", rename_all = "camelCase")]
    LoopIterationFinished {
        category: String,
        run_id: String,
        loop_vertex_id: String,
        iteration_index: u64,
        iteration_total: u64,
        loop_iteration_path: String,
        status: LoopIterationStatus,
        ts: String,
    },
    #[serde(rename = "run-finished", rename_all = "camelCase")]
    RunFinished {
        category: String,
        run_id: String,
        ts: String,
        status: TerminalRunStatus,
    },
    #[serde(rename = "log", rename_all = "camelCase")]
    Log {
        category: String,
        run_id: String,
        vertex_id: String,
        level: LogLevel,
        message: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        meta: Option<Map<String, Value>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        shortened: Option<ShortenedForViewers>,
        ts: f64,
    },
    #[serde(rename = "log_truncated", rename_all = "camelCase")]
    LogTruncated {
        category: String,
        run_id: String,
        vertex_id: String,
        dropped: u64,
        ts: f64,
    },
    #[serde(rename = "vertex-content-block", rename_all = "camelCase")]
    VertexContentBlock {
        category: String,
        run_id: String,
        vertex_id: String,
        ts: String,
        block: ContentBlock,
        #[serde(skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        agent_depth: Option<u64>,
    },
}

impl RunEventV1 {
    pub fn event_type(&self) -> RunEventType {
        match self {
            Self::RunStarted { .. } => RunEventType::RunStarted,
            Self::VertexStarted { .. } => RunEventType::VertexStarted,
            Self::VertexRetrying { .. } => RunEventType::VertexRetrying,
            Self::VertexBuilt { .. } => RunEventType::VertexBuilt,
            Self::VertexFailed { .. } => RunEventType::VertexFailed,
            Self::VertexFailedHandled { .. } => RunEventType::VertexFailedHandled,
            Self::VertexCancelled { .. } => RunEventType::VertexCancelled,
            Self::VertexSkipped { .. } => RunEventType::VertexSkipped,
            Self::LoopIterationStarted { .. } => RunEventType::LoopIterationStarted,
            Self::LoopIterationFinished { .. } => RunEventType::LoopIterationFinished,
            Self::RunFinished { .. } => RunEventType::RunFinished,
            Self::Log { .. } => RunEventType::Log,
            Self::LogTruncated { .. } => RunEventType::LogTruncated,
            Self::VertexContentBlock { .. } => RunEventType::VertexContentBlock,
        }
    }

    pub fn validate(&self) -> Result<(), WireError> {
        match self {
            Self::RunStarted { category, ts, .. } => {
                expect_category(category, "terminal")?;
                check_iso_datetime("ts", ts)?;
            }
            Self::VertexStarted {
                category,
                ts,
                loop_fields,
                ..
            } => {
                expect_category(category, "terminal")?;
                check_iso_datetime("ts", ts)?;
                loop_fields.validate()?;
            }
            Self::VertexRetrying {
                category,
                ts,
                attempt,
                max_tries,
                loop_fields,
                ..
            } => {
                expect_category(category, "terminal")?;
                check_iso_datetime("ts", ts)?;
                check_safe_uint("attempt", *attempt, 1)?;
                check_safe_uint("maxTries", *max_tries, 1)?;
                loop_fields.validate()?;
            }
            Self::VertexBuilt {
                category,
                ts,
                output_summary,
                billing,
                loop_fields,
                ..
            } => {
                expect_category(category, "terminal")?;
                check_iso_datetime("ts", ts)?;
                if let Some(s) = output_summary {
                    check_safe_uint("outputSummary.size", s.size, 0)?;
                }
                billing.validate()?;
                loop_fields.validate()?;
            }
            Self::VertexFailed {
                category,
                ts,
                billing,
                loop_fields,
                ..
            }
            | Self::VertexFailedHandled {
                category,
                ts,
                billing,
                loop_fields,
                ..
            }
            | Self::VertexCancelled {
                category,
                ts,
                billing,
                loop_fields,
                ..
            } => {
                expect_category(category, "terminal")?;
                check_iso_datetime("ts", ts)?;
                billing.validate()?;
                loop_fields.validate()?;
            }
            Self::VertexSkipped {
                category,
                ts,
                loop_fields,
                ..
            } => {
                expect_category(category, "terminal")?;
                check_iso_datetime("ts", ts)?;
                loop_fields.validate()?;
            }
            Self::LoopIterationStarted {
                category,
                iteration_index,
                iteration_total,
                loop_iteration_path,
                ts,
                ..
            }
            | Self::LoopIterationFinished {
                category,
                iteration_index,
                iteration_total,
                loop_iteration_path,
                ts,
                ..
            } => {
                expect_category(category, "terminal")?;
                check_safe_uint("iterationIndex", *iteration_index, 0)?;
                check_safe_uint("iterationTotal", *iteration_total, 0)?;
                check_loop_path("loopIterationPath", loop_iteration_path)?;
                check_iso_datetime("ts", ts)?;
            }
            Self::RunFinished { category, ts, .. } => {
                expect_category(category, "terminal")?;
                check_iso_datetime("ts", ts)?;
            }
            Self::Log {
                category,
                shortened,
                ts,
                ..
            } => {
                expect_category(category, "content")?;
                if !ts.is_finite() {
                    return Err(err("ts", "log timestamp must be a finite number"));
                }
                if let Some(s) = shortened {
                    s.validate()?;
                }
            }
            Self::LogTruncated {
                category,
                dropped,
                ts,
                ..
            } => {
                expect_category(category, "content")?;
                check_safe_uint("dropped", *dropped, 0)?;
                if !ts.is_finite() {
                    return Err(err("ts", "log_truncated timestamp must be a finite number"));
                }
            }
            Self::VertexContentBlock {
                category,
                ts,
                block,
                agent_depth,
                ..
            } => {
                expect_category(category, "content")?;
                check_iso_datetime("ts", ts)?;
                block.validate()?;
                if let Some(d) = agent_depth {
                    check_safe_uint("agentDepth", *d, 0)?;
                }
            }
        }
        Ok(())
    }
}

/// Reader `RunEventV1Read` — includes `Unknown` variant for forward-compatible
/// readers. Intentionally does NOT implement `Serialize`.
#[derive(Debug, Clone, PartialEq)]
pub enum RunEventV1Read {
    Known(Box<RunEventV1>),
    Unknown { event_type: String, raw: Value },
}

impl<'de> Deserialize<'de> for RunEventV1Read {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = Value::deserialize(deserializer)?;
        let Some(tag) = raw.get("type").and_then(Value::as_str).map(str::to_owned) else {
            return Err(serde::de::Error::missing_field("type"));
        };
        match tag.as_str() {
            "run-started"
            | "vertex-started"
            | "vertex-retrying"
            | "vertex-built"
            | "vertex-failed"
            | "vertex-failed-handled"
            | "vertex-cancelled"
            | "vertex-skipped"
            | "loop-iteration-started"
            | "loop-iteration-finished"
            | "run-finished"
            | "log"
            | "log_truncated"
            | "vertex-content-block" => {
                let ev: RunEventV1 =
                    serde_json::from_value(raw).map_err(serde::de::Error::custom)?;
                Ok(Self::Known(Box::new(ev)))
            }
            _ => Ok(Self::Unknown {
                event_type: tag,
                raw,
            }),
        }
    }
}

// ---------------------------------------------------------------------------
// 4. RunEventStreamEntryV1 & RunEventStreamEntryV1Read
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunEventStreamEntryV1 {
    pub event: RunEventV1,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

impl RunEventStreamEntryV1 {
    pub fn validate(&self) -> Result<(), WireError> {
        self.event.validate()?;
        if let Some(ref id) = self.id {
            check_uuid("id", id)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct RunEventStreamEntryV1Read {
    pub event: RunEventV1Read,
    pub id: Option<String>,
}

// ---------------------------------------------------------------------------
// 5. PostRunTerminalV1
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PostRunTerminalV1 {
    pub organization_id: String,
    pub flow_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flow_name: Option<String>,
    pub status: TerminalRunStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    pub finished_at: String,
    pub run_finished_sent: bool,
}

impl PostRunTerminalV1 {
    pub fn validate(&self) -> Result<(), WireError> {
        check_uuid("organizationId", &self.organization_id)?;
        check_uuid("flowId", &self.flow_id)?;
        if let Some(ref s) = self.flow_name {
            check_max_len("flowName", s, 255)?;
        }
        if let Some(ref s) = self.error_type {
            check_max_len("errorType", s, 64)?;
        }
        if let Some(ref s) = self.error_message {
            check_max_len("errorMessage", s, 2000)?;
        }
        check_iso_datetime("finishedAt", &self.finished_at)?;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 6. CreateVertexPayloadV1
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateVertexPayloadV1 {
    pub vertex_id: String,
    /// Required property that may be `null`.
    pub iteration_index: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub loop_iteration_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_payload: Option<Map<String, Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_payload: Option<Map<String, Value>>,
}

impl CreateVertexPayloadV1 {
    pub fn validate(&self) -> Result<(), WireError> {
        check_min_len("vertexId", &self.vertex_id, 1)?;
        if let Some(i) = self.iteration_index {
            check_safe_uint("iterationIndex", i, 0)?;
        }
        if let Some(ref p) = self.loop_iteration_path {
            check_loop_path("loopIterationPath", p)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 7. AgentClaimStartV1
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentClaimStartV1 {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runner_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runner_instance_id: Option<String>,
}

impl AgentClaimStartV1 {
    pub fn validate(&self) -> Result<(), WireError> {
        if let Some(ref v) = self.runner_version {
            check_max_len("runnerVersion", v, 64)?;
        }
        if let Some(ref i) = self.runner_instance_id {
            check_max_len("runnerInstanceId", i, 128)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 8. AgentRunTerminalV1
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRunErrorV1 {
    #[serde(rename = "type")]
    pub error_type: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stack: Option<String>,
}

impl AgentRunErrorV1 {
    pub fn validate(&self) -> Result<(), WireError> {
        if let Some(ref s) = self.stack {
            check_max_len("error.stack", s, 8192)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentRunTerminalV1 {
    pub status: TerminalRunStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Map<String, Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<AgentRunErrorV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retryable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attempt: Option<u64>,
}

impl AgentRunTerminalV1 {
    pub fn validate(&self) -> Result<(), WireError> {
        if let Some(ref e) = self.error {
            e.validate()?;
        }
        if let Some(a) = self.attempt {
            check_safe_uint("attempt", a, 1)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 9. AgentRunSnapshotV1
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentRunSnapshotFlow {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flow_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub data: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentRunSnapshotFlowRun {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flow_run_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flow_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inputs: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attempt: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_retries: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seed_outputs: Option<BTreeMap<String, Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_flow_run_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentRunSnapshotActorContext {
    pub organization_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentRunSnapshotLimits {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema_validate_timeout_ms: Option<u64>,
}

/// Wire body of `GET /agent/runs/:flowRunId/snapshot`.
/// Note: `resolvedSecrets` was dropped for first-release v1 (unknown fields ignored).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentRunSnapshotV1 {
    pub flow: AgentRunSnapshotFlow,
    pub flow_run: AgentRunSnapshotFlowRun,
    pub actor_context: AgentRunSnapshotActorContext,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limits: Option<AgentRunSnapshotLimits>,
}

impl AgentRunSnapshotV1 {
    pub fn validate(&self) -> Result<(), WireError> {
        if let Some(ref s) = self.flow.flow_id {
            check_min_len("flow.flowId", s, 1)?;
        }
        if let Some(ref s) = self.flow_run.flow_run_id {
            check_min_len("flowRun.flowRunId", s, 1)?;
        }
        if let Some(ref s) = self.flow_run.flow_id {
            check_min_len("flowRun.flowId", s, 1)?;
        }
        if let Some(ref s) = self.flow_run.organization_id {
            check_min_len("flowRun.organizationId", s, 1)?;
        }
        if let Some(a) = self.flow_run.attempt {
            check_safe_uint("flowRun.attempt", a, 1)?;
        }
        if let Some(m) = self.flow_run.max_retries {
            check_safe_uint("flowRun.maxRetries", m, 0)?;
        }
        if let Some(t) = self.flow_run.timeout_seconds
            && t > MAX_AGENT_RUN_TIMEOUT_SECONDS
        {
            return Err(err(
                "flowRun.timeoutSeconds",
                format!("exceeds max {MAX_AGENT_RUN_TIMEOUT_SECONDS}, got {t}"),
            ));
        }
        if let Some(ref s) = self.flow_run.parent_flow_run_id {
            check_min_len("flowRun.parentFlowRunId", s, 1)?;
        }
        check_min_len("actorContext.organizationId", &self.actor_context.organization_id, 1)?;
        if let Some(ref s) = self.actor_context.user_id {
            check_min_len("actorContext.userId", s, 1)?;
        }
        if let Some(ref lim) = self.limits
            && let Some(ms) = lim.schema_validate_timeout_ms
        {
            check_safe_uint("limits.schemaValidateTimeoutMs", ms, 1)?;
        }
        Ok(())
    }
}
