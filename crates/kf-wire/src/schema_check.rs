//! Compile-time exhaustive schema checks (Check C).
//!
//! `build.rs` generates `Schema*` enums directly from `contracts/schema/*.json`.
//! Every `match` below has **no wildcard (`_ =>`)**: adding any enum value or
//! event variant to the contract fails `cargo check`/`cargo build` with `E0004`.

use crate::enums::*;

include!(concat!(env!("OUT_DIR"), "/schema_enums.rs"));

pub const fn check_run_status(s: SchemaRunStatus) -> RunStatus {
    match s {
        SchemaRunStatus::Queued => RunStatus::Queued,
        SchemaRunStatus::Running => RunStatus::Running,
        SchemaRunStatus::Succeeded => RunStatus::Succeeded,
        SchemaRunStatus::Failed => RunStatus::Failed,
        SchemaRunStatus::TimedOut => RunStatus::TimedOut,
        SchemaRunStatus::Cancelled => RunStatus::Cancelled,
    }
}

pub const fn check_terminal_run_status(s: SchemaTerminalRunStatus) -> TerminalRunStatus {
    match s {
        SchemaTerminalRunStatus::Succeeded => TerminalRunStatus::Succeeded,
        SchemaTerminalRunStatus::Failed => TerminalRunStatus::Failed,
        SchemaTerminalRunStatus::TimedOut => TerminalRunStatus::TimedOut,
        SchemaTerminalRunStatus::Cancelled => TerminalRunStatus::Cancelled,
    }
}

pub const fn check_run_priority_tier(s: SchemaRunPriorityTier) -> RunPriorityTier {
    match s {
        SchemaRunPriorityTier::High => RunPriorityTier::High,
        SchemaRunPriorityTier::Default => RunPriorityTier::Default,
        SchemaRunPriorityTier::Low => RunPriorityTier::Low,
    }
}

pub const fn check_run_queue_name(s: SchemaRunQueueName) -> RunQueueName {
    match s {
        SchemaRunQueueName::RunsDefault => RunQueueName::RunsDefault,
        SchemaRunQueueName::RunsHigh => RunQueueName::RunsHigh,
        SchemaRunQueueName::RunsLow => RunQueueName::RunsLow,
    }
}

pub const fn check_flow_run_kind(s: SchemaFlowRunKind) -> FlowRunKind {
    match s {
        SchemaFlowRunKind::Full => FlowRunKind::Full,
        SchemaFlowRunKind::Partial => FlowRunKind::Partial,
        SchemaFlowRunKind::SingleVertex => FlowRunKind::SingleVertex,
    }
}

pub const fn check_vertex_result_status(s: SchemaVertexResultStatus) -> VertexResultStatus {
    match s {
        SchemaVertexResultStatus::Pending => VertexResultStatus::Pending,
        SchemaVertexResultStatus::Building => VertexResultStatus::Building,
        SchemaVertexResultStatus::Built => VertexResultStatus::Built,
        SchemaVertexResultStatus::Cached => VertexResultStatus::Cached,
        SchemaVertexResultStatus::Failed => VertexResultStatus::Failed,
        SchemaVertexResultStatus::FailedHandled => VertexResultStatus::FailedHandled,
        SchemaVertexResultStatus::Skipped => VertexResultStatus::Skipped,
        SchemaVertexResultStatus::TimedOut => VertexResultStatus::TimedOut,
        SchemaVertexResultStatus::Cancelled => VertexResultStatus::Cancelled,
    }
}

pub const fn check_vertex_skip_reason(s: SchemaVertexSkipReason) -> VertexSkipReason {
    match s {
        SchemaVertexSkipReason::UpstreamFailed => VertexSkipReason::UpstreamFailed,
        SchemaVertexSkipReason::UpstreamCancelled => VertexSkipReason::UpstreamCancelled,
        SchemaVertexSkipReason::ReusedFromPriorRun => VertexSkipReason::ReusedFromPriorRun,
        SchemaVertexSkipReason::ConditionalBranchNotTaken => {
            VertexSkipReason::ConditionalBranchNotTaken
        }
    }
}

pub const fn check_loop_iteration_status(s: SchemaLoopIterationStatus) -> LoopIterationStatus {
    match s {
        SchemaLoopIterationStatus::Built => LoopIterationStatus::Built,
        SchemaLoopIterationStatus::Failed => LoopIterationStatus::Failed,
        SchemaLoopIterationStatus::Cancelled => LoopIterationStatus::Cancelled,
    }
}

pub const fn check_run_event_category(s: SchemaRunEventCategory) -> RunEventCategory {
    match s {
        SchemaRunEventCategory::Terminal => RunEventCategory::Terminal,
        SchemaRunEventCategory::Content => RunEventCategory::Content,
    }
}

pub const fn check_content_block_error_reason(
    s: SchemaContentBlockErrorReason,
) -> ContentBlockErrorReason {
    match s {
        SchemaContentBlockErrorReason::Cancelled => ContentBlockErrorReason::Cancelled,
        SchemaContentBlockErrorReason::ParsingError => ContentBlockErrorReason::ParsingError,
        SchemaContentBlockErrorReason::ToolError => ContentBlockErrorReason::ToolError,
        SchemaContentBlockErrorReason::Unknown => ContentBlockErrorReason::ReportedUnknown,
    }
}

pub const fn check_log_level(s: SchemaLogLevel) -> LogLevel {
    match s {
        SchemaLogLevel::Debug => LogLevel::Debug,
        SchemaLogLevel::Info => LogLevel::Info,
        SchemaLogLevel::Warn => LogLevel::Warn,
        SchemaLogLevel::Error => LogLevel::Error,
    }
}

pub const fn check_tier_key(s: SchemaTierKey) -> TierKey {
    match s {
        SchemaTierKey::Swift => TierKey::Swift,
        SchemaTierKey::Focus => TierKey::Focus,
        SchemaTierKey::Deep => TierKey::Deep,
    }
}

pub const fn check_provider_source(s: SchemaProviderSource) -> ProviderSource {
    match s {
        SchemaProviderSource::KfTier => ProviderSource::KfTier,
        SchemaProviderSource::Byo => ProviderSource::Byo,
        SchemaProviderSource::Platform => ProviderSource::Platform,
        SchemaProviderSource::PlatformCostCenter => ProviderSource::PlatformCostCenter,
    }
}

pub const fn check_run_event_type(s: SchemaRunEventType) -> RunEventType {
    match s {
        SchemaRunEventType::RunStarted => RunEventType::RunStarted,
        SchemaRunEventType::VertexStarted => RunEventType::VertexStarted,
        SchemaRunEventType::VertexRetrying => RunEventType::VertexRetrying,
        SchemaRunEventType::VertexBuilt => RunEventType::VertexBuilt,
        SchemaRunEventType::VertexFailed => RunEventType::VertexFailed,
        SchemaRunEventType::VertexFailedHandled => RunEventType::VertexFailedHandled,
        SchemaRunEventType::VertexCancelled => RunEventType::VertexCancelled,
        SchemaRunEventType::VertexSkipped => RunEventType::VertexSkipped,
        SchemaRunEventType::LoopIterationStarted => RunEventType::LoopIterationStarted,
        SchemaRunEventType::LoopIterationFinished => RunEventType::LoopIterationFinished,
        SchemaRunEventType::RunFinished => RunEventType::RunFinished,
        SchemaRunEventType::Log => RunEventType::Log,
        SchemaRunEventType::LogTruncated => RunEventType::LogTruncated,
        SchemaRunEventType::VertexContentBlock => RunEventType::VertexContentBlock,
    }
}
